"""Central MFA backend: fake transport tests, not native runtime acceptance."""
import copy
import importlib.util
import os
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'imageroot/pypkg'))
sys.modules.setdefault('agent', types.ModuleType('agent'))
import kcadmin


def implementation():
    spec = importlib.util.find_spec('idpmfa')
    assert spec is not None, 'central MFA backend is missing'
    import idpmfa
    return idpmfa


class Transport:
    def __init__(self):
        self.realm = {'realm': 'ad.test', 'enabled': True, 'browserFlow': 'browser', 'attributes': {'unrelated': 'keep'}}
        self.writes = []
    def get(self, path, params=None):
        if path == '': return [{'realm': 'master'}, {'realm': 'ad.test'}]
        if path == '/ad.test': return copy.deepcopy(self.realm)
        raise AssertionError(path)
    def put(self, path, data):
        self.writes.append((path, copy.deepcopy(data)))
        if path == '/ad.test': self.realm.update(copy.deepcopy(data)); return
        raise AssertionError(path)


class IdentityTransport(Transport):
    def __init__(self):
        super().__init__()
        self.user={'id':'uuid-1','username':'alice','federationLink':'ldap-1','attributes':{'LDAP_ID':['immutable-1']},'requiredActions':['VERIFY_EMAIL']}
        self.credentials=[{'id':'otp-1','type':'otp','secretData':'never-export'}, {'id':'password-1','type':'password'}, {'id':'cert-1','type':'webauthn'}]
        self.fail_delete=False; self.fail_unblock_readback=False; self.readback_failure=False
    def get(self,path,params=None):
        if self.readback_failure:
            self.readback_failure=False
            raise OSError('lost readback')
        if path=='/ad.test/components': return [{'id':'ldap-1','name':'ns8-ldap','providerId':'ldap','config':{'editMode':['READ_ONLY']}}]
        if path=='/ad.test/users': return [copy.deepcopy(self.user)]
        if path=='/ad.test/users/uuid-1': return copy.deepcopy(self.user)
        if path=='/ad.test/users/uuid-1/credentials': return copy.deepcopy(self.credentials)
        if path in ('/ad.test/users/uuid-1/sessions','/ad.test/clients'):return []
        return super().get(path,params)
    def put(self,path,data):
        if path=='/ad.test/users/uuid-1':self.user.update(copy.deepcopy(data));return
        super().put(path,data)
        if self.fail_unblock_readback and data.get('attributes',{}).get('ns8.mfa.user.uuid-1.blocked')=='false':
            self.fail_unblock_readback=False; self.readback_failure=True
    def delete(self,path):
        if self.fail_delete: raise OSError('injected delete outage')
        self.credentials=[c for c in self.credentials if path!='/ad.test/users/uuid-1/credentials/'+c['id']]
    def post(self,path,data=None):
        if path!='/ad.test/users/uuid-1/logout':raise AssertionError(path)


class PolicyTests(unittest.TestCase):
    def reset(self,kc,**kwargs):
        args=dict(domain='ad.test',user_id='uuid-1',expected_ldap_id='immutable-1',expected_revision=0,confirmation='reset-totp-and-revoke-sessions')
        args.update(kwargs)
        return implementation().reset_user(kc,**args)

    def test_partial_off_transition_remains_observably_blocked(self):
        kc=Transport();kc.realm['enabled']=False
        kc.realm['attributes'].update({'ns8.mfa.mode':'off','ns8.mfa.state':'pending','ns8.mfa.revision':'2'})
        result=implementation().get_policy(kc,'ad.test')
        self.assertIn('transition_incomplete',result['issues'])
        self.assertIn('realm_closed',result['issues'])
        self.assertFalse(result['operational'])

    def test_offline_revocation_requires_progress_instead_of_looping_or_reopening(self):
        mfa=implementation()
        class Offline(Transport):
            reads=0
            def get(self,path,params=None):
                if path=='/ad.test/clients':return [{'id':'client-1'}]
                if path=='/ad.test/clients/client-1/offline-sessions':
                    self.reads+=1
                    if self.reads>4:raise AssertionError('unbounded revocation loop')
                    return [{'id':'offline-1'}]
                return super().get(path,params)
            def delete(self,path):pass # lost/ineffective administrative deletion
        with self.assertRaisesRegex(mfa.MFAError,'offline_revocation_incomplete'):
            mfa.revoke_sessions(Offline(),'ad.test')

    def test_malformed_policy_never_reports_operational_or_accepts_guessed_cas(self):
        mfa=implementation()
        for fields in ({'ns8.mfa.max_age':'299'},{'ns8.mfa.revision':'broken'}):
            kc=Transport();kc.realm['attributes'].update({'ns8.mfa.mode':'password_totp','ns8.mfa.epoch':'epoch',**fields})
            with patch.object(mfa,'_issues',return_value=[]):
                result=mfa.get_policy(kc,'ad.test')
            self.assertFalse(result['operational'])
            self.assertIn('invalid_policy',result['issues'])
            with self.assertRaisesRegex(mfa.MFAError,'invalid_policy'):
                mfa.alter_policy(kc,'ad.test','off',0,True)
            self.assertEqual(kc.writes,[])

    def test_incomplete_install_never_reopens_even_for_readiness_probe(self):
        mfa=implementation();kc=Transport()
        original_get=kc.get
        kc.get=lambda path,params=None: [] if path.endswith('/identity-provider/instances') or path.endswith('/clients') else original_get(path,params)
        with patch.object(mfa,'install_enforcement'),patch.object(mfa,'revoke_sessions'),patch.object(mfa,'_issues',return_value=['token_gate_missing']):
            with self.assertRaisesRegex(mfa.MFAError,'enforcement_not_ready'):
                mfa.alter_policy(kc,'ad.test','password_totp',0,True)
        self.assertFalse(kc.realm['enabled'])
        self.assertFalse(any(data.get('enabled') is True for _,data in kc.writes),'readiness must be checked while traffic is closed')
        self.assertEqual(kc.realm['attributes']['ns8.mfa.revision'],'1')

    def test_reset_unblock_lost_readback_reblocks_before_partial_response(self):
        kc=IdentityTransport();kc.fail_unblock_readback=True
        result=self.reset(kc)
        self.assertTrue(result['blocked']);self.assertTrue(result['retryable'])
        self.assertEqual(kc.realm['attributes']['ns8.mfa.user.uuid-1.blocked'],'true')

    def test_reset_identity_cas_owner_and_projection(self):
        mfa=implementation()
        for change in ({'expected_ldap_id':'other'},{'expected_revision':1},{'task_user':'module/app1'}, {'confirmation':'yes'}):
            kc=IdentityTransport()
            with self.assertRaises(mfa.MFAError):self.reset(kc,**change)
            self.assertEqual(kc.writes,[])
        kc=IdentityTransport()
        result=self.reset(kc)
        self.assertFalse(result['blocked']);self.assertFalse(result['retryable'])
        self.assertEqual({c['type'] for c in kc.credentials},{'password','webauthn'})
        self.assertEqual(kc.user['requiredActions'],['VERIFY_EMAIL','CONFIGURE_TOTP'])
        self.assertEqual(kc.user['attributes']['LDAP_ID'],['immutable-1'])
        users=mfa.get_users(kc,'ad.test','alice')
        self.assertEqual(set(users['users'][0]),{'user_id','username','ldap_id','otp_configured','blocked'})
        self.assertNotIn('secret',str(users))

    def test_reset_partial_delete_stays_blocked_and_owner_can_retry_current_revision(self):
        kc=IdentityTransport();kc.fail_delete=True
        result=self.reset(kc)
        self.assertTrue(result['blocked']);self.assertTrue(result['retryable'])
        self.assertEqual(kc.realm['attributes']['ns8.mfa.user.uuid-1.blocked'],'true')
        self.assertEqual(result['issues'],['reset_incomplete'])
        kc.fail_delete=False
        result=self.reset(kc,expected_revision=result['revision'])
        self.assertFalse(result['blocked'])

    def test_owner_actions_have_closed_schemas_roles_and_runtime_guard(self):
        import json
        actions = ROOT/'imageroot/actions'
        for name in ('get-mfa-policy','alter-mfa-policy','get-mfa-users','reset-user-mfa'):
            folder = actions/name
            self.assertTrue(folder.is_dir(), name+' action missing')
            schema=json.loads((folder/'validate-input.json').read_text())
            self.assertIs(schema['additionalProperties'],False)
            scripts=[p for p in folder.iterdir() if p.name[0].isdigit()]
            self.assertEqual(len(scripts),1)
            text=scripts[0].read_text()
            if name != 'get-mfa-policy': self.assertIn('require_owner',text)
            if name in ('alter-mfa-policy','reset-user-mfa'): self.assertIn('realms_lock',text)
        for name in ('imageroot/actions/create-module/32mfa-grants','imageroot/update-module.d/22mfa-grants'):
            text=(ROOT/name).read_text()
            self.assertIn('/roles/owner',text)
            self.assertIn('/roles/reader',text)
            self.assertNotIn('/roles/clientadm',text)

    def test_active_mfa_refuses_certificate_flow_downgrade(self):
        import idpcert
        kc=Transport(); kc.realm['attributes']['ns8.mfa.mode']='password_totp'
        with self.assertRaisesRegex(idpcert.CertificateError, 'central_mfa_active'):
            idpcert.set_enabled(kc,'ad.test',True,'a'*64)
        self.assertEqual(kc.writes,[])

    def test_lifecycle_reconciles_before_legacy_and_restore_marks_before_start(self):
        post=(ROOT/'imageroot/bin/keycloak-post-start').read_text()
        self.assertIn('idpmfa.reconcile',post)
        self.assertIn('idpmfa.restore_epoch',post)
        self.assertTrue((ROOT/'imageroot/actions/restore-module/08mfa').is_file())
        self.assertIn('central_mfa_active',(ROOT/'imageroot/pypkg/idplegacy.py').read_text())
        self.assertIn('idpmfa', (ROOT/'imageroot/pypkg/idprealm.py').read_text())
        self.assertIn('idpmfa.client_metadata',(ROOT/'imageroot/actions/get-client-access/20read').read_text())

    def test_default_off_is_read_only_and_never_advertises_assurance(self):
        mfa = implementation(); kc = Transport()
        policy = mfa.get_policy(kc, 'ad.test')
        self.assertEqual(policy, {'domain': 'ad.test', 'mode': 'off', 'revision': 0, 'epoch': None,
            'operational': False, 'sso_behavior': 'proven_session', 'sso_max_age_seconds': 3600, 'issues': []})
        self.assertEqual(kc.writes, [])
        self.assertIsNone(mfa.client_metadata(kc, 'ad.test')['claim_value'])
        mfa.reconcile(kc, 'ad.test')
        self.assertEqual(kc.writes, [])

    def test_owner_managed_realm_confirmation_and_cas_before_any_write(self):
        mfa = implementation()
        self.assertTrue(hasattr(mfa, 'alter_policy'), 'policy mutation missing')
        cases = [({'task_user': 'module/gitea1'}, 'owner_required'),
                 ({'domain': 'master'}, 'realm_not_managed'),
                 ({'confirm': False}, 'confirmation_required'),
                 ({'expected_revision': 1}, 'revision_conflict'),
                 ({'sso_max_age_seconds': 299}, 'invalid_max_age'),
                 ({'sso_max_age_seconds': True}, 'invalid_max_age'),
                 ({'unexpected': 1}, 'unknown_fields')]
        for change, error in cases:
            kc = Transport()
            args = dict(domain='ad.test', mode='password_totp', expected_revision=0, confirm=True)
            args.update(change)
            with self.subTest(error=error), self.assertRaisesRegex(mfa.MFAError, error):
                mfa.alter_policy(kc, **args)
            self.assertEqual(kc.writes, [])


if __name__ == '__main__': unittest.main()
