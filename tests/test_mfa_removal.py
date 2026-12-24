"""The removed central MFA must leave nothing behind on upgraded instances."""
import copy
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLOW = 'ns8 password totp v1'
FORMS = 'ns8 mfa forms v1'
GATE = 'ns8-mfa-token-gate'


class Kc:
    """Minimal in-memory Keycloak Admin REST stand-in for one realm."""

    def __init__(self, active=True):
        self.calls = []
        self.fail_on = None
        self.realm = {'id': 'rid', 'enabled': True, 'browserFlow': 'browser', 'attributes': {'keep': '1'}}
        self.flows = [{'id': 'b', 'alias': 'browser'}]
        self.actions = [{'alias': 'CONFIGURE_TOTP', 'providerId': 'CONFIGURE_TOTP', 'enabled': True}]
        self.clients = [{'id': 'c1', 'clientId': 'app'}, {'id': 'c2', 'clientId': 'account'}]
        self.mappers = {'c1': [{'id': 'm1', 'protocolMapper': GATE}, {'id': 'm2', 'protocolMapper': 'ns8-group-token-gate'}],
                        'c2': [{'id': 'm3', 'protocolMapper': GATE}]}
        self.users = [{'id': 'u1', 'requiredActions': ['CONFIGURE_TOTP', 'UPDATE_PASSWORD']}, {'id': 'u2', 'requiredActions': []}]
        self.creds = {'u1': [{'id': 'k1', 'type': 'otp'}], 'u2': [{'id': 'k2', 'type': 'password'}]}
        if active:
            self.realm['attributes'].update({'ns8.mfa.mode': 'password_totp', 'ns8.mfa.epoch': 'e',
                                             'ns8.mfa.user.u1.blocked': 'false'})
            self.realm['browserFlow'] = FLOW
            self.flows += [{'id': 'f1', 'alias': FLOW}, {'id': 'f2', 'alias': FORMS}]
            self.actions.append({'alias': 'ns8-mfa-completion', 'providerId': 'ns8-mfa-completion', 'enabled': True})

    def get(self, path, params=None):
        if path == '/ad.test':
            return copy.deepcopy(self.realm)
        if path.endswith('/authentication/flows'):
            return copy.deepcopy(self.flows)
        if path.endswith('/authentication/required-actions'):
            return copy.deepcopy(self.actions)
        if path.endswith('/protocol-mappers/models'):
            return copy.deepcopy(self.mappers[path.split('/')[3]])
        if path.endswith('/clients'):
            return copy.deepcopy(self.clients)
        if path.endswith('/credentials'):
            return copy.deepcopy(self.creds[path.split('/')[3]])
        if path.endswith('/users'):
            first = (params or {}).get('first', 0)
            return copy.deepcopy(self.users[first:first + (params or {}).get('max', 100)])
        if '/users/' in path:
            return copy.deepcopy(next(u for u in self.users if u['id'] == path.rsplit('/', 1)[1]))
        raise AssertionError(path)

    def put(self, path, body):
        self.calls.append(('PUT', path, copy.deepcopy(body)))
        if self.fail_on == 'put':
            raise RuntimeError('boom')
        if path == '/ad.test':
            self.realm.update(copy.deepcopy(body))
        elif '/users/' in path:
            next(u for u in self.users if u['id'] == path.rsplit('/', 1)[1]).update(body)
        else:
            raise AssertionError(path)

    def delete(self, path):
        self.calls.append(('DELETE', path))
        if self.fail_on == path.rsplit('/', 1)[0].rsplit('/', 1)[1]:
            raise RuntimeError('boom')
        tail = path.rsplit('/', 1)[1]
        if '/authentication/flows/' in path:
            self.flows = [f for f in self.flows if f['id'] != tail]
        elif '/authentication/required-actions/' in path:
            self.actions = [a for a in self.actions if a['alias'] != tail]
        elif '/protocol-mappers/models/' in path:
            cid = path.split('/')[3]
            self.mappers[cid] = [m for m in self.mappers[cid] if m['id'] != tail]
        elif '/credentials/' in path:
            uid = path.split('/')[3]
            self.creds[uid] = [c for c in self.creds[uid] if c['id'] != tail]
        else:
            raise AssertionError(path)


def load():
    spec = importlib.util.spec_from_file_location('idpmfaremoval', ROOT / 'imageroot/pypkg/idpmfaremoval.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RealmRemoval(unittest.TestCase):
    def test_removes_every_trace_and_reopens_the_realm(self):
        kc = Kc()
        self.assertTrue(load().remove_realm_settings(kc, 'ad.test'))
        self.assertEqual(kc.realm['browserFlow'], 'browser')
        self.assertEqual(kc.realm['attributes'], {'keep': '1'})
        self.assertTrue(kc.realm['enabled'])
        self.assertEqual([f['alias'] for f in kc.flows], ['browser'])
        self.assertEqual([a['alias'] for a in kc.actions], ['CONFIGURE_TOTP'])
        self.assertEqual([m['id'] for m in kc.mappers['c1']], ['m2'])
        self.assertEqual(kc.mappers['c2'], [])
        self.assertEqual(kc.creds, {'u1': [], 'u2': [{'id': 'k2', 'type': 'password'}]})
        self.assertEqual(kc.users[0]['requiredActions'], ['UPDATE_PASSWORD'])

    def test_realm_is_closed_before_enforcement_is_touched_and_opened_last(self):
        kc = Kc()
        load().remove_realm_settings(kc, 'ad.test')
        self.assertEqual(kc.calls[0], ('PUT', '/ad.test', {'enabled': False}))
        self.assertEqual(kc.calls[-1], ('PUT', '/ad.test', {'attributes': {'keep': '1'}, 'enabled': True}))

    def test_flow_is_unbound_before_it_is_deleted(self):
        kc = Kc()
        load().remove_realm_settings(kc, 'ad.test')
        bind = next(i for i, c in enumerate(kc.calls) if c[0] == 'PUT' and c[2].get('browserFlow') == 'browser')
        first_delete = next(i for i, c in enumerate(kc.calls) if c[0] == 'DELETE')
        self.assertLess(bind, first_delete)

    def test_second_run_changes_nothing(self):
        kc = Kc()
        removal = load()
        removal.remove_realm_settings(kc, 'ad.test')
        kc.calls.clear()
        self.assertFalse(removal.remove_realm_settings(kc, 'ad.test'))
        self.assertEqual(kc.calls, [])

    def test_realm_that_never_had_mfa_is_not_touched(self):
        kc = Kc(active=False)
        self.assertFalse(load().remove_realm_settings(kc, 'ad.test'))
        self.assertEqual(kc.calls, [])
        self.assertEqual(kc.creds['u1'], [{'id': 'k1', 'type': 'otp'}], 'foreign TOTP credentials stay')

    def test_administrator_bound_flow_stays_bound(self):
        kc = Kc()
        kc.realm['browserFlow'] = 'custom'
        load().remove_realm_settings(kc, 'ad.test')
        self.assertEqual(kc.realm['browserFlow'], 'custom')

    def test_failure_leaves_the_realm_closed_and_the_marker_attributes_in_place(self):
        kc = Kc()
        kc.fail_on = 'models'
        with self.assertRaises(RuntimeError):
            load().remove_realm_settings(kc, 'ad.test')
        self.assertFalse(kc.realm['enabled'])
        self.assertIn('ns8.mfa.mode', kc.realm['attributes'])
        kc.fail_on = None
        self.assertTrue(load().remove_realm_settings(kc, 'ad.test'))
        self.assertTrue(kc.realm['enabled'])
        self.assertEqual(kc.realm['attributes'], {'keep': '1'})

    def test_users_beyond_the_first_page_are_cleaned(self):
        kc = Kc()
        kc.users += [{'id': 'x%d' % i, 'requiredActions': []} for i in range(250)]
        kc.users[-1]['requiredActions'] = ['CONFIGURE_TOTP']
        kc.creds.update({u['id']: [] for u in kc.users if u['id'] not in kc.creds})
        kc.creds[kc.users[-1]['id']] = [{'id': 'k9', 'type': 'otp'}]
        load().remove_realm_settings(kc, 'ad.test')
        self.assertEqual(kc.creds[kc.users[-1]['id']], [])
        self.assertEqual(kc.users[-1]['requiredActions'], [])


class LegacyCleanupHasNoMfaDependency(unittest.TestCase):
    def test_federated_idp_cleanup_runs_without_the_mfa_module(self):
        import sys
        from unittest.mock import Mock, patch
        spec = importlib.util.spec_from_file_location('idplegacy', ROOT / 'imageroot/pypkg/idplegacy.py')
        legacy = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {'agent': Mock(), 'agent.tasks': Mock(), 'cluster': Mock(), 'cluster.userdomains': Mock()}):
            sys.modules.pop('idpmfa', None)
            spec.loader.exec_module(legacy)
        legacy.needs_cleanup = lambda *a: False
        ensure = Mock()
        legacy.remove_federated_idps(Mock(), 'ad.test', 'ns8-ldap', ensure)
        ensure.assert_called_once()


if __name__ == '__main__':
    unittest.main()
