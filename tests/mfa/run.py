#!/usr/bin/env python3
"""Loopback disposable optimized KC26.8.2/PostgreSQL protocol acceptance.

Synthetic local users here; no claim of LDAP or NS8 lifecycle acceptance.
Baseline stock providers are deliberate RED control, never production fallback.
"""
import base64
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import time
import unittest
from urllib.parse import urlencode, urlsplit, parse_qs
import requests

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('mfa_helpers', ROOT/'tests/client-access/run.py')
h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
IMAGE = os.environ.get('IDP_RUNTIME_IMAGE', 'localhost/codex-central-mfa-guardian:20261205')


def production_mfa():
    import sys
    module = sys.modules['kcadmin']
    if not hasattr(module, 'managed_realms'):
        spec = importlib.util.spec_from_file_location('kcadmin', ROOT/'imageroot/pypkg/kcadmin.py')
        spec.loader.exec_module(module)
    import idpmfa
    return idpmfa


def install_managed_mfa(kc, domain, expected_revision=0, max_age=3600):
    """Disposable REST fixture: install the PRODUCTION flow/gates and return policy.

    kc implements get/post/put/delete like kcadmin.Client. Existing realm and
    clients must be OIDC/browser-compatible. No LDAP or user creation is implied.
    Caller owns realm lifetime; production callers hold idprealm.realms_lock().
    """
    return production_mfa().alter_policy(kc, domain, 'password_totp', expected_revision,
        True, sso_max_age_seconds=max_age, task_user='owner')


def otp(secret='JBSWY3DPEHPK3PXP'):
    # Test generator only: production verification is Keycloak's built-in OTP.
    raw = hmac.new(secret.encode(), struct.pack('>Q', int(time.time())//30), hashlib.sha1).digest()
    offset = raw[-1] & 15
    return str((struct.unpack('>I', raw[offset:offset+4])[0] & 0x7fffffff) % 1000000).zfill(6)


class Protocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        suffix = secrets.token_hex(5)
        cls.pod = 'mfa-pod-'+suffix; cls.db = 'mfa-db-'+suffix; cls.server = 'mfa-kc-'+suffix; cls.samba = 'mfa-ad-'+suffix
        cls.addClassCleanup(cls.cleanup)
        cls.password = 'Aa1!'+secrets.token_urlsafe(24)
        cls.url = 'http://127.0.0.1:'+str(h.port())
        h.cmd('podman','pod','create','--name',cls.pod,'--hostname','dc.ad.test','--network=pasta','-p',urlsplit(cls.url).netloc+':8080')
        env = dict(os.environ, POSTGRES_PASSWORD=cls.password)
        h.cmd('podman','run','-d','--name',cls.db,'--pod',cls.pod,'--env','POSTGRES_PASSWORD','--env','POSTGRES_DB=keycloak','docker.io/library/postgres:18.6-trixie',env=env)
        env = dict(os.environ, KC_BOOTSTRAP_ADMIN_USERNAME='admin', KC_BOOTSTRAP_ADMIN_PASSWORD=cls.password,
                   KC_DB_USERNAME='postgres', KC_DB_PASSWORD=cls.password)
        args = ['podman','run','-d','--name',cls.server,'--pod',cls.pod]
        for name in ('KC_BOOTSTRAP_ADMIN_USERNAME','KC_BOOTSTRAP_ADMIN_PASSWORD','KC_DB_USERNAME','KC_DB_PASSWORD'):
            args += ['--env',name]
        args += ['--env','KC_DB_URL=jdbc:postgresql://127.0.0.1/keycloak','--env','KC_HTTP_ENABLED=true',IMAGE,
                 'start','--optimized','--hostname='+cls.url]
        h.cmd(*args,env=env)
        h.wait_http(cls.url+'/realms/master/.well-known/openid-configuration',[cls.server,cls.db])
        cls.kc = h.Admin(cls.url,cls.password)

    @classmethod
    def cleanup(cls):
        for name in (cls.samba, cls.server, cls.db):
            h.cmd('podman','rm','-f','--volumes',name,check=False)
            if h.cmd('podman','container','exists',name,check=False).returncode != 1:
                raise RuntimeError('owned container remains')
        h.cmd('podman','pod','rm','-f',cls.pod,check=False)
        if h.cmd('podman','pod','exists',cls.pod,check=False).returncode != 1:
            raise RuntimeError('owned pod remains')

    def setUp(self):
        self.realm = 'mfa-'+secrets.token_hex(5)+'.test'; self.base = '/'+self.realm
        self.addCleanup(lambda: self.kc.delete(self.base))
        self.kc.post('', {'realm':self.realm,'enabled':True,'sslRequired':'none','attributes':{
            'ns8.mfa.mode':'password_totp','ns8.mfa.epoch':'test-epoch','ns8.mfa.revision':'1',
            'ns8.mfa.max_age':'3600','ns8.mfa.state':'ready'}})
        self.kc.post(self.base+'/clients',{'clientId':'fixture','publicClient':True,'standardFlowEnabled':True,
            'redirectUris':['http://127.0.0.1:9/callback'],'directAccessGrantsEnabled':False})
        self.client = self.kc.find_client(self.realm,'fixture')
        self.kc.post(self.base+'/users',{'username':'alice','firstName':'Alice','lastName':'Fixture','email':'alice@example.test',
            'emailVerified':True,'enabled':True,'credentials':[{'type':'password','value':self.password,'temporary':False},
            {'type':'otp','secretData':json.dumps({'value':'JBSWY3DPEHPK3PXP'}),
             'credentialData':json.dumps({'subType':'totp','digits':6,'period':30,'counter':0,'algorithm':'HmacSHA1'})}]})
        self.user = self.kc.get(self.base+'/users',params={'username':'alice','exact':'true'})[0]
        self.owned = any(x['id']=='ns8-mfa-cookie' for x in self.kc.get(self.base+'/authentication/authenticator-providers'))
        flow = 'ns8 password totp v1'
        self.kc.post(self.base+'/authentication/flows',{'alias':flow,'providerId':'basic-flow','topLevel':True,'builtIn':False})
        root = self.base+'/authentication/flows/'+h.urllib.parse.quote(flow,safe='')+'/executions' if hasattr(h,'urllib') else self.base+'/authentication/flows/'+flow.replace(' ','%20')+'/executions'
        self.execution(root, 'ns8-mfa-cookie' if self.owned else 'auth-cookie', 'ALTERNATIVE')
        self.kc.post(root+'/flow',{'alias':'ns8 mfa forms v1','type':'basic-flow','provider':'basic-flow','description':'Owned MFA forms'})
        children=self.kc.get(root)
        sub=next(x for x in children if x.get('authenticationFlow'))
        self.kc.put(root,{**sub,'requirement':'ALTERNATIVE'})
        forms=self.base+'/authentication/flows/ns8%20mfa%20forms%20v1/executions'
        self.execution(forms,'ns8-mfa-password' if self.owned else 'auth-username-password-form','REQUIRED')
        self.execution(forms,'ns8-mfa-otp' if self.owned else 'auth-otp-form','REQUIRED')
        if self.owned:
            self.execution(forms,'ns8-mfa-proof','REQUIRED')
            self.kc.post(self.base+'/clients/'+self.client['id']+'/protocol-mappers/models',{
                'name':'NS8 achieved MFA','protocol':'openid-connect','protocolMapper':'ns8-mfa-token-gate','config':{}})
            self.kc.post(self.base+'/authentication/register-required-action',{'providerId':'ns8-mfa-completion','name':'NS8 MFA completion'})
            ra=next(x for x in self.kc.get(self.base+'/authentication/required-actions') if x['providerId']=='ns8-mfa-completion')
            self.kc.put(self.base+'/authentication/required-actions/'+ra['alias'],{**ra,'enabled':True,'defaultAction':False})
        self.kc.put(self.base,{'browserFlow':flow})

    def execution(self,endpoint,provider,requirement):
        self.kc.post(endpoint+'/execution',{'provider':provider})
        execution=next(x for x in self.kc.get(endpoint) if x.get('providerId')==provider)
        self.kc.put(endpoint,{**execution,'requirement':requirement})

    def authorize(self,session=None,**params):
        session=session or requests.Session();session.trust_env=False
        for c in session.cookies:c.secure=False # synthetic loopback HTTP only
        args={'client_id':'fixture','response_type':'code','redirect_uri':'http://127.0.0.1:9/callback','scope':'openid'}
        args.update(params)
        response=session.get(self.url+'/realms/'+self.realm+'/protocol/openid-connect/auth?'+urlencode(args),allow_redirects=False,timeout=20)
        for c in session.cookies:c.secure=False # synthetic loopback HTTP only
        return session,response

    def submit(self,session,response,**values):
        forms=h.Form(response.text).forms
        form=next(f for f in forms.values() if any(v in f['inputs'] for v in values))
        response = session.post(form['action'],data=form['inputs']|values,allow_redirects=False,timeout=20)
        for _ in range(10):
            target=response.headers.get('Location','')
            if not response.is_redirect or not target.startswith(self.url+'/'):break
            response=session.get(target,allow_redirects=False,timeout=20)
        return response

    def login(self,session=None):
        session,response=self.authorize(session)
        response=self.submit(session,response,username='alice',password=self.password)
        self.assertNotIn('code=',response.headers.get('Location',''))
        response=self.submit(session,response,otp=otp())
        return session,response

    def tokens(self,response):
        location=response.headers.get('Location','')
        self.assertIn('code=',location)
        code=parse_qs(urlsplit(location).query)['code'][0]
        return requests.post(self.url+'/realms/'+self.realm+'/protocol/openid-connect/token',data={
            'grant_type':'authorization_code','client_id':'fixture','code':code,
            'redirect_uri':'http://127.0.0.1:9/callback'},timeout=20)

    def refresh(self, token):
        return requests.post(self.url+'/realms/'+self.realm+'/protocol/openid-connect/token',
            data={'grant_type':'refresh_token','client_id':'fixture','refresh_token':token},timeout=20)

    def info(self, token):
        return requests.get(self.url+'/realms/'+self.realm+'/protocol/openid-connect/userinfo',
            headers={'Authorization':'Bearer '+token},timeout=20)

    def change_attrs(self, **values):
        rep=self.kc.get(self.base)
        self.kc.put(self.base,{'attributes':rep.get('attributes',{})|values})

    def test_native_readonly_ldap_groups_and_owner_reset_preserve_directory(self):
        # Register class cleanup before launching; share only the owned pod network.
        if h.cmd('podman','container','exists',self.samba,check=False).returncode != 0:
            h.cmd('podman','run','-d','--name',self.samba,'--pod',self.pod,
                '--env','AD_PASSWORD','localhost/ns8-vaultwarden-test-samba',
                env=dict(os.environ,AD_PASSWORD=self.password))
        rid=self.kc.get(self.base)['id']
        conf={k:[v] for k,v in {
            'enabled':'true','editMode':'READ_ONLY','connectionUrl':'ldap://127.0.0.1:389',
            'authType':'simple','bindDn':'CN=Administrator,CN=Users,DC=ad,DC=test','bindCredential':self.password,
            'importEnabled':'true','syncRegistrations':'false','trustEmail':'true','vendor':'ad','usersDn':'DC=ad,DC=test',
            'searchScope':'2','usernameLDAPAttribute':'sAMAccountName','rdnLDAPAttribute':'cn','uuidLDAPAttribute':'objectGUID',
            'userObjectClasses':'person, organizationalPerson, user',
            'customUserSearchFilter':'(&(objectCategory=person)(!(sAMAccountName=Administrator)))',
            'pagination':'true','cachePolicy':'MAX_LIFESPAN','maxLifespan':'60000','connectionTimeout':'3000','readTimeout':'3000'
        }.items()}
        self.kc.post(self.base+'/components',{'name':'ns8-ldap','providerId':'ldap',
            'providerType':'org.keycloak.storage.UserStorageProvider','parentId':rid,'config':conf})
        storage=self.kc.get(self.base+'/components',params={'type':'org.keycloak.storage.UserStorageProvider'})[0]
        self.kc.post(self.base+'/components',{'name':'groups','providerId':'group-ldap-mapper',
            'providerType':'org.keycloak.storage.ldap.mappers.LDAPStorageMapper','parentId':storage['id'],
            'config':{k:[v] for k,v in {'group.name.ldap.attribute':'cn','groups.dn':'DC=ad,DC=test',
            'group.object.classes':'group','preserve.group.inheritance':'false','membership.ldap.attribute':'member',
            'membership.attribute.type':'DN','membership.user.ldap.attribute':'cn','mode':'LDAP_ONLY',
            'user.roles.retrieve.strategy':'LOAD_GROUPS_BY_MEMBER_ATTRIBUTE','drop.non.existing.groups.during.sync':'false'}.items()}})
        mapper=next(c for c in self.kc.get(self.base+'/components',params={'parent':storage['id']}) if c['name']=='groups')
        deadline=time.monotonic()+120
        while True:
            try:
                self.kc.post(self.base+'/user-storage/'+storage['id']+'/mappers/'+mapper['id']+'/sync?direction=fedToKeycloak')
                break
            except RuntimeError:
                if time.monotonic()>deadline:raise
                time.sleep(2)
        mfa=production_mfa()
        policy=install_managed_mfa(self.kc,self.realm,expected_revision=1)
        h.idpaccess.set_policy(self.kc,self.realm,self.kc.find_client(self.realm,'fixture'),'services_vaultwarden')
        session,response=self.authorize()
        response=self.submit(session,response,username='allowed',password=self.password)
        form=next(f for f in h.Form(response.text).forms.values() if 'totpSecret' in f['inputs'])
        secret=form['inputs']['totpSecret']
        response=self.submit(session,response,totp=otp(secret),userLabel='LDAP fixture')
        self.assertEqual(response.status_code,403)
        time.sleep(max(0,(int(time.time())//30+1)*30-time.time())+0.1)
        session,response=self.authorize()
        response=self.submit(session,response,username='allowed',password=self.password)
        response=self.submit(session,response,otp=otp(secret))
        issued=self.tokens(response);self.assertEqual(issued.status_code,200)
        tokens=issued.json()
        self.assertEqual(self.info(tokens['access_token']).json()['ns8_mfa'],'password_totp:'+policy['epoch'])
        _,pending=self.authorize(session)
        h.cmd('podman','exec',self.samba,'samba-tool','group','removemembers','services_vaultwarden','allowed')
        self.addCleanup(lambda:h.cmd('podman','exec',self.samba,'samba-tool','group','addmembers','services_vaultwarden','allowed',check=False))
        self.assertNotEqual(self.tokens(pending).status_code,200)
        self.assertNotEqual(self.refresh(tokens['refresh_token']).status_code,200)
        self.assertNotEqual(self.info(tokens['access_token']).status_code,200)
        h.cmd('podman','exec',self.samba,'samba-tool','group','addmembers','services_vaultwarden','allowed')
        found=mfa.get_users(self.kc,self.realm,'allowed')['users'][0]
        endpoint=self.base+'/users/'+found['user_id']
        self.kc.put(endpoint,{'requiredActions':['VERIFY_EMAIL']})
        with self.assertRaisesRegex(mfa.MFAError,'identity_conflict'):
            mfa.reset_user(self.kc,self.realm,found['user_id'],'wrong',policy['revision'],'reset-totp-and-revoke-sessions')
        result=mfa.reset_user(self.kc,self.realm,found['user_id'],found['ldap_id'],policy['revision'],'reset-totp-and-revoke-sessions')
        self.assertFalse(result['blocked'],result);self.assertFalse(result['retryable'],result)
        current=self.kc.get(endpoint)
        self.assertEqual(current['attributes']['LDAP_ID'],[found['ldap_id']])
        self.assertEqual(set(current['requiredActions']),{'VERIFY_EMAIL','CONFIGURE_TOTP'})
        self.assertFalse(any(c['type']=='otp' for c in self.kc.get(endpoint+'/credentials')))
        self.assertEqual(self.kc.get(endpoint+'/sessions'),[])
        self.assertNotEqual(self.info(tokens['access_token']).status_code,200)
        self.assertEqual(self.kc.get(self.base+'/components/'+storage['id'])['config']['editMode'],['READ_ONLY'])
        self.assertEqual(self.kc.get(self.base+'/components/'+mapper['id'])['config']['mode'],['LDAP_ONLY'])

    def test_enrollment_cannot_mint_proof_until_explicit_password_otp_reauth(self):
        for cred in self.kc.get(self.base+'/users/'+self.user['id']+'/credentials'):
            if cred['type']=='otp':self.kc.delete(self.base+'/users/'+self.user['id']+'/credentials/'+cred['id'])
        session,response=self.authorize()
        response=self.submit(session,response,username='alice',password=self.password)
        forms=h.Form(response.text).forms
        enrollment=next(f for f in forms.values() if 'totpSecret' in f['inputs'])
        secret=enrollment['inputs']['totpSecret']
        response=self.submit(session,response,totp=otp(secret),userLabel='Fixture TOTP')
        self.assertNotIn('code=',response.headers.get('Location',''),'enrollment is not authentication proof')
        self.assertEqual(response.status_code,403)
        self.assertTrue(any(c['type']=='otp' for c in self.kc.get(self.base+'/users/'+self.user['id']+'/credentials')))
        deadline=(int(time.time())//30+1)*30
        time.sleep(max(0,deadline-time.time())+0.1) # stock enrollment consumed this time-step code
        session,response=self.authorize()
        response=self.submit(session,response,username='alice',password=self.password)
        response=self.submit(session,response,otp=otp(secret))
        self.assertEqual(self.tokens(response).status_code,200)

    def test_wrong_password_and_actual_invalid_totp_cannot_issue_code(self):
        session,response=self.authorize()
        response=self.submit(session,response,username='alice',password='not-the-password')
        self.assertNotIn('code=',response.headers.get('Location',''))
        self.assertIn('password',response.text)
        response=self.submit(session,response,username='alice',password=self.password)
        # Exclude every accepted time window plus a generous request margin.
        values=set()
        for shift in range(-5,6):
            raw=hmac.new(b'JBSWY3DPEHPK3PXP',struct.pack('>Q',int(time.time())//30+shift),hashlib.sha1).digest()
            off=raw[-1]&15
            values.add(str((struct.unpack('>I',raw[off:off+4])[0]&0x7fffffff)%1000000).zfill(6))
        invalid=next(str(x).zfill(6) for x in range(1000000) if str(x).zfill(6) not in values)
        response=self.submit(session,response,otp=invalid)
        self.assertNotIn('code=',response.headers.get('Location',''))
        response=self.submit(session,response,otp=otp())
        self.assertEqual(self.tokens(response).status_code,200)

    def test_epoch_change_denies_old_code_refresh_userinfo_and_cookie(self):
        session,response=self.login(); tokens=self.tokens(response).json()
        _,pending=self.authorize(session)
        self.change_attrs(**{'ns8.mfa.epoch':'rotated'})
        self.assertNotEqual(self.tokens(pending).status_code,200)
        self.assertNotEqual(self.refresh(tokens['refresh_token']).status_code,200)
        self.assertNotEqual(self.info(tokens['access_token']).status_code,200)
        _,response=self.authorize(session)
        self.assertNotIn('code=',response.headers.get('Location',''))
        self.assertIn('password',response.text)

    def test_credential_deletion_invalidates_code_refresh_and_userinfo(self):
        session,response=self.login(); tokens=self.tokens(response).json()
        _,pending=self.authorize(session)
        for cred in self.kc.get(self.base+'/users/'+self.user['id']+'/credentials'):
            if cred['type']=='otp':self.kc.delete(self.base+'/users/'+self.user['id']+'/credentials/'+cred['id'])
        self.assertNotEqual(self.tokens(pending).status_code,200)
        self.assertNotEqual(self.refresh(tokens['refresh_token']).status_code,200)
        self.assertNotEqual(self.info(tokens['access_token']).status_code,200)

    def test_freshness_future_and_blocked_generation_deny_existing_tokens(self):
        session,response=self.login(); tokens=self.tokens(response).json()
        self.assertEqual(self.refresh(tokens['refresh_token']).status_code,200)
        # A realm not-before strictly after proof time invalidates it.
        self.kc.put(self.base,{'notBefore':int(time.time())+5})
        self.assertNotEqual(self.info(tokens['access_token']).status_code,200)
        self.kc.put(self.base,{'notBefore':0})
        self.change_attrs(**{'ns8.mfa.user.'+self.user['id']+'.blocked':'true'})
        self.assertNotEqual(self.refresh(tokens['refresh_token']).status_code,200)
        self.assertNotEqual(self.info(tokens['access_token']).status_code,200)

    def test_stock_prompt_login_and_max_age_force_real_reauthentication(self):
        session,response=self.login(); self.assertEqual(self.tokens(response).status_code,200)
        for params in ({'prompt':'login'},{'max_age':'0'}):
            time.sleep(1)
            _,response=self.authorize(session,**params)
            self.assertNotIn('code=',response.headers.get('Location',''))
            self.assertIn('password',response.text)

    def test_weak_stock_cookie_even_loa2_cannot_complete_or_mint_claim(self):
        # Create a genuine stock session, not a forged browser cookie.
        self.change_attrs(**{'ns8.mfa.mode':'off'})
        self.kc.put(self.base,{'browserFlow':'browser'})
        session,response=self.login(); self.assertEqual(self.tokens(response).status_code,200)
        self.change_attrs(**{'ns8.mfa.mode':'password_totp'})
        self.kc.put(self.base,{'browserFlow':'ns8 password totp v1'})
        _,response=self.authorize(session,acr_values='2')
        self.assertNotIn('code=',response.headers.get('Location',''))
        self.assertIn('password',response.text)

    def test_unsupported_client_changes_deny_code_refresh_and_userinfo(self):
        session,response=self.login();tokens=self.tokens(response).json()
        browser=next(f['id'] for f in self.kc.get(self.base+'/authentication/flows') if f['alias']=='browser')
        for change in ({'directAccessGrantsEnabled':True},{'implicitFlowEnabled':True},
                       {'serviceAccountsEnabled':True,'publicClient':False}, {'authenticationFlowBindingOverrides':{'browser':browser}}):
            _,pending=self.authorize(session)
            current=self.kc.get(self.base+'/clients/'+self.client['id'])
            self.kc.put(self.base+'/clients/'+self.client['id'],current|change)
            self.assertNotEqual(self.tokens(pending).status_code,200)
            self.assertNotEqual(self.refresh(tokens['refresh_token']).status_code,200)
            self.assertNotEqual(self.info(tokens['access_token']).status_code,200)
            self.kc.put(self.base+'/clients/'+self.client['id'],current)

    @unittest.skipUnless(os.environ.get('MFA_SLOW') == '1', 'set MFA_SLOW=1 for real 300-second proof expiry')
    def test_real_proof_age_expiry_stepup_and_dynamic_refresh_userinfo_denial(self):
        policy=install_managed_mfa(self.kc,self.realm,expected_revision=1,max_age=300)
        self.kc.put(self.base,{'accessTokenLifespan':900})
        session,response=self.login();tokens=self.tokens(response).json()
        _,response=self.authorize(session)
        self.assertIn('code=',response.headers.get('Location',''))
        time.sleep(301)
        refresh=self.refresh(tokens['refresh_token']);info=self.info(tokens['access_token'])
        self.assertEqual(refresh.status_code,403)
        self.assertEqual(info.status_code,403)
        _,response=self.authorize(session)
        self.assertNotIn('code=',response.headers.get('Location',''))
        self.assertIn('password',response.text)

    def test_offline_session_refresh_is_proven_and_cutover_revokes_it(self):
        policy=install_managed_mfa(self.kc,self.realm,expected_revision=1)
        session,response=self.authorize(scope='openid offline_access')
        response=self.submit(session,response,username='alice',password=self.password)
        response=self.submit(session,response,otp=otp())
        result=self.tokens(response)
        self.assertEqual(result.status_code,200)
        tokens=result.json()
        offline=self.kc.get(self.base+'/users/'+self.user['id']+'/offline-sessions/'+self.client['id'])
        self.assertTrue(offline,'positive offline-session control missing')
        self.assertEqual(self.refresh(tokens['refresh_token']).status_code,200)
        mfa=production_mfa()
        result=mfa.alter_policy(self.kc,self.realm,'off',policy['revision'],True)
        self.assertEqual(result['mode'],'off');self.assertFalse(result['operational'])
        self.assertEqual(self.kc.get(self.base+'/users/'+self.user['id']+'/offline-sessions/'+self.client['id']),[])
        self.assertNotEqual(self.refresh(tokens['refresh_token']).status_code,200)
        self.assertEqual(self.kc.get(self.base)['browserFlow'],'browser')
        self.assertTrue(any(c['type']=='otp' for c in self.kc.get(self.base+'/users/'+self.user['id']+'/credentials')))

    def test_restore_rotation_revokes_sessions_and_reconcile_keeps_epoch(self):
        mfa=production_mfa()
        # Full production installer, then a proven session before restore.
        policy=install_managed_mfa(self.kc,self.realm,expected_revision=1)
        session,response=self.login();tokens=self.tokens(response).json()
        mfa.reconcile(self.kc,self.realm)
        self.assertEqual(mfa.get_policy(self.kc,self.realm)['epoch'],policy['epoch'])
        # Execute the EXACT production restore closure against PostgreSQL, then
        # restart the optimized server to discard cached realm state, as restore.
        text=(ROOT/'imageroot/actions/restore-module/40restore_database').read_text()
        import re
        sql=re.search(r'--command="(UPDATE realm SET enabled=false[^"\n]+)"',text).group(1)
        h.cmd('podman','exec','-i',self.db,'psql','-U','postgres','-d','keycloak','-v','ON_ERROR_STOP=1',input=sql)
        h.cmd('podman','restart',self.server)
        h.wait_http(self.url+'/realms/master/.well-known/openid-configuration',[self.server,self.db])
        self.kc.token=None
        self.assertFalse(self.kc.get(self.base)['enabled'])
        self.assertNotEqual(self.info(tokens['access_token']).status_code,200)
        mfa.restore_epoch(self.kc,self.realm)
        result=mfa.get_policy(self.kc,self.realm)
        self.assertTrue(result['operational'],result)
        self.assertNotEqual(result['epoch'],policy['epoch'])
        self.assertNotEqual(self.refresh(tokens['refresh_token']).status_code,200)
        self.assertNotEqual(self.info(tokens['access_token']).status_code,200)

    def test_owner_policy_installs_real_flow_and_dynamic_gates(self):
        import sys
        sys.path.insert(0, str(ROOT/'imageroot/pypkg'))
        import types
        sys.modules.setdefault('agent', types.ModuleType('agent'))
        if not hasattr(sys.modules['kcadmin'], 'managed_realms'):
            spec = importlib.util.spec_from_file_location('kcadmin', ROOT/'imageroot/pypkg/kcadmin.py')
            spec.loader.exec_module(sys.modules['kcadmin'])
        import idpmfa
        self.kc.put(self.base, {'attributes':{}, 'browserFlow':'browser'})
        result=idpmfa.alter_policy(self.kc,self.realm,'password_totp',0,True,task_user='owner')
        self.assertTrue(result['operational'],result)
        self.assertEqual(result['revision'],1)
        _,response=self.login()
        tokens=self.tokens(response)
        self.assertEqual(tokens.status_code,200)
        payload=json.loads(base64.urlsafe_b64decode(tokens.json()['access_token'].split('.')[1]+'=='))
        self.assertEqual(payload.get('ns8_mfa'),'password_totp:'+result['epoch'])

    def test_password_totp_issues_scalar_achieved_claim_and_reuses_strong_session(self):
        session,response=self.login()
        tokens=self.tokens(response)
        self.assertEqual(tokens.status_code,200,tokens.text[:150])
        access=tokens.json()['access_token']; payload=json.loads(base64.urlsafe_b64decode(access.split('.')[1]+'=='))
        self.assertEqual(payload.get('ns8_mfa'),'password_totp:test-epoch','real factors must mint achieved proof, not a static mapper')
        _,response=self.authorize(session)
        self.assertIn('code=',response.headers.get('Location',''),'strong-session SSO must avoid another form')
        info=requests.get(self.url+'/realms/'+self.realm+'/protocol/openid-connect/userinfo',headers={'Authorization':'Bearer '+access},timeout=20)
        self.assertEqual(info.status_code,200)
        self.assertEqual(info.json().get('ns8_mfa'),'password_totp:test-epoch')


if __name__ == '__main__': unittest.main(verbosity=2)
