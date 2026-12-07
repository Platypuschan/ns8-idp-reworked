#!/usr/bin/env python3
"""Disposable native Keycloak + genuine TLS bridge; no production URL bypasses.
Run with IMAGE=localhost/ns8-app-devices:20261206 python run_native.py.
Only synthetic fixture users/secrets. No requests to user deployments.
"""
import base64, contextlib, datetime, hashlib, hmac, http.server, json, os, pathlib, shutil, socket, ssl, subprocess, tempfile, threading, time
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[2]
IMAGE = os.environ.get("IMAGE", "quay.io/keycloak/keycloak:26.8.2-0")
with socket.socket() as _port_socket:
    _port_socket.bind(('127.0.0.1', 0))
    PORT = _port_socket.getsockname()[1]
BASE = f"http://127.0.0.1:{PORT}"
REALM = "devices-lab"
ISSUER = BASE + "/realms/" + REALM
ENDPOINT = ISSUER + "/ns8-app-devices"
SECRET = "synthetic-client-secret"
DEVICE = {"id":"device-one", "name":"<img src=x onerror=alert(1)>", "type":14, "createdAt":"2026-01-01T00:00:00Z", "lastActiveAt":"2026-12-01T12:00:00Z", "status":"registered", "secret":"MUST-NOT-LEAK"}
STATE = {"requests":[], "devices":[DEVICE.copy()], "mode":"normal"}

class Bridge(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        STATE['requests'].append((dict(self.headers),data))
        assert self.path == '/identity/ns8/devices'
        assert self.headers.get('X-NS8-Devices') == hmac.new(SECRET.encode(),b'ns8-app-devices-v1',hashlib.sha256).hexdigest()
        assert 'Authorization' not in self.headers and 'Cookie' not in self.headers
        assert data['issuer'] == ISSUER and data['subject'] == '00000000-0000-4000-8000-000000000001'
        assert set(data) <= {'issuer','subject','operation','device_id'}
        mode = STATE['mode']
        if mode == 'slow': time.sleep(4)
        status = 200
        if mode == 'redirect':
            self.send_response(307); self.send_header('Location','https://device.example.test/steal'); self.end_headers(); return
        if mode in ('large','large-no-length'): result = {'devices':[{'name':'x'*300000}]}
        elif data['operation'] == 'list': result = {'devices':STATE['devices'], 'private':'MUST-NOT-LEAK'}
        elif data.get('device_id') != 'device-one' or not STATE['devices']:
            status=404; result={'error':'MUST-NOT-LEAK'}
        else:
            STATE['devices']=[]; result={'revoked':True, 'device_id':'device-one','private':'MUST-NOT-LEAK'}
        body=b'{' if mode=='malformed' else json.dumps(result).encode()
        self.send_response(status); self.send_header('Content-Type','application/json')
        if mode!='large-no-length': self.send_header('Content-Length',str(len(body)+(100 if mode=='incomplete' else 0)))
        self.end_headers()
        if mode=='body-slow': time.sleep(4)
        with contextlib.suppress(BrokenPipeError, ssl.SSLError): self.wfile.write(body)

def run(*args, **kw):
    return subprocess.run(args,check=True,text=True,capture_output=True,**kw).stdout

def main():
    name='ns8-devices-native-'+str(os.getpid())
    with tempfile.TemporaryDirectory(prefix='native-devices-',dir=tempfile.gettempdir()) as d:
        d=pathlib.Path(d)
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'device.example.test')])
        now=datetime.datetime.now(datetime.timezone.utc)
        cert=x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('device.example.test')]),False).sign(key,hashes.SHA256())
        (d/'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (d/'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        # A private network relay exposes 443 without privileged host binds.
        server=http.server.ThreadingHTTPServer(('0.0.0.0',0),Bridge)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tls.load_cert_chain(d/'cert.pem',d/'key.pem'); server.socket=tls.wrap_socket(server.socket,server_side=True)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        realm={'realm':REALM,'enabled':True,'accountTheme':'ns8','sslRequired':'none','internationalizationEnabled':True,'supportedLocales':['en','de'],'defaultLocale':'en',
            'users':[{'id':'00000000-0000-4000-8000-000000000001','username':'native-user','enabled':True,'clientRoles':{'account':['manage-account','view-profile']},'email':'native@example.test','emailVerified':True,'firstName':'Native','lastName':'User','credentials':[{'type':'password','value':'synthetic-password','temporary':False}]}],
            'clients':[{'clientId':'vault','name':'Vault Lab','enabled':True,'protocol':'openid-connect','publicClient':False,'secret':SECRET,'redirectUris':['https://device.example.test/*'],'attributes':{'ns8.app_devices_url':'https://device.example.test/identity/ns8/devices'}}]}
        (d/'realm.json').write_text(json.dumps(realm)); os.chmod(d,0o755)
        relay = """import socket,threading,select
s=socket.socket();s.bind(('0.0.0.0',443));s.listen()
def pump(a):
 b=socket.create_connection(('host.containers.internal',PORT))
 try:
  while True:
   for source in select.select([a,b],[],[],20)[0]:
    data=source.recv(65536)
    if not data:return
    (b if source is a else a).sendall(data)
 finally:a.close();b.close()
while True:threading.Thread(target=pump,args=(s.accept()[0],),daemon=True).start()
""".replace('PORT',str(server.server_port))
        run('podman','network','create',name)
        try:
            run('podman','run','--detach','--name',name+'-relay','--network',name,'--network-alias','device.example.test','--network-alias','wrong.example.test','docker.io/library/python:3.13-slim','python','-c',relay)
            run('podman','run','--detach','--name',name,'--network',name,'-p',f'127.0.0.1:{PORT}:8080',
                '-v',str(d/'realm.json')+':/opt/keycloak/data/import/realm.json:ro,Z',
                '-v',str(d/'cert.pem')+':/opt/keycloak/conf/truststores/device.pem:ro,Z',
                '-e','KC_BOOTSTRAP_ADMIN_USERNAME=lab-admin','-e','KC_BOOTSTRAP_ADMIN_PASSWORD=synthetic-admin',
                IMAGE,'start-dev','--import-realm','--http-port=8080','--hostname='+BASE)
            for _ in range(120):
                try:
                    if requests.get(ISSUER+'/.well-known/openid-configuration',timeout=1).status_code==200: break
                except requests.RequestException: pass
                time.sleep(1)
            else: raise AssertionError('Keycloak readiness timeout')
            r=requests.get(ENDPOINT,timeout=10)
            assert r.status_code==401, ('missing bearer must be 401',r.status_code,r.text[:200])
            print('PASS unauthenticated API rejected')
            with sync_playwright() as p:
                browser=p.chromium.launch(headless=True)
                page=browser.new_page()
                errors=[]; page.on('pageerror',lambda e: errors.append(str(e)))
                bearers=[]
                page.on('request',lambda r: bearers.append(r.headers.get('authorization')) if r.url==ENDPOINT else None)
                page.on('console', lambda message: print('BROWSER ERROR',message.text) if message.type=='error' else None)
                page.on('response', lambda r: print('HTTP FAILURE',r.status,r.url.split('?')[0]) if r.status>=400 else None)
                page.goto(ISSUER+'/account/')
                page.locator('#username').fill('native-user'); page.locator('#password').fill('synthetic-password'); page.locator('#kc-login').click()
                page.get_by_role('link',name='Application devices',exact=True).click(timeout=30000)
                page.get_by_role('heading',name='Application devices',exact=True).wait_for()
                try: page.get_by_text(DEVICE['name'],exact=True).wait_for(timeout=15000)
                except Exception:
                    print('PAGE',page.locator('body').inner_text()); print('BRIDGE REQUEST COUNT',len(STATE['requests']))
                    print('RELAY',run('podman','logs',name+'-relay'))
                    print('ERRORS',errors)
                    raise
                assert page.locator('img[src=x]').count()==0
                assert bearers and all(x and x.startswith('Bearer ') for x in bearers), 'native API must receive account bearer'
                token=bearers[-1]
                auth={'Authorization':token}
                # Native account cookie, admin token and malformed bearer are not substitutes.
                evidence=pathlib.Path(os.environ.get('ARTIFACT_DIR',str(pathlib.Path(tempfile.gettempdir())/'app-device-native-evidence'))); evidence.mkdir(parents=True,exist_ok=True)
                page.screenshot(path=str(evidence/'native-account-devices-en.png'),full_page=True)
                assert page.request.get(ENDPOINT).status == 401
                assert requests.get(ENDPOINT,headers={'Authorization':'Bearer invalid'},timeout=10).status_code==401
                admin_token=requests.post(BASE+'/realms/master/protocol/openid-connect/token',data={'grant_type':'password','client_id':'admin-cli','username':'lab-admin','password':'synthetic-admin'},timeout=10).json()['access_token']
                ah={'Authorization':'Bearer '+admin_token}
                assert requests.get(ENDPOINT,headers=ah,timeout=10).status_code==401
                admin_base=BASE+'/admin/realms/'+REALM
                def admin_get(path):
                    answer=requests.get(admin_base+path,headers=ah,timeout=10); answer.raise_for_status(); return answer.json()
                def admin_put(path,payload):
                    answer=requests.put(admin_base+path,headers=ah,json=payload,timeout=10); answer.raise_for_status()
                    return admin_get(path)
                clients=admin_get('/clients')
                account_client=next(c for c in clients if c['clientId']=='account')
                vault_client=next(c for c in clients if c['clientId']=='vault')
                user_path='/users/00000000-0000-4000-8000-000000000001'
                # Use real signed tokens with the wrong authorized party/audience.
                for cid,scoped in [('wrong-client',True),('wrong-audience',False)]:
                    config={'clientId':cid,'protocol':'openid-connect','publicClient':True,'enabled':True,'directAccessGrantsEnabled':True,'fullScopeAllowed':scoped,'defaultClientScopes':['roles'] if scoped else []}
                    answer=requests.post(admin_base+'/clients',headers=ah,json=config,timeout=10); answer.raise_for_status()
                    assert any(c['clientId']==cid for c in admin_get('/clients'))
                    bad=requests.post(ISSUER+'/protocol/openid-connect/token',data={'grant_type':'password','client_id':cid,'username':'native-user','password':'synthetic-password'},timeout=10)
                    bad.raise_for_status()
                    claims=json.loads(base64.urlsafe_b64decode(bad.json()['access_token'].split('.')[1]+'=='))
                    audience=claims.get('aud',[]); audience=[audience] if isinstance(audience,str) else audience
                    assert ('account' in audience)==scoped,(cid,audience)
                    assert claims['azp']==cid
                    assert requests.get(ENDPOINT,headers={'Authorization':'Bearer '+bad.json()['access_token']},timeout=10).status_code in (401,403)
                before=len(STATE['requests'])
                disabled=dict(vault_client,enabled=False)
                assert admin_put('/clients/'+vault_client['id'],disabled)['enabled'] is False
                assert requests.get(ENDPOINT,headers=auth,timeout=10).json()=={'applications':[]}
                assert requests.post(ENDPOINT+'/vault/revoke',headers=auth,json={'device_id':'device-one'},timeout=10).status_code==404
                assert len(STATE['requests'])==before
                assert admin_put('/clients/'+vault_client['id'],vault_client)['enabled'] is True
                # Role authorization is checked live, not trusted from a stale UI list/token.
                realm_roles=admin_get(user_path+'/role-mappings/realm')
                account_roles=admin_get(user_path+'/role-mappings/clients/'+account_client['id'])
                for path,roles in [(user_path+'/role-mappings/realm',realm_roles),(user_path+'/role-mappings/clients/'+account_client['id'],account_roles)]:
                    if roles:
                        answer=requests.delete(admin_base+path,headers=ah,json=roles,timeout=10); answer.raise_for_status(); assert admin_get(path)==[]
                assert requests.get(ENDPOINT,headers=auth,timeout=10).status_code==403
                assert requests.post(ENDPOINT+'/vault/revoke',headers=auth,json={'device_id':'device-one'},timeout=10).status_code==403
                for path,roles in [(user_path+'/role-mappings/realm',realm_roles),(user_path+'/role-mappings/clients/'+account_client['id'],account_roles)]:
                    if roles:
                        answer=requests.post(admin_base+path,headers=ah,json=roles,timeout=10); answer.raise_for_status(); assert len(admin_get(path))==len(roles)
                assert admin_put(user_path,{'enabled':False})['enabled'] is False
                assert requests.get(ENDPOINT,headers=auth,timeout=10).status_code==401
                assert admin_put(user_path,{'enabled':True})['enabled'] is True
                print('PASS native bearer-only, wrong issuer/azp/audience, disabled client/user, live manage-account role checks')
                result=requests.get(ENDPOINT,headers=auth,timeout=15)
                assert result.status_code==200,result.text
                assert 'no-store' in result.headers.get('Cache-Control','')
                assert 'MUST-NOT-LEAK' not in result.text
                apps=result.json()['applications']; assert apps[0]['id']=='vault' and apps[0]['available'] is True
                for mode in ['redirect','large','large-no-length','incomplete','malformed','slow','body-slow']:
                    STATE['mode']=mode; start=time.monotonic(); before=len(STATE['requests'])
                    r=requests.get(ENDPOINT,headers=auth,timeout=15)
                    assert r.status_code==200 and r.json()['applications'][0]['available'] is False,(mode,r.text)
                    assert time.monotonic()-start<5,mode
                    if mode=='redirect': assert len(STATE['requests'])==before+1, 'redirect must not forward credential'
                STATE['mode']='normal'
                # Independently validate stored endpoint config, then strict TLS hostname.
                for origin in ['https://127.0.0.1','https://wrong.example.test']:
                    invalid=dict(vault_client,redirectUris=[origin+'/*'],attributes={'ns8.app_devices_url':origin+'/identity/ns8/devices'})
                    assert admin_put('/clients/'+vault_client['id'],invalid)['attributes']['ns8.app_devices_url']==origin+'/identity/ns8/devices'
                    before=len(STATE['requests'])
                    answer=requests.get(ENDPOINT,headers=auth,timeout=10)
                    assert answer.json()['applications'][0]['available'] is False
                    assert requests.post(ENDPOINT+'/vault/revoke',headers=auth,json={'device_id':'device-one'},timeout=10).status_code==503
                    assert len(STATE['requests'])==before,'invalid destination/TLS hostname must get no credential'
                admin_put('/clients/'+vault_client['id'],vault_client)
                # At the real configured limit, a single foreground request has a 10s budget.
                extra=[]
                for index in range(33):
                    config={k:v for k,v in vault_client.items() if k not in ('id','access')}; config['clientId']='slow-'+str(index)
                    answer=requests.post(admin_base+'/clients',headers=ah,json=config,timeout=10); answer.raise_for_status()
                    created=next(c for c in admin_get('/clients') if c['clientId']==config['clientId']); extra.append(created['id'])
                STATE['mode']='slow'; start=time.monotonic(); before=len(STATE['requests'])
                answer=requests.get(ENDPOINT,headers=auth,timeout=15); duration=time.monotonic()-start
                assert answer.status_code==200 and len(answer.json()['applications'])==32
                assert all(not a['available'] for a in answer.json()['applications'])
                assert 9 <= duration < 12,(duration,len(STATE['requests'])-before)
                assert 3 <= len(STATE['requests'])-before <= 4
                STATE['mode']='normal'
                for client_id in extra:
                    answer=requests.delete(admin_base+'/clients/'+client_id,headers=ah,timeout=10); answer.raise_for_status()
                    assert requests.get(admin_base+'/clients/'+client_id,headers=ah,timeout=10).status_code==404
                print('PASS 32-app cap, total 10s budget, 3s whole-body deadlines, bounded declared/undeclared replies, no redirects, strict TLS SAN')
                for payload in [{'device_id':'foreign'},{'device_id':'device-one','subject':'someone-else'}]:
                    r=requests.post(ENDPOINT+'/vault/revoke',headers=auth,json=payload,timeout=10)
                    assert r.status_code in (400,404),r.text
                page.get_by_role('button',name='Revoke',exact=True).click()
                page.get_by_role('button',name='Revoke device',exact=True).click()
                page.get_by_text('No registered devices.',exact=True).wait_for(timeout=15000)
                r=requests.post(ENDPOINT+'/vault/revoke',headers=auth,json={'device_id':'device-one'},timeout=10)
                assert r.status_code==404
                # Stock account views and SSO session remain intact.
                page.get_by_role('link',name='Personal info',exact=True).click()
                page.locator('input[name=firstName]').wait_for()
                assert not errors,errors
                german=browser.new_context(locale='de-DE')
                de_page=german.new_page(); de_page.goto(ISSUER+'/account/?kc_locale=de')
                de_page.locator('#username').fill('native-user'); de_page.locator('#password').fill('synthetic-password'); de_page.locator('#kc-login').click()
                de_page.get_by_role('link',name='Anwendungsgeräte',exact=True).click(timeout=30000)
                de_page.get_by_role('heading',name='Anwendungsgeräte',exact=True).wait_for()
                de_page.get_by_text('Keine registrierten Geräte.',exact=True).wait_for(timeout=15000)
                de_page.screenshot(path=str(evidence/'native-account-devices-de.png'),full_page=True)
                german.close()
                # Short-lived, genuinely signed account-console token, then expiration.
                console_client=next(c for c in admin_get('/clients') if c['clientId']=='account-console')
                console_original=admin_get('/clients/'+console_client['id'])
                console_short=dict(console_original,directAccessGrantsEnabled=True,attributes={**console_original.get('attributes',{}),'access.token.lifespan':'2'})
                assert admin_put('/clients/'+console_client['id'],console_short)['attributes']['access.token.lifespan']=='2'
                short=requests.post(ISSUER+'/protocol/openid-connect/token',data={'grant_type':'password','client_id':'account-console','username':'native-user','password':'synthetic-password'},timeout=10); short.raise_for_status()
                short_headers={'Authorization':'Bearer '+short.json()['access_token']}
                assert requests.get(ENDPOINT,headers=short_headers,timeout=10).status_code==200
                time.sleep(3)
                assert requests.post(ENDPOINT+'/vault/revoke',headers=short_headers,json={'device_id':'device-one'},timeout=10).status_code==401
                # Optional end_sso: strict boolean, device revoked, every SSO session of the user ended.
                fresh=requests.post(ISSUER+'/protocol/openid-connect/token',data={'grant_type':'password','client_id':'account-console','username':'native-user','password':'synthetic-password'},timeout=10); fresh.raise_for_status()
                fresh_headers={'Authorization':'Bearer '+fresh.json()['access_token']}
                STATE['devices']=[DEVICE]
                assert requests.post(ENDPOINT+'/vault/revoke',headers=fresh_headers,json={'device_id':'device-one','end_sso':'yes'},timeout=10).status_code==400
                native_user=admin_get('/users?username=native-user&exact=true')[0]['id']
                assert admin_get('/users/'+native_user+'/sessions')
                r=requests.post(ENDPOINT+'/vault/revoke',headers=fresh_headers,json={'device_id':'device-one','end_sso':True},timeout=10)
                assert r.status_code==200 and r.json()=={'revoked':True,'device_id':'device-one','sso_ended':True},r.text
                assert admin_get('/users/'+native_user+'/sessions')==[]
                print('PASS revoke with end_sso ends every SSO session of the user')
                admin_put('/clients/'+console_client['id'],console_original)
                print('PASS German account view, genuinely expired account bearer rejected')
                print('EVIDENCE',str(evidence))
                browser.close()
            assert any(data['operation']=='revoke' for _,data in STATE['requests'])
            print('PASS native login/context bearer, list, escaped metadata, bounded TLS bridge, revoke, stock account view')
        except Exception:
            if 'page' in locals():
                with contextlib.suppress(Exception):
                    print('FAILURE PAGE', page.url, page.locator('body').inner_text()); print('PAGE ERRORS',errors)
                    page.screenshot(path=str(ROOT/'tests/app-devices/native-failure.png'))
            print('BRIDGE REQUEST COUNT',len(STATE['requests']))
            print('RELAY',run('podman','logs',name+'-relay'))
            print(run('podman','logs',name)[-5000:]); raise
        finally:
            subprocess.run(['podman','rm','-f',name,name+'-relay'],capture_output=True)
            subprocess.run(['podman','network','rm',name],capture_output=True)
            server.shutdown(); server.server_close()

if __name__=='__main__': main()
