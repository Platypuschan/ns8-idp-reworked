#!/usr/bin/env python3
"""Disposable exact-runtime Guardian acceptance, hostloopback only, no NS8 node.

Uses a real optimized KC26.8.4 + PostgreSQL18.6, stock browser flow, and private
rootless UID-mapped mount. Does not publish artifacts or modify user services.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import urlencode
import requests
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('idp_guardian_protocol_helpers',ROOT/'tests/client-access/run.py')
helpers=importlib.util.module_from_spec(spec);spec.loader.exec_module(helpers)
sys.path.insert(0,str(ROOT/'imageroot/pypkg'))
import idpguardian
from guardian_report_auth import Spool
IMAGE=os.environ.get('IDP_RUNTIME_IMAGE','localhost/codex-idp-guardian:20261202')


def command(*args,check=True,env=None):
    p=subprocess.run(args,capture_output=True,text=True,env=env)
    if check and p.returncode:raise RuntimeError('fixture command failed: '+args[0])
    return p


class GuardianProtocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suffix=secrets.token_hex(5)
        cls.pod='idp-guardian-pod-'+cls.suffix
        cls.db='idp-guardian-db-'+cls.suffix
        cls.kcname='idp-guardian-kc-'+cls.suffix
        cls.names=[cls.kcname,cls.db]
        cls.addClassCleanup(cls.cleanup)
        cls.state=Path(tempfile.mkdtemp(prefix='idp-guardian-'))
        cls.password='Aa1!'+secrets.token_urlsafe(24)
        cls.port=helpers.port();cls.url='http://127.0.0.1:'+str(cls.port)
        idpguardian.prepare(cls.state,outbox=cls.state/'guardian-outbox')
        command('podman','pod','create','--name',cls.pod,'--network=pasta','-p',f'127.0.0.1:{cls.port}:8080')
        env=dict(os.environ,POSTGRES_PASSWORD=cls.password)
        command('podman','run','-d','--name',cls.db,'--pod',cls.pod,'--env','POSTGRES_PASSWORD','--env','POSTGRES_DB=keycloak','docker.io/library/postgres:18.6-trixie',env=env)
        cls.start('192.0.2.1/32')
        cls.kc=helpers.Admin(cls.url,cls.password)
        cls.kc.post('',{'realm':'guardian.test','enabled':True,'sslRequired':'none','eventsListeners':['jboss-logging','ns8-guardian']})
        cls.kc.post('/guardian.test/clients',{'clientId':'fixture','publicClient':True,'standardFlowEnabled':True,'directAccessGrantsEnabled':True,'redirectUris':['http://127.0.0.1:9/callback']})
        cls.kc.post('/guardian.test/users',{'username':'fixture-user','firstName':'Fixture','lastName':'User','email':'fixture@example.test','emailVerified':True,'enabled':True,'credentials':[{'type':'password','value':cls.password,'temporary':False}]})
        cls.user=cls.kc.get('/guardian.test/users',params={'username':'fixture-user'})[0]
        # Observe the real pasta hop, rather than inventing KC_PROXY=edge or a gateway IP.
        cls.login('unknown-fixture',cls.password,source='198.51.100.61')
        logs=command('podman','logs',cls.kcname)
        addresses=re.findall(r'ipAddress="([^"]+)"',logs.stdout+logs.stderr)
        if not addresses:raise RuntimeError('actual proxy hop unavailable')
        cls.hop=addresses[-1]
        import ipaddress
        hop=ipaddress.ip_address(cls.hop)
        if cls.hop=='198.51.100.61':raise AssertionError('untrusted XFF was accepted')
        command('podman','rm','-f',cls.kcname)
        cls.start(cls.hop+('/32' if hop.version==4 else '/128'))
        cls.kc=helpers.Admin(cls.url,cls.password)

    @classmethod
    def start(cls,trust):
        env=dict(os.environ,KC_BOOTSTRAP_ADMIN_USERNAME='admin',KC_BOOTSTRAP_ADMIN_PASSWORD=cls.password,KC_DB_USERNAME='postgres',KC_DB_PASSWORD=cls.password)
        args=['podman','run','-d','--name',cls.kcname,'--pod',cls.pod,'--volume',str(cls.state/'guardian-outbox')+':/opt/keycloak/guardian-outbox:Z']
        for name in ['KC_BOOTSTRAP_ADMIN_USERNAME','KC_BOOTSTRAP_ADMIN_PASSWORD','KC_DB_USERNAME','KC_DB_PASSWORD']:args+=['--env',name]
        args += ['--env','KC_DB_URL=jdbc:postgresql://127.0.0.1/keycloak','--env','KC_HTTP_ENABLED=true','--env','KC_PROXY_HEADERS=xforwarded','--env','KC_PROXY_TRUSTED_ADDRESSES='+trust,IMAGE,'start','--optimized','--hostname='+cls.url]
        command(*args,env=env)
        end=time.monotonic()+180
        while time.monotonic()<end:
            try:
                if requests.get(cls.url+'/realms/master/.well-known/openid-configuration',timeout=2).status_code==200:return
            except requests.RequestException:pass
            time.sleep(1)
        raise TimeoutError('Keycloak readiness')

    @classmethod
    def enabled(cls,value):
        script="from pathlib import Path;p=Path(__import__('sys').argv[1])/'enabled';p.write_text('') if __import__('sys').argv[2]=='1' else p.unlink(missing_ok=True);p.chmod(0o600) if p.exists() else None;__import__('os').chown(p,1000,1000) if p.exists() else None"
        command('podman','unshare','python3','-c',script,str(cls.state/'guardian-outbox'),'1' if value else '0')

    @classmethod
    def files(cls):
        script="from pathlib import Path;import json,sys;print(json.dumps([json.loads(p.read_text()) for p in Path(sys.argv[1]).glob('*.json')]))"
        return json.loads(command('podman','unshare','python3','-c',script,str(cls.state/'guardian-outbox')).stdout)

    @classmethod
    def login(cls,username,password,source='198.51.100.61'):
        session=requests.Session();session.trust_env=False
        session.headers['X-Forwarded-For']=source
        url=cls.url+'/realms/guardian.test/protocol/openid-connect/auth?'+urlencode({'client_id':'fixture','response_type':'code','redirect_uri':'http://127.0.0.1:9/callback','scope':'openid'})
        page=session.get(url,timeout=20)
        for c in session.cookies:c.secure=False # loopback fixture only
        form=helpers.Form(page.text)
        if not form.action:raise AssertionError('password form missing')
        return session,session.post(form.action,data={'username':username,'password':password},allow_redirects=False,timeout=20)

    @classmethod
    def cleanup(cls):
        absent=True
        for name in cls.names:
            command('podman','rm','-f','--volumes',name,check=False)
            absent=command('podman','container','exists',name,check=False).returncode==1 and absent
        command('podman','pod','rm','-f',cls.pod,check=False)
        absent=command('podman','pod','exists',cls.pod,check=False).returncode==1 and absent
        if not absent:raise RuntimeError('owned fixture resources remain')
        if hasattr(cls,'state'):
            command('podman','unshare','python3','-c','import shutil,sys;shutil.rmtree(sys.argv[1])',str(cls.state))

    def test_01_default_off(self):
        self.enabled(False);before=self.files();self.login('fixture-user','wrong-password')
        self.assertEqual(self.files(),before)

    def test_02_wrong_password_and_unknown_user(self):
        self.enabled(True);before=len(self.files())
        for user in ['fixture-user','unknown-fixture']:
            _,response=self.login(user,'wrong-password')
            self.assertEqual(response.status_code,200)
        events=self.files();self.assertEqual(len(events)-before,2)
        for event in events:
            self.assertEqual(set(event),{'schema_version','id','occurred_at','event','source_ip'})
            self.assertEqual(event['source_ip'],'198.51.100.61')
        self.assertEqual(len({event['id'] for event in events}),len(events))

    def test_03_success_refresh_policy_and_otp_challenge_are_not_failures(self):
        self.enabled(True);before=self.files()
        _,response=self.login('fixture-user',self.password)
        self.assertEqual(response.status_code,302);self.assertIn('code=',response.headers['Location'])
        response=requests.post(self.url+'/realms/guardian.test/protocol/openid-connect/token',data={'grant_type':'refresh_token','client_id':'fixture','refresh_token':'invalid'},timeout=20)
        self.assertGreaterEqual(response.status_code,400)
        self.kc.put('/guardian.test/users/'+self.user['id'],{'enabled':False})
        try:self.login('fixture-user',self.password)
        finally:self.kc.put('/guardian.test/users/'+self.user['id'],{'enabled':True})
        # Required OTP setup is a challenge/required action, not a bad password.
        self.kc.put('/guardian.test/users/'+self.user['id'],{'requiredActions':['CONFIGURE_TOTP']})
        try:
            _,response=self.login('fixture-user',self.password);self.assertNotIn('code=',response.headers.get('Location',''))
        finally:self.kc.put('/guardian.test/users/'+self.user['id'],{'requiredActions':[]})
        self.assertEqual(self.files(),before)

    def test_04_real_browser_totp_failure_is_reported_but_success_and_direct_grant_are_not(self):
        self.assert_browser_totp_events('fixture-otp')

    def assert_browser_totp_events(self, otp_user):
        self.kc.post('/guardian.test/users',{'username':otp_user,'firstName':'Fixture','lastName':'OTP','email':otp_user+'@example.test','emailVerified':True,'enabled':True,'credentials':[
            {'type':'password','value':self.password,'temporary':False},
            {'type':'otp','secretData':json.dumps({'value':'JBSWY3DPEHPK3PXP'}),'credentialData':json.dumps({'subType':'totp','digits':6,'counter':0,'period':30,'algorithm':'HmacSHA1'})}]})
        user=self.kc.get('/guardian.test/users',params={'username':otp_user})[0]
        credentials=self.kc.get('/guardian.test/users/'+user['id']+'/credentials')
        self.assertIn('otp',[c['type'] for c in credentials])
        self.enabled(True)
        before=self.files()
        session,response=self.login(otp_user,self.password)
        self.assertEqual(response.status_code,200)
        form=helpers.Form(response.text)
        otp_form=next((f for f in form.forms.values() if 'otp' in f['inputs']),None)
        self.assertIsNotNone(otp_form)
        self.assertEqual(self.files(),before) # challenge alone is not a failure
        # KC's configured look-ahead window is authoritative. Exclude every
        # counter that could be accepted during this bounded request, not a
        # fixed six-digit value which could coincidentally be a valid TOTP.
        import hashlib, hmac, struct
        def totp(counter):
            # Keycloak credential secretData stores the raw secret, not the
            # base32-encoded presentation used in authenticator provisioning.
            digest=hmac.new(b'JBSWY3DPEHPK3PXP',struct.pack('>Q',counter),hashlib.sha1).digest()
            offset=digest[-1]&15
            return f'{(struct.unpack(">I",digest[offset:offset+4])[0]&0x7fffffff)%1000000:06d}'
        window=int(self.kc.get('/guardian.test').get('otpPolicyLookAheadWindow',1))
        counter=int(time.time())//30
        excluded={totp(c) for c in range(counter-window-2,counter+window+3)}
        invalid=next(f'{n:06d}' for n in range(1000000) if f'{n:06d}' not in excluded)
        before_logs=command('podman','logs',self.kcname)
        previous_lines=set((before_logs.stdout+before_logs.stderr).splitlines())
        response=session.post(otp_form['action'],data={'otp':invalid},allow_redirects=False,timeout=20)
        self.assertEqual(response.status_code,200)
        logs=command('podman','logs',self.kcname)
        new_lines='\n'.join(line for line in (logs.stdout+logs.stderr).splitlines() if line not in previous_lines)
        self.assertRegex(new_lines,r'type="LOGIN_ERROR"[^\n]*error="invalid_user_credentials"')
        after=self.files()
        self.assertEqual(len(after),len(before)+1)
        added=[event for event in after if event['id'] not in {e['id'] for e in before}]
        self.assertEqual(len(added),1)
        self.assertEqual(added[0]['source_ip'],'198.51.100.61')
        # A fresh browser with the actual current TOTP must reach the code
        # redirect without adding an event (positive authentication control).
        session,response=self.login(otp_user,self.password)
        form=helpers.Form(response.text)
        otp_form=next(f for f in form.forms.values() if 'otp' in f['inputs'])
        response=session.post(otp_form['action'],data={'otp':totp(int(time.time())//30)},allow_redirects=False,timeout=20)
        self.assertEqual(response.status_code,302)
        self.assertIn('code=',response.headers['Location'])
        self.assertEqual(self.files(),after)
        response=requests.post(self.url+'/realms/guardian.test/protocol/openid-connect/token',data={'grant_type':'password','client_id':'fixture','username':otp_user,'password':self.password,'totp':invalid},headers={'X-Forwarded-For':'198.51.100.61'},timeout=20)
        self.assertEqual(response.status_code,400);self.assertEqual(self.files(),after)

    def test_05_token_endpoint_errors_are_not_password_events(self):
        before=self.files()
        response=requests.post(self.url+'/realms/guardian.test/protocol/openid-connect/token',data={'grant_type':'password','client_id':'fixture','username':'fixture-user','password':'wrong-password'},headers={'X-Forwarded-For':'198.51.100.61'},timeout=20)
        self.assertEqual(response.status_code,400)
        self.assertEqual(response.json().get('error'),'invalid_grant')
        self.assertEqual(self.files(),before) # direct grants deliberately outside narrow stock-browser coverage

    def test_06_java_files_through_actual_host_worker_and_loopback_ack(self):
        import http.server, threading
        before=self.files();self.assertGreaterEqual(len(before),2)
        seen=[]
        class Receiver(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.server.case.assertEqual(self.headers.get('Authorization'),'Bearer fixture-guardian-source-token')
                event=json.loads(self.rfile.read(int(self.headers['Content-Length'])));seen.append(event)
                body=json.dumps({'id':event['id'],'accepted':True}).encode();self.send_response(202);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            def log_message(self,format,*args):pass
        server=http.server.HTTPServer(('127.0.0.1',0),Receiver);server.case=self
        thread=threading.Thread(target=server.serve_forever);thread.start()
        import ipaddress
        hop=ipaddress.ip_address(self.hop)
        idpguardian.save_config(self.state,{'enabled':True,'endpoint':'http://127.0.0.1:%s/v1/events'%server.server_port,'token':'fixture-guardian-source-token','trusted_proxy_addresses':[self.hop+('/32' if hop.version==4 else '/128')]})
        try:
            env=dict(os.environ,PYTHONPATH=str(ROOT/'imageroot/pypkg'),GUARDIAN_OUTBOX_DIR=str(self.state/'guardian-outbox'))
            p=subprocess.run([sys.executable,str(ROOT/'imageroot/bin/guardian-deliver')],cwd=self.state,capture_output=True,text=True,env=env)
            self.assertEqual(p.returncode,0)
        finally:server.shutdown();thread.join();server.server_close()
        self.assertEqual(sorted(seen,key=lambda e:e['id']),sorted(before,key=lambda e:e['id']))
        self.assertEqual(self.files(),[])

    def deliver_once(self):
        """Run the real host worker against a loopback receiver; return (events seen, exit status)."""
        import http.server, threading
        seen=[]
        class Receiver(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                event=json.loads(self.rfile.read(int(self.headers['Content-Length'])));seen.append(event)
                body=json.dumps({'id':event['id'],'accepted':True}).encode();self.send_response(202);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            def log_message(self,format,*args):pass
        server=http.server.HTTPServer(('127.0.0.1',0),Receiver)
        thread=threading.Thread(target=server.serve_forever);thread.start()
        import ipaddress
        hop=ipaddress.ip_address(self.hop)
        idpguardian.save_config(self.state,{'enabled':True,'endpoint':'http://127.0.0.1:%s/v1/events'%server.server_port,'token':'fixture-guardian-source-token','trusted_proxy_addresses':[self.hop+('/32' if hop.version==4 else '/128')]})
        try:
            env=dict(os.environ,PYTHONPATH=str(ROOT/'imageroot/pypkg'),GUARDIAN_OUTBOX_DIR=str(self.state/'guardian-outbox'))
            p=subprocess.run([sys.executable,str(ROOT/'imageroot/bin/guardian-deliver')],cwd=self.state,capture_output=True,text=True,env=env)
        finally:server.shutdown();thread.join();server.server_close()
        return seen,p.returncode

    def outbox_listing(self,name):
        script="import os,sys,json;d=sys.argv[1];print(json.dumps(sorted((n,os.stat(os.path.join(d,n)).st_mtime_ns) for n in os.listdir(d))))"
        return json.loads(command('podman','unshare','python3','-c',script,str(self.state/name)).stdout)

    def test_07_invalid_files_fill_the_real_producer_budget_then_status_and_recovery_work(self):
        """F3 with the real Java producer and the real host importer."""
        self.assertEqual([n for n,_ in self.outbox_listing('guardian-outbox') if n.endswith('.json')],[])
        fill="import os,sys,uuid;d=sys.argv[1]\nfor i in range(int(sys.argv[2])):\n    p=os.path.join(d,str(uuid.uuid4())+'.json');open(p,'w').write('{');os.chmod(p,0o600);os.chown(p,1000,1000);os.utime(p,(1600000000,1600000000))"
        command('podman','unshare','python3','-c',fill,str(self.state/'guardian-outbox'),str(idpguardian.LIMIT))
        self.enabled(True)
        self.login('fixture-user','wrong-password')                      # a real failure while the budget is used up
        time.sleep(2)
        valid=[n for n,_ in self.outbox_listing('guardian-outbox') if n.endswith('.json')]
        self.assertEqual(len(valid),idpguardian.LIMIT,'the Java producer must have dropped the event (capacity reached)')
        seen,rc=self.deliver_once()
        self.assertEqual((rc,seen),(0,[]))
        status=idpguardian.status(self.state)
        self.assertEqual(status['state'],'degraded')
        self.assertIn('producer_outbox_full',status['degraded_reasons']);self.assertIn('invalid_outbox_files',status['degraded_reasons'])
        self.assertEqual((status['outbox_files'],status['outbox_invalid']),(idpguardian.LIMIT,idpguardian.LIMIT))
        # Operator recovery: moves, never deletes or redates
        env=dict(os.environ,PYTHONPATH=str(ROOT/'imageroot/pypkg'),GUARDIAN_OUTBOX_DIR=str(self.state/'guardian-outbox'))
        p=subprocess.run([sys.executable,str(ROOT/'imageroot/bin/guardian-outbox-recover')],cwd=self.state,capture_output=True,text=True,env=env)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(json.loads(p.stdout)['moved'],idpguardian.LIMIT)
        self.assertEqual(idpguardian.delivery(self.state)['outbox_moved_total'],idpguardian.LIMIT)
        quarantined=self.outbox_listing('guardian-outbox-invalid')
        self.assertEqual(len(quarantined),idpguardian.LIMIT)
        self.assertEqual({m for _,m in quarantined},{1600000000*10**9},'modification times unchanged')
        self.assertEqual([n for n,_ in self.outbox_listing('guardian-outbox') if n.endswith('.json')],[])
        # The same real producer accepts events again and the importer delivers them
        self.login('fixture-user','wrong-password')
        before=len(self.files());self.assertEqual(before,1)
        seen,rc=self.deliver_once()
        self.assertEqual((rc,len(seen)),(0,1))
        status=idpguardian.status(self.state)
        self.assertEqual((status['state'],status['degraded_reasons'],status['outbox_files'],status['outbox_moved_total']),('delivering',[],0,0))   # a new sender configuration starts the counters again
        self.assertEqual(self.files(),[])

if __name__=='__main__':
    # Secret-bearing library assertion details are intentionally not printed.
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(GuardianProtocol)
    result=unittest.TestResult();suite.run(result)
    print(json.dumps({'run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skips':len(result.skipped)}))
    for test,trace in result.failures+result.errors:
        lines=re.findall(r'File "[^"]*tests/guardian/run.py", line (\d+)',trace)
        print(str(test)+': fixture lines '+','.join(lines))
    sys.exit(not result.wasSuccessful())
