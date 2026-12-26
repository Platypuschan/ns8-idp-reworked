"""Guardian native configuration: no Keycloak/NS8 process seams in pure validation."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('idpguardian', ROOT/'imageroot/pypkg/idpguardian.py')

class Guardian(unittest.TestCase):
    def module(self):
        self.assertTrue(Path(spec.origin).exists(), 'native Guardian configuration is missing')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
    def test_strict_opt_in_and_write_only_source_token(self):
        g = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            self.assertFalse(g.status(state)['enabled'])
            good = {'enabled':True, 'endpoint':'http://127.0.0.1:18080/v1/events', 'token':'fixture-source-token', 'trusted_proxy_addresses':['10.0.2.2/32']}
            g.save_config(state, good)
            self.assertEqual((state/'guardian/token').stat().st_mode & 0o777, 0o600)
            self.assertNotIn(good['token'], json.dumps(g.status(state)))
            self.assertNotIn(good['token'], (state/'guardian/config.json').read_text())
            self.assertTrue(g.status(state)['enabled'])
            g.save_config(state, {'enabled':False})
            self.assertFalse(g.status(state)['enabled'])
            self.assertFalse((state/'guardian/token').exists())
    def test_trusted_proxies_default_to_this_nodes_own_addresses(self):
        g = self.module()
        fake = json.dumps([
            {'ifname': 'lo', 'addr_info': [{'local': '127.0.0.1'}, {'local': '::1'}]},
            {'ifname': 'eth0', 'addr_info': [{'local': '202.61.243.42'}, {'local': '2001:db8::5'}, {'local': 'fe80::1'}]},
            {'ifname': 'eth1', 'addr_info': [{'local': '10.5.0.4'}, {'local': '224.0.0.1'}, {'local': 'not-an-ip'}]},
        ])
        class Done:
            stdout = fake
        found = g.local_addresses(lambda *a, **k: Done())
        self.assertEqual(found, ['127.0.0.1/32', '202.61.243.42/32', '2001:db8::5/128', '10.5.0.4/32'])
        base = {'enabled': True, 'endpoint': 'http://127.0.0.1:18080/v1/events', 'token': 'fixture-source-token'}
        clean = g.validate(base, local=lambda: found)
        self.assertEqual(clean['trusted_proxy_addresses'], found)
        explicit = g.validate(dict(base, trusted_proxy_addresses=['10.0.2.2/32']), local=lambda: self.fail('must not look up'))
        self.assertEqual(explicit['trusted_proxy_addresses'], ['10.0.2.2/32'])
        self.assertNotIn('token', clean)
        failing = lambda *a, **k: (_ for _ in ()).throw(OSError('no ip'))
        self.assertEqual(g.local_addresses(failing), ['127.0.0.1/32'])
        schema = json.loads((ROOT / 'imageroot/actions/configure-guardian/validate-input.json').read_text())
        self.assertNotIn('trusted_proxy_addresses', schema['then']['required'])
    def test_reject_remote_host_aliases_extra_keys_and_fake_bool(self):
        g = self.module()
        good = {'enabled':True, 'endpoint':'http://127.0.0.1:18080/v1/events', 'token':'fixture-source-token', 'trusted_proxy_addresses':['10.0.2.2/32']}
        with tempfile.TemporaryDirectory() as tmp:
            for change in ({'enabled':1},{'endpoint':'http://localhost:80/v1/events'},{'endpoint':'http://192.168.1.1/v1/events'},{'endpoint':'http://127.0.0.1/v1/events?x=1'},{'endpoint':'http://127.0.0.1/v1/events#x'},{'endpoint':'http://token@127.0.0.1/v1/events'},{'token':'a b'},{'lapi_key':'secret'},{'trusted_proxy_addresses':[]},{'trusted_proxy_addresses':['0.0.0.0/0']}):
                with self.subTest(change=list(change)):
                    with self.assertRaises(ValueError): g.save_config(Path(tmp),dict(good,**change))
    def test_import_keeps_original_uuid_time_until_real_loopback_ack(self):
        g = self.module()
        import sys, uuid, datetime, http.server, threading
        sys.path.insert(0,str(ROOT/'imageroot/pypkg'))
        from guardian_report_auth import Spool
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);out=state/'outbox';out.mkdir(mode=0o700)
            item={'schema_version':1,'id':str(uuid.uuid4()),'occurred_at':'2026-12-02T01:00:00.123Z','event':'authentication_failed','source_ip':'198.51.100.10'}
            source=out/(item['id']+'.json');source.write_text(json.dumps(item));source.chmod(0o600)
            spool=Spool(state/'spool'/'events.db')
            g.import_outbox(out,spool,owner=__import__('os').getuid())
            self.assertFalse(source.exists());self.assertEqual(spool.pending(),[item])
            seen=[]
            class Receiver(http.server.BaseHTTPRequestHandler):
                def do_POST(self):
                    event=json.loads(self.rfile.read(int(self.headers['Content-Length'])));seen.append(event)
                    body=json.dumps({'id':event['id'],'accepted':True}).encode();self.send_response(202);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
                def log_message(self,*a):pass
            server=http.server.HTTPServer(('127.0.0.1',0),Receiver);thread=threading.Thread(target=server.serve_forever);thread.start()
            try:self.assertEqual(spool.flush('http://127.0.0.1:%s/v1/events'%server.server_port,'fixture-source-token'),1)
            finally:server.shutdown();thread.join();server.server_close()
            self.assertEqual(seen,[item]);self.assertEqual(spool.pending(),[])
    def test_import_rejects_unsafe_files_and_retains_source_on_capacity(self):
        g=self.module()
        import os, sys, uuid
        sys.path.insert(0,str(ROOT/'imageroot/pypkg'))
        from guardian_report_auth import Spool
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);out=state/'outbox';out.mkdir(mode=0o700);spool=Spool(state/'spool'/'events.db',limit=1)
            def write():
                item={'schema_version':1,'id':str(uuid.uuid4()),'occurred_at':'2026-12-02T01:00:00.123Z','event':'authentication_failed','source_ip':'198.51.100.10'}
                p=out/(item['id']+'.json');p.write_text(json.dumps(item));p.chmod(0o600);return p,item
            first,item=write();g.import_outbox(out,spool,owner=os.getuid())
            second,other=write();g.import_outbox(out,spool,owner=os.getuid());self.assertTrue(second.exists());self.assertEqual(spool.pending(),[item])
            second.unlink();bad,event=write();bad.chmod(0o644)
            link=out/(str(uuid.uuid4())+'.json');link.symlink_to(bad)
            self.assertEqual(g.import_outbox(out,spool,owner=os.getuid())['imported'],0)
            self.assertTrue(bad.exists());self.assertTrue(link.is_symlink())
            bad.chmod(0o600);bad.write_text(json.dumps(dict(event,id=item['id'])))
            self.assertEqual(g.import_outbox(out,spool,owner=os.getuid())['imported'],0)
            self.assertTrue(bad.exists())
    def test_status_reports_what_the_sender_knows(self):
        g=self.module()
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)
            self.assertEqual(g.status(state)['state'],'disabled')
            g.save_config(state,{'enabled':True,'endpoint':'http://127.0.0.1:20009/v1/events','token':'t','trusted_proxy_addresses':['127.0.0.1/32']})
            st=g.status(state)
            self.assertEqual((st['state'],st['end_to_end_verified'],st['delivered_total']),('configured_unverified',False,0))
            g.record_delivery(state,{'imported':0,'invalid':0,'sent':0,'quarantined':0,'has_pending':False},now=100.0)
            st=g.status(state)
            self.assertEqual((st['state'],st['end_to_end_verified'],st['last_attempt_at']),('configured_unverified',False,100.0))
            g.record_delivery(state,{'sent':6,'quarantined':0,'has_pending':False},now=200.0)
            st=g.status(state)
            self.assertEqual((st['state'],st['end_to_end_verified'],st['delivered_total'],st['last_delivered_at']),('delivering',True,6,200.0))
            g.record_delivery(state,{'sent':0,'quarantined':0,'has_pending':True},now=300.0)
            self.assertEqual(g.status(state)['state'],'degraded')
            g.record_delivery(state,error='URLError',now=400.0)
            st=g.status(state)
            self.assertEqual((st['state'],st['last_error'],st['delivered_total'],st['last_delivered_at']),('degraded','URLError',6,200.0))
            g.record_delivery(state,{'sent':0,'quarantined':1,'has_pending':False},now=500.0)
            self.assertEqual(g.status(state)['state'],'degraded')
            g.record_delivery(state,{'sent':1,'quarantined':0,'has_pending':False},now=600.0)
            self.assertEqual((g.status(state)['state'],g.status(state)['delivered_total']),('delivering',7))
            # a new configuration has to prove the delivery again
            g.save_config(state,{'enabled':True,'endpoint':'http://127.0.0.1:20009/v1/events','token':'new','trusted_proxy_addresses':['127.0.0.1/32']})
            st=g.status(state)
            self.assertEqual((st['state'],st['end_to_end_verified'],st['delivered_total']),('configured_unverified',False,0))
            g.save_config(state,{'enabled':False})
            self.assertEqual(g.status(state)['state'],'disabled')
    def test_status_ignores_a_damaged_delivery_file(self):
        g=self.module()
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)
            g.save_config(state,{'enabled':True,'endpoint':'http://127.0.0.1:20009/v1/events','token':'t','trusted_proxy_addresses':['127.0.0.1/32']})
            (state/'guardian'/'delivery.json').write_text('{"delivered_total": "many", "last_error": 5')
            self.assertEqual(g.status(state)['state'],'configured_unverified')
            (state/'guardian'/'delivery.json').write_text('{"delivered_total": 3, "pending": 7, "last_delivered_at": true}')
            st=g.status(state)
            self.assertEqual((st['delivered_total'],st['pending'],st['last_delivered_at']),(3,0,None))
    def test_sender_records_every_run(self):
        script=(ROOT/'imageroot/bin/guardian-deliver').read_text()
        self.assertIn("idpguardian.record_delivery('.',outcome)",script)
        self.assertIn("idpguardian.record_delivery('.',error=type(error).__name__)",script)
    def test_packaging_excludes_python_bytecode(self):
        root_ignore=ROOT/'.containerignore'
        self.assertTrue(root_ignore.is_file(),'runtime metadata build context needs bytecode exclusions')
        self.assertIn('**/__pycache__',root_ignore.read_text())
        self.assertIn("--exclude='**/__pycache__'",(ROOT/'build-images.sh').read_text())
    def test_reset_discards_cloned_credentials_and_both_queues(self):
        g=self.module()
        import os
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);(state/'guardian').mkdir(mode=0o700);(state/'guardian-outbox').mkdir(mode=0o700)
            for name in ['token','events.db','events.db-wal','events.db-shm']:(state/'guardian'/name).write_text('foreign-source')
            (state/'guardian-outbox'/'foreign.json').write_text('foreign-event')
            g.reset_storage(state,outbox_owner=os.getuid(),outbox=state/'guardian-outbox')
            self.assertFalse(g.status(state)['enabled']);self.assertFalse((state/'guardian/token').exists())
            self.assertEqual(list((state/'guardian-outbox').iterdir()),[])
            self.assertFalse((state/'guardian/events.db').exists())
    def test_outbox_lives_outside_the_agent_directory(self):
        g=self.module()
        import os
        outbox=g.outbox_directory()
        self.assertEqual(outbox,Path.home()/'.local/share/idp-guardian-outbox')
        self.assertNotIn('.config',outbox.parts,'Core extract-image chowns ~/.config recursively and cannot read a subuid-owned dir')
        service=(ROOT/'imageroot/systemd/user/keycloak.service').read_text()
        self.assertIn('--volume=%h/.local/share/idp-guardian-outbox:/opt/keycloak/guardian-outbox:Z',service)
        self.assertNotIn('--volume=./guardian-outbox',service)
        self.assertIn('outbox_directory()',(ROOT/'imageroot/bin/guardian-deliver').read_text())
        with patch.dict(os.environ,{'GUARDIAN_OUTBOX_DIR':'/x/y'}):
            self.assertEqual(g.outbox_directory(),Path('/x/y'))
    def test_unconfigured_has_no_keycloak_side_effects(self):
        g=self.module()
        from unittest.mock import Mock
        kc=Mock()
        with tempfile.TemporaryDirectory() as tmp:g.reconcile_configured(kc,'example.test',Path(tmp))
        kc.get.assert_not_called();kc.put.assert_not_called()
    def test_native_contracts_and_read_only_grants(self):
        import jsonschema
        g=self.module()
        for action in ['configure-guardian','get-guardian-status']:
            directory=ROOT/'imageroot/actions'/action
            self.assertTrue((directory/'20execute').is_file(), 'native action missing: '+action)
            schema=json.loads((directory/'validate-input.json').read_text())
            if action=='get-guardian-status':
                jsonschema.validate(None,schema)
                with self.assertRaises(jsonschema.ValidationError):jsonschema.validate({},schema)
            else:
                jsonschema.validate({'enabled':False},schema)
                with self.assertRaises(jsonschema.ValidationError):jsonschema.validate({'enabled':False,'token':'x'},schema)
            output=json.loads((directory/'validate-output.json').read_text())
            jsonschema.validate(g.status(Path('/nonexistent/guardian-fixture')),output)
        for path in ['actions/create-module/30grants','update-module.d/20grants']:
            content=(ROOT/'imageroot'/path).read_text()
            self.assertIn('get-guardian-status',content)
            self.assertNotIn('configure-guardian',content)
        service=(ROOT/'imageroot/systemd/user/keycloak.service').read_text()
        self.assertIn('guardian-prepare',service);self.assertIn('guardian-outbox:/opt/keycloak/guardian-outbox:Z',service)
        self.assertNotIn('--network=host',service)
        self.assertTrue((ROOT/'imageroot/systemd/user/guardian-deliver.timer').exists())
        self.assertIn('guardian-reset',(ROOT/'imageroot/actions/restore-module/07guardian').read_text())
        registry=ROOT/'keycloak-providers/ns8-authenticators/src/main/resources/META-INF/services/org.keycloak.events.EventListenerProviderFactory'
        self.assertIn('GuardianFactory',registry.read_text())
    def test_reconcile_preserves_existing_listeners_and_other_settings(self):
        g = self.module()
        class KC:
            def __init__(self):self.body={'eventsListeners':['jboss-logging','custom'], 'eventsEnabled':True, 'eventsExpiration':3600};self.writes=[]
            def get(self,path):return self.body.copy()
            def put(self,path,data):self.body.update(data);self.writes.append((path,data))
        kc=KC();g.reconcile(kc,'example.test',True)
        self.assertEqual(kc.body['eventsListeners'],['jboss-logging','custom','ns8-guardian'])
        g.reconcile(kc,'example.test',True);self.assertEqual(len(kc.writes),1)
        g.reconcile(kc,'example.test',False)
        self.assertEqual(kc.body['eventsListeners'],['jboss-logging','custom'])
        self.assertEqual(kc.body['eventsExpiration'],3600)

if __name__ == '__main__':unittest.main()
