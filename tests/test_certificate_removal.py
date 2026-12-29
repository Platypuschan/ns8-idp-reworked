"""The removed device-certificate sign-in must leave nothing behind on upgraded instances."""
import copy
import importlib.util
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / 'imageroot'
sys.path.append(str(IMAGE / 'pypkg'))


class Agent(types.ModuleType):
    SD_WARNING = '<4>'

    def __init__(self):
        super().__init__('agent')
        self.routes = {}
        self.written = []
        self.fail = set()
        self.knows_option = True

    def get_route(self, instance):
        return copy.deepcopy(self.routes.get(instance, {}))

    def set_route(self, data, error_passthrough=True):
        self.written.append(copy.deepcopy(data))
        if data['instance'] in self.fail:
            return {'exit_code': 2, 'error': 'boom'}
        # Like set-route/20writeconfig: the request is merged over the stored route,
        # top-level keys replace, absent keys keep their stored value.
        merged = self.routes.get(data['instance'], {})
        merged.update({k: v for k, v in data.items() if not k.startswith('lets_encrypt_')})
        if merged.get('client_certificates') is False and not self.knows_option:
            raise AssertionError('proxy without the option must not receive it')
        if not self.knows_option:
            merged.pop('client_certificates', None)
        self.routes[data['instance']] = merged
        return {'exit_code': 0}


class Kc:
    def __init__(self, certificates=True, ours=True):
        self.deleted = []
        self.puts = []
        self.realm = {'id': 'rid', 'attributes': {'ns8.mfa.mode': 'off'},
                      'browserFlow': 'browser'}
        self.flows = []
        self.mapper = {'id': 'm1', 'name': 'ns8-account-state'}
        self.mappers = [self.mapper, {'id': 'm2', 'name': 'ns8-group-mapper'}]
        if certificates:
            self.realm['attributes'].update({'ns8.x509.enabled': 'true', 'ns8.x509.proxy_secret': 'a' * 64,
                                             'ns8.x509.device.' + 'b' * 64: '{"user_id": "u"}'})
            self.flows = [{'id': 'f1', 'alias': 'ns8 certificate browser'}, {'id': 'f2', 'alias': 'browser'}]
            if ours:
                self.realm['browserFlow'] = 'ns8 certificate browser'

    def get(self, path, params=None):
        if path == '/ad.test':
            return copy.deepcopy(self.realm)
        if path.endswith('/authentication/flows'):
            return copy.deepcopy(self.flows)
        if path.endswith('/components') and params['type'].endswith('UserStorageProvider'):
            return [{'id': 'ldap1', 'name': 'ns8-ldap'}]
        if path.endswith('/components'):
            return copy.deepcopy(self.mappers)
        raise AssertionError(path)

    def put(self, path, body):
        self.puts.append(copy.deepcopy(body))
        self.realm.update(body)

    def delete(self, path):
        self.deleted.append(path)
        key = path.rsplit('/', 1)[1]
        self.flows = [f for f in self.flows if f['id'] != key]
        self.mappers = [m for m in self.mappers if m['id'] != key]


def load(agent):
    spec = importlib.util.spec_from_file_location('idpcertremoval', IMAGE / 'pypkg/idpcertremoval.py')
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {'agent': agent}):
        spec.loader.exec_module(module)
    return module


class RealmTests(unittest.TestCase):
    def test_removes_flow_binding_attributes_and_mapper(self):
        kc = Kc()
        removal = load(Agent())
        self.assertTrue(removal.remove_realm_settings(kc, 'ad.test', 'ns8-ldap'))
        self.assertEqual(kc.realm['browserFlow'], 'browser')
        self.assertEqual(kc.realm['attributes'], {'ns8.mfa.mode': 'off'})
        self.assertEqual(kc.flows, [{'id': 'f2', 'alias': 'browser'}])
        self.assertEqual([m['name'] for m in kc.mappers], ['ns8-group-mapper'])
        # the flow is unbound before it is deleted
        self.assertEqual(kc.puts[0], {'browserFlow': 'browser'})

    def test_second_run_changes_nothing(self):
        kc = Kc()
        removal = load(Agent())
        removal.remove_realm_settings(kc, 'ad.test', 'ns8-ldap')
        before = (len(kc.puts), len(kc.deleted))
        self.assertFalse(removal.remove_realm_settings(kc, 'ad.test', 'ns8-ldap'))
        self.assertEqual((len(kc.puts), len(kc.deleted)), before)

    def test_admin_chosen_browser_flow_stays_bound(self):
        kc = Kc(ours=False)
        kc.realm['browserFlow'] = 'custom'
        load(Agent()).remove_realm_settings(kc, 'ad.test', 'ns8-ldap')
        self.assertEqual(kc.realm['browserFlow'], 'custom')

    def test_clean_realm_is_not_written(self):
        kc = Kc(certificates=False)
        kc.mappers = [kc.mappers[1]]
        self.assertFalse(load(Agent()).remove_realm_settings(kc, 'ad.test', 'ns8-ldap'))
        self.assertEqual((kc.puts, kc.deleted), ([], []))


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.agent = Agent()
        for suffix, extra in (('', {}), ('-admin', {'path': '/admin', 'ip_allowlist': ['127.0.0.1/32']})):
            self.agent.routes['idp1' + suffix] = {
                'instance': 'idp1' + suffix, 'host': 'sso.test', 'url': 'http://127.0.0.1:1', 'http2https': True,
                'lets_encrypt': True, 'client_certificates': True, **extra,
                'headers': {'request': {'X-Forwarded-Tls-Client-Cert': '', 'X-Forwarded-Tls-Client-Cert-Info': '',
                                        'X-NS8-X509-Proxy': 'a' * 64, 'X-Keep': 'yes'}}}
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, self.cwd)
        Path('x509-proxy-secret').write_text('a' * 64)
        self.env = patch.dict(os.environ, {'MODULE_ID': 'idp1', 'IDP_HOSTNAME': 'sso.test', 'TCP_PORT': '1', 'IDP_LETS_ENCRYPT': '1'})
        self.env.start()
        self.addCleanup(self.env.stop)

    def disagreeing_routes_are_unreadable(self):
        """Seen on a real node: while the routers of one hostname name different TLS options,
        get-route returns nothing for them."""
        read = self.agent.get_route

        def get_route(instance):
            options = {bool(r.get('client_certificates')) for r in self.agent.routes.values()}
            return {} if len(options) > 1 else read(instance)
        self.agent.get_route = get_route

    def assert_both_clean(self):
        self.assertEqual(sorted(self.agent.routes), ['idp1', 'idp1-admin'])
        for route in self.agent.routes.values():
            self.assertIs(route['client_certificates'], False)
            self.assertNotIn('X-NS8-X509-Proxy', route['headers'].get('request', {}))
        self.assertEqual(self.agent.routes['idp1-admin']['path'], '/admin')
        self.assertTrue(self.agent.routes['idp1-admin']['ip_allowlist'])

    def test_admin_route_is_cleaned_although_rewriting_the_main_route_hides_it(self):
        self.disagreeing_routes_are_unreadable()
        self.assertTrue(load(self.agent).remove_route_settings())
        self.assert_both_clean()
        self.assertEqual(self.agent.routes['idp1-admin']['headers'], {'request': {'X-Keep': 'yes'}})

    def test_already_disagreeing_routes_are_both_rebuilt(self):
        self.agent.routes['idp1'].update(client_certificates=False, headers={})
        self.disagreeing_routes_are_unreadable()
        self.assertTrue(load(self.agent).remove_route_settings())
        self.assert_both_clean()

    def test_routes_lose_option_and_headers_but_keep_the_rest(self):
        self.assertTrue(load(self.agent).remove_route_settings())
        self.assertEqual([w['instance'] for w in self.agent.written], ['idp1', 'idp1-admin'])
        for route in self.agent.routes.values():
            self.assertIs(route['client_certificates'], False)
            self.assertEqual(route['headers'], {'request': {'X-Keep': 'yes'}})
            self.assertEqual(route['host'], 'sso.test')
            self.assertIs(route['lets_encrypt'], True)
        self.assertEqual(self.agent.routes['idp1-admin']['path'], '/admin')
        self.assertFalse(Path('x509-proxy-secret').exists())

    def test_option_is_switched_off_explicitly_because_set_route_keeps_stored_values(self):
        load(self.agent).remove_route_settings()
        self.assertTrue(all(w.get('client_certificates') is False for w in self.agent.written))

    def test_proxy_without_the_option_is_never_sent_it(self):
        self.agent.knows_option = False
        for route in self.agent.routes.values():
            del route['client_certificates']
        self.assertTrue(load(self.agent).remove_route_settings())
        self.assertTrue(all('client_certificates' not in w for w in self.agent.written))
        for route in self.agent.routes.values():
            self.assertEqual(route['headers'], {'request': {'X-Keep': 'yes'}})

    def test_headers_alone_mark_a_route_stale_for_a_proxy_without_the_option(self):
        del self.agent.routes['idp1']['client_certificates']
        del self.agent.routes['idp1-admin']['client_certificates']
        load(self.agent).remove_route_settings()
        self.assertEqual(len(self.agent.written), 2)

    def test_empty_headers_are_dropped(self):
        for route in self.agent.routes.values():
            route['headers']['request'] = {'X-NS8-X509-Proxy': 'a' * 64}
        load(self.agent).remove_route_settings()
        self.assertEqual(self.agent.routes['idp1']['headers'], {})

    def test_unreadable_main_route_is_rebuilt_without_certificate_settings(self):
        # get-route returns {} for a router Traefik disabled over conflicting TLS options
        self.agent.routes['idp1'] = {}
        self.assertTrue(load(self.agent).remove_route_settings())
        main = next(w for w in self.agent.written if w['instance'] == 'idp1')
        self.assertEqual((main['host'], main['lets_encrypt'], main['http2https'], main['url']),
                         ('sso.test', True, True, 'http://127.0.0.1:1'))
        self.assertIs(main['client_certificates'], False)
        self.assertEqual(main['headers'], {})

    def test_missing_admin_route_is_not_invented(self):
        os.environ['IDP_RESTRICT_ADMIN_CONSOLE'] = '0'
        del self.agent.routes['idp1-admin']
        load(self.agent).remove_route_settings()
        self.assertEqual([w['instance'] for w in self.agent.written], ['idp1'])

    def test_clean_routes_are_not_rewritten(self):
        removal = load(self.agent)
        removal.remove_route_settings()
        self.agent.written.clear()
        self.assertTrue(removal.remove_route_settings())
        self.assertEqual(self.agent.written, [])

    def test_failed_write_keeps_the_secret_for_the_next_start(self):
        self.agent.fail.add('idp1-admin')
        self.assertFalse(load(self.agent).remove_route_settings())
        self.assertTrue(Path('x509-proxy-secret').exists())
        self.agent.fail.clear()
        self.assertTrue(load(self.agent).remove_route_settings())
        self.assertFalse(Path('x509-proxy-secret').exists())


class WiringTests(unittest.TestCase):
    def test_nothing_of_the_feature_remains_in_the_module(self):
        for path in ('imageroot/pypkg/idp_routes.py', 'imageroot/pypkg/idprealm.py',
                     'imageroot/actions/configure-module/20route', 'imageroot/update-module.d/70admin'):
            text = (ROOT / path).read_text()
            self.assertNotIn('idpcert.', text, path)
            self.assertNotIn('client_certificates', text, path)
            self.assertNotIn('certificate_transport', text, path)
        self.assertFalse((IMAGE / 'actions/get-certificates').exists())
        self.assertFalse((IMAGE / 'actions/alter-certificates').exists())
        self.assertNotIn('X509CERT', (IMAGE / 'etc/keycloak.env').read_text())

    def test_post_start_runs_the_cleanup(self):
        text = (IMAGE / 'bin/keycloak-post-start').read_text()
        self.assertIn('idpcertremoval.remove_realm_settings', text)
        self.assertIn('idpcertremoval.remove_route_settings', text)


if __name__ == '__main__':
    unittest.main()
