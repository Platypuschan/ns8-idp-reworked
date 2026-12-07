"""Application-device endpoint ownership and lifecycle contracts."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class EndpointTests(unittest.TestCase):
    def module(self):
        path = ROOT / 'imageroot/pypkg/idpdevices.py'
        self.assertTrue(path.exists(), 'application-device registration support is missing')
        spec = importlib.util.spec_from_file_location('endpoint_test_idpdevices', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_exact_https_callback_origin_and_fixed_bridge_path(self):
        module = self.module()
        url = 'https://vault.example.test/identity/ns8/devices'
        self.assertEqual(module.validate_endpoint(url,
            ['https://vault.example.test/identity/connect/oidc-signin']), url)
    def test_refuses_arbitrary_hosts_paths_credentials_and_ip_literals(self):
        module = self.module()
        for url in ('http://vault.example.test/identity/ns8/devices',
                    'https://other.example.test/identity/ns8/devices',
                    'https://vault.example.test/admin/users',
                    'https://user:pass@vault.example.test/identity/ns8/devices',
                    'https://vault.example.test:8443/identity/ns8/devices',
                    'https://vault.example.test/identity/ns8/devices?x=1',
                    'https://vault.example.test/identity/ns8/devices#x',
                    ' https://vault.example.test/identity/ns8/devices',
                    'https://vault.example.test/identity/ns8/devices\t',
                    'https://127.0.0.1/identity/ns8/devices',
                    'https://localhost/identity/ns8/devices',
                    'https://[::1]/identity/ns8/devices'):
            redirects = ['https://vault.example.test/identity/connect/oidc-signin',
                         'https://127.0.0.1/callback', 'https://localhost/callback', 'https://[::1]/callback']
            with self.subTest(url=url), self.assertRaises(ValueError):
                module.validate_endpoint(url, redirects)
    def test_endpoint_matches_java_host_policy(self):
        module = self.module()
        for host in ('a.localhost', 'a.local', 'a.internal', 'a.localdomain', '0177.0.0.1', '123.456'):
            with self.subTest(host=host), self.assertRaises(ValueError):
                module.validate_endpoint('https://' + host + '/identity/ns8/devices', ['https://' + host + '/callback'])

    def test_callback_origin_normalizes_host_case_and_default_port(self):
        module = self.module()
        url = 'https://VAULT.example.test:443/identity/ns8/devices'
        self.assertEqual(module.validate_endpoint(url, ['https://vault.EXAMPLE.test/callback']), url)

    def test_malformed_urls_and_callback_userinfo_are_rejected(self):
        module = self.module()
        for endpoint, callbacks in (
                ('https://[broken/identity/ns8/devices', []),
                ('https://vault.example.test:bad/identity/ns8/devices', []),
                ('https://vault.example.test/identity/ns8/devices', ['https://user@vault.example.test/callback'])):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                module.validate_endpoint(endpoint, callbacks)

    def test_native_harness_publishes_the_selected_port(self):
        import ast
        tree = ast.parse((ROOT / 'tests/app-devices/run_native.py').read_text())
        ports = [node.args[i + 1] for node in ast.walk(tree) if isinstance(node, ast.Call)
                 for i, element in enumerate(node.args[:-1])
                 if isinstance(element, ast.Constant) and element.value == '-p']
        self.assertEqual(len(ports), 1)
        self.assertIsInstance(ports[0], ast.JoinedStr)
        self.assertTrue(any(isinstance(n, ast.Name) and n.id == 'PORT' for n in ast.walk(ports[0])))

    def test_java_policy_parity_for_raw_url_forms(self):
        module = self.module()
        base = 'https://vault.example.test/identity/ns8/devices'
        for value in (base + '?', base + '#', base.replace('https:', 'HTTPS:'),
                      'https://12-3.456/identity/ns8/devices'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                module.validate_endpoint(value, [value.replace('/identity/ns8/devices', '/callback')])
        with self.assertRaises(ValueError):
            module.validate_endpoint(base, ['HTTPS://vault.example.test/callback'])

    def test_registration_adds_and_removes_only_owned_endpoint_attribute(self):
        from unittest.mock import Mock
        module = self.module()
        original = {'id': 'c1', 'clientId': 'vaultwarden1', 'attributes': {'unrelated': 'keep'}}
        kc = Mock()
        kc.get.return_value = original
        url = 'https://vault.example.test/identity/ns8/devices'
        self.assertTrue(callable(getattr(module, 'set_endpoint', None)), 'endpoint writer is missing')
        module.set_endpoint(kc, 'ad.test', original, url)
        updated = kc.put.call_args.args[1]
        self.assertEqual(updated['attributes'], {'unrelated': 'keep', 'ns8.app_devices_url': url})
        kc.get.return_value = updated
        module.set_endpoint(kc, 'ad.test', original, None)
        self.assertEqual(kc.put.call_args.args[1]['attributes'], {'unrelated': 'keep'})
    def test_register_action_connects_endpoint_for_the_calling_module(self):
        import contextlib
        import io
        import json
        import os
        import runpy
        import sys
        import types
        from unittest.mock import Mock, patch
        module = self.module()
        original = {'id': 'c1', 'clientId': 'vaultwarden1', 'attributes': {}}
        kc = Mock()
        kc.find_client.return_value = original
        kc.get.return_value = original
        realm = types.ModuleType('idprealm')
        realm.require_keycloak = Mock()
        realm.realms_lock = contextlib.nullcontext
        realm.bind_domain = Mock()
        realm.ensure_realm = Mock()
        realm.ensure_client = Mock(return_value='synthetic-client-secret')
        realm.KEEP = object()
        realm.issuer_url = lambda name: 'https://sso.example.test/realms/' + name
        realm.fail_validation = lambda *args: (_ for _ in ()).throw(ValueError(args[-1]))
        admin = types.ModuleType('kcadmin')
        admin.agent_client = Mock(return_value=kc)
        agent = types.ModuleType('agent')
        agent.redis_connect = Mock(return_value=Mock(hget=Mock(return_value='ad.test')))
        request = {'domain': 'ad.test', 'redirect_uris': ['https://vault.example.test/identity/connect/oidc-signin'],
                   'post_logout_redirect_uris': [], 'app_devices_url': 'https://vault.example.test/identity/ns8/devices'}
        output = io.StringIO()
        with patch.dict(sys.modules, {'agent': agent, 'idprealm': realm, 'kcadmin': admin,
                                    'idpaccess': types.ModuleType('idpaccess'), 'idpdevices': module}), \
             patch.dict(os.environ, {'AGENT_TASK_USER': 'module/vaultwarden1'}), \
             patch.object(module, 'sync_local_hosts') as sync, \
             patch.object(sys, 'stdin', io.StringIO(json.dumps(request))), contextlib.redirect_stdout(output):
            runpy.run_path(str(ROOT / 'imageroot/actions/register-client/20register'), run_name='__main__')
        self.assertTrue(kc.put.called, 'registered application endpoint was ignored')
        self.assertEqual(kc.put.call_args.args[1]['attributes']['ns8.app_devices_url'], request['app_devices_url'])
        self.assertEqual(realm.ensure_client.call_args.args[2], 'vaultwarden1')
        sync.assert_called_once()
        self.assertEqual(json.loads(output.getvalue())['client_id'], 'vaultwarden1')
    def test_schema_rejects_empty_or_nonstring_endpoint(self):
        import json
        import jsonschema
        schema = json.loads((ROOT / 'imageroot/actions/register-client/validate-input.json').read_text())
        for value in ('', 7, True, [], {}):
            with self.subTest(value=value), self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate({'domain': 'ad.test', 'app_devices_url': value}, schema)
        jsonschema.validate({'domain': 'ad.test', 'app_devices_url': None}, schema)
    def test_account_theme_is_selected_without_overwriting_custom_themes(self):
        from unittest.mock import Mock
        module = self.module()
        self.assertTrue(callable(getattr(module, 'ensure_account_theme', None)), 'account-theme reconciliation missing')
        for theme in (None, '', 'keycloak.v3'):
            kc = Mock()
            kc.get.return_value = {'accountTheme': theme}
            module.ensure_account_theme(kc, 'ad.test')
            kc.put.assert_called_once_with('/ad.test', {'accountTheme': 'ns8'})
        for theme in ('ns8', 'custom-account'):
            kc = Mock()
            kc.get.return_value = {'accountTheme': theme}
            module.ensure_account_theme(kc, 'ad.test')
            kc.put.assert_not_called()
    def test_account_theme_is_wired_into_creation_and_restart_reconciliation(self):
        import ast
        for relative in ('imageroot/pypkg/idprealm.py', 'imageroot/bin/keycloak-post-start'):
            tree = ast.parse((ROOT / relative).read_text())
            calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                     and isinstance(node.func, ast.Attribute)
                     and isinstance(node.func.value, ast.Name)
                     and node.func.value.id == 'idpdevices'
                     and node.func.attr == 'ensure_account_theme']
            self.assertTrue(calls, 'missing account-theme lifecycle call: ' + relative)
    def test_native_account_acceptance_gates_prerelease(self):
        import yaml
        workflow = yaml.safe_load((ROOT / '.github/workflows/prerelease.yml').read_text())
        self.assertTrue('app-devices' in workflow['jobs'], 'native account-device acceptance missing')
        commands = '\n'.join(step.get('run', '') for step in workflow['jobs']['app-devices']['steps'])
        self.assertIn('tests/app-devices/run_native.py', commands)
        self.assertIn('app-devices', workflow['jobs']['publish']['needs'])


if __name__ == '__main__':
    unittest.main()


class ColocatedBridgeTests(unittest.TestCase):
    def module(self):
        spec = importlib.util.spec_from_file_location('colocated_idpdevices', ROOT / 'imageroot/pypkg/idpdevices.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def client(self, module_id, url):
        return {'attributes': {'ns8.module_id': module_id, 'ns8.app_devices_url': url}}

    def test_only_hosts_of_modules_on_this_node_are_mapped(self):
        module = self.module()
        clients = [self.client('vw1', 'https://Vault.example.test/identity/ns8/devices'),
                   self.client('vw2', 'https://remote.example.test/identity/ns8/devices'),
                   self.client('vw3', 'https://127.0.0.1/identity/ns8/devices'),
                   {'attributes': {'ns8.module_id': 'gitea1'}}]
        self.assertEqual(module.local_hosts(clients, {'vw1': '1', 'vw2': '2', 'vw3': '1', 'gitea1': '1'}, 1),
                         ['vault.example.test'])

    def test_prepare_network_writes_pod_args_and_applied_state(self):
        import os, tempfile
        module = self.module()
        with tempfile.TemporaryDirectory() as directory:
            cwd = os.getcwd(); os.chdir(directory)
            try:
                Path('device-hosts').write_text('vault.example.test\nbad host;rm\n')
                module.prepare_network()
                self.assertEqual(Path('idp-network.env').read_text(),
                                 'IDP_NETWORK_ARGS=--add-host=vault.example.test:host-gateway\n')
                self.assertEqual(Path('device-hosts.applied').read_text(), 'vault.example.test\n')
                os.remove('device-hosts')
                module.prepare_network()
                self.assertEqual(Path('idp-network.env').read_text(), 'IDP_NETWORK_ARGS=\n')
            finally:
                os.chdir(cwd)

    def test_restart_is_scheduled_only_when_hosts_differ_from_the_running_pod(self):
        import os, tempfile
        from unittest.mock import Mock
        module = self.module()
        with tempfile.TemporaryDirectory() as directory:
            cwd = os.getcwd(); os.chdir(directory)
            try:
                schedule = Mock()
                self.assertFalse(module.sync_hosts([], schedule))
                self.assertTrue(module.sync_hosts(['vault.example.test'], schedule))
                schedule.assert_called_once()
                Path('device-hosts.applied').write_text('vault.example.test\n')
                self.assertFalse(module.sync_hosts(['vault.example.test'], schedule))
                self.assertEqual(schedule.call_count, 1)
            finally:
                os.chdir(cwd)

    def test_pod_unit_applies_prepared_arguments(self):
        unit = (ROOT / 'imageroot/systemd/user/idp.service').read_text()
        self.assertLess(unit.index('runagent idp-prepare-network'), unit.index('podman pod create'))
        self.assertIn('EnvironmentFile=-%E/state/idp-network.env', unit)
        self.assertIn('$IDP_NETWORK_ARGS', unit)
        self.assertNotIn('${IDP_NETWORK_ARGS}', unit)
