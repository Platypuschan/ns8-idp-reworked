"""Execute real init; model only Podman/REST, not a native upgrade test."""
import contextlib
import io
import os
from pathlib import Path
import runpy
import subprocess
import sys
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]


class InitUpgrade(unittest.TestCase):
    def setUp(self):
        self.schema_ready = False
        self.bootstrap_failure = False
        self.failed_command = None
        self.process_calls = []
        self.running = False
        self.credentials = set()
        self.events = []
        self.admin = types.SimpleNamespace()
        self.admin.AGENT_CLIENT_ID = 'ns8-agent'
        self.admin.wait_ready = self.ready
        self.admin.Client = self.client
        self.admin.managed_realms = Mock(return_value=['existing.example'])
        self.admin.ensure_admin_api_scope = Mock(return_value=True)
        self.admin.save_agent_secret = Mock()
        self.kc = Mock()
        self.kc.find_client.side_effect = lambda realm, client: (
            {'id': 'agent-uuid', 'clientId': client} if client == 'ns8-agent'
            else {'id': 'realm-management-uuid'})
        self.kc.get.side_effect = self.get
        self.output = io.StringIO()

    def get(self, path, **kwargs):
        if path == '/master/clients':
            return [{'id': c, 'clientId': c} for c in self.credentials]
        if path.endswith('/service-account-user'):
            return {'id': 'service-account-uuid'}
        if path.endswith('/roles'):
            return [{'id': 'role-uuid'}]
        return {'id': 'create-realm-uuid'}

    def ready(self):
        self.assertTrue(self.running)
        self.schema_ready = True
        self.events.append('ready')

    def client(self, client_id, secret):
        if client_id.startswith('ns8-bootstrap-') and client_id not in self.credentials:
            raise RuntimeError('HTTP401 invalid_client: bootstrap failed before migration')
        return self.kc

    def podman(self, args, **kwargs):
        self.process_calls.append((args, kwargs))
        if args[1] == self.failed_command:
            self.events.append(args[1] + '-failed')
            if kwargs.get('check'):
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 1)
        if 'bootstrap-admin' in args:
            self.events.append('bootstrap')
            self.assertFalse(self.running, 'offline bootstrap must have no running server')
            code = 0 if self.schema_ready and not self.bootstrap_failure else 1
            if not code:
                self.credentials.add(next(a.split('=', 1)[1] for a in args if a.startswith('--client-id=')))
            if code and kwargs.get('check'):
                raise subprocess.CalledProcessError(code, args)
            return subprocess.CompletedProcess(args, code)
        if '--detach' in args:
            self.events.append('start')
            self.running = True
        elif args[1] == 'stop':
            self.events.append('stop')
            self.running = False
        elif args[1] == 'rm':
            self.events.append('remove')
            self.running = False
        return subprocess.CompletedProcess(args, 0)

    def run_init(self):
        modules = {'agent': types.ModuleType('agent'), 'kcadmin': self.admin}
        env = {'XDG_RUNTIME_DIR': '/run/test', 'AGENT_INSTALL_DIR': '/test',
               'IDP_REWORKED_KEYCLOAK_IMAGE': 'test-keycloak', 'IDP_HOSTNAME': 'sso.example'}
        with patch.dict(sys.modules, modules), patch.dict(os.environ, env), \
                patch('subprocess.run', side_effect=self.podman), \
                contextlib.redirect_stderr(self.output):
            return runpy.run_path(str(ROOT / 'imageroot/bin/keycloak-init'), run_name='__main__')

    def test_start_command_failure_still_attempts_cleanup(self):
        self.failed_command = 'run'
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_init()
        self.assertEqual(self.events, ['run-failed', 'stop', 'remove'])
        self.admin.save_agent_secret.assert_not_called()

    def test_bootstrap_timeout_cleans_up_its_named_container(self):
        original = self.podman
        def timeout_bootstrap(args, **kwargs):
            if 'bootstrap-admin' in args:
                self.assertIn('--name=keycloak-init', args)
                self.running = True  # Podman client died, container may still exist.
                raise subprocess.TimeoutExpired(args, kwargs['timeout'])
            return original(args, **kwargs)
        self.podman = timeout_bootstrap
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_init()
        self.assertFalse(self.running)
        self.assertEqual(self.events[-2:], ['stop', 'remove'])
        self.admin.save_agent_secret.assert_not_called()

    def test_secret_save_failure_still_stops_server(self):
        self.admin.save_agent_secret.side_effect = OSError('write failed')
        with self.assertRaisesRegex(OSError, 'write failed'):
            self.run_init()
        self.assertFalse(self.running)
        self.assertEqual(self.events[-2:], ['stop', 'remove'])
        self.assertNotIn('is ready', self.output.getvalue())

    def test_removal_failure_aborts_before_bootstrap(self):
        self.failed_command = 'rm'
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_init()
        self.assertNotIn('bootstrap', self.events)
        self.admin.save_agent_secret.assert_not_called()

    def test_migration_readiness_failure_cleans_up_without_bootstrap(self):
        self.admin.wait_ready = Mock(side_effect=TimeoutError('migration timeout'))
        with self.assertRaises(TimeoutError):
            self.run_init()
        self.assertEqual(self.events, ['start', 'stop', 'remove'])
        self.admin.save_agent_secret.assert_not_called()
        self.assertFalse(self.running)

    def test_second_readiness_failure_cleans_up_without_saving(self):
        def ready_twice():
            if self.events.count('start') == 1:
                self.ready()
            else:
                raise TimeoutError('API timeout')
        self.admin.wait_ready = ready_twice
        with self.assertRaises(TimeoutError):
            self.run_init()
        self.assertEqual(self.events[-2:], ['stop', 'remove'])
        self.admin.save_agent_secret.assert_not_called()
        self.assertFalse(self.running)

    def test_api_setup_failure_cleans_up_without_saving(self):
        self.admin.ensure_admin_api_scope.side_effect = RuntimeError('scope setup failed')
        with self.assertRaisesRegex(RuntimeError, 'scope setup failed'):
            self.run_init()
        self.admin.save_agent_secret.assert_not_called()
        self.assertFalse(self.running)
        self.assertEqual(self.events[-2:], ['stop', 'remove'])

    def test_initial_install_and_repeat_init_preserve_create_reset_paths(self):
        for existing in (False, True):
            with self.subTest(existing=existing):
                self.setUp()
                if not existing:
                    self.kc.find_client.side_effect = [None, {'id': 'agent-uuid'},
                                                      {'id': 'realm-management-uuid'}]
                self.run_init()
                self.admin.ensure_admin_api_scope.assert_called_once_with(self.kc, 'agent-uuid')
                self.admin.save_agent_secret.assert_called_once()
                self.assertTrue(self.admin.save_agent_secret.call_args.args[1])
                creations = [call for call in self.kc.post.call_args_list
                             if call.args[0] == '/master/clients']
                self.assertEqual(len(creations), 0 if existing else 1)
                if existing:
                    self.kc.put.assert_called_once()
                    self.assertEqual(self.kc.put.call_args.args[0], '/master/clients/agent-uuid')
                else:
                    self.assertFalse(creations[0].args[1]['directAccessGrantsEnabled'])
                self.assertFalse(self.running)

    def test_all_processes_bounded_and_bootstrap_container_owned_for_cleanup(self):
        self.run_init()
        for args, kwargs in self.process_calls:
            self.assertGreater(kwargs.get('timeout', 0), 0, args)
            self.assertTrue(kwargs.get('check'), args)
            if 'bootstrap-admin' in args:
                self.assertIn('--name=keycloak-init', args)
                self.assertIn('--env=KC_TEMP_SECRET', args)
                secret = kwargs['env']['KC_TEMP_SECRET']
                self.assertNotIn(secret, ' '.join(args))
                self.assertNotIn(secret, self.output.getvalue())

    def test_shutdown_failure_still_removes_container_and_aborts_bootstrap(self):
        self.failed_command = 'stop'
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_init()
        self.assertIn('remove', self.events)
        self.assertNotIn('bootstrap', self.events)
        self.assertFalse(self.running)
        self.admin.save_agent_secret.assert_not_called()

    def test_bootstrap_failure_aborts_before_second_server_and_never_saves(self):
        self.bootstrap_failure = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_init()
        self.assertEqual(self.events.count('start'), 1)
        self.admin.save_agent_secret.assert_not_called()
        self.assertFalse(self.running)

    def test_old_schema_migrates_and_stops_before_offline_bootstrap(self):
        self.run_init()
        self.assertEqual(self.events, ['start', 'ready', 'stop', 'remove', 'bootstrap',
                                       'start', 'ready', 'stop', 'remove'])
        self.admin.ensure_admin_api_scope.assert_called_once_with(self.kc, 'agent-uuid')
        self.admin.save_agent_secret.assert_called_once()
        self.kc.delete.assert_called_once()
        self.assertFalse(self.running)


if __name__ == '__main__':
    unittest.main()
