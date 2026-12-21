"""Run real restore entrypoints and kcadmin; simulate only NS8/REST seams."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import types
import urllib.error
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / 'imageroot'


class RestoreInventory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.marker = self.state / 'mfa-restore-pending'
        self.agent = types.ModuleType('agent')
        self.tasks = types.ModuleType('agent.tasks')
        self.tasks.run = Mock(return_value={'exit_code': 0})
        self.agent.tasks = self.tasks
        self.agent.assert_exp = lambda ok, message: None if ok else sys.exit(1)
        self.agent.redis_connect = Mock()
        self.agent.get_smarthost_settings = lambda rdb: {'enabled': False}
        self.agent.SD_WARNING = ''
        self.ldap = types.ModuleType('agent.ldapproxy')
        self.ldap.Ldapproxy = lambda: types.SimpleNamespace(get_domains_list=lambda: [])
        self.agent.ldapproxy = self.ldap
        self.realm = types.ModuleType('idprealm')
        self.realm.realms_lock = contextlib.nullcontext
        self.mfa = types.ModuleType('idpmfa')
        self.mfa.restore_epoch = Mock()
        self.mfa.reconcile = Mock()
        self.mfa.get_policy = Mock()
        self.modules = {'agent': self.agent, 'agent.tasks': self.tasks,
                        'agent.ldapproxy': self.ldap, 'idprealm': self.realm,
                        'idpmfa': self.mfa}
        for name in ('idpaccess', 'idpcertremoval', 'idplegacy', 'idpguardian'):
            self.modules[name] = types.ModuleType(name)
        spec = importlib.util.spec_from_file_location('kcadmin', IMAGE / 'pypkg/kcadmin.py')
        self.admin = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, self.modules):
            spec.loader.exec_module(self.admin)
        self.modules['kcadmin'] = self.admin
        self.admin.wait_ready = Mock()
        self.kc = Mock()
        self.admin.agent_client = lambda: self.kc
        # SQL restore has already closed this active realm. Inventory failure
        # must neither reopen it nor invoke reconciliation on incomplete input.
        self.closed_realm = {'enabled': False, 'attributes': {'ns8.mfa.mode': 'password_totp'}}
        self.kc.put.side_effect = lambda path, rep: self.closed_realm.update(rep)

    def run_script(self, script):
        old_cwd = os.getcwd()
        try:
            os.chdir(self.state)
            with patch.dict(sys.modules, self.modules), \
                    patch.dict(os.environ, {'AGENT_ID': 'module/idp1'}), \
                    patch.object(sys, 'path', [str(IMAGE / 'pypkg'), *sys.path]), \
                    patch.object(sys, 'stdin', io.StringIO(json.dumps({
                        'environment': {'IDP_HOSTNAME': 'sso.example.org'}}))):
                runpy.run_path(str(IMAGE / script), run_name='__main__')
        finally:
            os.chdir(old_cwd)

    def test_post_start_preserves_marker_and_closed_realm_on_inventory_403(self):
        self.marker.touch()
        error = self.admin.KeycloakError('GET', '/admin/realms', 403, 'Forbidden')
        self.kc.get.side_effect = error
        with self.assertRaises(self.admin.KeycloakError) as caught:
            self.run_script('bin/keycloak-post-start')
        self.assertIs(caught.exception, error)
        self.assertTrue(self.marker.exists())
        self.assertFalse(self.closed_realm['enabled'])
        self.mfa.restore_epoch.assert_not_called()
        self.mfa.reconcile.assert_not_called()
        self.kc.put.assert_not_called()

    def test_restore_completion_denies_actual_inventory_403(self):
        error = self.admin.KeycloakError('GET', '/admin/realms', 403, 'Forbidden')
        self.kc.get.side_effect = error
        with self.assertRaises(self.admin.KeycloakError) as caught:
            self.run_script('actions/restore-module/50configure')
        self.assertIs(caught.exception, error)
        self.mfa.get_policy.assert_not_called()
        self.kc.put.assert_not_called()

    def test_strict_helper_propagates_403_but_legacy_default_remains_empty(self):
        error = self.admin.KeycloakError('GET', '/admin/realms', 403, 'Forbidden')
        self.kc.get.side_effect = error
        self.assertEqual(self.admin.managed_realms(self.kc), [])
        self.assertEqual(self.admin.managed_realms(self.kc, strict=False), [])
        with self.assertRaises(self.admin.KeycloakError) as caught:
            self.admin.managed_realms(self.kc, strict=True)
        self.assertIs(caught.exception, error)

    def test_readable_empty_inventory_is_allowed_by_both_scripts(self):
        for inventory in ([], [{'realm': 'master'}]):
            for script in ('bin/keycloak-post-start', 'actions/restore-module/50configure'):
                with self.subTest(script=script, inventory=inventory):
                    self.kc.get.return_value = inventory
                    if script == 'bin/keycloak-post-start':
                        self.marker.touch()
                    self.run_script(script)
                    self.assertFalse(self.marker.exists())
                    self.mfa.restore_epoch.assert_not_called()
                    self.mfa.reconcile.assert_not_called()
                    self.mfa.get_policy.assert_not_called()
                    self.kc.put.assert_not_called()

    def test_ordinary_start_keeps_legacy_forbidden_empty_semantics(self):
        self.kc.get.side_effect = self.admin.KeycloakError('GET', '/admin/realms', 403, 'Forbidden')
        self.run_script('bin/keycloak-post-start')
        self.assertFalse(self.marker.exists())
        self.mfa.restore_epoch.assert_not_called()
        self.mfa.reconcile.assert_not_called()

    def test_server_and_network_inventory_failures_are_denied_by_both_scripts(self):
        errors = (self.admin.KeycloakError('GET', '/admin/realms', 500, 'Server error'),
                  urllib.error.URLError('unreachable'), ConnectionError('connection lost'))
        for error in errors:
            for script in ('bin/keycloak-post-start', 'actions/restore-module/50configure'):
                with self.subTest(script=script, error=type(error).__name__):
                    self.marker.unlink(missing_ok=True)
                    if script == 'bin/keycloak-post-start':
                        self.marker.touch()
                    self.kc.get.side_effect = error
                    with self.assertRaises(type(error)) as caught:
                        self.run_script(script)
                    self.assertIs(caught.exception, error)
                    self.assertEqual(self.marker.exists(), script == 'bin/keycloak-post-start')
                    self.assertFalse(self.closed_realm['enabled'])
                    self.mfa.restore_epoch.assert_not_called()
                    self.mfa.reconcile.assert_not_called()
                    self.kc.put.assert_not_called()

    def test_strict_helper_filters_master_after_successful_inventory_read(self):
        self.kc.get.return_value = [{'realm': 'master'}, {'realm': 'ad.test'}]
        self.assertEqual(self.admin.managed_realms(self.kc, strict=True), ['ad.test'])
        self.kc.get.assert_called_once_with('', params={'briefRepresentation': 'true'})
