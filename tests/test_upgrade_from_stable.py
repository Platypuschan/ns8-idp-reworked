"""0.1.3 (stable) had certificate sign-in. Its authenticator no longer exists, so a realm that keeps the
"ns8 certificate browser" flow refuses every login with HTTP 400 (reproduced on a real node). Keycloak's
post-start job must remove the settings of every realm and the route settings, on every start."""
import contextlib
import runpy
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT / 'imageroot/pypkg'))


class PostStartRemovesCertificateSignIn(unittest.TestCase):
    def run_post_start(self, domains, realm_failure=False):
        agent = types.ModuleType('agent')
        ldap = types.ModuleType('agent.ldapproxy')
        agent.ldapproxy = ldap
        agent.SD_WARNING = ''
        agent.redis_connect = Mock()
        agent.get_smarthost_settings = lambda rdb: {'enabled': False}
        ldap.Ldapproxy = lambda: types.SimpleNamespace(get_domains_list=lambda: domains)
        realm = types.ModuleType('idprealm')
        realm.realms_lock = contextlib.nullcontext
        realm.MODULE_ATTRIBUTE = 'ns8.module_id'
        realm.LDAP_COMPONENT_NAME = 'ns8-ldap'
        realm.ensure_federation = Mock()
        realm.module_clients = lambda kc, name: []
        kc = Mock()
        kc.get.return_value = {}
        admin = types.ModuleType('kcadmin')
        admin.wait_ready = lambda: None
        admin.agent_client = lambda: kc
        admin.managed_realms = lambda client, strict=False: ['ad.test', 'gone.test']
        guardian = types.ModuleType('idpguardian')
        guardian.reconcile_configured = Mock()
        removal = types.ModuleType('idpcertremoval')
        removal.remove_realm_settings = Mock(side_effect=RuntimeError('boom') if realm_failure else None)
        removal.remove_route_settings = Mock()
        with patch.dict(sys.modules, {'agent': agent, 'agent.ldapproxy': ldap, 'idprealm': realm, 'kcadmin': admin,
                                      'idpaccess': Mock(), 'idpguardian': guardian, 'idpcertremoval': removal}):
            runpy.run_path(str(ROOT / 'imageroot/bin/keycloak-post-start'))
        return kc, removal

    def test_every_realm_and_the_routes_are_cleaned_even_without_its_user_domain(self):
        kc, removal = self.run_post_start(domains=['ad.test'])
        self.assertEqual([c.args for c in removal.remove_realm_settings.call_args_list],
                         [(kc, 'ad.test', 'ns8-ldap'), (kc, 'gone.test', 'ns8-ldap')])
        removal.remove_route_settings.assert_called_once_with()

    def test_a_failing_realm_does_not_stop_the_others_or_the_routes(self):
        kc, removal = self.run_post_start(domains=['ad.test'], realm_failure=True)
        self.assertEqual(removal.remove_realm_settings.call_count, 2)
        removal.remove_route_settings.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
