"""The LDAP user cache must expire: a disabled state cached while an account was
locked must not outlive the unlock (Keycloak keeps cache entries forever by default)."""
import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT / 'imageroot/pypkg'))


def load_idprealm(schema):
    agent = types.ModuleType('agent')
    ldap = types.ModuleType('agent.ldapproxy')
    agent.ldapproxy = ldap
    dom = {'port': 20000, 'bind_dn': 'cn=x', 'bind_password': 'p', 'base_dn': 'DC=ad,DC=test', 'schema': schema}
    ldap.Ldapproxy = lambda: types.SimpleNamespace(
        get_domain=lambda d: dom, get_ldap_users_search_filter_clause=lambda d: '',
        get_ldap_groups_search_filter_clause=lambda d: '')
    kcadmin = types.ModuleType('kcadmin')
    # Stubs only while idprealm is imported: they must not leak into other test modules
    with patch.dict(sys.modules, {'agent': agent, 'agent.ldapproxy': ldap, 'kcadmin': kcadmin}):
        spec = importlib.util.spec_from_file_location('idprealm_cache_policy', ROOT / 'imageroot/pypkg/idprealm.py')
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod


class LdapCachePolicy(unittest.TestCase):
    def test_cache_entries_expire_for_both_schemas(self):
        for schema in ('ad', 'other'):
            with self.subTest(schema=schema):
                config = load_idprealm(schema).ldap_component_config('dom.test')
                self.assertEqual(config['cachePolicy'], ['MAX_LIFESPAN'])
                lifespan = int(config['maxLifespan'][0])
                self.assertTrue(0 < lifespan <= 60000, lifespan)


if __name__ == '__main__':
    unittest.main()
