"""Guard the mandatory real-runtime and UI central-MFA acceptance paths."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CentralMfaCi(unittest.TestCase):
    def test_exact_optimized_runtime_and_both_protocol_suites_are_mandatory(self):
        path = ROOT / '.github/workflows/test-central-mfa.yml'
        self.assertTrue(path.is_file(), 'central MFA acceptance workflow missing')
        text = path.read_text()
        for required in ('contents: read', 'persist-credentials: false',
                         '-f keycloak-providers/Containerfile keycloak-providers',
                         'IDP_RUNTIME_IMAGE: localhost/ns8-idp-central-mfa-ci',
                         "MFA_SLOW: '1'",
                         'python3 tests/guardian/run.py', 'python3 tests/mfa/run.py'):
            self.assertIn(required, text)
        self.assertNotIn('continue-on-error', text)
        self.assertNotIn('packages: write', text)
        self.assertNotIn('tests/client-access/Containerfile', text)

    def test_ui_uses_the_production_builder_and_nonempty_test_glob(self):
        path = ROOT / '.github/workflows/test-central-mfa.yml'
        self.assertTrue(path.is_file(), 'central MFA acceptance workflow missing')
        text = path.read_text()
        self.assertIn('sh build.sh', text)
        self.assertIn('node --test tests/*.test.cjs', text)
        self.assertTrue(list((ROOT / 'ui/tests').glob('*.test.cjs')))


if __name__ == '__main__':
    unittest.main()
