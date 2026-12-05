"""Guard the mandatory real-runtime and UI central-MFA acceptance paths."""
from pathlib import Path
import json
import os
import subprocess
import tempfile
import unittest

import yaml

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

    def run_runtime_build(self, outcomes, tee_failure=False):
        """Execute the actual workflow shell, faking only Podman and cooldown.

        These injected transport results test CI control flow, not Maven or
        protocol acceptance. Native suites remain separate mandatory steps.
        """
        workflow = yaml.safe_load((ROOT / '.github/workflows/test-central-mfa.yml').read_text())
        step = next(s for s in workflow['jobs']['protocol']['steps']
                    if s.get('name') == 'Build the actual optimized production runtime')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'outcomes.json').write_text(json.dumps(outcomes))
            (root / 'podman').write_text('''#!/usr/bin/env python3
import json, pathlib, sys
root = pathlib.Path(__file__).parent
calls = root / 'calls.json'
prior = json.loads(calls.read_text()) if calls.exists() else []
prior.append(sys.argv[1:])
calls.write_text(json.dumps(prior))
outcomes = json.loads((root / 'outcomes.json').read_text())
code, message = outcomes[min(len(prior) - 1, len(outcomes) - 1)]
print(message, file=sys.stderr)
sys.exit(code)
''')
            (root / 'sleep').write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$(dirname "$0")/sleeps"\n')
            for name in ('podman', 'sleep'):
                (root / name).chmod(0o755)
            if tee_failure:
                (root / 'tee').write_text('#!/bin/sh\ncat >/dev/null\nexit 23\n')
                (root / 'tee').chmod(0o755)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ['PATH'],
                       RUNNER_TEMP=directory)
            result = subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', step['run']],
                                    env=env, text=True, capture_output=True, timeout=10)
            calls = json.loads((root / 'calls.json').read_text())
            sleeps = (root / 'sleeps').read_text().splitlines() if (root / 'sleeps').exists() else []
            return result, calls, sleeps

    def test_runtime_build_recovers_from_maven_central_429(self):
        error = ('[ERROR] Could not transfer artifact from/to central '
                 '(https://repo.maven.apache.org/maven2): HTTP Status: 429')
        result, calls, sleeps = self.run_runtime_build([(125, error), (0, 'runtime built')])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertEqual(sleeps, ['60'])
        self.assertIn(error, result.stdout + result.stderr)
        self.assertIn('runtime built', result.stdout + result.stderr)
        for call in calls:
            self.assertEqual(call, ['build', '--env', 'MAVEN_ARGS=-U', '--unsetenv', 'MAVEN_ARGS',
                                   '-t', 'localhost/ns8-idp-central-mfa-ci', '-f',
                                   'keycloak-providers/Containerfile', 'keycloak-providers'])

    def test_build_log_write_failure_is_fatal(self):
        result, calls, sleeps = self.run_runtime_build([(0, 'runtime built')], tee_failure=True)
        self.assertEqual(result.returncode, 23, result.stdout + result.stderr)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sleeps, [])

    def test_build_uses_explicit_bash_pipefail(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/test-central-mfa.yml').read_text())
        step = next(s for s in workflow['jobs']['protocol']['steps']
                    if s.get('name') == 'Build the actual optimized production runtime')
        self.assertEqual(step.get('shell'), 'bash', 'GitHub implicit bash does not enable pipefail')

    def test_runtime_build_exhausted_429_is_fatal(self):
        error = ('[ERROR] Could not transfer artifact from/to central '
                 '(https://repo.maven.apache.org/maven2): HTTP Status: 429')
        result, calls, sleeps = self.run_runtime_build([(125, error)])
        self.assertEqual(result.returncode, 125, result.stdout + result.stderr)
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, ['60', '120'])
        self.assertEqual((result.stdout + result.stderr).count(error), 3)

    def test_unrelated_build_errors_are_fatal_without_retry(self):
        for error in ('[ERROR] COMPILATION ERROR',
                      'registry pull failed: HTTP Status: 429',
                      '[ERROR] https://repo.maven.apache.org/maven2: HTTP Status: 403'):
            with self.subTest(error=error):
                result, calls, sleeps = self.run_runtime_build([(42, error)])
                self.assertEqual(result.returncode, 42, result.stdout + result.stderr)
                self.assertEqual(len(calls), 1)
                self.assertEqual(sleeps, [])
                self.assertIn(error, result.stdout + result.stderr)

    def test_successful_build_is_not_repeated(self):
        result, calls, sleeps = self.run_runtime_build([(0, 'runtime built')])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sleeps, [])

    def test_nontransient_error_after_429_is_fatal(self):
        error = ('[ERROR] Could not transfer artifact from/to central '
                 '(https://repo.maven.apache.org/maven2): HTTP Status: 429')
        result, calls, sleeps = self.run_runtime_build([(125, error), (42, 'COMPILATION ERROR')])
        self.assertEqual(result.returncode, 42, result.stdout + result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertEqual(sleeps, ['60'])

    def test_ui_uses_the_production_builder_and_nonempty_test_glob(self):
        path = ROOT / '.github/workflows/test-central-mfa.yml'
        self.assertTrue(path.is_file(), 'central MFA acceptance workflow missing')
        text = path.read_text()
        self.assertIn('sh build.sh', text)
        self.assertIn('node --test tests/*.test.cjs', text)
        self.assertTrue(list((ROOT / 'ui/tests').glob('*.test.cjs')))


if __name__ == '__main__':
    unittest.main()
