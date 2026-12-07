"""Offline release-bootstrap contract; NOT native Core/QEMU acceptance.

Core 3.23.2 install-finalize.sh records installer arguments as module overrides
before adding Traefik; create-cluster adds ldapproxy/loki/metrics by name.
The adapter starts with no images/overrides and models only that boundary.
Source: NethServer/ns8-core at 3.23.2; shared workflow inspected at
8dfd9adc28635acdc3439f7f55f65771925c4f8e (install_args vs COREMODULES).
"""
from pathlib import Path
from types import SimpleNamespace
import copy
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
CORE = 'ghcr.io/nethserver/core:3.23.2'
# Anonymous image labels AND tagged build-images.sh inspected 2026-12-06.
# metrics 1.7.1 has no min-core label (also absent from its source recipe).
MODULES = {'traefik': '4.2.6', 'ldapproxy': '1.4.0',
           'loki': '1.5.3', 'metrics': '1.7.1'}
IMAGES = [f'ghcr.io/nethserver/{name}:{version}' for name, version in MODULES.items()]


def resolve(value, leg):
    """Evaluate only this workflow's trusted GitHub input expressions."""
    if not isinstance(value, str) or not value.startswith('${{'):
        return value
    expression = value[3:-2].strip().replace('&&', ' and ').replace('||', ' or ')
    expression = re.sub(r'!(?!=)', 'not ', expression)
    return eval(expression, {'__builtins__': {}}, {
        'matrix': SimpleNamespace(**leg),
        'needs': SimpleNamespace(build=SimpleNamespace(outputs=SimpleNamespace(
            image='ghcr.io/platypuschan/idp-reworked:candidate-0123456789ab',
            candidate='candidate-0123456789ab'))),
        'github': SimpleNamespace(sha='0123456789abcdef'),
        'format': lambda pattern, *args: pattern.format(*args),
    })


# Command-boundary adapter: no SSH, registry, image engine or guest execution.
ADAPTER = r'''import json, os, pathlib, shlex, subprocess, sys
root = pathlib.Path(os.environ['BOOTSTRAP_STATE'])
name = pathlib.Path(sys.argv[0]).name
if name == 'ssh':
    command = shlex.split(' '.join(sys.argv[2:]))
    if command[:3] == ['bash', '-s', '--'] or command == ['bash', '-s']:
        body = sys.stdin.read()
        install = next(line for line in body.splitlines() if line.startswith('bash install.sh '))
        result = subprocess.run(['bash', '-euc', install, '--', *command[3:]], cwd=root)
        sys.exit(result.returncode)
    if command[0] == 'create-cluster':
        overrides = json.loads((root / 'overrides.json').read_text())
        for module in ['ldapproxy', 'loki', 'metrics']:
            # Failure evidence: floating catalog still resolves loki/ldapproxy,
            # but has no metrics version compatible with Core 3.23.2.
            if module == 'metrics' and module not in overrides:
                sys.exit('LatestModuleLookupError: metrics')
        (root / 'cluster-created').touch()
        sys.exit(0)
    sys.exit('unexpected SSH boundary')
if name == 'curl':
    target = pathlib.Path(sys.argv[sys.argv.index('-o') + 1])
    target.write_text('test -f "$BOOTSTRAP_STATE/cluster-created"\ntouch "$BOOTSTRAP_STATE/suite-called"\n')
    sys.exit(0)
if name == 'sha256sum':
    sys.stdin.read()  # download integrity is outside this offline adapter
    sys.exit(0)
# Fake install.sh models install-finalize's module overrides with empty storage.
args = sys.argv[1:]
if not args or args[0] != 'ghcr.io/nethserver/core:3.23.2':
    sys.exit('supported Core 3.23.2 baseline changed')
expected = json.loads(os.environ['BOOTSTRAP_IMAGES'])
overrides = {}
for image in args[1:]:
    module = image.rsplit('/', 1)[-1].split(':', 1)[0]
    if image not in expected:
        sys.exit('unverified bootstrap image: ' + image)
    overrides[module] = image
(root / 'overrides.json').write_text(json.dumps(overrides))
# Traefik is installed before create-cluster; without an override it floats.
'''


class PrereleaseBootstrap(unittest.TestCase):
    def replay(self, leg, inputs):
        inputs = {key: resolve(value, leg) for key, value in inputs.items()}
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            adapter = '#!' + sys.executable + '\n' + ADAPTER
            for name in ('ssh', 'curl', 'sha256sum', 'install-model'):
                path = state / name
                path.write_text(adapter)
                path.chmod(0o755)
            (state / 'install.sh').write_text('#!/bin/bash\nexec "$BOOTSTRAP_STATE/install-model" "$@"\n')
            (state / 'install.sh').chmod(0o755)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ['PATH'],
                       BOOTSTRAP_STATE=directory, BOOTSTRAP_IMAGES=json.dumps(IMAGES),
                       COREMODULES=inputs.get('coremodules', ''))
            if inputs['setup_cluster']:
                # Upstream Install NS8 core expands INSTALL_ARGS, not COREMODULES.
                commands = [['bash', '-ec', 'install.sh ' + inputs['install_args']],
                            ['ssh', 'ns8', 'create-cluster 192.168.77.10:55820']]
            else:
                commands = [['bash', str(ROOT / inputs['script']), '192.168.77.10',
                             *shlex.split(inputs['args'])]]
            result = subprocess.CompletedProcess([], 1, '', 'no bootstrap command')
            for command in commands:
                result = subprocess.run(command, env=env, cwd=state, text=True,
                                        capture_output=True, timeout=10)
                if result.returncode:
                    break
            overrides = state / 'overrides.json'
            return (result, json.loads(overrides.read_text()) if overrides.exists() else {},
                    (state / 'cluster-created').exists(), (state / 'suite-called').exists())

    def test_both_release_legs_pin_all_modules_before_cluster_creation(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/prerelease.yml').read_text())
        qemu = workflow['jobs']['qemu']
        legs = qemu['strategy']['matrix']['include']
        self.assertEqual({leg['distro'] for leg in legs}, {'debian13', 'rocky9'})
        self.assertEqual(qemu['needs'], 'build')
        self.assertEqual(workflow['jobs']['publish']['needs'], ['build', 'app-devices', 'qemu'])
        self.assertNotIn('continue-on-error', qemu)
        for leg in legs:
            with self.subTest(distro=leg['distro']):
                result, overrides, created, suite = self.replay(leg, qemu['with'])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(overrides, dict(zip(MODULES, IMAGES)))
                self.assertTrue(created)
                if leg['bootstrap']:
                    self.assertTrue(suite, 'Rocky must continue to the real shared suite')
                # Prove missing metrics still fails before suite dispatch, not skipped.
                broken = copy.deepcopy(qemu['with'])
                for key in ('install_args', 'coremodules'):
                    broken[key] = resolve(broken.get(key, ''), leg).replace(IMAGES[-1], '')
                result, _, created, suite = self.replay(leg, broken)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('LatestModuleLookupError: metrics', result.stderr)
                self.assertFalse(created)
                self.assertFalse(suite)


if __name__ == '__main__':
    unittest.main()
