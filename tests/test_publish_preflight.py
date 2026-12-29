"""Run the real publish step of prerelease.yml against fake gh and skopeo commands.

A unit harness for the shell block, not a publication: nothing is contacted. The fakes log every call, so a
refused publication must show no copy and no release at all.

Background: `gh release create --target` does not move an existing Git tag, so a release could name a tested
commit while its tag pointed somewhere else.
"""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SHA = 'a' * 40
REPO = 'Platypuschan/ns8-idp-reworked'
BASE = 'ghcr.io/platypuschan/idp-reworked'
DESTINATIONS = [f'{BASE}:1.2.3', f'{BASE}-keycloak:1.2.3', f'{BASE}-runtime/postgres:1.2.3']

FAKE = r'''import json, os, pathlib, sys
state = json.loads(pathlib.Path(os.environ['FAKE_STATE']).read_text())
name, args = pathlib.Path(sys.argv[0]).name, sys.argv[1:]
with open(os.environ['FAKE_LOG'], 'a') as log:
    log.write(json.dumps([name, *args]) + '\n')

def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)

if name == 'skopeo':
    if args[0] == 'login':
        sys.stdin.read()
    elif args[0] == 'inspect':
        target = args[1].removeprefix('docker://')
        if '--format' in args:
            print('sha256:' + '1' * 64)
        elif target in state.get('oci_errors', {}):
            fail(state['oci_errors'][target])
        elif target not in state.get('oci', []):
            fail('reading manifest: manifest unknown')
    elif args[0] != 'copy':
        fail('unexpected skopeo ' + args[0])
elif args[0] == 'api':
    path = next(a for a in args[1:] if a.startswith('repos/'))
    query = args[args.index('--jq') + 1]
    kind = 'refs' if '/git/matching-refs/tags/' in path else 'releases'
    if kind in state.get('api_errors', {}):
        fail(state['api_errors'][kind])
    if kind == 'refs' and query == '.[].ref':
        # like GitHub: every ref that starts with the name
        prefix = 'refs/tags/' + path.rsplit('/', 1)[1]
        print(''.join(f'refs/tags/{t}\n' for t in state.get('tags', []) if f'refs/tags/{t}'.startswith(prefix)), end='')
    elif kind == 'releases' and query == '.[].tag_name' and '--paginate' in args and path.endswith('/releases'):
        print(''.join(t + '\n' for t in state.get('releases', [])), end='')
    else:
        fail('unexpected gh api call: ' + ' '.join(args))
elif args[:2] != ['release', 'create']:
    fail('unexpected gh call: ' + ' '.join(args))
'''


def publish_script():
    workflow = yaml.safe_load((ROOT / '.github/workflows/prerelease.yml').read_text())
    steps = [s for s in workflow['jobs']['publish']['steps'] if 'gh release create' in s.get('run', '')]
    assert len(steps) == 1
    return steps[0]['run']


class PublishPreflight(unittest.TestCase):
    def publish(self, version='1.2.3', sha=SHA, **state):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            for name in ('gh', 'skopeo'):
                (path / name).write_text('#!' + sys.executable + '\n' + FAKE)
                (path / name).chmod(0o755)
            (path / 'state.json').write_text(json.dumps(state))
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ['PATH'], TMPDIR=directory,
                       FAKE_STATE=str(path / 'state.json'), FAKE_LOG=str(path / 'log'),
                       GH_TOKEN='fake-token', GITHUB_ACTOR='actor', GITHUB_SHA=sha, GITHUB_REPOSITORY=REPO,
                       IMAGE=f'{BASE}:candidate-x', RUNTIME=f'{BASE}-keycloak',
                       POSTGRES=f'{BASE}-runtime/postgres', CANDIDATE='candidate-x', VERSION=version)
            # GitHub runs a `run` block with bash -e
            result = subprocess.run(['bash', '-e', '-c', publish_script()], env=env, cwd=path, text=True,
                                    capture_output=True, timeout=30)
            log = path / 'log'
            calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        writes = [c for c in calls if c[:2] in (['skopeo', 'copy'], ['gh', 'release'])]
        return result, writes

    def assert_refused(self, **arguments):
        result, writes = self.publish(**arguments)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(writes, [], result.stderr)
        return result

    def test_unused_version_is_published(self):
        for version, channel in (('1.2.3', '--latest'), ('1.2.3-rc.1', '--prerelease')):
            with self.subTest(version=version):
                result, writes = self.publish(version=version)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual([w[1] for w in writes], ['copy', 'copy', 'copy', 'release'])
                self.assertEqual(writes[-1][3:7], [version, '--target', SHA, channel])

    def test_tags_that_only_start_with_the_version_do_not_block(self):
        result, writes = self.publish(tags=['1.2.3-rc.1', '1.2.30'], releases=['1.2.3-rc.1'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(writes), 4)

    def test_existing_git_tag_without_a_release_blocks(self):
        result = self.assert_refused(tags=['1.2.3'], releases=[])
        self.assertIn('Git tag 1.2.3 already exists', result.stderr)

    def test_existing_release_or_draft_without_a_tag_blocks(self):
        result = self.assert_refused(releases=['0.9.0', '1.2.3'])
        self.assertIn('release 1.2.3 already exists', result.stderr)

    def test_existing_image_destination_blocks(self):
        for destination in DESTINATIONS:
            with self.subTest(destination=destination):
                result = self.assert_refused(oci=[destination])
                self.assertIn('Refusing to overwrite ' + destination, result.stderr)

    def test_failed_lookups_are_not_read_as_absent(self):
        errors = ('gh: Forbidden (HTTP 403)', 'gh: API rate limit exceeded (HTTP 429)',
                  'error connecting to api.github.com', 'gh: Not Found (HTTP 404)')
        for kind in ('refs', 'releases'):
            for error in errors:
                with self.subTest(kind=kind, error=error):
                    self.assert_refused(api_errors={kind: error})
        for error in ('unexpected status 403 Forbidden', 'toomanyrequests: HTTP 429', 'dial tcp: i/o timeout'):
            with self.subTest(oci=error):
                self.assert_refused(oci_errors={DESTINATIONS[1]: error})

    def test_malformed_version_or_commit_blocks(self):
        for version in ('', '1.2', 'v1.2.3', '1.2.3-beta.1', '1.2.3\n1.2.4', '../1.2.3'):
            with self.subTest(version=version):
                self.assert_refused(version=version)
        for sha in ('', 'main', 'A' * 40, 'a' * 39):
            with self.subTest(sha=sha):
                self.assert_refused(sha=sha)


if __name__ == '__main__':
    unittest.main()
