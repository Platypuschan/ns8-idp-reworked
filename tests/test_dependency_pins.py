"""Pins that Renovate updates in several files must stay coherent."""
from pathlib import Path
import json
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text()


class DependencyPinTests(unittest.TestCase):
    def test_postgres_pin_equal_in_runtime_recipe_and_bare_build(self):
        pattern = r'docker\.io/library/postgres:([-0-9a-zA-Z_.]+)'
        runtime = re.findall(pattern, read('runtime/postgres/Containerfile'))
        bare = re.findall(pattern, read('Containerfile'))
        self.assertEqual(len(runtime), 1)
        self.assertEqual(runtime, bare)

    def test_postgres_runtime_image_name_matches_the_service_variable(self):
        # NS8 derives POSTGRES_IMAGE (postgres.service) from the last path segment
        self.assertIn('${POSTGRES_IMAGE}', read('imageroot/systemd/user/postgres.service'))
        for path in ('build-images.sh', '.github/workflows/prerelease.yml'):
            self.assertIn('idp-reworked-runtime/postgres', read(path))

    def test_postgres_runtime_recipe_replaces_gosu_in_its_own_layer(self):
        recipe = read('runtime/postgres/Containerfile')
        self.assertIn('apk upgrade --no-cache', recipe)
        self.assertIn('RUN rm /usr/local/bin/gosu\n', recipe)
        self.assertIn('ln -s /sbin/su-exec /usr/local/bin/gosu', recipe)

    def test_alpine_migration_contract_is_present(self):
        # Behavior is proven by tests/migration/run.py (real runtime); these are
        # cheap guards that the pieces it relies on stay wired.
        hook = read('imageroot/update-module.d/75postgres-alpine')
        self.assertIn('marker="postgres-alpine"', hook)
        self.assertIn('idp.pg_dump.original', hook)
        self.assertIn('verify_restored_counts', hook)
        self.assertLess(hook.index('assert_no_writer\n\n# 2.'), hook.index('module-dump-state\nif'))
        for unit in ('keycloak', 'keycloak-init'):
            self.assertIn('ConditionPathExists=!%E/state/postgres-alpine.phase', read(f'imageroot/systemd/user/{unit}.service'))
        service = read('imageroot/systemd/user/postgres.service')
        self.assertIn('ConditionPathExists=!%E/state/postgres-alpine.restoring', service)
        self.assertIn('Type=forking', service)
        self.assertNotIn('sdnotify', service)

    def test_keycloak_version_equal_in_image_pom_and_tests(self):
        images = set(re.findall(r'keycloak/keycloak:(\d+\.\d+\.\d+)',
                                read('keycloak-providers/Containerfile') + read('tests/client-access/Containerfile')))
        pom = set(re.findall(r'<keycloak\.version>(\d+\.\d+\.\d+)</keycloak\.version>',
                             read('keycloak-providers/ns8-authenticators/pom.xml')))
        self.assertEqual(len(images), 1, images)
        self.assertEqual(images, pom)

    def test_yarn_equal_in_package_json_and_developer_image(self):
        version = json.loads(read('ui/package.json'))['packageManager'].removeprefix('yarn@')
        self.assertIn(f'@yarnpkg/cli-dist@{version}', read('ui/Containerfile'))

    def test_node_major_equal_in_production_and_developer_image(self):
        prod = re.search(r'node:(\d+)', read('Containerfile')).group(1)
        dev = re.search(r'node:(\d+)', read('ui/Containerfile')).group(1)
        self.assertEqual(prod, dev)

    def test_renovate_config_is_valid_json(self):
        json.loads(read('renovate.json'))


if __name__ == '__main__':
    unittest.main()
