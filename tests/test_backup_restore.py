#!/usr/bin/env python3
"""Backup and restore contract of the module, with a fake podman.

Scripts and the include list are real; podman records its calls and writes
the dump the test asks for. This proves the control flow (what is published,
what fails, what is removed), not a real PostgreSQL restore.
"""
import contextlib
import copy
import importlib.util
import io
import runpy
import types
from unittest.mock import patch
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGEROOT = ROOT / "imageroot"
sys.dont_write_bytecode = True

FAKE_PODMAN = """#!/bin/bash
echo "$@" >> "$FAKE_LOG"
case "$1" in
  exec) [[ -n "${FAKE_DUMP_FAIL:-}" ]] && exit 3; printf '%s' "${FAKE_DUMP_BODY-PGDMP}" ;;
  run) [[ -n "${FAKE_RESTORE_FAIL:-}" && "$*" == *docker-entrypoint-initdb.d* ]] && exit 4; cat >/dev/null 2>&1 || true ;;
esac
exit 0
"""


class Env:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "state"
        self.home.mkdir()
        bindir = Path(self.tmp.name) / "bin"
        bindir.mkdir()
        podman = bindir / "podman"
        podman.write_text(FAKE_PODMAN)
        podman.chmod(0o755)
        self.log = Path(self.tmp.name) / "podman.log"
        self.log.touch()
        self.env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}",
                        FAKE_LOG=str(self.log), POSTGRES_IMAGE="docker.io/library/postgres:test")

    def run(self, script, **extra):
        env = dict(self.env, **extra)
        return subprocess.run(["bash", str(script)], cwd=self.home, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def calls(self):
        return self.log.read_text().splitlines()


class DumpAndCleanup(unittest.TestCase):
    def setUp(self):
        self.e = Env()

    def tearDown(self):
        self.e.tmp.cleanup()

    def dump(self, **extra):
        return self.e.run(IMAGEROOT / "bin/module-dump-state", IDP_HOSTNAME="sso.example.org", **extra)

    def test_dump_is_published_private(self):
        result = self.dump()
        self.assertEqual(result.returncode, 0, result.stderr)
        dump = self.e.home / "idp.pg_dump"
        self.assertEqual(dump.read_text(), "PGDMP")
        self.assertEqual(stat.S_IMODE(dump.stat().st_mode), 0o600)
        self.assertIn("exec postgres", self.e.calls()[0])
        self.assertFalse((self.e.home / "idp.pg_dump.tmp").exists())

    def test_failed_dump_fails_and_removes_the_old_dump(self):
        (self.e.home / "idp.pg_dump").write_text("OLD")
        result = self.dump(FAKE_DUMP_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.e.home / "idp.pg_dump").exists(), "stale dump would pass as fresh")
        self.assertFalse((self.e.home / "idp.pg_dump.tmp").exists())

    def test_empty_dump_is_refused(self):
        result = self.dump(FAKE_DUMP_BODY="")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.e.home / "idp.pg_dump").exists())

    def test_unconfigured_module_skips_without_calling_podman(self):
        (self.e.home / "idp.pg_dump").write_text("OLD")
        result = self.e.run(IMAGEROOT / "bin/module-dump-state")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.e.calls(), [])
        self.assertFalse((self.e.home / "idp.pg_dump").exists())

    def test_cleanup_removes_what_dump_creates(self):
        self.assertEqual(self.dump().returncode, 0)
        (self.e.home / "idp.pg_dump.tmp").write_text("x")
        self.assertEqual(self.e.run(IMAGEROOT / "bin/module-cleanup-state").returncode, 0)
        self.assertEqual(sorted(p.name for p in self.e.home.iterdir()), [])
        # repeatable
        self.assertEqual(self.e.run(IMAGEROOT / "bin/module-cleanup-state").returncode, 0)


class IncludeFile(unittest.TestCase):
    def test_include_contract(self):
        lines = [l.strip() for l in (IMAGEROOT / "etc/state-include.conf").read_text().splitlines()
                 if l.strip() and not l.lstrip().startswith("#")]
        self.assertEqual(sorted(lines), ["state/idp.pg_dump", "state/passwords.env"])

    def test_dump_name_matches_include_and_restore(self):
        for name in ("bin/module-dump-state", "bin/module-cleanup-state", "actions/restore-module/40restore_database"):
            self.assertIn("idp.pg_dump", (IMAGEROOT / name).read_text(), name)

    def test_hooks_are_executable(self):
        for p in list((IMAGEROOT / "bin").iterdir()) + list((IMAGEROOT / "actions/restore-module").iterdir()):
            self.assertTrue(p.stat().st_mode & stat.S_IXUSR, f"{p} is not executable")


class RestoreDatabase(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        (self.e.home / "passwords.env").write_text("POSTGRES_PASSWORD=x\nKC_DB_PASSWORD=x\n")
        (self.e.home / "idp.pg_dump").write_text("PGDMP")

    def tearDown(self):
        self.e.tmp.cleanup()

    def restore(self, **extra):
        return self.e.run(IMAGEROOT / "actions/restore-module/40restore_database",
                          IDP_HOSTNAME="sso.example.org", **extra)

    def test_restore_validates_then_recreates_the_volume_then_loads(self):
        result = self.restore()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.e.calls()
        self.assertIn("pg_restore --list", calls[0])
        self.assertEqual(calls[1], "volume rm --force pgdata")
        self.assertIn("docker-entrypoint-initdb.d", calls[2])
        self.assertIn("--volume=pgdata:/var/lib/postgresql", calls[2])
        self.assertIn("--network=none", calls[2])
        self.assertFalse((self.e.home / "idp.pg_dump").exists())
        self.assertFalse((self.e.home / "restore").exists())

    def test_missing_dump_fails_before_touching_the_volume(self):
        (self.e.home / "idp.pg_dump").unlink()
        result = self.restore()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.e.calls(), [])

    def test_missing_passwords_fails_before_touching_the_volume(self):
        (self.e.home / "passwords.env").unlink()
        self.assertNotEqual(self.restore().returncode, 0)
        self.assertEqual(self.e.calls(), [])

    def test_failed_load_fails_the_action_and_keeps_the_dump(self):
        result = self.restore(FAKE_RESTORE_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((self.e.home / "idp.pg_dump").exists())

    def test_unconfigured_source_restores_nothing(self):
        result = self.e.run(IMAGEROOT / "actions/restore-module/40restore_database")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.e.calls(), [])


def run_python_action(script, request, tasks_result=0):
    """Run a restore-module python step with a fake agent module."""
    fake = f"""
import sys, types, json
calls = {{"env": {{}}, "tasks": []}}
agent = types.ModuleType("agent")
agent.set_env = lambda k, v: calls["env"].__setitem__(k, v)
agent.dump_env = lambda: None
def assert_exp(cond, msg):
    if not cond:
        print(msg, file=sys.stderr); sys.exit(1)
agent.assert_exp = assert_exp
tasks = types.ModuleType("agent.tasks")
tasks.run = lambda **kw: (calls["tasks"].append(kw), {{"exit_code": {tasks_result}}})[1]
agent.tasks = tasks
sys.modules["agent"] = agent
sys.modules["agent.tasks"] = tasks
sys.path.insert(0, {str(IMAGEROOT / "pypkg")!r})
import os, contextlib
# These older request-mapping tests use an empty managed-realm inventory.
realm = types.ModuleType("idprealm")
realm.realms_lock = contextlib.nullcontext
sys.modules["idprealm"] = realm
import kcadmin
kcadmin.agent_client = lambda: types.SimpleNamespace(get=lambda *a, **kw: [])
os.environ["AGENT_ID"] = "module/idp1"
sys.stdin = open({str(request)!r})
try:
    exec(compile(open({str(script)!r}).read(), "step", "exec"), {{"__name__": "__main__"}})
except SystemExit as e:
    code = e.code or 0
else:
    code = 0
print(json.dumps({{"calls": calls, "code": code}}))
"""
    out = subprocess.run([sys.executable, "-B", "-c", fake], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return json.loads(out.stdout.strip().splitlines()[-1]), out


class RestoreCompletion(unittest.TestCase):
    """Real restore action and policy reader; only NS8/REST seams are fixtures."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.marker = self.state / 'mfa-restore-pending'
        self.locked = False
        self.events = []
        self.kc = types.SimpleNamespace(get=self.get)
        self.representations = {'': [{'realm': 'master'}, {'realm': 'ad.test'}],
                                '/ad.test': {'realm': 'ad.test', 'enabled': False,
                                    'attributes': {'ns8.mfa.mode': 'password_totp',
                                                   'ns8.mfa.epoch': 'old-epoch',
                                                   'ns8.mfa.state': 'pending'}}}

    def get(self, path, params=None):
        self.assertTrue(self.locked, 'completion reads must hold realms lock')
        self.events.append(('get', path))
        return copy.deepcopy(self.representations[path])

    @contextlib.contextmanager
    def lock(self):
        self.events.append('lock')
        self.locked = True
        try:
            yield
        finally:
            self.locked = False
            self.events.append('unlock')

    def configure(self, **kwargs):
        self.assertFalse(self.locked, 'configure must not deadlock post-start')
        self.events.append('configure')
        return {'exit_code': 0}

    def run_action(self):
        agent = types.ModuleType('agent')
        tasks = types.ModuleType('agent.tasks')
        tasks.run = self.configure
        agent.tasks = tasks
        def assert_exp(condition, message):
            if not condition:
                raise SystemExit(1)
        agent.assert_exp = assert_exp
        realm = types.ModuleType('idprealm')
        realm.realms_lock = self.lock
        # Load the actual Admin REST realm-list implementation and policy reader.
        modules = {'agent': agent, 'agent.tasks': tasks, 'idprealm': realm}
        with patch.dict(sys.modules, modules), patch.object(sys, 'path', [str(IMAGEROOT / 'pypkg'), *sys.path]):
            for name in ('kcadmin', 'idpmfa'):
                spec = importlib.util.spec_from_file_location(name, IMAGEROOT / 'pypkg' / (name + '.py'))
                module = importlib.util.module_from_spec(spec)
                modules[name] = module
                with patch.dict(sys.modules, modules):
                    spec.loader.exec_module(module)
            modules['kcadmin'].agent_client = lambda: self.kc
            old_cwd = os.getcwd()
            try:
                os.chdir(self.state)
                with patch.dict(sys.modules, modules), patch.dict(os.environ, {'AGENT_ID': 'module/idp1'}), \
                        patch.object(sys, 'stdin', io.StringIO(json.dumps({'environment': {'IDP_HOSTNAME': 'sso.example.org'}}))):
                    try:
                        runpy.run_path(str(IMAGEROOT / 'actions/restore-module/50configure'), run_name='__main__')
                    except SystemExit as ex:
                        return ex.code or 0
                return 0
            finally:
                os.chdir(old_cwd)

    def ready_policy(self):
        """Representations consumed by the real idpmfa.get_policy, not a result mock."""
        self.representations['/ad.test'].update(enabled=True, browserFlow='ns8 password totp v1')
        self.representations['/ad.test']['attributes'].update({
            'ns8.mfa.state': 'ready', 'ns8.mfa.epoch': 'new-epoch', 'ns8.mfa.revision': '2'})
        self.representations.update({
            '/ad.test/authentication/flows/ns8%20password%20totp%20v1/executions': [
                {'providerId': 'ns8-mfa-cookie', 'requirement': 'ALTERNATIVE', 'level': 0},
                {'displayName': 'ns8 mfa forms v1', 'authenticationFlow': True,
                 'requirement': 'ALTERNATIVE', 'level': 0}],
            '/ad.test/authentication/flows/ns8%20mfa%20forms%20v1/executions': [
                {'providerId': provider, 'requirement': 'REQUIRED'} for provider in
                ('ns8-mfa-password', 'ns8-mfa-otp', 'ns8-mfa-proof')],
            '/ad.test/identity-provider/instances': [],
            '/ad.test/authentication/required-actions': [{'providerId': 'ns8-mfa-completion', 'enabled': True}],
            '/ad.test/clients': [{'id': 'client-1', 'protocol': 'openid-connect', 'enabled': True}],
            '/ad.test/clients/client-1/protocol-mappers/models': [{'protocolMapper': 'ns8-mfa-token-gate'}]})

    def test_completed_restore_succeeds_without_any_mutation(self):
        self.ready_policy()
        before = copy.deepcopy(self.representations)
        self.assertEqual(self.run_action(), 0)
        self.assertEqual(self.representations, before)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.events[:2], ['configure', 'lock'])
        self.assertEqual(self.events[-1], 'unlock')
        self.assertNotIn(('get', '/master'), self.events)
        self.assertEqual(self.events.count('configure'), 1)

    def test_pending_marker_blocks_even_if_active_policy_looks_ready(self):
        self.ready_policy()
        self.marker.touch()
        self.assertNotEqual(self.run_action(), 0)
        self.assertTrue(self.marker.exists())
        self.assertEqual(self.events, ['configure', 'lock', 'unlock'])

    def test_default_off_and_empty_inventory_remain_supported(self):
        for inventory in ([{'realm': 'master'}, {'realm': 'ad.test'}], [{'realm': 'master'}]):
            with self.subTest(inventory=inventory):
                self.representations[''] = inventory
                self.representations['/ad.test'] = {'realm': 'ad.test', 'enabled': True, 'attributes': {}}
                self.assertEqual(self.run_action(), 0)

    def test_each_managed_realm_must_be_readable_and_complete(self):
        self.ready_policy()
        self.representations[''].append({'realm': 'other.test'})
        self.representations['/other.test'] = {'realm': 'other.test', 'enabled': False,
            'attributes': {'ns8.mfa.mode': 'off', 'ns8.mfa.state': 'pending'}}
        self.assertNotEqual(self.run_action(), 0)
        self.assertIn(('get', '/other.test'), self.events)

    def test_active_policy_rejects_all_operational_failures_without_repair(self):
        self.ready_policy()
        ready = copy.deepcopy(self.representations)
        changes = [
            ('closed', lambda r: r['/ad.test'].update(enabled=False)),
            ('pending', lambda r: r['/ad.test']['attributes'].update({'ns8.mfa.state': 'pending'})),
            ('no_epoch', lambda r: r['/ad.test']['attributes'].pop('ns8.mfa.epoch')),
            ('unknown_mode', lambda r: r['/ad.test']['attributes'].update({'ns8.mfa.mode': 'unknown'})),
            ('bad_revision', lambda r: r['/ad.test']['attributes'].update({'ns8.mfa.revision': 'bad'})),
            ('weak_browser', lambda r: r['/ad.test'].update(browserFlow='browser')),
            ('weak_flow', lambda r: r.__setitem__('/ad.test/authentication/flows/ns8%20mfa%20forms%20v1/executions', [])),
            ('no_completion', lambda r: r.__setitem__('/ad.test/authentication/required-actions', [])),
            ('no_gate', lambda r: r.__setitem__('/ad.test/clients/client-1/protocol-mappers/models', [])),
            ('broker', lambda r: r.__setitem__('/ad.test/identity-provider/instances', [{'alias': 'external'}])),
            ('unsupported_grant', lambda r: r['/ad.test/clients'][0].update(directAccessGrantsEnabled=True)),
            ('unreadable_enforcement', lambda r: r.pop('/ad.test/clients')),
        ]
        for name, change in changes:
            with self.subTest(name=name):
                self.representations = copy.deepcopy(ready)
                change(self.representations)
                before = copy.deepcopy(self.representations)
                self.assertNotEqual(self.run_action(), 0)
                self.assertEqual(self.representations, before)
                self.assertFalse(self.marker.exists())

    def test_unreadable_inventory_or_realm_never_reports_success(self):
        for endpoint in ('', '/ad.test'):
            with self.subTest(endpoint=endpoint):
                saved = self.representations.pop(endpoint)
                try:
                    with self.assertRaises(KeyError):
                        self.run_action()
                finally:
                    self.representations[endpoint] = saved
                self.assertFalse(self.locked)

    def test_consumed_marker_cannot_hide_incomplete_mfa_policy(self):
        before = copy.deepcopy(self.representations)
        self.assertNotEqual(self.run_action(), 0, 'marker absence alone is not operational MFA')
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.representations, before)
        self.assertEqual(self.events[0:2], ['configure', 'lock'])
        self.assertIn(('get', '/ad.test'), self.events)

    def test_successful_configure_cannot_hide_pending_epoch_and_revocation(self):
        self.marker.touch()
        before = copy.deepcopy(self.representations)
        self.assertNotEqual(self.run_action(), 0, 'restore must fail while post-start completion is pending')
        self.assertTrue(self.marker.exists(), 'verification must never consume the pending marker')
        self.assertEqual(self.representations, before, 'verification must not repair or reopen realms')
        self.assertEqual(self.events, ['configure', 'lock', 'unlock'])


class RestorePythonSteps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.req = Path(self.tmp.name) / "req.json"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, environment):
        self.req.write_text(json.dumps({"environment": environment}))

    def test_copyenv_restores_only_the_known_settings(self):
        self.write({"IDP_HOSTNAME": "sso.example.org", "IDP_LETS_ENCRYPT": "1", "IDP_RESTRICT_ADMIN_CONSOLE": "0",
                    "TCP_PORT": "20001", "REDIS_PASSWORD": "secret"})
        res, _ = run_python_action(IMAGEROOT / "actions/restore-module/06copyenv", self.req)
        self.assertEqual(res["calls"]["env"], {"IDP_HOSTNAME": "sso.example.org", "IDP_LETS_ENCRYPT": "1",
                                               "IDP_RESTRICT_ADMIN_CONSOLE": "0"})

    def test_configure_receives_the_restored_policy(self):
        self.write({"IDP_HOSTNAME": "sso.example.org", "IDP_LETS_ENCRYPT": "1", "IDP_STRICT_CLIENT_URIS": "0"})
        res, _ = run_python_action(IMAGEROOT / "actions/restore-module/50configure", self.req)
        task = res["calls"]["tasks"][0]
        self.assertEqual(task["action"], "configure-module")
        self.assertEqual(task["data"], {"host": "sso.example.org", "lets_encrypt": True, "strict_client_uris": False})

    def test_old_backup_without_lets_encrypt_flag_restores_without_it(self):
        self.write({"IDP_HOSTNAME": "sso.example.org"})
        res, _ = run_python_action(IMAGEROOT / "actions/restore-module/50configure", self.req)
        self.assertIs(res["calls"]["tasks"][0]["data"]["lets_encrypt"], False)

    def test_failed_configure_fails_the_restore(self):
        self.write({"IDP_HOSTNAME": "sso.example.org"})
        res, _ = run_python_action(IMAGEROOT / "actions/restore-module/50configure", self.req, tasks_result=1)
        self.assertEqual(res["code"], 1)

    def test_unconfigured_source_does_not_configure(self):
        self.write({})
        res, _ = run_python_action(IMAGEROOT / "actions/restore-module/50configure", self.req)
        self.assertEqual(res["calls"]["tasks"], [])


if __name__ == "__main__":
    unittest.main()
