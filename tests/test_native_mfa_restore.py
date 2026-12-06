"""OFFLINE control-flow guards; these do NOT establish native NS8 acceptance."""
import importlib.util
from pathlib import Path
import unittest
import tempfile
import json
from types import SimpleNamespace
from unittest.mock import patch


class RecordingNative:
    """Offline recording fake, not a native execution backend."""
    def __init__(self):
        self.calls = []

    def api(self, action, payload=None):
        self.calls.append((action, payload))
        if action.endswith('list-nodes'):
            return {'nodes':[{'node_id':1,'vpn_ip_address':'10.5.4.1'}]}
        if action.endswith('add-backup-repository'):
            return {'id':'12345678-1234-4234-8234-123456789abc','password':'PRIVATE'}
        if action.endswith('list-backup-repositories'):
            return {'repositories':[{'id':'12345678-1234-4234-8234-123456789abc','provider':'cluster','url':'webdav:http://10.5.4.1:4694'}], 'password_exists':True}
        if action.endswith('add-backup'):
            return 7
        if action.endswith('list-backups'):
            return {'backups':[{'id':7,'repository':'12345678-1234-4234-8234-123456789abc','retention':2,'enabled':False,'instances':[{'module_id':'idp-reworked1','repository_path':'idp-reworked/12345678-1234-4234-8234-123456789abc'}]}]}
        raise AssertionError('unexpected fake API')

    def run(self, module, *args, data=None):
        self.calls.append((module,args))
        if args[0] == 'module-backup': return b''
        if 'pg_restore' in args: return b'TABLE public realm keycloak\nTABLE public credential keycloak'
        if 'snapshots' in args: return json.dumps([{'id':'a'*64,'time':'2026-12-06T03:00:00Z'}]).encode()
        if 'ls' in args: return b'\n'.join(json.dumps({'type':'file','path':'/'+p}).encode() for p in ['state/environment','state/passwords.env','state/idp.pg_dump'])
        if 'dump' in args: return b'PGDMP-private-real-format-fake-content'
        raise AssertionError('unexpected fake command')


def load():
    path = Path(__file__).parent/'ns8/mfa_restore.py'
    assert path.is_file(), 'native acceptance runner missing'
    spec = importlib.util.spec_from_file_location('native_restore', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OfflineGuards(unittest.TestCase):
    def test_explicit_mode_is_persisted_and_cannot_toggle_even_for_summary(self):
        m = load()
        for uninstrumented in (False, True):
            with self.subTest(uninstrumented=uninstrumented), tempfile.TemporaryDirectory() as directory:
                args = SimpleNamespace(module='idp-reworked7', evidence=directory,
                    insecure_disposable=False, ca=None, phase='prepare', uninstrumented=uninstrumented)
                runner = m.Runner(args, RecordingNative())
                expected = 'uninstrumented' if uninstrumented else 'instrumented'
                self.assertEqual(m.read_json(runner.path)['mode'], expected)
                self.assertEqual(m.Runner(args, RecordingNative()).s['mode'], expected)
                args.uninstrumented = not uninstrumented
                args.phase = 'summary'
                with self.assertRaisesRegex(m.GuardError, '^state_mode_mismatch$'):
                    m.Runner(args, RecordingNative())

    def test_legacy_state_is_instrumented_not_an_implicit_uninstrumented_opt_in(self):
        m = load()
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(module='idp-reworked1', evidence=directory,
                insecure_disposable=False, ca=None, phase='summary', uninstrumented=True)
            m.save_json(Path(directory)/'state.json', {'original':args.module, 'inflight':None})
            with self.assertRaisesRegex(m.GuardError, '^state_mode_mismatch$'):
                m.Runner(args, RecordingNative())

    def test_prepare_requires_complete_seams_by_default_and_none_for_uninstrumented(self):
        m = load()
        class FixtureReached(Exception): pass
        for uninstrumented, files, accepted in (
                (False, [], False), (False, ['one'], False), (False, ['all'], True),
                (True, [], True), (True, ['one'], False), (True, ['all'], False)):
            with self.subTest(mode=uninstrumented, files=files), tempfile.TemporaryDirectory() as directory:
                args = SimpleNamespace(module='idp-reworked7', evidence=directory,
                    insecure_disposable=False, ca=None, phase='prepare', uninstrumented=uninstrumented)
                class FixtureNative(RecordingNative):
                    def installed(self):
                        self.calls.append(('inventory', None))
                        return {'idp-reworked7':{'id':'idp-reworked7','node':'1','module':'idp-reworked'}}
                    def worker(self, module, op, **values):
                        self.calls.append((module, op))
                        if op == 'identity':
                            return {'uuid':'12345678-1234-4234-8234-123456789abc',
                                'cluster_uuid':'12345678-1234-4234-8234-123456789abc',
                                'host':'fixture.test', 'image':'clean-image',
                                'seams':files == ['all'], 'seam_files':files}
                        if op == 'prepare': raise FixtureReached()
                        raise AssertionError(op)
                native = FixtureNative()
                runner = m.Runner(args, native)
                with self.assertRaises(FixtureReached if accepted else m.GuardError):
                    runner.prepare()
                self.assertEqual(native.calls[0], ('inventory', None))
                self.assertEqual(any(c == ('idp-reworked7', 'prepare') for c in native.calls), accepted)

    def test_identity_worker_reports_partial_seams_instead_of_calling_them_absent(self):
        import io
        import sys
        import types
        m = load()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'bin').mkdir()
            (root/'bin/native-mfa-acceptance').write_text('partial seam')
            env = {'MODULE_UUID':'12345678-1234-4234-8234-123456789abc',
                   'IMAGE_URL':'fixture', 'POSTGRES_IMAGE':'fixture-pg'}
            agent = SimpleNamespace(read_envfile=lambda _:env,
                redis_connect=lambda:SimpleNamespace(hget=lambda *a:env['MODULE_UUID']))
            modules = {'agent':agent, 'kcadmin':types.ModuleType('kcadmin'),
                'idpmfa':types.ModuleType('idpmfa'), 'idprealm':types.ModuleType('idprealm')}
            output = io.StringIO()
            with patch.dict(sys.modules, modules), patch.dict(m.os.environ,
                    {'AGENT_INSTALL_DIR':directory, 'MODULE_ID':'idp-reworked7'}), \
                    patch.object(sys, 'stdin', io.StringIO('{"op":"identity"}')), \
                    patch.object(sys, 'stdout', output):
                exec(compile(m.WORKER, '<worker-offline>', 'exec'), {})
            self.assertEqual(json.loads(output.getvalue())['seam_files'], ['bin/native-mfa-acceptance'])

    def test_verify_uninstrumented_skips_only_probes_and_keeps_functional_guards(self):
        import base64
        import time
        m = load()
        ordered = ['after40_closed','temporary_init_closed','rotate_closed','revoked_before_open','opened']
        functional = {'restored_hostname', 'restore_rotated_epoch_ready', 'restore_online_offline_revoked',
            'restore_marker_removed', 'restore_preserved_same_otp_credential', 'old_unconsumed_code_denied',
            'old_online_refresh_denied', 'old_offline_refresh_denied', 'old_access_userinfo_denied',
            'old_browser_cookie_denied', 'fresh_access_token_new_epoch', 'fresh_password_totp_userinfo_succeeds'}
        for uninstrumented, fault in [(False, None), (False, 'missing_probe'), (True, None)] + [
                (True, f) for f in ('otp', 'online', 'offline', 'marker', 'epoch', 'code',
                                   'refresh', 'offline_refresh', 'access', 'cookie', 'fresh', 'claim')]:
            with self.subTest(uninstrumented=uninstrumented, fault=fault), tempfile.TemporaryDirectory() as directory:
                args = SimpleNamespace(module='idp-reworked7', evidence=directory,
                    insecure_disposable=False, ca=None, phase='verify', uninstrumented=uninstrumented)
                class VerifyNative(RecordingNative):
                    def installed(self):
                        self.calls.append(('inventory', None))
                        return {'idp-reworked8':{'id':'idp-reworked8','node':'1','module':'idp-reworked'}}
                    def worker(self, module, op, **kw):
                        self.calls.append((module, op))
                        if op == 'identity':
                            return {'uuid':'12345678-1234-4234-8234-123456789abc',
                                'cluster_uuid':'12345678-1234-4234-8234-123456789abc', 'host':'fixture.test',
                                'seams':not uninstrumented, 'seam_files':[] if uninstrumented else ['all']}
                        if op == 'status':
                            return {'policy':{'operational':True, 'epoch':'old' if fault == 'epoch' else 'new'},
                                'online':[{}] if fault == 'online' else [], 'offline':[{}] if fault == 'offline' else [],
                                'marker':fault == 'marker', 'otp':[] if fault == 'otp' else [{'id':'otp','type':'otp'}]}
                        if op == 'probes':
                            if uninstrumented: raise AssertionError('uninstrumented must not request probes')
                            return [] if fault == 'missing_probe' else [
                                {'point':p,'realm':'fixture.test','enabled':p=='opened','epoch':'new','online':0,'offline':0} for p in ordered]
                        raise AssertionError(op)
                def response(status=200, **values):
                    return SimpleNamespace(status_code=status, json=lambda:values)
                class OfflineBrowser:
                    def __init__(self, *a): pass
                    def exchange(self, code):
                        if code == 'old-code': return response(200 if fault == 'code' else 400)
                        claim = 'wrong' if fault == 'claim' else 'password_totp:new'
                        jwt = 'header.'+base64.urlsafe_b64encode(json.dumps({'ns8_mfa':claim}).encode()).decode().rstrip('=')+'.sig'
                        return response(400 if fault == 'fresh' else 200, access_token=jwt)
                    def refresh(self, token):
                        return response(200 if fault == ('offline_refresh' if token == 'old-offline' else 'refresh') else 400)
                    def info(self, token):
                        if token == 'old-access': return response(200 if fault == 'access' else 401)
                        return response(ns8_mfa='password_totp:new')
                    def session(self, cookies): return cookies
                    def authorize(self, session, **kw):
                        return SimpleNamespace(is_redirect=True, headers={'Location':m.REDIRECT+'?'+
                            ('code=BAD' if fault == 'cookie' else 'error=login_required')}), 'state'
                    def login(self): return None, 'fresh-code'
                native = VerifyNative()
                runner = m.Runner(args, native)
                runner.s.update(phase='restored', current='idp-reworked8', owned=['idp-reworked7','idp-reworked8'],
                    host='fixture.test', realm='fixture.test', client='fixture', epoch_before='old',
                    otp_before=[{'id':'otp','type':'otp'}], old_code_issued_at=time.time(),
                    old_access_expires_at=time.time()+3600, old_code='old-code', old_offline='old-offline',
                    old_tokens={'refresh_token':'old-refresh','access_token':'old-access'}, old_cookies=[])
                with patch.object(m, 'Browser', OfflineBrowser):
                    if fault:
                        with self.assertRaises(m.GuardError): runner.verify()
                        self.assertNotEqual(runner.s['phase'], 'verified')
                        continue
                    runner.verify()
                self.assertEqual(set(runner.s['assertions']), functional | (set() if uninstrumented else {
                    'observed_closed_after40_init_and_revoke_before_open'}))
                round_ = runner.s['verified_rounds'][0]
                self.assertEqual(round_['probe_points'], [] if uninstrumented else ordered)
                self.assertEqual(round_['internal_order_observed'], not uninstrumented)
                summary = runner.summary()
                self.assertEqual(summary['mode'], 'uninstrumented' if uninstrumented else 'instrumented')
                self.assertIn('uninstrumented' if uninstrumented else 'instrumented', summary['scope'])
                if uninstrumented:
                    self.assertTrue(any('internal ordering not observed' in limit for limit in summary['limits']))
                    self.assertFalse(any('test seams required' in limit for limit in summary['limits']))
                    self.assertFalse(list(Path(directory).glob('probes-*')))
                self.assertNotIn('old-access', json.dumps(summary))

    def test_reconcile_runs_native_post_start_before_read_only_policy_recheck(self):
        m = load()
        for fault in (None, 'epoch', 'post_start'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                args = SimpleNamespace(module='idp-reworked7', evidence=directory,
                    insecure_disposable=False, ca=None, phase='reconcile', uninstrumented=True)
                class ReconcileNative(RecordingNative):
                    def run(self, module, *args, data=None):
                        self.calls.append((module, args))
                        if fault == 'post_start': raise m.GuardError('native_command_failed')
                        return b''
                    def worker(self, module, op, **values):
                        self.calls.append((module, op))
                        self_outer.assertEqual(op, 'policy', 'No worker-held lock around native post-start')
                        self_outer.assertIn((module, ('keycloak-post-start',)), self.calls)
                        return {'operational':True, 'epoch':'changed' if fault == 'epoch' else 'stable'}
                self_outer = self
                native = ReconcileNative()
                runner = m.Runner(args, native)
                runner.s.update(phase='verified', realm='fixture.test', epoch_after='stable')
                def current_identity(module):
                    native.calls.append((module, 'inventory_identity'))
                    return {}, {}
                with patch.object(runner, 'identity', side_effect=current_identity):
                    if fault:
                        with self.assertRaises(m.GuardError): runner.reconcile()
                    else:
                        runner.reconcile()
                        self.assertEqual(runner.s['phase'], 'reconciled')
                        self.assertIn('ordinary_reconcile_epoch_stable', runner.s['assertions'])
                self.assertEqual(native.calls[:2], [('idp-reworked7', 'inventory_identity'),
                    ('idp-reworked7', ('keycloak-post-start',))])
                if fault == 'post_start':
                    self.assertEqual(len(native.calls), 2)
                    self.assertEqual(m.read_json(runner.path)['inflight'], 'native_post_start')
                else:
                    self.assertEqual(native.calls[2], ('idp-reworked7', 'policy'))

    def test_cli_uninstrumented_is_explicit_and_root_guard_still_applies(self):
        import contextlib
        import io
        m = load()
        output = io.StringIO()
        with patch.object(m.os, 'geteuid', return_value=1000), contextlib.redirect_stderr(output):
            self.assertEqual(m.main(['prepare', '--module', 'idp-reworked7', '--evidence', '/root/private-uninstrumented',
                '--uninstrumented']), 1)
        self.assertEqual(json.loads(output.getvalue())['reason'], 'guest_root_required')
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            self.assertEqual(m.main(['stage-seams', '--uninstrumented', '--target', '/not-used']), 1)
        self.assertEqual(json.loads(output.getvalue())['reason'], 'uninstrumented_state_phases_only')

    def test_uninstrumented_native_restore_still_requires_new_id_and_same_uuid_readbacks(self):
        m = load()
        original_uuid = '12345678-1234-4234-8234-123456789abc'
        changed_uuid = '87654321-1234-4234-8234-123456789abc'
        for fault in (None, 'returned_uuid', 'installed_uuid', 'reused_id'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                args = SimpleNamespace(module='idp-reworked7', evidence=directory,
                    insecure_disposable=False, ca=None, phase='restore', uninstrumented=True)
                class RestoreNative(RecordingNative):
                    def __init__(self):
                        super().__init__()
                        self.modules = {'idp-reworked7'}
                    def installed(self):
                        self.calls.append(('inventory', None))
                        return {mid:{'id':mid,'node':'1','module':'idp-reworked'} for mid in self.modules}
                    def worker(self, module, op, **kw):
                        self.calls.append((module, op))
                        self_outer.assertEqual(op, 'identity')
                        uid = changed_uuid if module == 'idp-reworked8' and fault == 'installed_uuid' else original_uuid
                        return {'uuid':uid, 'cluster_uuid':uid, 'seams':False, 'seam_files':[]}
                    def api(self, action, payload=None):
                        self.calls.append((action, payload))
                        if action == 'cluster/remove-module':
                            assert payload is not None
                            self.modules.remove(payload['module_id'])
                            return {}
                        if action == 'cluster/restore-module':
                            new = 'idp-reworked7' if fault == 'reused_id' else 'idp-reworked8'
                            self.modules.add(new)
                            return {'module_id':new, 'module_uuid':changed_uuid if fault == 'returned_uuid' else original_uuid}
                        raise AssertionError(action)
                self_outer = self
                native = RestoreNative()
                runner = m.Runner(args, native)
                runner.s.update(phase='backed_up', repository='repo', backup_path='idp-reworked/'+original_uuid,
                    snapshot='a'*64, node=1, uuid=original_uuid)
                if fault:
                    with self.assertRaises(m.GuardError): runner.restore()
                else:
                    runner.restore()
                    self.assertEqual(runner.current(), 'idp-reworked8')
                    self.assertIn('restore_returned_same_uuid', runner.s['assertions'])
                    self.assertIn('restored_environment_cluster_uuid_match', runner.s['assertions'])
                self.assertEqual(native.modules, {'idp-reworked7' if fault == 'reused_id' else 'idp-reworked8'})
                restore_payload = next(p for action,p in native.calls if action == 'cluster/restore-module')
                self.assertIs(restore_payload['replace'], False)

    def test_backup_uses_native_envelopes_and_explicit_integer_retention(self):
        m = load()
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(module='idp-reworked1', evidence=directory, insecure_disposable=False, ca=None, phase='backup')
            native = RecordingNative()
            runner = m.Runner(args, native)
            runner.s.update(phase='prepared', node=1, realm='fixture.test', uuid='12345678-1234-4234-8234-123456789abc')
            with patch.object(runner, 'identity', return_value=({}, {'postgres_image':'fixture-image'})):
                runner.backup()
            self.assertEqual(runner.s['phase'], 'backed_up')
            self.assertIn('restic_archive_validated_with_native_pg_restore', runner.s['assertions'])
            payload = next(p for a,p in native.calls if a == 'cluster/add-backup')
            self.assertIs(type(payload['retention']), int)
            self.assertIs(payload['enabled'], False)
            self.assertIn(('idp-reworked1', ('module-backup','7')), native.calls)
            self.assertNotIn('PRIVATE', json.dumps(runner.summary()))
            self.assertIs(runner.s['repository_reused'], False)
            self.assertEqual(runner.s['repository_password'], 'PRIVATE')
            self.assertEqual(sum(a == 'cluster/add-backup-repository' for a, _ in native.calls), 1)

    def test_explicit_owned_repository_reuse_never_creates_repository_or_requires_password(self):
        m = load()
        with tempfile.TemporaryDirectory() as directory:
            repo_id = '12345678-1234-4234-8234-123456789abc'
            args = SimpleNamespace(module='idp-reworked1', evidence=directory,
                insecure_disposable=False, ca=None, phase='backup', reuse_owned_repository=repo_id)
            native = RecordingNative()
            runner = m.Runner(args, native)
            runner.s.update(phase='prepared', node=1, realm='fixture.test', uuid=repo_id)
            with patch.object(runner, 'identity', return_value=({}, {'postgres_image':'fixture-image'})):
                runner.backup()
            self.assertEqual(runner.s['phase'], 'backed_up')
            self.assertNotIn('repository_password', m.read_json(runner.path))
            self.assertIs(m.read_json(runner.path)['repository_reused'], True)
            self.assertIs(runner.summary()['repository_reused'], True)
            self.assertFalse(any(a.startswith('cluster/') and 'repository' in a and
                not a.startswith('cluster/list-') for a, _ in native.calls))
            self.assertLess(next(i for i, c in enumerate(native.calls) if c[0] == 'cluster/list-backup-repositories'),
                next(i for i, c in enumerate(native.calls) if c[0] == 'cluster/add-backup'))
            args.phase = 'summary'
            args.reuse_owned_repository = None
            reloaded = m.Runner(args, RecordingNative())
            self.assertEqual(reloaded.s['repository'], repo_id)
            self.assertIs(reloaded.s['repository_reused'], True)
            self.assertEqual(reloaded.s['mode'], 'instrumented')

    def test_reuse_repository_rejects_mismatches_duplicates_and_malformed_before_any_mutation(self):
        m = load()
        good = {'id':'12345678-1234-4234-8234-123456789abc', 'provider':'cluster',
                'url':'webdav:http://10.5.4.1:4694'}
        other = '87654321-1234-4234-8234-123456789abc'
        cases = [
            {'repositories':[]},
            {'repositories':[dict(good, id=other)]},
            {'repositories':[dict(good, provider='s3')]},
            {'repositories':[dict(good, url='webdav:http://10.5.99.1:4694')]},
            {'repositories':[dict(good, url=good['url']+'/')]},
            {'repositories':[good, good]},
            {'repositories':[good, dict(good, id=other)]},
            {'repositories':[good, dict(good, provider='s3')]},
            {'repositories':[None]}, {'repositories':[[]]}, {'repositories':[{}]},
            {'repositories':[dict(good, id='bad')]},
            {'repositories':[good, 'malformed']},
            {'repositories':{}}, [], None,
        ]
        for destinations in cases:
            with self.subTest(destinations=destinations), tempfile.TemporaryDirectory() as directory:
                args = SimpleNamespace(module='idp-reworked1', evidence=directory,
                    insecure_disposable=False, ca=None, phase='backup', reuse_owned_repository=good['id'])
                class BadRepositories(RecordingNative):
                    def api(self, action, payload=None):
                        if action == 'cluster/list-backup-repositories':
                            self.calls.append((action, payload))
                            return destinations
                        return super().api(action, payload)
                native = BadRepositories()
                runner = m.Runner(args, native)
                runner.s.update(phase='prepared', node=1, realm='fixture.test', uuid=good['id'])
                with patch.object(runner, 'identity', return_value=({}, {'postgres_image':'fixture-image'})):
                    with self.assertRaises(m.GuardError): runner.backup()
                self.assertFalse(any(a.startswith('cluster/') and not a.startswith('cluster/list-')
                    for a, _ in native.calls))
                self.assertNotEqual(runner.s['phase'], 'backed_up')
                self.assertIsNone(runner.s.get('inflight'))

    def test_reuse_uses_current_node_vpn_and_keeps_uninstrumented_mode(self):
        m = load()
        class CurrentVPN(RecordingNative):
            def api(self, action, payload=None):
                result = super().api(action, payload)
                if action == 'cluster/list-nodes':
                    result['nodes'][0]['vpn_ip_address'] = '10.77.3.8'
                if action == 'cluster/list-backup-repositories':
                    result['repositories'][0]['url'] = 'webdav:http://10.77.3.8:4694'
                    result['repositories'].append({'id':'87654321-1234-4234-8234-123456789abc',
                        'provider':'s3', 'url':'s3:unrelated'})
                return result
        with tempfile.TemporaryDirectory() as directory:
            repo_id = '12345678-1234-4234-8234-123456789abc'
            args = SimpleNamespace(module='idp-reworked1', evidence=directory,
                insecure_disposable=False, ca=None, phase='backup', uninstrumented=True,
                reuse_owned_repository=repo_id)
            native = CurrentVPN()
            runner = m.Runner(args, native)
            runner.s.update(phase='prepared', node=1, realm='fixture.test', uuid=repo_id)
            with patch.object(runner, 'identity', return_value=({}, {'postgres_image':'fixture-image'})):
                runner.backup()
            self.assertEqual(runner.s['phase'], 'backed_up')
            args.phase = 'restore'
            args.reuse_owned_repository = None
            self.assertEqual(m.Runner(args, native).s['mode'], 'uninstrumented')
            self.assertFalse(any(a == 'cluster/add-backup-repository' for a, _ in native.calls))

    def test_reuse_option_is_backup_only_and_uuid_is_validated_before_native_calls(self):
        import contextlib
        import io
        m = load()
        for phase, value, reason in [('backup', v, 'uuid_shape') for v in
                ('bad', '', '12345678123442348234123456789abc', 7)] + [
                (p, '12345678-1234-4234-8234-123456789abc', 'reuse_repository_backup_only')
                for p in ('prepare', 'restore', 'verify', 'reconcile', 'repeat', 'cleanup', 'summary')]:
            with self.subTest(phase=phase, value=value), tempfile.TemporaryDirectory() as directory:
                args = SimpleNamespace(module='idp-reworked1', evidence=directory,
                    insecure_disposable=False, ca=None, phase=phase, reuse_owned_repository=value)
                native = RecordingNative()
                with self.assertRaisesRegex(m.GuardError, '^'+reason+'$'):
                    m.Runner(args, native)
                self.assertEqual(native.calls, [])
                self.assertFalse((Path(directory)/'state.json').exists())
        for phase in ('stage-seams', 'probe-db', 'probe-init', 'probe-post'):
            output = io.StringIO()
            with contextlib.redirect_stderr(output), patch.object(m, 'stage_seams') as stage:
                self.assertEqual(m.main([phase, '--reuse-owned-repository',
                    '12345678-1234-4234-8234-123456789abc']), 1)
            self.assertEqual(json.loads(output.getvalue())['reason'], 'reuse_repository_backup_only')
            stage.assert_not_called()

    def test_cli_accepts_reuse_for_backup_and_dispatches_explicit_value(self):
        import contextlib
        import io
        m = load()
        repo_id = '12345678-1234-4234-8234-123456789abc'
        with tempfile.TemporaryDirectory() as directory, patch.object(m.os, 'geteuid', return_value=0), \
                patch.object(m, 'Runner') as runner, patch.object(m, 'save_json'), \
                contextlib.redirect_stdout(io.StringIO()):
            runner.return_value.summary.return_value = {'scope':'offline-dispatch'}
            runner.return_value.directory = Path(directory)
            self.assertEqual(m.main(['backup', '--module', 'idp-reworked1', '--evidence', directory,
                '--reuse-owned-repository', repo_id]), 0)
            self.assertEqual(runner.call_args.args[0].reuse_owned_repository, repo_id)
            runner.return_value.backup.assert_called_once_with()

    def test_reuse_does_not_clear_existing_inflight_barrier(self):
        m = load()
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(module='idp-reworked1', evidence=directory,
                insecure_disposable=False, ca=None, phase='backup')
            runner = m.Runner(args, RecordingNative())
            runner.s.update(phase='prepared', inflight='add_repository')
            runner.save()
            args.reuse_owned_repository = '12345678-1234-4234-8234-123456789abc'
            native = RecordingNative()
            with self.assertRaisesRegex(m.GuardError, '^interrupted_mutation_inspect_state$'):
                m.Runner(args, native)
            self.assertEqual(native.calls, [])
            self.assertEqual(m.read_json(runner.path)['inflight'], 'add_repository')

    def test_sql_probe_never_starts_systemd_pod_or_keycloak(self):
        m = load()
        calls = []
        def record(args, **kw):
            calls.append(args)
            if 'psql' in args: return b'fixture.test|f\n'
            return b''
        with patch.object(m, 'command', side_effect=record), patch.object(m, 'append_probe'), patch.object(m.Path,'is_file',return_value=True):
            with patch.dict(m.os.environ, {'POSTGRES_IMAGE':'fixture-pg-image'}):
                m.probe_db()
        self.assertFalse(any('systemctl' in c for c in calls), 'postgres.service pulls idp.service Wants=keycloak!')
        self.assertTrue(any('--network=none' in c for c in calls))

    def test_restore_refuses_untracked_existing_foreign_id_in_output(self):
        m = load()
        class ForeignResult(RecordingNative):
            def installed(self):
                return {'idp-reworked88':{'id':'idp-reworked88','node':'1','module':'idp-reworked'}}
            def api(self, action, payload=None):
                if action.endswith('/restore-module'):
                    return {'module_id':'idp-reworked88','module_uuid':'12345678-1234-4234-8234-123456789abc'}
                return super().api(action,payload)
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(module='idp-reworked1', evidence=directory, insecure_disposable=False, ca=None, phase='restore')
            runner = m.Runner(args, ForeignResult())
            runner.s.update(phase='backed_up', repository='repo', backup_path='path', snapshot='a'*64, node=1, uuid='12345678-1234-4234-8234-123456789abc')
            with patch.object(runner,'remove_owned'), patch.object(runner,'identity',return_value=({}, {'uuid':runner.s['uuid']})):
                with self.assertRaisesRegex(m.GuardError,'restore_returned_existing_foreign_id'):
                    runner.restore()
            self.assertNotIn('idp-reworked88', runner.s['owned'])

    def test_worker_is_syntax_valid_and_uses_installed_helpers(self):
        m = load()
        compile(m.WORKER, '<native-worker>', 'exec')
        self.assertIn("os.environ['AGENT_INSTALL_DIR']", m.WORKER)
        self.assertNotIn('types.ModuleType', m.WORKER)

    def test_private_state_permissions_symlink_and_redaction(self):
        m = load()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'state.json'
            m.save_json(path, {'password':'DO-NOT-PRINT'})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(m.read_json(path)['password'], 'DO-NOT-PRINT')
            link = Path(directory)/'linked'
            link.symlink_to(path)
            with self.assertRaises((m.GuardError, OSError)):
                m.save_json(link, {})
            Path(directory).chmod(0o755)
            with self.assertRaisesRegex(m.GuardError, 'evidence_not_private'):
                m.private_directory(directory)
            Path(directory).chmod(0o700)

    def test_native_command_failure_never_exposes_native_output(self):
        m = load()
        process = SimpleNamespace(returncode=1, stdout=b'PASSWORD', stderr=b'BEARER-SECRET')
        with patch.object(m.subprocess, 'run', return_value=process):
            with self.assertRaisesRegex(m.GuardError, '^native_command_failed$'):
                m.command(['not-executed'])
        with patch.object(m,'command', return_value=b'null') as run:
            self.assertIsNone(m.Native().api('cluster/list-installed-modules', None))
            self.assertEqual(run.call_args.args[1], b'null')
            self.assertEqual(run.call_args.args[0][-2:], ['--data','-'])

    def test_interrupted_mutation_remains_blocked_but_summary_is_readable(self):
        m = load()
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(module='idp-reworked1',evidence=directory,insecure_disposable=False,ca=None,phase='restore')
            runner = m.Runner(args, RecordingNative())
            def fail(): raise m.GuardError('fixed_failure')
            with self.assertRaises(m.GuardError): runner.mutate('restore',fail)
            self.assertEqual(m.read_json(runner.path)['inflight'], 'restore')
            with self.assertRaisesRegex(m.GuardError,'interrupted_mutation'):
                m.Runner(args,RecordingNative())
            args.phase='summary'
            summary=m.Runner(args,RecordingNative()).summary()
            self.assertNotIn('password',summary)

    def test_missing_probe_and_reopened_or_unrevoked_realm_are_not_acceptance(self):
        m = load()
        points=['after40_closed','temporary_init_closed','rotate_closed','revoked_before_open','opened']
        good=[{'point':p,'realm':'fixture.test','enabled':p=='opened','epoch':'fresh','online':0,'offline':0} for p in points]
        self.assertEqual(m.check_probes(good,'fixture.test','fresh'), points)
        for rows in (good[1:], list(reversed(good)), [dict(r,enabled=True) for r in good], [dict(r,offline=1) for r in good]):
            with self.assertRaises(m.GuardError): m.check_probes(rows,'fixture.test','fresh')

    def test_only_explicit_http_denial_not_outage_is_revocation(self):
        m = load()
        for code in (400,401,403): m.denied(SimpleNamespace(status_code=code))
        for code in (200,302,404,500,503):
            with self.assertRaises(m.GuardError): m.denied(SimpleNamespace(status_code=code))
        for bad in (True,False,'1',0,-1,None):
            with self.assertRaises(m.GuardError): m.positive(bad)
        self.assertEqual(m.positive(1),1)

    def test_staging_retains_native_programs_and_refuses_repeat(self):
        m = load()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'copy'
            (root/'bin').mkdir(parents=True)
            (root/'actions/restore-module').mkdir(parents=True)
            for name in ('keycloak-init','keycloak-post-start'):
                (root/'bin'/name).write_text('#!/usr/bin/python3\n# native original '+name+'\n')
            (root/'actions/restore-module/40restore_database').write_text('# native SQL restore\n')
            result=m.stage_seams(root)
            self.assertIs(result['production_claim'],False)
            self.assertIn('native original', (root/'bin/keycloak-init.native-original').read_text())
            self.assertIn('probe-init', (root/'bin/keycloak-init').read_text())
            self.assertIn('probe-db', (root/'actions/restore-module/45native-mfa-probe').read_text())
            self.assertEqual((root/'bin/native-mfa-acceptance').stat().st_mode & 0o777,0o755)
            with self.assertRaisesRegex(m.GuardError,'seams_already_staged'): m.stage_seams(root)

    def test_unowned_module_never_reaches_native_delete(self):
        m=load()
        with tempfile.TemporaryDirectory() as directory:
            args=SimpleNamespace(module='idp-reworked1',evidence=directory,insecure_disposable=False,ca=None,phase='cleanup')
            native=RecordingNative();runner=m.Runner(args,native)
            with self.assertRaisesRegex(m.GuardError,'unowned_module_removal'): runner.remove_owned('idp-reworked99')
            self.assertEqual(native.calls,[])
            for bad in ('traefik1','idp-reworked0','../idp-reworked1','idp-reworked1;id'):
                with self.assertRaises(m.GuardError):m.module_id(bad)

    def test_inventory_rejects_bad_shapes_and_duplicate_ids(self):
        m = load()
        self.assertEqual(m.inventory({'registry/idp': [{'id': 'idp-reworked1', 'node': '1', 'module': 'idp-reworked'}]})['idp-reworked1']['node'], '1')
        for value in ([], {'idp1': {}}, {'x': [{'id': 'idp1', 'node': 1}]}, {'x': [{'id':'idp1','node':'1','module':'idp'}]*2}):
            with self.assertRaises(m.GuardError):
                m.inventory(value)
