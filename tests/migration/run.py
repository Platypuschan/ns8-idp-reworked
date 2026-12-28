#!/usr/bin/env python3
"""Real-runtime acceptance of imageroot/update-module.d/75postgres-alpine.

Opt-in (needs rootless podman and a systemd user manager, ~3 min per case):

    python3 tests/migration/run.py [--hook PATH] [--cases race,stopped,recover,...]

What is real: the repository hook and module-dump-state/40restore_database,
the unit files imageroot/systemd/user/{idp,postgres,keycloak,keycloak-init}
(paths substituted, `runagent` calls removed), the systemd user manager that
runs them (Restart=always, BindsTo, Condition...), PostgreSQL 18.7 Debian
(old) and the pinned runtime image (new, read from IDP_POSTGRES_IMAGE or the
published pin), the pinned Keycloak image, and the admin REST API used both as
the concurrent writer and for the final login.
What is adapted: names are the production names, so the run refuses to start if
they already exist; ns8-agent.json is pre-created (keycloak-init skipped);
failure injection wraps `podman` for the hook only (single shot).
The old Keycloak is the same pinned image as the new one (only the database
server changes).
"""
import argparse, concurrent.futures, json, os, pathlib, re, secrets, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request, urllib.error

REPO = pathlib.Path(__file__).resolve().parents[2]
IMAGEROOT = REPO / 'imageroot'
UNITDIR = pathlib.Path.home() / '.config/systemd/user'
OLD_PG = os.environ.get('IDP_OLD_POSTGRES_IMAGE', 'docker.io/library/postgres:18.7-trixie')
NEW_PG = os.environ.get('IDP_POSTGRES_IMAGE', 'ghcr.io/platypuschan/idp-reworked-runtime/postgres@sha256:5ecb3757275398f095dfaf02b1963b80d37de6bb77d8da93f65a5c6c2c17c345')
KC_IMAGE = os.environ.get('IDP_KEYCLOAK_IMAGE', 'ghcr.io/platypuschan/idp-reworked-keycloak@sha256:802530a07e37b588093ce0b1db2915a64d6037e9224451864681d5a5f082c7e3')
WORK = pathlib.Path(os.environ.get('IDP_MIGRATION_WORK', str(REPO.parent / 'run-migration')))
UNITS = ['idp.service', 'postgres.service', 'keycloak.service', 'keycloak-init.service']
ADMIN_PW = 'fixture-admin-' + secrets.token_hex(4)


def sh(*a, **kw):
    kw.setdefault('capture_output', True); kw.setdefault('text', True)
    return subprocess.run(a, **kw)


def sc(*a):
    return sh('systemctl', '--user', *a)


def active(unit):
    return sc('is-active', unit).stdout.strip()


class Fixture:
    def __init__(self, case, hook):
        self.case, self.hook = case, pathlib.Path(hook)
        self.dir = WORK / f'{case}-{int(time.time())}'
        self.state = self.dir / 'state'
        self.port = self.free_port()
        self.acked, self.stop_writer = [], threading.Event()
        self.log = []
        self.failures = []

    @staticmethod
    def free_port():
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0)); return s.getsockname()[1]

    def check(self, ok, msg):
        self.log.append(('PASS' if ok else 'FAIL', msg))
        if not ok: self.failures.append(msg)
        print(('PASS ' if ok else 'FAIL ') + msg, flush=True)

    # ---- environment -------------------------------------------------
    def preflight(self):
        busy = []
        if sh('podman', 'volume', 'exists', 'pgdata').returncode == 0: busy.append('volume pgdata')
        for kind, n in (('container', 'postgres'), ('container', 'keycloak'), ('pod', 'idp')):
            if sh('podman', kind, 'exists', n).returncode == 0: busy.append(f'{kind} {n}')
        for u in UNITS:
            if (UNITDIR / u).exists(): busy.append(f'unit {u}')
        if busy: sys.exit('refusing to run, production names are in use: ' + ', '.join(busy))

    def install(self):
        self.state.mkdir(parents=True)
        (self.dir / 'outbox').mkdir(); (self.state / 'guardian').mkdir()
        (self.state / 'guardian/runtime.env').write_text('')
        (self.state / 'ns8-agent.json').write_text('{}')
        (self.state / 'passwords.env').write_text(f'POSTGRES_PASSWORD=fixture-pg\nKC_DB_PASSWORD=fixture-pg\nKC_BOOTSTRAP_ADMIN_USERNAME=admin\nKC_BOOTSTRAP_ADMIN_PASSWORD={ADMIN_PW}\n')
        (self.state / 'passwords.env').chmod(0o600)
        self.write_env(OLD_PG)
        UNITDIR.mkdir(parents=True, exist_ok=True)
        for u in UNITS:
            text = (IMAGEROOT / 'systemd/user' / u).read_text()
            text = text.replace('%E/state', str(self.state)).replace('%E/etc', str(IMAGEROOT / 'etc')).replace('%h/.local/share/idp-guardian-outbox', str(self.dir / 'outbox'))
            text = '\n'.join(l for l in text.splitlines() if 'runagent' not in l or l.startswith('ExecStart=runagent'))
            text = text.replace('ExecStart=runagent keycloak-init', 'ExecStart=/bin/true')
            (UNITDIR / u).write_text(text + '\n')
        sc('daemon-reload')

    def write_env(self, pg):
        (self.state / 'environment').write_text(f'IDP_HOSTNAME=fixture.invalid\nTCP_PORT={self.port}\nPOSTGRES_IMAGE={pg}\nIDP_REWORKED_KEYCLOAK_IMAGE={KC_IMAGE}\n')

    def cleanup(self):
        self.stop_writer.set()
        sc('stop', *UNITS)
        for u in UNITS:
            (UNITDIR / u).unlink(missing_ok=True)
        sc('daemon-reload'); sc('reset-failed')
        for n in ('keycloak', 'postgres', 'restore-db', 'keycloak-init'):
            sh('podman', 'rm', '-f', '--volumes', n)
        sh('podman', 'pod', 'rm', '-f', 'idp')
        sh('podman', 'volume', 'rm', '--force', 'pgdata')
        gone = all(sh('podman', k, 'exists', n).returncode != 0 for k, n in (('volume', 'pgdata'), ('container', 'postgres'), ('container', 'keycloak'), ('pod', 'idp'))) and not any((UNITDIR / u).exists() for u in UNITS)
        self.check(gone, 'cleanup: volume/containers/pod/units removed')

    # ---- keycloak REST ------------------------------------------------
    def api(self, method, path, body=None, token=None, form=None):
        url = f'http://127.0.0.1:{self.port}{path}'
        data = urllib.parse.urlencode(form).encode() if form else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(url, data=data, method=method)
        if token: req.add_header('Authorization', 'Bearer ' + token)
        if body is not None: req.add_header('Content-Type', 'application/json')
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read(); return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            return e.code, None

    def token(self):
        st, js = self.api('POST', '/realms/master/protocol/openid-connect/token', form=dict(grant_type='password', client_id='admin-cli', username='admin', password=ADMIN_PW))
        return js['access_token'] if st == 200 else None

    def wait_keycloak(self, timeout=300):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if self.token(): return True
            except Exception: pass
            time.sleep(2)
        return False

    def writer(self):
        tok, tok_at, i = None, 0, 0
        while not self.stop_writer.is_set():
            try:
                if time.time() - tok_at > 20:
                    tok, tok_at = self.token(), time.time()
                name = f'w{i:05d}'
                st, _ = self.api('POST', '/admin/realms/master/users', {'username': name, 'enabled': True}, token=tok)
                if st == 201: self.acked.append(name)
                i += 1
            except Exception:
                time.sleep(0.05)
            time.sleep(0.02)

    def users(self):
        tok = self.token()
        st, js = self.api('GET', '/admin/realms/master/users?max=100000&briefRepresentation=true', token=tok)
        return {u['username'] for u in js} if st == 200 else None

    # ---- hook ---------------------------------------------------------
    def shim(self):
        b = self.dir / 'shim'; b.mkdir(exist_ok=True)
        p = b / 'podman'
        p.write_text(f'''#!/usr/bin/env python3
import os,subprocess,sys,time,pathlib
a=sys.argv[1:];st=pathlib.Path({str(self.state)!r})
if a[:1]==['run'] and any('--name=restore-db' in x for x in a):
    if (st/'inject-fail-run').exists():
        (st/'inject-fail-run').unlink(); print('injected: restore container cannot start',file=sys.stderr); sys.exit(42)
    if (st/'inject-partial').exists():
        (st/'inject-partial').unlink()
        proc=subprocess.Popen(['/usr/bin/podman',*a],stdin=sys.stdin)
        for _ in range(600):
            r=subprocess.run(['/usr/bin/podman','volume','inspect','pgdata','--format','{{{{.Mountpoint}}}}'],capture_output=True,text=True)
            if r.returncode==0 and list(pathlib.Path(r.stdout.strip()).glob('*/docker/PG_VERSION')): break
            time.sleep(0.1)
        subprocess.run(['/usr/bin/podman','kill','restore-db'],capture_output=True)
        proc.wait(); print('injected: restore container killed after volume init',file=sys.stderr); sys.exit(137)
os.execv('/usr/bin/podman',['/usr/bin/podman',*a])
''')
        p.chmod(0o755)
        # failure injection for the final dump (before the archive exists)
        d = b / 'module-dump-state'
        d.write_text(f'''#!/bin/bash
if [[ -f {str(self.state)}/inject-dump-fail ]]; then rm -f {str(self.state)}/inject-dump-fail; echo 'injected: dump fails' >&2; exit 42; fi
exec {str(IMAGEROOT / 'bin' / 'module-dump-state')} "$@"
''')
        d.chmod(0o755)
        return b

    def run_hook(self, watch=True):
        env = dict(os.environ, PATH=f'{self.shim()}:{IMAGEROOT / "bin"}:{os.environ["PATH"]}', AGENT_INSTALL_DIR=str(IMAGEROOT))
        for line in (self.state / 'environment').read_text().splitlines():
            k, _, v = line.partition('='); env[k] = v
        events = {'kc_active_after_phase': False, 'restart_attempts': 0, 'phase_seen': False}
        done = threading.Event()

        def watcher():
            while not done.is_set():
                if (self.state / 'postgres-alpine.phase').exists():
                    events['phase_seen'] = True
                    if active('keycloak.service') in ('inactive', 'failed'):
                        sc('start', 'keycloak.service'); events['restart_attempts'] += 1
                        time.sleep(0.3)
                    if active('keycloak.service') == 'active': events['kc_active_after_phase'] = True
                time.sleep(0.1)
        t = threading.Thread(target=watcher); t.start() if watch else None
        p = subprocess.run(['bash', str(self.hook)], cwd=self.state, env=env, capture_output=True, text=True, timeout=900)
        done.set()
        if watch: t.join()
        (self.dir / f'hook-{int(time.time()*1000)}.log').write_text(p.stderr + p.stdout)
        return p, events

    def start_old(self):
        sc('start', 'idp.service')
        self.check(self.wait_keycloak(), 'old stack (Debian PostgreSQL + real Keycloak) is up and admin login works')
        tok = self.token()
        for i in range(30):
            self.api('POST', '/admin/realms/master/users', {'username': f'base{i:03d}', 'enabled': True}, token=tok)
        return {f'base{i:03d}' for i in range(30)}

    def final_checks(self, expect, label):
        # the module comes up with the new units/images, as 80restart would do
        sc('start', 'idp.service')
        up = self.wait_keycloak()
        self.check(up, f'{label}: Keycloak starts on the migrated database and the pre-update admin password logs in')
        if not up: return
        env = (self.state / 'environment').read_text()
        pg_img = sh('podman', 'inspect', 'postgres', '--format', '{{.ImageName}}').stdout.strip()
        self.check(NEW_PG.split('@')[-1] in sh('podman', 'inspect', 'postgres', '--format', '{{.ImageDigest}} {{.ImageName}}').stdout, f'{label}: running database container uses the final runtime pin ({pg_img})')
        have = self.users()
        missing = sorted(expect - (have or set()))
        self.check(have is not None and not missing, f'{label}: all {len(expect)} acknowledged users present after migration (missing={missing[:5]}, {len(missing)} total)')
        self.check((self.state / 'postgres-alpine').exists() and not (self.state / 'postgres-alpine.phase').exists(), f'{label}: marker set, phase removed')
        self.check(not (self.state / 'idp.pg_dump.original').exists(), f'{label}: original archive removed only after verified import')


def case_race(fx):
    base = fx.start_old()
    w = threading.Thread(target=fx.writer); w.start()
    time.sleep(3)
    n_before = len(fx.acked)
    fx.write_env(NEW_PG)
    p, ev = fx.run_hook()
    fx.stop_writer.set(); w.join()
    fx.check(n_before > 5 and len(fx.acked) > n_before, f'concurrent writer was committing through the hook ({len(fx.acked)} acknowledged users)')
    fx.check(p.returncode == 0, f'hook exit 0 (got {p.returncode}; {p.stderr[-300:] if p.returncode else ""})')
    fx.check(ev['phase_seen'] and ev['restart_attempts'] > 0 and not ev['kc_active_after_phase'], f'writer restart attempts during cutover were refused (attempts={ev["restart_attempts"]}, ever active={ev["kc_active_after_phase"]})')
    fx.final_checks(base | set(fx.acked), 'race')


def case_stopped(fx):
    base = fx.start_old()
    sc('stop', *UNITS)
    fx.check(sh('podman', 'container', 'exists', 'postgres').returncode != 0, 'stopped start state: no postgres container')
    fx.write_env(NEW_PG)
    p, ev = fx.run_hook()
    fx.check(p.returncode == 0, f'hook exit 0 (got {p.returncode}; {p.stderr[-300:] if p.returncode else ""})')
    fx.check(not ev['kc_active_after_phase'], 'Keycloak never started while only the database was needed')
    fx.check(all(active(u) in ('inactive', 'failed') for u in ('keycloak.service', 'postgres.service')), 'module stays stopped as before the update')
    fx.final_checks(base, 'stopped')


def case_recover(fx):
    base = fx.start_old()
    w = threading.Thread(target=fx.writer); w.start(); time.sleep(2)
    fx.write_env(NEW_PG)
    (fx.state / 'inject-fail-run').touch()
    p, ev = fx.run_hook()
    fx.stop_writer.set(); w.join()
    expect = base | set(fx.acked)
    orig = fx.state / 'idp.pg_dump.original'
    fx.check(p.returncode != 0, f'interrupt before new volume exists: hook fails (exit {p.returncode})')
    fx.check(orig.exists() and not (fx.state / 'postgres-alpine').exists() and (fx.state / 'postgres-alpine.phase').exists(), 'original archive and phase kept, no marker')
    sha1 = sh('sha256sum', str(orig)).stdout.split()[0]
    fx.check(sh('podman', 'volume', 'exists', 'pgdata').returncode != 0, 'state after failure: pgdata volume is gone (the dangerous state)')
    fx.check(oct(orig.stat().st_mode & 0o777) == '0o400', 'original archive is read-only (0400)')
    # second interruption: after the new volume was created
    (fx.state / 'inject-partial').touch()
    p, ev = fx.run_hook(watch=False)
    fx.check(p.returncode != 0 and not (fx.state / 'postgres-alpine').exists(), f'interrupt after volume init: hook fails, no marker (exit {p.returncode})')
    fx.check(sh('podman', 'volume', 'exists', 'pgdata').returncode == 0, 'state after failure: partially initialized pgdata exists')
    fx.check(sh('sha256sum', str(orig)).stdout.split()[0] == sha1, 'original archive unchanged after both interruptions')
    ok_start = sc('start', 'keycloak.service'); time.sleep(1)
    fx.check(active('keycloak.service') not in ('active', 'activating'), 'Keycloak refuses to start on the unfinished migration (reboot/restart safety)')
    # third run recovers from the archive
    p, ev = fx.run_hook(watch=False)
    fx.check(p.returncode == 0, f'repeated recovery from the original succeeds (exit {p.returncode}; {p.stderr[-300:] if p.returncode else ""})')
    fx.final_checks(expect, 'recover')
    p, _ = fx.run_hook(watch=False)
    fx.check(p.returncode == 0 and 'Moving the Keycloak database' not in p.stderr, 'hook after completion is a no-op')


def _prearchive(fx, was_running):
    label = 'prearchive-running' if was_running else 'prearchive-stopped'
    base = fx.start_old()
    if not was_running:
        sc('stop', *UNITS)
    fx.write_env(NEW_PG)
    (fx.state / 'inject-dump-fail').touch()
    p, _ = fx.run_hook(watch=False)
    phase = (fx.state / 'postgres-alpine.phase').read_text() if (fx.state / 'postgres-alpine.phase').exists() else ''
    fx.check(p.returncode == 42, f'{label}: dump fails before any archive exists (exit {p.returncode})')
    fx.check(not (fx.state / 'idp.pg_dump.original').exists(), f'{label}: no archive yet')
    fx.check(f'was_running={int(was_running)}' in phase, f'{label}: durable phase keeps the original run state ({phase.strip()!r})')
    p, ev = fx.run_hook(watch=False)
    fx.check(p.returncode == 0, f'{label}: retry succeeds (exit {p.returncode}; {p.stderr[-300:] if p.returncode else ""})')
    time.sleep(5)
    if was_running:
        fx.final_checks(base, label)
    else:
        fx.check(all(active(u) in ('inactive', 'failed') for u in ('keycloak.service', 'postgres.service', 'idp.service')), f'{label}: module still stopped after the retry (no automatic activation)')
        fx.check((fx.state / 'postgres-alpine').exists() and not (fx.state / 'postgres-alpine.phase').exists(), f'{label}: marker set, phase removed')
        fx.final_checks(base, label + '-later-start')


def case_prearchive_stopped(fx):
    _prearchive(fx, False)


def case_prearchive_running(fx):
    _prearchive(fx, True)


CASES = {'race': case_race, 'stopped': case_stopped, 'recover': case_recover,
         'prearchive_stopped': case_prearchive_stopped, 'prearchive_running': case_prearchive_running}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--hook', default=str(IMAGEROOT / 'update-module.d/75postgres-alpine'))
    ap.add_argument('--cases', default=','.join(CASES))
    a = ap.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    rc = 0
    for case in a.cases.split(','):
        fx = Fixture(case, a.hook)
        fx.preflight()
        print(f'=== case {case} hook={a.hook} pg={NEW_PG.split("@")[-1][:19]}', flush=True)
        try:
            fx.install(); CASES[case](fx)
        except Exception as e:
            fx.check(False, f'exception: {e!r}')
        finally:
            fx.cleanup()
        (fx.dir / 'result.json').write_text(json.dumps(dict(case=case, log=fx.log, failures=fx.failures), indent=1))
        rc |= bool(fx.failures)
        print(f'=== case {case}: {"FAIL" if fx.failures else "PASS"} ({len(fx.log)} assertions)', flush=True)
    sys.exit(rc)


if __name__ == '__main__':
    main()
