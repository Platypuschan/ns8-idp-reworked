#!/usr/bin/env python3
"""Disposable, guest-root native Core 3.25.1 PostgreSQL MFA restore acceptance.

DESTRUCTIVE: only the explicitly supplied owned IdP is removed/recreated. Never
run against production. Phases: prepare, backup, restore, verify, reconcile,
repeat, cleanup. Reuse --module ORIGINAL_ID --evidence /root/private-directory.
Secrets (including cookies/code/tokens) remain in mode0600 state.json; stdout is
an allowlisted summary only. Interrupted mutations require operator inspection,
not an automatic retry. cleanup removes tracked owned modules, NOT repositories
or snapshots: the summary records these for the parent guest teardown.

Parent setup: configure-module {"host":"sso.restore.test","lets_encrypt":false},
DNS/hosts pointing there and requests installed in the guest root Python. Use
--ca PATH or explicit --insecure-disposable for this disposable self-signed host.
Before building the TEST image (instrumented default), stage-seams --target
COPY_OF_IMAGEROOT wraps unchanged native init/post-start and adds an after40 SQL
observer. These read-only assertion seams are NOT production changes or evidence
by themselves. Alternatively, --uninstrumented explicitly requires every seam
ABSENT on a NEW owned module built from the clean final package. Use a SEPARATE
private evidence directory; repeat --uninstrumented on EVERY phase, including
summary/cleanup. Mode is persisted and cannot change mid-state; legacy states
remain instrumented. No missing probe silently downgrades instrumented acceptance.
Both modes require all native backup/new-ID/same-UUID/OTP/fresh-MFA and old
code/JWT/online+offline refresh/cookie checks. ONLY internal ordered observation is
omitted in uninstrumented mode: it does not prove before-first-start closure or
rotation/revocation-before-open. Summary/round evidence states that limit.
The image URL in state/environment must remain pullable on restore. Reconcile
executes actual native keycloak-post-start (which owns its realms lock), outside
any worker-held lock, then read-only policy rechecks the unchanged epoch.
Local realm fixture uses production kcadmin/idpmfa/idprealm lock; managed means
all non-master realms. It does NOT prove LDAP provisioning, reset identity,
consumer bindings, failure injection, or production/real-user deployment behavior.

Contracts read at NethServer/ns8-core commit
 e27e2abbeee37e16e92c23027dbe0d3403aa385c (tag 3.25.1): cluster add-backup,
add-backup-repository, restore-module, remove-module, list-installed-modules,
list-nodes; agent runagent, restic-wrapper, module restore-module/10restore.
"""
import argparse
import base64
import contextlib
import hashlib
import hmac
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import struct
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
import uuid

CORE_COMMIT = 'e27e2abbeee37e16e92c23027dbe0d3403aa385c'
PROBE = 'native-mfa-probe.jsonl'
REDIRECT = 'http://127.0.0.1:9/native-mfa-callback'


class GuardError(RuntimeError):
    """Only fixed, non-secret reason codes may cross the CLI boundary."""


def need(ok, code):
    if not ok:
        raise GuardError(code)


def module_id(value):
    need(isinstance(value, str) and re.fullmatch(r'idp-reworked[1-9][0-9]*', value), 'invalid_owned_module')
    return value


def inventory(value):
    need(isinstance(value, dict), 'inventory_shape')
    result = {}
    for source, rows in value.items():
        need(isinstance(source, str) and isinstance(rows, list), 'inventory_shape')
        for row in rows:
            need(isinstance(row, dict) and isinstance(row.get('id'), str)
                 and isinstance(row.get('node'), str) and row['node'].isdigit()
                 and isinstance(row.get('module'), str), 'inventory_row')
            need(row['id'] not in result, 'duplicate_module')
            result[row['id']] = row
    return result


def positive(value):
    need(type(value) is int and value > 0, 'backup_id_shape')
    return value


def valid_uuid(value):
    need(isinstance(value, str), 'uuid_shape')
    try:
        need(str(uuid.UUID(value)) == value, 'uuid_shape')
    except (ValueError, AttributeError):
        raise GuardError('uuid_shape') from None
    return value


def private_directory(path):
    p = Path(path)
    need(p.is_absolute(), 'evidence_absolute_required')
    # Reject symlinks in every existing component, including the final leaf.
    for part in [p, *p.parents]:
        need(not part.is_symlink(), 'evidence_symlink')
    p.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = p.stat()
    need(st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, 'evidence_not_private')
    return p


def save_json(path, value):
    path = Path(path)
    need(not path.is_symlink(), 'state_symlink')
    temporary = path.with_name(path.name + '.new')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def read_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as stream:
        st = os.fstat(stream.fileno())
        need(st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, 'state_not_private')
        return json.load(stream)


def command(args, data=None, timeout=1800):
    # Never include argv, stdout/stderr or exception text in errors. Native API
    # and Keycloak failures can contain password/credential/token representations.
    try:
        p = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise GuardError('native_command_unavailable_or_timeout') from None
    need(p.returncode == 0, 'native_command_failed')
    return p.stdout


# Executed with the REAL runagent environment; no stubs, no host PYTHONPATH.
WORKER = r'''
import sys, os, json, contextlib
sys.path.insert(0, os.path.join(os.environ['AGENT_INSTALL_DIR'], 'pypkg'))
import agent, kcadmin, idpmfa, idprealm
from pathlib import Path
request=json.load(sys.stdin)
try:
 with contextlib.redirect_stdout(sys.stderr):
  op=request['op']; result=None
  if op=='identity':
   env=agent.read_envfile('environment')
   rdb=agent.redis_connect()
   seam_paths=['bin/native-mfa-acceptance','bin/keycloak-init.native-original','bin/keycloak-post-start.native-original','actions/restore-module/45native-mfa-probe']
   seam_files=[p for p in seam_paths if os.path.lexists(Path(os.environ['AGENT_INSTALL_DIR'])/p)]
   result={'uuid':env['MODULE_UUID'],'cluster_uuid':rdb.hget('cluster/module_uuid',os.environ['MODULE_ID']),
    'host':env.get('IDP_HOSTNAME'),'image':env['IMAGE_URL'],'postgres_image':env['POSTGRES_IMAGE'],
    'seams':all((Path(os.environ['AGENT_INSTALL_DIR'])/p).is_file() for p in seam_paths), 'seam_files':seam_files}
  elif op=='environment': result=agent.read_envfile(request['path'])
  elif op=='probes':
   result=[json.loads(x) for x in Path('native-mfa-probe.jsonl').read_text().splitlines()]
  else:
   kc=kcadmin.agent_client(); realm=request['realm']; base='/'+idpmfa.path(realm)
   if op=='prepare':
    with idprealm.realms_lock():
     assert realm not in kcadmin.managed_realms(kc)
     kc.post('',{'realm':realm,'enabled':True,'registrationAllowed':False,
                 'accessTokenLifespan':3600,'accessCodeLifespan':3600})
     kc.renew_token()
     assert realm in kcadmin.managed_realms(kc)
     kc.post(base+'/clients',{'clientId':request['client'],'protocol':'openid-connect','publicClient':True,
      'standardFlowEnabled':True,'directAccessGrantsEnabled':False,'redirectUris':[request['redirect']],
      'attributes':{},'optionalClientScopes':['offline_access']})
     kc.post(base+'/users',{'username':'native-fixture','firstName':'Native','lastName':'Fixture',
      'email':'native-fixture@example.test','emailVerified':True,'enabled':True,'credentials':[
      {'type':'password','value':request['password'],'temporary':False},
      {'type':'otp','secretData':json.dumps({'value':request['otp']}),
       'credentialData':json.dumps({'subType':'totp','digits':6,'period':30,'counter':0,'algorithm':'HmacSHA1'})}]})
     result=idpmfa.alter_policy(kc,realm,'password_totp',0,True,task_user='owner')
   elif op=='policy': result=idpmfa.get_policy(kc,realm)
   elif op=='status':
    user=kc.get(base+'/users',params={'username':'native-fixture','exact':'true'})
    assert len(user)==1
    uid=user[0]['id']; client=kc.find_client(realm,request['client'])
    result={'policy':idpmfa.get_policy(kc,realm),'otp':[{'id':c['id'],'type':c['type']} for c in kc.get(base+'/users/'+uid+'/credentials') if c['type']=='otp'],
      'online':kc.get(base+'/users/'+uid+'/sessions'),
      'offline':kc.get(base+'/users/'+uid+'/offline-sessions/'+client['id']),
      'marker':Path('mfa-restore-pending').exists()}
   else: raise ValueError()
 print(json.dumps(result))
except BaseException:
 print('native_worker_failed',file=sys.stderr)
 sys.exit(1)
'''


class Native:
    def api(self, action, payload=None):
        raw = command(['api-cli', 'run', action, '--data', '-'], json.dumps(payload).encode())
        try:
            return json.loads(raw)
        except (ValueError, UnicodeError):
            raise GuardError('api_output_not_json') from None

    def run(self, module, *args, data=None):
        return command(['runagent', '-m', module_id(module), *args], data)

    def worker(self, module, op, **values):
        raw = self.run(module, 'python3', '-c', WORKER,
                       data=json.dumps(dict(op=op, **values)).encode())
        try:
            return json.loads(raw)
        except (ValueError, UnicodeError):
            raise GuardError('worker_output_shape') from None

    def installed(self):
        return inventory(self.api('cluster/list-installed-modules', None))


def totp(secret, now=None):
    # KC credential secretData uses raw bytes of this string (same as existing
    # tests/mfa/run.py); browser verification still occurs in real Keycloak.
    counter = int(time.time() if now is None else now) // 30
    raw = hmac.new(secret.encode(), struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = raw[-1] & 15
    return str((struct.unpack('>I', raw[offset:offset+4])[0] & 0x7fffffff) % 1000000).zfill(6)


class Form(HTMLParser):
    """Copied minimal form parsing from tests/client-access/run.py, no stubs."""
    def __init__(self, html):
        super().__init__()
        self.forms = []
        self.current = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self.current = {'action': attrs.get('action'), 'inputs': {}}
            self.forms.append(self.current)
        elif tag == 'input' and self.current is not None and attrs.get('name'):
            self.current['inputs'][attrs['name']] = attrs.get('value') or ''

    def handle_endtag(self, tag):
        if tag == 'form':
            self.current = None


class Browser:
    def __init__(self, state, ca=True):
        import requests
        self.requests = requests
        self.s = state
        self.base = 'https://' + state['host']
        self.oidc = self.base + '/realms/' + state['realm'] + '/protocol/openid-connect/'
        self.ca = ca

    def session(self, cookies=None):
        s = self.requests.Session()
        s.trust_env = False
        s.verify = self.ca
        for cookie in cookies or []:
            s.cookies.set_cookie(self.requests.cookies.create_cookie(**cookie))
        return s

    def request(self, s, method, url, **kw):
        # Never follow callback or another origin with credentials/cookies.
        need(urlsplit(url).netloc == urlsplit(self.base).netloc and urlsplit(url).scheme == 'https', 'browser_cross_origin')
        return s.request(method, url, allow_redirects=False, timeout=40, **kw)

    def follow(self, s, response):
        for _ in range(12):
            target = urljoin(response.url, response.headers.get('Location', ''))
            if not response.is_redirect or target.startswith(REDIRECT):
                return response
            response = self.request(s, 'GET', target)
        raise GuardError('browser_redirect_loop')

    def authorize(self, s, **params):
        args = dict(client_id=self.s['client'], response_type='code', redirect_uri=REDIRECT,
                    scope='openid', state=secrets.token_urlsafe(24))
        args.update(params)
        r = self.follow(s, self.request(s, 'GET', self.oidc+'auth?'+urlencode(args)))
        return r, args['state']

    def submit(self, s, response, **values):
        forms = [f for f in Form(response.text).forms if all(k in f['inputs'] for k in values)]
        need(len(forms) == 1, 'browser_expected_form_missing')
        target = urljoin(response.url, forms[0]['action'])
        return self.follow(s, self.request(s, 'POST', target, data=forms[0]['inputs'] | values))

    def code(self, response, state):
        location = response.headers.get('Location', '')
        need(location.startswith(REDIRECT+'?'), 'browser_code_missing')
        values = parse_qs(urlsplit(location).query)
        need(values.get('state') == [state] and len(values.get('code', [])) == 1, 'browser_state_mismatch')
        return values['code'][0]

    def login(self, offline=False):
        s = self.session()
        response, state = self.authorize(s, scope='openid offline_access' if offline else 'openid')
        response = self.submit(s, response, username='native-fixture', password=self.s['password'])
        need('code=' not in response.headers.get('Location', ''), 'password_only_issued_code')
        # Avoid replaying an already used TOTP time step on repeat login.
        previous = self.s.get('last_otp_step', -1)
        while int(time.time())//30 <= previous:
            time.sleep(0.25)
        step = int(time.time())//30
        response = self.submit(s, response, otp=totp(self.s['otp']))
        self.s['last_otp_step'] = step
        return s, self.code(response, state)

    def exchange(self, code):
        return self.request(self.session(), 'POST', self.oidc+'token', data={
            'grant_type':'authorization_code', 'client_id':self.s['client'], 'code':code, 'redirect_uri':REDIRECT})

    def refresh(self, token):
        return self.request(self.session(), 'POST', self.oidc+'token', data={
            'grant_type':'refresh_token', 'client_id':self.s['client'], 'refresh_token':token})

    def info(self, token):
        return self.request(self.session(), 'GET', self.oidc+'userinfo', headers={'Authorization':'Bearer '+token})

    @staticmethod
    def cookies(s):
        return [{k:getattr(c, k) for k in ('name','value','domain','path','secure','expires','discard','version','port','comment','comment_url','rfc2109')} for c in s.cookies]


def denied(response):
    # A transport error, 404, 5xx or redirect is NOT evidence of revocation.
    need(response.status_code in (400, 401, 403), 'stale_credential_not_denied')


def token_claim(token):
    # Decode only as a supplemental assertion; authenticated userinfo and real
    # authorization-code exchange are the assurance checks (not this decode).
    try:
        payload = token.split('.')[1]
        return json.loads(base64.urlsafe_b64decode(payload + '='*((-len(payload)) % 4)))['ns8_mfa']
    except (ValueError, KeyError, IndexError, UnicodeError):
        raise GuardError('fresh_token_claim_missing') from None


def check_probes(rows, realm, epoch):
    need(isinstance(rows, list), 'probe_shape')
    selected = [r for r in rows if r.get('realm') == realm]
    points = [r.get('point') for r in selected]
    required = ['after40_closed', 'temporary_init_closed', 'rotate_closed', 'revoked_before_open', 'opened']
    position = -1
    for point in required:
        matches = [i for i, r in enumerate(selected) if i > position and r.get('point') == point]
        need(bool(matches), 'probe_missing_'+point)
        position = matches[0]
        row = selected[position]
        if point != 'opened':
            need(row.get('enabled') is False, 'probe_realm_not_closed')
        else:
            need(row.get('enabled') is True, 'probe_realm_not_open')
        if point in ('revoked_before_open', 'opened'):
            need(row.get('epoch') == epoch and row.get('online') == 0 and row.get('offline') == 0,
                 'probe_epoch_or_sessions')
    return required


class Runner:
    def __init__(self, args, native=None):
        self.args = args
        reuse = getattr(args, 'reuse_owned_repository', None)
        if reuse is not None:
            need(args.phase == 'backup', 'reuse_repository_backup_only')
            valid_uuid(reuse)
        self.native = native or Native()
        self.directory = private_directory(args.evidence)
        self.path = self.directory/'state.json'
        self.original = module_id(args.module)
        mode = 'uninstrumented' if getattr(args, 'uninstrumented', False) else 'instrumented'
        if self.path.exists():
            self.s = read_json(self.path)
            need(self.s.get('original') == self.original, 'state_owner_mismatch')
            # Old runner states are instrumented; absence is never an opt-in.
            need(self.s.get('mode', 'instrumented') == mode, 'state_mode_mismatch')
            self.s['mode'] = mode
            need(self.s.get('inflight') is None or args.phase == 'summary', 'interrupted_mutation_inspect_state')
        else:
            self.s = {'original':self.original, 'owned':[self.original], 'assertions':[], 'cleanup':[], 'phase':'new', 'mode':mode}
            self.save()
        self.ca = False if args.insecure_disposable else (args.ca or True)

    def save(self):
        save_json(self.path, self.s)

    def assert_that(self, ok, name):
        need(ok, name)
        if name not in self.s['assertions']:
            self.s['assertions'].append(name)
        self.save()

    def mutate(self, name, fn):
        self.s['inflight'] = name
        self.save()
        value = fn()
        # Preserve successful mutation output BEFORE releasing the retry barrier;
        # especially restore's exact new ID must survive a later interruption.
        self.s['last_mutation'] = {'name':name, 'result':value if not isinstance(value, bytes) else {'bytes':len(value)}}
        self.save()
        self.s['inflight'] = None
        self.save()
        return value

    def current(self):
        return self.s.get('current', self.original)

    def identity(self, module):
        need(module in self.s['owned'], 'unowned_module')
        rows = self.native.installed()
        need(module in rows and rows[module]['module'] == 'idp-reworked', 'owned_module_missing_or_wrong_type')
        result = self.native.worker(module, 'identity')
        valid_uuid(result['uuid'])
        need(result['uuid'] == result['cluster_uuid'], 'module_uuid_mismatch')
        if self.s['mode'] == 'uninstrumented':
            # False 'all seams present' is not proof that ALL seams are absent.
            need(result.get('seams') is False and result.get('seam_files') == [],
                 'uninstrumented_image_without_seams_required')
        else:
            need(result.get('seams') is True, 'instrumented_test_image_required')
        return rows[module], result

    def prepare(self):
        need(self.s['phase'] in ('new','fixture'), 'phase_prepare_order')
        row, identity = self.identity(self.original)
        need(isinstance(identity['host'], str) and identity['host'], 'module_not_configured')
        if self.s['phase'] == 'new':
            self.s.update(current=self.original, uuid=identity['uuid'], host=identity['host'], node=int(row['node']),
                          realm='native-mfa-'+secrets.token_hex(8)+'.test', client='native-restore-fixture',
                          password=secrets.token_urlsafe(32), otp=secrets.token_hex(16), image=identity['image'])
            self.save()
            policy = self.mutate('prepare_fixture', lambda:self.native.worker(self.original, 'prepare',
                **{k:self.s[k] for k in ('realm','client','password','otp')}, redirect=REDIRECT))
            self.assert_that(policy.get('operational') is True, 'production_mfa_policy_ready')
            self.s['epoch_before'] = policy['epoch']
            self.s['phase'] = 'fixture'
            self.save()
        policy = self.native.worker(self.original, 'policy', realm=self.s['realm'])
        need(policy.get('operational') is True and policy['epoch'] == self.s['epoch_before'], 'fixture_policy_changed')
        browser = Browser(self.s, self.ca)
        session, code = browser.login()
        issued = browser.exchange(code)
        need(issued.status_code == 200, 'initial_mfa_exchange')
        tokens = issued.json()
        need(browser.info(tokens['access_token']).json().get('ns8_mfa') == 'password_totp:'+policy['epoch'], 'initial_userinfo_claim')
        self.s['old_tokens'] = tokens
        self.s['old_access_expires_at'] = time.time() + int(tokens['expires_in'])
        self.s['old_cookies'] = browser.cookies(session)
        # Hold a REAL, unconsumed code from the proven SSO cookie session.
        pending, state = browser.authorize(session)
        self.s['old_code'] = browser.code(pending, state)
        self.s['old_code_issued_at'] = time.time()
        self.save()
        _, offline_code = browser.login(offline=True)
        offline = browser.exchange(offline_code)
        need(offline.status_code == 200, 'offline_fixture_exchange')
        self.s['old_offline'] = offline.json()['refresh_token']
        status = self.native.worker(self.original, 'status', realm=self.s['realm'], client=self.s['client'])
        self.assert_that(bool(status['online']) and bool(status['offline']), 'real_online_offline_sessions_exist')
        self.s['otp_before'] = status['otp']
        self.assert_that(len(status['otp']) == 1, 'real_otp_credential_exists')
        self.s['phase'] = 'prepared'
        self.save()

    def restic(self, *args):
        return self.native.run(self.current(), 'restic-wrapper', '--backup', str(self.s['backup_id']), *args)

    def backup(self):
        need(self.s['phase'] == 'prepared', 'phase_backup_order')
        _, identity = self.identity(self.current())
        nodes = self.native.api('cluster/list-nodes', {})
        need(isinstance(nodes, dict) and isinstance(nodes.get('nodes'), list), 'nodes_shape')
        matching = [n for n in nodes['nodes'] if type(n.get('node_id')) is int and n['node_id'] == self.s['node']]
        need(len(matching) == 1, 'node_missing')
        try:
            vpn = str(ipaddress.IPv4Address(matching[0]['vpn_ip_address']))
        except (ValueError, KeyError):
            raise GuardError('vpn_address_shape') from None
        reuse = getattr(self.args, 'reuse_owned_repository', None)
        if reuse is not None:
            repository_id = valid_uuid(reuse)
        else:
            repo = self.mutate('add_repository', lambda:self.native.api('cluster/add-backup-repository', {
                'name':self.s['realm'], 'provider':'cluster', 'url':'webdav:http://'+vpn+':4694', 'password':'', 'parameters':{}}))
            repository_id = valid_uuid(repo['id'])
            self.s['repository_password'] = repo['password']
            self.s['repository'] = repository_id
            self.s['repository_reused'] = False
            self.save()
        # Read back exact destination; credentials stay in captured private memory.
        destinations = self.native.api('cluster/list-backup-repositories', None)
        need(isinstance(destinations, dict) and isinstance(destinations.get('repositories'), list), 'repositories_shape')
        if reuse is not None:
            rows = destinations['repositories']
            seen = set()
            for row in rows:
                need(isinstance(row, dict) and isinstance(row.get('provider'), str)
                     and isinstance(row.get('url'), str), 'repository_row_shape')
                rid = valid_uuid(row.get('id'))
                need(rid not in seen, 'duplicate_repository_id')
                seen.add(rid)
            exact = [r for r in rows if r['id'] == reuse]
            destination = [r for r in rows if r['provider'] == 'cluster'
                           and r['url'] == 'webdav:http://'+vpn+':4694']
            self.assert_that(len(exact) == 1 and len(destination) == 1 and exact == destination,
                             'backup_destination_readback')
            self.s['repository'] = repository_id
            self.s['repository_reused'] = True
            self.save()
        else:
            self.assert_that(any(r.get('id') == repository_id and r.get('provider') == 'cluster'
                                 and r.get('url') == 'webdav:http://'+vpn+':4694'
                                 for r in destinations['repositories']), 'backup_destination_readback')
        bid = self.mutate('add_backup', lambda:self.native.api('cluster/add-backup', {
            'name':self.s['realm'], 'repository':repository_id, 'instances':[self.current()],
            'schedule':'daily', 'schedule_hint':{}, 'retention':2, 'enabled':False}))
        self.s['backup_id'] = positive(bid)
        self.save()
        schedules = self.native.api('cluster/list-backups', None)
        need(isinstance(schedules, dict) and isinstance(schedules.get('backups'), list), 'backups_shape')
        matching = [r for r in schedules['backups'] if r.get('id') == bid]
        self.assert_that(len(matching) == 1 and matching[0].get('repository') == repository_id
                         and matching[0].get('enabled') is False and matching[0].get('retention') == 2,
                         'backup_schedule_readback')
        paths = [i['repository_path'] for i in matching[0].get('instances', []) if i.get('module_id') == self.current()]
        need(len(paths) == 1 and paths[0] == 'idp-reworked/'+self.s['uuid'], 'backup_repository_path_shape')
        self.mutate('native_module_backup', lambda:self.native.run(self.current(), 'module-backup', str(bid)))
        snapshots = json.loads(self.restic('snapshots', '--json'))
        need(isinstance(snapshots, list) and snapshots, 'snapshot_missing')
        for item in snapshots:
            need(isinstance(item.get('time'), str) and re.fullmatch('[0-9a-f]{64}', item.get('id','')), 'snapshot_shape')
        snapshot = max(snapshots, key=lambda x:x['time'])
        self.s['snapshot'] = snapshot['id']
        self.s['backup_path'] = 'idp-reworked/'+self.s['uuid']
        self.save()
        entries = [json.loads(line) for line in self.restic('ls', '--json', snapshot['id']).splitlines()]
        paths = {e.get('path','').lstrip('/') for e in entries if e.get('type') == 'file'}
        required = {'state/environment','state/passwords.env','state/idp.pg_dump'}
        self.assert_that(required <= paths, 'restic_contains_environment_credentials_pg_dump')
        self.assert_that('state/ns8-agent.json' not in paths, 'restic_excludes_agent_secret')
        dump = self.restic('dump', snapshot['id'], 'state/idp.pg_dump')
        self.assert_that(dump.startswith(b'PGDMP') and len(dump) > 5, 'restic_real_postgres_custom_archive')
        toc = self.native.run(self.current(), 'podman','run','--rm','--interactive','--network=none',
                              identity['postgres_image'],'pg_restore','--list', data=dump)
        self.assert_that(all(name in toc for name in (b'TABLE public realm ', b'TABLE public credential ')),
                         'restic_archive_validated_with_native_pg_restore')
        fd = os.open(self.directory/'idp.pg_dump', os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(dump)
        self.s['dump_sha256'] = hashlib.sha256(dump).hexdigest()
        self.s['phase'] = 'backed_up'
        self.save()

    def remove_owned(self, module):
        need(module in self.s['owned'], 'unowned_module_removal')
        self.identity(module)
        self.mutate('remove_'+module, lambda:self.native.api('cluster/remove-module', {
            'module_id':module, 'preserve_data':False, 'force':False}))
        need(module not in self.native.installed(), 'removed_module_still_installed')
        self.s['cleanup'].append({'module':module, 'removed':True})
        self.save()

    def restore(self):
        need(self.s['phase'] in ('backed_up', 'verified', 'reconciled'), 'phase_restore_order')
        self.remove_owned(self.current())
        before = self.native.installed()
        # No replace:true: singleton source is gone. Core keeps UUID and assigns
        # a NEW module id. We never infer ownership from a prefix or delete peers.
        result = self.mutate('cluster_restore', lambda:self.native.api('cluster/restore-module', {
            'repository':self.s['repository'], 'path':self.s['backup_path'],
            'snapshot':self.s['snapshot'], 'node':self.s['node'], 'replace':False}))
        new = module_id(result['module_id'])
        need(new not in before, 'restore_returned_existing_foreign_id')
        need(new not in self.s['owned'], 'restore_did_not_create_new_id')
        self.s['owned'].append(new)
        self.s['current'] = new
        self.s['phase'] = 'restored'
        self.save()
        self.assert_that(result.get('module_uuid') == self.s['uuid'], 'restore_returned_same_uuid')
        _, identity = self.identity(new)
        self.assert_that(identity['uuid'] == self.s['uuid'], 'restored_environment_cluster_uuid_match')

    def verify(self):
        need(self.s['phase'] == 'restored', 'phase_verify_order')
        _, identity = self.identity(self.current())
        self.assert_that(identity['host'] == self.s['host'], 'restored_hostname')
        status = self.native.worker(self.current(), 'status', realm=self.s['realm'], client=self.s['client'])
        policy = status['policy']
        self.assert_that(policy.get('operational') is True and policy['epoch'] != self.s['epoch_before'], 'restore_rotated_epoch_ready')
        self.assert_that(not status['online'] and not status['offline'], 'restore_online_offline_revoked')
        self.assert_that(status['marker'] is False, 'restore_marker_removed')
        self.assert_that(status['otp'] == self.s['otp_before'], 'restore_preserved_same_otp_credential')
        points = []
        if self.s['mode'] == 'instrumented':
            probes = self.native.worker(self.current(), 'probes')
            save_json(self.directory/('probes-'+self.current()+'.json'), probes)
            points = check_probes(probes, self.s['realm'], policy['epoch'])
            self.assert_that(True, 'observed_closed_after40_init_and_revoke_before_open')
        browser = Browser(self.s, self.ca)
        need(time.time() < self.s['old_code_issued_at']+3500, 'old_code_expired_inconclusive')
        need(time.time() < self.s['old_access_expires_at']-10, 'old_access_expired_inconclusive')
        denied(browser.exchange(self.s['old_code']))
        self.assert_that(True, 'old_unconsumed_code_denied')
        denied(browser.refresh(self.s['old_tokens']['refresh_token']))
        self.assert_that(True, 'old_online_refresh_denied')
        denied(browser.refresh(self.s['old_offline']))
        self.assert_that(True, 'old_offline_refresh_denied')
        denied(browser.info(self.s['old_tokens']['access_token']))
        self.assert_that(True, 'old_access_userinfo_denied')
        response, _ = browser.authorize(browser.session(self.s['old_cookies']), prompt='none')
        values = parse_qs(urlsplit(response.headers.get('Location', '')).query)
        self.assert_that(response.is_redirect and values.get('error') == ['login_required'] and 'code' not in values, 'old_browser_cookie_denied')
        _, code = browser.login()
        fresh = browser.exchange(code)
        need(fresh.status_code == 200, 'fresh_mfa_exchange_failed')
        tokens = fresh.json()
        claim = 'password_totp:'+policy['epoch']
        self.assert_that(token_claim(tokens['access_token']) == claim, 'fresh_access_token_new_epoch')
        info = browser.info(tokens['access_token'])
        self.assert_that(info.status_code == 200 and info.json().get('ns8_mfa') == claim, 'fresh_password_totp_userinfo_succeeds')
        self.s['epoch_after'] = policy['epoch']
        self.s.setdefault('verified_rounds', []).append({'module':self.current(), 'probe_points':points,
            'internal_order_observed':self.s['mode'] == 'instrumented',
            'epoch_sha256':hashlib.sha256(policy['epoch'].encode()).hexdigest(),
            'assertions':list(self.s['assertions'])})
        self.s['phase'] = 'verified'
        self.save()

    def reconcile(self):
        need(self.s['phase'] in ('verified','reconciled'), 'phase_reconcile_order')
        self.identity(self.current())
        # The native program acquires realms_lock itself. Run it in runagent,
        # never under a worker-held realms lock (that would self-deadlock).
        self.mutate('native_post_start', lambda:self.native.run(self.current(), 'keycloak-post-start'))
        policy = self.native.worker(self.current(), 'policy', realm=self.s['realm'])
        self.assert_that(policy.get('operational') is True and policy['epoch'] == self.s['epoch_after'], 'ordinary_reconcile_epoch_stable')
        self.s['phase'] = 'reconciled'
        self.save()

    def repeat(self):
        need(self.s['phase'] in ('verified','reconciled'), 'phase_repeat_order')
        previous = self.s['epoch_after']
        self.restore()
        self.verify()
        self.assert_that(self.s['epoch_after'] != previous, 'repeated_restore_rotates_again')
        self.reconcile()

    def cleanup(self):
        # Only exact IDs recorded by explicit source ownership / restore output.
        for module in self.s['owned']:
            if module in self.native.installed():
                self.remove_owned(module)
        self.s['phase'] = 'cleaned'
        self.save()

    def summary(self):
        mode = self.s['mode']
        return {'scope':'native-NS8-'+mode+'-disposable-local-realm', 'mode':mode, 'core_source':CORE_COMMIT,
                'phase':self.s['phase'], 'inflight':self.s.get('inflight'),
                'owned_modules':self.s['owned'], 'assertions':self.s['assertions'],
                'verified_rounds':self.s.get('verified_rounds', []),
                'cleanup':self.s['cleanup'], 'backup_id':self.s.get('backup_id'),
                'repository_id':self.s.get('repository'), 'repository_reused':self.s.get('repository_reused', False),
                'snapshot':self.s.get('snapshot'),
                'limits':['no LDAP provisioning/reset identity or consumer binding acceptance',
                          ('read-only test seams required; not uninstrumented image acceptance' if mode == 'instrumented'
                           else 'test seams absent; internal ordering not observed (after40/init/rotation/revocation-before-open)'),
                          'no failure injection; local backup survives reboot not guest loss',
                          'repository/snapshot/private evidence retained for parent guest teardown']}


def append_probe(value):
    fd = os.open(PROBE, os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd,'a') as stream:
        stream.write(json.dumps(value)+'\n')
        stream.flush()
        os.fsync(stream.fileno())


def observe_kc(kc, realm, point):
    import idpmfa
    base = '/'+idpmfa.path(realm)
    rep = kc.get(base)
    if not idpmfa.active(rep):
        return
    online = sum(int(s.get('active',0)) for s in kc.get(base+'/client-session-stats'))
    offline = sum(len(kc.get(base+'/clients/'+idpmfa.path(c['id'])+'/offline-sessions', params={'first':0,'max':100})) for c in kc.get(base+'/clients'))
    append_probe({'point':point, 'realm':realm, 'enabled':rep['enabled'],
                  'epoch':rep.get('attributes',{}).get(idpmfa.EPOCH), 'online':online, 'offline':offline})
    need(rep['enabled'] is (point == 'opened'), 'native_probe_realm_state')
    if point in ('revoked_before_open', 'opened'):
        need(online == 0 and offline == 0, 'native_probe_sessions_remain')


def probe_db():
    # 40 has stopped its transient PostgreSQL server. Observe restored SQL with
    # an independent PG container before any idp/Keycloak systemd unit starts.
    # NEVER start postgres.service here: BindsTo=idp.service would pull the
    # pod's Wants=keycloak.service and invalidate the before-first-start proof.
    name = 'native-mfa-sql-observer'
    running = command(['podman','ps','--format','{{.Names}}']).decode().splitlines()
    need(not ({'keycloak','keycloak-init'} & set(running)), 'probe_keycloak_already_started')
    need(Path('mfa-restore-pending').is_file(), 'probe_restore_marker_missing')
    command(['podman','run','--detach','--name='+name,'--network=none',
             '--volume=pgdata:/var/lib/postgresql','--env=POSTGRES_USER=keycloak',
             '--env=POSTGRES_DB=keycloak','--env-file=passwords.env',os.environ['POSTGRES_IMAGE']])
    try:
        deadline = time.monotonic()+120
        while True:
            try:
                command(['podman','exec',name,'pg_isready','-U','keycloak','-d','keycloak'], timeout=10)
                break
            except GuardError:
                need(time.monotonic() < deadline, 'sql_observer_not_ready')
                time.sleep(1)
        sql = "SELECT r.name,r.enabled FROM realm r JOIN realm_attribute a ON r.id=a.realm_id WHERE a.name='ns8.mfa.mode' AND a.value<>'off';"
        raw = command(['podman','exec',name,'psql','-U','keycloak','-d','keycloak','-At','-F','|','-c',sql])
        rows = raw.decode().strip().splitlines()
        need(bool(rows), 'probe_no_mfa_realm')
        for line in rows:
            realm, enabled = line.split('|')
            append_probe({'point':'after40_closed','realm':realm,'enabled':enabled == 't'})
            need(enabled == 'f', 'probe_after40_open')
    finally:
        command(['podman','stop','-t','30',name])
        command(['podman','rm',name])


def probe_program(kind):
    """Execute unchanged native program, interpose assertion/read-only observers.

    No realm/model mutation is introduced; original calls happen in original order.
    Temporary server wait uses existing native wait_ready, then existing bootstrap
    credentials. Post-start wraps original _attrs ONLY to observe its readbacks.
    """
    import runpy
    import kcadmin
    import idpmfa
    install = Path(os.environ['AGENT_INSTALL_DIR'])
    if kind == 'init':
        original = kcadmin.Client
        seen = set()

        class ObservedClient(original):
            def token(self):
                token = super().token()
                if self.client_id.startswith('ns8-bootstrap-') and self.client_id not in seen:
                    seen.add(self.client_id)
                    for realm in kcadmin.managed_realms(self):
                        observe_kc(self, realm, 'temporary_init_closed')
                return token
        kcadmin.Client = ObservedClient
        program = 'keycloak-init'
    else:
        attrs = idpmfa._attrs
        revoke = idpmfa.revoke_sessions
        original_restore = idpmfa.restore_epoch
        restoring = set()

        def restore(kc, realm):
            restoring.add(realm)
            try:
                return original_restore(kc, realm)
            finally:
                restoring.discard(realm)

        def changed(kc, realm, changes, **fields):
            result = attrs(kc, realm, changes, **fields)
            if realm in restoring:
                if idpmfa.EPOCH in changes:
                    observe_kc(kc, realm, 'rotate_closed')
                if fields.get('enabled') is True:
                    observe_kc(kc, realm, 'opened')
            return result

        def revoked(kc, realm, *args, **kw):
            result = revoke(kc, realm, *args, **kw)
            if realm in restoring:
                observe_kc(kc, realm, 'revoked_before_open')
            return result
        idpmfa.restore_epoch = restore
        idpmfa._attrs = changed
        idpmfa.revoke_sessions = revoked
        program = 'keycloak-post-start'
    runpy.run_path(str(install/'bin'/(program+'.native-original')), run_name='__main__')


def stage_seams(target):
    """Only explicitly requested image COPY, never repository imageroot in place."""
    target = Path(target).resolve()
    # The runner can also be copied directly to /root by the parent.
    parents = Path(__file__).resolve().parents
    source_root = parents[2]/'imageroot' if len(parents) > 2 else None
    need(source_root is None or target != source_root.resolve(), 'seams_require_staging_copy')
    need((target/'bin/keycloak-init').is_file() and (target/'actions/restore-module/40restore_database').is_file(), 'seam_target_not_imageroot')
    destination = target/'bin/native-mfa-acceptance'
    shutil.copyfile(__file__, destination)
    destination.chmod(0o755)
    for program, operation in [('keycloak-init','probe-init'), ('keycloak-post-start','probe-post')]:
        path = target/'bin'/program
        original = path.with_name(program+'.native-original')
        need(not original.exists(), 'seams_already_staged')
        path.rename(original)
        path.write_text('#!/bin/bash\nset -euo pipefail\nexec python3 "${AGENT_INSTALL_DIR}/bin/native-mfa-acceptance" '+operation+'\n')
        path.chmod(0o755)
    hook = target/'actions/restore-module/45native-mfa-probe'
    hook.write_text('#!/bin/bash\nset -euo pipefail\nexec python3 "${AGENT_INSTALL_DIR}/bin/native-mfa-acceptance" probe-db\n')
    hook.chmod(0o755)
    return {'scope':'read-only-test-seams-staged', 'production_claim':False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('phase', choices=['prepare','backup','restore','verify','reconcile','repeat','cleanup','summary','stage-seams','probe-db','probe-init','probe-post'])
    parser.add_argument('--module')
    parser.add_argument('--evidence')
    parser.add_argument('--target')
    parser.add_argument('--reuse-owned-repository', metavar='UUID',
                        help='backup ONLY: explicitly owned existing cluster repository; require exact ID/current VPN URL readback; never create/update/delete repository')
    parser.add_argument('--uninstrumented', action='store_true',
                        help='explicit companion mode: require NO test seams; bind mode to private state (repeat on every phase)')
    tls = parser.add_mutually_exclusive_group()
    tls.add_argument('--ca')
    tls.add_argument('--insecure-disposable', action='store_true')
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        need(args.reuse_owned_repository is None or args.phase == 'backup', 'reuse_repository_backup_only')
        need(not args.uninstrumented or (args.phase != 'stage-seams' and not args.phase.startswith('probe-')),
             'uninstrumented_state_phases_only')
        if args.phase == 'stage-seams':
            need(bool(args.target), 'seam_target_required')
            result = stage_seams(args.target)
        elif args.phase.startswith('probe-'):
            sys.path.insert(0, str(Path(os.environ['AGENT_INSTALL_DIR'])/'pypkg'))
            # Native program logs are suppressed too: they can contain native
            # exception bodies. Probe failure returns only an opaque reason.
            with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                if args.phase == 'probe-db':
                    probe_db()
                else:
                    probe_program('init' if args.phase == 'probe-init' else 'post')
            return 0
        else:
            need(os.geteuid() == 0, 'guest_root_required')
            need(bool(args.module) and bool(args.evidence), 'module_and_evidence_required')
            runner = Runner(args)
            if args.phase != 'summary':
                getattr(runner, args.phase)()
            result = runner.summary()
            save_json(runner.directory/'summary.json', result)
        print(json.dumps(result, sort_keys=True))
        return 0
    except BaseException as ex:
        # Even unexpected errors must never expose tokens/HTML/JSON/argv.
        code = str(ex) if isinstance(ex, GuardError) else 'unexpected_failure_private_state_retained'
        print(json.dumps({'status':'failed','reason':code}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
