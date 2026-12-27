"""Optional Guardian integration. Credentials are write-only source tokens.

This module deliberately has no eager NS8 imports, and never logs payloads.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from urllib.parse import quote, urlsplit

LIMIT = 10000


def outbox_directory():
    """Producer outbox, owned by the Keycloak container's mapped UID (mode 0700).

    It must live OUTSIDE the module's agent directory (~/.config): Core's
    extract-image runs `chown -R` over that directory on every update, and
    cannot read a directory owned by a subuid, so the update would abort.
    """
    return Path(os.environ.get('GUARDIAN_OUTBOX_DIR') or Path.home() / '.local/share/idp-guardian-outbox')

def quarantine_directory():
    """Where recovery moves unusable outbox files (never deleted, never leaves the host).

    Beside the outbox, not inside it: only the outbox counts against the producer budget."""
    return outbox_directory().parent / (outbox_directory().name + '-invalid')


QUARANTINE_LIMIT = 100000
LISTENER = 'ns8-guardian'


def atomic(path, content):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.guardian-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(content); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


def private_directory(path, owner=None):
    path = Path(path)
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or info.st_uid != (os.getuid() if owner is None else owner):
        raise ValueError('private directory required')
    return path


def local_addresses(run=subprocess.run):
    """Loopback plus this node's own global addresses (host /32 or /128).

    Behind Traefik, Keycloak sees the proxy's connection from one of the node's
    own addresses (on a public node that is its public address, via hairpin).
    Without trusting those, the node's own address becomes the 'client' and
    Guardian would ban the node itself. Only local addresses: never a network.
    """
    found = ['127.0.0.1/32']
    try:
        out = run(['ip', '-j', 'addr', 'show'], capture_output=True, text=True, timeout=10, check=True).stdout
        for link in json.loads(out):
            for info in link.get('addr_info', []):
                try:
                    address = ipaddress.ip_address(info.get('local', ''))
                except ValueError:
                    continue
                if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
                    continue
                item = '%s/%d' % (address, address.max_prefixlen)
                if item not in found:
                    found.append(item)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return found[:16]


def validate(data, local=local_addresses):
    if not isinstance(data, dict) or type(data.get('enabled')) is not bool:
        raise ValueError('enabled boolean required')
    if set(data) - {'enabled', 'endpoint', 'token', 'trusted_proxy_addresses'}:
        raise ValueError('unknown configuration key')
    if not data['enabled']:
        if set(data) != {'enabled'}: raise ValueError('disabled configuration must contain only enabled')
        return {'enabled': False}
    endpoint = data.get('endpoint')
    if not isinstance(endpoint, str) or any(c.isspace() or ord(c) < 32 for c in endpoint):
        raise ValueError('literal loopback endpoint required')
    url = urlsplit(endpoint)
    try: address = ipaddress.ip_address(url.hostname or '')
    except ValueError: raise ValueError('literal loopback endpoint required') from None
    if (url.scheme not in ('http', 'https') or not address.is_loopback or '%' in (url.hostname or '')
            or url.username or url.password or url.path != '/v1/events' or '?' in endpoint or '#' in endpoint
            or not url.port or not 1 <= url.port <= 65535):
        raise ValueError('literal loopback endpoint required')
    token = data.get('token')
    if not isinstance(token, str) or not re.fullmatch(r'[!-~]{1,4096}', token):
        raise ValueError('source token required')
    proxies = data.get('trusted_proxy_addresses')
    if proxies is None:
        # Default: the node's own addresses (where the local Traefik connects from).
        proxies = local()
        data = dict(data, trusted_proxy_addresses=proxies)
    if not isinstance(proxies, list) or not 1 <= len(proxies) <= 16:
        raise ValueError('trusted proxy addresses must be 1-16 entries')
    for proxy in proxies:
        if not isinstance(proxy, str): raise ValueError('literal trusted proxy required')
        network = ipaddress.ip_network(proxy, strict=True)
        if network.prefixlen == 0 or network.is_multicast or network.is_unspecified:
            raise ValueError('unbounded trusted proxy forbidden')
    return {key: data[key] for key in ('enabled', 'endpoint', 'trusted_proxy_addresses')}


def config(state=Path('.')):
    try:
        with open(Path(state)/'guardian/config.json') as stream: return json.load(stream)
    except FileNotFoundError: return {'enabled': False}


def save_config(state, data):
    clean = validate(data)
    directory = private_directory(Path(state)/'guardian')
    # Disable the producer before credential rotation/projection; no mixed epoch.
    atomic(directory/'config.json', json.dumps({'enabled':False}))
    if clean['enabled']: atomic(directory/'token', data['token'])
    else: (directory/'token').unlink(missing_ok=True)
    atomic(directory/'runtime.env', ('KC_PROXY_TRUSTED_ADDRESSES='+','.join(clean['trusted_proxy_addresses'])+'\n') if clean['enabled'] else '')
    # A new configuration (token, endpoint) must prove delivery again
    (directory/DELIVERY_FILE).unlink(missing_ok=True)
    atomic(directory/'config.json', json.dumps(clean))


DELIVERY_FILE = 'delivery.json'


def delivery(state=Path('.')):
    """Result of the sender's runs since the last (re)configuration."""
    empty = delivery_empty()
    try:
        with open(Path(state)/'guardian'/DELIVERY_FILE) as stream:
            data = json.load(stream)
    except (FileNotFoundError, ValueError, OSError):
        return empty
    if not isinstance(data, dict):
        return empty
    result = dict(empty)
    for key in ('last_attempt_at', 'last_delivered_at'):
        if isinstance(data.get(key), (int, float)) and not isinstance(data.get(key), bool):
            result[key] = float(data[key])
    for key, limit in (('delivered_total', 10**9), ('pending', 1), ('quarantined', 10**9),
                       ('outbox_files', 10**7), ('outbox_invalid', 10**7), ('outbox_backlog', 10**7),
                       ('outbox_moved_total', 10**9)):
        if isinstance(data.get(key), int) and not isinstance(data.get(key), bool) and 0 <= data[key] <= limit:
            result[key] = data[key]
    if isinstance(data.get('last_error'), str):
        result['last_error'] = data['last_error'][:64]
    return result


def record_delivery(state, result=None, error=None, now=None):
    """Called by the sender after every run; keeps only counters and an error class."""
    state = Path(state)
    now = time.time() if now is None else now
    current = delivery(state)
    current['last_attempt_at'] = now
    if error is not None:
        current['last_error'] = str(error)[:64]
    else:
        current['last_error'] = None
        sent = int(result.get('sent', 0))
        if sent > 0:
            current['last_delivered_at'] = now
            current['delivered_total'] += sent
        current['pending'] = 1 if result.get('has_pending') else 0
        current['quarantined'] = int(result.get('quarantined', 0))
        for key in ('outbox_files', 'outbox_invalid', 'outbox_backlog'):
            if key in result:
                current[key] = max(0, int(result[key]))
    directory = private_directory(state/'guardian')
    atomic(directory/DELIVERY_FILE, json.dumps(current))


def status(state=Path('.')):
    """What the adapter itself knows. A ban is decided by Guardian, not reported back.

    end_to_end_verified: Guardian acknowledged at least one event sent with the
    current configuration. state: configured_unverified (nothing delivered yet),
    delivering (events are accepted, nothing stuck), degraded (last run failed,
    events wait or were rejected).
    """
    enabled = config(state).get('enabled') is True
    result = {'enabled': enabled, 'state': 'disabled', 'outbox_limit': LIMIT, 'spool_limit': LIMIT,
              'end_to_end_verified': False}
    result.update(delivery(state))
    result['degraded_reasons'] = []
    if not enabled:
        result.update(delivery_empty())
        result['degraded_reasons'] = []
        return result
    reasons = result['degraded_reasons']
    if result['last_error']:
        reasons.append('last_run_failed')
    if result['pending']:
        reasons.append('events_waiting')
    if result['quarantined']:
        reasons.append('events_rejected')
    # The Java producer drops events once the outbox holds LIMIT files. Files that are
    # not valid events keep occupying it until an operator inspects them.
    if result['outbox_files'] >= LIMIT:
        reasons.append('producer_outbox_full')
    elif result['outbox_files'] >= LIMIT * 9 // 10:
        reasons.append('producer_outbox_nearly_full')
    if result['outbox_invalid']:
        reasons.append('invalid_outbox_files')
    if result['outbox_backlog']:
        reasons.append('outbox_backlog')
    if reasons:
        result['state'] = 'degraded'
    elif result['delivered_total'] > 0:
        result['state'] = 'delivering'
    else:
        result['state'] = 'configured_unverified'
    result['end_to_end_verified'] = result['delivered_total'] > 0
    return result


def delivery_empty():
    return {'last_attempt_at': None, 'last_delivered_at': None, 'delivered_total': 0,
            'pending': 0, 'quarantined': 0, 'last_error': None,
            'outbox_files': 0, 'outbox_invalid': 0, 'outbox_backlog': 0, 'outbox_moved_total': 0}


def reconcile_configured(kc, realm, state=Path('.')):
    if (Path(state)/'guardian/config.json').is_file():
        reconcile(kc, realm, config(state).get('enabled') is True)


def reconcile(kc, realm, enabled):
    path = '/' + quote(realm, safe='') + '/events/config'
    current = kc.get(path)
    listeners = current.get('eventsListeners', [])
    desired = [item for item in listeners if item != LISTENER]
    if enabled: desired.append(LISTENER)
    if desired != listeners:
        kc.put(path, {'eventsListeners':desired})


def _read_outbox_event(dfd, name, owner):
    """The checked content of one outbox file; ValueError/TypeError/OSError if it is not an event."""
    import uuid
    if str(uuid.UUID(name[:-5]))+'.json' != name: raise ValueError('invalid filename')
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != owner or before.st_mode & 0o077
                or before.st_nlink != 1 or not 1 <= before.st_size <= 1024):
            raise ValueError('unsafe event file')
        raw = os.read(fd, 1025)
        def unique(pairs):
            result = {}
            for key,value in pairs:
                if key in result: raise ValueError('duplicate JSON field')
                result[key]=value
            return result
        event = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(event,dict) or event.get('id')+'.json' != name: raise ValueError('immutable filename required')
        after = os.fstat(fd)
        linked = os.stat(name,dir_fd=dfd,follow_symlinks=False)
        signature=lambda s:(s.st_ino,s.st_dev,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if signature(before)!=signature(after) or signature(before)!=signature(linked): raise ValueError('event changed')
        return event
    finally:
        os.close(fd)


# Names the Java producer does not count against its budget
_NOT_COUNTED = ('.lock', 'enabled')


def outbox_census(directory, owner=1000):
    """(files that occupy the producer budget, bounded by LIMIT+1; of them well-formed event names)."""
    import itertools
    import uuid
    directory = private_directory(directory, owner=owner)
    total = named = 0
    with os.scandir(directory) as entries:
        for entry in itertools.islice(entries, LIMIT + 1 + len(_NOT_COUNTED)):
            if entry.name in _NOT_COUNTED: continue
            total += 1
            try:
                if entry.name.endswith('.json') and str(uuid.UUID(entry.name[:-5]))+'.json' == entry.name: named += 1
            except ValueError: pass
    return total, named


def import_outbox(directory, spool, owner=1000, batch=100):
    """Import immutable private files, then unlink only after SQLite FULL commit.

    Invalid files remain bounded in-place for operator inspection, never leaked
    into logs. Java temporary/crash leftovers also consume the producer budget:
    the result reports what still occupies the outbox (``outbox_files``), which of
    it is unusable (``invalid``) and how many well-formed events still wait
    (``outbox_backlog``). ``quarantine_invalid`` is the operator recovery.
    Caller runs via podman unshare (same host UID/network, mapped file access).
    """
    import fcntl
    import itertools
    directory = private_directory(directory, owner=owner)
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    imported = invalid = 0
    try:
        lock = os.open('.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=dfd)
        try:
            info = os.fstat(lock)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077: raise ValueError('unsafe outbox lock')
            if info.st_uid != owner: os.fchown(lock, owner, owner)
            fcntl.lockf(lock, fcntl.LOCK_EX)
            with os.scandir(dfd) as entries:
                for entry in itertools.islice(entries, LIMIT+2):
                    if imported >= batch: break
                    name = entry.name
                    if not name.endswith('.json'): continue
                    try:
                        event = _read_outbox_event(dfd, name, owner)
                        spool.enqueue_event(event)  # real durable commit, preserves ID and time
                        os.unlink(name, dir_fd=dfd); os.fsync(dfd); imported += 1
                    except OverflowError: break
                    except (ValueError,TypeError,OSError): invalid += 1
            files, named = outbox_census(directory, owner)
        finally: os.close(lock)
    finally: os.close(dfd)
    # unusable = everything that is not a well-formed name plus files whose content failed the check
    unusable = (files - named) + invalid
    return {'imported':imported,'invalid':unusable,'outbox_files':files,'outbox_invalid':unusable,
            'outbox_backlog':max(0, named - invalid)}


def quarantine_invalid(directory=None, quarantine=None, owner=1000, limit=LIMIT):
    """Operator recovery: move unusable files out of the producer outbox, keep them for inspection.

    Nothing is deleted or rewritten: ``rename`` keeps content, owner and modification time. Valid
    events are left for the importer. Bounded by ``limit`` per run and by QUARANTINE_LIMIT in total.
    """
    import fcntl
    directory = private_directory(directory or outbox_directory(), owner=owner)
    quarantine = Path(quarantine or quarantine_directory())
    if not quarantine.exists():
        quarantine.mkdir(mode=0o700)
        os.chown(quarantine, owner, owner)    # same owner as the outbox (the mapped Keycloak UID)
    quarantine = private_directory(quarantine, owner=owner)
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    qfd = os.open(quarantine, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    moved = kept = 0
    try:
        lock = os.open('.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=dfd)
        try:
            info = os.fstat(lock)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077: raise ValueError('unsafe outbox lock')
            fcntl.lockf(lock, fcntl.LOCK_EX)    # the same lock the importer and the Java producer take
            # Remaining capacity is read UNDER the lock: concurrent recoveries serialize here, so
            # the total bound cannot be overshot by two runs that both saw the same free room.
            room = QUARANTINE_LIMIT - len(os.listdir(qfd))
            if room <= 0:
                raise OverflowError('the quarantine directory is full; inspect and remove its files by hand')
            limit = min(limit, room)    # the total bound also holds inside this run
            names = [e.name for e in os.scandir(dfd) if e.name not in _NOT_COUNTED]
            now = time.time()
            for name in sorted(names)[:LIMIT + 1]:
                if moved >= limit: break
                try:
                    if name.startswith('.event-') and name.endswith('.tmp'):
                        # a producer temporary file is only abandoned long after its write
                        if now - os.lstat(name, dir_fd=dfd).st_mtime < 3600: kept += 1; continue
                        raise ValueError('abandoned temporary file')
                    if not name.endswith('.json'): raise ValueError('not an event file name')
                    _read_outbox_event(dfd, name, owner)
                    kept += 1
                except (ValueError, TypeError, OSError):
                    target = name
                    while True:
                        try:
                            os.stat(target, dir_fd=qfd, follow_symlinks=False)
                            target = '%s.%d' % (name, int(now * 1000)) if target == name else target + 'x'
                        except FileNotFoundError:
                            break
                    os.rename(name, target, src_dir_fd=dfd, dst_dir_fd=qfd)
                    moved += 1
            os.fsync(qfd); os.fsync(dfd)
        finally: os.close(lock)
    finally:
        os.close(qfd); os.close(dfd)
    return {'moved': moved, 'kept': kept, 'quarantine_full': moved >= room}


def reset_storage(state=Path('.'), outbox_owner=1000, outbox=None):
    """Only on restore/clone, while producer and sender are stopped."""
    state=Path(state)
    save_config(state, {'enabled':False})
    for name in ('events.db','events.db-wal','events.db-shm',DELIVERY_FILE):
        (state/'guardian'/name).unlink(missing_ok=True)
    outbox=Path(outbox) if outbox else outbox_directory()
    if outbox.exists():
        private_directory(outbox,owner=outbox_owner)
        # Never follow links or recursively traverse unexpected attacker directories.
        with os.scandir(outbox) as entries:
            for entry in entries: os.unlink(entry.path)
        fd=os.open(outbox,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)


def prepare(state=Path('.'), outbox=None):
    """Run as module UID before container start. Outbox owner uses podman mapping."""
    import subprocess
    state = Path(state).resolve()
    outbox = Path(outbox) if outbox else outbox_directory()
    directory = private_directory(state/'guardian')
    current = config(state)
    atomic(directory/'runtime.env', ('KC_PROXY_TRUSTED_ADDRESSES='+','.join(current['trusted_proxy_addresses'])+'\n') if current.get('enabled') else '')
    # Python code is constant, no shell interpolation. No secrets passed to subprocess.
    script = '''import os,stat,sys
from pathlib import Path
p=Path(sys.argv[1]);old=Path(sys.argv[3])
if old.is_dir() and not old.is_symlink() and not p.exists():os.rename(old,p)  # one-time move from the pre-0.1.4 location
p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);p.mkdir(mode=0o700,exist_ok=True)
s=p.lstat()
if not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o077 or s.st_uid not in (0,1000): raise ValueError('unsafe outbox')
os.chown(p,1000,1000)
m=p/'enabled'
if sys.argv[2]=='1':
 fd=os.open(m,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600);os.fsync(fd);os.close(fd);os.chown(m,1000,1000)
else:m.unlink(missing_ok=True)
fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);os.fsync(fd);os.close(fd)
'''
    subprocess.run(['podman','unshare','python3','-c',script,str(outbox), '1' if current.get('enabled') else '0', str(state/'guardian-outbox')],check=True,capture_output=True)
