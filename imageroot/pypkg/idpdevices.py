"""Registration of opt-in application-device bridges owned by an OIDC client."""
import re
from pathlib import Path
from urllib.parse import urlsplit

HOST = re.compile(r'(?=.{1,253}\Z)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\Z')

ATTRIBUTE = 'ns8.app_devices_url'
PATH = '/identity/ns8/devices'


def validate_endpoint(value, redirects):
    """Only a fixed HTTPS endpoint on an already registered callback origin."""
    if value is None:
        return None
    if (not isinstance(value, str) or len(value) > 2048
            or not value.startswith('https://') or '?' in value or '#' in value
            or any(c.isspace() or ord(c) < 32 for c in value)):
        raise ValueError('invalid_app_devices_url')
    try:
        url = urlsplit(value)
        host = url.hostname or ''
        if (url.scheme != 'https' or not HOST.fullmatch(host) or url.username is not None or url.password is not None
                or url.port not in (None, 443) or url.path != PATH or url.query or url.fragment
                or host.endswith(('.localhost', '.local', '.internal', '.localdomain'))
                or not re.search(r'[a-zA-Z]', host)):
            raise ValueError('invalid_app_devices_url')
        for item in redirects:
            try:
                callback = urlsplit(item)
                if (isinstance(item, str) and item.startswith('https://')
                        and callback.scheme == 'https' and callback.hostname == host
                        and callback.port in (None, 443)
                        and callback.username is None and callback.password is None):
                    return value
            except (ValueError, TypeError):
                continue
    except (ValueError, TypeError) as error:
        raise ValueError('invalid_app_devices_url') from error
    raise ValueError('invalid_app_devices_url')


def set_endpoint(kc, realm, client, value):
    """Called under realms_lock after ownership and callback validation."""
    path = f"/{realm}/clients/{client['id']}"
    current = kc.get(path)
    attributes = dict(current.get('attributes') or {})
    if value is None:
        attributes.pop(ATTRIBUTE, None)
    else:
        attributes[ATTRIBUTE] = value
    if attributes != (current.get('attributes') or {}):
        kc.put(path, dict(current, attributes=attributes))


def ensure_account_theme(kc, realm):
    """Use the NS8 extension for stock account consoles; preserve custom themes."""
    current = kc.get('/' + realm)
    if current.get('accountTheme') in (None, '', 'keycloak.v3'):
        kc.put('/' + realm, {'accountTheme': 'ns8'})


# Co-located applications: the pod uses pasta, which does not route the public
# address of its own node back to the host. The bridge host is therefore mapped
# to the host gateway when the owning module runs on this node (same approach
# as the Vaultwarden module for its IdP). The mapping is a pod property, so a
# change needs a pod restart, which is scheduled once, delayed.
HOSTS_FILE = 'device-hosts'
APPLIED_FILE = 'device-hosts.applied'
NETWORK_ENV = 'idp-network.env'
MODULE_ATTRIBUTE = 'ns8.module_id'
RESTART_DELAY = 45


def local_hosts(clients, module_nodes, node_id):
    """Sorted bridge hosts of enabled clients whose module runs on node_id."""
    hosts = set()
    for client in clients:
        attributes = client.get('attributes') or {}
        module_id = attributes.get(MODULE_ATTRIBUTE)
        value = attributes.get(ATTRIBUTE)
        if not module_id or not value or str(module_nodes.get(module_id)) != str(node_id):
            continue
        try:
            host = urlsplit(value).hostname or ''
        except ValueError:
            continue
        if HOST.fullmatch(host) and re.search(r'[a-zA-Z]', host) and not host.endswith(('.localhost', '.local', '.internal', '.localdomain')):
            hosts.add(host.lower())
    return sorted(hosts)


def network_args(hosts):
    return ' '.join('--add-host=' + host + ':host-gateway' for host in hosts)


def _read(path):
    try:
        return Path(path).read_text().split()
    except FileNotFoundError:
        return None


def prepare_network():
    """ExecStartPre of the pod: apply the wanted hosts and remember them."""
    hosts = _read(HOSTS_FILE) or []
    hosts = [host for host in hosts if HOST.fullmatch(host)]
    Path(NETWORK_ENV).write_text('IDP_NETWORK_ARGS=' + network_args(hosts) + '\n')
    Path(APPLIED_FILE).write_text(''.join(host + '\n' for host in hosts))


def sync_hosts(hosts, schedule=None):
    """Store the wanted hosts; schedule one pod restart when they differ from
    what the running pod was started with. Returns True when scheduled."""
    wanted = ''.join(host + '\n' for host in hosts)
    if (_read(HOSTS_FILE) or []) != hosts:
        Path(HOSTS_FILE).write_text(wanted)
    if (_read(APPLIED_FILE) or []) == hosts:
        return False
    if schedule is None:
        schedule = _schedule_restart
    schedule()
    return True


def _schedule_restart():
    import subprocess
    # A fixed unit name collapses repeated requests into a single restart.
    subprocess.run(['systemd-run', '--user', '--quiet', '--unit=idp-apply-network',
        '--on-active=' + str(RESTART_DELAY), 'systemctl', '--user', 'restart', 'idp.service'],
        check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def sync_local_hosts(kc, rdb, node_id=None):
    import os
    import idprealm
    import kcadmin
    node_id = node_id if node_id is not None else os.environ['NODE_ID']
    clients = []
    for realm in kcadmin.managed_realms(kc):
        clients.extend(idprealm.module_clients(kc, realm))
    return sync_hosts(local_hosts(clients, rdb.hgetall('cluster/module_node'), node_id))

