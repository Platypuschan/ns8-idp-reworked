"""Registration of opt-in application-device bridges owned by an OIDC client."""
import re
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
