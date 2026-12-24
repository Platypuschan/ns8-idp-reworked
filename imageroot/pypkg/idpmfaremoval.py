"""Removal of the central password + TOTP MFA of releases up to 0.1.4-rc.12.

Two-factor authentication belongs to the applications now. Instances that
used the central MFA keep realm attributes, two login flows, a required
action, token-gate mappers on every client and the TOTP credentials that the
enrollment created. The function is idempotent and runs from
keycloak-post-start with the realms lock held, so an update, a restore of an
older backup or a failed attempt all converge.
"""
import sys
import urllib.parse

PREFIX = 'ns8.mfa.'
FLOW = 'ns8 password totp v1'
FORMS = 'ns8 mfa forms v1'
ACTION = 'ns8-mfa-completion'
TOKEN_GATE = 'ns8-mfa-token-gate'
PAGE = 100


def _path(value):
    return urllib.parse.quote(value, safe='')


def _users(kc, base):
    first = 0
    while True:
        users = kc.get(base + '/users', params={'first': first, 'max': PAGE})
        yield from users
        if len(users) < PAGE:
            return
        first += PAGE


def remove_realm_settings(kc, realm):
    """Remove the central MFA from a realm. Return True if something was found.

    The realm stays closed while the enforcement is taken apart. The marker
    attributes are removed last, so a failed run is found and finished by the
    next one; the realm then stays closed until it is.
    """
    base = '/' + _path(realm)
    rep = kc.get(base)
    attrs = dict(rep.get('attributes') or {})
    marked = any(key.startswith(PREFIX) for key in attrs)
    flows = [f for f in kc.get(base + '/authentication/flows') if f['alias'] in (FLOW, FORMS)]
    if not marked and not flows and rep.get('browserFlow') != FLOW:
        return False

    kc.put(base, {'enabled': False})
    if rep.get('browserFlow') == FLOW:
        # Only undo the binding made by the module; a flow bound by an
        # administrator stays untouched.
        kc.put(base, {'browserFlow': 'browser'})
    # The sub-flow goes with its parent; read again before deleting the rest.
    for alias in (FLOW, FORMS):
        for flow in kc.get(base + '/authentication/flows'):
            if flow['alias'] == alias:
                kc.delete(base + '/authentication/flows/' + _path(flow['id']))
    for action in kc.get(base + '/authentication/required-actions'):
        if action.get('providerId') == ACTION:
            kc.delete(base + '/authentication/required-actions/' + _path(action['alias']))
    for client in kc.get(base + '/clients'):
        models = base + '/clients/' + _path(client['id']) + '/protocol-mappers/models'
        for mapper in kc.get(models):
            if mapper.get('protocolMapper') == TOKEN_GATE:
                kc.delete(models + '/' + _path(mapper['id']))
    if marked:
        # The realm has run the central MFA: its TOTP credentials and the
        # pending enrollment were made by it. The default browser flow would
        # keep asking for them.
        for user in _users(kc, base):
            endpoint = base + '/users/' + _path(user['id'])
            for credential in kc.get(endpoint + '/credentials'):
                if credential.get('type') == 'otp':
                    kc.delete(endpoint + '/credentials/' + _path(credential['id']))
            pending = user.get('requiredActions') or []
            if 'CONFIGURE_TOTP' in pending:
                kc.put(endpoint, {'requiredActions': [a for a in pending if a != 'CONFIGURE_TOTP']})
    attrs = {key: value for key, value in attrs.items() if not key.startswith(PREFIX)}
    kc.put(base, {'attributes': attrs, 'enabled': True})
    print(f'Removed the central MFA of realm {realm}', file=sys.stderr)
    return True
