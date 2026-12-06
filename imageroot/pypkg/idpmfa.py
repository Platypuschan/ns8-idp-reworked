"""Owner-controlled central MFA. Mutations require idprealm.realms_lock().

Realm attributes are the backed-up store. No credentials enter public responses.
Transitions close the realm before touching enforcement; failures leave it closed.
"""
import os
import secrets
import urllib.parse

import kcadmin

PREFIX = 'ns8.mfa.'
MODE = PREFIX + 'mode'
EPOCH = PREFIX + 'epoch'
REVISION = PREFIX + 'revision'
MAX_AGE = PREFIX + 'max_age'
STATE = PREFIX + 'state'
FLOW = 'ns8 password totp v1'
FORMS = 'ns8 mfa forms v1'
ACTION = 'ns8-mfa-completion'
TOKEN_GATE = 'ns8-mfa-token-gate'
BUILTINS = {'account', 'account-console', 'admin-cli', 'broker', 'realm-management', 'security-admin-console'}
FLAGS = ('directAccessGrantsEnabled', 'implicitFlowEnabled', 'serviceAccountsEnabled')
GRANTS = ('oauth2.device.authorization.grant.enabled', 'oidc.ciba.grant.enabled', 'standard.token.exchange.enabled')


class MFAError(ValueError):
    pass


def path(value):
    return urllib.parse.quote(value, safe='')


def active(rep):
    return (rep.get('attributes') or {}).get(MODE, 'off') != 'off'


def require_owner(task_user=None):
    if (os.getenv('AGENT_TASK_USER', '') if task_user is None else task_user).startswith('module/'):
        raise MFAError('owner_required')


def require_managed(kc, domain):
    if domain == 'master' or domain not in kcadmin.managed_realms(kc):
        raise MFAError('realm_not_managed')


def _attrs(kc, domain, changes, **fields):
    base = '/' + path(domain)
    attrs = dict(kc.get(base).get('attributes') or {})
    attrs.update(changes)
    kc.put(base, {'attributes': attrs, **fields})
    rep = kc.get(base)
    if any((rep.get('attributes') or {}).get(k) != v for k, v in changes.items()) or any(rep.get(k) != v for k, v in fields.items()):
        raise MFAError('write_readback_failed')
    return rep


def _executions(kc, domain, alias):
    return kc.get('/' + path(domain) + '/authentication/flows/' + path(alias) + '/executions')


def _flow_ready(kc, domain):
    root = _executions(kc, domain, FLOW)
    top = [e for e in root if e.get('level', 0) == 0]
    if len(top) != 2 or not any(e.get('providerId') == 'ns8-mfa-cookie' and e['requirement'] == 'ALTERNATIVE' for e in top):
        return False
    if not any(e.get('displayName') == FORMS and e.get('authenticationFlow') and e['requirement'] == 'ALTERNATIVE' for e in top):
        return False
    forms = _executions(kc, domain, FORMS)
    return [(e.get('providerId'), e.get('requirement')) for e in forms] == [
        ('ns8-mfa-password', 'REQUIRED'), ('ns8-mfa-otp', 'REQUIRED'), ('ns8-mfa-proof', 'REQUIRED')]


def _client_issues(client):
    issues = []
    if client.get('protocol', 'openid-connect') != 'openid-connect': issues.append('unsupported_protocol')
    if any(client.get(f, False) for f in FLAGS): issues.append('unsupported_grant')
    if any((client.get('attributes') or {}).get(f) == 'true' for f in GRANTS): issues.append('unsupported_grant')
    if client.get('authenticationFlowBindingOverrides'): issues.append('flow_override')
    return issues


def _issues(kc, domain, rep):
    attrs = rep.get('attributes') or {}
    issues = []
    if not rep.get('enabled', True): issues.append('realm_closed')
    if attrs.get(STATE) != 'ready': issues.append('transition_incomplete')
    if attrs.get(MODE) != 'password_totp' or not attrs.get(EPOCH): issues.append('invalid_policy')
    if rep.get('browserFlow') != FLOW: issues.append('browser_flow_changed')
    try:
        if not _flow_ready(kc, domain): issues.append('flow_incomplete')
        base = '/' + path(domain)
        if kc.get(base + '/identity-provider/instances'): issues.append('broker_not_supported')
        actions = kc.get(base + '/authentication/required-actions')
        if not any(a.get('providerId') == ACTION and a.get('enabled') for a in actions): issues.append('completion_disabled')
        for client in kc.get(base + '/clients'):
            if not client.get('enabled', True) or client.get('bearerOnly', False): continue
            issues.extend(_client_issues(client))
            gates = kc.get(base + '/clients/' + path(client['id']) + '/protocol-mappers/models')
            if not any(m.get('protocolMapper') == TOKEN_GATE for m in gates): issues.append('token_gate_missing')
    except Exception:
        issues.append('enforcement_unreadable')
    return sorted(set(issues))


def get_policy(kc, domain):
    rep = kc.get('/' + path(domain)); attrs = rep.get('attributes') or {}
    mode = attrs.get(MODE, 'off')
    issues = [] if mode == 'off' else _issues(kc, domain, rep)
    if mode == 'off' and attrs.get(STATE) == 'pending':
        issues.append('transition_incomplete')
        if not rep.get('enabled', True): issues.append('realm_closed')
    try:
        revision = int(attrs.get(REVISION, 0)); age = int(attrs.get(MAX_AGE, 3600))
        if revision < 0 or not 300 <= age <= 86400:
            raise ValueError('invalid_policy')
    except (ValueError, TypeError):
        revision = 0; age = 3600; issues.append('invalid_policy')
    return {'domain': domain, 'mode': mode, 'revision': revision, 'epoch': attrs.get(EPOCH),
        'operational': mode == 'password_totp' and not issues, 'sso_behavior': 'proven_session',
        'sso_max_age_seconds': age, 'issues': sorted(set(issues))}


def client_metadata(kc, domain):
    p = get_policy(kc, domain)
    return {key: p[key] for key in ('mode', 'operational', 'epoch', 'issues')} | {
        'claim_name': 'ns8_mfa', 'claim_value': 'password_totp:' + p['epoch'] if p['operational'] else None}


def _ensure_execution(kc, endpoint, provider, requirement):
    found = [e for e in kc.get(endpoint) if e.get('providerId') == provider]
    if not found:
        kc.post(endpoint + '/execution', {'provider': provider})
        found = [e for e in kc.get(endpoint) if e.get('providerId') == provider]
    if len(found) != 1: raise MFAError('ambiguous_flow')
    kc.put(endpoint, {**found[0], 'requirement': requirement})


def install_enforcement(kc, domain):
    """Idempotent production installer; caller MUST close realm and hold lock.

    Also usable by disposable native fixtures with the normal Admin REST adapter.
    No static claim mapper is ever installed.
    """
    base = '/' + path(domain)
    providers = {a['id'] for a in kc.get(base + '/authentication/authenticator-providers')}
    if not {'ns8-mfa-cookie', 'ns8-mfa-password', 'ns8-mfa-otp', 'ns8-mfa-proof'} <= providers:
        raise MFAError('provider_not_installed')
    aliases = {f['alias'] for f in kc.get(base + '/authentication/flows')}
    if FLOW not in aliases:
        kc.post(base + '/authentication/flows', {'alias': FLOW, 'providerId': 'basic-flow', 'topLevel': True, 'builtIn': False})
    root = base + '/authentication/flows/' + path(FLOW) + '/executions'
    _ensure_execution(kc, root, 'ns8-mfa-cookie', 'ALTERNATIVE')
    if not any(e.get('authenticationFlow') and e.get('displayName') == FORMS for e in kc.get(root)):
        kc.post(root + '/flow', {'alias': FORMS, 'type': 'basic-flow', 'provider': 'basic-flow'})
    subs = [e for e in kc.get(root) if e.get('authenticationFlow') and e.get('displayName') == FORMS]
    if len(subs) != 1: raise MFAError('ambiguous_flow')
    kc.put(root, {**subs[0], 'requirement': 'ALTERNATIVE'})
    forms = base + '/authentication/flows/' + path(FORMS) + '/executions'
    for provider in ('ns8-mfa-password', 'ns8-mfa-otp', 'ns8-mfa-proof'):
        _ensure_execution(kc, forms, provider, 'REQUIRED')
    if not _flow_ready(kc, domain): raise MFAError('flow_incomplete')
    actions = kc.get(base + '/authentication/required-actions')
    if not any(a.get('providerId') == ACTION for a in actions):
        kc.post(base + '/authentication/register-required-action', {'providerId': ACTION, 'name': 'NS8 MFA completion'})
    action = next(a for a in kc.get(base + '/authentication/required-actions') if a.get('providerId') == ACTION)
    kc.put(base + '/authentication/required-actions/' + path(action['alias']), {**action, 'enabled': True, 'defaultAction': False})
    for client in kc.get(base + '/clients'):
        if client.get('bearerOnly', False): continue
        if client.get('clientId') in BUILTINS and any(client.get(f, False) for f in FLAGS):
            # Built-in admin-cli password grant is not an allowed escape hatch.
            kc.put(base + '/clients/' + path(client['id']), {**client, **{f: False for f in FLAGS}})
        endpoint = base + '/clients/' + path(client['id']) + '/protocol-mappers/models'
        if not any(m.get('protocolMapper') == TOKEN_GATE for m in kc.get(endpoint)):
            kc.post(endpoint, {'name': 'NS8 achieved MFA', 'protocol': 'openid-connect', 'protocolMapper': TOKEN_GATE, 'config': {}})


def revoke_sessions(kc, domain, user_id=None):
    """Explicitly revoke online AND offline sessions and verify absence."""
    base = '/' + path(domain)
    clients = kc.get(base + '/clients')
    # Offline sessions are not covered by the realm logout-all endpoint.
    for client in clients:
        endpoint = base + '/clients/' + path(client['id']) + '/offline-sessions'
        while True:
            sessions = kc.get(endpoint, params={'first': 0, 'max': 100})
            targets = [s for s in sessions if user_id is None or s.get('userId') == user_id]
            if user_id is not None:
                targets = kc.get(base + '/users/' + path(user_id) + '/offline-sessions/' + path(client['id']))
            if not targets: break
            for s in targets:
                kc.delete(base + '/sessions/' + path(s['id']) + '?isOffline=true')
            if user_id is None:
                remaining = kc.get(endpoint, params={'first': 0, 'max': 100})
                if {s['id'] for s in targets} & {s['id'] for s in remaining}:
                    raise MFAError('offline_revocation_incomplete')
            if user_id is not None:
                if kc.get(base + '/users/' + path(user_id) + '/offline-sessions/' + path(client['id'])):
                    raise MFAError('offline_revocation_incomplete')
                break
    if user_id is None:
        kc.post(base + '/logout-all')
        if any(s.get('active', 0) for s in kc.get(base + '/client-session-stats')):
            raise MFAError('session_revocation_incomplete')
    else:
        kc.post(base + '/users/' + path(user_id) + '/logout')
        if kc.get(base + '/users/' + path(user_id) + '/sessions'):
            raise MFAError('session_revocation_incomplete')


def alter_policy(kc, domain, mode, expected_revision, confirm, sso_max_age_seconds=3600, task_user=None, **unknown):
    require_owner(task_user)
    if unknown: raise MFAError('unknown_fields')
    require_managed(kc, domain)
    if confirm is not True: raise MFAError('confirmation_required')
    if mode not in ('off', 'password_totp'): raise MFAError('invalid_mode')
    if type(sso_max_age_seconds) is not int or not 300 <= sso_max_age_seconds <= 86400: raise MFAError('invalid_max_age')
    policy = get_policy(kc, domain)
    if 'invalid_policy' in policy['issues']: raise MFAError('invalid_policy')
    if type(expected_revision) is not int or expected_revision != policy['revision']: raise MFAError('revision_conflict')
    base = '/' + path(domain); rep = kc.get(base)
    if not rep.get('enabled', True) and (rep.get('attributes') or {}).get(STATE) != 'pending':
        raise MFAError('realm_disabled')
    if mode == 'password_totp':
        if kc.get(base + '/identity-provider/instances'): raise MFAError('broker_not_supported')
        if any(_client_issues(c) for c in kc.get(base + '/clients') if c.get('enabled', True) and c.get('clientId') not in BUILTINS):
            raise MFAError('unsupported_client')
    # Desired mode, new epoch and pending marker survive failures. Never roll back
    # to an old proof/session or reopen traffic after partial installation.
    _attrs(kc, domain, {MODE: mode, EPOCH: secrets.token_hex(24), REVISION: str(expected_revision + 1),
        MAX_AGE: str(sso_max_age_seconds), STATE: 'pending', 'ns8.x509.enabled': 'false'}, enabled=False)
    revoke_sessions(kc, domain)
    if mode == 'password_totp':
        install_enforcement(kc, domain)
        browser = FLOW
    else:
        # Never restore a remembered certificate-only flow implicitly.
        browser = 'browser'
    _finish_transition(kc, domain, browser, mode)
    return get_policy(kc, domain)


def _finish_transition(kc, domain, browser, mode):
    rep = _attrs(kc, domain, {STATE: 'ready'}, browserFlow=browser, enabled=False)
    if mode == 'password_totp' and set(_issues(kc, domain, rep)) - {'realm_closed'}:
        _attrs(kc, domain, {STATE: 'pending'}, enabled=False)
        raise MFAError('enforcement_not_ready')
    _attrs(kc, domain, {STATE: 'ready'}, enabled=True)


def reconcile(kc, domain):
    rep = kc.get('/' + path(domain))
    if not active(rep): return
    # Never repair by weakening/rebinding a damaged flow while traffic is open.
    if not get_policy(kc, domain)['operational']:
        _attrs(kc, domain, {STATE: 'pending'}, enabled=False)
        raise MFAError('enforcement_not_ready')


def restore_epoch(kc, domain):
    rep = kc.get('/' + path(domain))
    if not active(rep): return
    attrs = rep.get('attributes') or {}
    _attrs(kc, domain, {STATE: 'pending', EPOCH: secrets.token_hex(24),
        REVISION: str(int(attrs.get(REVISION, 0)) + 1)}, enabled=False)
    revoke_sessions(kc, domain)
    install_enforcement(kc, domain)
    _finish_transition(kc, domain, FLOW, 'password_totp')
    reconcile(kc, domain)


def _identity(kc, domain, user_id, expected_ldap_id=None):
    base = '/' + path(domain)
    user = kc.get(base + '/users/' + path(user_id))
    ldap = (user.get('attributes') or {}).get('LDAP_ID') or []
    storages = [c for c in kc.get(base + '/components', params={'type': 'org.keycloak.storage.UserStorageProvider'})
        if c.get('name') == 'ns8-ldap' and c.get('providerId') == 'ldap'
        and (c.get('config') or {}).get('editMode') == ['READ_ONLY']]
    if len(storages) != 1 or user.get('federationLink') != storages[0]['id'] or len(ldap) != 1 or not ldap[0]:
        raise MFAError('immutable_identity_required')
    if expected_ldap_id is not None and ldap[0] != expected_ldap_id:
        raise MFAError('identity_conflict')
    return user, ldap[0]


def get_users(kc, domain, username, task_user=None):
    require_owner(task_user); require_managed(kc, domain)
    base = '/' + path(domain); attrs = kc.get(base).get('attributes') or {}
    results = []
    for found in kc.get(base + '/users', params={'username': username, 'exact': 'true'}):
        if found['username'].casefold() != username.casefold(): continue
        user, ldap_id = _identity(kc, domain, found['id'])
        creds = kc.get(base + '/users/' + path(user['id']) + '/credentials')
        results.append({'user_id': user['id'], 'username': user['username'], 'ldap_id': ldap_id,
            'otp_configured': any(c.get('type') == 'otp' for c in creds),
            'blocked': attrs.get(PREFIX + 'user.' + user['id'] + '.blocked') == 'true'})
    return {'users': results}


def reset_user(kc, domain, user_id, expected_ldap_id, expected_revision, confirmation, task_user=None, **unknown):
    require_owner(task_user)
    if unknown: raise MFAError('unknown_fields')
    require_managed(kc, domain)
    if confirmation != 'reset-totp-and-revoke-sessions': raise MFAError('confirmation_required')
    policy = get_policy(kc, domain)
    if 'invalid_policy' in policy['issues']: raise MFAError('invalid_policy')
    if type(expected_revision) is not int or expected_revision != policy['revision']: raise MFAError('revision_conflict')
    if not isinstance(expected_ldap_id, str) or not expected_ldap_id: raise MFAError('immutable_identity_required')
    user, _ = _identity(kc, domain, user_id, expected_ldap_id)
    key = PREFIX + 'user.' + user_id + '.'; base = '/' + path(domain)
    _attrs(kc, domain, {key + 'blocked': 'true', key + 'generation': secrets.token_hex(24), REVISION: str(expected_revision + 1)})
    result = {'user_id': user_id, 'blocked': True, 'retryable': True, 'issues': []}
    try:
        # Re-read identity after blocking before touching credentials.
        user, _ = _identity(kc, domain, user_id, expected_ldap_id)
        endpoint = base + '/users/' + path(user_id)
        for credential in kc.get(endpoint + '/credentials'):
            if credential.get('type') == 'otp': kc.delete(endpoint + '/credentials/' + path(credential['id']))
        actions = list(dict.fromkeys(user.get('requiredActions', []) + ['CONFIGURE_TOTP']))
        kc.put(endpoint, {'requiredActions': actions})
        revoke_sessions(kc, domain, user_id)
        check, _ = _identity(kc, domain, user_id, expected_ldap_id)
        if any(c.get('type') == 'otp' for c in kc.get(endpoint + '/credentials')) or not set(actions) <= set(check.get('requiredActions', [])):
            raise MFAError('reset_readback_failed')
        _attrs(kc, domain, {key + 'blocked': 'false'})
        result.update(blocked=False, retryable=False)
    except Exception:
        # Never return exception bodies: Admin credential representations are secret.
        result['issues'] = ['reset_incomplete']
        try:
            _attrs(kc, domain, {key + 'blocked': 'true'})
        except Exception:
            # If per-user block durability cannot be verified, close the realm.
            kc.put(base, {'enabled': False})
            if kc.get(base).get('enabled', True):
                raise MFAError('reset_block_unverified') from None
    result['revision'] = get_policy(kc, domain)['revision']
    return result
