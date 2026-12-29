"""Removal of the device-certificate sign-in of releases up to 0.1.4-rc.9.

The feature (administrator-pinned client certificates, a Keycloak
authenticator and the Traefik `client_certificates` route option) was removed.
Instances that used it keep realm attributes, a login flow copy, an LDAP
mapper, route headers and a proxy secret file. Every function is idempotent
and is called from keycloak-post-start with the realms lock held, so an
update, a restore of an older backup or a failed attempt all converge.
"""
import copy
import os
import sys
import urllib.parse

import agent
import idpsettings

ATTRIBUTE_PREFIX = 'ns8.x509.'
FLOW = 'ns8 certificate browser'
ACCOUNT_MAPPER = 'ns8-account-state'
PROXY_SECRET_FILE = 'x509-proxy-secret'
ROUTE_HEADERS = ('X-Forwarded-Tls-Client-Cert', 'X-Forwarded-Tls-Client-Cert-Info', 'X-NS8-X509-Proxy')
MAPPER_TYPE = 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper'
STORAGE_TYPE = 'org.keycloak.storage.UserStorageProvider'


def _path(value):
    return urllib.parse.quote(value, safe='')


def remove_realm_settings(kc, realm, ldap_component_name):
    """Unbind and delete the certificate flow, drop the device pins and proxy
    proof from the realm attributes and delete the account-state mapper.
    Return True if something was removed."""
    base = '/' + _path(realm)
    rep = kc.get(base)
    changed = False
    if rep.get('browserFlow') == FLOW:
        # Only undo the binding made by the module; the built-in flow is the
        # one it copied. A flow bound by an administrator stays untouched.
        kc.put(base, {'browserFlow': 'browser'})
        changed = True
    for flow in kc.get(base + '/authentication/flows'):
        if flow['alias'] == FLOW:
            kc.delete(base + '/authentication/flows/' + _path(flow['id']))
            changed = True
    attrs = dict(rep.get('attributes') or {})
    stale = [key for key in attrs if key.startswith(ATTRIBUTE_PREFIX)]
    if stale:
        for key in stale:
            del attrs[key]
        kc.put(base, {'attributes': attrs})
        changed = True
    realm_id = rep['id']
    component = next((c for c in kc.get(base + '/components', params={'parent': realm_id, 'type': STORAGE_TYPE})
                      if c['name'] == ldap_component_name), None)
    if component:
        for mapper in kc.get(base + '/components', params={'parent': component['id'], 'type': MAPPER_TYPE}):
            if mapper['name'] == ACCOUNT_MAPPER:
                kc.delete(base + '/components/' + _path(mapper['id']))
                changed = True
    if changed:
        print(f'Removed the device-certificate sign-in settings of realm {realm}', file=sys.stderr)
    return changed


def _stale_route(route):
    request = (route.get('headers') or {}).get('request') or {}
    return bool(route.get('client_certificates')) or any(name in request for name in ROUTE_HEADERS)


def clean_route(route, instance):
    """The request that turns the certificate settings of a route off.

    set-route merges a request over the stored route: absent keys keep their
    stored value. So the option is sent as an explicit false (only if the proxy
    reports it, a proxy without it must not receive an unknown field) and the
    headers are sent as a whole, even when nothing is left of them. A proxy
    without the option regenerates the route file from this request, which
    drops its TLS option as well."""
    clean = copy.deepcopy(route)
    clean['instance'] = instance
    if 'client_certificates' in clean:
        clean['client_certificates'] = False
    headers = clean.get('headers') or {}
    request = {k: v for k, v in (headers.get('request') or {}).items() if k not in ROUTE_HEADERS}
    if request:
        headers['request'] = request
    else:
        headers.pop('request', None)
    clean['headers'] = headers
    return clean


def _own_route(instance):
    """The route as configure-module writes it, for a route that get-route
    cannot read: Traefik disables the routers of a hostname whose TLS options
    disagree (one route was rewritten, the other still names the removed
    option), and get-route then returns nothing."""
    admin = instance == os.environ['MODULE_ID'] + '-admin'
    if not os.environ.get('IDP_HOSTNAME') or (admin and not idpsettings.get('restrict_admin_console')):
        return None
    route = {'instance': instance, 'url': 'http://127.0.0.1:' + os.environ['TCP_PORT'],
             'host': os.environ['IDP_HOSTNAME'], 'http2https': True,
             'lets_encrypt': os.environ.get('IDP_LETS_ENCRYPT', '0') == '1',
             'client_certificates': False, 'headers': {}}
    if admin:  # like idp_routes.restrict_admin
        route.update(path='/admin', ip_allowlist=['127.0.0.1/32', '::1/128'])
    return route


def remove_route_settings():
    """Rewrite the host routes of the module without the certificate option
    and headers, one after the other (set-route is not safe in parallel), then
    delete the proxy secret. Return True when the routes are clean."""
    clean = True
    # Read both before writing: rewriting one route hides the other (see _own_route)
    routes = {instance: agent.get_route(instance)
              for instance in (os.environ['MODULE_ID'], os.environ['MODULE_ID'] + '-admin')}
    for instance, route in routes.items():
        if route:
            if not _stale_route(route):
                continue
            request = clean_route(route, instance)
        else:
            request = _own_route(instance)
            if request is None:
                continue
        response = agent.set_route({**request, 'lets_encrypt_check': False, 'lets_encrypt_cleanup': False},
                                   error_passthrough=False)
        if response['exit_code'] != 0:
            print(agent.SD_WARNING + f"Cannot remove the certificate settings of route {instance}: "
                  f"{response.get('error')}", file=sys.stderr)
            clean = False
    if clean:
        try:
            os.unlink(PROXY_SECRET_FILE)
        except FileNotFoundError:
            pass
    return clean
