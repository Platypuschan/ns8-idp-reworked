#!/usr/bin/env python3
"""Actual account UI -> Keycloak -> TLS -> changed Vaultwarden bridge.

The TLS terminator forwards unchanged requests to a disposable real Vaultwarden.
Only account enrollment/SSO links are synthetic fixtures; no production state.
"""
import argparse
import contextlib
import datetime
import hashlib
import hmac
import http.server
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from playwright.sync_api import sync_playwright


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.PIPE).strip()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--idp-image', required=True)
    parser.add_argument('--vaultwarden-image', required=True)
    parser.add_argument('--vaultwarden-source', type=Path, required=True)
    parser.add_argument('--optimized', action='store_true', help='Use production optimized Keycloak with disposable PostgreSQL')
    args = parser.parse_args()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    base = f'http://127.0.0.1:{port}'
    realm = 'combined-device-lab'
    issuer = base + '/realms/' + realm
    endpoint = issuer + '/ns8-app-devices'
    subject = '00000000-0000-4000-8000-000000000001'
    secret = secrets.token_urlsafe(32)
    scoped = hmac.new(secret.encode(), b'ns8-app-devices-v1', hashlib.sha256).hexdigest()
    name = 'codex-combined-devices-' + uuid.uuid4().hex[:12]
    evidence = Path(tempfile.mkdtemp(prefix='combined-device-evidence-'))
    spec = importlib.util.spec_from_file_location('vw_device_combined_fixture', args.vaultwarden_source/'tests/app-devices/runtime_bridge.py')
    if spec is None or spec.loader is None:
        raise RuntimeError('Vaultwarden fixture missing')
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    fixture.ISSUER = issuer
    lab = fixture.Lab(args.vaultwarden_image)
    lab.secret = scoped
    server = None
    browser = None
    checks = []
    def check(label, condition):
        checks.append({'test': label, 'passed': bool(condition)})
        if not condition:
            raise AssertionError(label)
    try:
        lab.enroll()
        import sqlite3
        with sqlite3.connect(lab.root/'db.sqlite3') as db:
            db.execute('update sso_users set identifier=? where user_uuid=?', (issuer+'/'+subject, lab.users[0]))
            db.execute('update devices set name=? where uuid=? and user_uuid=?', ('Android tablet <img src=x onerror=alert(1)>', lab.devices[0][0]['id'], lab.users[0]))
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.datetime.now(datetime.timezone.utc)
        dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'device.example.test')])
        cert = (x509.CertificateBuilder().subject_name(dn).issuer_name(dn).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1))
                .not_valid_after(now+datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('device.example.test')]), False)
                .sign(key, hashes.SHA256()))
        (evidence/'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (evidence/'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(evidence/'key.pem', 0o600)
        command('podman', 'network', 'create', name)
        # Rootless container gateways live in a separate network namespace.
        # The authenticated TLS fixture is reached through the host alias.
        gateway = 'host.containers.internal'
        forwarded = []
        class Forward(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                if self.path != '/identity/ns8/devices' or not 0 < length < 8192:
                    self.send_error(400)
                    return
                body = self.rfile.read(length)
                payload = json.loads(body)
                if (self.headers.get('X-NS8-Devices') != scoped or self.headers.get('Authorization')
                        or self.headers.get('Cookie') or payload.get('issuer') != issuer or payload.get('subject') != subject):
                    self.send_error(403)
                    return
                forwarded.append(payload['operation'])
                reply = requests.post(lab.url+'/identity/ns8/devices', data=body,
                                      headers={'Content-Type': 'application/json', 'X-NS8-Devices': scoped}, timeout=10)
                self.send_response(reply.status_code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(reply.content)))
                self.end_headers()
                with contextlib.suppress(BrokenPipeError, ssl.SSLError):
                    self.wfile.write(reply.content)
        server = http.server.ThreadingHTTPServer(('0.0.0.0', 0), Forward)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(evidence/'cert.pem', evidence/'key.pem')
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        relay = '''import socket,threading,select
s=socket.socket();s.bind(('0.0.0.0',443));s.listen()
def pump(a):
 b=socket.create_connection((HOST,PORT))
 try:
  while True:
   for source in select.select([a,b],[],[],20)[0]:
    data=source.recv(65536)
    if not data:return
    (b if source is a else a).sendall(data)
 finally:a.close();b.close()
while True:threading.Thread(target=pump,args=(s.accept()[0],),daemon=True).start()
'''.replace('HOST', repr(gateway)).replace('PORT', str(server.server_port))
        password = secrets.token_urlsafe(24)
        data = {'realm': realm, 'enabled': True, 'accountTheme': 'ns8', 'sslRequired': 'none',
                'users': [{'id': subject, 'username': 'combined-user', 'enabled': True, 'email': 'fixture@example.test',
                           'emailVerified': True, 'firstName': 'Combined', 'lastName': 'User',
                           'clientRoles': {'account': ['manage-account', 'view-profile']},
                           'credentials': [{'type': 'password', 'value': password, 'temporary': False}]}],
                'clients': [{'clientId': 'vault', 'name': 'Vaultwarden fixture', 'enabled': True,
                             'protocol': 'openid-connect', 'publicClient': False, 'secret': secret,
                             'redirectUris': ['https://device.example.test/identity/connect/oidc-signin'],
                             'attributes': {'ns8.app_devices_url': 'https://device.example.test/identity/ns8/devices'}}]}
        realm_file = evidence/'realm.json'
        realm_file.write_text(json.dumps(data))
        os.chmod(realm_file, 0o644)
        os.chmod(evidence, 0o755)
        command('podman', 'run', '--detach', '--name', name+'-relay', '--network', name,
                '--network-alias', 'device.example.test', 'docker.io/library/python:3.13-slim', 'python', '-c', relay)
        extra_env = []
        startup = ['start-dev']
        if args.optimized:
            db_password = secrets.token_urlsafe(32)
            (evidence/'postgres.env').write_text('POSTGRES_DB=keycloak\nPOSTGRES_USER=keycloak\nPOSTGRES_PASSWORD='+db_password+'\n')
            (evidence/'keycloak.env').write_text('KC_DB=postgres\nKC_DB_URL=jdbc:postgresql://device-pg:5432/keycloak\nKC_DB_USERNAME=keycloak\nKC_DB_PASSWORD='+db_password+'\n')
            for private in ('postgres.env', 'keycloak.env'):
                os.chmod(evidence/private, 0o600)
            command('podman', 'run', '--detach', '--name', name+'-pg', '--network', name,
                    '--network-alias', 'device-pg', '--tmpfs', '/var/lib/postgresql:rw',
                    '--env-file', str(evidence/'postgres.env'), 'docker.io/library/postgres:18.6-trixie')
            for _ in range(60):
                if subprocess.run(['podman', 'exec', name+'-pg', 'pg_isready', '-U', 'keycloak'], capture_output=True).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise AssertionError('PostgreSQL readiness timeout')
            extra_env = ['--env-file', str(evidence/'keycloak.env')]
            startup = ['start', '--optimized', '--http-enabled=true']
        command('podman', 'run', '--detach', '--name', name+'-idp', '--network', name, '-p', f'127.0.0.1:{port}:8080',
                '-v', str(realm_file)+':/opt/keycloak/data/import/realm.json:ro,Z',
                '-v', str(evidence/'cert.pem')+':/opt/keycloak/conf/truststores/device.pem:ro,Z',
                *extra_env, args.idp_image, *startup, '--import-realm', '--http-port=8080', '--hostname='+base)
        for _ in range(120):
            try:
                if requests.get(issuer+'/.well-known/openid-configuration', timeout=1).ok:
                    break
            except requests.RequestException:
                pass
            time.sleep(1)
        else:
            raise AssertionError('IdP readiness timeout')
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()
            errors = []
            page.on('pageerror', lambda error: errors.append(type(error).__name__))
            bearers = []
            page.on('request', lambda request: bearers.append(request.headers.get('authorization')) if request.url == endpoint else None)
            page.goto(issuer+'/account/')
            page.locator('#username').fill('combined-user')
            page.locator('#password').fill(password)
            page.locator('#kc-login').click()
            page.get_by_role('link', name='Application devices', exact=True).click(timeout=30000)
            page.get_by_text('Android tablet <img src=x onerror=alert(1)>', exact=True).wait_for(timeout=15000)
            check('actual runtime device names render as text', page.locator('img[src=x]').count() == 0)
            check('native console supplies real bearer context', bool(bearers) and all(t and t.startswith('Bearer ') for t in bearers))
            auth = {'Authorization': bearers[-1]}
            response = requests.get(endpoint, headers=auth, timeout=15)
            app = response.json()['applications'][0]
            check('real bridge lists only both owned devices', response.ok and app['available'] and {d['id'] for d in app['devices']} == {d['id'] for d in lab.devices[0]})
            page.screenshot(path=str(evidence/'combined-before.png'), full_page=True)
            row = page.locator('li').filter(has=page.get_by_text('Android tablet <img src=x onerror=alert(1)>', exact=True)).last
            row.get_by_role('button', name='Revoke', exact=True).click()
            page.get_by_role('button', name='Revoke device', exact=True).click()
            page.get_by_text('Android tablet <img src=x onerror=alert(1)>', exact=True).wait_for(state='detached', timeout=15000)
            target, other = lab.devices[0]
            for label, device, status in [('target access rejected', target, 401), ('other access retained', other, 200)]:
                answer = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+device['access']}, timeout=10)
                check(label, answer.status_code == status)
            for label, device, status in [('target refresh rejected', target, 400), ('other refresh retained', other, 200)]:
                answer = requests.post(lab.url+'/identity/connect/token', data={'grant_type': 'refresh_token', 'refresh_token': device['refresh'], 'client_id': 'mobile'}, timeout=10)
                check(label, answer.status_code == status)
            remaining = requests.get(endpoint, headers=auth, timeout=15).json()['applications'][0]['devices']
            check('readback confirms only target removed', [d['id'] for d in remaining] == [other['id']])
            check('unchanged keycloak session still authorizes account API', requests.get(endpoint, headers=auth, timeout=15).ok)
            page.get_by_role('link', name='Personal info', exact=True).click()
            page.locator('input[name=firstName]').wait_for()
            check('stock account navigation remains usable', not errors)
            check('real TLS forwarded list and revoke', 'list' in forwarded and 'revoke' in forwarded)
            page.screenshot(path=str(evidence/'combined-after.png'), full_page=True)
            browser.close()
            browser = None
    finally:
        if browser:
            browser.close()
        if server:
            server.shutdown()
            server.server_close()
        cleanup = []
        for suffix in ('-idp', '-relay', '-pg'):
            subprocess.run(['podman', 'rm', '-f', name+suffix], capture_output=True)
            cleanup.append(subprocess.run(['podman', 'container', 'exists', name+suffix], capture_output=True).returncode == 1)
        subprocess.run(['podman', 'network', 'rm', name], capture_output=True)
        cleanup.append(subprocess.run(['podman', 'network', 'exists', name], capture_output=True).returncode == 1)
        lab.stop()
        # Do not preserve synthetic realm passwords/private key with screenshots.
        if all(cleanup):
            for private in ('realm.json', 'key.pem', 'postgres.env', 'keycloak.env'):
                (evidence/private).unlink(missing_ok=True)
        report = {'checks': checks, 'cleanup': all(cleanup), 'artifact_dir': str(evidence)}
        (evidence/'results.json').write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2))
        if not all(cleanup):
            raise AssertionError('Owned fixture cleanup unconfirmed')


if __name__ == '__main__':
    main()
