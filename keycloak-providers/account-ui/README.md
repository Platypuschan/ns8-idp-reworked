# Native account application devices

The account theme is **`ns8`**, inheriting `keycloak.v3`. It adds the `content/ns8-app-devices` menu/view while retaining the complete upstream console. Realm theme selection/reconciliation belongs to the Python installer, not this provider.

## Why rebuild the native console?

Keycloak 26.8.2's dynamic ContentComponent loads a default React component **without props**. Its import map exports React, not `useEnvironment`. A separately bundled `@keycloak/keycloak-ui-shared` has a separate context and cannot access the native adapter safely.

`build-account.mjs` therefore verifies the SHA-256 of the exact 26.8.2 upstream archive, retains its frozen pnpm lockfile, and adds one explicitly recognized content-module import to the native bundle. `ApplicationDevices.tsx` imports the same `useEnvironment` as stock account routes. No token globals, cookie authentication, guessed window state or second OIDC adapter are used. The existing account template/vendor imports remain inherited; the generated Vite manifest and assets are packaged in the provider jar. Build-time Kiota uses invariant globalization because the slim Node image lacks ICU. Production source maps are omitted.

Build the **full Containerfile**; standalone Maven packaging runs Java tests but does not generate account assets:

```sh
podman build -t localhost/ns8-app-devices:20261206 keycloak-providers
```

## API/security contract

- Realm provider: `GET /realms/{realm}/ns8-app-devices` and `POST /realms/{realm}/ns8-app-devices/{clientId}/revoke` with JSON containing `device_id` and optionally the boolean `end_sso` (additionally removes every SSO session of the user after the device revocation; the reply carries `sso_ended`).
- Native `BearerTokenAuthenticator` verifies the account audience/session. Additional authorization requires `azp=account-console`, an enabled nonservice user and the live `account/manage-account` role. Cookies/admin tokens are not substitutes.
- Destinations come only from the selected enabled confidential OIDC client's `ns8.app_devices_url`, independently revalidated as a fixed HTTPS endpoint on an exact registered redirect origin. No IP/local-host literal, userinfo, query, fragment, non-443 port or arbitrary path. DNS names are bounded to valid label/host lengths. HTTPS certificates and hostnames are verified using Keycloak's configured truststore.
- Credential: lowercase hex HMAC-SHA256 with client secret as UTF-8 key and literal UTF-8 message `ns8-app-devices-v1`; sent only as `X-NS8-Devices`. OIDC tokens, cookies and admin credentials never reach the bridge.
- Server-verified token issuer and current user ID form the bridge identity, never request-body identity. Bridge JSON is whitelisted to registered device metadata; internal errors and raw URLs are not returned.
- At most 32 apps, a 10-second aggregate list deadline, at most 3 seconds per whole reply, a 2-second connect timeout, no redirects/ambient proxies, and a 256-KiB reply limit even without Content-Length. Invalid/oversized/truncated replies mark that app unavailable. Revoke requires an explicit matching acknowledgement; missing/foreign devices are 404. Responses are no-store.
- Device revocation does not send user-wide logout notifications or change MFA policy, token claims or SSO lifetimes.

## Verification

Java RED/GREEN tests were run before implementation (missing policy, credential, authorization and bridge classes/methods); an additional URL-label regression failed on the old permissive policy before the fix. Native harness against the unextended upstream image failed with the expected missing API 404, then passed against the built image.

```sh
podman run --rm \
  -v "$PWD/keycloak-providers/ns8-authenticators:/src:Z" \
  -v app-devices-m2:/root/.m2 -w /src \
  docker.io/library/maven:3.10.0-eclipse-temurin-21 mvn -B -q test

IMAGE=localhost/ns8-app-devices:20261206 \
  /path/to/venv/bin/python tests/app-devices/run_native.py
```

Native harness prerequisites: Podman; `requests`, `cryptography`, Playwright Python; installed Playwright Chromium; the existing Python 3.13-slim relay image. It creates only disposable containers/network, synthetic users/secrets, a generated SAN TLS certificate and temporary realm JSON. It binds local HTTP port 18788, uses real Keycloak `start-dev` with an imported disposable H2 realm, and tests outbound HTTPS through the actual truststore. It never uses an HTTP device endpoint or disables TLS checking.

Checks cover native login, real bearer context/list/revoke, stock Personal info navigation, English/German rendering, hostile names as escaped text, cookie/malformed/admin/wrong-audience/wrong-azp/expired bearer rejection, disabled client/user, live manage-account removal, foreign device, unknown body fields, strict TLS SAN, redirects, declared/undeclared size limits, truncated/malformed bodies, slow headers/body and the actual 32-app/10-second limit. Screenshots go to `ARTIFACT_DIR` or `$TMPDIR/app-device-native-evidence` without saving bearer tokens.

**Acceptance boundary:** this harness's TLS bridge is a narrow protocol fixture, not Vaultwarden. The parent must still run a combined check against the actual changed Vaultwarden runtime, including refresh/access-token and same-device-ID re-login invalidation. Optimized PostgreSQL runtime startup is not exercised by this harness; the production image's full optimized Quarkus build is exercised by the Containerfile. No merge, push, release or live rollout is performed.
