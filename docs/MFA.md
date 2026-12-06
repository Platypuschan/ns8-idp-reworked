# Central password + TOTP MFA

**Default: off.** Installing/updating the module does not activate MFA. There is
no public recovery bypass. An NS8 owner explicitly changes each managed realm's
policy. This is separate from application-local MFA and from machine/API/SSH
credentials at relying parties.

## Security model

The managed browser flow `ns8 password totp v1` has two alternatives:

1. `ns8-mfa-cookie`: reuse a live session only when its private, server-stored
   password+TOTP proof still matches this realm, user, epoch and OTP credentials.
2. A subflow containing REQUIRED `ns8-mfa-password`, `ns8-mfa-otp` and
   `ns8-mfa-proof`, in that order. The first two delegate actual verification to
   Keycloak 26.8.2's password and OTP authenticators. They record successful
   factor callbacks bound to the authentication session/tab and execution IDs.
   The stamp requires both matching callbacks and SUCCESS execution states.

The proof is not a user-editable attribute, ACR/LoA, certificate assertion,
configured-factor flag, broker assertion or static protocol mapper. Its method,
realm epoch, subject, OTP credential fingerprint/generation and server timestamp
are checked at every use. The fingerprint includes the credential IDs, creation
metadata, configuration and secret inside the server only; none are exported.
Changing/removing OTP credentials or blocking/resetting the user invalidates the
proof. Future proofs, realm not-before violations and proofs at/after the
configured maximum age fail. The cookie provider also delegates stock
`prompt`, `max_age`, authentication/session lifetime and restart handling to
Keycloak; it does not manufacture a new proof time on SSO reuse.

`ns8-mfa-completion` checks browser completion, including SSO and required-action
paths. **OTP enrollment is not authentication proof.** A first-time user can
complete Keycloak's ordinary authenticator setup, but then receives a conservative
403 requiring a fresh sign-in from the application with password and TOTP. A
consumed TOTP may require waiting for the authenticator's next code. This avoids
misclassifying SETUP_REQUIRED as successful OTP authentication.

The dynamic `ns8-mfa-token-gate` checks actual server session evidence for access
and ID token issuance, authorization-code redemption, refresh and userinfo. Only
then does it emit the scalar claim:

```
ns8_mfa = password_totp:<current-realm-epoch>
```

A weak/stale session cannot get that claim. Unsupported grants/client flow
bindings are rejected; an old code/refresh cannot acquire a new epoch's assurance.
Userinfo is dynamically gated, not copied from the old JWT. Restricted clients
retain their separate `ns8-client-access` completion and
`ns8-client-group-token-gate` checks, including current LDAP group membership.
LDAP stays READ_ONLY and group membership stays LDAP_ONLY where configured.
There is no password, LDAP user, group or certificate-credential copying.

Signed JWTs already delivered to consumers are not remotely erased. A consumer
which validates JWTs offline still has its existing token lifetime. Central-mode
consumers must enforce the current epoch and achieved claim from the trusted
userinfo path as specified by their integration. RP browser sessions have their
own lifetime; an IdP outage is not instant revocation of every RP session.
Token introspection is not an additional independently verified dynamic MFA
endpoint in this implementation.

## Owner APIs

All schemas reject unknown input fields. `domain` names an existing managed
realm, never `master`. Module callers cannot mutate policy, enumerate MFA users
or reset factors. The `reader` role can read policy; MFA mutation and user
inspection/reset belong to `owner`. The existing clientadm role is not expanded.

- `get-mfa-policy {"domain":"ad.example"}` returns `domain`, `mode`, `revision`,
  `epoch`, `operational`, `sso_behavior:"proven_session"`,
  `sso_max_age_seconds`, and `issues`.
- `alter-mfa-policy {"domain":"ad.example","mode":"password_totp",
  "expected_revision":0,"confirm":true,"sso_max_age_seconds":3600}` explicitly
  enables MFA. Age range: 300–86400 seconds, default 3600. Mode `off` explicitly
  returns to ordinary password/browser behavior. Use the freshly read revision.
- `get-mfa-users {"domain":"ad.example","username":"alice"}` performs one exact
  username lookup and returns `users` with only `user_id`, `username`, `ldap_id`,
  `otp_configured`, `blocked`. It requires the managed READ_ONLY `ns8-ldap`
  federation identity, not merely a matching username.
- `reset-user-mfa {"domain":"ad.example","user_id":"<observed ID>",
  "expected_ldap_id":"<observed immutable LDAP ID>","expected_revision":1,
  "confirmation":"reset-totp-and-revoke-sessions"}` is owner-assisted recovery.
  The owner must independently verify the person's identity before invoking it.
  Response: `user_id`, `revision`, `blocked`, `retryable`, `issues`.

Policy and reset actions hold `idprealm.realms_lock()` across compare-and-swap,
mutation and readback. A stale revision cannot overwrite a concurrent operation.
Read the new revision even after a partial operation; retries use that revision.
Internal callers of `idpmfa.alter_policy`, `reset_user`, `restore_epoch`,
`install_enforcement` or `reconcile` must likewise hold this lock.

The existing own-client-only `get-client-access` response gains `mfa` with
`mode`, `operational`, `epoch`, `claim_name:"ns8_mfa"`, `claim_value` and `issues`.
An off/not-ready policy has `operational:false` and no usable claim value.
This metadata describes enforcement configuration, not a particular user's
achieved assurance. A live group-only example-token probe cannot stand in for
an authenticated MFA session and may report denial under an active MFA policy.

## Cutover, recovery and restore

Policy transitions first persist a new epoch/revision and pending desired state
with the realm **disabled**, read it back, revoke online and offline sessions,
install/check the exact owned flow, completion action and dynamic client gates,
and verify readiness while the realm is still closed. Only then is it reopened.
Failures leave the pending revision and closed realm, not the previous weaker
configuration. Retry with an owner action and the current revision. Do not repair
an active policy by binding the stock/certificate flow in the Keycloak console.

Reset verifies the immutable LDAP identity before any write, persists a blocked
state and fresh credential generation before deletion, deletes **only OTP**
credentials, merges CONFIGURE_TOTP without replacing other required actions,
revokes online/offline sessions, and reads all effects back. A partial failure
returns `blocked:true,retryable:true,issues:["reset_incomplete"]`. A failed
unblock readback re-blocks; if that durability cannot be established, the realm
is closed. Authorized owner retry is the supported recovery. No password, other
factor, certificate registration or directory group is deleted by reset.

Ordinary reconciliation never rotates a healthy epoch or silently activates an
off policy. Drift/incomplete active enforcement closes the realm instead of
weakening it. Certificate/legacy repair paths cannot replace an active MFA flow.
A policy transition turns off remembered certificate-only login enablement but
retains certificate registrations; disabling MFA does not silently re-enable it.
An owner can explicitly configure certificate login later while MFA is off.

Database restore executes a PostgreSQL closure of all active-MFA realms before
Keycloak's first startup, preventing restored sessions from being served during
the startup window. A durable restore marker makes post-start rotate each active
realm's epoch and revision, revoke restored sessions and verify enforcement
before reopening it. Failure retains the marker/closed state. Successful
ordinary starts do not change epochs. Restore completion additionally acquires
the realm lock **after** configure has finished, then reads the marker, the full
realm inventory and each policy. An unreadable inventory (including HTTP 403),
a remaining marker or a non-operational active policy fails the restore action;
it is not reported as an empty successful restore. This completion check does
not consume the marker, repair policies or reopen realms. The existing NS8 agent
credentials and LDAP/SMTP reconciliation remain separate.

External identity brokers, non-OIDC clients, client-specific flow overrides,
direct password grants, implicit flow, client service-account grants, device,
CIBA and token-exchange grants are not supported for active central MFA. Explicit
activation rejects incompatible custom clients/brokers; built-in admin-cli's
password grant is disabled. Bearer-only resource clients do not issue user tokens
and need no issuance mapper. NS8's master-realm service account remains outside
these user-realm policies. WebAuthn and recovery codes are future options, not
alternate accepted methods or recovery routes.

## Native verification and reusable fixture

Build the real optimized runtime with `keycloak-providers/Containerfile`, then:

```sh
podman build -t localhost/ns8-vaultwarden-test-samba \
  -f tests/client-access/Samba.Containerfile tests/client-access
IDP_RUNTIME_IMAGE=<unique-local-runtime-tag> MFA_SLOW=1 python tests/mfa/run.py
python -m unittest discover -s tests -p test_mfa.py -v
```

The runner registers owned cleanup before launch and verifies absence afterwards.
It uses optimized Keycloak 26.8.2, PostgreSQL and a disposable Samba LDAP fixture,
not the development H2 runtime. `MFA_SLOW=1` enables the real 300-second proof-age
boundary test; without it that test is explicitly skipped. Password/OTP failures,
real enrollment and explicit reauthentication, strong/weak cookie reuse,
prompt/max_age, dynamic code/refresh/userinfo denial, credential/epoch changes,
offline sessions, LDAP group revocation, guarded reset, and PostgreSQL
restore-closure/restart are exercised. Injected transport failures and CAS tests
are labelled separately in `tests/test_mfa.py`. Full NS8 backup/restore orchestration,
real certificate possession and a complete external broker login are not claimed
by this disposable suite. Guardian event/outbox acceptance for the owned wrapper
IDs is a separate integration test, not implied by an OTP-negative assertion.

Load `tests/mfa/run.py` with importlib/runpy (not as `__main__`) and call:

```python
policy = install_managed_mfa(kc, domain, expected_revision=0, max_age=3600)
```

`kc` implements `get/post/put/delete` like `kcadmin.Client`; the realm and clients
already exist. This invokes the production owner installer and returns its real
epoch/policy. It creates no users and never substitutes a static `ns8_mfa` mapper.
A combined RP fixture can publish the same actual IdP port inside/outside its
owned pod so the browser and the RP backend use the identical loopback issuer.

## Native NS8 backup/restore acceptance

`tests/ns8/mfa_restore.py` is a **destructive, guest-root** acceptance runner for
an explicitly owned IdP in an isolated Core 3.25.1 guest. Never run it on a live
user instance. It uses real NS8 backup APIs, `module-backup`, Restic, PostgreSQL
archives and `cluster/restore-module`: the source instance is removed, and each
restore must return a new module ID with the original UUID.

Use a separate private evidence directory for each run. Keep the original
`--module` argument constant through phases `prepare`, `backup`, `restore`,
`verify`, `reconcile`, `repeat`, `summary` and `cleanup`. Default mode requires an
isolated image copy prepared with `stage-seams --target <copied-imageroot>`.
Its read-only observers verify that active MFA realms are closed after database
restore and during temporary initialization, and that session revocation and
new-epoch readiness precede reopening. Never stage observers into the production
source tree or ship the instrumented image.

The explicit `--uninstrumented` companion requires every observer file to be
absent. It performs the same functional checks without claiming visibility into
internal startup ordering. The mode is persisted and cannot be switched halfway
through a run. Both modes require actual old-code, online/offline refresh,
userinfo and browser-cookie denial; an unchanged OTP credential; and a fresh
password-plus-TOTP login with the new achieved claim. Ordinary reconciliation
executes the real post-start program and must leave the epoch unchanged.

A fresh run creates a cluster-local backup destination. On a reused disposable
guest, `backup --reuse-owned-repository <UUID>` permits only an explicitly owned,
uniquely identified destination with provider `cluster` and the current node's
exact VPN WebDAV URL. It never silently adopts, creates or changes another
repository. Inspect any interrupted mutation before retrying; the runner does
not automatically clear its interruption barrier.

Evidence contains private credentials, cookies and tokens in owner-only files;
export only the sanitized summary. Cleanup removes only the tracked module IDs.
The parent must tear down the disposable guest/registry and account for retained
backup repositories, snapshots and private evidence. Local backup storage does
not survive loss of the guest. The fixture uses a local Keycloak user and does
not replace the separate LDAP/group/reset-identity or relying-party tests.
