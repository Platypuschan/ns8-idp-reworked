# Guardian event adapter

The optional adapter reports failed sign-ins to a Guardian module on the same node.
Configure it with the `configure-guardian` action (`enabled`, `endpoint`, `token`,
`trusted_proxy_addresses`); read the state with `get-guardian-status`.

## get-guardian-status

The status reports only what the adapter itself knows; Guardian decides about bans and does not report back.

- `state`: `disabled`; `configured_unverified` (enabled, no event delivered yet, for example because no sign-in failed); `delivering` (Guardian accepted events and none are waiting); `degraded` (the last delivery run failed, events are waiting, or Guardian rejected events).
- `end_to_end_verified`: `true` once Guardian acknowledged at least one event sent with the current configuration. Changing the configuration starts a new verification.
- `degraded_reasons`: why `state` is `degraded`: `last_run_failed`, `events_waiting`, `events_rejected`, `producer_outbox_full` (the Keycloak producer drops new failures once the outbox holds 10000 files), `producer_outbox_nearly_full` (90 %), `invalid_outbox_files`, `outbox_backlog`. `outbox_files`, `outbox_invalid`, `outbox_backlog` show the numbers. `end_to_end_verified` only says that an earlier event was acknowledged; it does not say the producer can accept new ones.
- Recovery of unusable outbox files: `runagent -m <module> guardian-outbox-recover [--limit N]` moves files that are not valid events from the producer outbox to `~/.local/share/idp-guardian-outbox-invalid` (same owner, same content and modification time; nothing is deleted or rewritten, at most 100000 files are kept there). Valid events stay and are delivered. Inspect or remove the quarantined files by hand. The directory is not mounted into Keycloak and not part of the backup.
- `last_attempt_at`, `last_delivered_at` (epoch seconds, `null` if none), `delivered_total`, `pending` (1 if events were waiting after the last run), `quarantined`, `last_error` (error class of a failed run, never a message or token).

To see whether an address was banned, use Guardian (decisions, inspect-address).

## trusted_proxy_addresses

Keycloak runs behind Traefik and learns the real client address from
`X-Forwarded-For`, but only from proxies it trusts (`KC_PROXY_TRUSTED_ADDRESSES`).
Traefik reaches Keycloak from one of the **node's own addresses**; on a node
with a public address this is typically that public address (hairpin).

- **Omitted (default):** the node's own loopback and global addresses are
  trusted (host entries only, at most 16, never a network). This is correct
  for the normal NS8 setup.
- **Explicit list:** use it only for another proxy topology. A list that does
  not contain the address Traefik connects from makes Keycloak treat that
  address as the client, and Guardian will ban the proxy/node itself (Guardian's
  default ban duration is long). Entries must be literal addresses/networks;
  `0.0.0.0/0` and similar are rejected.
- The default is computed when the action runs and stored. After the node's
  addresses change, run `configure-guardian` again.

A forged `X-Forwarded-For` header from a client is ignored: Traefik provides
the client address and only that value is used.
