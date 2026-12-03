# Guardian event adapter

The optional adapter reports failed sign-ins to a Guardian module on the same node.
Configure it with the `configure-guardian` action (`enabled`, `endpoint`, `token`,
`trusted_proxy_addresses`); read the state with `get-guardian-status`.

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
