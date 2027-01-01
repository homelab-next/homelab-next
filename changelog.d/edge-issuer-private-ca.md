---
group: Added
---
- The edge's sign-in works with an IdP behind a private CA: `caddy_auth_proxy_issuer_ca` and, for a name DNS does not serve, `caddy_auth_proxy_issuer_address`. Both are empty by default ([the sign-in role](modules/caddy/README.md)).
- A `compose_app` service may have fixed host entries, `extra_hosts` ([the role interface](docs/role-interface.md)).
