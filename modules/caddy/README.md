

https://github.com/user-attachments/assets/75090bbc-ea43-46d1-90ef-1e16324d01ae

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `caddy`: the edge provider

A provider module ([module manifest](../../docs/modules.md), draft, ADR-0027 accepted 2026-12-08) that fills
the `edge` slot, the front door of **one deployment**, with stock [Caddy](https://caddyserver.com)
and a forward-auth proxy ([oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/)) in front
of the IdP. It is a **service, not a machine**: the guest is the site's guest file, and the
site's selection places the module's one host role (`edge`) on it. Nothing here names a real
host, address, VM id or secret value; those live only in the private overlay.

| | |
|---|---|
| Slot | `edge` (contract `conformance/protocols/edge.py`, extended suite), stateless, **privileged** (a trust root: always a conformance run and the human review tier) |
| Adapter | the shared `homelabnext.conform.adapters.caddy:make` (a Caddy of its own on loopback, never the lab's) |
| Product | Caddy 2.11.9, `docker.io/library/caddy:2.11.9-alpine` pinned by tag and digest |
| Also runs | oauth2-proxy 7.15.5 (its `-alpine` image from quay.io, pinned by tag and digest); lego 5.6.0 (sha256 per architecture), the ACME client |
| Host role | `edge`: kind `vm`, guest capability `cap:edge`, baseline `base`, footprint 1 vCPU, 768 MB, 4 GB |
| Roles | `caddy` and `caddy_auth_proxy` (role interface v1), each a wrapper of the core `compose_app` |
| Requires | `cap:secrets` (every credential by name), `cap:idp` (the auth proxy signs users in there) |
| Egress | `internet` from the host: the ACME directory and the DNS provider's API (DNS-01) |
| Public route | none of its own: the sites are the deployment's public rows, rendered by the edge generator |

## Why it is built this way

- **One deployment, by construction.** The sites are the edge generator's
  (`homelabnext.generators.builtin.caddy`), which the `caddy` role runs **itself, on the
  controller**: `hnx registry generate <registry> <scratch> --only caddy --edge-host <host> ...`
  for every host in `caddy_edge_hosts`. Validation refuses an empty `caddy_edge_hosts`, so the
  role never renders without `--edge-host`; with it the generator renders only the public rows on
  those hosts and refuses any dial (a site's upstream, the forward-auth proxy) outside them. A
  registry that still holds another deployment's rows (the old lab's) can therefore never reach
  this edge. The role then holds what was rendered to what the overlay declared: the sites are
  **exactly** `caddy_acme_domains` (each on the certificate), the front doors' environment
  placeholders exactly `caddy_front_door_refs`, the forward-auth proxy the auth proxy role's port,
  every upstream TLS file a `.pem` under `/etc/hnx/edge-tls/` named by a `secret:` reference. Any
  difference fails before anything is written: no name gets a route the overlay did not declare.
- **A public-trust certificate obtained on the host (lego, DNS-01), not by Caddy.** Stock Caddy
  obtains certificates over HTTP-01 or TLS-ALPN-01, which need the names to resolve publicly to the
  edge (they never do), or over DNS-01 only with a DNS provider module compiled in: a custom build
  (`xcaddy`) that no upstream publishes, so nothing could pin it by digest. lego is a pinned release
  verified by sha256 per architecture, the same client, pin and pattern as role `openbao`'s ACME
  mode (#367): a `secret:` token reference, a root-only environment file the renewal script reads
  itself, a daily renewal timer, a fixed propagation wait (split-horizon DNS and blocked outbound
  DNS defeat lego's own check), exactly the configured names (`--force-cert-domains`), and a
  **reload, never a restart** (`caddy reload --force` through the admin API inside the container).
  Caddy runs with `auto_https disable_certs disable_redirects` and loads the installed pair.
- **One module, two roles.** The forward-auth proxy exists only for this edge: the generated sites
  dial it, it must be inside the `--edge-host` scope, and its callbacks are the edge's own names.
  It is one module (one placement, one guest, one review), but its own role, so its credentials
  (the IdP client's secret, the cookie key) never reach Caddy's env_file, its hooks are its own and
  its image bumps separately. A provider contributes only rows keyed by the slots it fills, and
  `auth-proxy` is not a slot, so the module contributes the `edge` row and the overlay keeps the
  `auth-proxy` row (below).

## What `caddy` does

- **Sites**: renders them as above and installs them as `config/sites.caddy` beside the role's
  `Caddyfile` (`templates/Caddyfile.j2`), which adds only the global options (admin API on the
  container's loopback, `auto_https disable_certs disable_redirects`, HTTP/1.1 and HTTP/2), a
  health site on the container's loopback, and a **catch-all** (`https://`) that loads the
  certificate and answers **404** for every name no site has. The generator's identity strip
  (every client-sent `X-Auth-Request-*` in every `-`/`_` spelling, and other proxies' identity
  headers) is at the top of every site; the module adds nothing that proxies.
- **Upstream TLS** (registry 2.10 `edge_tls`, H2): every file the generated `caddy/edge_tls.json`
  lists is written from the secret store (`hnx_secret`, `no_log`) to `edge-tls/` under the data
  root, owned by the container's user with the generator's mode (a key 0600), and mounted
  read-only at `/etc/hnx/edge-tls`, where the sites name it. A file no site names any more is
  removed. So the hub is reached over mTLS with the edge's client certificate, verified against
  the lab's CA by its server name.
- **The container** runs `caddy run` as `caddy_uid:caddy_gid` (61010) with a read-only root
  filesystem, every capability dropped but `NET_BIND_SERVICE` (the stock binary carries it as a
  file capability, and the kernel refuses to exec it when the bounding set lacks it; it binds no
  privileged port and `no-new-privileges` keeps the capability from being granted), a memory
  limit, bounded logs and a healthcheck on the loopback health site. It listens on 8443 inside;
  the host publishes it on the guest's own address (`caddy_bind`) at `caddy_port` (443). Its
  containers join the module role's slice (`compose_app_cgroup_parent`), and so do the
  throwaway `caddy validate` container (`--cgroup-parent`) and the renewal unit (`Slice=`).
- **Secrets** reach only their files: the DNS token the root-only `acme-env/dns.env`; a front
  door's shared secret Caddy's env_file (`{env.HNX_SECRET_...}` in the sites); the client key
  `edge-tls/`. `caddy validate` (in a throwaway container, no network) checks the configuration
  before it is started; a changed configuration or TLS file reloads a running Caddy.

Data root `caddy_data_root` (`/var/lib/hnx-modules/caddy`, `root:<caddy_gid>` 0750): `config/`,
`certs/`, `edge-tls/` (read-only in the container), `data/` and `state/` (Caddy's own), `acme/`
(lego's account, key and certificates; root, 0700), `acme-env/` (the DNS token; root, 0700),
`export/`.

## A proxy in front of the edge (off by default)

A tunnel connector on the edge host reaches the edge as the gateway of the edge's compose network,
so that is all the access log says of the caller. Two variables fix it:

```yaml
caddy_trusted_proxies: ["<gateway>/32"]  # the proxy's address as the edge sees it
caddy_client_ip_header: Cf-Connecting-Ip  # the header it puts the client in
```

They add `trusted_proxies static`, `trusted_proxies_strict` and `client_ip_headers` to the global
`servers` options. Entries are addresses or networks, IPv4 /24 or IPv6 /64 or narrower, never the
all-zero address. In the access log `request.remote_ip` stays the direct peer and
`request.client_ip` (what the log pipeline takes) is the client.

**Finding the address.** On the edge host,
`docker network inspect caddy_default -f '{{(index .IPAM.Config 0).Gateway}}'`, and it must equal
`request.remote_ip` of a request known to have come through the tunnel. Trust it as a /32. Docker
may give a recreated network another subnet: the log then shows the gateway again, so re-check.

**Check first** that a request from the local network is logged with the caller's own address as
`remote_ip`. If it shows the gateway (a proxy or NAT in the way of the published port), do not
set this: every such client would be trusted. Look at a VPN client too: a subnet router on the
edge host (Tailscale, WireGuard) rewrites its clients' addresses, so they arrive as the gateway.

- **Who can use the trust**: every process and container on the edge host that reaches the
  published port from that address, not only the connector. Any of them can choose the logged
  `client_ip`; `remote_ip` still shows the gateway.
- **Spoofed headers from anyone else** (a client of the local network) are ignored: `client_ip` is
  its own address. The header must be one the proxy always overwrites (Cloudflare does so for
  `Cf-Connecting-Ip`) or appends to (`X-Forwarded-For`, read from the right), never one it passes
  through unchanged. With `X-Forwarded-For`, keep the trusted list to the proxy's own address: a
  caller inside a wider range is skipped, and an address it forged further left is logged instead.
- **Nothing that decides changes.** The role and the generator write no `client_ip` or
  `remote_ip` matcher and no rate limit; one that limits a site to the local network must use
  `remote_ip`. The auth proxy still gets `X-Real-IP` = the direct peer.
- **Upstreams get the same headers as without the setting.** Caddy would pass a trusted proxy's
  `X-Forwarded-For`, `-Host` and `-Proto` on, and the first `X-Forwarded-For` entries are the
  client's choice, so each site deletes the three first: upstreams see the direct peer (and
  through a tunnel still the gateway). `Cf-Connecting-Ip` passes through as it always has; no
  upstream may trust it.

## What `caddy_auth_proxy` does

oauth2-proxy as the forward-auth check and the sign-in only: no upstream (`static://202`),
`--set-xauthrequest` (the identity headers the edge copies: `X-Auth-Request-User`, `-Groups`,
`-Email`, `-Preferred-Username`), `--reverse-proxy` with `--trusted-proxy-ip` set (`caddy_auth_proxy_trusted_proxy_ips`: `auto` trusts exactly the gateway of the proxy's own compose network, read from docker at deploy time; see "Who the proxy trusts" below), the OIDC authorization code flow with **PKCE
S256** (the realm requires it) at `caddy_auth_proxy_issuer_url`, scope `openid` only (the realm's
client mappers add `preferred_username` and `groups` to every token; the username is the user id
and the e-mail claim, so no address is needed), a host-only `__Host-` cookie (Secure, HttpOnly,
SameSite=Lax, `caddy_auth_proxy_cookie_expire`: 4h by default, at most 12h), no access token or Authorization header passed
on, no provider button, no debug page, sign-in return targets only on the edge's names. The
site's allowed groups come from the generated snippet (`/oauth2/auth?allowed_groups=...`): a
signed-in user outside them gets **403**, never a sign-in loop. Signed out, a page load is
redirected to the sign-in page, and so is a request without `Sec-Fetch-Mode` (curl, an app, the
health probes); a request that says it is not a page load (`Sec-Fetch-Mode: cors`, `same-origin`,
`no-cors`, `websocket`: a script's `fetch`, an image, a WebSocket) gets **401** with one line of
text and `Cache-Control: no-store`, because a browser tells a script of a redirect to another host
only as a network error. The access log shows those as 401. A runtime whose `fetch` sends the header
(Node 20 does) gets the 401 too. **Before you put an app behind the snippet:** its script may read a
401 as the end of its own login and sign its user out; and a service worker of its must pass a page
load on as `fetch(event.request)`, unchanged: a rebuilt request says `cors` or `same-origin`, and the
person is left on the line of text instead of the sign-in page. The generated snippet deletes
the session cookie (`__Host-hnx_auth`, `homelabnext.edge_identity.AUTH_PROXY_COOKIE`) from the
request once `forward_auth` has read it, so no upstream ever receives a session it could replay
against another site. The client is the realm
generator's client for the auth-proxy row: client id = the row's name, secret
`secret:idp/clients/auth-proxy` for a row named `auth-proxy`. The container runs as 61011, read-only, every capability dropped,
published on the guest's address at 4180 (the row's port), where the edge dials it.

**An IdP behind a private CA.** `caddy_auth_proxy_issuer_ca` names a PEM file on the guest (readable for
everyone); the container gets it read-only and trusts only that CA for the issuer, not the public roots.
The proxy reads it when it starts, so recreate the container after you replace the file.
`caddy_auth_proxy_issuer_address` fixes the IPv4 address the container dials for the issuer's name, for a
resolver that does not serve the name. Both are empty by default: public roots and DNS.

### Who the proxy trusts

oauth2-proxy runs with `--reverse-proxy`, so it believes `X-Forwarded-*` only from the peers in
`--trusted-proxy-ip` (unset, it trusts `0.0.0.0/0` and `::/0` and warns at start). The edge dials the
proxy's **published** port on the guest, docker-proxy forwards it, and the proxy sees every
connection coming from the **gateway of its own compose network** (`caddy-auth-proxy_default`),
never from the edge container. With `caddy_auth_proxy_trusted_proxy_ips: auto` (the default) the role
reads that gateway with `docker network inspect`, refuses anything that is not one IPv4 address, and
renders it as a /32. On the first deploy the network does not exist yet, so `main` renders the
project unstarted, runs `docker compose up --no-start` to create the network and the stopped
container, reads the gateway, then renders and starts for real; nothing ever runs with a trust list
that is empty or open. The override is a list of single addresses (`/32` IPv4, `/128` IPv6); any
range, `0.0.0.0/0`, `::/0` and the all-zero address are refused.

**Security premise.** Because docker-proxy rewrites the source address, **any** client that can reach
the published port looks like the gateway and is trusted to set `X-Forwarded-*` (and so the host and
scheme the sign-in uses). The guest firewall must therefore keep the port closed to everything but
the edge (the edge guest admits only 443 from outside). The `health` hook asserts the port is
published on the bind address and nowhere else (`docker compose port`); it cannot see the firewall,
so keeping the port closed there remains the deployment's job.

## Hooks

| Role | Hook | What it checks or does |
|---|---|---|
| `caddy` | `readiness` (also the preflight) | `docker_engine` readiness; the generator renders this deployment's sites, exactly the declared names; every credential in its form (the DNS token one word, a front door's secret 16+ characters, a client key a PEM key, a certificate or CA PEM certificates) |
| `caddy` | `health` | the container healthy; the installed certificate outlives `caddy_acme_health_min_days` and no reload is owed; probed on the edge's own address: **TLS served** for every name, verified against the public trust bundle by that name; an unauthenticated request to a gated site is **redirected to the sign-in page**; a name no site has gets **404**; the **running** configuration (read from Caddy's admin API in the container) deletes every spelling of the identity headers first on every site (the **strip that removes a forged identity header** is in force; the forgery itself is proved end to end by the conformance run, below); every **mTLS upstream** (the hub) refuses a TLS peer without the edge's client certificate and answers with it; every other TLS upstream (the IdP) verifies against the lab's CA by name |
| `caddy` | `export` | `export/snapshot/{acme/...,config/...,listing.jsonl}` (key, size, sha256), root only |
| `caddy` | `backup` | the export, then `compose_app`'s backup manifest (the data root, which holds private keys and the DNS token: see Data) |
| `caddy` | `restore` | one script, two passes: **check** (nothing written: the source and every file opened without following a link, root's and writable by no one else, the listing naming only `acme/` and `config/`, each a single-link regular file of the listed size and sha256), then **apply** (each copied through the descriptor that was checked into a staging file and renamed in, 0600); run `main` afterwards |
| `caddy` | `upgrade` | refuses a target not pinned by tag and digest or from another repository, then records the bump |
| `caddy_auth_proxy` | `readiness` | `docker_engine` readiness; the client secret and the cookie key in their form (the IdP is not asked: its public name is served by this edge, not up before the first install) |
| `caddy_auth_proxy` | `health` | the container healthy; `/ping`; `/oauth2/auth` with no session is 401; signing in for each forward-auth site (the issuer's own site is never asked), asked through the edge (`https://<site>/oauth2/start`, on its own address, TLS verified by the site name), is a 302 to the issuer's authorization endpoint for this client, with `code_challenge_method=S256` and the site's own callback (the proxy read the IdP's discovery document) |
| `caddy_auth_proxy` | `backup`, `export`, `restore` | nothing: it keeps no state (sessions are the users' cookies) |

`export` (so `backup`) writes a new snapshot on every run and reports `changed`.

## Data

| Dataset | Kind | What | Export |
|---|---|---|---|
| `acme` | `state` | lego's account (its key and registration) and its certificates, and the rendered configuration | object-tree, by `caddy`'s export hook |

`edge` is a stateless slot, so the provider entry carries no migration. A lost account is
replaced by a new registration on the next renewal; the backup keeps it because a CAA record
(`accounturi`) names it. **The backup (the guest's, of the whole data root) also holds private
keys and a credential in clear**: the certificate's key, the upstream client key, the ACME
account key and the DNS token. Its target must be encrypted and access-controlled like the
secret store. A restore needs only the export; everything else comes back from the account and
the secret store on the next `main`.

## Using it in a site

The overlay carries every real value ([selection](../../docs/modules/selection.md),
[registry rows](../../docs/modules/registry-rows.md), [apply path](../../docs/modules/apply.md)).
Fictional names below (`example.internal`, documentation addresses).

1. **A guest file** (`lab/guests/edge-01.yml`): a VM, `capability: cap:edge`, baseline `base`,
   resources covering the footprint and the docker engine, `firewall_rules` admitting the
   operator's sources on 443 and SSH from the deploy host only, and a `backup:` policy. **The
   hypervisor's per-VM firewall (the guest file's `firewall_rules`) is a MUST, not a nicety**:
   Docker publishes ports past any INPUT chain inside the guest, so it is the only thing keeping
   the auth proxy's plain-HTTP port 4180 (published on the guest's own address, where the edge
   dials it; the role refuses all interfaces) closed to everyone else. Never open 4180. Outbound: the upstreams' ports (the hub's, the
   IdP's), and 443 to the ACME directory and the DNS provider's API.
2. **The selection** (`lab/modules.yml`): `hosts.edge-01: {guest: guest:edge-01}`,
   `slots.edge: [{provider: caddy, instance: edge, placement: {edge: edge-01}}]` (and `edge` out of
   `planned` and `incumbents`), the `idp` slot served (a provider or an incumbent: the module
   requires it), and `grants.egress.caddy.edge: [internet]`.
3. **The registry rows** (`lab/services.yml`):
   - the module's `edge` row as bound (`registry/services.yml`, `host: edge-01`,
     `version: "2.11.9"`, plus at most `standing`, `backup_job`, `scope`); `hnx modules check`
     compares it field by field;
   - the lab's own `auth-proxy` row, on the same guest, dialled by the generated sites:

     ```yaml
     auth-proxy:
       capability: auth-proxy
       impl: oauth2-proxy
       host: edge-01
       protocol: http
       port: 4180
       health: {kind: http, path: /ping, expect_status: 200}
       upstreams: [idp]
       owner: operator
       version: "7.15.5"
       tls: none
       auth: own
     ```

   - each public row this edge serves, on a host in `caddy_edge_hosts`, with its
     `public_hostname`, `auth: idp` (with `roles`) or `own`, and `edge_tls` when the edge reaches
     it over TLS: the hub as `protocol: https`, `tls: mtls`,
     `edge_tls: {client_cert: secret:caddy/hub-client-cert, client_key: secret:caddy/hub-client-key, ca: secret:<the lab CA>, server_name: <the hub's svc name>}`;
     the IdP as `tls: internal`, `edge_tls: {ca: secret:<the lab CA>}`. A client key must come from
     the module's own store area (`caddy_edge_tls_key_area`, `caddy`): the role refuses a
     row whose `edge_tls.client_key` names another holder's secret.
4. **The secrets**, by name: `caddy/acme-dns-token` (a DNS API token with Zone DNS edit on the
   edge's zone only; delegating `_acme-challenge.<name>` to a zone that holds nothing else narrows
   it further), `caddy/auth-proxy-cookie-secret` (`openssl rand -base64 32 | tr -- '+/' '-_'`),
   `caddy/hub-client-cert` and `caddy/hub-client-key` (the edge's client certificate from the
   lab's CA, its SAN the name the hub pins), and, shared with their other holders: the lab CA's
   certificate, `idp/clients/auth-proxy` (the auth-proxy row's name) (the IdP client's secret, which the realm import
   reads too) and each front door's secret (`status/front-door-secret`, which the hub reads too).
5. **The role variables** (`group_vars/mod_caddy_edge.yml`, carried by `--group-vars`):

   ```yaml
   caddy_logical_id: edge
   caddy_registry: /abs/path/on/the/controller/lab/services.yml
   caddy_edge_hosts: [edge-01, core-01, idp-01]   # every host of THIS deployment's public rows and the auth proxy
   caddy_hnx_cli: [/abs/path/to/the/overlay/venv/bin/hnx]
   caddy_acme_domains: [hub.example.internal, sso.example.internal]
   caddy_front_door_refs: ["secret:status/front-door-secret"]
   caddy_auth_proxy_logical_id: auth-proxy
   caddy_auth_proxy_issuer_url: https://sso.example.internal/realms/<lab name>
   ```

   Caddy dials every upstream, the auth proxy too, by the registry's name for it
   (`<capability>.<svc_label>.<domain>`). Where no DNS serves those names (a test bed),
   `caddy_upstream_addresses` maps each to the IPv4 address to dial; without an entry Caddy answers 502
   at once. Empty by default: DNS alone.

   The rendered inventory's `ansible_host` is the guest's IPv4 address, which both binds default
   to. The hub trusts the edge by its client certificate's name and its address: set the hub's
   `status_hub_client_names` to the certificate's SAN and `status_hub_trusted_proxies` to the
   edge guest (H1).
6. **Apply**: `docker_engine` on `mod_caddy_edge`, then the rendered `modules.yml` twice (the
   second `changed=0`), then `checks/caddy.yml`. The first run obtains the certificate before
   Caddy starts (the renewal unit, so it is in its journal); test against Let's Encrypt's staging
   directory first (`caddy_acme_server`), whose chain the health hook will refuse.
7. **Prove it once on the lab**: the conformance run below with the binary from the pinned image,
   and the health hook (TLS, the sign-in redirect, the strip in the running configuration, the
   hub's mTLS refusal).

## Conformance

`conformance/target.yml` binds the `edge` suite to the shared Caddy adapter. The adapter runs a
Caddy of its own (`$HNX_CADDY`, else `caddy` on `PATH`) on loopback, configured with the
production pieces: the generator's `hnx_forward_auth` snippet and both strips, and this role's
catch-all; only the routing table is the suite's. It translates at the boundary (the module
docstring says how): the contract's `x-auth-user` is forged as every identity header in every
spelling, and read back from what the upstream receives as `X-Auth-Request-Preferred-Username`; the
sign-in redirect is the contract's 401, as is the 401 a script's request gets. CI runs it in the
`precheck` job against the pinned release
(`tests/modules/test_edge_module.py`, `HNX_EDGE_SERVER_REQUIRED=1`). Against the lab's pin:

```sh
docker create --name caddy-bin <caddy_image> && docker cp caddy-bin:/usr/bin/caddy ./caddy && docker rm caddy-bin
HNX_CADDY=$PWD/caddy hnx conform --root <homelab-next checkout> run edge \
  --target modules/caddy/conformance/target.yml
```

Findings: `forwarded-for-appended` (SHOULD) fails by design. Caddy trusts a client's
`X-Forwarded-For` only from a configured `trusted_proxies` (the edge has none by default, it is
the first proxy, and with one its sites drop the header first), so it replaces the header with the connection's address rather than appending to it.
Every MUST passes, and a strip removed from the configuration fails `spoofed-identity-header-stripped`
(the module's test holds that).

## Known limits

- **The forged-header check in `health` is structural**: it reads the running configuration and
  checks the strip is first on every site; the end-to-end proof (a forged header never reaches an
  upstream) is the conformance run against the same binary and snippet. An upstream that echoes
  headers would make it end to end; none is deployed.
- **The containers' network is Docker's default bridge**, so `egress` is not enforced for them
  (`hnx modules check` warns). The ACME client runs on the host, not in a container.
- **The front door's secret and the IdP client's secret** are read by reference from names
  outside the module's own secret namespace (the hub's and the realm's), so the manifest's `credentials` does not
  list them (a module lists only its own namespace).
- **Newer releases exist but are younger than 14 days** at this pin: Caddy 2.11.8 and 2.11.9
  (security fixes, mostly FastCGI and `client_auth` merging, neither used here) and oauth2-proxy
  7.15.6 (dependency CVEs). `tools/pin_freshness.py` reports them once they pass the cooldown.
- **Removal** exports first, takes both containers down, disables the renewal timer and deletes
  the credentials the secret store holds the source of (both env_files, the upstream TLS files,
  the DNS token). The certificate and its key, the ACME account and the export stay unless
  `-e caddy_remove_purge=true` (archive them first if the account is to be kept); the compose
  projects stay.
- **A session outlives a removal at the IdP**: oauth2-proxy has no refresh here (scope `openid`
  only), so a disabled or removed user keeps a session for up to `caddy_auth_proxy_cookie_expire`
  (4h; at most 12h). Rotating the cookie key signs everyone out at once. A short lifetime with
  `offline_access` and cookie refresh is a follow-up with the realm.
- **The auth proxy on the guest's address** rather than on a private network shared with Caddy:
  `compose_app` has no networks key yet, so the two compose projects meet on the guest's address;
  the hypervisor's firewall is the control (above), and Caddy overwrites `X-Forwarded-*` and
  `X-Real-IP` on its own requests. A shared internal network is a follow-up.
- **The renewal unit holds the docker socket** (root on the host) for its reload, in the same unit
  that runs lego, so its sandbox (`ProtectSystem=strict`, only `CAP_CHOWN`) does not confine
  what the socket allows. A reload through a Caddy admin socket on a shared directory, or a
  separate reload unit, is a follow-up.
- **Renewal failures surface late unless paged**: `caddy_acme_on_failure` is empty by default
  (this repository ships no paging unit); without it a failing renewal shows in the unit's
  last-run record and fails `health` only 14 days before expiry. Set it in the overlay.
- **A new public name** needs its registry row (on a host in `caddy_edge_hosts`), the name in
  `caddy_acme_domains` (the role refuses either without the other), and a certificate reissue,
  which the next `main` starts by itself (the installed certificate no longer names exactly the
  configured names).
- **Access log** (SIEM source): every site, and the catch-all that answers 404 for an unknown name,
  names the global logger `hnx_access` (the generator's `log hnx_access` line), which writes one JSON
  line per request to `<data root>/logs/access.log` (the container's `/var/log/caddy`, 50 MiB x 5 files,
  7 days) through the same redaction as the default logger plus the sign-in redirect's `code`,
  `state`, `id_token` and `session_state`. The host's SIEM agent reads the file (one marked localfile
  block in its configuration, added only when the agent is installed, as the IDS and zeek modules do);
  the manager's `archives.json` carries each line to the log pipeline, whose `http_activity` mapping
  takes the client (`request.client_ip`; `request.remote_ip`, the direct peer, is kept beside it,
  and the two differ only behind a [trusted proxy](#a-proxy-in-front-of-the-edge-off-by-default)), the site (`request.host`), the method, `request.uri`, the
  status and the bytes sent. The default logger no longer carries access lines, only warnings and errors.
- **The suite does not prove** the auth proxy's 403 for a signed-in user outside a site's allowed
  groups (the contract has no such check); the generator's tests pin the `allowed_groups`
  argument and `caddy_auth_proxy`'s health proves the sign-in path.
