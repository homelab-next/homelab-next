<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `update-relay`: an allowlisting proxy for update downloads

A feature module ([module manifest](../../docs/modules.md)) for a network zone whose guests have no
internet access. The relay is a [Squid](http://www.squid-cache.org) forward proxy on one guest. A
client in the zone may fetch updates through it, only from the domains listed for that client, and
nothing else. It is the second, independent layer: **the module does not open any network path.** The
firewall row that lets the relay's guest reach the internet is the site's. Open it for a maintenance
window only, and close it again; with it closed the relay refuses to reach anything.

| | |
|---|---|
| Kind | feature, no slot, no registry row, no public route, no SSO, no secret, no state |
| Product | Squid 7.x in the Canonical-maintained image `docker.io/ubuntu/squid`, pinned by tag and digest |
| Host role | `server`: kind `vm`, exposure internal, baseline `base`, footprint 1 vCPU, 1 GB, 5 GB |
| Role | `update_relay` (role interface v1), a wrapper of the core `compose_app` |

## What it enforces

- Each client is one host (a bare IPv4 address or a /32) with **its own** list of exact host names. A
  request is allowed only when the client address **and** the destination name match in the same
  rule. Another client's list does not help it.
- Refused before any allow line: destinations in private, loopback, link-local, carrier-grade-NAT
  and other non-public ranges (so an allowed name that is made to point inside is still refused),
  destinations written as an IP address, `CONNECT` to any port but 443, plain http to any port but
  80, methods other than GET, HEAD and CONNECT, and Squid's cache manager. Everything else is
  refused, last. An empty client list is valid: the relay then refuses everybody.
- A client with `plain_http_only: true` (one that runs software you do not trust) gets no `CONNECT` at
  all: a tunnel's contents cannot be read, and the server behind an allowed name may serve other sites
  too. Its requests are GET or HEAD over plain http, without a body, with a URL of at most
  `update_relay_plain_url_max` characters (counted after percent-decoding: up to three times as many bytes on
  the wire). Its package manager must then use `http://` sources (apt
  checks the signatures). Refusals are in the access log like any other (`method=CONNECT`, the client's
  address, the name asked). Request headers are not limited.
- A name that is not on the asking client's list is refused **before any DNS lookup**, for every
  client: a lookup of a chosen name would carry data out past the refusal. The refusal is in the
  access log with the name asked. Only a listed name is resolved, and then checked for a private
  address.
- Nothing is cached or kept on disk, the client's address is not forwarded (`forwarded_for delete`,
  `via off`), and the access log goes to the container output, one line per request:
  `time=... client=... method=... host=... port=... status=... result=... bytes=...`.
- The container runs as the image's non-root user with a read-only root, every capability dropped,
  no-new-privileges, a memory limit and rotated logs.

## Protocols and known flaws

The relay speaks HTTP only. ICP and HTCP are off (no port is set), no cache peer, helper,
authentication or ICAP service is configured, and `ftp://` requests are refused by the
plain-http rule, so Squid's FTP gateway is never used.

The image tag names the series it started as, not the installed version: read the real one with
`squid-gnutls -v` in the container, and compare it with the
[project's advisories](https://github.com/squid-cache/squid/security/advisories) and
[Ubuntu's tracker](https://ubuntu.com/security/cves?package=squid). The pinned build of
2026-12-21 holds Ubuntu's `squid 7.7-0ubuntu0.26.04.2`, which has the fix for every advisory the
project had published by 2026-12-22. The relay sends no version number, so a scanner that judges
by version alone cannot tell which fixes are in.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `update_relay_bind` | none, **required** | the guest's own IPv4 address to listen on; never `0.0.0.0` or `::` |
| `update_relay_port` | `3128` | the port |
| `update_relay_clients` | `[]` | the clients: a list of `{name, address, domains, plain_http_only}` (the last optional, default false) |
| `update_relay_plain_url_max` | `512` | longest URL of a `plain_http_only` client, after percent-decoding |
| `update_relay_image` | pinned | repository, tag and digest |
| `update_relay_mem_limit` | `512m` | container memory limit |

A client, in the site's variables:

```yaml
update_relay_bind: <the guest's own address>
update_relay_clients:
  - name: build-host
    address: <one client host>    # a /32 is the same; any wider network is refused
    domains: [deb.example.com, security.example.com]
```

Validation refuses, naming the client: a wildcard, an empty list, a bare top-level domain, an IP
address as a destination, a wide client network, a duplicate client name or address, a duplicate
domain. A domain is an exact host name, so `deb.example.com` does not allow `example.com` or
`x.deb.example.com`; list each one.

## Hooks

- **readiness**: the container engine is ready and the inputs are valid.
- **health** (read-only): the container is healthy, a request for a name on nobody's list is refused
  with 403 (the deny is proved), and the port listens on the configured address and no other.
- **upgrade**: refuses a target that is not pinned by tag and digest of the same repository.
- **backup, export, restore**: nothing to do, the relay keeps no data.
- **remove**: takes the container down and deletes the rendered configuration.

## Domains for common updates (examples, to be confirmed)

These are starting points, **to be confirmed by the site from the relay's own denied log**: run a
client once, read the `TCP_DENIED` lines (`host=`), and add only the names that update really needs.
Names change over time. Image registry support is nothing more than more names in a client's list.

| Update source | Names usually needed |
|---|---|
| Debian packages | `deb.debian.org`, `security.debian.org` (or the mirror the site's sources name) |
| Docker Hub images | `registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` (read the redirect: the name changes) |
| GitHub releases | `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` |
| GitHub container registry | `ghcr.io`, `pkg-containers.githubusercontent.com` |

A client uses the relay by setting its package manager's or runtime's proxy to
`http://<update_relay_bind>:<update_relay_port>`.

## Egress

The relay's own requests go to the domains the site lists, over the internet. The site's firewall
opens that path for the relay's guest only, for a maintenance window; the module declares the egress
as optional and never creates it.
