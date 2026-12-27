---
summary: 'Module census, labelled objects: which readers list SSO clients, DNS records, firewall rules and secret names, what turns each on and which identity it uses.'
summary_of: outline:sha256:dfb8934076c1b727
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Modules: the census of labelled objects

> Part of [what the census gathers](census.md) ([[modules]])
> ([ADR-0040](../adr/0040-modules-are-replaceable-by-construction.md), decision 3).

**Labelled objects (ADR-0040 decision 3).** A module also creates objects in other systems: SSO
clients, DNS records, firewall rules and secrets. A provider's read-only adapter lists them by name
and label (never a value), and a host's answer carries them as `labelled`, per kind a list of
`{name, label}`, `label` null for an object that carries none. A label is a module id (a firewall
rule comment's `hnx:<id>` is read as `<id>`), `hnx:core`, `hnx:site` or `builtin`, the provider's
own defaults (a manifest's `builtin` list is a later step; the census reads the label the reader
reports). `gather` writes the inventory's `labelled` with every kind some host
read, checks each name and label again, and fails the census when two hosts label one object
differently. A kind no host read is named in `not_gathered` (`sso_clients`, `dns_records`,
`firewall_rules`, `secrets`), and an inventory made before these kinds existed is read the same
way: never as clean.

`hnx modules check --running` fails on a labelled object whose module the site does not select (a
leftover), and on one with no label at all; a selected module's, a reserved owner's and a
`builtin` object do not fail.

**The readers.** The census role reads each kind where a site sets its reader up, on the host the
settings are on. Every reader is off until then, and its kind stays in `not_gathered` (the gather
names the setting). A reader that is set up and cannot read **fails the census**: a refused
identity, a host that times out or an answer off the shape is never an empty list. No reader writes
or returns a value.

| Kind | Turned on by | Its identity |
|---|---|---|
| `sso_clients` | `module_census_sso_reader` (the provider module's id), `_sso_settings`, `_sso_secret_ref` | a client with a service account whose only role is `view-clients`, with the client scope `kc-admin-api` |
| `dns_records` | `module_census_dns_reader`, `_dns_settings`, `_dns_secret_ref` | an API token of a user who may only view zones, every zone |
| `secrets` | `module_census_secrets_reader`, `_secrets_settings`, `_secrets_secret_ref` | an AppRole with the policy [`census-policy.hcl`](../../ansible/roles/openbao/files/census-policy.hcl): metadata only |
| `firewall_rules` | `module_census_firewall_become: true`, per host | root, for `nft -j list ruleset` |

A secret reference is resolved on the controller and sent to the reader on its standard input,
never as an argument, and the task is `no_log`. For example, on the host of the IdP:

```yaml
module_census_sso_reader: keycloak
module_census_sso_secret_ref: secret:keycloak/census-client-secret
module_census_sso_settings:
  address: <the address the IdP listens on>
  port: 8443
  server_name: idp.example.com
  cafile: /var/lib/hnx-modules/keycloak/tls/ca.pem
  realm: lab
  client_id: census-reader
module_census_dns_reader: technitium   # on the DNS server's host
module_census_dns_secret_ref: secret:technitium/census-token
module_census_dns_settings: {address: "<https, or a loopback http URL of the API>"}
module_census_secrets_reader: openbao   # on one host
module_census_secrets_secret_ref: secret:openbao/census-secret-id
module_census_secrets_settings:
  address: <the secret store's https URL>
  cafile: /etc/homelabnext/ca.pem
  role_id: 00000000-0000-0000-0000-000000000000
  namespaces: {idp: "hnx:core"}
```

The reader's own client or user is made by hand, so give it an owner (`hnx.module` =
`hnx:site` on the client), or the check names it as unowned.

- **SSO clients** (`modules/keycloak/census/keycloak_read.py`): each client's id and its
  `hnx.module` attribute. The IdP's default clients are `builtin`; a listing with no client at all
  is an error. A client that stores `builtin` itself has no owner.
- **DNS records** (`modules/technitium/census/technitium_read.py`): each record set as
  `<name>/<TYPE>` and the `hnx-module=<label>` marker in its comment. A zone's own SOA and NS
  records, and the records of the server's internal zones, are `builtin`; a set whose records
  disagree is unowned. A zone the user may not view is left out by the server without a word.
  The token is in each request, so the address is https, or http to a loopback address only. A
  server whose admin port speaks plain HTTP only is read by running the reader on the server's own
  host, over a loopback address the port listens on. The in-tree DNS role publishes the port on the
  guest's address only, so it needs a TLS front or a loopback publish, which neither role adds.
- **Firewall rules** (the role's `firewall_labels` module): each module chain of the egress table
  `inet hnx_egress`, as `<host>/inet/hnx_egress/<chain>`, owned by the `hnx:<id>` comment on the
  rule that jumps to it, and every rule elsewhere whose comment starts `hnx:`. Other rules are
  not a module's and are not listed; a rule added inside a module's chain is not seen. A host that
  is not set to list its rules is not compared: the inventory records it (`partly_read`),
  `check --running` says on how many hosts the rules were compared, and `hnx decommission check`
  reads the kind as `REVIEW`, never `CLEAN`.
- **Secrets** (`ansible/roles/openbao/files/census_read.py`): each entry of the KV version
  2 mount as `secret:<path>`, never a value. Its owner is the metadata key `hnx_module`. `hnx
  modules render` writes what that key should hold (`secrets/metadata.json`), but **nothing sends
  it to the store yet**, so the namespace `secret:<id>/` is what carries the owner. A namespace
  that is no module's (`idp/`, for one) reads as a leftover until `namespaces` in the settings, or
  the key on the entry, says `hnx:core` or `hnx:site`.

## What is not labelled yet

- **The mapping is given by hand** (`--module-row ROW=MODULE`); nothing derives it from the modules
  yet. Without it the `dns_zone` generator leaves a row's records **unmarked**, since it does not
  know whose they are (host records are always `hnx:site`). Given for some rows only, it labels the
  others `hnx:site` too: name every module's rows or none.
- **The realm generator**, older, labels every client `hnx:site` without the mapping: a census would
  take a module's client for the site's.
- **`secrets/metadata.json` is not complete.** It names the secrets a module's manifest and site
  configuration mention under the module's own `secret:<id>/`, and the client secret of a row with
  SSO. A secret a role takes from its own defaults is not in it.
