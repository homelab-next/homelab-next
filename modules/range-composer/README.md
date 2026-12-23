<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `range-composer`: named ranges from golden templates (plan only)

A feature module ([module manifest](../../docs/modules.md)). A person writes a manifest for a named
range and reads its dry plan. **This version only plans.** It creates, changes and removes no guest.

## The command

```text
hnx range plan <ranges dir>/<name>.yml --templates <ranges dir>/_templates.yml \
  --scope <elsewhere>/scope.yml --guests <guest records dir> --classifier <path to hnx_artex_cc.py>
```

One row per member: hostname `<name>-<vmid>`, role, node, template VMID, VMID, address. The VMID is
the address's last octet. It reads files and prints: no process, no socket, no file written. All four
options are needed. **The `--classifier` file (the [`artex-cc`](../artex-cc/README.md) one) is executed
as Python: name only a file you trust.** The scope file does not lie beside the manifest: every YAML
file there whose name does not start with `_` is read as a manifest.

| Exit | Meaning |
|---|---|
| 0 | clean plan |
| 2 | invalid or refused |
| 3 | blocked: a template is missing on that node |
| 100 | could not measure: an input is not given or unreadable, or the classifier cannot be used |

Taken: what the guest records in `--guests` hold (addresses, gateways, VMIDs, hostnames) and what
every other manifest holds in the folder the planned one really is in. Records and manifests are
`*.yml` / `*.yaml`; names starting with `_` are neither. A retired record still holds its address, and
a range whose members have guest records already cannot be planned again.

The plan exits 100 on: a record the guest model would refuse (schema, control characters, a file name
that is not its id) or a vm or lxc without a `vmid`; in either folder a folder, a dangling link or a
link without a YAML suffix; a neighbour that does not pass the manifest schema. SOPS-encrypted files
are not decrypted: also 100.

The scope file is exit 100 when it has a repeated key; a top-level key other than `classes` that in
lower case starts with `exclu`, `except`, `trust`, `target`, `class`, `cidr` or `range_sl`; a class
other than `trusted`, `target`, `excluded`; or a key in a class other than `cidrs`, `range_slice`,
`aws_account_ids`, `note`. One exception: under `target`, such a key holding exactly one host is
accepted, and that host counts as taken, since the classifier ignores the key. Other top-level keys
are not checked.

## What the plan cannot see

- A machine or template that exists on a node and has no guest record (or no registry entry).
- Addresses held by things that are no guest (switches, printers, appliances, other people's devices).
- Zone gateways and DHCP pools: only a gateway a record itself names is taken.
- The subnet mask: only a last octet of 255 (and, below 100, of 0) is refused, so another subnet's
  network or broadcast address passes.

A clean plan is therefore not proof that an address or VMID is free. A later version that builds **must
ask the node itself before it creates anything**.

## The manifest and the registry

Schemas: [`manifest.schema.json`](../../homelabnext/range/manifest.schema.json) and
[`templates.schema.json`](../../homelabnext/range/templates.schema.json).

| Role | Template |
|---|---|
| `server-linux`, `web` | `debian-13-cloudinit` |
| `dmz`, `workstation-linux` | `ubuntu-2404-cloudinit` |
| `workstation-win` | `windows11-golden` |
| `dc` | `windows-server-golden` |

A template that does not exist yet is listed with `nodes: {}`, which blocks; a name the registry does
not list is refused. `never_use` lists VMIDs no range may clone from or take.

Refused: an address the classifier does not call `target`; an address, VMID or hostname used twice or
already taken; a VMID below 100 or equal to a template's on any node; a template VMID that a record
holds on that node; a node no template lists; two manifests with one name; a manifest not ending in
`.yml` or `.yaml`; a last octet of 255; a hostname that is a node name; two Windows members whose names
share their first 15 characters; two templates with one VMID on a node; `count` unlike the addresses; a role
and template that do not fit; an unknown template or field; `teardown_policy: auto`; a name unlike the
file name. `ttl` is information only: nothing acts on a date.

## The role

Makes `range_composer_state_dir` (`/var/lib/hnx-ranges`). It does not install `hnx`. Removing the
module is refused while that directory holds anything.

## Not here

Creating, destroying and reporting on ranges; guest records; template mirroring; firewall files.
A plan says nothing about whether a range can be reached or whether a node has room for it.
