<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `artex-cc`: assessment-engine MCP surface, scope tools (first ship)

A feature module ([module manifest](../../docs/modules.md)) that installs the ARTEX-CC
scope-classification MCP server under a dedicated system user, in a pinned Python venv, on an
**isolated** guest (pm204 Phase B's `hnx-assess-01`). It is not a slot provider and has no
public route.

This first ship exposes two **read-only** tools over stdio: `scope_show` and `scope_classify`.
The design (overlay `lab/agent-docs/artex-cc.md`) names the broader tool set — `range_build`,
`range_teardown`, `caldera_operation_run`, `atomic_run`, `stratus_detonate`, `rule_audit`.
Each lands in the SAME module in a later pull request with its engine wiring.

Replacement is by a sibling module: when ARTEX-CC is succeeded, add
`modules/<successor>/` alongside this, flip the overlay's `modules.yml` to the new name,
redeploy. No Python-package surgery is ever needed — all runtime code lives in the single
file `modules/artex-cc/roles/artex_cc/files/hnx_artex_cc.py`.

| | |
|---|---|
| Kind | feature, no slot, no registry row, no public route, no SSO, no reverse proxy, no timer |
| Transport | stdio (first ship); streamable-HTTP + a port is a follow-up ship |
| Host role | `server`: kind `vm`, **exposure `isolated`**, baseline `base`, footprint 2 vCPU, 2 GB, 10 GB |
| Role | `artex_cc` (role interface v1), a plain role (no container) |
| Pinned prereqs | fastmcp `2.13.1`, PyYAML `6.0.2` (both pinned; freshness tracked in `tools/pin_freshness.py`) |
| Egress | install and upgrade only (pypi for fastmcp + PyYAML); runtime egress is denied (`IPAddressDeny=any`) |

## What the role does

- **User and directories.** A dedicated system user (`hnx-artex-cc`, no login, no password,
  never root). The data root (`/var/lib/hnx-modules/artex_cc`), its `src/` and the
  configuration directory (`/etc/hnx-artex-cc`) are **root-owned**, mode `0750`: the service
  user can read + execute them but cannot modify them, so a running service cannot change its
  own code.
- **Environment.** A virtualenv at `<data root>/venv` with pinned `fastmcp` and `PyYAML`.
- **Role-internal entrypoint.** One file — `hnx_artex_cc.py` — deployed to `<data root>/src/`.
  Self-contained: the ``ScopeClassifier``, the MCP SDK plumbing and the CLI are in this one
  file, so the role ships without the full `homelabnext` wheel on the target.
- **systemd unit.** `artex-cc.service` installed (not enabled). The overlay enables and starts
  it once the overlay-managed `scope.yml` is in place at `{{ artex_cc_scope_file }}`.

## Hardening

The unit runs with `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`,
`PrivateTmp=true`, `PrivateDevices=true`, `ProtectKernel{Tunables,Modules,Logs}=true`,
`ProtectControlGroups=true`, `RestrictSUIDSGID=true`, `MemoryDenyWriteExecute=true`,
`RestrictNamespaces=true`, `SystemCallFilter=@system-service` plus deny-list of
`@privileged @resources @obsolete @mount @reboot @swap @cpu-emulation`, and
`IPAddressDeny=any`. `ReadOnlyPaths` restricts the service to the venv, the deployed src
tree and the configuration directory.

## Tools

| Tool | Hint | What it does |
|---|---|---|
| `scope_show` | read-only | Returns the three scope classes (target, trusted, excluded) as structured data: each class's CIDR list, metadata (target carries `aws_account_ids`), any class note |
| `scope_classify` | read-only | Classifies one destination (IP or CIDR) as `target`, `trusted`, `excluded` or `unscoped`. `trusted` wins over `target` for a subnet that lies in both. A CIDR spanning class boundaries is refused |

Behaviour (pinned by `tests/modules/test_artex_cc_module.py`):

- **trusted precedes target**: a trusted subnet carved out of a wider target CIDR classifies
  `trusted` (the overlay scope.yml's real shape).
- **cross-class CIDR is refused**: an input that spans two classes raises a tool error
  `refused (bad-input): ...`.
- **unscoped is a read-out, not a firewall decision**: the API middleware decides what to do
  with an unscoped destination; the classifier only reports what the file says.

The scope file is loaded **once at server build**: a change needs a service restart. This is
deliberate — scope.yml lives in the overlay and is reviewed in a pull request, so a stale
live-read would reflect a change that has not yet landed.

## Operator-owed, in the overlay

1. **The guest**: an isolated guest (2 vCPU, 2 GB, 10 GB), marked `isolated: true`, with the
   module's `server` role on it.
2. **The scope file**: the overlay's `lab/hosts/pm204/scope.yml` rendered to
   `{{ artex_cc_scope_file }}` on the guest (default `/etc/hnx-artex-cc/scope.yml`).
3. **The grant** `grants.egress.artex_cc.server: [internet]` for the install or upgrade
   change.
4. **The enablement**: enable and start `artex-cc.service` once the scope.yml above is in
   place.

## Known limits

- **stdio only** in this ship — callers run the server as a child and talk to it over
  stdin/stdout. The design's streamable-HTTP transport on `7777/tcp` is a follow-up ship
  (adds a listener, an `IPAddressAllow` for the three designed callers, a conformance test
  and a lab/modules.yml port declaration).
- **Two tools only** — the other six (`range_build`, `range_teardown`,
  `caldera_operation_run`, `atomic_run`, `stratus_detonate`, `rule_audit`) land in this same
  module in later pull requests with their engine wiring.
- Runtime egress is denied in the unit. If a later tool needs outbound reach, the unit has to
  be relaxed under the new tool's PR and the egress widened in the manifest.
