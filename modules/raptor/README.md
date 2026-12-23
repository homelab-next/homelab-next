

https://github.com/user-attachments/assets/e80dcdd2-5b0a-495d-a6da-2b38ff119ef4

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `raptor`: self-assessment of the lab's own code and systems, on an isolated guest

A feature module ([module manifest](../../docs/modules.md)) that packages
[RAPTOR](https://github.com/gadievron/raptor) (MIT, Gadi Evron and co-authors; a Claude-Code-native
security self-assessment framework: static analysis with Semgrep, LLM-assisted review of findings,
software composition analysis) on **its own isolated guest**, so the lab can assess **its own code and
its own lab-owned systems**. It is **not a slot provider** and has no conformance target. It only
packages the tool: which targets are assessed, and when, is the operator's, and the module cannot
widen that on its own (see "Targets: the allowlist"). It fits ADR-0056 (defensive agents adapt the
lab's defences by self-audit and self-validation) as the code-review and self-assessment workbench,
and ADR-0030 (agents act only through the broker): nothing here gives an agent a channel, a run is
started by a person, and the gateway key is its own principal's (ADR-0045).

**Scope:** self-audit, self-assessment and code review of lab-owned code and lab-owned hosts. Use
against anything the lab does not own requires explicit permission, and the allowlist is how that is
kept true. Upstream states that its reports support human review and do not certify that a codebase
is secure; the same holds here.

| | |
|---|---|
| Kind | feature, no slot, no registry row, no public route, no SSO, no reverse proxy, **no timer** |
| Product release | upstream tag `v3.1.0` (`raptor_version`), its commit pinned too (`raptor_source_commit`) |
| Licence | MIT (upstream `LICENSE`); each tool keeps its own terms: Semgrep LGPL-2.1, Bandit, gosec and Snyk CLI Apache-2.0, CodeQL the [GitHub CodeQL Terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md), not open source (below); upstream's `THIRD_PARTY_NOTICES.md` also applies |
| Host role | `server`: kind `vm`, **exposure `isolated`**, baseline `base`, footprint 8 vCPU, 32 GB, 100 GB |
| Role | `raptor` (role interface v1), a plain role (no container) |
| Requires | `cap:secrets` (the gateway key, by name) and `cap:inference` (the gateway) |
| Egress | install and upgrade only, optional; at run time the gateway and the allowlisted targets (see Egress) |

## Placement: an isolated guest, and only one

The module's host role declares `exposure: isolated`, so the loader **refuses the selection** unless
the host it lands on is marked `isolated: true` by the site. The module picks no VLAN, address or VM
id: those are the overlay's. A guest that is not isolated never gets this role.

The generated network policy gives an `isolated` role an empty chain (it accepts nothing and drops
everything), so **the guest's own reach to the gateway and to the allowlisted targets is the site's
rules for the isolated network**, written by address, exactly as for the other isolated feature
module. The module declares what it needs (below); it does not open it.

## What the role does

- **User and directories.** A dedicated system user (`hnx-raptor`, no login, no password, never root)
  whose home (`<data root>/home`, 0700) and workspace (`<data root>/workspace`, 0700) are confined to
  the data root (`/var/lib/hnx-modules/raptor`), and which writes only those and the results
  directory. The code (`src/`, `venv/`) and the configuration (`/etc/hnx-raptor`) are root's, so a
  run cannot change what runs the next one.
  The one exception is `src/out`, the service user's: upstream creates it (its logs) on every start and
  stops if it cannot. It also wants `src/codeql_dbs` and `src/engine/schemas` to exist; those stay root's.
- **Source.** `git clone` of `https://github.com/gadievron/raptor.git` at the tag `raptor_version`
  into `<data root>/src` (first clone depth 1, `force`). The checked-out `HEAD` must equal `raptor_source_commit`:
  a tag that moved is refused before anything is installed. A checkout already at that commit is left
  without contacting the remote (a local edit to a tracked file is still reset).
- **Environment.** A virtualenv at `<data root>/venv` built with upstream's own documented
  prerequisites for the standalone CLI: Python 3.13 or newer (checked), the release's pinned
  `requirements.txt`, and Semgrep at `raptor_semgrep_version` (upstream: "Semgrep is needed for
  default source scans"). **Claude Code is not installed**, see "Models".
- **Configuration.** `/etc/hnx-raptor/config.json` (root:group 0640, no secret: the allowlist and the
  paths) and `/etc/hnx-raptor/gateway.env` (the service user's, **0600**, written in a `no_log` task).
- **The wrapper** `/usr/local/bin/hnx-raptor` (`files/hnx_raptor.py`, standard library only).

## Tools installed

| Tool | Version setting | Where (under the data root) | Comes from, and how it is checked |
|---|---|---|---|
| Semgrep | `raptor_semgrep_version` | `venv/bin/semgrep` | pip, version pin |
| Bandit | fixed (`files/bandit-requirements.txt`) | `bandit/bin/bandit` | pip, every wheel by hash |
| gosec (with Debian's `golang-go`) | `raptor_gosec_version` + `raptor_gosec_sha256` | `bin/gosec` | github.com release tarball, sha256 |
| CodeQL bundle, **off** | `raptor_codeql_version` + `raptor_codeql_sha256` | `codeql/codeql/codeql` | github.com `codeql-bundle` release, sha256 |
| Snyk CLI, **off** | `raptor_snyk_version` + `raptor_snyk_sha256` | `bin/snyk` | static.snyk.io, sha256 |

A download that does not match its sum stops the install. The health hook runs each installed tool
as the service user and requires the pinned version.

**After a repository scan the wrapper also runs Bandit and gosec** over the same checkout (this
release of RAPTOR calls neither, and calls CodeQL only with `--codeql`, which the wrapper does not
pass; CodeQL and Snyk are never started). Each has its own limit of 30 minutes, writes SARIF beside
the combined report (`bandit.sarif`, converted from Bandit's JSON, and `gosec.sarif`) and has an entry
under `tools` in `summary.json`: `state` (`ran`, `not run`, `crashed`, `timed out`), `reason`, and
for a run `findings` by severity. `bandit.sarif` holds MEDIUM and HIGH only; the number of LOW
findings is in the summary. Findings never fail a run, and neither does a tool that broke: read
`tools`. Both ignore `nosec` comments, as upstream's Semgrep pass ignores `nosem`.

Neither tool takes its settings from the assessed code (its `.bandit` files are not read). Where a
tool read fewer files than the checkout holds (cgo files, files a build tag leaves out, an unreadable
directory), `reason` says how many; there are no `findings` for a tool that read nothing.

gosec reads each `go.mod` of the checkout with the guest's own Go toolchain and downloads nothing
(`GOTOOLCHAIN=local`, `GOPROXY=off`). A module that needs a newer Go than the guest's (Debian's), or
dependencies that are not vendored, is **not analysed**: `reason` names it and why, and `ran` with a
`reason` means only part of the Go code was read.

A person can also run the tools by hand, for example
`sudo -H -u hnx-raptor /var/lib/hnx-modules/raptor/bin/gosec ./...`. **A hand run is not held to the
allowlist**: whoever runs it chooses the target.

### CodeQL and Snyk are off by default

- **CodeQL** (`raptor_codeql_enabled: true`). The CodeQL terms permit it for academic research, for
  demonstration and for open source code under an OSI-approved licence. Analysing private code, and
  automated use, need a GitHub Code Security (Advanced Security) licence. Switch it on only where your
  use is covered. The bundle is about 1 GB downloaded and several GB unpacked.
- **Snyk** (`raptor_snyk_enabled: true`). Snyk is a hosted service: `snyk test` and `monitor` send
  dependency data, and `snyk code test` uploads **source code**, to Snyk's cloud. It does nothing
  without an account. The role never runs `snyk auth`, installs no token and reads none; an operator
  may run `sudo -H -u hnx-raptor /var/lib/hnx-modules/raptor/bin/snyk auth`. The guest then also needs
  a network rule to Snyk, which this module does not declare. Removing the module deletes the token
  file; revoke the token at Snyk as well. Switching Snyk off removes the binary, not a token.

## Models: only through the site's gateway

The module installs **no provider credential**. `/etc/hnx-raptor/gateway.env` holds exactly two
variables: the gateway's base URL (`raptor_gateway_base_url`, the overlay's, no default is shipped) and
**this instance's own gateway key**, read by name from the secret store (`raptor_gateway_key_ref`,
default `secret:raptor/gateway-key`; the role refuses a reference outside the `raptor/` namespace, and
the key is a per-principal key in the gateway's own spec, ADR-0045, never the gateway's admin key).
The file is the service user's, mode 0600, written in a `no_log` task; the health hook refuses it if it
names anything else, and uses the key once, to ask the gateway for its model list (`GET /v1/models`:
read-only, no model is called), which proves the key is accepted and scoped.

### Can RAPTOR and Claude Code be pointed at the lab gateway? No, not at this pin

Read against upstream `v3.1.0` (`docs/llm.md`, `docs/installation.md`, `core/llm/*`) and this
repository's gateway (`docs/gateway.md`, ADR-0022, ADR-0038). Nothing is patched, shimmed or proxied to
get around it:

1. **The lab's gateway has no Anthropic-compatible route for callers.** It serves
   `POST /v1/chat/completions`, `/v1/embeddings` and `/v1/systemone` (OpenAI protocol) and `GET /v1/models`
   and `/v1/usage`. Anthropic's protocol appears only as an **upstream** translation (a deployment behind
   a role can be an Anthropic model; the caller still speaks the OpenAI protocol). There is no
   `POST /v1/messages` for a client to call.
2. **Claude Code cannot use it.** Claude Code speaks the Anthropic Messages protocol to its base-URL
   setting, so it cannot be pointed at this gateway, and its other mode is a subscription login (a
   provider credential on the guest, which this module forbids). It is therefore not installed. Upstream
   treats it as optional for the standalone CLI (`docs/installation.md`: "optional if you only need the
   standalone CLIs").
3. **RAPTOR's OpenAI-compatible providers take no custom endpoint here.** Its `openai` provider builds
   the client from a fixed provider table (`PROVIDER_ENDPOINTS`), a `models.json` `api_base` is read only
   on a narrow fallback path, and the `ollama` provider takes a host but sends no key (the gateway would
   refuse it).
4. **RAPTOR's Anthropic provider does read its SDK's base-URL and key variables**, so it could be pointed
   at a gateway that serves Anthropic's Messages protocol to callers. The lab gateway is not that today
   (point 1), and adding the route is a gateway change with its own ADR and conformance suite, so this
   module does not set those variables.

So **models only through the gateway is enforced** (no other credential or endpoint exists on the
guest), and **LLM-assisted analysis is not offered**: the module delivers the mechanical self-assessment
(`scan` of a repository with Semgrep and upstream's own checks, `web` against a listed lab-owned host),
which calls no model. The wrapper passes no credential to a run at all. When the gateway serves an
Anthropic caller route (or upstream accepts a custom OpenAI-compatible endpoint with a key), a model mode
is a small, reviewed addition: the env file and its health check are already in place for it.

## Targets: the allowlist

`raptor_targets` is a list in the instance's group variables, **empty by default, which means nothing
is runnable**. Each entry is one of:

| Entry | Meaning | What runs |
|---|---|---|
| `repo:/srv/example/code` | an absolute path on the guest | `raptor.py scan --repo <path>` |
| `repo:https://git.example.org/team/project.git` | an https git URL, no credentials | shallow-cloned into the workspace for the run, scanned, removed |
| `host:app.example.org` | a lab-owned DNS name (no address, no port) | `raptor.py web --url https://app.example.org` |

The wrapper canonicalises what it is given (host names lower-cased, no `..`, no trailing slash, no
space, no credentials in a URL) and runs a target only if it **equals** an entry. Anything else is
refused with exit 2 before any file is written or process started. The role's validation applies the
same grammar to the list, so a malformed entry fails the deploy rather than being skipped.

```text
hnx-raptor list                       # the allowlist (no output: nothing is runnable)
sudo -u hnx-raptor hnx-raptor probe  # can the framework start? runs nothing
hnx-raptor check <target-spec>        # exit 0 if listed, 2 if not; runs nothing
sudo -u hnx-raptor hnx-raptor run <target-spec>
hnx-raptor runs                       # one summary line per past run
```

Runs are **operator-started only**: there is no timer, unit or cron entry, and a test holds that. A run
as any user but the service user is refused (exit 3). The child gets a minimal environment (no inherited
variables, no credential), runs in the workspace, and is stopped at `raptor_run_timeout_s` and recorded `timed-out`.
RAPTOR's own sandbox (Linux namespaces, Landlock, seccomp) is upstream's and unchanged.

## Results and the summary record

Each run writes `<data root>/results/<run id>/`: `report/` (upstream's output tree for the run, set
through `RAPTOR_OUT_DIR`), `run.log` and **`summary.json`**, and appends the same record to
`results/index.jsonl`:

```json
{"schema": "hnx-raptor-run/1", "run_id": "20261212T101500Z-ab12cd34", "target": "repo:/srv/example/code",
 "mode": "scan", "started_utc": "2026-12-12T10:15:00Z", "ended_utc": "2026-12-12T10:21:09Z",
 "outcome": "succeeded", "exit_code": 0, "report_path": "<data root>/results/<run id>/report", "detail": "",
 "semgrep_failed_packs": {"count": 0, "names": []}, "dropped_registry_packs": {"count": 0, "names": []},
 "tools": {"semgrep": {"state": "ran", "reason": "", "findings": {"high": 4, "medium": 9, "low": 0}},
           "bandit": {"state": "ran", "reason": "", "findings": {"high": 0, "medium": 2, "low": 9}},
           "gosec": {"state": "not run", "reason": "no go.mod in the repository"}}}
```

`mode` is `scan` (a repository) or `web` (a host); `outcome` is `succeeded`, `failed`, `timed-out` or `incomplete`, and the wrapper exits 0, 1, 1 and 1 accordingly.
A repository run is `incomplete` when upstream's scan ended well but a rule pack failed or was dropped (upstream still exits 0
then), or when `scan_metrics.json` does not say: `semgrep_failed_packs` and `dropped_registry_packs` (count and names) are in the
summary. Count Semgrep findings as `tools.semgrep` in the summary does, from `combined.sarif`: upstream's `scan_metrics.json`
adds up every pack's rows before deduplication and reads no level from the rule, so its totals are higher and its `error` count lower. Reports
are for human review.

## The secret

| Secret (default name) | Holds |
|---|---|
| `raptor/gateway-key` | this instance's own gateway key (16 or more printable characters), a caller key in the gateway's spec scoped to the roles the site allows it |

Rotating it is changing the secret and converging: the env file is rewritten.

## Egress

Install and upgrade need the internet: the pinned clone from github.com, `pip`, the gosec (and, where
on, CodeQL) releases on github.com and, where on, the Snyk binary on static.snyk.io. That is declared
as one **optional** entry (`to: [internet]`); a site that lists `internet` under
`grants.egress.raptor.server` opts in, and removes the grant after the install.

At run time the role reaches **only** the gateway (declared by requiring `cap:inference`) and the
allowlisted targets: an allowlisted `repo:` URL's git host, an allowlisted `host:` name. A manifest
cannot name a site's hosts, so those rules (and the gateway's, because the generated policy leaves an
isolated role nothing) are the site's own, by address, on the isolated network, and should list the
same targets as `raptor_targets`.

## Hooks

| Hook | What it checks or does |
|---|---|
| `main` | validates, checks the key's form, creates the user and directories, installs the packages, clones the pinned source, builds the environment, writes the env file and the configuration, installs the wrapper |
| `readiness` | the inputs are valid and the gateway key resolves in its form (preflight) |
| `health` | the checkout is the pinned commit, the environment imports upstream's runtime and Semgrep is at the pin, the env file is 0600 and the service user's and holds only the gateway variables, the framework starts as the service user with a run's environment (`hnx-raptor probe`), the wrapper lists exactly the configured allowlist, the gateway accepts this instance's key for its model list (read-only; `raptor_probe_gateway: false` skips it) |
| `backup` | writes a fresh export, then a manifest naming the results and export directories (not the configuration directory, which holds the key) |
| `restore` | `-e raptor_restore_source=<snapshot>`: checks the snapshot, then adds its files to the results; an existing run is never overwritten |
| `upgrade` | validates a newer release and its 40-hex commit and records it as pending; the playbook exports, then converges (re-clone, commit check, reinstall) |
| `export` | writes the open-format exit copy (below) |

Run an upgrade with `-e raptor_target_version=<vX.Y.Z> -e raptor_target_commit=<40 hex>`
(`git rev-parse <tag>^{commit}`); it needs the install-time egress again. **Remove** exports the
results first, then deletes the env file (the key), the wrapper and the configuration; the data root
(with the export) and the service user are kept for the operator to archive.

## Data

One dataset, `runs`, kept forever: every file under the results directory. The export
(`export/<stamp>/files/<key>` plus `listing.jsonl`: key, size, sha256, dataset) is staged in a sibling
directory and renamed into place, regular files only (a link or special file is skipped and counted),
never overwriting an earlier snapshot; the restore refuses a traversing key, a link, a second hard
link, an unlisted or altered file, a duplicate key and an empty listing before it writes. The key and
the allowlist are never in a snapshot.

## Operator-owed, in the overlay

1. **The guest and its placement**: an isolated guest (8 vCPU, 32 GB, 100 GB), marked `isolated: true`
   in the selection's host, with the module's `server` role on it.
2. **The gateway key** `raptor/gateway-key` in the secret store, and a matching caller key in the
   gateway's spec (a per-principal key, ADR-0045), scoped to the roles the site wants this instance to
   call. `raptor_gateway_base_url` in the group variables for `mod_raptor_server`, with
   `raptor_logical_id`.
3. **The allowlist** `raptor_targets`, deliberately, and the isolated network's rules allowing exactly
   those targets and the gateway.
4. **The grant** `grants.egress.raptor.server: [internet]`, only for the install or upgrade change.

## Known limits

- LLM-assisted modes are not offered: neither Claude Code nor RAPTOR's providers can reach the lab
  gateway at this pin (see "Models"); only mechanical self-assessment is usable until the gateway serves
  an Anthropic caller route or upstream accepts a custom OpenAI-compatible endpoint with a key.
- Upstream says of itself that it is "not polished software" and mostly AI-generated; its
  `requirements.txt` pins versions but not hashes, so the environment is as reproducible as the
  pinned versions are, not byte for byte; the pin is the source commit.
- Standard-library wrapper, no TLS or SSO: access is a shell on the isolated guest.
- `host:` targets run upstream's `web` mode against a lab-owned application; point it only at systems
  the lab operates and at times the owner has agreed.
