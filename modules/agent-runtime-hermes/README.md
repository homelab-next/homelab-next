

https://github.com/user-attachments/assets/a3b0fdc2-f1b4-4060-b79e-cc0c7049f66f

<!-- SPDX-License-Identifier: Apache-2.0 -->
# agent-runtime-hermes

Fills the `agent-runtime` slot with [Hermes Agent](https://github.com/NousResearch/hermes-agent)
behind the agent-runner contract
([ADR-0051](../../docs/adr/0051-agent-sessions-run-behind-a-public-runner-contract.md), decisions
11 to 13). The module is a thin adapter and holds no site value:

| Part | What it is |
|---|---|
| `runtime/runner_body.py` | the runner body: one session spec in, one run of the runtime, the contract's usage stream and answer out. Standard library only, run as `python3 -I` |
| `runtime/plugin/hnx-usage/` | a runtime plugin: one `call` record per model call and one `tool_call` record per MCP tool call, written as they happen; with `--activity-url`, also the run's live steps for the status hub (`activity.py`, [docs/status.md](../../docs/status.md) "The agent runner's live view"), and with `--activity-doing-agents` one short line per tool call on what it is for (`doing.py`, off by default) |
| `patches/0001-mcp-call-meta.patch` | the one source change (listed in `module.yml`, see [Patches](#patches)) |
| `runtime/pin.yml`, `runtime/requirements.txt` | what "1.0.0" is, by hash, and the interpreter it runs on, by hash |
| `roles/agent_runtime_hermes/`, `playbooks/` | the install on a guest (see [Installing on a guest](#installing-on-a-guest)) |
| `python/hnx_modules/agent_runtime_hermes/` | the body's argv and exit classes, for a launcher |
| `conformance/target.yml` | the agent-runner suite against the body under the reference launcher |

Its role installs the pinned interpreter, the wheels and the patched tree on a guest as one
read-only release. The launcher that runs the body as a unit is the site's deploy; the release's
interpreter and tree reach the body as arguments (`--python`, `--tree`), never from the session
spec.

## The pin

Upstream publishes no Linux release artifact for 1.0.0, so the pin is the source at the commit
the `v1.0.0` tag names (`runtime/pin.yml`). It is reproducible because nothing in it is a name
that can be moved:

- the archive is fetched **by commit id**, and refused unless its sha256 is the pinned one,
  before it is unpacked;
- the unpacked tree has its own digest (`tree_sha256`: every path, its kind and its content),
  which does not depend on how the archive was packed. If the forge ever regenerates the tarball
  with other bytes, the fetch fails closed, and updating the archive hash is right exactly when
  the tree digest still holds;
- the dependencies are upstream's own lock at that commit, exported with every wheel's hash and
  installed with `--require-hashes --only-binary :all:`, so no source distribution is built and
  nothing fetched runs before it is verified;
- the runtime itself is not built or installed. It runs from the unpacked tree, which needs no
  network.

`tools/agent_runtime_hermes.py` does this in three steps (`fetch`, `build`, `run`); only `fetch`
uses a network, and CI runs the rest in a network namespace with loopback only.

## The interpreter

Upstream's lock resolves for Python 3.14 only (`uv.lock`: `supported-markers =
["python_full_version >= '3.14'"]`; its `.python-version` is 3.14), though its metadata accepts
3.11 and later. An export of that lock for 3.13 marks every requirement `python_full_version >=
'3.14'`, so a 3.13 interpreter would install none of them. A lock for 3.13 would therefore be this
module's own resolution, not upstream's: a dependency set upstream never ran, to be resolved again
at every pin. So the module keeps upstream's lock and pins the interpreter instead.

A guest's distribution may not package 3.14 (Debian 13 has 3.13). `runtime/pin.yml`
(`interpreter`) pins one relocatable CPython build, the
[python-build-standalone](https://github.com/astral-sh/python-build-standalone) project's
`install_only_stripped` archive, by URL and sha256, like every downloaded tool here
(CONTRIBUTING.md, "Keeping pins current": version and checksum, a release at least 14 days old).
What that choice is and is not:

- It is one archive, verified before it is unpacked, with nothing built or fetched on the guest:
  no compiler, no package index, no second package manager. A source build of CPython on the
  guest would need a toolchain on the host that runs agents and would run build scripts there.
- It is a third party's build, not the language project's (which publishes no Linux binary). The
  archive links its own OpenSSL, SQLite and the rest statically, so a fix in any of them reaches
  a guest only when the pin moves. The weekly pin-freshness report does not read this file, so
  the interpreter and the runtime move together, by hand, when the runtime's pin is reviewed.
- It is for one machine type (`machine`) and the wheels are picked for one C library floor
  (`glibc`). Another architecture is a second pin and a second bundle.

The interpreter never runs the runner body, which stays on the guest's own Python, standard
library only. It runs only the runtime, as the run's user.

## Installing on a guest

```
python3 tools/agent_runtime_hermes.py bundle --work <dir> --out <bundle>   # control node, network
ansible-playbook ... modules/agent-runtime-hermes/playbooks/install.yml \
  -e agent_runtime_hermes_bundle=<bundle>                                    # guest: no network
```

`bundle` (`make agent-runtime-hermes-bundle`) fetches the interpreter's archive and the runtime's
source archive, each refused unless its sha256 is the pin's, and every wheel of
`runtime/requirements.txt`, downloaded by the pinned interpreter itself (so its version and ABI
decide the markers and tags) with `--require-hashes --only-binary :all:`, for the pin's machine
and for no C library newer than the pin's, whatever the control node runs. `--index-url` names a
declared mirror in place of the package index. The bundle also carries the module's own files
the install needs. It is transport, not trust: nothing is believed for being in it.

The role (`roles/agent_runtime_hermes`) copies the bundle to the guest and builds one release
under `/opt/hnx-agent-runtime/releases/<id>/`, where `<id>` is the digest of the pins. On the
guest, with no network, its helper holds every part to a pin the role read from this module on
the control node:

| Part | Held to |
|---|---|
| the interpreter's archive | `interpreter.sha256`, before it is unpacked; then the version it reports |
| the source archive | `archive.sha256` (the patches' `applies_to`), before it is unpacked |
| each patch, and the tree after it | the manifest's `sha256` and `patched_sha256`, by the module's own build (`homelabnext/modules/patches.py`, copied beside the helper with the `_paths.py` it imports) |
| each wheel | its hash in `requirements.txt`, by pip (`--no-index --require-hashes --only-binary :all:`), into an environment of its own |
| the runner body, the plugin, `requirements.txt` | the sha256 of each file as it is on the control node |

A release holds `python/` (the interpreter), `venv/` (the wheels), `tree/` (the patched source,
whose digest is the manifest's last `patched_sha256`), `runtime/` (the body and its plugin) and
`pycache/` (the compiled files, below).
Everything in it is root's and nothing is writable by a group or by others. A release without its
`installed` record is an interrupted build: nothing runs from it and the next run builds it
again. A release with its record is never written again.

**Compiled once, at install.** A session can write nothing into its release, so without this it
compiles the runtime's Python files again every time. The helper compiles the tree, the
environment's libraries and the interpreter's with the release's own interpreter into `pycache/`,
which mirrors their paths; the runner body names it in `PYTHONPYCACHEPREFIX` for the runtime and
the interpreters it starts. The tree itself gains no file and keeps its digest. The role reports
how many files compiled and names the first ones that did not (another Python's samples,
templates); those do not fail the install. A full disk does.

- The compiled files are **checked-hash** ones: the interpreter reads each source and compiles it
  afresh if it changed. Timestamps could leave an edited source running its old code, and
  unchecked-hash files are never compared with their source at all.
- That check does not show that the compiled code is the source's, so the release's record holds
  the digest of all of `pycache/`, and the audit reads it back. Unlike the tree's digest, it is
  not a pin from the control node: it is the one recorded at install, on the guest.
- It costs disk for every release kept (a few hundred MiB) and a longer install.

The role then audits the release (`--tags validate` does only that, and changes nothing): the
tree's digest, the compiled files' digest, the installed files, the interpreter's version, the installed distributions against
the record, owners and modes. It sets three facts for the deploy that renders the launcher:

| Fact | What it is |
|---|---|
| `agent_runtime_hermes_body` | the body's whole command: the guest's Python, `-I`, the release's `runner_body.py`, `--python` the release's interpreter, `--tree` the release's tree. This is the unit template's `ExecStart` (`runner.agent.body`) |
| `agent_runtime_hermes_python`, `agent_runtime_hermes_tree` | the two paths alone |

The paths name the release, not `current`, so a run that has started never changes interpreter
or tree under it, and a rendered unit says exactly which release it runs. `<prefix>/current`
links the release of the pins last deployed, for a person and for the health hook.

**Upgrade and rollback.** A new pin is a new release beside the one in use. The role keeps the
two newest besides the current one (`agent_runtime_hermes_keep_releases`), so rolling back is
deploying the earlier checkout: its release is found installed, audited, and linked, and nothing
is copied. A run still using a release three deploys old loses it; keep more if runs are long.

**What a second run does.** Nothing: it copies no bundle, runs the audit and reports no change.

CI's `agent-runtime-hermes-install` job builds the bundle, converges the role twice in a
Debian 13 container with no network (the second run must change nothing), and holds the
installed tree's digest, computed outside the container, to the manifest's `patched_sha256`. It
then runs the agent-runner suite against the installed release.

## One run

The runtime does not run a turn in the process that was started. It hands the turn to a gateway
process of its own, one per home, started detached in a new session, which outlives the command
and by default idles for ten minutes. So:

- **One home per run.** The body makes a new private directory for each run and removes it when
  the run ends. A home is never shared between runs or agents and nothing in it is linked to
  another's: the gateway's lock, its socket, its `runtime/` directory and `state.db` all live
  there (the lock directory is set inside the home too).
- **The run's unit ends the gateway.** The body stops that process itself before it exits, but a
  body can be killed, and the process is in another session, so a process-group kill does not
  reach it. What guarantees the end is the launcher: the run's unit (its control group) contains
  the gateway and ends it with the unit. The suite's `cancel-ends-the-whole-session` and
  `a-clean-exit-ends-the-whole-session` hold a launcher to that.
- **Idle exit low.** `gateway.unmanaged_idle_exit_seconds` is 5, as a third line of defence.

The prompt goes in on stdin, never argv. The gateway key and the run token are never written to
the home: the config names environment variables that only the runtime's processes get, and names
both to the runtime as credentials (`key_env`, `run_token_env`), so it leaves them out of the
environment of what its tools start. That is no boundary against a tool that runs as the same user
and reads the runtime's `/proc` entry or the run's credential files. A new pin: read
`local_env_policy.py` again, the runtime decides there by the field's name; a shell hook would get
both (none is configured).

## What the run may reach

The only model endpoint is the gateway the deploy pinned (`$HNX_GATEWAY_URL`); a spec that names
another is refused before anything starts. Every model call carries `X-HNX-Tag` (the spec's
`gateway_tag`), `traceparent`, and the run token header when the spec has one. The only MCP
servers are the spec's, each read from the grants file after its pin is checked; a server whose
locality is `local` gets the run's `traceparent` as `_meta` on every `tools/call`, and no other
server does.

A run with a broker token names its inputs directory (`CREDENTIALS_DIRECTORY`) to the broker's own
stdio servers (catalog kinds `hnx-broker` and `hnx-codemode`), which read the token and the trace
there. No other server, and nothing else the runtime starts, gets the variable. A granted server
whose own `env` sets it is refused before the run starts (exit 70), the broker's included. The files still
belong to the run's one user: a tool command that guesses the path can read them, as it can the
gateway key's.

Switched off by config in every rendered home (`OFF` in the runner body):

| Off | Setting |
|---|---|
| telemetry | `telemetry.shared_metrics.enabled`, `.send` |
| update checks | `updates.check`, `model_catalog.enabled` |
| the vendor's guest access and its keepalive | `nous.guest`, `nous.keepalive_interval_seconds` |
| plugin auto-update | `plugins.auto_update_check_hours`, `plugins.auto_apply`; the only enabled plugin is the module's own, copied from this repository |
| installs at run time | `security.allow_lazy_installs`, `HERMES_DISABLE_LAZY_INSTALLS=1` |
| connectors | `platforms: {}`, the kanban dispatcher, MCP sampling, elicitation, resources and prompts |
| start at login, PATH changes | `cli.expose_on_path`; no service is installed |
| web app and dashboard | `webapp.enabled` |
| cloud sign-in | `auth.adopt_external_logins`; the provider is `custom` with the pinned gateway as its base URL |
| work that is not the turn | memory, the curator, title generation, background review, compression, bundled skills |
| the runtime's own retries and fallbacks | one attempt, no recovery cycles, no fallback providers: the controller's pool owns both |

## Usage records

The runtime's own usage report is one total per run, with cache reads inside its `input_tokens`,
and it is written only by a one-shot mode that takes the prompt in argv. So it can neither size
each call nor be used here. The plugin uses the runtime's `post_api_request` hook instead, which
fires once per answered model call with that call's usage:

- `call`, `sized: true`: `input_tokens` (uncached input, cache writes included), `output_tokens`
  and, apart, `cache_read_tokens`. Cache reads are never inside the input;
- `call`, `sized: false`: the answer carried no usage. The call is never left out;
- `tool_call`: the server's catalog id, the tool's own name, start, duration and outcome. Never
  arguments or results.

The `end` record comes from typed signals only (the HTTP status and the gateway's error code of a
failed request, the runtime's own exit reason), never from text the model may have written:
`TurnCap` from the runtime's turn-cap exit, `ContextExceeded` from the gateway's
`400 context_length_exceeded` (or `upstream_rejected`), `budget_exhausted` from its `403 run_budget_exhausted`,
`ConcurrencyLimited` (exit 75) from its `429 concurrency_limited`, and `BackendFault` (exit 69)
when a model call got no HTTP answer at all. A `signal` record `backend_absent` is written when
the gateway answered `upstream_unavailable`. The gateway's `403 fleet_stopped` exits 75 too: no other backend, no cloud.

The context window is always set (`--context-length`, default 131072). A runtime left to find it
out probes the model endpoint, and a probe is a gateway call that no usage record accounts for;
a prompt that is in fact too long is the gateway's refusal, reported as `ContextExceeded`.

The runtime sends `reasoning_effort: medium` unless told otherwise, and a model whose chat template
does not take that level answers 400 (the gateway's `upstream_rejected`, which the runtime reports as
a malformed request; the lab's Qwen4 takes low, high and xhigh). `--reasoning-effort LEVEL` (the
runtime's own levels: none, minimal, low, medium, high, xhigh, max, ultra) sets `agent.reasoning_effort`
for every run of the deploy's body; an unknown level is refused before anything runs.

The model call is streamed, and **no progress is the measure, not elapsed time**. The runtime's own
stream watchdog cuts a call only when no chunk arrives for `--stall-seconds` (default 180; at least
10): any chunk restarts the window, so a reply that keeps streaming has no wall-clock cap beyond the
job's own limits. The runtime has one window, so it covers the wait for the first chunk (prompt
processing of a large context) and the gaps between chunks alike; it is configuration
(`providers.custom.stale_timeout_seconds`), not a patch. A call cut that way, with no HTTP answer, ends
the run with the `end` record's class `Stalled` (the plugin notes how long the failed call ran; a
call that ran the whole window is a stall, an instant refusal is not, whatever reason the runtime
words it with), which the controller records as the failure class `stall` and publishes as the reason of
`homelabnext.agent.job.failed`. A non-streamed call could only be guarded by a wall clock, which
cancelled long reasoner turns (49 runs, 2026-12-13).

A turn that does not complete says why. The body writes a bounded diagnostic (the runtime's exit
status, the gateway's last typed error with the upstream's `type`, `code` and `param` the gateway
names, and the end of the runtime's stdout and of its stderr, with the gateway key and the run token
removed and control characters dropped; 1792 bytes in all, because the controller keeps the last
2048 and would cut the reason off a longer one) to its own stderr and to `$HNX_RUN_DIR/body.log`.
Under the unit launcher the unit's stderr is only in the journal, which the controller does not
read, so the launcher reads `body.log` (bounded, without following a link) into the failed run's
error text: the run record then names the cause instead of "exit status 1". The diagnostic is
advisory (nothing classifies from it) and a run that completes writes none.

## Patches

One, listed in `module.yml` and held by `hnx modules check` and `hnx modules patch-build`:

| Patch | Why | Upstream |
|---|---|---|
| `0001-mcp-call-meta.patch` | the runtime sends no caller metadata on an MCP `tools/call`. Six added lines at the one call site: a server's optional `call_meta` mapping is sent as `_meta`. Unset, nothing changes | not yet offered |

Usage sizing needs no patch: it is the plugin above. The conformance run also runs upstream as
shipped (no plugin, no patch) and requires `usage-sizes-each-call`, `tool-call-records` and
`trace-propagation` to fail there. (As shipped it also fails the checks that need a typed ending:
with no plugin the body has no typed signal to read, and it does not guess from text.)

### Patches this module does not carry

A site that ran this runtime before may carry other changes. Each was weighed against this
module's config; none is needed here, and none is listed.

| Change | Decision | Why |
|---|---|---|
| tool-search bridge bypasses its catalog cache | not carried | the module turns the tool-search bridge off (`tools.tool_search.enabled: "off"`), so every granted tool is offered by name and the bridge's cache is never read |
| tool-search bridge repairs a mis-nested tool call | not carried | same: the bridge is off, so the model never writes the nested call the repair is for |
| context-limit probe floor raised | not carried | the floor only matters when the runtime probes for a context length. The body always sets `model.context_length`, so the runtime never probes; and the floor would be wrong for a model under it |
| `finish_reason: abort` treated as an invalid answer | not carried | a real fix for one backend family's behaviour, but the pool, not the runtime, owns retries here (one attempt, no recovery), so an aborted answer is a failed turn the pool retries. It belongs upstream as a bug report, not in every site's patch list |
| wrap up the turn at a context ratio | not carried | a feature, off by default, not a fix. The contract already types the outcome (`ContextExceeded`) and the controller decides what follows |
| per-call sizing written into the usage file | not carried | superseded by the plugin, which does the same through a supported hook and reports cache reads apart |

## Conformance

```
make agent-runtime-hermes-conformance
```

fetches by hash, builds the patched tree and runs the suite. The provider must pass every check;
upstream as shipped must fail the three named above. `tools/agent_runtime_hermes.py run --release
DIR` runs the provider's checks against a release the role installed.
