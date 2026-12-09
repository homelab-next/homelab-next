<!-- SPDX-License-Identifier: Apache-2.0 -->
# agent-runtime-hermes

Fills the `agent-runtime` slot with [Hermes Agent](https://github.com/NousResearch/hermes-agent)
behind the agent-runner contract
([ADR-0051](../../docs/adr/0051-agent-sessions-run-behind-a-public-runner-contract.md), decisions
11 to 13). The module is a thin adapter and holds no site value:

| Part | What it is |
|---|---|
| `runtime/runner_body.py` | the runner body: one session spec in, one run of the runtime, the contract's usage stream and answer out. Standard library only, run as `python3 -I` |
| `runtime/plugin/hnx-usage/` | a runtime plugin: one `call` record per model call and one `tool_call` record per MCP tool call, written as they happen |
| `patches/0001-mcp-call-meta.patch` | the one source change (listed in `module.yml`, see [Patches](#patches)) |
| `runtime/pin.yml`, `runtime/requirements.txt` | what "1.0.0" is, by hash |
| `python/hnx_modules/agent_runtime_hermes/` | the body's argv and exit classes, for a launcher |
| `conformance/target.yml` | the agent-runner suite against the body under the reference launcher |

It installs nothing. Where the pinned tree and its interpreter live on a controller, and the
launcher that runs the body as a unit, are the site's deploy; both paths reach the body as
arguments (`--python`, `--tree`), never from the session spec.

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
the home: the config names environment variables that only the runtime's processes get.

## What the run may reach

The only model endpoint is the gateway the deploy pinned (`$HNX_GATEWAY_URL`); a spec that names
another is refused before anything starts. Every model call carries `X-HNX-Tag` (the spec's
`gateway_tag`), `traceparent`, and the run token header when the spec has one. The only MCP
servers are the spec's, each read from the grants file after its pin is checked; a server whose
locality is `local` gets the run's `traceparent` as `_meta` on every `tools/call`, and no other
server does.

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
`400 upstream_rejected`, `budget_exhausted` from its `403 run_budget_exhausted`,
`ConcurrencyLimited` (exit 75) from its `429 concurrency_limited`, and `BackendFault` (exit 69)
when a model call got no HTTP answer at all. A `signal` record `backend_absent` is written when
the gateway answered `upstream_unavailable`.

The context window is always set (`--context-length`, default 131072). A runtime left to find it
out probes the model endpoint, and a probe is a gateway call that no usage record accounts for;
a prompt that is in fact too long is the gateway's refusal, reported as `ContextExceeded`.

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
upstream as shipped must fail the three named above.
