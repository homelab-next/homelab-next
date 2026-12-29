---
summary: 'The LLM gateway, where a role becomes a backend and model id: generated config, locality, TLP and prompt checks on requests, lab-in-a-box, conformance.'
summary_of: outline:sha256:e4516149d9863226
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# LLM gateway

The gateway is the one place where a model role (ADR-0007) becomes a backend and a model id. Every
consumer (agents, the decision cascade, tools) calls the `llm-gateway` capability with a role name
as the model and its own key (the `inference` capability names a serving engine, which consumers do
not call). The gateway enforces that key's scope and limits and forwards the call to the
backend. Which product does this is decided in
[ADR-0038](adr/0038-the-llm-gateway-is-our-own-behind-the-same-contract.md): **the project's own
gateway** ([gateway.md](gateway.md)). The lab-in-a-box stack runs it too. It superseded an earlier
product ([ADR-0022](adr/0022-llm-gateway-litellm.md), 2026-12-18), whose renderer is no longer in
this repository (ADR-0038, amendment of 2026-12-25). Another
gateway would come in through the product-neutral gateway contract below (the spec, the locality
rule and the `gateway` conformance feature).

The gateway handles single requests. It does not schedule agent sessions, admit work against GPU
capacity, or choose cloud for an agent. Those belong to the orchestrator, and the gateway config
must not take them over (see the locality rule below). How the orchestrator's backends become
role aliases is in [orchestration-controller.md](orchestration-controller.md)
([[orchestration-controller]]).

## One source of truth, generated config

The gateway config is never written by hand. `hnx gen gateway render` builds it from three
inputs:

| Input | Gives |
|---|---|
| the role table (`schemas/platform/model_roles.json`) | roles, bindings in priority order, `fallback`, `limits`, context length, cost per 1k tokens |
| the agent profiles (`schemas/agent/profile.schema.json`) | one key per profile (`profile:reader` gets `agent-reader`, secret `secret:llm-gateway/key-reader`), the role it calls and its `data_tier` |
| a small gateway spec (YAML) | where each `svc:` backend is (`local`, or `cloud` with a provider), the secret for the admin key (`admin_key`; `master_key` is refused, modules/gateway/README.md, "Moving from master_key"), any extra non-agent keys, and optionally each backend's `context_tokens` (the window it serves: the own gateway sends a request that may not fit it to another deployment first); a local backend's `thinking_budget: true` (its engine reads `thinking_budget_tokens`, as llama-server does) and a `keys:` entry's `thinking_budget_tokens`; a local chat backend's `check_reply_model: true` (a reply must name the role table's model id, as a llama-server's `--alias`, or the next deployment is tried) ([gateway.md](gateway.md)) |
| optionally, a serving spec (`serving:`, [model-serving.md](model-serving.md)) | the store-served backends: each becomes `{locality: local, port}` from the serving plan, and every binding on it must resolve to a store entry its engine may serve; the plan's `exposure` must be `zone`, and a registry service for a backend must have the plan's port |

**One key per caller** (ADR-0045 decision 6). A registry service whose `upstreams` include
`llm-gateway` has a `keys:` entry of its own, `owner: <service>` and
`key: secret:llm-gateway/key-svc-<service>`; a profile's slug may not start with `svc-`. A site
checks this with `hnx gen gateway render SPEC OUT --check --registry lab/services.yml --secrets
lab/secrets.yml`, which refuses a caller with no key, a second one, an owner that is neither a
service nor a profile of the spec, a key two services hold and another
service's `key-svc-` secret. A controller's backend-home key (`home-<backend>` of
`controller.homes`, secret `llm-gateway/key-home-<backend>`) may have no owner while a transitional
standing exception in `secrets.yml`, set at most 180 days before it expires (judged from git),
covers its secret and has not expired. Without `--registry` nothing is judged, and `owner` changes no rendered file.

```bash
hnx gen gateway render SPEC OUT_DIR            # writes gateway/ under OUT_DIR
hnx gen gateway render SPEC OUT_DIR --check    # drift check and locality audit (make gateway-check)
hnx gen gateway homes --roles ROLES HOME...    # no HERMES_HOME names an IP or an engine model id (A-14)
```

A spec may declare the orchestration telemetry's reader (`telemetry_reader:`, its key's secret):
the own gateway lets that key call `GET /v1/usage` and no model
([orchestration telemetry](orchestration-telemetry.md)).

A spec's `database_url:` is accepted and not used (the gateway has no database), so it can be
deleted. When present it must still be a `secret:` reference.

A spec may also name the orchestration controller in front of it (`controller:`, its config, the
gateway's `base_url` as the homes name it, and one `HERMES_HOME` per local backend). `--check` then
also fails when a controller backend is not a `svc:` of the spec, its home's `model.default` is not
a role bound to it alone, its `max_context` is not that role's `max_context_tokens`, its home's
`model.base_url` is not the gateway's, its home's `model.context_length` is set and not a whole
number of tokens up to the role's `max_context_tokens`, or that role has no `max_context_tokens`
([orchestration-controller.md](orchestration-controller.md), "Checks").

It writes `gateway/gateway.json` (next section) and its marker, `gateway/.hnx-generated`. Secrets
are always `secret:<name>` and are delivered in `HNX_SECRET_<NAME>` (the registry's mapping). The
renderer refuses a literal value. A role's or a key's `limits` are written as declared, in their own
window. Counts are whole numbers of at least 1; `max_requests: 0` is refused, never read as
unlimited.

A directory rendered by an earlier version may still hold a `litellm/` folder. `render` does not
write, check or remove it: delete it.

## The neutral gateway config, `gateway/gateway.json`

`gateway/gateway.json` is the product-neutral config of
[ADR-0038](adr/0038-the-llm-gateway-is-our-own-behind-the-same-contract.md) that the lab's own
gateway reads (schema `schemas/platform/gateway_config.schema.json`, a draft until ADR-0038 is
accepted). It holds:

- each role's kind, context limit, TLP ceiling and `leaves_lab` (both chain-inclusive: the role
  table's `role_ceiling` and `cloud_roles` over the role and its whole fallback chain, exactly what
  `model_tlp.admit` reads), its deployments in binding order (ascending `priority`, ties in table order; `priority` is
  written on each deployment only for a role that sets it, and equal values are one tier the lab's
  own gateway balances, see below) (`openai` protocol for a local
  backend, its base URL without `/v1`; a cloud one on `https://api.openai.com` or
  `https://api.anthropic.com`), its fallbacks and its limits as
  declared, one budget per role in its own window;
- **Priority tiers in the lab's own gateway.** A role whose deployments carry `priority` is routed
  by tier, lowest first; the deployments of one priority form a tier and share the load: each
  request tries first the member with the fewest attempts in flight, ties broken by a rotating
  start (so sequential requests spread evenly), and a member that fails in a failover-eligible way
  (5xx, 429, 401/403, redirect, malformed or empty reply, connection error, timeout) moves the
  request on to the rest of its tier before the next tier is tried; then the role's `fallback` roles
  as before. A role with no priority has each deployment as its own tier, so it fails over strictly
  in order exactly as it always did. The reader refuses a role where only some deployments set
  `priority`.
- each key's alias, environment name, owner, data tier, sending ceiling, the roles it may call
  (its own and their fallback chains) and its limits;
- the admin key's environment name (the spec's `admin_key`; its ceiling is always `red`) and the
  telemetry reader's (it may call `GET /v1/usage` only);
- with `run_tokens` only: the run token keys' environment names, the date and each bound key's
  `run_binding` ([Run tokens](#run-tokens)).

Only environment names appear, never a value. JSON carries no comment, and the contract allows no
extra key, so the generated-by line and the digest are in the sibling `gateway/.hnx-generated`,
which also records `gateway.json`'s sha256.

**Refusals.** The contract cannot express a cloud provider other than `openai` or `anthropic`, an
embedding role on an `anthropic` deployment, or a role `max_cost` without `cost_per_1k_tokens`. For
such a spec `render` writes nothing, exits 1 and says why on stderr. A `gateway/gateway.json` left
from an earlier render stays as it was, and `--check` fails too.

**The audit** (`--check`, and every render) reads `gateway.json` itself: it must be schema-valid;
no local-only or agent role may have a cloud deployment or fall back to a role with one (a
deployment is local only when it says `local`, speaks `openai` and is on a declared local host); a
cloud deployment's base URL is its provider's API; each role's `tlp_ceiling` and `leaves_lab` are
the spec's; every key is the spec's, with its data tier and ceiling (a missing or unknown label
reads as `red`) and no role beyond what the spec grants; no key reaches a role whose ceiling is
below its own, and no `local-only` key reaches a role with a cloud deployment or `leaves_lab`; every
key role is a role of the file, and a key that lists a role also lists that role's fallbacks (the
contract's own invariant); and no environment name serves two credentials (admin, reader, keys,
upstream keys). It also holds the file to the spec, field by field: the same roles (none added or
missing); each role's kind, context limit, fallbacks, limits and cost, and each deployment's id,
backend, locality, protocol, base URL, model and API key environment as its binding renders; each
key's environment name, owner, roles and limits; the admin and telemetry-reader environment names.
Counts are compared as JSON (`60.0` is not `60`: the gateway decodes them as integers). A file that
is consistent on its own but is not the spec's (a fallback added, two key environments swapped, a
local deployment moved to another declared host) is refused, even when its marker's sha256 was
rewritten to match. The marker only says the file is generated; the comparison is what proves it.

**The test-only render** (`render --conformance`, ADR-0038 decision 7) is for a conformance run
against the fake inference server, never for a lab. A spec's `conformance:` block, which a render
without the flag refuses, points every cloud deployment at the fake (`cloud_base_url`, an origin
under the lab's service domain) instead of its provider's API; `--conformance-host HOST`
(a loopback name only) then moves every deployment's host to the machine the suite runs
on, keeping its port. A spec with a cloud backend and no `conformance:` block is refused by the
test-only render: its suite would otherwise send test prompts, with a real provider key, out of
the lab. Such a render's `gateway.json` carries `"conformance_only": true`: the gateway refuses to start on it unless
started with `-conformance`, which serves loopback only. Its audit requires the flag, the fake's
URL on every cloud deployment and the moved hosts; a lab render's audit refuses
`conformance_only`, and so does `--check` without the flag.

```bash
hnx gen gateway render SPEC OUT_DIR --conformance [--conformance-host HOST]
```

Packaged examples carry `gateway.json` but not its `.hnx-generated` marker: no dotfile goes into a
wheel (the sdist drops them, and the two wheels must be identical); `hnx` never reads the marker
from the package.

## Run tokens

The gateway can require a run token on model calls
([ADR-0047](adr/0047-agent-runs-are-traced-budgeted-and-evaluated.md) decision 5). It is **off**
unless the spec has a `run_tokens:` block; without one, `gateway.json` and every record are as
before.

```yaml
run_tokens:
  keys: {k1: secret:llm-gateway/run-token-1}   # kid -> secret; two entries during a rotation
  required_from: 2099-12-31                    # UTC day, 2020-01-01 or later
  profile_keys: optional                       # or required: every agent profile's key
keys:
  - name: a-service
    run_binding: optional                      # or required; absent: not looked at
    # ...
```

`gateway.json` then carries `run_token_keys` (kid to environment name), `run_binding_required_from`
and `run_binding` on the bound keys. A run token key is at least 32 bytes and no caller's,
provider's or other kid's value. `profile_keys` has no default on purpose: `required` refuses every model call of a profile whose
runs carry no token. Keep `optional` and a `required_from` in the future until the controller mints
them ([orchestration-controller.md](orchestration-controller.md#run-traces-tokens-and-budgets)) and
the usage records of every such key say `trace_verified: true`.

Only model calls are judged (chat, embeddings, decisions, Messages), right after the caller's key
and before the body is read or a slot is taken. The listing, usage and metrics routes and
`count_tokens` ask for no token.

| Refusal | Status | When |
|---|---|---|
| `run_token_required` | 401 | no `X-HNX-Run-Token` on a `required` key, or on an `optional` one from `required_from` on |
| `run_token_invalid` | 401 | sent twice, empty, malformed, unknown kid, wrong MAC or audience, expired |
| `run_token_mismatch` | 403 | a genuine token for another key, or for another trace id than the request's `traceparent` |

A token only adds refusals: scope, limits, TLP and the prompt check judge an admitted call as
before. A refusal here writes no usage record; it is logged with the key alias, the code and a
count, at most once a second for each, and what is still counted is written at shutdown. The token itself is never logged, recorded or sent on.

Records of a bound key carry `trace_id`, `span_id`, `parent_span_id`, `trace_verified` and
`tool_calls` (the tool calls the returned reply emitted; past 256 calls in one stream the count
may be higher than what was emitted, never lower). On an `optional` key without a token
the ids are what the caller's `traceparent` says (null without one) and `trace_verified` is false.
For a verified call, and only to a deployment with `locality: local`, the gateway sends its own
fresh `traceparent`; the caller's is never forwarded.

**Rotation:** add the new kid beside the old one, restart, switch the minter, wait past the longest
run, remove the old kid, restart. A token of a removed kid is `run_token_invalid`.

## Run budgets

A verified run is held to the budgets its token carries (ADR-0047 decisions 6 and 7): input
tokens, output tokens, cost and the tool calls the model emits. A call without a verified token
has no budget and is served as before.

- **One count per trace.** All its calls, attempts and fallbacks spend it. A call reserves its
  estimate at admission and is settled on the reply. An upstream error status costs nothing. A
  reply that was thrown away for a fallback is charged its tokens but not its tool calls: the run
  never receives them and cannot execute them.
- **Refusal.** 403 `run_budget_exhausted`, naming `budget` (`input_tokens`, `output_tokens`,
  `cost_usd` or `tool_calls`), `limit` and `used`. Never 429: waiting does not help. Every model
  call of a run carries `X-HNX-Budget-Remaining`, for example
  `input_tokens=900, output_tokens=64, tool_calls=3, cost_usd=1.25` (cost only with a cost budget). The agent-runner contract's reference body adds it to the
  last tool result of the next turn; the Hermes runtime shows its plugins no reply headers, so its body does not.
- **Overshoot.** With fewer than 4 tool calls left, `parallel_tool_calls: false` is sent, so a run
  passes its tool budget by at most one reply for each call in flight. Further from the limit a
  reply may hold several calls. Token counts can pass a limit by what one reply used beyond its
  reservation.
- **Output limit.** A call without `max_tokens` reserves the role's whole context. A verified run
  with less room than that reserves what it has, outside the wrap-up reserve (inside it in
  wrap-up), and sends it upstream as `max_tokens`, unless the smallest context window declared for
  the role ends the reply before that.
- **Unknown usage.** A reply without its final usage (a broken or abandoned stream, no `usage`)
  is charged at least what it reserved.
- **Calls in flight.** A call that only their reservations leave no room for is served in
  wrap-up and takes no turn, or is refused with a message that says so. That refusal's record says
  `budget_held: true`: the budget is not spent, and a reader (the controller) must not take it for
  spent.
- **Wrap-up.** Once the tool calls are spent, or a call would eat into the token reserve, the next
  `run_wrap_up_turns` calls (2) are served with `tools` narrowed to the token's `wrap_up_tools`
  (`finding.file`, `finding.write`, `recall.ack`) and `tool_choice: auto`, at most `wrap_up_calls` (2) calls in
  all. Their records say `budget_phase: wrap-up`. A call of another tool, or one too many, ends it
  and is recorded `wrap_up_violation`, and the run is refused. Once the turns are taken, a call that
  needs wrap-up is refused; a smaller one that fits outside the reserve is still served.
- **Matching names.** Every character outside `[A-Za-z0-9]` is read as `_`; a tool matches a
  listed name when the two are then equal or the tool's name ends with `_` and that name, so
  `mcp__broker__finding_write` is `finding.write`. It is not a security boundary: the broker decides
  what may be done. When no offered tool matches, the call is sent without tools.
- **The reserve** is `run_wrap_up_reserve_tokens` (4096), at most a quarter of each budget. A role without `cost_per_1k_tokens` costs nothing.
- **The spec** may set `wrap_up_turns` (0 to 16) and `wrap_up_reserve_tokens` in `run_tokens`.
- **Memory only.** The counts are lost on a restart; the controller's backstop (decision 8) is what
  holds then. At most 65536 runs are held. When full, only runs whose token has expired are
  forgotten; a new run is otherwise refused with a 503 `run_budget_unavailable`.

## Fleet stop

One switch for every agent's model traffic
([ADR-0047](adr/0047-agent-runs-are-traced-budgeted-and-evaluated.md) decision 11). It is **off**
unless the site sets it up; without it, `gateway.json`, the compose file and the routes are as
before.

```yaml
fleet_stop:                                   # in the spec
  stop_key: secret:llm-gateway/fleet-stop     # may stop and read status, nothing else
```

The role takes `gateway_fleet_stop_dir` (use `/etc/hnx-fleet-stop`, the directory every point on a
host shares; never under `/etc/hnx`). The spec's key needs it; the directory alone gives the stop
file and no routes. The binary's flags are `-fleet-stop-file` and `-fleet-stop-flag` (by default
`fleet-stop.flag` beside the usage file).

**While stopped** a refused call is 403 `fleet_stopped`, in the protocol's own error form, right
after authentication and before the run-token checks and the in-flight cap. It reaches no upstream
and spends nothing.

| Scope | Refused | Served |
|---|---|---|
| `agents` (default) | keys owned by a profile, keys with `run_binding` (`required` or `optional`), keys marked `agent: true` | service, admin and telemetry keys |
| `all` | those and every service key | admin and telemetry keys |

A key that carries agent traffic without a run token is served at scope `agents` unless its spec
entry says `agent: true`; `render` and `--check` list both kinds by alias.

A call whose sending upstream has begun (dialling included) counts as sent and finishes. Nothing new is sent: a call waiting to be admitted, a retry
and a fallback are all refused. The log names the refused key, at most once a second; no usage
record is written.

**Two switches**, and either one stops:

- The **stop file** `stop` in the stop directory: root's, read-only in the container. It works with
  no network: `sudo touch /etc/hnx-fleet-stop/stop`. Alone it means scope `agents`.
- The **stop flag** in the gateway's state directory, set by the routes, holding the scope.

A switch that cannot be read (a directory at the name, no permission, a half-written flag, a
missing stop directory) reads as stopped at scope `all`. A restart stays stopped.

**Stop the controller as well** (`hnx fleet stop` with both listed does). With only the gateway
stopped, a controller that runs on waits a while on each run, then ends it `failed` with class
`capacity`: its queue drains into failed runs, which have to be submitted again. A chat front end
that is restarted while the gateway is stopped at scope `all` may list only its always-on model
until the gateway serves again.

**In a container, use the file, never the directory.** A running container keeps the directory it
started with: removing the directory on the host stops nothing, Docker makes an empty one at the next
start of the container, and a stop file in a directory that was removed and made again is not seen
until the container is restarted. Check with `GET /healthz`.

| Route | Key | Does |
|---|---|---|
| `POST /admin/fleet/stop?scope=agents\|all` | stop or admin | stops; a scope only widens |
| `GET /admin/fleet` | stop or admin | the state |
| `POST /admin/fleet/start` | admin only | clears the flag; the stop file stays until root removes it |

`GET /healthz` reports `fleet_stopped`, and while stopped `scope` and `held_by`. If the flag cannot
be stored, the stop route answers 500 and the running gateway stays stopped, but a restart would
not: create the stop file. `hnx fleet` drives these routes
([Fleet stop](orchestration-controller.md#fleet-stop)).

**Deploys.** The role never removes the stop file, and refuses a run that would move or drop a
switch that is set. Only a first install creates the stop directory: if it has gone, the deploy,
upgrade and restore refuse, because a new empty one would start the fleet. Docker itself may
create a missing mount source when it starts the container, so do not remove the directory.

## Honeytokens

Off unless the spec has a `honeytokens` block (`digests_file`, `digest_key`, `canary_zone`; all
three). With it, a request to a role that leaves the lab is scanned for planted decoys and for the
lab's own credentials, and a hit is answered as a TLP refusal of that call (ADR-0047 decision 10;
[honeytokens.md](honeytokens.md)). The gateway holds digests, never values. The usage record gains
`trip` and `trip_tokens`; the event `agent.honeytoken.seen` is made from those records by the
collector (`hnx honeytokens collect`), so the gateway needs no new network path.

## The locality rule

A per-request fallback from a local model to a cloud one has two effects. It bypasses `local_only`
and the data rules. And if the caller is an agent, it swaps the model under a running session. The
generator refuses both cases before writing anything:

1. **Local-only roles stay local.** A role is local-only if a `data_tier: local-only` profile or
   key uses it, or if the spec lists it under `local_only`. Its bindings, and every role in its
   fallback chain, must be on `local` backends.
2. **Agent roles do not cross providers.** If any agent profile uses a role, its fallback chain
   must not change locality at all, even when the role is cloud-allowed. Sending an agent session
   to cloud is the orchestrator's decision, made per session.

Fallbacks between two local roles, and fallbacks for non-agent cloud-allowed roles, are rendered
as declared.

**`local` is checked, not taken on trust.** A backend is local only when it resolves through the
registry (`registry:` in the spec) to a service whose host is in a lab zone (not one named `cloud`,
not a publicly routable network), or when its host is under the lab's internal service domain
(`<svc_label>.<domain>`, `svc.example.internal` in the lab). `{locality: local, host:
api.example.com}` is refused, and the `--check` audit counts such a host as cloud even if the spec
was edited to let it through.

With a registry loaded, a self-declared host in the service domain is held to the registry
(ADR-0039 decision 3): a host that is a capability's primary alias is that registry service, with
its zone, port and scheme; a host that names any other registry row or capability, or a name under
one, is refused. So a primary that serves a second API port is not a backend through its alias on
that port: register the second port as a row of its own.

`--check` then audits the rendered file itself. It decides locality from the file, not from the
spec:

- A deployment is local only if it says `local`, speaks `openai` and is on a declared local host
  that passes the rule above.

Anything else counts as cloud. So a hand-edited fallback to a cloud role, or a deployment moved to
a cloud host, fails `make gateway-check`, even though the generator would never have written it
(`tests/generators/test_llm_gateway.py` covers both the refusal and the audit).

## TLP labels on model requests

Every model role has a TLP ceiling ([ADR-0033](adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md)
decision 10; [Model-role ceilings](modules/tlp.md#model-role-ceilings-adr-0033-decision-10)): `red` for a
role that stays in the lab, `clear` for one whose prompts can leave it, `green` only with the
provider's terms in the role table, never `amber` or above. A request carries the label of
everything its caller assembled, and for a role that leaves the lab it is judged at the higher of
that label and the sending profile's own TLP ceiling, so a profile that may hold `amber` cannot send
to a cloud role whatever its request claims. A request above the role's ceiling is refused, and a
request with no label (or a `null` one) is `red`. So an unlabelled request to a role that stays in
the lab is allowed, with reason `within-ceiling` (`red` is at or below that role's `red` ceiling),
and the same request to a role that leaves the lab is refused as `unlabelled`.

The deployed gateway applies this rule to each request, to the label in its `X-HNX-TLP` header
(ADR-0038 decision 5; [gateway.md](gateway.md)). A gateway with **no admission code** cannot read
a request's label. So the rule is also held where no gateway code is needed:

- **At render time, by key scope.** Every key carries its sending ceiling: a profile's
  `tlp_ceiling`, a spec key's own `tlp_ceiling` (a canonical label that agrees with its
  `data_tier`), or what its `data_tier` allows (`cloud-allowed`: `clear`; anything else: `red`).
  A role leaves the lab when the role table says so (`leaves_lab` on the chain), and the table
  and the spec must agree: the generator refuses a binding the spec puts on a `cloud` backend
  that the table does not mark `leaves_lab: true`, and a `leaves_lab` binding on a local backend.
  So the ceiling the gateway scopes keys by is exactly the one `admit` reads; a quietly
  reconciled disagreement would let `admit` judge a cloud role as staying in the lab (`red`) and
  allow an `amber` request the gateway then sends out. The generator refuses a key scoped (directly or down a fallback chain) to a role whose ceiling
  is below the key's: every request from it would be refused. It also runs the role table's
  ceiling rules. Today this mostly coincides with the locality rule. A key whose ceiling is above
  `clear` must be `data_tier: local-only` (decision 12), and the locality rule keeps every
  local-only key off cloud roles, so key scope only ever lets a `clear`-ceiling key reach a role
  that leaves the lab. A role raised to `green` is therefore reachable at `green` only through
  per-request `admit` (a `cloud-allowed` sender whose request claims `green`), not by giving a
  `green`-ceiling key that role.
- **In `--check`, by audit.** `gateway.json` gives each key's `tlp_ceiling`. The audit reads it as
  data (missing or unknown: `red`) and refuses a key that may call a role whose ceiling is below
  it. A role the spec reads as local but the file deploys out is held at `clear`.
- **Per request, by the caller.** `homelabnext.registry.model_tlp.admit(roles, role, claimed,
  sender=send_ceiling(...))` is the rule as a library function. It returns an `Admission` whose
  `reason` (`within-ceiling`, `above-ceiling`, `unlabelled`, `unknown-role`, `invalid-role-table`
  for a table with an entry that is not the schema's shape) and `record()` the
  caller logs, allowed or refused. The component that assembles a request's context (the agent
  runtime) is meant to apply it to each request. **No component in this repository calls this
  Python function yet** (ADR-0033, amendment to decision 11); the own gateway implements the same
  rule and is its call site (ADR-0038 decision 5).

What this does not do: a gateway judges the label a caller claims, so a caller that mislabels its
context is bounded only by its key's ceiling (decision 11's higher-of rule). The content of a
request is checked next.

## The prompt check on model requests

A request for a role that leaves the lab has its text checked after the TLP admission and before any
limit is used or anything is sent ([ADR-0061](adr/0061-ai-answers-are-grounded-checked-before-they-leave-and-name-their-source.md)
decisions 4 to 9). A role that stays in the lab is not read at all. The rule is the one of
`hnx prompt-check` ([the classes](modules/egress.md#prompt-check-model-requests)), written again in
Go (`orchestrator/internal/promptegress`); both pass
`conformance/fixtures/prompt_egress_vectors.json`.

**What is read.** The body as it would be sent (on `/v1/messages`, after translation), before
credential masking: every name and value at any depth, so system and developer text, messages,
content parts, names, tool definitions, tool results, tool call arguments (JSON inside a string is
decoded), `stop`, and any field the gateway does not know. Message texts are also read run together,
as the Anthropic translation joins parts and system texts, so a value split over them is seen. The
raw-log count looks at string values, decoded ones too. Not judged as prompt text: the `model` alias (it must equal a configured role) and the
protocol's own `role` and `type` words. Not read: HTTP headers (the gateway forwards none of the
caller's) and fields the Messages translation drops (they are not sent).

**Refused whatever it says:** content that is not text (image, audio or file parts, a base64
`data:` URL, embedding input given as token numbers), invalid UTF-8 and a lone `\u` surrogate
(`unscannable`); a repeated key in any object or nesting over 64 levels (`call-shape`); a body over
`max_bytes` (default 1,000,000 bytes, `unscannable`); a fault or a check over 30 s (`error`).

**The answer** is 403 `permission_error`, code `prompt_refused`, with the class names and the
SHA-256 of the body, and nothing that was found. It uses no limit and no other role answers instead.
Each decision on a leaving role is one log line (`prompt check`: request id, caller, role, verdict,
classes with counts, digest, size, rule version), never text. A refused call also adds to
`hnx_gateway_prompt_refused_total{role}` on `/metrics`, which the prometheus module
[alerts on](../modules/prometheus/README.md#gateway-prompt-refusal-alert).

**Settings** are `-prompt-check FILE`, the same JSON file `hnx prompt-check` reads. Without the flag
the built-in settings apply: `enforce`, nothing held. A file that cannot be used stops the gateway.
`mode: observe` logs what it would refuse and sends it (credentials are still masked). A `re:`
deny-list term that uses `\b`, look-arounds or back references is refused at start.

**Holding and release** work as for the guard. With `hold_dir`, a refused body is kept (0600, in
clear; the newest `hold_max_items`). With `release_dir` and `operator_uids` too, an operator runs
`hnx prompt-check held`, `show` and `release <sha256> --by NAME` with `--settings` on that file; the
same bytes then pass once. The gateway still masks credentials in what it sends. `call-shape` and
`error` cannot be released. The module sets this up with `gateway_prompt_check_operator_uids: [0]` (root only).

The check costs about 0.5 to 1.5 s for 1 MB of text on a server CPU, and grows with size.

## Lab-in-a-box

The lab's spec is `compose/lab-in-a-box/config/llm-gateway/gateway.yml`. It uses
`schemas/platform/examples/model_roles.valid.json`, the two example profiles, and one extra key,
`conformance-throttle`, limited to 3 requests a minute so the limit check has something to hit.
Both backends point at the fake inference server, which serves `example-4b`, `example-27b` and
`example-embed-8d` (the `embedder` role's, which the embeddings checks call as `embed_model`)
under the aliases `inference-small` and `inference-large`.

The gateway service is an optional compose profile. It is the project's own gateway
([gateway.md](gateway.md), ADR-0038), built from this checkout by
`modules/gateway/image/Dockerfile` and started on the rendered
`config/llm-gateway/gateway/gateway.json`. It needs no database and no provisioning step: the keys
and limits are lines of the spec, and a change takes a new render and a restart. The profile is not
part of `make lab-up` or the nightly. CI's `lab-gateway` job runs the sequence below (its compose
settings in `COMPOSE_*` variables instead of `$lab`) on every pull request that can affect the lab
(the same `tools/lab_paths.py` decision as `lab-in-a-box`, summed up by the same `lab-ok` check). It
fails when the gateway does not become healthy, when the suite fails, or when any of the three
`gateway-*` checks below did not pass (skipped or missing included), and it tears everything down
whatever happened:

```bash
lab="--env-file compose/lab-in-a-box/.env.example -f compose/lab-in-a-box/docker-compose.yml"
# the gateway and what it depends on (the fake inference):
# 576 MB of mem_limit in all
docker compose $lab --profile gateway up -d --build --wait llm-gateway
set -a; . compose/lab-in-a-box/.env.example; set +a
export HNX_ENDPOINT_LLM_GATEWAY=http://${LAB_BIND}:${LAB_PORT_GATEWAY}
export HNX_SECRET_LLM_GATEWAY_ADMIN_KEY=$LAB_GATEWAY_ADMIN_KEY
export HNX_SECRET_LLM_GATEWAY_KEY_CONFORMANCE_THROTTLE=$LAB_GATEWAY_KEY_THROTTLE
hnx conform run inference --target compose/lab-in-a-box/targets/inference-gateway.yml
```

| Profile | Service | mem_limit |
|---|---|---|
| `gateway` | `llm-gateway` (`orchestrator/cmd/gateway`): the module's user and paths, a read-only root filesystem, port 4100 inside and `LAB_PORT_GATEWAY` on the host | 512 MB (the module's limit) |

The usage records (`GET /v1/usage`, read with the admin key) are in memory
(`/var/lib/llm-gateway`, a tmpfs): they are gone when the container stops. The gateway also serves
`/v1/messages` and reads a request's `X-HNX-TLP` header (below); no role of the lab's table leaves
the lab, so the header refuses nothing there.

**A copied `.env` from before the admin key's rename** still sets `LAB_GATEWAY_MASTER_KEY`, which
is no longer read: compose stops until the line is `LAB_GATEWAY_ADMIN_KEY` with a new value.

**Coming from the LiteLLM profile.** A copied `.env` overrides `.env.example`:

- Give `LAB_GATEWAY_ADMIN_KEY`, `LAB_GATEWAY_KEY_READER`, `LAB_GATEWAY_KEY_RESPONDER` and
  `LAB_GATEWAY_KEY_THROTTLE` new values of at least 32 bytes, all different, or delete those lines.
  The old `sk-fake-...` values are too short, and the gateway refuses to start on them.
- `LAB_GATEWAY_DB_PASSWORD` and `LAB_GATEWAY_SALT_KEY` are no longer read.
- The `llm-gateway-keys` service is gone: run `docker compose --profile gateway up` with
  `--remove-orphans` once if its stopped container is still there. An existing postgres volume keeps
  an unused `litellm` role until `down -v`. There is no admin UI and no key API.

The default stack's 3584 MB budget does not include profile services, because `docker compose up`
does not start them. `tests/compose` counts the profile's 512 MB separately and checks it against
the total stated in the compose header. It allows only `llm-gateway*` services to use a profile,
and it fails if a gateway service is moved out of its profile. The whole default stack plus
`gateway` would fill all of the 4 GB nightly runner, so the profile is not in the nightly. Starting
only the gateway, as above, brings up just the fake inference with it: 576 MB of `mem_limit` in all
(`tests/compose` sums that `depends_on` closure against the figure stated here).

## Conformance: the `gateway` feature

A target that declares the `gateway` feature adds three checks to the `inference` suite. Its
subject must implement `GatewayClient` (`conformance/protocols/inference.py`).

| Check | Fails when |
|---|---|
| `gateway-rejects-bad-key` | a chat call (`/v1/chat/completions`, with the model taken from the admin key) with a wrong key or no key gets anything but a 401, or gets a 401 whose reason points at a store or database (`No connected db`) |
| `gateway-limit-throttles` | on the throttled key (limit `n`), any of the first `n` calls is not served, call `n + 1` is not a 429, or a call fails with something other than 429 |
| `gateway-models-match-roles` | `/v1/models` differs from the role table's aliases (backend ids, provider prefixes, extra names) |

`gateway-limit-throttles` uses up the throttled key's window (60 s for the lab's
`conformance-throttle` key). A rerun inside that window starts on a key that is already used up,
so its first call is a 429 and the check fails. Wait out the window before running the suite
again against the same gateway.

The product adapter is `homelabnext.conform.adapters.llm_gateway:make`. It is stdlib-only, keeps
no state between calls, and is not tied to any product. It reads the endpoint from
`HNX_ENDPOINT_<CAPABILITY>` and the keys from `HNX_SECRET_*` on every call. The declared models
come from the role table, not from the gateway itself. The lab ships two target files,
`targets/inference-gateway.yml` (the lab-in-a-box's gateway profile) and
`targets/inference-own-gateway.yml` (the same gateway on the conformance spec, below). Switching gateways means a renderer for the new
product, a target file, and passing this suite.
[ADR-0038](adr/0038-the-llm-gateway-is-our-own-behind-the-same-contract.md) (accepted) takes that
exit with the lab's own gateway, which reads a product-neutral `gateway/gateway.json` and is the
deployed gateway; the lab-in-a-box runs it too.

A target that also declares `tlp-ceiling` (`TlpCeilingGateway`) adds
`gateway-refuses-role-above-key-ceiling`: on a key whose sending TLP ceiling is above a cloud
role's (`over_ceiling_key`, `over_ceiling_model`; and `over_ceiling_served`, a role it may call),
the call to the cloud role is a 401 or 403 from the chat itself and the call to the other role is
served. The lab-in-a-box's target does not declare it: its gateway has no role that leaves
the lab. The conformance spec's target does (below).

A target that also declares `tlp-admit` (`TlpAdmitGateway`, a gateway that reads a request's
`X-HNX-TLP` header, ADR-0038 decision 5) adds seven checks. They send the header themselves, on a
clear-ceiling key (`tlp_sender_key`), on the admin key (whose ceiling is always `red`), to a role
that leaves the lab (`tlp_model`) and one that stays in it (`tlp_local_model`). A refusal must be
a 403 from the chat whose error is a TLP refusal (`code: tlp_refused`, or a message naming TLP)
and names its reason, `unlabelled` or `above-ceiling` (the one in parentheses first, as the
gateway words it: `tlp refused (unlabelled): ...`).

| Check | Fails when |
|---|---|
| `tlp-admit-unlabelled-refused` | no header to the leaving role is not a 403 `unlabelled` (a reply means the gateway served it or fell back to another role), or no header to the staying role is not served |
| `tlp-admit-within-ceiling-served` | `clear`, ` TLP:CLEAR ` or `white` from the clear-ceiling key is not served by the leaving role under its alias (HTTP strips the spaces, so ` TLP:CLEAR ` tests case and prefix only) |
| `tlp-admit-above-ceiling-refused` | `amber`, `red`, or a value that is no label (`bogus`, `tlp:clearx`, a non-ASCII look-alike of `clear`, `tlp:tlp:clear`) to the leaving role is not a 403 `above-ceiling` |
| `tlp-admit-judged-at-key-ceiling` | the admin key's `clear` to the leaving role is served (it must be judged at the key's `red`), or its call to the staying role is not |
| `tlp-admit-empty-field-is-red` | one empty field is not refused as `above-ceiling` (it is a label that reads `red`, not "no label") |
| `tlp-admit-two-fields-are-red` | two `clear` fields are not refused as `above-ceiling` |
| `fallback-refused-at-admission-skipped` | on `failover_model`, whose deployments fail and whose first fallback is refused at admission (by its own limit), the call is not served under its alias, or (with `failover_served` and the target's turn records) the call's turn, read back by its own `X-HNX-Tag`, names another deployment than `failover_served` (skipped when the target names no such role) |

A TLP-refused fallback cannot be built from a rendered config (a role's ceiling and `leaves_lab`
include its whole chain, so a fallback is never judged stricter than the role admitted), so the
skip check uses a fallback refused by its own token limit, and the gateway's unit tests cover the
TLP case (ADR-0038, amendment).

A target that also declares `fleet-stop` (`FleetStopGateway`) adds five checks. **They stop the
gateway under test** and start it again with the admin key, so only the conformance target claims
the feature, never a gateway something depends on. They need `fleet_stop_key`, the two run keys,
`telemetry_key` and `tlp_sender_key` (the service key).

| Check | Fails when |
|---|---|
| `fleet-stop-refuses-agent-keys` | a key that requires a run token is not answered 403 `fleet_stopped` while stopped |
| `fleet-stop-refuses-optional-keys` | the same, for a `run_binding: optional` key |
| `fleet-stop-scope` | a service key is refused at scope `agents`, or served at scope `all` |
| `fleet-stop-serves-operator-reads` | the admin or telemetry key cannot read at scope `all` |
| `fleet-stop-key-cannot-start` | the stop key starts the fleet or calls a model |

## Running the suite against the lab's own gateway

The lab's own gateway (ADR-0038) is `orchestrator/cmd/gateway`, built in this repository's Go
module (ADR-0026; [the lab's own gateway](gateway.md)). CI's `gateway-conformance` job builds it
and runs this suite against it on every change, through `tools/gateway_conformance.sh`, which a
workstation runs the same way ([the lab's own gateway](gateway.md#conformance-in-ci)). The run uses
the conformance gateway spec, the test-only render and a target:

- `compose/lab-in-a-box/config/llm-gateway-conformance/gateway.yml`, with its own test-only role
  table (`model_roles.json` beside it): `fast-classifier` and `embedder` on the fake,
  `cloud-reasoner` (a cloud `openai` deployment pointed at the fake by `cloud_base_url`, so it
  leaves the lab at ceiling `clear`, falling back to `fast-classifier`), and `failover` (its one
  deployment on a port nothing listens on, then `spare`, refused by a token limit of 1 although
  the fake serves its model, then `fast-classifier`). A gateway that called `spare` anyway would be
  served by `spare-1`, and the skip check's read-back of the call's turn record catches it. Its keys are `conformance-throttle` (3 a
  minute), `conformance-clear` (cloud-allowed, ceiling `clear`), `conformance-red` (local-only,
  ceiling `red`, scoped away from `cloud-reasoner`) and the telemetry reader. Its test-only render
  is committed beside it (`gateway/`), held by `make gateway-check`.
- `compose/lab-in-a-box/targets/inference-own-gateway.yml`, the target with every feature of the
  acceptance run: `streaming`, `embeddings`, `gateway`, `tlp-ceiling`, `tlp-admit` and
  `turn-records`, the Messages route's and `trace-context` (the two `conformance-run` keys; the
  suite mints their tokens and asks the fake, at `HNX_ENDPOINT_INFERENCE_UPSTREAM`, what
  `traceparent` it received). The plain client sends no `X-HNX-TLP`, so `model`, `embed_model` and
  `throttle_model` are roles that stay in the lab.

By hand, on one machine (the fake, the gateway and the suite on loopback; the script does the
same, generates the keys and holds every check to a pass):

```bash
(cd orchestrator && go build -o ../build/bin/llm-gateway ./cmd/gateway)
spec=compose/lab-in-a-box/config/llm-gateway-conformance/gateway.yml
lo=127.0.0.1  # no-raw-endpoint: allow the conformance mode serves loopback only
hnx gen gateway render $spec "$scratch" --conformance --conformance-host $lo
python3 conformance/fakes/openai_server.py --port 8000 \
  --model conformance-chat --model conformance-spare --model example-embed-8d \
  --model example-cloud-chat &
# every *_env the rendered gateway.json names, each client key at least 32 bytes and distinct:
# HNX_SECRET_LLM_GATEWAY_ADMIN_KEY, ..._KEY_CONFORMANCE_THROTTLE, ..._KEY_CONFORMANCE_CLEAR,
# ..._KEY_CONFORMANCE_RED, ..._KEY_TELEMETRY_READER, ..._CONFORMANCE_CLOUD_KEY (sent to the fake),
# ..._KEY_CONFORMANCE_RUN, ..._KEY_CONFORMANCE_RUN_OPTIONAL, ..._CONFORMANCE_RUN_TOKEN
build/bin/llm-gateway -config "$scratch/gateway/gateway.json" -conformance -listen $lo:4100 \
  -usage "$scratch/usage.jsonl" &
export HNX_ENDPOINT_LLM_GATEWAY=http://$lo:4100
export HNX_ENDPOINT_INFERENCE_UPSTREAM=http://$lo:8000   # trace-context reads the fake
hnx conform run inference --target compose/lab-in-a-box/targets/inference-own-gateway.yml
```

The `turn-records` checks send a few calls tagged `X-HNX-Tag` (two tags of the run, two of them
refused by TLP) and read them back over `GET /v1/usage` with the telemetry reader's key, through
the turn source `homelabnext.conform.adapters.gateway_usage:make` ([orchestration
telemetry](orchestration-telemetry.md)). As on the lab-in-a-box, `gateway-limit-throttles` uses up the
throttle key's minute: restart the gateway (limits are in memory) or wait before a rerun.

## Not covered here

- Concurrency, latency and streaming under load. The evidence run used the deterministic fake, not
  a GPU-backed engine.
- The model-serving stack behind the gateway (one model store, vLLM units generated from it) is in
  [model-serving.md](model-serving.md) ([[model-serving]]), ADR-0023.
- Spend reporting. The hub reads per-call usage from the own gateway's usage record for
  orchestration jobs: [orchestration telemetry](orchestration-telemetry.md) ([[orchestration-telemetry]]).
