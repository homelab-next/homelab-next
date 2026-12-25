---
summary: 'The LLM gateway, where a role becomes a backend and model id: generated config, the locality rule, TLP labels on requests, lab-in-a-box, conformance, LiteLLM.'
summary_of: outline:sha256:af5a6e7fc45054ef
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# LLM gateway

The gateway is the one place where a model role (ADR-0007) becomes a backend and a model id. Every
consumer (agents, the decision cascade, tools) calls the `llm-gateway` capability with a role name
as the model and its own key (the `inference` capability names a serving engine, which consumers do
not call). The gateway enforces that key's scope and limits and forwards the call to the
backend. Which product does this is decided in
[ADR-0038](adr/0038-the-llm-gateway-is-our-own-behind-the-same-contract.md): **the project's own
gateway** ([gateway.md](gateway.md)), which superseded LiteLLM
([ADR-0022](adr/0022-llm-gateway-litellm.md), 2026-12-18). The lab-in-a-box stack runs it too; the
generator still writes LiteLLM's configuration as well (ADR-0038, amendment of 2026-12-25). Another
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
| a small gateway spec (YAML) | where each `svc:` backend is (`local`, or `cloud` with a provider), the secrets for the master key and the database, any extra non-agent keys, and optionally each backend's `context_tokens` (the window it serves: the own gateway sends a request that may not fit it to another deployment first; the LiteLLM rendering ignores it); for the own gateway only, a local backend's `thinking_budget: true` (its engine reads `thinking_budget_tokens`, as llama-server does) and a `keys:` entry's `thinking_budget_tokens` ([gateway.md](gateway.md)) |
| optionally, a serving spec (`serving:`, [model-serving.md](model-serving.md)) | the store-served backends: each becomes `{locality: local, port}` from the serving plan, and every binding on it must resolve to a store entry its engine may serve; the plan's `exposure` must be `zone`, and a registry service for a backend must have the plan's port |

```bash
hnx gen gateway render SPEC OUT_DIR            # writes litellm/ and gateway/ under OUT_DIR
hnx gen gateway render SPEC OUT_DIR --check    # drift check and locality audit (make gateway-check)
hnx gen gateway provision OUT_DIR/litellm/keys.json   # create LiteLLM keys on a running proxy
hnx gen gateway homes --roles ROLES HOME...    # no HERMES_HOME names an IP or an engine model id (A-14)
```

A spec may declare the orchestration telemetry's reader (`telemetry_reader:`, its key's secret):
the own gateway lets that key call `GET /v1/usage` and no model
([orchestration telemetry](orchestration-telemetry.md)). The LiteLLM rendering still gives it a
spend-viewer user (`proxy_admin_viewer`, which sees every call's spend log) and one key confined
to `/spend/logs/v2`, which nothing in this repository reads any more. `allowed_routes` is what
confines that key: the viewer role by itself does not refuse inference, and it reads every row of
the spend log, prompts and answers too when `store_prompts_in_spend_logs` is on. `--check` and
`provision` refuse a keys file that grants more.

A spec may also name the orchestration controller in front of it (`controller:`, its config, the
gateway's `base_url` as the homes name it, and one `HERMES_HOME` per local backend). `--check` then
also fails when a controller backend is not a `svc:` of the spec, its home's `model.default` is not
a role bound to it alone, its `max_context` is not that role's `max_context_tokens`, its home's
`model.base_url` is not the gateway's, its home's `model.context_length` is set and not a whole
number of tokens up to the role's `max_context_tokens`, or that role has no `max_context_tokens`
([orchestration-controller.md](orchestration-controller.md), "Checks").

It writes:

- **`litellm/config.yaml`**. The `model_list` has one entry per binding, and `model_name` is the
  role. Binding priority becomes `order`: a binding without `priority` gets its position (1, 2,
  ...), so the bindings are strict failover, first to last. A binding with `priority >= 1` gets
  that value as its `order`, and LiteLLM (`simple-shuffle`) sends a request to a deployment of
  the lowest `order` and shuffles within it, so bindings of one role with **equal priority are
  load-balanced** and a higher value is only reached when every lower tier failed. The rule for
  mixing: in one role either no binding sets `priority` (0 or absent) or every binding sets it
  (>= 1); a half-set role has no unambiguous order and the role table refuses it. `fallback`
  (role to role) is unchanged. Role `limits` become per-deployment `rpm`/`tpm` (the
  per-minute share, rounded down) and `max_budget`. LiteLLM limits each deployment and its
  pre-call checks move an over-limit request onto the next one, so a role with `n` bindings gives
  each deployment `1/n` of the share and of the budget (rounded down): the sum is never above the
  declared figure, and a share that rounds to nothing is refused. An exhausted per-deployment budget only takes that
  deployment out of the routing (LiteLLM's "No deployments available - crossed budget"), which
  the proxy answers with 429; since LiteLLM 1.106.2, an exhausted key, user or team budget
  answers 422 instead, and the lab sets none of those. LiteLLM counts only per minute, so a limit
  must have a window of whole minutes and at least one call a minute: `1` per `3600` s or `5` per
  `10` s is refused rather than rendered looser (`1` rpm, `30` rpm). Counts are whole numbers of
  at least 1; `max_requests: 0` is refused, never rendered as unlimited. Role fallbacks go in `router_settings`, with
  `enable_pre_call_checks: true` so the limits are enforced. `general_settings` holds the master
  key and the database only as `os.environ/HNX_SECRET_*` references.
- **`litellm/keys.json`**. These are the virtual keys. LiteLLM stores keys in Postgres, not in its
  config file, so `provision` finds each one by `key_alias` (`/key/list`) and creates it
  (`/key/generate`), updates it in place by its token when the value is unchanged (`/key/update`),
  or, when the secret was rotated, deletes the old key by its token first, so the old value stops
  working, and creates the new one. Each key names the environment variable that holds its value, never the value.
  The spec's `name` (a slug) is the gateway's identity: `keys.json` carries it as `managed_by` and
  every key as `metadata: {"hnx-managed": "<name>"}`. After the declared keys, `provision` lists
  every key on the proxy (all `/key/list` pages) and deletes each key tagged with **this** name
  whose alias the file no longer declares, so a profile removed from the spec does not leave a
  working key behind. Keys tagged by another gateway spec on the same proxy (another site, staging
  beside production) and keys without the tag are never touched. A file that declares no keys
  refuses to prune, one that does not parse is refused outright, and an unnamed spec tags its keys
  `true` and prunes nothing. `--dry-run` sends no write and prints what would change;
  `--keep-undeclared` skips the deletion; each line is printed as it happens.
  **One-time cleanup:** a key provisioned before the tag existed gets it on its next `provision`,
  but one whose profile was removed before then carries no tag and is never deleted by
  `provision`. Its alias is listed ("untagged key(s) ... left alone"): delete it by hand once
  (`/key/delete` with its token). `--check` fails a key whose tag is not the spec's name, a
  `managed_by` that differs from it, and an alias declared twice.
Secrets are always `secret:<name>` and are delivered in `HNX_SECRET_<NAME>` (the registry's
mapping). The renderer refuses a literal value.

## The neutral gateway config, `gateway/gateway.json`

Beside `litellm/`, `render` also writes `gateway/gateway.json`: the product-neutral config of
[ADR-0038](adr/0038-the-llm-gateway-is-our-own-behind-the-same-contract.md) that the lab's own
gateway reads (schema `schemas/platform/gateway_config.schema.json`, a draft until ADR-0038 is
accepted). It comes from the same spec as the LiteLLM files and says the same things in one file:

- each role's kind, context limit, TLP ceiling and `leaves_lab` (both chain-inclusive: the role
  table's `role_ceiling` and `cloud_roles` over the role and its whole fallback chain, exactly what
  `model_tlp.admit` reads), its deployments in binding order (ascending `priority`, ties in table order; `priority` is
  written on each deployment only for a role that sets it, and equal values are one tier the lab's
  own gateway balances, see below) (`openai` protocol for a local
  backend, its base URL without `/v1`; a cloud one on `https://api.openai.com` or
  `https://api.anthropic.com`), its fallbacks (what LiteLLM's `fallbacks` gets) and its limits as
  declared, one budget per role in its own window (not LiteLLM's per-minute, per-deployment
  share);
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
  (its own and their fallback chains, what LiteLLM's `models` gets) and its limits;
- the admin key's environment name (the master key; its ceiling is always `red`) and the
  telemetry reader's (it may call `GET /v1/usage` only).

Only environment names appear, never a value. JSON carries no comment, and the contract allows no
extra key, so the generated-by line and the digest are in the sibling `gateway/.hnx-generated`,
which also records `gateway.json`'s sha256.

**Refusals.** The contract cannot express a cloud provider other than `openai` or `anthropic`, an
embedding role on an `anthropic` deployment, or a role `max_cost` without `cost_per_1k_tokens`. For
such a spec `render` still writes `litellm/` (for a site that runs LiteLLM), writes no `gateway/`,
and says why in a `# note:` line of
`litellm/config.yaml` and on stderr; a `gateway/gateway.json` left from an earlier render is
removed (`--check` reports it stale), with or without its marker, so the lab's gateway never
reads a config the spec no longer produces.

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
the lab. Such a render writes `gateway/` alone (LiteLLM has no conformance mode), and
its `gateway.json` carries `"conformance_only": true`: the gateway refuses to start on it unless
started with `-conformance`, which serves loopback only. Its audit requires the flag, the fake's
URL on every cloud deployment and the moved hosts; a lab render's audit refuses
`conformance_only`, and so does `--check` without the flag.

```bash
hnx gen gateway render SPEC OUT_DIR --conformance [--conformance-host HOST]
```

Packaged examples carry `gateway.json` but not its `.hnx-generated` marker: no dotfile goes into a
wheel (the sdist drops them, and the two wheels must be identical); `hnx` never reads the marker
from the package.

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

`--check` then audits the rendered files themselves. It decides locality from each file, not from
the spec:

- A LiteLLM deployment is local only if it is `openai/` on a declared local host that passes the
  rule above.

Anything else counts as cloud. So a hand-edited `fallbacks`, `context_window_fallbacks` or
`default_fallbacks` entry, a cloud routing-rule target, or a cloud provider on a local-only key
fails `make gateway-check`, even though the generator would never have written it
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
(ADR-0038 decision 5; [gateway.md](gateway.md)). LiteLLM run the supported way has **no admission
code** (ADR-0022) and cannot read a request's label. So the rule is also held where no gateway code
is needed:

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
- **In `--check`, by audit.** `litellm/keys.json` gives each key's `metadata.tlp_ceiling`. The
  audit reads it as data (missing or edited: `red`) and refuses a key that reaches a model the
  rendered config deploys to the cloud whose ceiling is below it: a model it lists, an `aliases`
  target, or a fallback of either (`fallbacks`, `context_window_fallbacks`,
  `content_policy_fallbacks`, `default_fallbacks`), followed transitively. A role the spec reads as local
  but the file deploys out is held at `clear`.
- **Per request, by the caller.** `homelabnext.registry.model_tlp.admit(roles, role, claimed,
  sender=send_ceiling(...))` is the rule as a library function. It returns an `Admission` whose
  `reason` (`within-ceiling`, `above-ceiling`, `unlabelled`, `unknown-role`, `invalid-role-table`
  for a table with an entry that is not the schema's shape) and `record()` the
  caller logs, allowed or refused. The component that assembles a request's context (the agent
  runtime) is meant to apply it to each request. **No component in this repository calls this
  Python function yet** (ADR-0033, amendment to decision 11); the own gateway implements the same
  rule and is its call site (ADR-0038 decision 5). Behind LiteLLM, key scope and the `--check`
  audit are the only enforcement, and a role raised to `green` is reached only by `clear`-ceiling
  keys.

What this does not do: a gateway judges the label a caller claims, so a caller that mislabels its
context is bounded only by its key's ceiling (decision 11's higher-of rule), and behind LiteLLM,
which sees no label, one that skips `admit` is bounded only by its key's scope. The egress content
checks of decision 13 on gateway requests are a later step.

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
export HNX_SECRET_LLM_GATEWAY_MASTER_KEY=$LAB_GATEWAY_MASTER_KEY
export HNX_SECRET_LLM_GATEWAY_KEY_CONFORMANCE_THROTTLE=$LAB_GATEWAY_KEY_THROTTLE
hnx conform run inference --target compose/lab-in-a-box/targets/inference-gateway.yml
```

| Profile | Service | mem_limit |
|---|---|---|
| `gateway` | `llm-gateway` (`orchestrator/cmd/gateway`): the module's user and paths, a read-only root filesystem, port 4100 inside and `LAB_PORT_GATEWAY` on the host | 512 MB (the module's limit) |

The usage records (`GET /v1/usage`, read with the master key) are in memory
(`/var/lib/llm-gateway`, a tmpfs): they are gone when the container stops. The gateway also serves
`/v1/messages` and reads a request's `X-HNX-TLP` header (below); no role of the lab's table leaves
the lab, so the header refuses nothing there.

**Coming from the LiteLLM profile.** A copied `.env` overrides `.env.example`:

- Give `LAB_GATEWAY_MASTER_KEY`, `LAB_GATEWAY_KEY_READER`, `LAB_GATEWAY_KEY_RESPONDER` and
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
  `turn-records`. The plain client sends no `X-HNX-TLP`, so `model`, `embed_model` and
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
# HNX_SECRET_LLM_GATEWAY_MASTER_KEY, ..._KEY_CONFORMANCE_THROTTLE, ..._KEY_CONFORMANCE_CLEAR,
# ..._KEY_CONFORMANCE_RED, ..._KEY_TELEMETRY_READER, ..._CONFORMANCE_CLOUD_KEY (sent to the fake)
build/bin/llm-gateway -config "$scratch/gateway/gateway.json" -conformance -listen $lo:4100 \
  -usage "$scratch/usage.jsonl" &
export HNX_ENDPOINT_LLM_GATEWAY=http://$lo:4100
hnx conform run inference --target compose/lab-in-a-box/targets/inference-own-gateway.yml
```

The `turn-records` checks send a few calls tagged `X-HNX-Tag` (two tags of the run, two of them
refused by TLP) and read them back over `GET /v1/usage` with the telemetry reader's key, through
the turn source `homelabnext.conform.adapters.gateway_usage:make` ([orchestration
telemetry](orchestration-telemetry.md)). As on the lab-in-a-box, `gateway-limit-throttles` uses up the
throttle key's minute: restart the gateway (limits are in memory) or wait before a rerun.

## Running LiteLLM: the supported shape

Nothing in this repository starts LiteLLM any more; the generator still writes its configuration
for a site that runs it. These rules come from the evidence run in ADR-0022:

- **Postgres is required.** Without it, a wrong key gets `400 No connected db.` instead of a 401,
  and virtual keys and per-key limits do not exist. `gateway-rejects-bad-key` catches this.
- **Pin the image by digest** (`litellm/litellm-database`), following one stable patch line
  and never `latest`. LiteLLM ships fast: 14 stable releases in the 14 days before the evidence
  run. Pinning also blocks a repeat of the March 2026 PyPI compromise and of 1.107.0 (October 2026,
  a credential stealer on PyPI and Docker Hub: never use that version). Run the `inference` suite
  before every upgrade. A plain `pip install litellm[proxy]` does not include `prisma`, so a
  request with no key fails with a 500.
- **`LITELLM_SALT_KEY` is set** and must not change once keys are stored.
- **No custom callbacks and no admission logic in the gateway.** Request priority belongs to the
  serving engine. Session admission belongs to the orchestrator.
- **No fallbacks that cross locality on agent or local-only roles.** The generator refuses them
  (rule above).
- The deployment-level limit answers `429` with `type: internal_server_error` and
  `No deployments available for selected model`. This is LiteLLM's wording. Treat the status code
  as the signal, not the type.

## Not covered here

- Concurrency, latency and streaming under load. The evidence run used the deterministic fake, not
  a GPU-backed engine.
- The model-serving stack behind the gateway (one model store, vLLM units generated from it) is in
  [model-serving.md](model-serving.md) ([[model-serving]]), ADR-0023.
- SSO for LiteLLM's admin UI (it takes the master key).
- Postgres high availability.
- Spend reporting. The hub reads per-call usage from the own gateway's usage record for
  orchestration jobs: [orchestration telemetry](orchestration-telemetry.md) ([[orchestration-telemetry]]).
  Behind LiteLLM there is no per-turn data unless a site brings its own turn source adapter.
