---
summary: 'Threat model of the lab''s own LLM gateway: assets, entry points, STRIDE threats, the controls that exist (with files) and the gaps found on 2026-12-18.'
summary_of: outline:sha256:787d618463bf50b5
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Threat model: the LLM gateway

Filled from [the template](_template.md).

- **Component:** the lab's own inference gateway, `orchestrator/cmd/gateway` with its package
  `orchestrator/internal/gateway/` ([`server.go`](../../orchestrator/internal/gateway/server.go),
  [`tlp.go`](../../orchestrator/internal/gateway/tlp.go), [`limits.go`](../../orchestrator/internal/gateway/limits.go),
  [`upstream.go`](../../orchestrator/internal/gateway/upstream.go)); pages [gateway.md](../gateway.md) and
  [llm-gateway.md](../llm-gateway.md); decisions
  [ADR-0038](../adr/0038-the-llm-gateway-is-our-own-behind-the-same-contract.md) and
  [ADR-0026](../adr/0026-make-the-orchestrator-and-its-gateway-part-of-this-repository.md). LiteLLM is
  still the deployed gateway until this binary has served beside it; this model covers our own binary.
- **Reviewed:** 2026-12-18, an agent working from the code and the docs; the operator may overrule any line.

## Assets

- Provider API keys for cloud deployments (held as values in the process environment).
- Prompts and replies, which carry TLP-labelled data that must not reach a cloud provider above a
  role's ceiling ([ADR-0033](../adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md)).
- Caller keys, which decide which roles each principal may call, and the token and cost budgets.
- Local GPU capacity and cloud spend.
- The usage records (names and numbers, never prompt text).

## Trust boundaries and entry points

| Entry point | Who reaches it | How the caller is identified |
|---|---|---|
| `/v1/chat/completions`, `/v1/messages`, `/v1/embeddings`, `/v1/systemone` | agents, the decision cascade, tools | a per-principal bearer key (or `x-api-key` on `/v1/messages`), kept as a SHA-256 digest and compared in constant time ([`secrets.go`](../../orchestrator/internal/gateway/secrets.go)) |
| `/v1/usage`, `/metrics` | the admin and telemetry keys | those keys; telemetry cannot call models |
| `/healthz` | anyone | none; returns counters only |
| Upstream calls to local engines and cloud providers | the gateway | provider keys from the environment; no redirects, no environment proxy |
| `gateway.json` and its environment | the operator and the deploy | file ownership; strict loader ([`validate.go`](../../orchestrator/internal/gateway/validate.go)) |
| `X-HNX-TLP` and `X-HNX-Tag` request headers | the caller | asserted by the caller; a missing label reads as `red` |

## Threats (STRIDE, one line each)

| | Threat | Control |
|---|---|---|
| **S**poofing | A caller uses a key it does not own, or guesses one. | Keys of at least 32 bytes, all distinct, compared against digests in constant time ([`secrets.go`](../../orchestrator/internal/gateway/secrets.go), [`server_test.go`](../../orchestrator/internal/gateway/server_test.go)). |
| **S**poofing | A caller claims a lower TLP label than its data has. | The label is the caller's assertion; a role that leaves the lab judges the higher of the label and the key's sending ceiling, and no label reads as `red` ([`tlp.go`](../../orchestrator/internal/gateway/tlp.go), [`tlp_test.go`](../../orchestrator/internal/gateway/tlp_test.go)). Only the key's ceiling is enforced, see gaps. |
| **T**ampering | The config or its keys are altered, or a duplicate or case-variant key smuggles a value. | Strict JSON loader refuses duplicate and case-variant keys; the rendered config is checked against its schema and the example vectors ([`validate.go`](../../orchestrator/internal/gateway/validate.go), [`schemas/platform/gateway_config.schema.json`](../../schemas/platform/gateway_config.schema.json), [`tests/generators/test_gateway_config_vectors.py`](../../tests/generators/test_gateway_config_vectors.py)). |
| **T**ampering | A redirect or an inherited proxy sends a prompt or key somewhere unconfigured. | No redirects followed, no `HTTP(S)_PROXY` read; `-upstream-proxy` applies to cloud only ([`upstream.go`](../../orchestrator/internal/gateway/upstream.go), [`access_hardening_test.go`](../../orchestrator/internal/gateway/access_hardening_test.go)). |
| **R**epudiation | A call or refusal leaves no record. | One usage record per admission decision past auth; refusals are aggregated, not dropped, and the key is `@admin` or `@telemetry` for those keys ([`usage.go`](../../orchestrator/internal/gateway/usage.go), [`usage_test.go`](../../orchestrator/internal/gateway/usage_test.go)). Records are lost when a queue is full or on a crash, see gaps. |
| **I**nformation disclosure | Labelled data reaches a cloud provider, directly or by fallback. | TLP admission before any backend; a refused fallback is skipped and a TLP refusal never falls back; a cloud deployment only on a role with `leaves_lab` and a ceiling of green or clear ([`tlp.go`](../../orchestrator/internal/gateway/tlp.go), conformance vectors [`tlp_admit_vectors.json`](../../conformance/fixtures/tlp_admit_vectors.json)). |
| **I**nformation disclosure | A request body makes a local backend fetch a URL from inside the lab. | URL parts are refused for local deployments at any depth ([`jsonscan.go`](../../orchestrator/internal/gateway/jsonscan.go), [`fuzz_test.go`](../../orchestrator/internal/gateway/fuzz_test.go)). |
| **I**nformation disclosure | Provider keys or prompts leak through logs, usage records, errors or `/proc`. | Usage records hold names and numbers only; upstream error text is reduced to short tokens and a sanitised line; the example unit uses `DynamicUser` and `ProtectProc=invisible` ([`upstream_error.go`](../../orchestrator/internal/gateway/upstream_error.go), [`llm-gateway.service`](../../orchestrator/deploy/systemd/llm-gateway.service)). |
| **D**enial of service | One key floods the gateway or starves the others. | In-flight caps in all and per key before the body is read, per-key shares of body and reply memory, a body cap of 8 MiB, request, token and cost windows reserved at admission ([`inflight.go`](../../orchestrator/internal/gateway/inflight.go), [`limits.go`](../../orchestrator/internal/gateway/limits.go), [`limits_test.go`](../../orchestrator/internal/gateway/limits_test.go)). |
| **D**enial of service | A slow upstream or a caller that stops reading pins resources. | Per-attempt upstream timeout and per-write timeout; a stalled caller's reply is ended ([`server.go`](../../orchestrator/internal/gateway/server.go)). |
| **E**levation of privilege | A key calls a role outside its scope, or a telemetry key calls models. | `model` is matched byte for byte against the key's roles; a role outside the key is refused, never substituted; telemetry gets 403 on model routes ([`errors.go`](../../orchestrator/internal/gateway/errors.go), table in [`server_test.go`](../../orchestrator/internal/gateway/server_test.go)). |
| **E**levation of privilege | The process is compromised and reaches the host. | The example unit: dynamic user, `NoNewPrivileges`, a system-call filter without `@privileged`, writable state directory only ([`llm-gateway.service`](../../orchestrator/deploy/systemd/llm-gateway.service)). It is an example; the lab's real unit is private. |

## Gaps

- **Caller-asserted TLP label** (medium): the label is a header the caller sets; the gateway
  enforces the key's sending ceiling, not the truth of the label. A buggy or hostile caller whose
  key may send up to `amber` can mislabel `amber` data as `green`. Next step: lower per-key ceilings
  for callers that handle labelled data, and a conformance check that every real key has one.
- **No TLS by default** (medium): a non-loopback listen needs TLS or `-allow-plaintext`, and the
  latter sends bearer tokens and prompts in clear; its safety rests on the segment, which this
  repository cannot check.
- **Provider keys are held as plain values in the process environment** (medium): they are visible
  to any code in the process, and to root; only the example unit hides them from other users.
- **One process, in-memory limits** (low): a restart resets every window, and two gateway
  processes would each allow the full budget, so a restart loop is a limit bypass.
- **Usage records can be lost** (low): a full queue drops records (counted and logged), a write
  failure loses the group and a crash loses the queue; no rotation, and the file is on the same host.
- **LiteLLM is still the deployed gateway** (medium): this model covers our binary; until it serves
  the lab, the live path is a third-party proxy with its own supply-chain risk, not modelled here.
- **A role's `max_context_tokens` is carried but not enforced** (low): the backend enforces its own limit.
- **The example unit is not a deployment** (low): nothing in this repository checks that the lab's
  private unit keeps the same hardening.
