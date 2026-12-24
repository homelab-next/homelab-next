---
summary: 'The gateway also answers Anthropic Messages (POST /v1/messages) to callers: Messages-only tools use local models under the same keys, limits, TLP and failover.'
summary_of: outline:sha256:0a7bf32e7356f0b2
build: built
---
# ADR-0058: The gateway answers the Anthropic Messages protocol to callers

- **Status:** accepted (by the operator, 2026-12-18)
- **Date:** 2026-12-12
- **Related:** ADR-0007 (model role aliases), ADR-0022 (LiteLLM), ADR-0026 (the gateway is part of this repository), ADR-0033
  (TLP on data), ADR-0038 (the lab's own gateway), ADR-0045 (per-principal credentials), [gateway](../gateway.md)
- **Depends-on:** ADR-0007, ADR-0038

**In plain words.** Some tools can only talk to a model the way Anthropic's own API does: RAPTOR's Anthropic provider, and Claude
Code. Today the lab's gateway speaks that protocol only on its far side (it can send a request to Claude when a local model fails).
This decision adds the near side: a tool that speaks Anthropic's protocol is pointed at the gateway, asks for one of the lab's role
names as its "model", and is answered by the lab's local models. Nothing else changes: the same key per caller, the same limits, the
same TLP rules (red and amber data never reach a cloud model), the same log, and Claude only as the failover the role already
names.

## Context

The gateway (ADR-0038) serves the OpenAI protocol to callers: `POST /v1/chat/completions`, `/v1/embeddings`, `/v1/systemone`,
`GET /v1/models`. Anthropic's Messages protocol appears only upstream: a deployment of a role may be an Anthropic model, and the
gateway translates the OpenAI-shaped call into a Messages request for it (`orchestrator/internal/gateway/anthropic.go`).

Two tools the lab wants to run on local models cannot use that. RAPTOR's Anthropic provider reads its SDK's base-URL and key
variables, but its OpenAI-compatible providers take no custom endpoint; Claude Code speaks only Messages to its base-URL setting.
Without a Messages caller route the choices are a provider credential on the tool's guest (which the lab refuses: ADR-0045, and the
RAPTOR module installs none), a separate translating proxy (a second thing that holds keys, reads TLP labels, and has to be kept in
step with the gateway), or not using the tool on local models. The operator decided on 2026-12-12 that the gateway gains the route.

What a caller must keep getting, whatever protocol it speaks, is what ADR-0038 already fixes: one key per principal and its limits
(decisions 2 and 4), model aliases resolved only by the gateway (ADR-0007), the request's TLP label judged before any backend is called
and a refusal never turned into a fallback (decision 5), and one usage record per call (decision 6). Duplicating those rules for a
second protocol would let the two drift; the safe design is one path with two skins.

## Decision

1. **A caller route `POST /v1/messages`** accepts the Messages request shape: `model` (a role alias), `max_tokens` (required, as in
   the protocol), `system` (a string or text blocks), `messages` whose content is a string or blocks of type `text`, `tool_use` and
   `tool_result` (earlier `thinking` blocks are dropped), `temperature`, `top_p`, `stop_sequences`, `stream`, `tools` (custom tools:
   name, description, `input_schema`) and `tool_choice` (`auto`, `any`, `tool`, `none`; `disable_parallel_tool_use`). Images,
   documents, server-side tools and any other block or tool type are refused with 400, never dropped silently. Fields with no meaning
   for a lab backend (`metadata`, `top_k`, `thinking`, `cache_control`, `service_tier`) are ignored.
2. **One path, two skins.** The request is translated into the OpenAI chat body and runs through the same call path as
   `/v1/chat/completions`: the same in-flight caps, body and reply budgets, key scope (a key names the roles it may call), TLP
   admission (`X-HNX-TLP`; no field is red), token and cost limits, ordered deployments, fallbacks, tags (`X-HNX-Tag`) and usage
   record. The role is resolved exactly as for chat: an unknown alias is a 404 (a Messages `not_found_error`), a role that is not a
   chat role is a 400. The reply is translated back by one writer that sits in front of the connection.
3. **Keys.** The same per-caller keys, presented as `x-api-key` (what the Anthropic SDKs send) or `Authorization: Bearer` (what
   Claude Code sends when it is given an auth token). A request with an `Authorization` header is judged on it alone. The OpenAI routes
   keep accepting only the bearer form. No new key kind and no new scope exist: a key that may call a role may call it on either route.
4. **TLP and failover are unchanged and tested on this route.** A request above a role's ceiling, or unlabelled to a role that
   leaves the lab, is a 403 `permission_error` with code `tlp_refused` before any backend is called; a fallback that TLP does not admit
   is skipped. A request labelled amber or red therefore never reaches a cloud deployment, whether as the requested role or as a
   fallback, exactly as on the chat route. Failover to Claude (an Anthropic deployment) works for text; a request with tools cannot be
   translated for an Anthropic deployment and that deployment is skipped (as it is on the chat route), so a tool request never fails over
   to a role that would drop its tools.
5. **The answer is a Messages answer.** A non-streamed reply is a `message`: `id`, `role`, `model` (the alias asked for), `content`
   blocks (`text`, `tool_use`), `stop_reason`, `stop_sequence`, and `usage` with `input_tokens` and `output_tokens` (and
   `cache_read_input_tokens` when the backend reports it; an estimate from the request's size when it reports none, as the usage record
   does). `finish_reason` maps `stop` to `end_turn`, `length` to `max_tokens`, `tool_calls` to `tool_use`, `content_filter` to
   `refusal`. A streamed reply is the Messages event sequence: `message_start`, each block as `content_block_start`, deltas
   (`text_delta`, `input_json_delta`) and `content_block_stop`, then `message_delta` with the stop reason and the usage, then
   `message_stop`; a stream that breaks after it began ends with an `error` event.
6. **Errors are Messages errors.** Every refusal on these routes is `{"type": "error", "error": {"type", "message"}, "request_id"}`,
   with the type taken from the status (`invalid_request_error`, `authentication_error`, `permission_error`, `not_found_error`,
   `request_too_large`, `rate_limit_error`, `overloaded_error`, `api_error`). The gateway's own error code is kept in `error.code`
   (an extra field the SDKs ignore) so `tlp_refused` is told from `model_not_allowed`, and `Retry-After` is kept.
7. **Two small companions.** `GET /v1/models` answers in the Messages listing's shape (type `model`, `id`, `display_name`,
   `created_at`, `has_more`; chat roles only) for a caller that sends the `anthropic-version` header, which every Anthropic SDK sends
   and no OpenAI client does; any other caller gets the OpenAI listing as before. `POST /v1/messages/count_tokens` answers 501: the
   gateway holds no tokenizer for a local model, and a wrong count is worse than none.
8. **How a caller points at it.** A Messages-only tool is given the gateway's base URL (its Anthropic base-URL setting: the gateway's own
   address and port, no `/v1`) and its own gateway key (its API-key setting for a tool that sends `x-api-key`, or
   its auth-token setting for Claude Code, which sends a bearer), and names a role alias as its model (Claude Code: its model
   and small-fast-model settings, or `--model`). The key is that principal's own (ADR-0045), scoped to the
   roles it may call, never the admin key. The tool also sends `X-HNX-TLP` (Claude Code: its custom-headers setting) and `X-HNX-Tag`
   where it can; one that cannot is unlabelled, which a role that stays in the lab accepts and a role that leaves the lab refuses.
   Example (fictional values): the base URL is the gateway's own address and port at `gateway.example.org`, the key is the tool's
   gateway key, and the model is the role `lab-reasoner`.
9. **Conformance.** The `inference` suite gains the features `anthropic-messages` and `anthropic-tools`: a message and its shape,
   both key headers, system and sampling fields, the stream's event sequence, error envelopes and the 401 refusals, TLP refusal on this
   route (feature `tlp-admit` too), and the tool round trip and its stream (a chat backend that can call tools). CI's gateway
   conformance run proves them against the built binary and a fake backend; the Go tests prove the TLP no-failover rule on this route.

## Consequences

- RAPTOR's Anthropic provider and Claude Code can use the lab's local models by configuration alone: no provider credential on their
  guests, no second proxy, and every call in the usage log under its caller's key.
- The Messages route is only as good as the local model's tool calling: a backend that cannot call tools answers tool requests with
  text, and the caller's agent loop sees no tool use. The role chosen for such a tool must be one whose backend can.
- The protocol is wider than what is carried. Images and documents are refused, so a caller that sends screenshots gets a clear 400;
  extended thinking is ignored, and thinking blocks in history are dropped; prompt caching is not honoured (the usage shows the
  backend's own cache figure when it has one); `count_tokens` is a 501, which a client that calls it for planning must tolerate.
- A caller's label is still its own responsibility: Claude Code and the SDKs do not send `X-HNX-TLP` by themselves. A tool that cannot
  label is unlabelled (red) and is therefore confined to roles that stay in the lab, which is the safe default.
- The gateway gains one translator (about 700 lines, standard library only) that must be kept in step with the OpenAI path it
  rides on; the shared call path and the conformance features are what keep it so.
- Failover to Claude from this route answers in the Messages shape too, so a caller cannot tell from the shape that a fallback served
  (the `X-HNX-Attempted-Fallbacks` header and the usage record say so).

## Alternatives

- **A separate translating proxy in front of the gateway.** Rejected: it would hold caller keys, have to read the TLP label and key
  scope to be safe, and drift from the gateway's rules; the gateway already has all of that.
- **Use LiteLLM's Anthropic-compatible route.** Rejected: ADR-0038 retires LiteLLM from the new lab, which has no LiteLLM beside the
  gateway; and LiteLLM reads key scope only, not a request's TLP label.
- **Give each tool a provider credential and let it reach the cloud directly.** Rejected: it defeats the purpose (local models), bypasses
  the usage record and the TLP rule, and puts a cloud credential on a guest that runs tools against lab-owned targets.
- **Translate in the tools** (patch RAPTOR to take a custom OpenAI endpoint; wrap Claude Code). Rejected for this decision: patching a
  tool at its pin is a private fork to maintain, and Claude Code cannot be made to speak another protocol.
- **Only the stream, or only text.** Rejected: both tools drive agent loops that stream and call tools; a route that carried only text
  would be a route they could not use.
