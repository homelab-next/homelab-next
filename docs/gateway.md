---
summary: 'The lab''s own LLM gateway, orchestrator/cmd/gateway (ADR-0038, ADR-0026): routes, flags, behaviour, limits, usage records, conformance in CI and cutover.'
summary_of: outline:sha256:7d1d42a9ffff95e8
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The lab's own LLM gateway (`orchestrator/cmd/gateway`)

`orchestrator/cmd/gateway` is the lab's own LLM gateway, decided in
[ADR-0038](adr/0038-the-llm-gateway-is-our-own-behind-the-same-contract.md) and built in this
repository's Go module `orchestrator/` ([ADR-0026](adr/0026-make-the-orchestrator-and-its-gateway-part-of-this-repository.md)).
It is a separate process from the orchestration controller: it holds the provider API keys, and a
controller restart must not drop model calls in flight. It is the deployed gateway (ADR-0038; it
superseded LiteLLM, ADR-0022), and every change to it has to pass the `inference` conformance
suite. The contract it implements, the renderer that writes its config and the suite that
judges it are described in [LLM gateway](llm-gateway.md).

It reads `gateway/gateway.json`, rendered by `hnx gen gateway render`
(`schemas/platform/gateway_config.schema.json`), and serves:

| Route | Who | What |
| --- | --- | --- |
| `GET /healthz` | anyone | `{"status":"ok", "usage_records_dropped": n, "usage_last_dropped": "<time>", "usage_lines_skipped": n, "replies_overloaded": n, "usage_written_through": "<time>"}` (status is always `ok` while it serves; `usage_last_dropped`, when a record was last lost, is there only after a loss; the last field is the watermark, under "Usage records") |
| `GET /v1/models` | any key (telemetry: 403) | the role aliases the key may call (admin: all); in the Messages listing's shape (chat roles) when the request carries `anthropic-version` |
| `POST /v1/chat/completions` | any key (telemetry: 403) | chat, `stream: true` included |
| `POST /v1/messages` | any key (telemetry: 403) | chat in the Anthropic Messages protocol, `stream: true` included (below, ADR-0058) |
| `POST /v1/messages/count_tokens` | any key | 501 `not_implemented`, in the Messages error shape |
| `POST /v1/embeddings` | any key (telemetry: 403) | embeddings |
| `POST /v1/systemone` | any key (telemetry: 403) | a decision model's noul questions (role kind `decision`, below) |
| `GET /v1/usage?start=&end=[&tag=]` | admin, telemetry | usage records in a time range: `records`, `truncated` when more matched, and `lines_skipped`, how many unreadable lines of the log may be records of that range |
| `GET /metrics` | admin, telemetry | Prometheus counters: `hnx_gateway_requests_total{role,outcome}` (outcome `ok`, `refused`, `client_gone` or `error`), `hnx_gateway_upstream_attempts_total{role,deployment,result}` (`answered` or `failed`), the stream failure series (below, "Streaming failover"), `hnx_gateway_upstream_wrong_model_total{role,deployment}` (only for deployments with `check_reply_model`, below), `hnx_gateway_prompt_refused_total{role}` (only for roles that leave the lab) and `hnx_gateway_usage_records_dropped_total`; every configured role and deployment starts at 0, so a role that never succeeds has an `ok` series of 0 |

Everything else is a 404. The code is `orchestrator/internal/gateway`, standard library only. It
follows ADR-0038 with the four departures its security review made, recorded as R15 to R18 in
ADR-0038's amendment: in-flight caps before the body is read (R15), token and cost limits reserved
at admission and settled after (R16), aggregated refusal records (R17) and grouped writes of the
usage file with counted drops (R18). Each is described where it applies below. The code's comments
cite the contract as ADR-0038's decisions (`ADR-0038 d4` is decision 4) and the four departures by
the names ADR-0038's amendment gives them (R15 to R18).

## Running it

```sh
cd orchestrator && go build -o ../build/bin/llm-gateway ./cmd/gateway && cd ..
export HNX_SECRET_LLM_GATEWAY_ADMIN_KEY=...   # every *_env the config names
build/bin/llm-gateway -config /etc/llm-gateway/gateway.json -usage /var/lib/llm-gateway/usage.jsonl
```

The binary is installed as `llm-gateway` (the name the example unit runs, from
`/usr/local/bin/llm-gateway`); the package path stays `cmd/gateway`.

Validate a rendered config, its environment and the serving flags before a deploy (exit 0, or 1
with every problem; a problem names an environment variable, never a value). `-check` refuses
what the serving path would refuse: `-tls-cert` without `-tls-key`, a non-positive timeout, cap or
reservation, a per-key reply budget above the total, an `-upstream-proxy` that is not an http(s)
URL, `-conformance` off loopback, and a non-loopback `-listen` with neither TLS nor
`-allow-plaintext`:

```sh
build/bin/llm-gateway -config gateway.json -check
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-config` | (required) | the rendered `gateway.json` |
| `-listen` | loopback, port 4100 | listen address |
| `-usage` | (required to serve) | usage JSON-lines file: created 0600, written off the reply path (see Usage records) |
| `-upstream-timeout` | `120s` | bound on one upstream attempt; for a stream, on each wait for the next event |
| `-write-timeout` | `60s` | bound on each write to the caller: a whole non-streamed reply, or one streamed event |
| `-max-inflight` | `256` | model calls in flight at once, in all |
| `-max-inflight-per-key` | `32` | model calls in flight at once per caller key |
| `-max-reply-bytes-inflight` | `512 MiB` (bytes) | bytes all non-streamed replies being read may hold at once; over it the caller gets 503 `overloaded` |
| `-max-reply-bytes-inflight-per-key` | a quarter of the above | one caller key's share of that budget; over it that key's callers get 503 `overloaded` while other keys are served |
| `-max-body-bytes-inflight` | `256 MiB` (bytes) | memory all request bodies in flight may hold at once, a body counted 3 times over (read, decoded, forwarded); over it the caller gets 503 `overloaded` |
| `-max-body-bytes-inflight-per-key` | a quarter of the above | one caller key's share of that budget |
| `-reserve-tokens` | `4096` | output tokens a call reserves on token and cost limits when neither its `max_tokens` nor the role's `max_context_tokens` bounds it |
| `-tls-cert`, `-tls-key` | none | serve TLS |
| `-allow-plaintext` | off | allow a non-loopback listen without TLS. Bearer tokens and prompts then cross that segment in clear: use it only behind the lab's TLS edge on a trusted segment |
| `-prompt-check` | none (built-in: enforce) | settings file of the [prompt check](llm-gateway.md#the-prompt-check-on-model-requests) on roles that leave the lab |
| `-upstream-proxy` | none | an http(s) proxy for **cloud** deployments only |
| `-conformance` | off | serve a config rendered with `"conformance_only": true` (a test rendering); loopback listen only |
| `-check` | off | load config and environment, report, exit |

SIGTERM (or Ctrl-C) stops accepting connections and drains in-flight calls for up to the upstream
timeout plus 5 s. An example hardened systemd unit is
[`orchestrator/deploy/systemd/llm-gateway.service`](../orchestrator/deploy/systemd/llm-gateway.service):
an example only, wired into no deploy and naming no host. It runs the gateway as a dynamic user
that can write only its state directory, reads the key values from a root-only environment file
before dropping privileges, keeps `/proc/<pid>/environ` from other users
(`ProtectProc=invisible`), filters system calls and unsets the proxy variables. A lab's real unit,
with its paths and listen address, is the private overlay's (ADR-0026 decision 3).

## Behaviour worth knowing

- **Run tokens**, when the config binds a key to them, are judged right after authentication and
  before anything else of the request ([llm-gateway.md](llm-gateway.md#run-tokens)).

- **Credentials are masked in every request, always.** After the body is read and before admission,
  routing or any deployment sees it, every string in it except `model` (messages of every role, tool
  results, `system`, embedding `input`, extra fields, on `/v1/chat/completions`, `/v1/messages`,
  `/v1/embeddings` and `/v1/systemone` alike) goes through one pattern list
  (`orchestrator/internal/credmask/credentials.json`): the value of a key named like `password`,
  `secret`, `api_key`, `token`, `access_key`, `private_key` or `authorization` (JSON, YAML,
  `key=value`, HTTP headers), secrets recognisable by shape (JWTs, private key blocks, AWS access key
  ids, GitHub, Slack and provider keys, bearer tokens) and the password in `scheme://user:pass@host`
  become `[redacted credential]`; keys and structure stay. One exception (`keep_matches` in the same
  file): after the sudo tag `NOPASSWD:` (this word, in upper case) a command path, `ALL` or another
  sudo tag is left as it is, so a sudo rule can be read. So that a pasted sudo or audit log
  line does not carry a rollout task's `environment:`, the assignments after Ansible's `BECOME-SUCCESS-`
  marker are masked as one value, a hex run that holds the marker is masked whole, and the value of a
  shell assignment (`NAME=value`; the name in upper case, ending in `PW`, `PWD`, `_KEY`, `_SPEC` or
  `_LOGINS`) is masked too. What that last rule leaves as it is:
  - the names `PWD` and `OLDPWD`, names in lower or mixed case, and a name after any character but
    a space, newline, `;`, a quote, `=`, `(`, a backtick or an escaped `\n`, `\r`, `\t`;
  - an empty value, one that starts with `{{` in any quoting, and the words the list keeps for every
    pattern (`keep_values`: `true`, `false`, `null`, `none`, `nil`, `undefined`, `required`,
    `optional`, `string`, `bearer`, `basic`, `digest`, `negotiate`, `token`, `password`, `secret`,
    `redacted`, `example`, `...`);
  - a value in double quotes that starts with `$`, a quote, a space, `,`, `)`, `]`, `}`, a `{name}`
    or a backslash (but `\$`, `\\` and a backslash-backtick are masked);
  - a value without quotes that starts with `$`, a quote, a backslash, a backtick, `;`, `&`, `|`,
    `<`, `>`, `(`, `)`, `[`, `]`, `{` or `}`; and past its first character, everything from a space,
    a quote, a backslash, `;`, `&`, `|`, `<`, `>`, `(` or `)` on;
  - a value over several lines, and one in plain `'…'` or `"…"` whose closing quote is missing (cut
    in the `\'` or `'"'"'` form of a logged command it is masked);
  - a value that already holds `[redacted credential]` in the text as it was sent.
  Each pattern reads the text with the earlier patterns' finds replaced and also as it was sent, so
  a value that holds another secret is masked whole; credentials that lie in one another count once.
  The Python copy gives the same text for ASCII input; beside letters outside ASCII it can hide more.
  Not covered either: the values without such a name on a `(command continued)` line, and hex split
  into several runs. There is no switch. A masked request is
  logged as `credentials masked` with the request id, the caller's alias and the **count** only, never
  a value. Replies are not masked. The Python reference is `homelabnext/credential_mask.py`, which
  reads a byte-identical copy of the list (`homelabnext/credential_patterns.json`); both test suites
  run the same vectors (`conformance/fixtures/credential_mask_vectors.json`). The count is not in the
  usage record yet (PRJ-083 step 2).
- **Keys.** Every `*_env` value is read once at start; a missing or empty one refuses the start.
  Every caller key (`keys[]`, telemetry and the admin key) must be at least 32 bytes and every
  caller key distinct. The values stay in the process environment for its lifetime; in the example
  unit `DynamicUser=yes` and `ProtectProc=invisible` keep `/proc/<pid>/environ` from other users.
  Caller keys are kept only as SHA-256 digests and compared in constant time against all of them;
  provider keys are necessarily kept as values. Revoking a key is a config change and a restart.
- **Request bodies** are capped at 8 MiB: a larger body is refused with 413 `request_too_large`
  before it is decoded, and consumes no limit.
- **Strict JSON.** The config loader refuses a key given twice at any level and any key that is
  not the exact field name (Go's decoder would keep the last duplicate and match names
  case-insensitively). A request body that gives a top-level key twice is a 400 `invalid_json`;
  one with a case variant of `model` or `stream` (`Model`, `STREAM`, a Unicode fold) is a 400
  `invalid_request`. A role with `leaves_lab: true` must have a `tlp_ceiling` of `green` or
  `clear`.
- **The config contract, both ways.** The loader refuses everything the contract's schema
  refuses (its patterns, lengths, minimums, and a `null` wherever the schema allows none), and
  adds rules the schema cannot state (deployment ids by position, sorted keys, one principal per
  environment name, fallbacks of the same kind, a cloud deployment only on a role that leaves the
  lab). It is looser in one place: it serves any `1.x` minor, still refusing any key it does not
  know. Its tests parse every example and negative of the schema in place, and every vector of
  `conformance/fixtures/gateway_config_vectors.json`, which the Python tests regenerate with the
  schema and which names each intentional difference.
- **In flight.** Model calls running at once are capped in all and per key; a call over a cap gets
  429 `concurrency_limited` (`Retry-After: 1`) right after auth, before its body is read, and
  consumes no limit and writes no usage record (refusals are logged at most once a second).
- **Evaluation order** (ADR-0038 decision 4, with R15 and R16): auth (401), in-flight caps (429
  `concurrency_limited`), body and exact `model` match (400), key scope (403 `model_not_allowed`),
  TLP (403 `tlp_refused`), on a role that leaves the lab the
  [prompt check](llm-gateway.md#the-prompt-check-on-model-requests) (403 `prompt_refused`), a reservation larger than a whole max (400
  `reservation_exceeds_limit`), key limit then role limit (429). A refused request
  consumes no limit. `model` is matched byte for byte, and a role outside the key is refused,
  never substituted.
- **TLP.** `X-HNX-TLP` is read exactly as `homelabnext.tlp.read`; no field is `red`
  (`unlabelled`), more than one field is `red`. A role that leaves the lab judges the request at the
  higher of its label and the key's sending ceiling (the admin key's is `red`). The package test
  runs every vector of this repository's `conformance/fixtures/tlp_admit_vectors.json`, read in
  place (no copy), which the Python tests regenerate from `homelabnext.model_tlp.admit`: the two
  implementations always judge the same vectors.
- **Limits** are sliding windows in memory, per key and per role (one budget across all the role's
  deployments), kept as running sums in one-second buckets: an event leaves the window `window_s`
  seconds after the start of its second. Requests count at admission, and a request is refused
  once the window's count reaches `max_requests`. Token and cost limits are **ceilings**: at
  admission a call reserves an estimate on the key's and the role's windows, its output
  (`max_completion_tokens` or `max_tokens`, the larger when both; else the role's
  `max_context_tokens`; else `-reserve-tokens`) times `n`, plus its input estimated as
  `ceil(body bytes / 4)` (an embedding call reserves its input only), and its cost at the role's
  `cost_per_1k_tokens`. `n`, `max_tokens` and `max_completion_tokens`, when given (not null),
  must be JSON integers (no fraction, no exponent), `n >= 1` and the others `>= 0`, else 400
  `invalid_request` naming the field. A call is refused (429) when a window's sum already reaches
  its max or when the reservation would take it past the max. **A reservation larger than a key's
  or a role's token or cost max by itself can never be admitted: it is a 400
  `reservation_exceeds_limit`** (naming whether the key's or the role's token or cost limit, and
  the call's own reservation), not a 429; send a smaller `max_tokens` (or `n`). After the reply the reservation is released
  and the real usage spent. An attempt whose upstream answered 2xx but whose reply the gateway
  threw away (malformed, over the 16 MiB cap, over the reply budget, a stream that broke before
  its first content) is charged its reservation estimate on the key and the attempted role, since
  the upstream may have generated it; an upstream error status (429, 5xx, 401/403) costs nothing. A fallback role reserves the same way. A restart starts every window
  again, and two gateway processes would each allow the full budget.
- **Routing.** Deployments in config order, no shuffle. A connection error, timeout, upstream 429,
  5xx or 401/403 moves to the next deployment; then the role's fallbacks in order, each checked
  again for TLP and its own limit (a refused fallback is skipped; a TLP refusal of the requested
  role never falls back). All failed: 502 `upstream_error`. `X-HNX-Attempted-Fallbacks: n` only
  on a success a fallback role served. Any other upstream 4xx is returned with its status and the
  gateway's own error envelope, never the upstream body; the envelope's message adds the upstream's
  error `type`, `code` and `param` when each is a short token of `[A-Za-z0-9_.-]` (a field name or an
  enumerated reason, never free text: `upstream rejected the request (status 400, code 400, param
  reasoning_effort)`). The envelope's `code` is `upstream_rejected`, with one exception: a 400 for
  a request that does not fit the model's context window is **`context_length_exceeded`** (same
  status and message), and the usage record's `error_code` says the same. It is told from the
  reply's `code` `context_length_exceeded`, llama.cpp's `type` `exceed_context_size_error`, or a
  known wording of the message ("maximum context length", "exceeds the available context size",
  "leaves no room to answer in the context", "prompt is too long: N tokens", "longer than the
  maximum model length"). A backend that words it otherwise stays `upstream_rejected`. The operator sees the rest: the call's usage record carries `upstream_error`
  (only on a call the upstream refused: the reply's error `type`, `code`, `param` and `message`, one
  printable line of at most 240 bytes with credentials, URLs and long opaque runs removed, or the
  reply's size when it is not JSON), and the log's `upstream rejected the request` line (and the
  `reason` of a `deployment failed` line for a 429, 5xx or 401/403) carries the same summary. A
  deployment that cannot take the request
  at all (an Anthropic translation refusal, or a URL part for a local deployment) is skipped
  without being called; when no deployment was called, that refusal (400, usually
  `unsupported_parameter`) is the answer, recorded with `deployment` null.
- **A thinking budget per caller.** A reasoning model may think until the engine's own output limit
  and answer nothing. A key may carry `thinking_budget_tokens` (a positive whole number, below the
  `max_context_tokens` of each role it applies to, where declared; the config states no output
  limit), and a local OpenAI deployment `thinking_budget: true` to say its engine reads the field
  (in the spec: `keys[].thinking_budget_tokens`, `backends.<svc>.thinking_budget`). On a chat call
  where both hold, the request is sent with `thinking_budget_tokens`: the key's number, or the
  caller's own when smaller (`0` included). `reasoning_budget_tokens`, which llama-server prefers,
  is read the same way and not forwarded. Anything else is as sent, and a cloud deployment never
  gets the field. llama-server ends the reasoning at the budget and writes the answer; it needs a
  chat template with thinking tags, and its reply does not say that the budget ended it. Set the
  number above the caller's longest good answer (reasoning and text), so that it cuts only runaways.
  The request's number also wins over llama-server's `--reasoning-budget`: do not mark a backend that
  is started with a lower one, or a budgeted key raises it.
  The admin key has none. A gateway older than this field refuses a config that carries it: upgrade
  the image first.
- **Checking which model answered.** A llama-server writes its own `--alias` into the `model` field
  of every reply, whatever model the request names (seen with b12033). So a server started another
  way (for one, with other LoRA adapters) can be told apart by its name. An engine that repeats the
  request's name instead always passes: before you rely on the check, ask the engine once, directly,
  for a made-up model, and see that the reply does not name it. A local OpenAI deployment of a chat
  role may carry `check_reply_model: true` (in the spec: `backends.<svc>.check_reply_model`). It is
  off by default. When on, every reply and every stream chunk must name exactly the deployment's `model`.
  Another name, or none, is a failed attempt: the next deployment or fallback role is tried. The
  refused attempt is charged like any other reply the gateway throws away, and the deployment does
  not rest. In a stream that already reached the caller, it ends with `upstream_stream_broken`. When
  only this check failed the attempts, the caller gets 502 `upstream_wrong_model`, which names the
  requested role. The log line `reply names another model` is the one place that shows both names.
  An agent run that ends on it is a failed turn, not an absent backend (waiting does not cure a wrong
  setting), and the runner writes the code into the run's error text. A gateway
  older than this field refuses a config that carries it: upgrade the image first.
- **A request that may not fit is sent elsewhere first.** Deployments of one role may serve different context
  windows. A deployment that declares its own (`max_context_tokens`; the spec's
  `backends.<svc>.context_tokens`) is passed over when the request needs more: the input estimated as
  `ceil(body bytes / 3)` (more tokens than the usage estimate counts, on purpose) plus the request's
  `max_completion_tokens` or `max_tokens`. When no deployment of the role is large enough, the ones
  with the largest window are still tried, so the caller gets the upstream's own refusal. A
  deployment that declares nothing is never passed over. Embedding requests are never judged: a
  window bounds each input, not the batch. A role's deployments are tried in this order, before any
  fallback role: (1) those the request fits that are not resting; (2) those it fits that are resting
  (below); (3) passed-over ones it fits at 4 bytes a token, the resting ones after the others;
  (4) the other passed-over ones, largest window first, only while nothing of the role was sent the
  request. A deployment that is both resting and passed over counts as passed over.
- **Decision roles (`kind: decision`).** A decision model (llama.cpp serving a decision model, the
  lab's fast classifier) refuses `/v1/chat/completions` (501) and answers
  `POST /v1/systemone {"model", "state", "questions": {"<id>": {"type": "noul", "instructions": "..."}}}`
  with `{"answers": {"<id>": {"type": "noul", "noul": p}}, "usage": {"input_tokens", "output_tokens"}}`.
  The gateway routes it like chat: the caller key and its role scope, the same TLP admission
  (`X-HNX-TLP`; a decision role whose chain leaves the lab takes only what a chat role that leaves the lab
  takes, a local-only role never leaves), the key and role limits (a call reserves its input only, there is no
  generated text), fallbacks (decision roles only), `X-HNX-Tag`. `model` is the role alias and is replaced by the
  backend's model id; the body is otherwise forwarded as given and the reply is returned unchanged (it names no
  model). Usage is the reply's `usage.input_tokens` and `output_tokens` (estimated from the request when it
  reports none); the usage record's `call_type` is `decision`. `questions` must be an object (else 400
  `invalid_request`). A decision role refuses chat and embeddings, and a chat or embedding role refuses
  `/v1/systemone`, with a 400 `wrong_model_kind`. A decision role cannot be served by an Anthropic
  deployment.
- **URL parts never reach a local backend.** A request body with a key named `url` or `*_url` at
  any depth (a part's `image_url.url`, an `input_file`'s `file_url`, a top-level `messages`
  object, an extra top-level field alike; `data:` URLs included), or with a part of type
  `image_url`, `audio_url` or `video_url` anywhere, chat, embeddings or decision, is not sent to a local
  OpenAI-compatible deployment, which would fetch it from inside the lab. No role can opt in yet (there is no field
  for it); cloud deployments are not affected. One exemption: the JSON Schema of a tool
  (`tools[].function.parameters`, `tools[].parameters`, `functions[].parameters`) may name a
  parameter `url` or `*_url` (a name the model fills in, nothing is fetched); any URL key outside
  the schema's name maps, and any URL inside a value keyword (`default`, `enum`, `const`,
  `examples`), is still refused.
- **Writes to the caller** each have a deadline (`-write-timeout`): a non-streamed reply's whole
  body, or one streamed event. A caller that stops reading has its reply ended. A non-streamed
  upstream reply is capped at 16 MiB (over it is a failed attempt), read into a buffer sized from
  its `Content-Length` that never grows past the cap, and held once: its top-level `model` is
  rewritten in place, not by decoding and re-encoding it. All replies being read share a budget
  (`-max-reply-bytes-inflight`), and each caller key may hold at most its share of it
  (`-max-reply-bytes-inflight-per-key`), so one key's stuck callers cannot starve the others. A
  reply that would take its key over its share, or the budget over its max, is answered 503
  `overloaded` (`Retry-After: 1`) and counted (`replies_overloaded` on `/healthz`).
- **Replies.** `model` is always the requested role alias, in JSON replies and every stream chunk.
  Upstream headers are not forwarded.
- **Upstream requests** are the caller's body decoded and re-encoded with `model` replaced by the
  backend id (and, for an OpenAI stream, `stream_options.include_usage: true`, whose extra chunk is
  dropped unless the caller asked for it). Only the gateway's own headers are sent.
- **No proxy from the environment, no redirects.** The upstream client never reads
  `HTTP(S)_PROXY`: local backends must never route through an egress proxy, and an inherited proxy
  variable would silently send prompts somewhere unconfigured. `-upstream-proxy` is the only way to
  set one, and it applies to cloud deployments only. Redirects are never followed (a 3xx is an
  eligible failure): following one would carry the provider key (`x-api-key` is not stripped by Go
  on a cross-host redirect) to wherever `Location` points.
- **Streaming failover** happens only before any part of an answer reaches the caller. The gateway
  holds a stream back, headers included, until its first content: for OpenAI, a delta with anything
  but the role (text, `tool_calls`, `reasoning_content`, `refusal` and the like); for Anthropic, the
  first text or the `stop_reason`. A stream that ends, breaks, times out or carries an error (an
  `error` field that is not null, an `error` event, `finish_reason: "error"`) before that is a failed
  attempt and the next deployment is tried, as is a stream request answered with a non-SSE 2xx.
  The hold of an OpenAI stream ends after 60 s of content-less chunks (or 1 MiB of them): they are
  then passed on, so that a caller watching for silence sees them, and a later failure is one after
  content. A caller
  that hangs up while a stream is held is charged the usage so far (reported, else estimated).
- **An empty answer stays possible.** A stream that ends in order with no content is the answer when
  it has a `finish_reason` and either a usage report (the gateway asks every OpenAI deployment for
  one) or a reason that explains the emptiness (`length`, as with `max_tokens` 0 or 1, or
  `content_filter`). Without both it is a failed attempt. A tool-call-only or reasoning-only reply
  is content.
- **After content was sent** the reply is never spliced onto another deployment's answer. If the
  stream then fails (an error, a broken or unreadable stream, an end with no `finish_reason` and no
  `[DONE]`), the caller gets an error event (`upstream_stream_broken`, on `/v1/messages` an `error`
  event) and no `[DONE]`. The usage record has `status` 502, `error_code` `upstream_stream_broken`
  and the reason in `upstream_error`, although the caller's HTTP status was already 200.
- **A deployment that gives an empty stream (failed before content) rests for 2 minutes**: it is
  tried only after the role's other deployments that the request fits (still before any fallback role), so the next
  requests do not pay for the same failed try, and it is still asked when nothing else answers, unless the request is far too large for it (the
  order above).
  The rest ends by time; the first empty stream after it rests it again.
  `hnx_gateway_upstream_empty_streams_total`, `hnx_gateway_upstream_broken_streams_total` and
  `hnx_gateway_deployment_resting` (all by role and deployment) show it, and the log has
  `deployment resting`. When every deployment fails this way the answer is the usual 502, and its
  record names the last such reason in `upstream_error`. A stream that fails after content does not
  rest its deployment. Decision, embedding and non-streamed calls are never judged empty: a
  classifier's reply with 0 output tokens is a normal answer.
- A reply or stream with no usage is counted as
  an estimate: input `ceil(request body bytes / 4)`, output `ceil(content bytes / 4)`,
  `usage_estimated: true`.
- **Anthropic translation.** System and developer messages become `system` (joined by a blank
  line); consecutive turns of one role are merged; `max_tokens` is the request's (or
  `max_completion_tokens`), else 1024; `temperature`, `top_p`, `stop` and `stream` carry over.
  Headers `x-api-key` and `anthropic-version: 2023-06-01`. Every upstream request carries
  `User-Agent: hnx-gateway`, `Content-Type`, `Accept` and the deployment's own auth, nothing else. Replies map `stop_reason` to
  `finish_reason` (`max_tokens`: `length`, `tool_use`: `tool_calls`, `refusal`: `content_filter`,
  else `stop`) and usage to `prompt_tokens` (input plus cache tokens) and `completion_tokens`.
  Streams are translated to OpenAI `chat.completion.chunk` events ending in `[DONE]`.
- **Usage records** (ADR-0038 decision 6): one line per admission decision past auth and model parsing, served or
  refused, with the turn-record field names (`turn_id`, `gateway_tag` from `X-HNX-Tag`,
  `model_role`, `served_role`, `deployment`, token counts, `cache_read_tokens`/`cache_hit` null
  when upstream reports none, `cost_usd` (null when the call did not succeed), `ttft_ms`,
  `duration_ms`, `fallbacks`, `masked_credentials` (how many credential values were masked in one call's body, never a value; on a record with `count` above 1 it is the number for each refusal, and on an `aggregated_overflow` record it is the first refusal's), the TLP verdict, `count` and `aggregated_overflow`; and, on a call the upstream
  refused or whose stream failed, `upstream_error`, above; and, on a chat call that stopped at its output limit (`finish_reason` `length`), `length_stop`: `empty` when the caller got no answer text and no tool call, so the whole limit went into reasoning, else `partial`; and, on a call sent with a thinking budget, `thinking_budget_tokens`, the number sent: it does not say that the reasoning reached it; and, when `check_reply_model` refused a reply, `wrong_model_deployment`, that deployment's id (the last one, when several were), also when another one then served the call). Names, numbers and fixed words only, never prompt or reply text. The admin and telemetry keys are recorded as `@admin` and `@telemetry`.
  - `count` is 1, except on a refusal at admission (scope, TLP, limits): identical refusals, those
    that agree on every field but `ts`, `turn_id`, `duration_ms` and `count` (so the key, tag,
    roles, status, error code and the whole TLP verdict), are merged into at most one record per
    second (a `/v1/usage` read writes the pending ones early), and `count` says how many refusals
    the record stands for (R17). A key holds at most 16 distinct refusal records at once; a
    further distinct refusal of that key (another tag, role, label ...) is counted into one
    catch-all record per (key, `error_code`) with `gateway_tag` null and
    **`aggregated_overflow: true`**: its `count` is per key and error code only, and its other
    fields are those of the first refusal folded into it. `aggregated_overflow` is `false` on
    every other record.
  - The reply never waits on the log: the response is flushed first, and records go through a
    bounded queue (4096 for served calls; refusal records have their own, 1024, so a refusal
    flood can never crowd out a served call's record) to one writer that fsyncs once per group of
    up to 256 records. When a queue is full the record is dropped; when the file cannot be written the group is lost.
    Either way **serving continues**: drops are counted and logged as an error (`usage records
    dropped`, with the count) at most once a second, and a write failure is logged with its
    error. A crash can lose the records still queued.
  - `/v1/usage` takes whole unix seconds (`end` inclusive), waits (up to 5 s) for queued records,
    and returns the **earliest** 10000 matching records by `ts`, in `ts` order, with
    `"truncated": true` when more matched. Page by time: ask again from the last record's second,
    and de-duplicate by `turn_id` where pages meet. A malformed or over-1-MiB line is skipped and
    logged, never an error; `usage_lines_skipped` on `/healthz` counts them all (once per read).
    The reply's `lines_skipped` counts those that may belong to its range: records are written as
    their calls end, so a bad line is left out when the next good record's call ended more than a
    minute before the range began; one with nothing after it counts for every range.
  - **The watermark** (`usage_written_through` on `/healthz`, RFC 3339): every call whose reply was
    complete before that time has its record readable on `/v1/usage`, so before it the absence of a
    record means something (the agent runner's corroboration and `progress` liveness,
    [ADR-0051](adr/0051-agent-sessions-run-behind-a-public-runner-contract.md) decisions 6 and 10).
    It is the present, unless a record is owed: a reply being completed and not yet queued, a
    queued record the writer has not written, or a held refusal (at most about 1 second). A call
    still being answered owes nothing, so a long reply does not hold it back. Two things do: a
    stream whose end has been sent while the upstream has not closed it, and a caller that reads
    its reply slowly (bounded by the upstream timeout and the write deadline). It is this
    process's clock and records: a clock set back moves it back, and records a crash lost from the
    queue are not counted. Without a usage log there is no field.

## The Anthropic Messages caller route (`/v1/messages`)

[ADR-0058](adr/0058-the-gateway-answers-the-anthropic-messages-protocol-to-callers.md) (accepted). A
tool that speaks only Anthropic's protocol (an Anthropic SDK, RAPTOR's Anthropic provider, Claude Code)
is answered by the lab's roles. The route is a translation at both ends of the chat path
(`orchestrator/internal/gateway/messages.go`), not a second path: the same in-flight caps, body and
reply budgets, key scope, TLP admission, token and cost limits, deployments, fallbacks, `X-HNX-Tag` and
usage record apply, and the usage record is a `chat` call under the caller's key.

- **Keys.** The same per-caller keys, as `x-api-key` or `Authorization: Bearer` (a request with an
  `Authorization` header is judged on it alone). The OpenAI routes still read only the bearer.
- **Request.** `model` is a role alias (unknown: 404 `not_found_error`; not a chat role: 400),
  `max_tokens` is required, `system` is a string or text blocks, message content is a string or blocks of
  type `text`, `tool_use` and `tool_result` (earlier `thinking` blocks are dropped), plus `temperature`,
  `top_p`, `stop_sequences`, `stream`, `tools` (custom tools) and `tool_choice`. Images, documents,
  server-side tools and other block types are refused with 400 `unsupported_parameter`. `metadata`,
  `top_k`, `thinking`, `cache_control` and `service_tier` are ignored. A tool's `input_schema` is exempt
  from the URL-part scan as a chat tool's `parameters` are.
  A message of role `system` in the middle of the conversation (some clients send one for a model
  they do not know) is passed on as a `system` message at the same place, text blocks only. The
  backend's chat template must allow that; one that takes a system message only at the start answers
  4xx, and such a client has to be told not to send it. On an `anthropic` deployment its text joins
  the top-level `system`.
- **Reply.** A `message` with `content` blocks (`text`, `tool_use`), `stop_reason` (`stop` is
  `end_turn`, `length` `max_tokens`, `tool_calls` `tool_use`, `content_filter` `refusal`) and `usage`
  (`input_tokens`, `output_tokens`, `cache_read_input_tokens` when reported; estimated from the request's
  size when the backend reports none). Streamed: `message_start`, `content_block_start`,
  `content_block_delta` (`text_delta`, `input_json_delta`), `content_block_stop`, `message_delta`,
  `message_stop`; a stream that breaks after it began ends with an `error` event. The reply's `model` is
  the alias asked for.
- **Errors** are `{"type": "error", "error": {"type", "message", "code"}, "request_id"}`: the type comes
  from the status (`invalid_request_error`, `authentication_error`, `permission_error`,
  `not_found_error`, `request_too_large`, `rate_limit_error`, `overloaded_error`, `api_error`), `code`
  is the gateway's own code (`tlp_refused`, `model_not_allowed`, ...), and `Retry-After` is kept.
- **TLP and failover are the chat route's.** A request above a role's ceiling, or unlabelled to a role
  that leaves the lab, is a 403 `tlp_refused` before any backend is called, and a fallback TLP does not
  admit is skipped: a request labelled amber or red never reaches a cloud deployment (tests
  `TestMessagesTLPNeverFailsOverToTheCloud`, conformance check `messages-tlp-refused-as-chat`). A request
  with tools is not sent to an Anthropic deployment (see below).
- **Pointing a caller at it.** the tool's Anthropic base-URL setting is the gateway's address and port (no `/v1`);
  its API-key setting (for Claude Code, its auth-token setting, which sends a bearer) is the
  principal's own gateway key; the model is a role alias the key may call. Send `X-HNX-TLP` and
  `X-HNX-Tag` where the tool allows (Claude Code: its custom-headers setting).
- **Not carried.** `count_tokens` (501), images and documents, extended thinking, prompt caching, and
  server-side tools.

## What it does not do

- No other provider protocols (Gemini, Bedrock, ...): the renderer refuses them for this target.
- No tool calls, images, `n > 1` or `response_format` through an Anthropic deployment (refused with
  400 `unsupported_parameter`, never silently dropped; on `/v1/messages` that deployment is skipped,
  so a request with tools falls to the next deployment or ends in a 502). OpenAI-compatible deployments pass the body
  through, so they support whatever the backend does.
- No `/v1/completions`, no admin API, no key provisioning: keys are config.
- No scheduling, queuing or session admission (that is the serving engine's and the controller's).
- A role's `max_context_tokens` is carried but not enforced; the backend enforces its own context.
  (A deployment's own only orders the deployments: see above.)
- No usage-file rotation in v1; rotate by stopping the gateway.
- No shared state between processes: run one gateway.

## Conformance in CI

CI's `gateway-conformance` job (`.github/workflows/ci.yml`, ADR-0038 decision 7 as ADR-0026
amends it) runs the `inference` suite against this binary on every pull request and in the merge
queue (and on a push to `main` the queue did not run green), and `go-ok` (the Go modules' one stable check) passes only when it passed. Its steps are
[`tools/gateway_conformance.sh`](../tools/gateway_conformance.sh):

1. build `orchestrator/cmd/gateway` with the Go version `orchestrator/go.mod` names
   (`GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`, `GOWORK=off`, as the `go` job);
2. `deps`: a venv on Python 3.12 with pip from `constraints/bootstrap.txt` (`--require-hashes`),
   the `core` extra under the hashed `constraints/ci.txt`, then this checkout (editable,
   `--no-deps --no-build-isolation`), then a check that every installed distribution is named, and
   so hash-pinned, by the two constraint files (pip hashes only what the constraints list, so a new
   transitive dependency would otherwise install unhashed);
3. `run`, in a network namespace with only loopback and as the runner user under
   `setpriv --no-new-privs` (as the `go` job runs the tests): refuse to start when anything
   already listens on either port; render `compose/lab-in-a-box/config/llm-gateway-conformance/gateway.yml` with
   `hnx gen gateway render --conformance --conformance-host <loopback>` into a scratch directory;
   give every `*_env` name in the rendered `gateway.json` a fresh random value (64 bytes, distinct,
   never printed); start the fake inference server (`conformance/fakes/openai_server.py`) on
   loopback port 8000 serving `conformance-chat`, `conformance-spare`, `example-embed-8d` and
   `example-cloud-chat` (the refused `spare` fallback's model is served on purpose, so a gateway
   that wrongly calls it is caught by the fallback check), and the gateway with `-conformance` on
   loopback port 4100; wait for `/healthz`; run `hnx conform run inference --target
   compose/lab-in-a-box/targets/inference-own-gateway.yml --strict -v` (features `streaming`,
   `embeddings`, `gateway`, `tlp-ceiling`, `tlp-admit`, `turn-records`, `anthropic-messages`,
   `anthropic-tools`: the fake backend calls a tool when a request carries one).

The job fails on a non-zero exit and on any check that did not pass, skipped and untested ones
included. Because the suite, the renderer, the spec and the fake are Python, a change on the Python
side that breaks them also turns this job, and with it `go-ok`, red: a red `go-ok` is not always a
Go change. It always stops both processes, and on a failure prints the gateway's
and the fake's logs (neither logs a key value). There is no cross-repository pin any more: the
suite, the spec, the renderer and the binary are one commit.

Run it on a workstation the same way, from the repository root:

```sh
(cd orchestrator && go build -o ../build/bin/llm-gateway ./cmd/gateway)
HNX_VENV=build/gateway-venv HNX_PYTHON=python3.12 tools/gateway_conformance.sh deps
HNX_VENV=build/gateway-venv GATEWAY_BIN=build/bin/llm-gateway WORK_DIR="$(mktemp -d)" \
  tools/gateway_conformance.sh run
```

The spec's ports and the fake's models are fixed in the script: a change to either in the spec
needs the matching change there. A new `*_env` name in the spec needs none.

## Cutover note: the callers' headers

LiteLLM reads a request's tag from `x-litellm-tags`; this gateway reads `X-HNX-Tag` (one field)
and the TLP label from `X-HNX-TLP` (no field reads as red). A caller written for LiteLLM must send
both to this gateway. The orchestration controller and the agent runtime send the tag
(`X-HNX-Tag`); the agent runtime does not send `X-HNX-TLP` yet. A call without that field is judged
red and refused on any role whose ceiling is below red.
