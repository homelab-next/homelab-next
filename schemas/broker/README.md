# schemas/broker

Contracts for a command broker: an allowlist of actions executed by reviewed handlers, with
approvals bound to the exact request. Reference evaluator: `homelabnext.broker`.

| Schema | What it is |
|---|---|
| `manifest` | the allowlist. `default` is the constant `deny`; `grants` say which profile may call which actions up to which tier; `approvers` (1.1) say whose approvals count |
| `handler` | one handler implementation: action, path, content digest, tier, timeout; execute and privileged handlers require approval |
| `request` | a call for one action; `digest` is the sha256 of `{action, actor, target, params}`, and of `tlp` too when the request carries one (1.1 adds `tlp`, optional: the label of the data the params came from, set by the reader-to-actor handoff; 1.2 adds `trace`, optional: the run's traceparent, not part of the digest) |
| `decision` | `allow`, `deny` or `needs-approval` with a closed `reason` vocabulary (1.1 adds the approver, time and replay reasons; 1.2 adds `not-request-owner` with the optional `operation` and `caller`, for a read or cancel of someone else's request); shadow mode records but does not enforce |
| `approval` | an approver identity and the `request_digest` it approved; a changed request no longer matches. Single use: the broker consumes `approval_id` |
| `audit` | one record per outcome of the broker service (`homelabnext.broker.service`): operation, outcome (`ok`, `denied`, `invalid`, `error`, `shadow`), machine reason (empty only for `ok`), request id and digest, arguments with secret ones redacted |
| `risk_policy` | draft (ADR-0054): the risk gate's weights, thresholds, floors, overrides, hard-deny list, rate limit, emergency-switch exemptions and mode. Read by `homelabnext.broker.risk`; a broker configured with `risk_policy` applies it. Worked example: `examples/broker/risk/` |
| `auto_decide` | draft (the auto-decide plan, rung 2): the policy of the vault auto-decide evaluator: mode (`off`, `shadow`, `enforce`), classes, rules (first match wins; `shadow_only` can never act), what is never decided automatically, the verdict's own conditions. It can only add to the code's hard never-automatic list, and it has no caps. Read by `homelabnext.autodecide`; worked example: `examples/vault-auto-decide/` |

Manifest 1.2 adds `lanes` (write lanes for the built-in lane handler), an action's `lane` and
`handler_docs`; handler 1.1 adds `argv`, `secrets` (names resolved at run time) and
`max_output_bytes`; handler 1.2 adds `result_schema` (a JSON Schema object for the handler's
`output` decoded as JSON: the Code Mode generator types results from it, the broker does not
enforce it); handler 1.3 adds `target` (`required` or `optional`: whether a request for the action
names the `svc:` target it is about; the Code Mode generator gives the method a `target` parameter
from it, and the broker refuses a request without one for an action that requires it, `target-required`). A handler 1.2 (or 1.3) document cannot be loaded by a
broker older than its version (the schema refuses the unknown field). Manifest 1.3 adds the socket transport's identities: `callers` (a peer, by
`uid` or `user`, and the one profile it acts as), `approval_relays` (a peer that files approvals
for the humans of one `issuer`) and `dev_identity` (whether the CLI's asserted `--as` is accepted;
absent means false). Audit 1.1 adds the operation `connect` (a transport refusal) and `via` (the
socket peer, `uid:<n>`); audit 1.2 adds the outcome `started` (the record an action writes before
it executes, with an empty reason). Manifest 1.4 adds `refusal_limit` (`max` refused requests per
`window_s` per transport peer before the socket answers it `rate-limited`; default 60 per 60 s).
Manifest 1.5 adds `quotas` (`pending_per_actor`, default 20, and `notify_window_s`, default
300 s: one approval page per actor and window) and a lane's `max_files` and `max_total_bytes`
(default 4096 files and 64 MiB per lane directory).
Manifest 1.6 adds a shared lane's per-actor share (`max_files_per_actor`, `max_bytes_per_actor`;
default an eighth of the lane's quotas) and a lane's `max_writes_per_hour` (default 120 on a shared
lane, none on a per-actor lane; refused `lane-rate-exceeded`); an actor's approval
requests page only while it has no open page, `notify_window_s` apart at least, and `max_files` may be
`null`: no file cap, for an append-only lane bounded by its bytes and its write rate.
Manifest 1.7 adds `codemode` (ADR-0031, Code Mode capability tokens): the caps on a token
(`max_calls`, default 50; `ttl_margin_s` past its run's wall budget, default 10 s; `default_wall_s`
of a request naming none, default 60 s; `max_live_tokens_per_actor`, default 4; `retention_days` an
ended execution's tokens are kept, default 7) and two transport
roles, `runners` (a peer and the `svc:` id it issues tokens as) and `sandboxes` (a peer that may
only present a token, optionally one `sandbox_id`); a peer is listed once across all four roles.
Manifest 1.8 adds `operators` (`[{uid | user}]`, empty by default): the peers that may ask a host
operator's read-only `agents` (the agent keys the broker serves, for the deploy's census); no peer
is an operator unless listed, root included, and a peer is listed once across all five roles.
Audit 1.4 adds the operation `agents`.
Audit 1.6 adds `risk`, the risk gate's judgement, on the records of a call, submit or run by a broker
whose gate is on.
Manifest 1.10 adds an action's optional `risk` (ADR-0054): `reversibility`, `blast_radius`,
`sensitivity` and `reach`, each 0 to 3 and all four required, plus `relaxable` and `class`
(`notify` or `case_open`). A 1.9 manifest stays valid. A manifest that has a `risk` block cannot
be loaded by a broker older than 1.10. A broker acts on it only with its risk gate on; see `docs/broker.md`, "Risk
attributes in the manifest".
Manifest 1.11 adds `quotas.pending_overrides` (`{profile:<id>: <n>}`): a profile's own limit on
pending requests in place of `pending_per_actor`. A 1.10 manifest stays valid; a manifest that
has it cannot be loaded by a broker older than 1.11.
Manifest 1.12 adds a caller's optional `approvals_view` (boolean, default false): when true, that
caller may ask the read-only `approvals-waiting` (the requests waiting for an approver: action,
actor, target, created, approved, approval_state; never params, digest or notes). A 1.11 manifest
stays valid; a manifest that has it cannot be loaded by a broker older than 1.12.
Audit 1.7 adds the operation `approvals-waiting`.
Manifest 1.16 adds approvers of `kind: policy` (ADR-0069) with `actions` (only `vault.gate`) and
`policy_digest` and `only` (the requests it is for); approval 1.2 their `policy` object, decision 1.3 their reasons and
`events/decision.returned` 1.4 `tier_used: policy`. A 1.15 manifest stays valid unless it names an
approver of the issuer `policy`, which the broker now refuses.
Audit 1.9 adds the relay operations on records (`records-pending`, `records-decide`, `hold-place`,
`hold-release`, `recall-raise`, `recall-resolve`; `docs/broker.md`, "Records").
Audit 1.8 adds the operations `fleet-stop` and `fleet-start` (the fleet stop, `docs/broker.md`).
Audit 1.8 also adds `trace_id`, `span_id`, `parent_span_id`, `trace_verified`, `run_id` and
`budget` (the run budget a refusal found spent).
Manifest 1.13 adds `run_token_keys` (`{kid: SECRET_NAME}`, one or two) and
`run_binding_required_from` (a date; ADR-0047, `docs/broker.md`, "Runs, traces and budgets"). A
1.12 manifest stays valid; a manifest that has either cannot be loaded by a broker older than 1.13.
Manifest 1.13 also adds `honeytokens` (`{digests_file, digest_key, canary_zone}`), and audit 1.8
`trip` and `trip_tokens` (`docs/broker.md`, "Honeytokens").
Audit 1.3 adds the operations `token-issue`, `token-pause` and `token-spend` and `token_id` and
`execution_id`,
carried by every record of a call made with a token (`docs/broker.md`, "Code Mode capability
tokens").
Reference service and walkthrough: `docs/broker.md`, ADR-0017.

Table-driven fixtures: `tests/broker/fixtures/decision_table.yml` (manifest x tier x handler x
approval -> decision), including every default-deny case and the digest-mismatch negatives, and `access_cases` for
request ownership (only the actor may read or cancel its request).
