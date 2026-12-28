---
summary: The decision cascade (floor to a human), its model roles, the ai_answer record of who answered, the grounding check of an answer and the grounded tier.
summary_of: outline:sha256:7154a7b4310100c7
---
# Decisions and models

How the decision cascade (`homelabnext.decide`) and the model roles it calls
(`homelabnext.registry.models`, `homelabnext.golden`) keep their guarantees. Every rule below has
a test; the gates run in `make check` and CI.

## The cascade

Tiers run in spec order (floor, small, large, llm) and a human is always the last stop. A tier
answers only at or above its threshold; a fault, a timeout, an abstention or an invalid answer
escalates. Impact can be raised, never lowered. Rules: `homelabnext/decide/cascade.py`.

One vocabulary, defined on the spec (`homelabnext/decide/spec.py`): `DecisionSpec.answer_labels`
are the labels a tier may answer with - the decision table's targets (plus `escalate`, which is
never an answer), or `raise`/`hold` in a safety spec - and any other label is invalid and
escalates. `DecisionSpec.verdicts` are the verdicts the cascade can return: an answer label other
than `escalate`, or `human`. `ModelTier` and a workflow's decide fixtures use the same two.

| Guarantee | Mechanism | Checklist |
|---|---|---|
| Model output is validated | `ModelTier` checks every reply against `output_schema(labels)` (JSON Schema 2020-12); an invalid reply is retried once with the problems fed back, a second one is `invalid` and escalates | A-04 |
| Noise gates de-escalate only with corroboration | a spec's `noise_gate` names `deescalate` labels and `corroborators`; such an answer stands only when a corroborator (a deterministic check the caller supplies) returns evidence, and the decision carries `corroboration: <name>:<evidence>`; otherwise `uncorroborated`, escalate | K-08 |
| Classifiers never delete data | `decide.annotate.annotate(records, cascade)` returns every record, in order, unchanged, plus `decide_*` annotation columns; a column clash is refused before anything runs; an unclassifiable record is kept and marked `human` | K-13 |
| Required safety specs are live | `homelabnext/decide/safety_specs/`: `sensitive-content`, `hostile-content`, `purpose-consistency`, `disclosure-risk`, each `safety: true` with a keyword list and a case set; `hnx decide safety` runs them against deterministic fakes | K-15 |

The safety-spec fakes (`fake_tiers` in each case file) prove the specs and the cascade's raise-only
rules, not that a real model classifies well: the keyword floor is real, the model tiers are not.

## Asking a registered question

`hnx decide ask QUESTION --input FILE --base-url URL --metrics FILE.prom` asks one question of the
[registry](adr/0055-clef-decision-questions-and-distillation.md) now and prints one JSON answer
(library: `homelabnext.decide.ask.ask_question`). The input file is the request's `state`: text,
or a JSON object when the question's `input.state` is `object`. The key is read from
`HNX_DECIDE_KEY` or `--key-file`.

The fast role (`model_role`) answers first. An answer under `min_confidence`, an error, a timeout,
a label outside `--usable`, or an unusable answer asks `fallback_role` the same question with the
same definitions. An answer is unusable when the reply does not itself state a confidence from 0
to 1, or, from the fallback role, is more than one flat JSON object (a code fence around it is
fine). `questions eval` is not this strict.
`skipped_fast` and `misses` say why the fast role did not give the answer. The judged text is
sent only as input, and only an exact label of the question is an answer.

| `result` | Exit | Meaning |
|---|---|---|
| `answered` | 0 | `label`, `confidence` and the `tier` (`fast` or `fallback`) that gave it |
| `person` | 10 | a fail-closed question has no confident answer: a person decides; no label |
| `let_through` | 11 | a fail-open question has no confident answer: the caller goes on unjudged; no label |
| (no JSON) | 2 | could not ask: bad input, question, settings or key, or any other fault; one line says which |

| Flag | Effect |
|---|---|
| `--metrics FILE` | required: where the counts go |
| `--usable LABEL` | repeatable: the labels the caller can act on (default: all) |
| `--report FILE` | an eval report that must have passed for the fast role to be asked |
| `--fallback-timeout-ms N` | the fallback role's time; more than 0 |
| `--key-env`, `--key-file`, `--allow-plaintext`, `--dir` | the key, plain http, another registry |

The fast role is used only for a `clef` question of status `live` whose `measured` result is
within `pass_bar`. `--report FILE` (the output of `questions eval`) bars it too unless the report
passed for this version. Every other question is asked of `fallback_role` alone.

The fast call has the question's `pass_bar.latency_p95_ms` in all, the fallback call 60000 ms,
or the question's `fallback_timeout_ms`, or `--fallback-timeout-ms`. It is the time of the whole
call, not of one read; an inline caller can wait for both added together. A call past its time is
left behind and its answer dropped.

The counts go to `--metrics` for the node exporter's textfile collector, with the totals in
`FILE.prom.state.json` beside it: `hnx_decide_asks_total{question,result}` (`fast`, `fallback`,
`fallback_only`, `person`, `let_through`) and
`hnx_decide_fallthrough_total{question,tier,reason}` (`low-confidence`, `error`, `timeout`,
`unusable-label`, `unusable-answer`). They hold no input text. The rules `DecideGateFailedOpen`,
`DecideGateMostlyFallback` and `DecideGateNobodyAnswers` of module `prometheus` alert on them. If
they cannot be written, the answer says `counted: false`.

Who may count: every user that asks must be able to write the folder of `--metrics`. For several
users, give the folder a shared group with write access; the lock and the totals are then `0660`
of that group. The `.prom` file is `0644` for the exporter. A totals file that is not totals
starts again from 0; one that may not be read is left alone.

## The audit of live answers

A share of the fast role's answers is asked again of the fallback role
([ADR-0055](adr/0055-clef-decision-questions-and-distillation.md) decision 4d). The share is the
question file's `sample_audit_pct` (default 10; 0 is refused for `live` and `live-unvalidated`).
Which items are chosen depends only on the question's id and the item's id (`--item-id`; without
it, a hash of the input). Only answers that the fast role gave are sampled, so a question that is
not `live` has none.

1. Make the sample directory yourself: `install -d -m 700 DIR`, owned by the user that asks. It
   holds judged inputs, which can be private.
2. `hnx decide ask ... --samples DIR [--item-id ID]` writes a chosen answer down and does nothing
   else: the answer and the calls are the same. A directory that is missing, full, open to
   others or not writable is one line on stderr and a count.
3. `hnx decide audit run --samples DIR --base-url URL --report FILE [--limit 20]` asks the fallback
   role about waiting samples. It agrees: a count, and the input is deleted. It disagrees: the item
   waits for a person. The call fails, or the reply is not only an answer with its confidence: the
   sample keeps waiting. Exit 100 if a call failed.
4. `hnx decide audit queue --samples DIR` lists what waits and how old the oldest is.
   `audit queue show ID` prints one item with control characters escaped; the two models' answers
   are shown only with `--answers`, so that they do not steer the label.
5. `hnx decide audit queue label ID LABEL --by NAME --samples DIR` records your label, with your
   name, as a gold [candidate](decide/gold-sets.md#candidates-from-the-audit). Nothing else makes
   one. A candidate already there is overwritten only with `--replace`, which says what it replaces.
6. `hnx decide audit queue drop ID --samples DIR` discards an entry without a label (an unclear
   input, or a question that is gone). `show` and `label` say when an entry was judged under an
   older version or wording.

An item that was agreed on, labelled or dropped is not sampled again for the same version and
wording. Only its hash is kept, the latest 10000.

`run` and `queue label --report FILE` add one record per question to the report: `sampled`,
`asked`, `agreed`, `disagreed`, `checked`, `dropped`, `errors`, and no text.
`hnx decide audit agreement --gate QUESTION --report FILE` reads it. The `.prom` file of `ask` also
counts `hnx_decide_audit_samples_total{question,result}` (`sampled`, `not_written`). Nothing alerts
on `not_written` yet.

The directory's own mode and owner are checked; the folders above it are yours to protect. A
`counts.json` or `settled.json` that cannot be read is renamed, said once, and started again.

The directory takes at most 500 waiting items and 16 MiB. Files are 0600. Nothing is deleted for
its age. A sample of an older wording is not asked; `run` counts it, and `--drop-stale` deletes it.

## Model roles

Consumers name a role (`mdl:fast-classifier`); the role table maps it to bindings
(`schemas/platform/model_roles.json` 1.3). The reference table for CI is
`examples/model_roles.json`.

| Guarantee | Mechanism | Checklist |
|---|---|---|
| Serving config is what we think | `probe` reads `/v1/models`: the bound model id and, when the role declares `max_context_tokens`, the loaded context length (`loaded_context_length`, `max_model_len`, `context_length`, `max_context_length` or `meta.n_ctx`); unreported or different is a mismatch. `registry.serving.check_serving(resolver, notifier)` alerts through the state-diffed notifier (`model-serving/<role>`), once per change, with a registered recovery | K-14 |
| Rate and cost limits hold | role `limits` (`window_s`, `max_requests`, `max_tokens`, `max_cost`, `cost_per_1k_tokens`) or an agent profile's `budgets` become `registry.limits.Budget`s; `Limiter.wrap(chat, "mdl:<role>", "profile:<id>")` refuses an over-budget call with `Throttled` (a decision tier then escalates) and alerts once (`model-budget/<key>`), recovering once | G-10 |
| Models are pinned | every binding carries `version` and `digest: sha256:<hex>`; `hnx golden pins check` (`make models-check`) fails on an unpinned binding, a role nothing evaluates, or an evaluation report whose inputs (pins, golden suites, replay spec and gold set, the egress canary) changed since it was produced or whose egress canary entries do not match every current binding or did not pass (`--require-live` also refuses a fake canary; docs/compute-model.md, "The egress canary") | G-11, K-12 |

Changing a model: edit the pin, run `make models-report` (deterministic fake, committed as
`examples/model_roles.eval.json`) and `make models-eval REGISTRY=...` (live, kept with the change),
then commit. CI re-runs the fake evaluation and fails if the stored report does not reproduce.

## Grounding an answer

`hnx grounding check --answer FILE --evidence FILE... [--known FILE] [--floor N]` (library:
`homelabnext.grounding.check`) finds the indicators an answer cites and looks for each in the
evidence it was given. It reads indicators with `homelabnext.parley.indicators` (look-alike
letters folded, invisible characters removed, split tokens joined), reads defanged forms back
(`[.]`, `hxxp`), folds case and writes addresses canonically. Kinds: IPv4, IPv6, MD5, SHA-1,
SHA-256, URL, host name or domain, mail address, `DOMAIN\user`, CVE id, ATT&CK id, and any name
in `--known` (a bare `web-01` has no shape, so the caller lists such names, one per line).
It prints the result as JSON (each indicator and its status, the ones not found by kind, the
score grounded / cited) and exits by outcome.

| Outcome | Exit | Meaning | May anything act on it? |
|---|---|---|---|
| `grounded` | 0 | every cited indicator is in the evidence | yes, as far as this check goes |
| `review` | 10 | an indicator is not in the evidence, or the score is under `--floor` | no |
| `no-claims` | 11 | the answer cites nothing checkable; it is not a pass | no stronger than before |
| `error` | 12 | no evidence, an unreadable file or a fault in the check | no; it behaves as `review` |

Matching is exact per kind, with two rules: a sub-technique in the evidence grounds its parent
(not the reverse), and a name under a domain in the evidence grounds the domain (not the reverse).
The host of a URL or mail address in the evidence counts as a host in the evidence. An ATT&CK id
that is not in the pinned table (`homelabnext/risk/attack_tactics.json`) is `unknown-technique`
and never grounded, even when the evidence repeats it. File names and version strings can look
like host names and addresses; they are reported like any other indicator and a person decides.
The check never edits or deletes an answer, and the text it prints has its control characters
removed.

### A grounded tier in the cascade

`GroundedTier(tier, evidence=..., known=..., safe_labels=...)` (`homelabnext/decide/grounded.py`)
wraps a tier so its answer is checked before the cascade sees it. The text checked is the tier's
rationale; the evidence is the item's text unless `evidence` supplies more (a tool's results, for
example). `grounded` passes the answer unchanged. `review` (one cited indicator not in the
evidence) and `error` (the check failed, or there was no evidence) turn the answer into an
abstention with the reason; the cascade records `abstained`, goes on to the next tier and ends at
`human` with `acted` false. An answer that cites nothing (`no-claims`) passes and is recorded as
such: it is not a pass of the check. There is no score floor here: for anything that could act,
one missing indicator holds the answer; a floor (`hnx grounding check --floor`) only marks
reports. A safety spec's `raise` and `hold` are never held back (pass `safe_labels=SAFETY_LABELS`):
they cannot approve, and a held raise would be the unsafe direction. Opt in by wrapping the tier;
no spec key and no cascade rule changes. The trace step and the `ai_answer` record carry the
result (outcome, counts and the kinds not found, never a value).

## Which kind of producer answered

`Decision.to_dict()` carries an `ai_answer` record (`homelabnext/provenance.py`, draft schema
`schemas/platform/ai_answer.schema.json`, ADR-0061). A floor answer is `source: code`; a model
tier's answer is `source: model` with the role it asked (`model_role`); an escalation is
`source: human`. `why` lists, in order, each cheaper tier that did not answer and its outcome
(`abstained`, `below-threshold`, `error`, `timeout`, `invalid`, `uncorroborated`, `budget`). It
holds names only (and, for a grounded tier, the grounding outcome, counts and kinds): no text from an item, a rationale or a trace detail. The pinned model id, its
digest and the gateway request id are not known to the cascade, so they are not in this record.
