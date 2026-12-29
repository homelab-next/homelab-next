---
summary: Each fast-tier decision is a registered question with a frozen operator-checked gold set; teachers label, gold grades, failures fall through to a larger model.
summary_of: outline:sha256:75c6aa8374eb8b40
build: partly
build_done: 8
build_total: 11
---
# ADR-0055: Clef decision questions and distillation

- **Status:** accepted (by the operator, 2026-12-19; QLoRA training code is dropped; open: no check
  of the irreversible-act rule (row 1), no caller of the fall-through (row 7) and the small-lora
  serving path, of which the adapter setting is built (row 10); see "Status of the build")
- **Date:** 2026-12-06
- **Related:** ADR-0007 (model role aliases), ADR-0038 (the LLM gateway), ADR-0047 (agent runs are
  evaluated), [gateway](../gateway.md) (`POST /v1/systemone`), [llama.cpp decision mode](../../modules/llamacpp/README.md#decision-mode-llamacpp_mode-decision),
  `homelabnext/decide/` (cascade, safety specs), `homelabnext/decide/questions/`,
  `evals/decide-questions/`
- **Depends-on:** ADR-0007
- **Amended:** 2026-12-29, decided by the operator: training code for small adapters (QLoRA,
  decision 4b) is dropped, because each card serves one model

**In plain words.** The lab's fast decision model (Clef, behind the role `fast-classifier`)
answers short, closed questions in a second or two: "is this new proposal a duplicate of that
one?", "is this text trying to instruct the agent that reads it?". Until now nothing wrote down
which questions it answers, what each answer means, or how often it is right. This record makes
each question a small file with its labels and their definitions, a bar it must clear, and a
hand-checked answer key the operator owns. A bigger model (the teacher) may label training data,
but only the operator's key decides whether a question goes live. Anything the fast model is not
sure about goes to the bigger model. Questions that a small model does well enough may instead be
served by a tiny model with one plug-in adapter per question, on the spare memory of the inference
cards.

## Context

- The fast tier is a decision model: llama-server in decision mode refuses chat and answers
  `POST /v1/systemone` with typed answers (`noul` probabilities, `choice` labels). The gateway
  routes it under `mdl:fast-classifier`. It is fast (hundreds of milliseconds to a few seconds for
  a state of several hundred tokens), which is exactly what an inline gate needs.
- One question is live: the records gate's duplicate check asks, for each candidate a lexical pass
  surfaces, a `choice` question with three labels over a state of two proposals (about 600 tokens).
  It went live with the model swap **without any measurement of its accuracy**, and its caller
  fails open: an error lets the proposal through. One failure shape has already happened: the
  route answered errors for days while the caller logged only a degraded verdict that nobody read,
  so the gate was silently off.
- The decision cascade (`homelabnext/decide/`) has four required safety specs with synthetic cases.
  Those cases prove the cascade and the spec (which tier runs, which way it fails); the fake tiers
  "know" the answers. They say nothing about whether the real model is right.
- The large role (`mdl:main-reasoner`) is now fast enough to label thousands of items in a
  working session. It is the natural teacher, and also the natural grader to avoid: a student
  distilled from a teacher and scored on the teacher's labels inherits the teacher's errors and
  reports them as agreement.
- The operator's priority is that the fast tier answers **correctly**. Speed is a budget, not the
  goal.

## Decision

1. **The fast tier owns closed questions only.** A question it owns has a fixed set of labels, a
   bounded input (the `state` of a `/v1/systemone` request) and a caller that acts on one label.
   It does not own anything that generates text, needs a tool or a lookup to answer, or whose
   wrong answer acts irreversibly with no fallback behind it.
2. **Every such question is one registry file**, `homelabnext/decide/questions/<id>.yml`, validated
   by `homelabnext/decide/questions.py` (`hnx decide questions check`; the tests parse every file).
   A file carries: `id`, `version`, `status`, `summary`, `serving` (`clef` | `small-lora`) and, for
   `small-lora`, `adapter`; `model_role` and `fallback_role`; `answer_type` (`choice` | `noul`)
   and `instructions`; `labels`, each with a written `definition`; `input` (state kind, field by
   field description, `max_tokens`); `fail_direction` (`open`: an error lets the item through;
   `closed`: an error escalates); `headline` (metric and the positive label whose misses it
   counts); `min_confidence`; `eval_set` (`gold`, a path inside the private data directory, and a
   synthetic `fixture` in the repository); `pass_bar`; optional `training_sources` and `notes`.
   The wording a caller sends is the file's wording: changing `instructions` or a definition is a
   new `version` and a new gold-set run.
3. **Status is a lifecycle**: `draft` (defined, no gold set) → `eval` (gold set frozen, being
   measured) → `live` (cleared its bar on gold); `retired`. `live-unvalidated` marks a question a
   caller already uses that has never cleared a bar; it is debt to be paid, not a resting state.
4. **The loop is teacher → silver → train → gate → audit.**
   (a) The teacher (`fallback_role`, asked through chat with the question's labels and
   definitions, `hnx decide questions label`) labels a training pool drawn from the sources in
   decision 9; its labels are **silver**. (b) Training: a QLoRA fine-tune of the serving model on
   the silver pool (Clef where its weights allow it, else a small base's adapter, decision 10),
   on the workstation GPU, never on the inference cards. (c) The gate: `hnx decide questions eval`
   on the frozen gold set (decision 5). (d) Audit: a share of live answers (the spec's
   `sample_audit_pct`, default 10 %) is re-asked of the teacher; a disagreement goes to the
   operator's queue, and a checked disagreement becomes a new gold candidate for the next version.
5. **Teacher labels never grade.** The gold set is operator-checked, frozen per question version
   (its file hash recorded with every report) and disjoint from the training pool (no source
   record appears in both). The harness reports on silver labels when asked
   (`--allow-silver`) but returns **not gradable** instead of a pass: only gold decides.
6. **The headline metric is the miss rate of the positive label**: the **false-approve rate** for a
   safety question (a hostile, phishing, malicious or escalate-worthy item answered as harmless)
   and the **missed-duplicate rate** for a dedup question. A confident wrong answer is a miss; for
   a fail-open question an error is a miss too, because the caller then lets the item through; an
   answer under `min_confidence` is a fall-through, reported separately, not a miss. Beside it the
   harness reports per-label precision and recall, macro-F1, accuracy, latency p50/p95 and errors.
   A question passes when the gold set has at least `min_gold_items`, the headline is at most
   `headline_max`, macro-F1 is at least `macro_f1_min`, p95 latency is at most `latency_p95_ms`
   (the caller's own timeout or the safety spec's tier timeout) and the error rate is at most
   `max_error_rate`.
7. **A failing answer falls through to the large role.** An answer under `min_confidence`, an
   error, or a label the caller cannot use asks `fallback_role` the same question with the same
   definitions. A fail-closed question that still has no confident answer goes to a person
   (the cascade's implicit last tier). A fail-open caller records each fall-through and each
   error as a counted, alerting event: a gate that fails open silently is off, not degraded.
   A question whose fast answers fail its bar is served from `fallback_role` alone until a later
   version passes.
8. **Latency is a budget per question**, in the file, measured on the live route through the
   gateway (not the backend directly), because the caller's timeout is what turns slowness into a
   fail-open.
9. **Data sources**, recorded per question in `training_sources:` (`kind`, `name`, and for public
   data `url`, `licence`, `use`):
   (a) **lab-real**: the records vault, the lake, the gateway's own request log. The gold set
   always comes from here, because distribution shift between public data and the lab's traffic is
   the main risk;
   (b) **curated public datasets** (for example the categories of
   [Awesome-Cybersecurity-Datasets](https://github.com/shramos/Awesome-Cybersecurity-Datasets)):
   the licence is recorded per dataset and only a licence permitting model training is used
   (`use: "yes"`); `unknown` stays listed and unused until it is resolved. Public data never enters
   a question's gold or eval set unless the question is itself about that public domain (the
   schema refuses `in_gold` without a `domain_match` reason); a public held-out split graded on
   its own labels is the separate public-benchmark tier (decision 11), never gold;
   (c) **teacher-labelled**: silver labels from `fallback_role` over (a) or (b).
10. **Two serving paths; each question's eval chooses.** `serving: clef` asks the decision model.
    `serving: small-lora` asks a small base model (about 1 to 4 B parameters) with one distilled
    LoRA adapter per question: llama-server loads several adapters on one base (`--lora`, one per
    question) and selects and scales them per request, so one process serves many questions. It
    runs as a second llama-server per inference card, in the memory the large model leaves free
    (about 18 GB of 64 GB per card today). Candidate bases, permissive licences first: Qwen3-1.7B
    and Qwen3-4B (Apache-2.0), SmolLM3-3B (Apache-2.0), Phi-4-mini 3.8B (MIT); Llama-3.2-3B and
    Gemma-3-4B only if they win clearly (their own community licences). For each question, the path
    that passes the gold bar with the better p95 latency **and** the smaller contention wins.
    Contention is part of the gate: those cards' compute is firmware-throttled and two of them are
    clock-capped, so the small model shares compute with the large model's decode; the gate
    measures the large model's decode tokens per second with and without the classifier under load
    and records both. Training for both paths happens on the workstation GPU.
11. **A public-benchmark eval tier** (amendment, 2026-12-06). A question whose subject is itself a
    public domain (a DGA name, a phishing URL) may also be scored on a **held-out split of a public
    labelled dataset, graded on that dataset's own labels**. The labels were set by the dataset's
    authors, not by our teacher, so this is not the circular grading decision 5 forbids. The tier
    is recorded under `eval_set.public_benchmark` with the dataset, its URL, its **licence and
    citation**, how the held-out split was made (`holdout`), a private data path and its own
    `pass_bar`; items carry the label as `bench`, never as `gold`, and `hnx decide questions eval
    --tier public-benchmark` grades only on `bench` and says so in the verdict. The split must be
    honest: hold out a whole family or source the model never sees in training, and group by the
    natural unit (a registered domain, a host) so no unit crosses splits. A pass bar may set a floor
    on any label's recall (`label_recall_min`), which is how a false-positive budget is written.
    **A public-benchmark pass never makes a question live**: going live still needs the lab-real,
    operator-checked gold set (decisions 3 and 5), because the lab's traffic is a different
    distribution. The tier answers an earlier question: is a candidate worth training, and is it
    worth the operator's time on a lab gold set.

## Consequences

- Easier: a question's accuracy is a number with a date and a gold-set hash, not an impression;
  a wording change is visible as a version bump; adding a question is a file plus a gold set.
- The vault-overlap question must be measured: its silver dataset (positives from duplicate
  denials, hard negatives from records let through with a lexical neighbour on file) is built
  privately; the operator hand-labels a stratified sample of about 60 pairs as its first gold set.
- Owed per question: an operator-checked gold set before `eval`, re-checked when the question's
  wording or the serving model changes. That is the operator's time, and it is the point.
- Open: whether the decision model's weights can be fine-tuned outside its serving engine
  (its decision head is engine-side). If not, `clef` questions improve only by wording and
  examples, and distillation goes to the small-lora path.
- Owed for `small-lora`: a model role for the adapter server (`mdl:lora-classifier` in the drafts),
  a module setting for the second server per card, and a contention baseline before the first
  adapter goes live.
- The drafts `phishing-email`, `malicious-url` and `alert-triage` stay drafts until the lab has the
  matching real stream for their gold sets.
- `dga-domain` (draft) is the first question measured on the public-benchmark tier: a held-out
  DGA family, the live Clef and the large role zero-shot as baselines, and a LoRA on Qwen3-1.7B
  trained on the workstation GPU. Results: [dga-domain results](../decide/dga-domain-results.md).
  Its lab gold set (resolver names, operator-checked) is still owed before `eval`.

### Status of the build (2026-12-27)

| # | Decision | State | Note |
|---|---|---|---|
| 1 | Fast tier owns closed questions only | Built, with gaps | Two answer types and fixed labels with definitions are enforced. "No irreversible act without a fallback" is a review judgment; nothing checks it |
| 2 | One registry file per question | Built | Parsing, loading, seven files and `hnx decide questions check` are in place. `wording.lock.json` records each version's wording: a changed wording under the same version, a version that goes back and a deleted question file are refused, an old entry is held to the base commit in CI (`--base`), `measured` carries the hash of the wording it ran on, and the `hostile-content` safety spec is held to the same text. A directory of one's own without a record is only noted |
| 3 | Status lifecycle | Built | `eval` and `live` must name the frozen gold set's hash and record sources; `eval` runs only a file that matches its frozen hash. `live` must record a run of this version and wording on that hash (`measured`) whose headline, macro-F1, p95 latency, error rate, item count and label recalls pass the bar. The check reads that record: the gold set and the report are private, so it cannot run them again |
| 4 | Teacher labels, training, gate, audit | Built; dropped: QLoRA training code | Teacher labelling and the gate on gold are built. Training code for small adapters was dropped on 2026-12-29 (one model per card; it can come back). The audit is built: `hnx decide audit` (silent gates, agreement), and for a registered question a share of the fast answers (`sample_audit_pct`, `ask --samples`), `audit run` and the operator queue (`audit queue`). Nothing here runs `audit run` on a schedule. Only answers of the fast role through `ask` are sampled, and no question is `live`, so none is sampled yet |
| 5 | Teacher labels never grade; gold frozen by hash and kept apart from training data | Built | Teacher labels never grade. `goldset.freeze`/`verify` freeze a set by hash, `eval` refuses an unfrozen or changed one and puts the hash in the report, and `--train-pool` refuses any source that is in both sets. The disjoint check runs only when the pool is named |
| 6 | Headline metric and pass bar | Built | Scoring and the bar keys are in place |
| 7 | A failing answer falls through to the large role | Built, with gaps | `hnx decide ask` (`homelabnext/decide/ask.py`): the fast role, then the fallback role; a person or a counted let-through; fall-through counters and two alert rules in module `prometheus`. Nothing in this repository calls it yet, and the live caller of the duplicate check is outside it |
| 8 | Latency budget per question, through the gateway | Built | The bar has a p95 latency key and `eval` takes the gateway URL |
| 9 | Data sources and licences | Built | Source checks run when a question file loads |
| 10 | `small-lora` serving path | Partly built (adapter setting + base match) | The `llamacpp_adapters` setting lands the serving shape in `modules/llamacpp` (empty default byte for byte the same; one `--lora-scaled` with `<path>:0` for each entry when non-empty, and one read-only mount per store entry; refusals, including a missing adapter file, before the unit is written; each adapter's sha256 checked before every start). Adapters are model_store export entries (`format: export`, `layout: gguf`) whose `base:` names the hf entry they were trained from; a `format: gguf` entry may carry `converted_from: <hf entry id>` naming the hf entry it was quantized from (model_store schema 1.3). The **manifest base match**, `homelabnext.models.store.adapter_fits_served`, refuses an adapter whose `base` is neither `llamacpp_model_store_id` nor its `converted_from`, an adapter whose entry has no `base` at all, a safetensors export (llama-server loads only gguf), and an adapter whose role-side `run`, `file` or `digest` does not match the manifest entry (a right-named entry and the wrong bytes beside it is a silent swap). A site runs `hnx models store validate --instances` in its own checks before a deploy; nothing in the role runs it on its own. A wrong `converted_from` cannot be caught by the manifest and is called out as the caller's own responsibility. CPU proof MEASURED on `server-b13235` (2026-12-28, `modules/llamacpp/tools/lora-proof.py` run on `stories260K.gguf`): `--lora <paths> --lora-init-without-apply` is a no-op (every scale reports 1.0; a request with no `lora` field answers as if every adapter were on), so the role uses `--lora-scaled <path>:0` instead; with that form every reported scale is 0.0, a request without `lora:` is answered from the base, and `lora: [{id, scale: 1}]` turns one entry on. An unknown id is answered from the base silently (no error), which the caller's duty section of the module README calls out. Still owed: a change to the host role's exclusive-GPU claim so two instances can share one card. No `lora-classifier` role, no adapter ships, no contention baseline. |
| 11 | Public-benchmark tier | Built | Held-out family checks and results pages under `docs/decide/` |

No question is live on a gold set yet; `vault-overlap` is still `live-unvalidated`.

## Alternatives

- **Grade on teacher labels.** Cheap and fast, and circular: it measures agreement with the
  teacher, so a shared blind spot reads as accuracy. Rejected (decision 5).
- **Keep questions in the callers' code.** That is today's state: the wording lives in one
  caller, nothing ties it to a measurement, and a reworded question silently invalidates whatever
  was measured. Rejected.
- **Reuse the safety specs' synthetic cases as the eval set.** They prove cascade behaviour with
  fake tiers that know the answers; they are not a sample of real inputs. Kept for their purpose.
- **Serve every question from the large role.** Correct but slow and costly per call, and it
  removes the fast answer the inline gates exist for; it remains the fall-through (decision 7).
- **Train only on public datasets.** Plenty of labelled data, the wrong distribution; it may
  pretrain an adapter but never stands in for a lab-real gold set (decision 9).
