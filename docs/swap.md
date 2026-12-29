---
summary: 'The swap kit for replacing a product behind a capability: nine steps, swap record, parity, dual-write, registry flip and promotion, decommission, rehearsal.'
summary_of: outline:sha256:f0354e978030fb9a
---
# The swap kit

Replacing a product behind a capability is a procedure, not an event ([ADR-0005](adr/0005-swap-procedure-and-conformance.md)).
The kit makes the procedure executable: a resumable state machine that refuses to advance on a
failed gate, parity tools that prove the candidate behaves like the incumbent, a dual-write helper,
a one-row cutover flip with its exact inverse, and a decommission check that proves nothing still
points at the old component.

| Piece | Where | Command |
|---|---|---|
| Swap runner and record | `homelabnext/swap/` | `hnx swap plan\|start\|status\|advance\|rollback\|record` |
| Record schema | `schemas/platform/swap_record.schema.json` | `python tools/schema_check.py` |
| Parity tools | `homelabnext/parity/` | library (see below) |
| Dual-write helper | `homelabnext/swap/dualwrite.py` | library |
| Registry flip | `homelabnext/swap/flip.py` | `hnx swap plan --registry ... --to-host ...` |
| Decommission check | `tools/decommission_check.py` | `python tools/decommission_check.py ROOT --host ...` |
| Per-guest teardown audit | `homelabnext/decommission/` | `hnx decommission check\|plan NAME` (`docs/decommission.md`) |

Everything here runs on a laptop with fakes. Starting and stopping real components, real traffic
mirroring and real DNS are **SERVER** work: the kit defines the interface (`Backend`) and ships a
fake-backed implementation (`LakeBackend`) plus an attestation-driven one (`ManualBackend`).

## The nine steps

Each step has pre-conditions, an action, post-conditions, a dry run and an evidence artefact.
`advance` works only on the current step; a failed gate records the failure and raises, and the
next `advance` retries the same step.

| # | Step | Pre-condition | Action | Post-condition (gate) |
|---|---|---|---|---|
| 1 | `declare` | adapters differ; the route changes | conformance of the incumbent | incumbent passes |
| 2 | `shadow-start` | 1 passed | conformance of the candidate; start in shadow, backfill | candidate passes; shadow running |
| 3 | `dual-write` | 2 passed | start the mirror | mirror running; unresolved divergences within budget |
| 4 | `parity-compare` | 3 passed | run the parity tools | parity holds on enough rows; divergences within budget |
| 5 | `soak` | 4 passed and `soak_hours` elapsed since it passed | re-run parity | parity still holds |
| 6 | `cutover` | 5 passed | flip the registry row, run the canary, stop the old component | route applied, canary green. On failure the old route is restored at once |
| 7 | `rollback-window` | 6 passed and `rollback_window_hours` elapsed | re-verify, stop the mirror | canary green; old component retained (stopped, not destroyed) |
| 8 | `decommission-check` | 7 passed | scan registry, inventory, tree | no references remain |
| 9 | `close` | 8 passed; an ADR reference is given | write the closure | swap closed |

**Rollback** is allowed from any step before `decommission-check` has passed. It restores the prior
route, restarts the old component, stops the mirror and records the reason (at least ten
characters). After decommission there is nothing to roll back to, so it is refused.

## The swap record

One JSON file per swap, validated against the schema before every write and written atomically.
It holds the plan (soak and window lengths, divergence budget, minimum rows), the route before and
after, the nine steps with their last gates and evidence references (file name plus SHA-256), the
rollback or closure, and an append-only transition log. Time comes from an injected clock; the
record never reads the wall clock itself.

What `hnx swap record FILE --verify` checks (it also re-hashes the evidence files):

* Each transition carries the hash of the previous one and a `state` digest of the steps, route,
  status, rollback and closure as they were when it was written; the hash covers both. From
  `record_version` 2.0 (what `hnx swap start` writes) the digest also covers the plan (soak and
  rollback windows, parity and divergence limits), the service row the flip rewrites, the
  capability, both adapters (the decommission scan's name), the swap id and the creation time, so
  editing them is reported, and on a keyed chain cannot be hidden without the key. A 1.0 record
  keeps its old digest and verifies exactly as before.
* The steps agree with the log: one `step-passed` transition per passed step, in order, at the
  step's `finished_at`, naming that step's evidence; a failed step has its `gate-failed`
  transition; `closed` and `rolled_back` have theirs; the last `state` matches the file. Marking a
  step passed, faking its evidence or flipping the route without the transitions is reported, and
  so is cutting transitions off the end.

What it does **not** guarantee. With the default unkeyed chain anyone who can write the file can
recompute every hash, so the chain detects damage and careless edits, not a determined writer.
Two optional measures close that gap:

* **Keyed chain.** Set `HNX_SWAP_CHAIN_KEY` when the swap starts (and for every later command):
  the record says `chain.alg: hmac-sha256` and the hashes are HMAC-SHA256, which cannot be
  recomputed without the key. With a key set, an unkeyed record is refused, so the chain cannot
  be downgraded.
* **Anchored head.** `hnx swap record FILE` prints `head: SEQ:HASH`. Store it where the record's
  writer cannot rewrite it (a ticket, a commit, the event bus) and later run
  `hnx swap record FILE --anchor SEQ:HASH`: a record that lost or rewrote that transition fails.
  This is the only check that catches a record replaced by a consistent older copy of itself.

Evidence artefacts live next to the record in `<swap_id>.evidence/`, one file per attempt, each
with the gate results and whatever the backend returned (for example the full parity report).

## Parity tools

`homelabnext.parity` works on any two implementations of `LakeQuery` / `LakeClient`:

* `diff_rows(left, right, RowRules(...))`: row-set equality after normalisation (timestamps to UTC
  text, decimals to floats, floats rounded). Rules: key columns, `ordered` / `order_by`, ignored
  columns, per-column tolerance (`Tolerance(abs=, rel=, seconds=)`), null equals missing, and a
  deterministic `Sample(fraction)` that keeps the same keys on both sides. A sampled report says so.
* `compare_queries(left, right, [ParityQuery(...)])`: run the same SQL or named query on both.
* `compare_tables(left, right, tables)`: schema drift (missing, extra, type, nullability, key,
  nested fields), row count and content, per table. `schema_drift()` is also usable alone.
* `compare_event_streams(old, new, EventRules())`: counts by type, missing/extra ids, duplicates
  that appear only on the new path, payload equality (volatile fields ignored), order inside a
  partition, optional delivery-lag budget.
* `compare_notifications(old, new, NotifyRules())`: the same set of pages (a lost page and an
  extra page both fail), priority, tags, routing, problem/recovery order, optional body text.

All return a `ParityReport` whose JSON is canonical, so it can be stored as swap evidence.
A parity pass on two empty results proves nothing, so `min_rows` is a gate.

## Dual-write

`DualWriter(primary, secondary)` writes to the primary first and returns its result. The secondary
gets the same idempotency key; a failure or a row-count mismatch becomes a recorded `Divergence`
(memory plus an optional JSON Lines file), the batch is parked, and `replay_pending()` retries it
safely. If the primary fails, the secondary is not touched, so the candidate can never hold data
the incumbent lacks. After cutover the direction reverses so a rollback loses nothing.

Parked batches keep their order. While any is parked for the secondary, a new batch is not sent
past it: the parked ones are replayed first, and if one is still refused the new batch is parked
behind it. Replays go oldest first and stop at a component's first failure, so each component
takes its batches in write order and the lake's per-source mark never moves to an older batch (a
replay into a component that has already taken a newer batch of the same source is sent without
its mark, as a second guard). Such a replay is still judged by `expect_source`: the component must
hold the batch id under the batch's own source (or not at all). If another writer has committed
that id under another source, or under none, the replay is a `replay_failed` divergence and the
batch stays parked, which blocks a route change until it is dropped with `discard_pending` and a
reason; it is never settled as a replay of someone else's rows. A write's `expect_source` reaches
the secondary too, and is kept with a parked batch. `mirror_status` (the `dual-write` and `soak` gates) retries the
batches parked for the candidate, so a transient failure clears once the candidate takes them.

A route change replays what is owed to the component that becomes primary, and **is refused**
(`route not changed: N parked batches owed to the incoming primary ...`) while any cannot be
replayed; `start_old` fails while a batch stays parked for the old component.

In the reference `LakeBackend` the direction and the old component's state follow the registry at
start (a flipped route: the candidate is primary and the old component stopped). The queue lives
in memory unless `pending_path` is given: then each change (a park, a replay or discard, a
write-order mark, a stop or start of the old component) is appended to that journal as one
`0600` JSON line, so a park costs one batch on disk, never a rewrite of the queue; it is compacted
and read back at start. An unreadable journal refuses to start rather than drop parked writes (a
torn last line from a crash mid-append is dropped), a journal another backend holds is refused
(an exclusive lock for the backend's lifetime; `close()` releases it), and stale temp files of a
crashed compaction are removed.

### Rollback and refused writes

A rollback starts the old component first (its parked writes replay while it is still
secondary), then restores the route. If a parked write is refused for good, the rollback stops
with `rollback incomplete` and puts the old component back as cutover left it (stopped), so the
forward path's `old-retained` gate still holds. The automatic revert of a failed cutover does the
same and records the outcome of each step under `revert` in the cutover evidence.

The escape hatch is explicit and recorded, and it is a library call, not a CLI flag (the CLI
drives a `ManualBackend`, which parks nothing): `SwapRunner.rollback(reason, abandon_parked=True)`
first tries to start the old component (that attempt is listed in the actions); if a parked write
is refused, `Backend.discard_parked` drops **only the refused write**, replays the rest, and
repeats, so a good write queued behind a refused one is replayed, not dropped. The dropped
batches, rows included, are written at once as their own `abandoned-parked` evidence file
(`0600`, hashed into the record with a note) before any later step runs, so they stay on record
even when a later step fails the rollback. An incomplete rollback's note lists its actions,
the abandon included. Use it only when the dropped rows are reconciled some other way;
nothing else ever drops a parked batch.

## The registry flip

Consumers resolve `<capability>.<svc_label>.<domain>`; the registry row says what answers. Cutover
is one reviewed change to that row.

```python
plan = plan_flip(doc, "lake-query", host="lake-core-2", impl="duckdb", version="1.5")
print(plan.diff())  # what changes, and the alias target before and after
new_doc = plan.apply(doc)  # validated with the registry's own rules
back = plan.inverse()  # the exact rollback
text = flip_text(yaml_text, plan)  # edits only the changed lines; comments survive
assert flip_text(text, back) == yaml_text
```

`plan_flip` is a pure function. `flip_text` re-parses its own output and refuses to write anything
that does not equal the plan. The goldens in `tests/swap/golden/` show the diff, the inverse and
the text change.

A flip moves the same product (host, port, version). Once a capability has a non-primary row
(`eval`, `retiring` or `legacy`, [ADR-0039](adr/0039-one-primary-per-capability.md)), `plan_flip`
refuses an `impl` change on it: changing the product is a promotion.

## The promotion

The switch of a replacement ([ADR-0040](adr/0040-modules-are-replaceable-by-construction.md)
decision 5, step 6) is one reviewed change with two halves: the selection diff
(`homelabnext.modules.swap.apply_selection_diff`) and the registry standing promotion
(ADR-0039 decision 6). `homelabnext.modules.swap.apply_switch` applies both, or neither.
`apply_switch`, and `apply_promotion` for a switch with no selection diff (below), are the only
supported writers of a promotion: they hold it to every check. `plan_promote`, `promote_text`,
`plan_flip` and `flip_text` are the low-level pieces they are built from and check nothing about
the selection or the date on their own.

```python
plan = plan_promote(doc, "idp", "sso-next", "2026-11-08", rollback_days=14, old_lab=True)
print(plan.diff())  # every field that changes, with the window and its end
text = promote_text(yaml_text, plan)  # touches only the changed fields
assert promote_text(text, plan.inverse()) == yaml_text  # the rollback, byte for byte
reports = [json.loads(Path("report.json").read_text())]  # the incoming provider's
site, text = apply_switch(site, swap, mods, yaml_text, plan, reports=reports)  # one commit
```

`reports` are the JSON files that `hnx conform report --target TARGET --out report.json` writes
for the incoming provider's conformance target; a switch is refused where a dependant requires a
version of a moving slot that none of them proves.

- The `eval` row becomes the primary (its `standing` is removed). The incumbent primary becomes
  `retiring`, or `legacy` with `old_lab=True` (an old-lab product this repository does not
  deploy), with `until` = the switch date + `rollback_days`: the ledger row's window
  ([ADR-0043](adr/0043-the-cutover-is-a-ledger-per-service.md)), so the date is never authored.
- The fields only a primary carries, `public_hostname` and `env_var`, move to the new primary.
- An egress incumbent (`notify`, `events`, `backup`, `webhook`) above the new primary's `tlp_ceiling` is lowered to it: it is stopped, and a non-primary egress row may not sit above the primary's ceiling (ADR-0033). The inverse restores it.
- Refused: a row that is not an `eval` row of the capability, a result with two primaries or none,
  a `retiring` incumbent named like a capability (rename the row first; a `legacy` one may keep
  its name), and anything the registry's own rules refuse.
- `apply_switch` refuses a promotion that is not the swap's: a capability its selection diff does
  not move, a promoted row that does not run the incoming provider's product (or a `retiring`
  incumbent the outgoing one's), a change outside the two rows' `standing`, `public_hostname`,
  `env_var` and `tlp_ceiling`, or a plan that differs from the one `plan_promote` recomputes from
  the registry (`PromotePlan.from_dict` does not validate). It returns the registry *text*; the
  switch step writes the selection and the registry in one commit.
- The rollback window is bounded here (binding it to an ADR-0043 ledger row was dropped on 2026-12-29):
  `rollback_days` is 1 to 90
  (`flip.MAX_ROLLBACK_DAYS`), and `apply_switch` refuses a promotion not dated the day it is applied
  (`today`, default `HNX_TODAY` or today's UTC date), dated after today's real date, or dated more
  than 3 days before it (`MAX_PROMOTION_AGE_DAYS`): an overridden date can neither post-date the
  window nor write one already spent. The real date is the UTC date, the same on every machine
  whatever its timezone; `HNX_TODAY` and `today=` do not move it, and with neither set the
  promotion's own day is that UTC date too (one clock). The window runs from the day the promotion
  is computed and applied, not the day its pull request merges: merge lag shortens it, and a
  promotion more than 3 days old is refused, so a pull request that waits is re-run on the day it
  merges. It refuses `legacy` for an incumbent whose outgoing provider is a module this repository
  deploys (that one goes `retiring`), and holds a `legacy` incumbent to the outgoing product too. A
  slot's name is its capability: the slot registry is keyed by capability.
- `promote_text` writes a field that appears on one line, at the end of its row (or where it was,
  when it comes back), and refuses unless its inverse restores the text byte for byte.
- **A promotion with no selection diff** (one half): the ADR-0039 step-10 switches.
  `homelabnext.modules.swap.apply_promotion(yaml_text, plan, site=..., mods=..., today=None)`
  runs every check of `apply_switch`'s promotion half (the date and the real-date bounds, the
  standing fields only, the plan `plan_promote` recomputes) and returns the registry text. What is
  deployed is read from the site's selection; `mods` are only the manifests its providers are
  looked up in, and a selected provider with none is refused. It allows an old-lab switch (neither
  row runs a selected provider's product, and the capability is no selected slot) and an
  own-product candidate already selected (shadowed, ADR-0040) replacing an old-lab incumbent whose
  product no selected provider runs. Everything else moves the selection and goes through
  `apply_switch`: a deployed incumbent leaving as anything but `retiring`, a selected capability
  whose candidate is not its selected product, a candidate selected for another capability.
  Product names and aliases compare without case.

## Decommission check

```sh
python tools/decommission_check.py ROOT [ROOT ...] \
    --impl oldproduct --host old-host --alias old-query.svc.example.internal \
    --env-var OLD_ENDPOINT --unit old-sync \
    --registry services.yml --inventory hosts.yml --allow history-allow.txt
```

It reports stale aliases, registry rows, environment variables, systemd unit files and references,
inventory entries and mentions in docs, with word-bounded matching (`lake-core` does not match
`lake-core-2`). Exit code 0 is clean, 1 means references remain, 2 is a usage error.
`--from-record swap.json` derives the retired implementation from the record. Hosts are never
derived (a host usually carries other services); name them with `--host`. History that must keep
the old name goes in an allow file, never silently. Swap records and their evidence are excluded
by default. Nothing is skipped silently: a file that is not UTF-8 is searched with undecodable
bytes replaced, and a file the scan cannot read, one over 1 MB, or a symbolic link (never
followed) is an `unscanned` finding that fails the check until it is fixed or allow-listed.

## Worked example: swap a lake-query implementation between two fake lakes

This is the end-to-end test (`tests/swap/test_e2e.py`); the published schema examples are its
output.

```python
old, new = seeded_fake_lake(), FakeLake()
backend = LakeBackend(
    old,
    new,
    tables=["authentication", "dns_activity"],
    registry_path="services.yml",
    service="lake-query",
    new_host="lake-core-2",
    scan_roots=["tree"],
    retired=Retired("trino-lake", impls=("trino",)),
)
runner = SwapRunner.create(
    "swap-lake-query-0001.swap.json",
    backend,
    swap_id="swap-lake-query-0001",
    capability="cap:lake-query",
    from_adapter="trino-lake",
    to_adapter="duckdb-lake",
    service="lake-query",
    before={"host": "lake-core", "port": 8443, "impl": "trino"},
    after={"host": "lake-core-2", "port": 8443, "impl": "duckdb"},
    plan={
        "soak_hours": 48,
        "rollback_window_hours": 72,
        "max_divergences": 0,
        "min_parity_rows": 50,
    },
)

runner.advance()  # declare            incumbent conformance
runner.advance()  # shadow-start       candidate conformance, backfill
runner.advance()  # dual-write         production now writes through backend.writer
runner.advance()  # parity-compare     tables + queries; refuses on any drift
# ... 48 hours later ...
runner.advance()  # soak
runner.advance()  # cutover            registry row flipped, canary green, old stopped
runner.rollback("canary latency regression observed on the candidate")  # or keep going:
runner.advance()  # rollback-window    (after 72 h)
runner.advance()  # decommission-check refuses while a unit file or env var still names the old product
runner.advance(closure={"adr_ref": "docs/adr/0005-swap-procedure-and-conformance.md"})
```

Run 1 in the test stops at the rollback and checks the registry text is byte-identical to the
start and that a write made after the flip was replayed into the incumbent. Run 2 goes through to
decommission and close. A third test writes one row to the incumbent behind the mirror's back and
shows `parity-compare` refusing until the gap is reconciled.

## Rehearsal on the lab-in-a-box (P9.2)

`compose/lab-in-a-box/rehearsals/swap-lake-query.sh` runs while the smoke test has the stack up
(nightly). It drives `SwapRunner` with `LakeBackend` (driver: `homelabnext/swap/rehearsal.py`):
the incumbent is the built-in fake lake seeded with a deterministic dataset, the candidate is
the box's Trino over the Lakekeeper catalog (`homelabnext.conform.adapters.lake`, a scratch
namespace per run). It runs `declare` through `cutover` (zero-hour soak and window: this is a
rehearsal), checks that the flipped route answers from the candidate with the incumbent's
results, then rolls back and checks that the registry file is restored byte for byte, the route
answers from the incumbent again, and the record validates (`hnx swap record --verify`). The
record, its evidence, the registry, the flip plan and `rehearsal.json` land in
`<report-dir>/swap-lake-query/`. The unit tests run the same driver on two in-memory lakes and
the wrapper against a loopback stand-in for Trino and the catalog.

## Driving a real swap

`hnx swap advance` uses the `ManualBackend`. Gates that need a real system are satisfied by
attestation files, JSON containing `"ok": true`, whose hashes are written into the evidence:

```sh
hnx swap start --record swaps/s1.swap.json --capability cap:lake-query --from trino-lake \
    --to duckdb-lake --service lake-query --registry services.yml --to-host lake-core-2 --to-impl duckdb
hnx swap advance swaps/s1.swap.json --dry-run
hnx swap advance swaps/s1.swap.json --attest conformance-old=old.json
```

Attestation names: `conformance-old`, `conformance-new`, `shadow`, `mirror` (may carry
`unresolved`), `parity` (may carry `rows_compared`), `canary`, `old-stopped`. The registry flip and
the decommission scan are real, not attested. For a swap you run often, write a `Backend`
subclass instead; the interface is a dozen small methods returning `Outcome(ok, detail, data)`.

The soak and the rollback window are measured from transition times, so the clock is guarded.
`--now TIME` (advance, rollback) overrides it only together with `--rehearsal`, and every
transition it writes carries the actor `<actor>@rehearsal-clock`, so a rehearsed record says so.
No clock may read earlier than the record's last transition (the runner refuses, exit 1), and
`hnx swap record` reports a record whose transition times go backwards as invalid.

## Limits

* The record is a single file; two operators advancing the same swap at once is not guarded
  against. Use one driver per swap.
* The parity tools compare what you ask them to. A query set that misses a table is a gap in the
  swap test, not in the tool.
* Real traffic mirroring, component start/stop and DNS propagation are SERVER and not implemented.
* A crash after the primary committed a batch but before its park record reached the journal
  loses that batch for the secondary: the primary's source mark has moved, so the reader does
  not send it again. Closing this window would need an intent record before the primary write.
* Evidence files are `0600` and may hold rows (abandoned writes) and the rollback reason. Keep the
  evidence directory (`<swap>.evidence/`, or `--evidence-dir`) out of synced or
  git-tracked directories; only its sha256 hashes belong in the record.
