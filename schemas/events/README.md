# schemas/events

A CloudEvents 1.0 compatible envelope plus the event types of the **reaction seam** (the chain from
detection to decision to swap). Other event families are added later as separate files.

| Schema | Type (`type` field) |
|---|---|
| `envelope.schema.json` | any event |
| `alert.created` | `homelabnext.alert.created` |
| `case.opened` | `homelabnext.case.opened` |
| `proposal.created` / `proposal.decided` | `homelabnext.proposal.created` / `.decided` |
| `task.queued` | `homelabnext.task.queued` |
| `decision.requested` / `decision.returned` (1.1) | `homelabnext.decision.requested` / `.returned` (1.1 adds `tier_used: agent`, an approval by an agent approver the broker manifest admits; 1.4 adds `tier_used: policy`, a written policy's, ADR-0069) |
| `scope.denied` | `homelabnext.scope.denied` (a writer tool was refused for an out-of-scope target; `docs/scope.md`) |
| `deploy.changed` | `homelabnext.deploy.changed` (a component was released or deployed: versions and the changelog's changes; `homelabnext.events.deploy`, checklist F-15) |
| `status.observed` | `homelabnext.status.observed` (one status observation, `schemas/status/observation.schema.json`; collectors publish it, the status hub consumes it: `docs/status.md`, ADR-0013) |
| `agent.activity` | `homelabnext.agent.activity` (one agent activity event, summary tier only: `schemas/status/agent_activity.schema.json`; the detail tier never goes on the bus: `docs/status.md` section 6) |
| `project.changed` | `homelabnext.project.changed` (a project, step or task changed: one event per item version, id from `<uid>:v<n>` or `wp:<id>:v<lockVersion>`; `docs/projects.md`, ADR-0020) |
| `agent.job.failed` (1.1) | `homelabnext.agent.job.failed` (an agent job in the orchestration controller's queue failed for good: run id, agent key, failure `reason` (= the controller's `failure_class`), `resubmits` in its retry lineage; 1.1 adds `failure_class`, `retried_by_run_id` once retried, `auto_retry_scheduled` and `profile_revision_drift` only when true; source `svc:llm-orchestrator`; StackStorm's A02 resubmits it, bounded: `docs/stackstorm.md`) |
| `agent.memory.consolidated` (draft) | `homelabnext.agent.memory.consolidated` (what one memory-consolidation pass did: counts per reason and per refusal class, pending, expired and dropped transcripts, headroom and the size ratio; names and numbers only, labelled `red`; nothing emits it yet: ADR-0050) |
| `agent.job.started` | `homelabnext.agent.job.started` (an agent job started running: run id, agent key, `attempt` 1, priority, lane, queue wait, and the retry lineage fields only when they hold; closed, names and numbers only) |
| `agent.job.accepted` / `agent.job.rejected` | `homelabnext.agent.job.accepted` / `.rejected` (a run that exited cleanly met, or failed, its profile's acceptance contract, `docs/orchestration-controller.md`: run id, agent key, profile revision, lane, contract `mode` (shadow or enforce), `checks_failed` (check ids only), `verdict` (page, no-page, could-not-measure or none, parsed from the answer's VERDICT line) and `resubmits`; no finding, answer or message text; a run whose checks could not be measured publishes neither; StackStorm's N02 and N04: `docs/stackstorm.md`; `agent.job.failed` 1.5 adds the reason `rejected` for an enforce-mode reject) |
| `agent.job.finished` | `homelabnext.agent.job.finished` (the usage record of an agent job that reached a terminal state, any outcome: run id, profile, lane `real`/`shadow`, outcome and failure class, attempts and cloud fallback, backend and model role, queue/start/finish times, input and output **sizes**, the usage file's token counts and cost, tool names with call counts, and the `gateway_tag` that joins the gateway's per-turn records; names, counts and sizes only, every object closed so no text can ride along; source: the controller's service id (`svc:orchestrator`; the private controller's `svc:llm-orchestrator` is accepted beside it for one release, ADR-0026 decision 16, and `agent.job.finished.controller.json` keeps it to show the overlap), pinned by the consumer's configuration; the status hub's Orchestration page: `docs/orchestration-telemetry.md`) |
| `schedule.fired` | `homelabnext.schedule.fired` (a named schedule fired; a StackStorm CronTimer builds it, id from schedule and time; a scheduled workflow pack triggers on it: `docs/stackstorm.md`) |
| `ops.alert.firing` | `homelabnext.ops.alert.firing` (one firing episode of a metrics alert, names only: the alert reference, name, instance, severity label and start time, never an alert's text; source `svc:metrics`; StackStorm's D01 starts a diagnosis agent: `docs/stackstorm.md`) |
| `swap.step` (1.1) | `homelabnext.swap.step` (steps 1..9 of the swap procedure; 1.1 adds the nine step names of the swap record, `homelabnext.swap.events` builds them from a record) |
| `agent.honeytoken.seen` (1.1) | `homelabnext.agent.honeytoken.seen` (a planted honeytoken or one of the lab's own credentials was on its way out of the lab: reason, decoy id, kind, component, trace id, profile, role or action; never a value or a digest; `hnx honeytokens collect` makes it from the gateway's usage records, ADR-0047 decision 10; 1.1 adds the component `svc:lake-query`, whose `action` is the table `hnx honeytokens lake` found the value in, `docs/honeytokens.md`) |

Envelope: `specversion` (`"1.0"`), `id` (idempotency key; redelivery of the same id is harmless),
`source` (a `svc:`/`cap:`/`profile:` logical id, never a URL), `type`, `time` (RFC 3339), optional
`subject`, `severity`, `datacontenttype`, `dataschema`, `correlationid`, and `data` (object).
Extension attribute names are lower-case alphanumeric (CloudEvents rule), so new ones are additive.
Enrichment (`homelabnext.events.enrich`) sets three declared, optional extensions: `assetid`
(`svc:`/`guest:`/`host:` id), `assetowner` (team slug) and `assetcriticality`
(`low`|`medium`|`high`|`critical`).
These three were added at envelope 1.1 (1.0 declared none of them): the envelope's `$id` moved to 1.1
and every event type's schema refers to it by that id, so each type took its next minor (a type's
schema at a lower minor still refers to the envelope it was published against, and its frozen copy
keeps resolving it). Envelope 1.2 adds two more optional extensions (ADR-0033): `tlp`, the event's
TLP 2.0 label in its canonical spelling (absent reads `red`: `homelabnext.events.envelope.event_label`),
and `derivedfrom`, the ids of the events or records it was derived from; every type took its next
minor again to refer to it. `agent.job.finished`'s `dataschema` stays the 1.0 id: it names the data contract
as first published, which a 1.0 producer still sends.

Every type here gets a publisher and a consumer contract test automatically
(`tests/events/test_contracts.py`, parametrized from this directory); `tools/contract_coverage.py`
fails the build when a type has no passing pair, so a new type needs at least one example and one
negative to land.

Each type schema is `allOf [envelope, {type: const, data: ...}]`: a publisher sample must satisfy both.
Detections are referenced by `det:` id, never by an engine rule number; evidence tables by `table:` id.
Evolution is additive within a major version (see `tools/schema_check.py`).
