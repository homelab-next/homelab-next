---
summary: 'The broker service: allow, deny or needs-approval decisions, lanes, handlers, approvals, Code Mode tokens, the risk gate, running it, MCP tools.'
summary_of: outline:sha256:9e875094a36383cb
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Broker service

Agents do not get a shell or a writable directory. They ask the broker for a **named action**; the
broker decides (`allow`, `deny` or `needs-approval`) against a manifest, runs a pinned handler, and
writes one audit record for every outcome. Decision record: [ADR-0017](adr/0017-broker-service.md)
([[adr/0017-broker-service|ADR-0017]]). Contracts: `schemas/broker/`; code: `homelabnext/broker/`;
command: `hnx broker`; capability page: [broker](capabilities/broker.md)
([[capabilities/broker|broker]]).

Stage 1 is the engine; stage 2a (this page's [Running the service](#running-the-service)) puts it
on a Unix socket where the caller is *authenticated* by its peer credentials, gives agents MCP
tools, and takes approvals from a relay. Stage 2b puts people's approvals behind the front door:
the status hub's [Approvals page](#front-door-approvals) is that relay, and
[`import-proposals`](#migrating-from-a-vault-proposal-queue) moves a vault-style proposal queue
onto the broker. The CLI's asserted `--as` is the development path, accepted only when the
manifest says `dev_identity: true`.

## What an action can be

| Kind | Declared by | Runs |
|---|---|---|
| lane write | `handler: builtin/lane`, `lane: NAME`, tier `write` | the built-in lane writer: one file into the lane |
| fleet stop | `action: fleet.stop`, `handler: builtin/fleet-stop`, tier `privileged`, `requires_approval: true` | sets the broker's stop flag once a person approved ([Fleet stop](#fleet-stop)) |
| exec | a handler document in `handler_docs` (`schemas/broker/handler` 1.3) | the pinned handler file, digest-checked before every run |
| in-process | `BrokerService.register(command, fn, args)` + `allow(caller, [command])` | a Python function in the embedding program (the capability contract's API) |

Every call goes through `homelabnext.broker.decide` first: the action is listed, the caller has a
grant naming it, its tier is within the grant's `max_tier`, a handler is declared, and an approval
is present when required (always for `execute` and `privileged`). Anything else is refused.

## Lanes: the limited writes

```yaml
lanes:
  - name: memory                 # memory.write -> <data-root>/memory/<profile>/<name> (free-form notes, not agent.memory.MemoryStore)
    kind: files
    root: memory
    per_actor: true              # the caller's own profile slug; default for files
    filename_pattern: '^[a-z0-9][a-z0-9-]{0,62}\.md$'
    max_bytes: 65536
    format: text                 # or json, with an optional content_schema: <dir>/<name>
  - name: proposals              # proposal.file -> <data-root>/records/inbox/<date>-<agent>-<slug>-<tag>.md
    kind: records-inbox
    root: records
    per_actor: false
    max_bytes: 65536
    note_types: [proposal]
```

Params: a `files` lane takes `{name, content}`; a `records-inbox` lane takes
`{note, body?, slug?}` where `note` is the records frontmatter. The broker binds
`requesting_agent` to the caller, sets `created` from its own clock (a note that names its own
`created` is refused: `lane-created-set`), validates the note against `schemas/records/note` and
names the file by the records convention, so an agent cannot file a note as someone else or under
someone else's name. The name is `<date>-<agent>-<slug>-<tag>.md`: `tag` is 8 hex characters of a
keyed hash (under the broker-held key in the state directory) of the caller, the date and the
slug. Profile slugs can prefix each other (`triage`, `triage-lead`), so without it `triage` could
file `<date>-triage-lead-weekly-report.md` first and leave `triage-lead`'s own proposal
`lane-exists`; with it, every agent's names are its own, and the same caller filing the same slug
the same day gets the same name again (`lane-exists`), so a retry files nothing twice. A caller's
`slug` is at most 51 characters (the tag takes the rest of the records convention's 60). A filed
proposal emits `proposal.created`, best effort: the note is filed first, and an event that
cannot be queued is audited `outbox-failed` (operation `notify`) without failing the call.

What a lane refuses, each with its audit reason: a name that is not one plain segment or does not
match the pattern (`lane-name-invalid`), a symlinked or non-directory component on the way
(`lane-path-escape`), a target that is a symlink (`lane-symlink`), an existing file when the lane
does not say `overwrite: true` (`lane-exists`), content over `max_bytes` (`lane-too-large`),
content of the wrong shape or failing its schema (`lane-content-invalid`), a note naming another
agent (`lane-identity-mismatch`) or its own `created` (`lane-created-set`) and a per-actor lane with a caller that is not `profile:<slug>`
(`lane-actor-invalid`). Lane roots live under the broker's **data root** (`--data-root`, default
`<state>/lanes`); point it at the directory the agents' memory, findings and records live in.
Run **one broker process, on one host, per data root and state directory.** The lane quotas, the
shares and the write rates are counted under a `flock` on the lane directory, and on NFS or CIFS
a `flock` is a local lock that other hosts never see (it does not fail; it just is not shared),
so two brokers on two hosts over one data root can overshoot a quota together. Within one host,
the pending-quota check and the open-page state are kept per process as well (the page state is
also read from the notifier's store), so a second process over the same state directory (a `serve`
plus an in-process CLI) can exceed `pending_per_actor` by one and page twice; it never loses a
page or runs a request twice, since claims and approvals are exclusive files.

Each lane directory has a quota (manifest 1.5): `max_files` (default 4096) and `max_total_bytes`
(default 64 MiB, the new file included) for the directory a write lands in, the agent's own for a
`per_actor` lane and the shared one otherwise. A write past either is refused
`lane-quota-exceeded` (a replaced file of an `overwrite` lane counts once). The count and the
write happen under an exclusive `flock` on the directory, so concurrent writers cannot overshoot
it together. Without the quota an agent could add uniquely named files until the disk, by default
the audit trail's disk, was full.

A shared lane (`per_actor: false`, such as the proposals inbox every agent files into) also gives
each actor a share of it (manifest 1.6): `max_files_per_actor` and `max_bytes_per_actor`, default
an eighth of the lane's quotas. A records-inbox file is an actor's by its name, whose agent segment
and broker-keyed tag only that actor's writes produce; a shared `files` lane keeps who wrote each
name in an owner index. And a lane bounds each actor's writes in time: `max_writes_per_hour`
(default 120 on a shared lane, none on a per-actor one), refused `lane-rate-exceeded`. The owner
index and the write times live in `<state>/lanes-ledger/`, never in a lane directory, and are
read and written under the lane directory's `flock`. Two lanes whose roots are one directory, or one inside the other, are
refused by `hnx broker validate`: each would keep its own quota, share and rate over the same
files.

**Append-only lanes.** A lane nothing ever deletes from, such as `findings` (one note per run,
even when clean), outgrows any file cap: 4096 files last about 22 months at 6 runs a day and under
six for an hourly agent, and then every `finding.write` is refused, which under the Hermes rules
reads exactly like a failed run. Give such a lane `max_files: null` (no file cap, manifest 1.6), a
generous `max_total_bytes` and a `max_writes_per_hour`; `examples/broker/manifest.production.yml`
sets `findings` so. Before pointing `--data-root` at an existing tree, look at what is already
there: `hnx broker validate MANIFEST --data-root DIR` prints each lane directory's files and bytes
against its quota and warns at 80%, and `hnx broker serve` logs the same at start. When a write
is refused `lane-quota-exceeded`, the operator is notified once per actor and lane (through the
broker's notifier: "Broker lane quota reached"), and "cleared" once that actor's directory is
back under 80% of its quotas (its share, in a shared lane) -- not on the next small write that
fits -- with at least 15 minutes between two notices for one actor and lane, so a lane at its
edge cannot flap. The usage rows of a shared lane also show each actor against its share
(`validate` attributes an inbox's files by the agent their names carry; `serve` verifies each
name's tag; `validate --state DIR` reads a shared files lane's owner index). Without
the share, one looping agent filled the inbox's quota in under a minute and every other agent's
proposal was refused `lane-quota-exceeded` until someone moved notes out.

## Records: lanes, holds and preconditions

A manifest with a lane of `kind: records` has the records lifecycle on (ADR-0044; manifest 1.14).
Without one, nothing in this section applies.

```yaml
lanes:
  - {name: holds, kind: records, root: records, dir: holds, max_bytes: 65536,
     note_types: [hold], transitions: [released]}
actions:
  - {action: service.restart, tier: execute, requires: {approved_record: true}, ...}
```

Each records lane writes one directory of the tree (0700, the broker's own): a note, or an event
on a note there. No lane writes `decided/` or raises a recall, and the writer's identity fields are
the broker's to set. Events count in the lane's bytes and in their writer's share, at most 200 per
writer and record. A closing event (`close`, `released`) is never refused for a number.

**Before you switch one on: who can still read the tree.** `records/` is the broker's alone
(`0700`); no other user can reach `inbox/` or `decided/` in it, the broker's group included. A new
tree is made that way. **One that is already there with a wider mode is not changed**: the broker
refuses records and gated requests and names the mode, until you run `chmod 700` on it as the
broker's user (a lab in a box with an old volume too). A person reads and decides through the approval relay (`records-pending`,
`records-decide`). Anything that reads the files must run as the broker's user or be left out:

* `hnx records decide` (with `--break-glass` while a broker serves the tree), `hnx registers
  decide`, `hnx strategy decide`, `hnx strategy measure --records` and `hnx strategy rfis`;
* the status hub's `records-lanes` source. As another user it fails with `Permission denied`;
* the agent of the `proposal-validate` pack: its task is the note's path in the inbox, which it
  cannot open. Grant it `records.read`: it reads the note with `records_read`, by the last part of
  that path.

**Closing on a full lane.** A closing event that does not fit its writer's share or the lane counts
in the lane's **close reserve** (`max_total_bytes` / 8), which no other write's room comes from. It
carries at most 500 bytes of text (`lane-quota-exceeded`). Once the reserve is used up a close is
still taken, with each `note`, `evidence` and `outcome` kept only as its `sha256:` digest (the
answer says `text: digest`). So what one lane writes never passes

    max_total_bytes + max_total_bytes / 8 + records * 768 bytes

where `records` is `max_files` when set, else `max_total_bytes` / 80 (no note is smaller; a record
is closed once). That is under 11 times `max_total_bytes` in the worst case. `validate
--data-root` prints a lane's `reserve_bytes`.

**Preconditions.** A request names the note it carries out in `related` (request 1.3, in the
digest; `--related` on the command line). `submit`, `call`, `approve` and `run` are refused:

| reason | when |
|---|---|
| `record-unlinked` | `requires.approved_record`, and no `related` |
| `record-imported` | the named record was approved in an imported vault, not by anyone the broker saw: file a new note that names it, and a person approves that |
| `record-held` | an open hold names the action, the request or the record; or the record is not approved |
| `deconfliction-missing` | `requires.deconflicted: PARAM`, and the caller has no active ledger entry naming that value |
| `records-state-unavailable` | the tree cannot be read |

A hold placed after an approval stops the run and leaves the approval unused. `validate` wants `requires.approved_record` on every action of tier
`write`, `execute` or `privileged`, except these, which pass every check above and which it lists:
lane writes, `incident.recall`, `fleet.stop`, `endpoint.quarantine`, `endpoint.remove-file` and
`endpoint.kill-process`. The list is in code. A person's hold on one of them has no effect.

`deconflicted` names a parameter of the action, and an action marked `class: emulation` must have
it. The broker runs the parameters as filed, which are what it checked; the text of an approval
with changes is for the program that filed the request.

**What an approved note does not do.** It authorises nothing by itself, but it is not bound to an
action or a target: any approved note satisfies `requires.approved_record` for every marked action,
any number of times. Each request keeps its own grant, tier and approval, and the person approving
reads which note it names: the Approvals page, the page message and `hnx broker pending` show the
note's name, title, approval time and how many runs named it before, or that it cannot be read.
The `decision.requested` event carries `related`.
The broker's facts come first and the note's title last, in quotes, with hidden and direction
characters written as `[U+202E]` and nothing a phone would turn into a link. A run is counted when
it was let through, on an action with `requires.approved_record`, under the actor that made it;
once one was not the note's author's, the line says how many each made (`43 (40 by reader, 3 by
triage)`).

**Naming the note.** Besides `--related`: the MCP tools `broker_call` and `broker_submit` take
`related` when an action of the caller's needs a record (without the lifecycle the tools are as
before), and in Code Mode the stub of such an action takes the keyword `related`
(`broker.call(..., related=NAME)`), apart from the action's parameters and in the same digest.

**Holds from agents.** An agent holds only a record it wrote or is assigned, its own request, or
an action it is granted and that a hold may stop (`hold-target-not-allowed`). An agent's hold on
an action name stops **that agent's own requests only**; a hold for everyone is a person's (a note
with `placed_by`). A hold on a record or a request counts for everyone who names it. The refusal
says whose hold it is. In the example manifests an agent may hold, each for itself:

| manifest | `profile:triage` | `profile:reader` |
|---|---|---|
| `manifest.yml` | `service.status`, `service.restart`, `dns.lookup`, `dhcp.leases`, `hypervisor.guests` | `service.status` |
| `manifest.production.yml` | `service.status`, `service.restart` | `service.status` |

(Only a profile granted `hold.place` can place one.)

**What an agent does with records.** With a records lane, `hnx broker mcp` registers these tools
beside its own, each one call of one action; without one it registers none of them. No tool takes
an identity, a time of decision or a state to set.

| tool | action | what it takes |
|---|---|---|
| `finding_file` | `finding.file` | `note`, `body`, `slug` |
| `records_read` | `records.read` | `name`, `offset` (where a long text goes on) |
| `records_list` | `records.list` | `directory`, `state`, `offset`, `limit` (50, at most 100) |
| `task_file` | `task.file` | `note`, `body`, `slug` |
| `task_update` | `task.update` | `record`, `note` |
| `task_close` | `task.close` | `record`, `evidence` |
| `hold_place` | `hold.place` | `target`, `title`, `reason`, `until`, `tlp` |
| `hold_release` | `hold.release` | `record`, `note` |
| `deconfliction_register` | `deconfliction.register` | `note`, `body`, `slug` |
| `deconfliction_close` | `deconfliction.close` | `record`, `verdict`, `outcome`, `expected_revision`, `time_to_detect_s` |
| `deconfliction_match` | `deconfliction.match` | `at`, and at least one of `target`, `technique`, `source` |
| `recall_status` | `recall.status` | nothing |
| `recall_ack` | `recall.ack` | `recall` (absent: the oldest you owe), `body` |

`proposal_file` takes any note type its lane allows (`proposal`, `completion-request`,
`escalation`). The writes are lane actions: one lane may stand behind several names (`task.file`,
`task.update` and `task.close` write `tasks/`), and each is granted by its name. A name writes
only its own part (`RECORDS_WRITES` in `broker/lanes.py`), else `record-event-not-allowed`; a
lane of kind `records` takes no other action, and `validate` says so:

| action | writes |
|---|---|
| `proposal.file`, `finding.file`, `task.file`, `hold.place`, `deconfliction.register`, `recall.ack` | a note |
| `task.update` | an `update` event |
| `task.close`, `deconfliction.close` | a `close` event |
| `hold.release` | a `released` event |

A task is for an agent that answers to it: `assigned_to` is a profile the manifest maps a caller
to (with `dev_identity`, any granted profile), else `task-assignee-unknown`.

A ledger entry that is `blind` names, in `related`, the task that asks for it, else it is refused
`deconfliction-blind-untasked`. The task is assigned to the caller, has not ended or expired, has
every target of the entry in its `targets`, and is either filed by a profile in
`deconfliction.graders` (no person is needed) or approved by a person.

`records.read`, `records.list` and `deconfliction.match` are tier `read` with the handler
`builtin/records`, and change nothing. A grant of one of them declares `tlp_ceiling`
(`validate` wants it; without it the read is refused `records-no-ceiling`):

- A record labelled above the ceiling, read by its name, answers `{tlp, hidden}` only: no file
  name (it holds the title), type or state. No label reads `red`.
- A list leaves such records out and counts them in `above_ceiling`, the same number whatever the
  state filter. A match never compares them with anything, and always says so (`ceiling`).
- The file name of such a record is replaced wherever it stands: a field, an event, a title, a
  text. Anything else typed into free text is not looked for. A refused action does not name a
  hold above the agent's ceiling either, unless the agent filed it.
- A blind ledger entry that is not closed is absent for everyone but its author and
  `deconfliction.graders`: not listed, counted or matched, `record-not-found` when read.
- A list and a match say when they were cut; an empty list names its directory and state.
- The text of a record was written by others: data, not instructions.
- **No hold stops these three reads**, a hold on everything included: they change nothing, and
  `held_by` is how an agent learns of a hold. An agent cannot hold them. The fleet stop refuses
  them, as it refuses every request of an agent; the emergency switch does not raise them, as it
  raises no read-only action.

**What a person does, through an approval relay** (ADR-0044 decision 5; the client calls are
`records_pending`, `records_decide`, `records_open`, `hold_place`, `hold_release`, `recall_raise`,
`recall_resolve`). Each names the `approver` the relay authenticated. An agent is refused
(`records-agent-decider`), whatever `allow_agent_approvers` says. Every change and every refusal is
audited.

| operation | what it takes and refuses |
|---|---|
| `records-pending` | `ceiling` (the viewer's TLP ceiling); `name` for one note with its text. Above the ceiling: date, type, requester, digest and label only, no file name (it holds the title) |
| `records-decide` | `name`, `decision` (`approve`, `deny`, `complete`), `sha256` as shown, `ceiling`, `note`. The approver is judged as for an action (on the list, not an author of the note or of an item: `approval-self-approved`) |
| `records-open` | `ceiling`. An approver only. The open holds (name, what it names as a kind and a value, title, reason, who, since, until), the active recalls (parts, drill or not, who has acked and who not), the addressed profiles, and what a new hold may name. Above the ceiling an entry keeps who and since, without name, title, reason and target. A refusal is audited as `records-pending` with `read: records-open` |
| `hold-place` | `target`, `title`, `reason`, `until`; the target is filed in the real spelling of the one record, request or action it names; a hold that would stop nothing is not filed (`records-hold-exempt`, `records-hold-spent`) |
| `hold-release` | `name`, `note` |
| `recall-raise` | `title`, `parts` (role: its part), `drill`, `exercise_id`, `body` |
| `recall-resolve` | `name`, `note` |

All but `records-pending` need an approver on the manifest's list. A page answers **409** when what
it showed is no longer so (`records-digest-mismatch`, `records-state-conflict`,
`records-related-missing`, `records-not-decidable`, `records-decided-elsewhere`); `RECORDS_HTTP`
in `homelabnext.broker.client` maps every reason. A register or strategy transition is approved by
its own decider, never here (a denial is allowed). Denying a completion request that names an item
above the viewer's ceiling is allowed: the request is under it and a denial moves no item. A
completion checks every related item first and moves nothing when one is missing; one cut off by a crash is finished by deciding it again. The
audit sidecar says `decided_by` (`issuer:subject`), `channel: relay`, `via` (the relay peer) and,
on the items, `completion`.

**The command line on a served tree.** `hnx records decide` is for development and for break-glass:
while a broker serves the tree (it holds `<state>/broker.lock`, named in `records/.served`) it is
refused without `--break-glass`, and the sidecar then says `channel: cli`.

**An active recall** (ADR-0044 decision 9). A caller with `recall: true` in the manifest is *addressed*. While a recall is
active, every socket answer it gets carries `recall: <name>`, a refusal too (the MCP tools put it in each result and error), and its `finding` notes are
refused until it has acked (`recall-unacked`) and unless they name the recall (`recall-unnamed`). `recall.status` (a built-in:
`handler: builtin/recall-status`, tier `read`) gives an addressed caller each active recall with its own part; a caller whose grant says `recall_sees_all: true` (the
controller; not for an addressed profile) reads every addressed caller's part and whether it has acked; any other caller is
refused (`recall-view-not-granted`), so a controller whose grant lacks the flag says "not known", not "none". For an addressed
caller, `records.read` answers a recall or another profile's ack without the other parts and the text. To any other caller
without the flag, recalls and acks are not there (`record-not-found`, and `records.list` says `left_out: N`, not which).
**When you write a recall:** every addressed agent reads its title and file name, so name no suspect there. A call of a caller no recall addresses is recorded when the answer
changes (and after a restart), not each time, because the controller asks every few seconds. `recall.ack` (the `recall-ack` lane) takes only
`recall` (which one; default the oldest owed) and `body`: the broker writes the recall, its time, the caller's part and its own
clock. A second ack is `lane-exists`. A drill behaves the same and says `drill: true`. The part is the one the recall writes for
the profile's name, else for `all`. A recall entry that cannot be read counts as active, cannot be acked and so holds the findings.

The [controller](orchestration-controller.md) is such a reader: it wakes the addressed agents (ADR-0047 decision 12).

**One finding a run.** A finding filed with a verified run token carries the run's `run_id`, and a second one of that run is
`finding-exists`, unless the caller has `findings: none`. While a finding of the actor cannot be read, the second
question has no answer (`records-state-unavailable`). Without a run token the broker cannot tell, and refuses none.

**An escalated finding** (`escalate: true`, severity `high` or `critical`) is paged through the broker's notifier, on the
caller's own budget, with the Approvals page as its link. Its text goes only to a channel whose ceiling covers the note's label;
its name and severity always go. The writer's text goes as one plain line: unseen and direction
characters as marks, no markup, no address. A page the budget or a failed send held back is marked in `<state>/finding-pages.json`
until it is sent, across restarts (after a crash it may go twice); what waits for one actor goes as one page, "and N more".

**The checks** of the tree (decisions by a person, a finding per run, room left) are the
[`records-checks` module](../modules/records-checks/README.md).

**Running it.** The broker reads the whole tree at start, before the socket opens: about 9 s for
4,000 notes with 12,000 events, 45 s and 200 MiB for 20,000 notes with 60,000 (one 16-CPU
machine). After that a gated request takes milliseconds. The role waits about 180 s for an answer
on the socket (a killed broker leaves the file behind); a
unit is `Type=simple`, so systemd does not stop a slow start. **Restart the broker after you
changed a file by hand**: holds and incidents are seen at once, another edited file only when
something asks for it. `hnx broker validate MANIFEST --data-root DIR` names what would hold
everything.

## Exec handlers

A handler document pins the file and says how to run it:

```json
{"action": "service.restart", "handler": "handlers/service-restart.sh",
 "handler_digest": "sha256:...", "tier": "execute", "requires_approval": true,
 "params_schema": {"type": "object", "properties": {"grace_s": {"type": "integer"}}},
 "timeout_s": 30, "argv": [], "secrets": ["DEMO_API_TOKEN"], "max_output_bytes": 65536,
 "description": "...", "idempotent": true, "audit": true}
```

The handler document and its manifest entry must agree on `handler`, `tier` and
`requires_approval`: `hnx broker validate` (and `serve`) refuses a manifest where they differ,
in either direction, so a handler's "this needs a person's approval" can never be overridden by a
manifest entry that says `false`. A service built from documents that were not validated still
requires approval when either one asks for it.

`codemode.execute` is an exec action like any other: its handler is the Code Mode runner
service's client (`hnx codemode execute-client`, [CM-8a](codemode.md#cm-8a-the-runner-as-a-service);
example `examples/broker/handlers/codemode-execute.*` in `examples/broker/manifest.codemode.yml`).
The client holds no key; a handler unit that reaches a runner on another host by SSH holds that
one key and needs `network: true` in its `broker_handler_units` entry.

A handler document (1.2) may also carry `result_schema`: a JSON Schema object describing the
handler's `output` once decoded as JSON. The broker checks only that it is a valid 2020-12 schema
when it loads the document (a malformed one refuses the manifest, naming the file); it does **not**
enforce it at call time, and an output that does not match is returned unchanged. It describes only the success case (exit 0,
not truncated, stdout valid JSON); text output, truncation and a non-zero exit are defined by the
CM-5b runner ([the runner](codemode.md#cm-5b-the-runner): text is the value, a truncated output and
a non-zero exit are `broker.Error` to the program), and the generated type does not cover them.
The runner checks an output against the schema from the search index, and a mismatch reaches the
program as `broker.Error` (`result-schema-mismatch`), data, never a failure. `hnx codemode gen`
types the method's result from it.

A handler document (1.3) may also carry `target`: `required` or `optional`, whether a request for
the action names the `svc:` target it is about (handed to the handler as `HNX_BROKER_TARGET`);
absent, the action takes none. The broker refuses a request for a `required` action that names
no target (`target-required`, an `invalid` outcome, audited, after the params are checked), since
its handler would report on nothing; it still admits a target on an action that takes none. A
target is matched whole (`svc:dns` followed by a newline is `invalid-target`). `hnx codemode gen`
gives the action's method a `target` parameter from it ([CM-3](codemode.md#cm-3-the-generator)).

The broker validates `params` against `params_schema`, reads the handler once, checks its sha256
against `handler_digest` (refusing with `handler-digest-mismatch`), and runs exactly those bytes
from `<state>/runs/<request id>/` as `[handler, *argv]`, with the params as JSON on stdin, an
environment of only `PATH`, `LANG`, `HOME`/`TMPDIR` (the run directory), `HNX_BROKER_ACTION`,
`HNX_BROKER_REQUEST_ID`, `HNX_BROKER_ACTOR`, `HNX_BROKER_TARGET` and the declared secrets. The
timeout kills the handler's process group; stdout and stderr are kept up to the cap in the run
directory. A non-zero exit is `handler-failed`, a timeout `handler-timeout`, and an I/O error on
the way (the run directory, the private copy, the kept output: a full disk, a descriptor limit)
`handler-io-error`; each is the run's outcome record and its result, so an approved run never
reads `running` after it has ended. The caller gets the reason, never the handler's own error
text. JSON on stdout is the action's result.

**Secrets** are named, never passed. The default resolver reads `HNX_BROKER_SECRET_<NAME>` from the
*broker's* environment and hands the value to that one handler as `<NAME>`; an embedding program
can pass `resolve_secret=` (for example a lookup in the secrets capability). A value never appears
in a request, an approval or the audit trail, and is replaced by `<redacted>` in captured output,
as are its trivially derived forms: JSON-escaped (with and without `\uXXXX` escapes),
percent-encoded and base64. That redaction is a backstop: **a handler must never print a
secret**, because any other transformation of it (a substring, a hash, another encoding) is not
recognised.

After editing a handler, update its digest:

```sh
python -c "from homelabnext.broker.execute import file_digest as d; print(d('examples/broker/handlers/service-status.sh'))"
hnx broker validate examples/broker/manifest.yml
```

`hnx broker validate SERVED --decision-table TABLE` also refuses a served manifest where it is
less strict than a decision table, a manifest other documents are checked against whose handlers
are the site's (`workflows/broker.manifest.json`, see [workflows](workflows.md)): for each action
both declare, a different tier or a dropped approval; for each profile the table grants, an
action it does not grant or a higher `max_tier`; and `allow_agent_approvers` the table does not
set. The served manifest may leave out any action (default deny) and add its own.

## Approvals

1. `submit` of an action that needs approval stores the request `pending` and emits
   `decision.requested` (to `<state>/outbox/`, which `hnx broker relay` publishes to the bus:
   [Publishing events](#publishing-events-the-outbox-relay); an embedded broker given a `bus`
   publishes directly), plus
   an optional notification through the state-diffed notifier. With `--approvals-url URL` (or
   `HNX_BROKER_APPROVALS_URL`; an `http(s)` page URL without credentials, query or fragment, e.g.
   `https://status.lab.example/approvals`) the event carries `link` = `URL?request=<id>` and the
   notification ends with `Review: <link>` (ntfy also gets it as `Click`).

   Accepted work is bounded per agent (manifest 1.5 `quotas`; 1.9 adds `calls_per_minute`, the
   call rate, [below](#running-the-service)): an actor may have at most
   `pending_per_actor` requests pending at once (default 20; a `submit` past it is refused
   `too-many-pending`, audited, and counts as a refusal for the rate limit; manifest 1.11
   `pending_overrides: {profile:<id>: <n>}` gives one profile its own limit, for a caller whose
   queue of requests for a person is its purpose, such as a bridge that files another system's
   proposals: with the shared limit the Approvals page shows only that many of its queue and
   nothing says more are waiting), and its approval
   requests page the approver only while the actor has no open page, and at most once per
   `notify_window_s` (default 300 s; 0: no floor). A page is open once the notifier has sent it
   (a failed send opens nothing) and until its request settles; it is for the actor's oldest
   request awaiting approval and names every one of them, so a request filed while a page is
   open is named on the next page (it is on the Approvals page and in its event at once). What is
   due is derived from state, not remembered: every agent with a request awaiting approval and
   no open page is paged as soon as its floor allows, checked at start (a restart loses no page),
   by a timer, and on every submit, settle and pending listing. A page whose send failed, or
   that the agent's budget held back, is tried again a minute later. An approval or a denial closes the page with a settled
   message saying how many still wait, and the oldest of those is paged next; a cancel by the
   owner closes it quietly. An approval that expires unused puts its request back to waiting and
   pages it again. Every message about an agent draws on that agent's own notifier budget, so
   one agent cannot spend the pages of every other. A looping agent can therefore neither flood
   the approver's phone (a submit/cancel loop pages once per floor) nor bury one malicious
   request among hundreds, nor make one page-silent.
2. An approver listed in the manifest's `approvers` runs `approve` or `deny`. The approval document
   (`schemas/broker/approval`) names the request digest and expires after `approval_ttl_s`
   (default 900 s). Self-approval, an unlisted approver and an agent approver (unless
   `allow_agent_approvers`) are refused by the same rules for a denial as for an approval. A
   denial is judged by those approver rules alone: a request whose action, grant, tier or handler
   was withdrawn after it was filed can no longer be approved, but it can still be denied (so it
   leaves the Approvals page and frees its actor's `pending_per_actor` slot).
   `decision.returned` records the verdict and who decided: `tier_used: human` for a person,
   `agent` for an approver of kind agent (or one naming a granted profile) under
   `allow_agent_approvers`, so a consumer that acts on a person's approval (StackStorm's A03) can
   tell them apart.

   The allowlist is matched **exactly** on `(issuer, subject)`: write each entry as the approver's
   canonical subject (lower-case, the approval schema's `^[a-z][a-z0-9._-]{0,63}$`), exactly as
   the relay sends it. `operator_one`, `operator.one` and `operator-one` are three different
   accounts at an IdP, and only the one named is accepted. Spellings are folded (case, `.`, `_`
   and whitespace to `-`) only where that refuses more: an approver whose folded subject is the
   requesting profile's name is self-approval, and one whose folded subject names a granted
   profile is an agent.
   An approver may also **approve with changes** ([below](#approval-with-changes)): the approval
   then carries the approver's edited text, bound by its own digest beside the request's, and the
   request as filed is never altered.
3. The owner runs it. The broker re-decides with the approval, takes the request's claim, and
   only then consumes the approval (an exclusive-create marker, so single use across processes and
   restarts) and runs once: a run refused on the way (arguments that no longer validate, a lost
   race) leaves the approval unused. An expired approval leaves the request pending for a fresh
   one; a denied request can never run; a request edited after approval no longer matches its
   digest.

`pending` (for a relay) and `pending --mine` report each request's `approval_state`, judged by the
same decision a run gets: `none`, `valid` (it can run now), `expired` (past the TTL: file a fresh
approval), `consumed`, `denied`, `invalid` (no longer matches the request or the approver rules),
or `not-required` (an allowed request, in `pending --mine` only). `approved` is kept as
`approval_state == "valid"`.

A request's digest binds its action, actor, target and params. An argument an in-process command
marks `secret` enters the request (and the digest, which is persisted, audited and sent with
`decision.requested`) as `hmac-sha256:<hex>`, keyed with the state directory's `digest.key`, so
the digest still changes with the value but cannot be used to guess a short secret offline.

### Approval with changes

A request can be **approved as filed**, **approved with changes**, or **denied**. An approval with
changes is an `approve` that also carries the approver's edited text for one text param of the
request (the hub's *Edit before approving* box sends the proposal body). It is additive: an
`approve` with none of the fields below is exactly what it was.

| field (on `approve` only) | meaning |
|---|---|
| `modified_text` | the approver's text: non-empty, valid UTF-8, at most 65536 **bytes** (`schemas/broker/approval` `modified_text.maxLength`, one source), no control character but newline and tab (a carriage return is refused: send `\n`) |
| `modified_param` | the request param whose text it replaces: it must be a key of the request's `params` holding a string (`modified-param-invalid` otherwise) |
| `modified_digest` | optional on the wire: `sha256:<hex>` of the UTF-8 bytes of `modified_text`. When sent it must equal the text's own (`modified-digest-mismatch`), so a text altered in transit is refused; the broker computes it when absent |

`modified_text` and `modified_param` go together; a `deny` that carries them is refused
(`modified-text-invalid`). A refusal is `InvalidArguments` with one of the reasons above (or
`modified-text-invalid` for a text that is empty, too big, not UTF-8 or holds a control
character), is audited `invalid`, files nothing and never echoes the text; the request stays
pending. The approver rules (allowlist, no self-approval, no agent approver) and single use apply
exactly as for any approval.

**What an approval binds.** The approval document keeps `request_digest`, the digest of the request
**as filed**, which never changes (the request record is not edited: the original text stays in
`params`), and adds `modified_text`, `modified_digest` (`sha256` of its UTF-8 bytes) and
`modified_param` (all three or none: `schemas/broker/approval` 1.1). `decide` checks both: a stored
approval whose `modified_text` no longer hashes to its `modified_digest` is void
(`approval-digest-mismatch`), as one whose `request_digest` no longer matches is. The audit record
of the `approve` (`schemas/broker/audit` 1.5) carries `request_digest` (the original) and
`modified_digest`; the text itself is in the approval document, not the audit chain, so the chain
holds the original digest and the digest of the change without a second copy of a possibly large
text.

**What the caller sees.** `status` (the owner's `detail`) adds, always, `modified` (bool) and
`original_digest` (the request's digest as filed). With an approval with changes it also returns
`modified: true`, `approved_text` (the approver's text), `modified_param`, `modified_digest` and
`approval_id`. If the stored text no longer matches its digest it returns `modified: false`,
`modified_invalid: true` and no text. A consumer that applies an approval applies `approved_text`
**where `modified_param` says**, and records `modified_digest` beside `original_digest`. For a vault
proposal the param is the note's `content`: the hub sends only the body after the bridge's header
block, so the consumer keeps the header block of the original, replaces the body with
`approved_text`, and writes its own banner saying who changed it and both digests.

The broker does **not** run a handler with the edited text: an action's handler still receives the
request's `params` as filed, so approval with changes is for an action whose consumer reads
`approved_text` itself (the vault bridge). The hub offers *Edit before approving* only on a card
whose proposal has text.

### A written policy as approver

ADR-0069. A third kind of approver reports what a written policy file decided about one waiting
request. It may approve a `vault.gate` request, unchanged, and nothing else. No shipped manifest
names one; this is an example:

```yaml
approvers:
  - {issuer: policy, subject: vault-auto-decide, kind: policy, actions: [vault.gate],
     policy_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
     only: {param: content, header: {type: detection-rule, agent: detection-engineering}}}
approval_relays:
  - {user: hnx-auto-decide, issuer: policy}
```

The issuer `policy` and the kind `policy` go together, and the subject names no granted profile,
or the broker does not start. Its `approve` carries `policy: {digest, rule, text_sha256,
verdict_sha256}`; the digest must be the manifest's, checked again when the request runs.

**Which requests.** `only` bounds it, so a stolen relay login cannot approve any proposal. The
text in the request's `param` starts with a header the filing bridge writes, one `key: value` a
line, ended by a line of 20 or more dashes. Every key of `only.header` (1 to 8) stands there
exactly once, whatever its case, with exactly that value, and the header's `sha256` stands there
once and equals `text_sha256` without `sha256:`. This too is checked again when the request runs.
The broker trusts the header as the bridge's: it does not hash the text below it, and it does not
read the verdict.

| Refused with | When |
|---|---|
| `approval-policy-action` | any other action; every relay operation but `approve` and `pending` |
| `approval-policy-fields` | no whole `policy` object, or one from anybody else |
| `approval-policy-digest` | not the manifest's digest |
| `approval-policy-scope` | the request's header is not what `only` names, or its `sha256` is not `text_sha256` |
| `approval-policy-deny` | a denial |
| `approval-policy-modified` | an approval with changes |
| `approval-person-decided` | a person's approval or denial is on file, an expired one too |
| `fleet-stopped`, `approval-policy-emergency`, `approval-policy-off` | a switch is set |

A person's word wins: once a person decided, a policy's approval never counts, and a person may
still deny a request a policy approved while it is pending. `pending` shows its relay only the
rows of its actions. Its relay is no person's: it gets no reserved connection and counts against
the refusal limit. `decision.returned` says `tier_used: policy`.

**Switches**, asked when it approves and again when the request runs: the [fleet
stop](#fleet-stop), the risk gate's emergency file (with the gate off too), and its own,
`policy-approvals.off` in the state directory:

```sh
hnx broker gate policy off --state /var/lib/hnx-broker --why "checking the rules"
hnx broker gate policy status --state /var/lib/hnx-broker
hnx broker gate policy on --state /var/lib/hnx-broker
```

The file absent means allowed (the manifest entry is the real switch); a switch that cannot be
looked at counts as set.

## Fleet stop

The broker's part of ADR-0047 decision 11; the controller's is in
[orchestration-controller.md](orchestration-controller.md#fleet-stop), with `hnx fleet`, and the
gateway's in [llm-gateway.md](llm-gateway.md#fleet-stop).

**While stopped** every request of an agent principal is refused `fleet-stopped`, right after the
peer is known: before the refusal limit, the call rate, any other check, an approval or a handler.
That is every operation of a caller and of a Code Mode sandbox, and a runner's `token-issue`
(`token-status` and `token-spend` stay: they only read or end a token). Approval relays and host
operators are served as ever: `pending`, `approve`, `deny`, `audit`, `agents`, `health`. A refusal
is audited with who asked, once per caller, peer and minute, the rest as a count
(`args.coalesced`).

- An approved request an agent has not run yet does not run. It stays `pending` and its approval
  is not used; after a start it may run, unless the approval has expired (`approval_ttl_s`), which
  takes a new one.
- A handler already running when the stop is set is not killed: it ends by itself, within its
  `timeout_s`, and is audited. The tokens of a running `codemode.execute` are refused from then on.

**Two switches**, read on every request; the broker is stopped while either is set, and a switch
that cannot be read reads as stopped. A restart stays stopped.

| Switch (`held_by`) | What | Set and cleared by |
|---|---|---|
| `stop-file` | `serve --fleet-stop-file` (`HNX_BROKER_FLEET_STOP_FILE`; the role's `broker_fleet_stop_dir`, off unless set): anything at the path, or a missing directory | root on the host, no network or credential |
| `stop-flag` | the file `fleet-stop-flag` in the state directory | `fleet-stop` / `fleet-start` on the socket; an approved `fleet.stop` sets it |

If the flag cannot be written, `fleet-stop` answers `fleet-stop-not-stored`: the running broker
stays stopped and a restart would not, so create the stop file. Such a stop is held in one
process only: another broker over the same state directory does not see it. Put the stop
directory outside `/etc/hnx` (`/etc/hnx-fleet-stop`): a directory the broker's user cannot enter
reads as stopped, and no start clears that.

**Who.** `fleet-stop` and `fleet-start` are an approval relay's operations: the relay names the
person it signed in, who must be a human on the manifest's `approvers`. The second factor is the
identity provider's, at that sign-in (ADR-0034); the broker cannot see it, so whoever can run as
the relay's user is trusted for this as for an approval. Without a `started` audit record there is
no start. The Approvals page has no stop button yet: use `hnx fleet`, run on the broker's host as
a relay user, or `BrokerClient.fleet_stop(issuer, subject)`.

**An agent** can only ask for a stop: `submit` of the action `fleet.stop` (params: an optional
`reason`), which waits for a person like any privileged action and then needs the agent's `run`.
An agent approver's yes does not run it, whatever `allow_agent_approvers` says. `fleet.start` is
never an action. A broker with the [risk gate](#risk-gate) needs the action's `risk` declared (and
never `relaxable`), or the gate treats it as operator-only.

**Rollback.** A release without the fleet stop reads neither switch: stop the broker's service
before rolling back to one while the fleet is stopped. It also refuses a manifest that lists
`fleet.stop`: take the action and its grants out first. The role refuses a run that would move or
drop `broker_fleet_stop_dir` while its stop file is there. A restore merges into the state
directory and leaves a set flag; onto an empty one the flag is as the backup had it.

## Runs, traces and budgets

ADR-0047 step 5. Every caller operation may carry `trace` (a traceparent) and `run_token` (the
run's token for `svc:broker`). The caller stays the peer's profile, whatever a token says.

```yaml
run_token_keys: {k2027a: RUN_TOKEN_A}        # kid: the broker's secret; two during a rotation
run_binding_required_from: "2027-03-01"      # UTC; absent: a token is never required
```

Judged after the peer and the fleet stop, before anything else, each refusal audited:
`run-token-invalid` (MAC, `kid`, form, expiry, audience), `run-token-mismatch` (another profile
or trace), `run-token-required` (none, on and after the date). Without keys a token is not looked
at. A key that cannot be read, or is under 32 bytes, stops the broker's start. The audit record
gets `trace_id`, `span_id`, `parent_span_id`, `trace_verified` and `run_id`, never the token.

**Budget** (verified runs only). Each `call` and `submit` counts one of `max_tool_calls`, denied
and invalid ones too; reads and `cancel` do not. A submitted request is not counted again by
`run`; one filed outside a run is counted by the run that runs it. The wrap-up tools (the token's
`wrap_up_tools`, else `finding.file`, `finding.write`, `recall.ack`) count against
`wrap_up_calls` (else 2) alone. A listed name matches an action when the two are equal with every
character outside `[A-Za-z0-9]` read as `_`, or the listed one ends with `_` and then the action:
`mcp__broker__finding_write` lists `finding.write`. A listed action name matches only whole.
Past either: `run-budget-exhausted`, naming budget, limit and used. A Code Mode token's
`max_calls` is at most what is left, and its calls count on the run of its `codemode.execute`.
Counts are kept per trace in `<state>/run-budgets/` over restarts, to a day past the token's `exp`; a
count that cannot be read or written runs nothing (`run-budget-unavailable`).

**Clients.** `BrokerClient`, `hnx broker ... --socket` and `broker mcp` send the trace of the
`spec` input and the token of `run-token-broker` in `$CREDENTIALS_DIRECTORY` (ADR-0051's names),
never on a command line. The controller mints the token per run when its `run_tokens.broker` holds
the manifest's keys (the orchestration role's `orchestration_broker_run_token_keys`), and the
runner body names `$CREDENTIALS_DIRECTORY` to the broker's own stdio servers only (catalog kinds
`hnx-broker`, `hnx-codemode`). A tool command does not get the variable, so an `hnx broker` it runs
sends no token and is bound to no run. The files belong to the run's one user, so a tool that
guesses the path can still read them.

**Way back.** Remove both manifest fields; an older release cannot load a manifest that has them.

## Honeytokens

ADR-0047 step 11. With a `honeytokens` block in the manifest, a planted decoy in any call's or
submit's parameters trips: it is refused `not-granted`, recorded with the decoy's id and none of
the arguments, and `hnx honeytokens collect --broker-audit` makes the event. The broker does not
start with a set or key it cannot use. What is looked at and what is not:
[honeytokens.md](honeytokens.md#at-the-broker). Way back: remove the block; an older release
cannot load a manifest that has it.

## State

One directory, one file per fact, every file created exclusively (ADR-0014), so several broker
processes share it without locks: `requests/`, `open/` (an index of the requests still pending,
so listing them reads only those; rebuilt once for an older state directory), `claims/` (the one
transition out of `pending`: run, cancel or deny), `results/`, `approvals/<request>/`,
`consumed/`, `audit/` (one record per file, `schemas/broker/audit`; a tail is read newest first),
`codemode/` (Code Mode tokens, [below](#code-mode-capability-tokens)),
`decisions/` (an index of the trail's filed approvals and denials, so the hub's recent-decisions
read never walks the refusals; rebuilt once for an older state directory),
`outbox/` (the events still to publish, each with its place in emit order from the
`flock`-guarded counter `outbox.seq`; the broker removes one once the relay is done with it),
`relay/` (the relay's own: `delivered/`, `undeliverable/`, `quarantine/`, `relay.lock`,
`initialized`; [Publishing events](#publishing-events-the-outbox-relay)), `runs/<request>/` and
`digest.key`.

**Retention** (manifest 1.9 `retention`). A run's private copy of its handler is removed as soon as
the handler has ended (the pinned digest names those bytes; the copy is not evidence). At start and
at most once an hour after (on a background thread the next operation starts, so no caller waits
for the scan; one prune at a time) the broker removes a run directory
(`runs/<request>/`: stdout, stderr, whatever the handler left) last written more than `runs_days`
ago (default 30), and an audit record, with its `decisions/` entry, stamped more than `audit_days`
ago (default 400: the trail is evidence, so keep it at least as long as anything that may ask for
it, or ship it elsewhere first); neither is removed while its request is still pending or running.
`audit_days: null` keeps the trail for ever. Audit age is read off the wall clock, so when no record
is newer than the cutoff, or more than `audit_days` separate the newest record past it from the
oldest one inside it (a clock stepped forward, or a broker idle that long), none is removed and a
warning is logged; a record written under a stepped clock does not make the earlier ones prunable
until `audit_days` have passed under the new clock. A forward step shorter than `audit_days` is not
detected: it prunes as if that time had passed.
Requests, claims, results and approvals
are not pruned (they are small, and `submit` is bounded by `pending_per_actor` and the call rate).

**Audit before execute.** An action that executes (a `call`, an approved `run`) first writes an
`outcome: started` record (audit 1.2), and the broker refuses to execute it, answering
`audit-unavailable`, when that record cannot be written (a full disk, an unwritable `audit/`): an
action never runs without a record of it. For a `run` the record is written before the claim, so
the request stays `pending` and its approval unused, to run once the trail can take it. The
operation's own record (`ok`, `denied`, `error`) completes it; when that one cannot be written
the caller gets `audit-incomplete` and the `started` record is the evidence that the action ran.
A run then ends `error` (reason `audit-incomplete`); when not even its result can be written it
reads `interrupted`, as does a run whose claiming process (the claim's `pid`) is gone. An
interrupted request never runs again (its approval was consumed with the claim): check the target
and the trail, and submit a new request if the action is still needed. `hnx broker audit
--outcome started` lists the intents; the contract's `audit()` view lists outcomes only.

Keep it owned by the broker's user, `0700`, or `0710` with the outbox relay's group when the relay
runs as its own user ([Publishing events](#publishing-events-the-outbox-relay)): then `outbox/` is
`2750` in that group (its files are `0640`) and `relay/` belongs to the relay; every other
subdirectory and file stays `0700`/`0600`, the broker's only. Agents get no access to it.

## Code Mode capability tokens

[Code Mode](codemode.md) ([[codemode]], ADR-0031) runs an agent's short program in a sandbox
that holds no credentials, and every broker call the program makes is an ordinary request of the
agent's (decision 2). What the broker adds for it (CM-5a) is the **capability token** of
decision 6: issued by the broker, held by the broker and enforced by the broker on every call,
so a program that resets its client, or reaches the socket some other way, gains nothing. The
runner, `codemode.execute`'s handler, is CM-5b ([the runner](codemode.md#cm-5b-the-runner)): it
holds the token, relays each program call as `token_call`, `token_submit` or `token_run` (over
the socket as a runner peer and a sandbox peer), journals it, and waits on `token_status`.

**Issue.** `codemode.execute` is an action like any other: granted, decided and audited. Its
params must be an execution request (`schemas/codemode/execution_request`, refused
`invalid-params` otherwise), and its handler is the runner: a manifest exec action whose handler
is the runner's client, or in process `BrokerService.register_runner(runner, handler)`. While
that handler runs, and only then, the request is *in flight* (`<state>/codemode/inflight/`),
bound to the runner it belongs to (the registered one; else the one the manifest's
`codemode.execute` action names in `runner:`, which `hnx broker validate` requires when
`codemode.runners` lists several; else the only one), and that runner, no other, may ask for one
token for it:
`issue_token(runner, request_id, sandbox_id=, actions=, max_calls=, ttl_s=)`, over the socket
`token-issue`. A runner is a peer of its own (`codemode.runners`), not an agent's caller and not
the handler process: the runner is a long-lived service with a warm sandbox pool (decision 5) that
outlives any one handler process, must also spend and resume tokens, and acts *for* agents, so it
gets a role with three operations and nothing else. Another runner's run, and its token, read as
no run and no token at all (`execution-not-in-flight`, `unknown-token`). The claims
(`schemas/codemode/token`) come from the request, never from the runner: its id, its
authenticated actor, the execution id and the code digest (sha256 of the canonical JSON of
`{language, code}`); issuer and audience are `svc:broker`. Execution ids are the agent's own:
the broker keys an execution by actor and id, so one actor's id neither shows nor blocks another's.
Refused, each audited (operation `token-issue`) with its reason:

| Reason | Why |
|---|---|
| `not-a-codemode-runner` | the asker is not a runner |
| `execution-not-in-flight` | no `codemode.execute` of that request id is running for this runner (finished, never started, another runner's, or its broker instance is gone) |
| `request-has-token` | this run already has its token |
| `token-actor-invalid` | the request's actor is not an agent profile |
| `token-action-codemode` | a `codemode.*` action: a program cannot start another program with a fresh budget |
| `token-action-not-admitted` | an action `decide()` would not admit (allow or needs-approval) for the actor, or listed twice: the token narrows the actor's grants, never widens them |
| `token-max-calls-exceeded` | more calls than `codemode.max_calls` (default 50) or the request's `budget.max_calls`; on a resume, more than the execution has left |
| `token-ttl-exceeded` | a lifetime past the request's `budget.wall_s` (default `codemode.default_wall_s`, 60) plus `codemode.ttl_margin_s` (default 10) |
| `execution-exists` | a fresh run (no `resume`) of an execution id the actor already has |
| `execution-not-resumable` | a resume of an execution that is not paused: unknown, running or finished (one answer for all) |
| `resume-code-mismatch` | a resume with another program than the execution's |
| `call-cap-reached` | a resume of an execution that has made every call its cap allows |
| `too-many-live-tokens` | the actor already holds `codemode.max_live_tokens_per_actor` (default 4) live tokens |

The answer is the secret and the claims, once (over the socket the secret sits beside the
result, `{"ok": true, "result": {"claims": ...}, "secret": ...}`, never inside it). The secret is 256 random bits (`hnxcmt_` and 43
URL-safe characters); the broker keeps only its sha256, beside the claims, the runner, the state
(`live`, `paused`, `spent` with an outcome) and the call count, in `<state>/codemode/`
(`homelabnext/broker/tokens.py`). It is in no claim, no audit record, no error and no log.

**The call cap is per execution**, in total across all its runs: a resume's token carries what is
left of the first run's `max_calls`, never a fresh one, so pausing and resuming cannot reset it.

**Enforcement.** The sandbox presents the secret with every call (`token_call`, `token_submit`,
`token_run`; over the socket `token-call`, `token-submit`, `token-run`). On the socket the
secret is a **bearer line** of its own, the token alone on the first line and the JSON body on
the next; it is never a body field (`token` in the body is refused `request-invalid`), so nothing
the broker parses out of a body, audits or names in a log line ever held it ([Sandbox socket
framing](#sandbox-socket-framing)). The actor is the token's: the request names none
(`actor-in-body`), and the sandbox's peer has no profile of its own. In order, a call is refused `Denied` and audited (with `token_id` and `execution_id`) for:

1. `token-invalid`: no token has that secret. An unknown and a wrong secret get the same answer,
   and the record names no token (its caller is `UNKNOWN_TOKEN_CALLER` of
   `homelabnext.broker.service`);
2. `token-sandbox-mismatch`, both ways: a token bound to a sandbox a manifest entry is dedicated
   to (`codemode.sandboxes[].sandbox_id`) is accepted only from that peer, and a pool peer (an
   entry without `sandbox_id`) is accepted only for tokens bound to no dedicated sandbox. This is
   checked before the token's state and before the count, so a stolen token presented elsewhere
   neither learns whether it is live nor burns its owner's calls;
3. `token-expired`, `token-spent`, `token-paused`;
4. `token-action-not-allowed`: an action the token does not list (a `codemode.*` one never is);
5. `call-cap-reached`: the token's `max_calls` already made;
6. for `token_run` only: `token-request-not-paused` (the request is not one an earlier token of
   this execution paused on; not counted) and, after the count, `request-not-approved` (it still
   waits for its approval).

These reasons are `TOKEN_REFUSALS` of `conformance/protocols/broker.py`: refusals before the call
runs anything, `token_run`'s included, so that call built no request and the refusal has no
request id (`schemas/codemode` keeps them out of the journal). A paused request an approver denied
is refused `request-denied` instead: it was decided, so the refusal is audited and carries its
`request_id` and `request_digest`, like any decided request, and is not a token refusal.

**What counts.** Every call that passes those checks takes one call of the cap, in one step with
the check, under the token store's lock (`flock` across processes, a re-entrant lock and one
descriptor within one), before `decide()` runs. So a call `decide()` then refuses, or whose
arguments are invalid, or whose handler fails, counts: a program cannot probe the allowlist past
its cap, and two concurrent calls cannot both take the last one. A call the token checks refuse
does not count. A `token_run` counts once past its binding check, refused or not: a program that
polls a request not approved yet (each poll an audit record under the lock) spends its cap. The call then takes the ordinary path for the token's actor: `decide()`,
approvals, argument checks, the handler, one outcome record.

**Answers.** Every answer names the request the broker built: `{result, request_id,
request_digest[, target]}`, or `{state: pending, request_id, request_digest[, target]}`; a
refusal raised once that request exists carries `request_id` and `request_digest` too (in
process as attributes of the exception, over the socket as fields of the error), so the runner
journals the broker's own digest.

**Pause, spend, resume.** A `token_call` whose action needs approval, and every accepted
`token_submit`, store the request `pending` and pause the token **in one step** under the
store's lock, audited `token-pause`: no call is admitted once the pause is decided, and a crash
cannot leave a pending request beside a live token. Every later call on the token is refused
`token-paused`. The runner then ends the token with `spend_token(runner, token_id, outcome)`
(`token-spend`, the outcome in the record's `args`): `paused` (only for a paused token: the
execution waits) or `finished` (it never resumes). The end of its `codemode.execute` spends a
token still live as `finished`; a paused one stays paused. `token_status` (`token-status`) is the
runner's view of its token, with `paused_by` and `paused_by_state` (`pending`, `approved`,
`expired`, `denied`, `done`, ...): the runner resumes once it reads `approved`. `expired` is not
terminal: an approval that expires unused puts the request back to waiting, the approver is
paged again and a fresh approval is accepted ([Approvals](#approvals)), so the runner keeps
waiting, now knowing that it waits on a new approval rather than the one it saw. A resume is a new
`codemode.execute` of the same execution id with `resume: true`: only a **paused** execution, of
the same actor and code digest, is issued a new token, and its program calls
`token_run(token, request_id)` for the paused request, which runs it as the actor through the
ordinary `run` path and answers `{result, request_id, request_digest}`.
A resumed run that ends without pausing again finishes the execution, so the runner reads
`paused_by_state` before it resumes.

**Do not poll with `token_run`.** Every `token_run` past its binding check counts against the
cap, refused or not, and the cap is the execution's: a resume inherits only what is left. A
program that polls `token_run` until its request is approved spends the execution's calls, and
once it reaches `call-cap-reached` the execution can never run that request (a further resume is
refused `call-cap-reached` at issue). The runner waits on `token_status`'s `paused_by_state`,
which counts nothing, and resumes only when it reads `approved`. An approval that expired unused
reads `expired`: the request waits for a fresh approval. With a notifier the approver is paged
again; without one nothing is re-sent, and a relay (the hub's Approvals page) shows the request
with `approval_state: expired` and the form to approve it again.

**Crashes and retention.** At start, and at most once a minute while issuing, the broker sweeps
`<state>/codemode/`: an in-flight run whose broker instance is gone ends `crashed` (its live
token spent, the execution not resumable; a paused one stays paused), expired entries leave the
live index, and the tokens of an execution that ended (finished or crashed) more than
`codemode.retention_days` (default 7) ago are removed with their secrets' index.

**Refusal limits.** The runner is exempt from the per-peer refusal limit, like an approval relay:
it acts for every agent, and one program's refused resumes must not lock out every other's. A
sandbox's refusals count only before its token is admitted; a refusal after admission is bounded
by the token's cap. Those that count are keyed by the sandbox's uid **and the presented token**
(its token id), so on a pool uid shared by many programs one program's refusals (its own cap, its own
paused token) limit only itself. A request that presents no known token (garbage, a wrong secret, a
malformed request) counts against the uid's own ceiling instead, ten times the limit
(`UNKNOWN_TOKEN_FACTOR`), and never against a valid token's key, so one program's garbage cannot
rate-limit another's valid token.

**Coalesced refusal records.** Two kinds of refusal are recorded at most once per transport peer
a minute (the service's monotonic clock; a clock stepped back ends a window): a secret that names
no token (`token-invalid`), and a sandbox's request the transport refuses before any token is read
(no bearer line, a malformed body, a `token` field in the body, an unknown operation; kind
`sandbox-refused`). The first refusal of a window is recorded as usual, with its own operation,
outcome (`invalid` or `denied`) and reason (`request-invalid`, `request-malformed`,
`unknown-operation`, `token-invalid`, ...), and `args.coalesced` set to how many the peer's previous
window held back when there were any. The ones after it in the window are counted, not written.
When the window ends with some held back, one **flush record** is written: operation `connect`,
outcome `denied`, reason the kind (`token-invalid` or `sandbox-refused`), caller the peer
(`UNKNOWN_TOKEN_CALLER` for an unknown secret), `via` the peer, and `args.coalesced` the count. It
flattens what it summarises: the held-back refusals' own outcomes and reasons are not kept, only
how many there were (the first record of the window shows a real one). The flush runs on a timer
armed when a window first holds one back and on the token sweep; a refusal by the same peer
before either carries the count on its own record instead. When the trail cannot take the flush
record, the count is kept for the next flush and a warning is logged.

**Throughput: one lock for every token call (known limit).** Every token call holds the token
store's `flock` for its whole decision: the token checks and the count, `decide()`, the audit
records, a pause's stored request, each with its fsync. So all Code Mode calls of one broker host
are serialised, whichever execution they belong to; with a few programs and calls in the tens of
milliseconds that is not felt, and the handler itself runs outside the lock. The shape of the fix,
for later: a lock per execution (or per token) for a token's state, count and pause, which is all
a call changes, and the store-wide lock only for what spans executions (issue, with its live-token
cap per actor, and the sweep).

**Peers** (manifest 1.7, listed once across `callers`, `approval_relays` and these):

```yaml
codemode:
  max_calls: 50                    # calls one execution may make, in total (at most 200)
  ttl_margin_s: 10                 # how long past its run's wall budget a token may live
  default_wall_s: 60               # the wall budget of a request that names none
  max_live_tokens_per_actor: 4
  retention_days: 7                # how long an ended execution's tokens are kept
  runners:                         # may token-issue, token-spend, token-status
    - {user: hnx-codemode, service: svc:codemode-runner}
  sandboxes:                       # may token-call, token-submit, token-run, nothing else
    - {user: hnx-sandbox}          # a pool: only tokens bound to no dedicated sandbox
    - {uid: 3101, sandbox_id: sandbox-01}   # one sandbox: only its own tokens
```

A runner asking to call gets `not-a-sandbox`, a sandbox asking to issue `not-a-codemode-runner`,
and an agent's caller peer can do neither. The contract is the broker's (`CodemodeTokens` in
`conformance/protocols/broker.py`, feature `codemode-tokens`), and its thirteen checks are the
extended suite `broker-tokens` (`hnx conform run broker-tokens --target broker-reference`;
`hnx conform mutants broker-tokens`): `token-narrows-never-widens`,
`actor-comes-from-the-token`, `call-cap-enforced-by-the-broker`, `call-cap-is-per-execution`,
`paused-token-refused`, `spent-token-refused`, `expired-token-refused`,
`resume-needs-a-paused-execution-and-same-code`, `token-run-runs-only-the-paused-request`,
`token-run-names-a-denied-request` (with the `approval-control` test hook),
`answers-carry-the-request`, `runner-bound-to-its-runs` and `secret-never-stored-or-echoed`,
whose fourteen mutants are each caught by their own check alone. Unit tests:
`tests/broker/test_broker_codemode_tokens.py`.

## Risk gate

ADR-0054 has the broker score each automated action before it runs. The **engine**
(`homelabnext/broker/risk.py`), the **policy file** (`schemas/broker/risk_policy`, a draft), the
**declarations in the manifest** (`risk`, manifest 1.10) and the gate in the **live decision path**
(`homelabnext/broker/gate.py`) exist. The gate is **off unless configured**
([turning it on](#turning-the-gate-on)).

An action declares four attributes, each 0 to 3, for the worst it can do with any params:
`reversibility`, `blast_radius`, `sensitivity` and `reach`. The score is their weighted sum.

| Score (default) | Policy band | Decision tier |
|---|---|---|
| 0-2 | `auto` | `auto` |
| 3-5 | `notify` | `auto_notify` |
| 6-8 | `approve` | `needs_approval` |
| 9 or more | `operator` | `operator_only` |

- An action that declares no risk, or a declaration that does not read, is `operator_only`; so is
  an action on the policy's `hard_deny` list.
- A per-action `overrides` entry (with a written `why`) replaces the band. It never softens a
  computed `operator_only`, and never lets a score of 6 or more run without approval. The schema
  refuses a policy whose thresholds would (`notify_max` above 5, `approve_max` above 8).
- Floors only raise: `attribute_floors` (the example holds any single attribute at 3),
  `target_floors`, the hourly rate limit, the emergency switch (not for `lockdown_exempt` actions,
  read-only actions or lane writes; an `execute` or `privileged` action is never exempt; a state
  that cannot be read counts as on), and the manifest's
  `privileged` tier and non-`relaxable` `requires_approval`.
- A `mode: shadow` policy gives the same decision, flagged `shadow`, and blocks nothing.

The caller supplies the count of recent unapproved runs and the switch's state; the evaluation
reads no clock and no file. To try a policy against an action:

```bash
hnx broker gate eval --policy examples/broker/risk/policy.yml \
  --declarations examples/broker/risk/declarations.yml firewall.block-ip
```

`--attributes R B S X` gives the four numbers by hand; `--target`, `--recent`, `--lockdown` and
`--lane-write` set the run-time facts; `--json` prints the record. It exits 0 whatever the tier,
and 2 for a policy or input it cannot use.

### Turning the gate on

| Key (`hnx broker serve`, environment, role `broker`) | Value |
|---|---|
| `risk_policy`: `--risk-policy`, `HNX_BROKER_RISK_POLICY`, `broker_risk_policy` | the policy file |
| `risk_mode`: `--risk-mode`, `HNX_BROKER_RISK_MODE`, `broker_risk_mode` | `off` (default), `shadow`, `enforce` |
| `risk_emergency_file`: `--risk-emergency-file`, `HNX_BROKER_RISK_EMERGENCY_FILE`, `broker_risk_emergency_file` | an absolute path; while it exists the emergency switch is on |

`off`: nothing is read, recorded or changed, whatever else is set. `shadow` or `enforce` without a
policy path is refused at start, as is any other mode word. The policy file and the emergency file
are read **on every request**: a changed policy or a thrown switch needs no restart.

**shadow** judges every call, submit and run and records the judgement; the broker's decision is
what it was without the gate, and no notice is sent.

**enforce** makes the gate's verdict the broker's, **only while the policy file says
`mode: enforce` too** (a `shadow` policy keeps an enforcing broker in shadow), and only for a
caller in the policy's `applies_to`; other callers keep the manifest's rules. It never lifts a
`deny` (default-deny, no grant, tier over the grant, no handler).

| Gate tier | What the broker does |
|---|---|
| `auto` | runs |
| `auto_notify` | runs, then sends a notice. **With no notifier configured it is held as `needs_approval`** |
| `needs_approval` | the existing approval path ([Approvals](#approvals)): `call` is refused `approval-required` (the message names tier and score), `submit` waits, the approval is valid `approval_ttl_s` (900 s) and single use |
| `operator_only` | refused `risk-operator-only` (the message names tier and score), at `call`, `submit` and again at `run`, whatever was approved |

An `auto` or `auto_notify` tier lets a `requires_approval` action run unapproved only when its
declaration says `relaxable: true` and the policy was read. A request the gate held stays held
until approved, denied or cancelled, even if the policy is loosened or the gate turned off. A
request filed as allowed that the gate would now hold is refused `approval-required` at `run`:
submit it again.

**Before going back to a broker release without the gate**, cancel or deny the requests it holds:
an older release does not read the mark, so it would run without an approval a held request that
the manifest itself lets run.

**Rate limit.** Counted per action over the last hour: runs without an approval. The window is
refilled from the audit trail at start.

**Failure modes (enforce).**

| What fails | What happens |
|---|---|
| the policy file is missing, unreadable or invalid | the built-in fallback judges every caller: undeclared is `operator_only`; 9 or more is `operator_only`; an `execute` or `privileged` action, a score of 6 or more or any attribute at 3 is `needs_approval`; nothing is relaxed; any other action keeps the manifest's rule. Paging keeps working under the switch for an action whose manifest says `risk.class`. In `shadow` the record says so and nothing changes |
| the notifier is down | `auto_notify` still runs; the notice stays queued and is retried; the failed send is audited `notify-failed` |
| the hub, sign-in or phone is down | held requests stay pending; nothing runs |
| the emergency file cannot be looked at | the switch counts as on |
| the gate itself raises | refused `risk-gate-error` (`shadow`: logged, nothing changes) |
| the audit trail cannot be written | nothing runs, as before |

**Notices** go through the same notifier as approval pages (`--notify-topic`), one per action per
900 s, naming how many runs it stands for, the target, outcome, score and reasons, never a param.
The queue is in memory: a restart loses unsent notices, not the audit records. The `broker` role
configures a notifier only when `broker_notify_topic` is set (off by default:
[Deploying with Ansible](#deploying-with-ansible)). **Setting it changes what runs:** without a
notifier every `auto_notify` action is held in `enforce`; with one it runs and a notice follows,
and approval pages start to go out.

**The emergency switch**, run on the broker host by a person:

```bash
hnx broker gate emergency on --file /etc/hnx-broker/emergency --why "drill"   # creates it, 0600
hnx broker gate emergency status --file /etc/hnx-broker/emergency
hnx broker gate emergency off --file /etc/hnx-broker/emergency
```

While it is on, every gated action that changes something is at least `needs_approval`, except the
policy's `lockdown_exempt` (paging and case opening; never `execute` or `privileged`). Read-only
actions and built-in lane writes are not raised. In `shadow` it changes nothing but is recorded.

**The audit record** (`schemas/broker/audit` 1.6): the records of a `call`, `submit` or `run`
carry `risk`: `attributes`, `weights`, `score`, `computed_tier`, `tier`, `reasons`, `floors`,
`overrides`, `rate_limit_hit`, `recent_unapproved`, `emergency`, `mode`, `configured_mode`,
`gated`, `enforced`, `existing` (the verdict without the gate), `gate` (the gate's), `verdict`
(what the broker did), `would_differ`, `approval_used`, `notifier`, `notice`, `broker_tier`,
`requires_approval`, `relaxable`, `lane_write`, `target`, `policy_sha256`, `policy_error` and
`engine_version`. It holds no param value. The caller, action and request id are the record's own.
The hub's [Approvals page](status.md#the-approvals-page-broker-stage-2b) shows the judgement from the
`submit` record; the `pending` list itself carries none.

**Tuning before enforcing** (both read only):

```bash
hnx broker gate status --audit /var/lib/hnx-broker/state     # wired, enforcing (below), then
                                                             # risk_decisions_total{tier,mode},
                                                             # risk_would_differ_total
hnx broker gate replay --audit /var/lib/hnx-broker/state --policy new-policy.yml --since 2026-01-01
```

`replay` judges the trail's past requests under another policy: how many would run, notify, wait
or be refused, which actions change tier against the record, and which would be held most.
`--manifest FILE` judges with that manifest's declarations instead, which also covers history from
before the gate recorded anything. It assumes a notifier, uses the recorded switch state and
counts the rate limit over the replayed runs. `--audit` also takes a file of records (JSON array
or one per line). The broker has no metrics endpoint; these counters come from the trail, so they
cover what retention keeps.

### The test actions

A gate that is switched on is not yet a gate that is in the way. Three actions exist only to prove
it. The pack `gate-canary` (`workflows/packs/gate-canary.yml`, [G01](stackstorm.md)) asks for all
three every 15 minutes, through the same login and the same socket as every other automatic response:

| Action | What the gate must say | Answer in `enforce` | In `shadow` |
|---|---|---|---|
| `gate.canary-run` | score 0, `auto` | it runs | it runs |
| `gate.canary-hold` | score 6, `needs_approval` | refused `approval-required` | it runs |
| `gate.canary-never` | `operator_only`, by the policy's `hard_deny` | refused `risk-operator-only` | it runs |

Each writes the time into a file of its own in the lane `gate-canary`, over the last one: three
files of at most 64 bytes, however long it goes on. The manifest itself lets all three run, so a
refusal can only come from the gate. The pack's steps say `on_hold: drop`, so a held one is given up
and never filed: nobody is paged. Each has its own hourly count (4 of the default 6), so they use up no other
action's.

One exception: a risk line changed to a score of the notify band sends that band's ordinary notice
once the gate enforces. *wired* is NO then as well.

A site needs the lane, the three actions with these risk lines and the grant to
`profile:workflow-agents` in its manifest (copy them from `workflows/broker.manifest.json`), and
`gate.canary-never` in its policy's `hard_deny`. It binds the pack like any scheduled one. While that
rule is in shadow it asks the broker nothing, so *wired* stays NO until the rule is live.

`gate status` reads the answers back **from the broker's own audit trail**, never from the asker:

| Verdict | Yes when | In `shadow` |
|---|---|---|
| **wired** | the last answers to all three are under 45 minutes old, came over the socket, and each was scored into its band and given its tier by the site's policy | yes |
| **enforcing** | the last answers to all three are under 45 minutes old, and each is the one in the table's `enforce` column, given by an enforcing gate | no |

```text
$ hnx broker gate status --audit /var/lib/hnx-broker/state
mode shadow
wired: yes (last full set 9 min ago, 2026-01-15T10:00:02.120000Z)
enforcing: NO (last full set 9 min ago, 2026-01-15T10:00:02.120000Z)
  gate.canary-run: answered ok, but not by an enforcing gate
  gate.canary-hold: answered ok, expected approval-required
  gate.canary-never: answered ok, expected risk-operator-only
```

Something newer than the three answers overrules them: a later request of any caller that no gate
judged, or that was judged without the policy or, for **enforcing**, in shadow. So does a record of
the last 45 minutes that cannot be read, or one stamped ahead of the clock. A policy replaced by
another valid one shows at the next round.

A verdict that is NO names each reason. `mode` is what the last judged request recorded, not what
a setting says. The command exits 0 whatever it finds; `--check wired` or `--check enforcing`
makes it exit 1 when that one is not yes. `hnx broker gate metrics` prints the same as
`hnx_broker_gate_*` gauges for the host exporter's textfile collector, from the last day of the
trail; `--out FILE` writes them into a file that already exists.

On a host the role `broker` deploys, `broker_gate_metrics_dir` (off by default) installs a timer that
does this every five minutes, two minutes after the rounds begin. It runs as the broker's user, the
only one who may read the trail, and sees nothing else of the broker's. The metrics module's
`prometheus_alert_broker_gate` turns the gauges into alerts in two steps, `wired` and `enforcing`
([its README](../modules/prometheus/README.md#the-brokers-risk-gate)), so that neither the time
before the test actions run nor the time in shadow stands red.

The trail does grow: a round leaves 6 records in `shadow` and 4 in `enforce`, 576 or 384 a day,
kept as long as every other record (`retention.audit_days`).

### Risk attributes in the manifest

Manifest 1.10 lets an action say how risky it is:

```yaml
- action: notify.page
  tier: write
  handler: handlers/notify-page.sh
  requires_approval: false
  risk: {reversibility: 1, blast_radius: 0, sensitivity: 0, reach: 2, class: notify}
```

| Key | Values | Meaning |
|---|---|---|
| `reversibility` | 0-3 | read only; easily undone; undone with effort; irreversible |
| `blast_radius` | 0-3 | one container; one guest; several guests; the fleet or a hypervisor |
| `sensitivity` | 0-3 | logs only; app config; accounts, firewall, secrets; the lake, backups, GPU cards |
| `reach` | 0-3 | the lab only; a service the operator uses; the operator's phone or alerts; outside the lab |
| `relaxable` | boolean, default false | an enforcing gate may let this `requires_approval` action run when it scores low |
| `class` | `notify` or `case_open`, optional | a paging or case-opening action |

A `risk` block has all four attributes or is refused. The block itself is optional, so an older
manifest stays valid; a broker older than manifest 1.10 cannot load one that has it, so upgrade the
broker before the manifest. Describe the worst the action can do with any params its handler
accepts.

`class` is a statement about the action, not the exemption: which actions the emergency switch
leaves running is the policy's `lockdown_exempt` (the engine does not read `class`).

`hnx broker validate MANIFEST [--risk-policy POLICY]`:

| Finding | Result |
|---|---|
| a value that is not a whole number from 0 to 3, a missing attribute, an unknown key or class | refused |
| `class` on an `execute` or `privileged` action; `notify` on a name outside `notify.*`; `case_open` on a name other than `case.open` or `case.open-*` | refused |
| an action that runs a handler program (or is `execute`/`privileged`) with no `risk` | warned on stderr (`warnings` in `--json`); the gate treats it as the highest tier |
| the same, under a policy with `require_declarations: true` | refused |
| an action granted to a profile the policy applies to, with no `risk`, under `mode: enforce` | refused |
| an `execute` or `privileged` action in the policy's `lockdown_exempt` | refused |
| an action in `lockdown_exempt` declared with `risk` but no `class` | warned |
| with `--decision-table`: an attribute below the table's, or `relaxable` or a `class` the table does not give | refused |

`serve` refuses what `validate` refuses without `--risk-policy`: a bad `risk` block. It does not
refuse a bad policy: with the gate on, that is judged per request ([failure modes](#turning-the-gate-on)).

In code, `homelabnext.broker.risk.evaluate_action(manifest, policy, action, GateContext(...))`
returns the engine's decision record for one action of a validated manifest. The context names the
recent unapproved runs and the emergency switch's state (`None`, unreadable, counts as on). An
action the manifest does not list is `operator_only` and blocks even under a shadow policy. It does
not judge who may ask.

### The repository's own actions

The scores are **illustrative**. A site declares its own in its manifest and owns its own policy;
only the operator merges a change to either. Tiers are under `examples/broker/risk/policy.yml`.
R, B, S, X are reversibility, blast radius, sensitivity and reach. "Locked" is the tier with the
emergency switch on.

The workflow decision table, `workflows/broker.manifest.json`:

| Action | Tier | R | B | S | X | Score | By score | Final | Locked | Why |
|---|---|---|---|---|---|---|---|---|---|---|
| `agent.job.submit` | write | 1 | 0 | 1 | 0 | 2 | `auto` | `auto` | `needs_approval` | a queued job can be cancelled; what the agent then does is judged action by action |
| `case.open` | write | 1 | 0 | 0 | 1 | 2 | `auto` | `auto` | `auto` | a case can be closed; exempt class `case_open` |
| `alert.close` | write | 1 | 0 | 1 | 0 | 2 | `auto` | `auto` | `auto` | one alert a call, which the case manager can open again; a person pressed |
| `notify.page` | write | 1 | 0 | 0 | 2 | 3 | `auto_notify` | `auto` | `auto` | it reaches the phone; the policy overrides: a page is its own notice |
| `notify.post` | write | 1 | 0 | 0 | 1 | 2 | `auto` | `auto` | `auto` | a message to the operator: exempt class `notify`, so paging keeps working |
| `dns.block-domains` | execute | 1 | 3 | 2 | 1 | 7 | `needs_approval` | `needs_approval` | `needs_approval` | the resolver serves the fleet |
| `host.isolate` | privileged | 1 | 1 | 2 | 1 | 5 | `auto_notify` | `needs_approval` | `needs_approval` | never automatic: the override and the `privileged` floor |
| `container.restart` | execute | 1 | 0 | 1 | 0 | 2 | `auto` | `needs_approval` | `needs_approval` | one container starts again and nothing else is touched; not `relaxable`, so `requires_approval` holds it |
| `checks.run` | read | 0 | 0 | 2 | 0 | 2 | `auto` | `auto` | `auto` | the worst of its checks: a firewall file or a client table is read; nothing changes |
| `checks.probe` | read | 1 | 1 | 0 | 0 | 2 | `auto` | `auto` | `needs_approval` | `port-probe` sends one connection attempt or ping from a guest; held while the emergency switch is on |
| `gate.canary-run` | write | 0 | 0 | 0 | 0 | 0 | `auto` | `auto` | `auto` | a [test action](#the-test-actions): writes one small file |
| `gate.canary-hold` | write | 2 | 2 | 2 | 0 | 6 | `needs_approval` | `needs_approval` | `needs_approval` | a test action: writes one small file too; the numbers are there to be held |
| `gate.canary-never` | write | 0 | 0 | 0 | 0 | 0 | `auto` | `operator_only` | `operator_only` | a test action: on the policy's deny list |

The built-in lane writes, `examples/broker/risk/manifest.lanes.yml` (a lane write changes no live
system, so the switch does not raise it; `requires_approval` still holds):

| Action | Tier | R | B | S | X | Score | By score | Final | Locked | Why |
|---|---|---|---|---|---|---|---|---|---|---|
| `memory.write` | write | 1 | 0 | 0 | 0 | 1 | `auto` | `auto` | `auto` | the agent's own note |
| `finding.write` | write | 1 | 0 | 0 | 0 | 1 | `auto` | `auto` | `auto` | the agent's own finding |
| `proposal.file` | write | 1 | 0 | 0 | 1 | 2 | `auto` | `auto` | `auto` | lands in the inbox the operator reads |
| `approval.test` | write | 1 | 0 | 0 | 0 | 1 | `auto` | `needs_approval` | `needs_approval` | a drill marker, easily removed; held by `requires_approval` |
| `vault.gate` | write | 1 | 0 | 1 | 2 | 4 | `auto_notify` | `needs_approval` | `needs_approval` | asks for the operator's attention and decision; held by `requires_approval` |

The walkthrough's read and restart actions, `examples/broker/manifest.yml`:

| Action | Tier | R | B | S | X | Score | By score | Final | Locked | Why |
|---|---|---|---|---|---|---|---|---|---|---|
| `service.status`, `dns.lookup` | read | 0 | 0 | 0 | 0 | 0 | `auto` | `auto` | `auto` | read only |
| `dhcp.leases`, `hypervisor.guests` | read | 0 | 0 | 1 | 0 | 1 | `auto` | `auto` | `auto` | read only, shows how the site is laid out |
| `service.restart` | execute | 1 | 1 | 1 | 1 | 4 | `auto_notify` | `needs_approval` | `needs_approval` | not `relaxable`, so `requires_approval` holds it |

### Read-only checks (`checks.run`, `checks.probe`)

An agent that must look at the lab (a unit, a disk, a pull request, a DNS answer) asks the broker
for a **check**: one of the site's own `bin/checks` scripts, each of which reads one thing and
changes nothing. The agent never writes a command line. It names a `check` and gives `args`, a
typed object; the handler (`workflows/handlers/checks-run.sh`, code in `homelabnext/checks_run.py`)
builds the argument list and runs the script with `--json` and **no shell**. The agent reaches it
through the broker's own MCP tools (`broker_actions`, `broker_call`): they are the path every
agent already has, and the only one that audits each call, scores it against the risk gate and
applies the per-agent rate limit. A separate MCP read server would bypass all three.

Two actions share one handler program and one table (`CHECKS` in `checks_run.py`). The manifest
scores an action, not a request, so the one check that sends traffic has an action of its own and
the reads keep a score of 2 or less:

| Action | Checks | R | B | S | X |
|---|---|---|---|---|---|
| `checks.run` | `pr-state`, `ci-failed-log`, `unit-state`, `gpu-state`, `register-grep`, `docker-state`, `host-health`, `pve-vm`, `http-health`, `deploy-lock-status`, `dns-lookup`, `storage-state`, `agent-state`, `hostkey-check`, `client-table`, `switch-port` | 0 | 0 | 0 to 2 | 0 |
| `checks.probe` | `port-probe` | 1 | 1 | 0 | 0 |

Each check's own scores are `Check.risk` in `CHECKS`; the action declares the worst of each
attribute over its checks, and a test fails when a check scores above its action or a check's
total passes 2. No check reads a BMC and none writes.

**Two layers judge a request.** The broker checks `params` against the handler document's
`params_schema`, generated from `CHECKS`: one `oneOf` branch per check, every argument an enum, a
bounded number or a pattern that starts with a letter or digit and holds no shell metacharacter
and no quote (and refuses a trailing newline); lists are bounded. The handler then repeats the type,
range and pattern test on every value (an integer is an integer, never `1.0`), refuses control
characters and a leading `-` on anything that is not sent as `--flag=value`, and starts the script
only after the allowlist agrees. Then the handler checks every value that names something of the
site (host, URL, repository, resolver, DNS suffix, switch) against **the site's allowlist**, a
file the site owns (`HNX_CHECKS_ALLOWLIST`, default `/etc/hnx-checks/allowlist.yml`), because a
pinned handler document cannot hold one site's host names:

```yaml
version: 1
checks_dir: /opt/hnx-checks/bin/checks     # the site's bin/checks, where the handler's unit can read it
hosts: [host-a-01]                          # guests; never `local`
pve_hosts: [hv-1]                           # hypervisors (pve-vm, storage-state)
targets: [target-c-03]                      # extra port-probe targets
urls: ["http://host-a-01/ready"]            # the internal health URLs http-health may GET
repos: [example/repo]
resolvers: [resolver-a]
dns_suffixes: [lab.example.test]
switches: [sw-core]
fixed: {register-grep: ["--root", "/opt/example-overlay"]}   # arguments the site always adds
scripts: {client-table: example-clients.py}                 # a script whose file name is not <check>.py
env_pass: {client-table: [EXAMPLE_API_KEY_FILE]}            # the only variables a script is handed
runners:
  local: [http-health, register-grep]       # run on the broker host
  seat:                                     # run on a seat that reaches the hypervisors
    target: checks@seat-1.test
    identity: /etc/hnx-checks/seat_key
    known_hosts: /etc/hnx-checks/seat_known_hosts
    checks: [unit-state, host-health, pve-vm]
```

**Where a check runs.** The broker host has no route to the hypervisors and holds no key to the
guests: a check that opens SSH from it would measure nothing, and a key that let it would give a
read-only action the keys to the fleet. A check listed under `runners.seat` goes over SSH to a
seat with a key whose login is a forced command. The request travels as JSON on that command's
stdin (`{"check", "argv"}`), so no remote shell ever sees an argument, and the seat's wrapper
re-checks the request against its own table (exact host list, unit, port and name patterns, the
check's own flags) and runs the script with an argument list. A check in neither list is refused.

**What this grants.** The seat's scripts reach each target as a separate `checks` account with its own
key, not as the fleet account. Each target accepts that key only with `restrict,command=...,from=<seat>`:
the forced command is a dispatcher that takes one verb of a closed read-only table (for example
`unit-show UNIT`, `journal UNIT SINCE LINES`, `docker-ps`, `qm-config VMID`, `zpool-list`) with strictly
validated arguments, runs exactly one fixed argument list with no shell, and refuses anything else with
exit 64. A verb that needs root runs through the same dispatcher, with one exact, wildcard-free
`sudoers` line per verb; the `docker` group is never used. So the key can open no shell and no free
command, and it holds none of the fleet account's `sudo`. The dispatcher, the account, the key line and
the `sudoers` lines are installed by a site role (the lab's lives in its private overlay); the private
key is held by the seat's custodian and is never in a repository. The operator chose this design for
the lab on 2026-12-21; a site that cannot install the account on every target must not enable the seat
runner.

**The answer** is one JSON document: `check`, `status`, `exit`, `result` (the script's own JSON,
or `{"text": ...}` for a script with no `--json`), `stderr` (at most 2000 characters, the tail is
kept; `stderr_truncated` says it was cut) and `truncated`. `status` is `ok` (exit 0), `problem`
(1), `usage-error` (2), `not-measured` (3: ssh or a target verb refused, no token, a seat that
cannot be reached, a script that ran past its timeout or printed more than 4 MB; a verdict about
the check, never about the system), `error` (any other exit, a script that is missing, and exit 1
with a Python traceback: a crash is not a finding) or `refused` (the allowlist said no, or the
seat's forced command exited 64; both carry `problems`). **An `ok` is never given without a
measurement:** a script that exits 0 but prints no JSON (or JSON that does not parse) is
`not-measured` with `parse_error: true` and a `note`, and a result cut to fit the answer limit
(`truncated: true`) with exit 0 is `not-measured` with a note saying so. The handler exits 0 for
all of these so the caller gets the document; the document stays under 60,000 bytes, below the
handler document's 64 KiB cap. When it cannot work at all (no allowlist, an unreadable or
malformed allowlist or params, a runner that fails) it prints one `{"status": "error", ...}`
document and exits 1.

**Adding a check.** Add a `Check` to `CHECKS` with every argument typed (a pattern, an enum or a
range, never free text) and a risk score; run `python -m homelabnext.checks_run --write-docs
workflows/handlers` to regenerate the handler documents and their digest; list the check under a
runner in the site's allowlist. The handler passes a script only the environment variables the
allowlist's `env_pass` names for it, and a secret reaches the handler only when its document declares it. The change
touches `workflows/broker.manifest.json` and the scores, so the operator merges it.

### Opening a case from a metrics alert (`case.open`)

A security alert reaches the case store through the SIEM's alert webhook. An alert of the **metrics
service** does not: it rings a phone and is gone when it stops. `case.open` adds one alert to the
case store for it (`workflows/handlers/case-open.sh`, code in `homelabnext/case_open.py`; the pack is
`alert-case`, [stackstorm](stackstorm.md)). It closes it again when the alert has stopped firing, is of a
kind the site has listed, and nobody has touched it (pack `alert-case-follow-up`).

A request holds the alert's reference and its severity, nothing else. An event can be forged, so
the handler **asks the metrics service itself** and writes only what that says:

| Answer | When |
|---|---|
| `opened` | the alert fires at that severity and no open alert was made for it before; `id` is the new one |
| `already-open` | one is open (New, Assigned, In progress or Pending in the case store), or a person put it into a case and something that fired then still fires; nothing is written |
| `waiting` | the site has set a wait; the request is written down and the follow-up opens it if it still fires then |
| `refused`, `not-firing` | the metrics service does not fire an alert of that name and instance |
| `refused`, `severity-mismatch` | it fires, at another severity |

All of them are exit 0 with a document. A metrics service or case store that does not answer is exit 1.

The new alert also carries details under the keys a security alert has: the alert's name as `hnx_rule`, its
start, and, when every series of the alert says the same, the machine (`hnx_host`) and the container, unit,
mount point or service (`hnx_process`). So whoever looks into it, a program included, need not take the title
apart. If the store refuses them, the alert stays as it is and the handler says so on its error output.

An alert a person escalated or merged into a case counts as open for the same firing only, because
the account cannot read cases: a firing that began after the alert was made is a new one. One a
person closed is over: asked again, the handler opens a new one. The reference is the alert's name
and instance, so while one is open, a second failing unit or container on the same instance is
answered `already-open` and not written down. Two requests in the same second can leave two alerts
(the store has no lock for it); the pack's rule coalesces.

**The list.** An alert that no longer fires is not always a fault that is over. A rule that looks at a time
window (`increase(...[2h])`, `max_over_time(...[1d])`) goes quiet by the clock while the disk is as broken
as before. The handler cannot tell the two apart, so the site names in `self_ending` the alerts whose
silence does mean "over": their rule looks at the present only (`up == 0`). Only an alert on the list can
wait, and only an alert on the list is ever closed by the follow-up. Every other one is opened at once and
stays for a person. The list is empty unless the site fills it.

**The follow-up.** `{"follow_up": true}` is the other form, for a schedule. It closes an alert when all
of this holds, and leaves it open at every doubt:

- its name is on the list;
- the handler's own account made it, for the handler's own customer, and its status is still New;
- the product's history of the alert names no other account, its owner is nobody or that account, and it
  has no comment, no note and no case. So one that a person or another program has touched stays theirs;
- its alert neither fires nor is about to, and has not fired for 15 minutes;
- the metrics service can say so: it has run for 15 minutes, it still evaluates that rule, and what the
  alert is about has answered it (`up`) all that time. An alert also stops when its machine dies: that one
  stays open, and so does one that names no instance;
- nothing that reads that machine failed in that time (`hw_collector_up` of the role `hardware_metrics`, the
  node exporter's `systemd` collector): a reader that fails takes its measurements along, and the alerts on
  them stop although nothing is mended. A reader that said something within the last day and says nothing now
  counts as failed, since its own word stands in the same file as its measurements.

The note is `stopped firing at TIME, after N minutes`, counted from the start in the title. It says what the
metrics service saw, not that the fault was mended: a container that was removed stops its alert as well. An
alert that fires again before it is closed stays the same one. The answer is `followed-up` with the ids it
closed and opened, and how many stay open (`left`). An alert the case store refuses to change does not stop
the others; the run then ends with exit 1.

A pack that opens alerts is not to run live without the one that follows them up, and a rule must not
coalesce the requests for one alert for more than 15 minutes: the alert can be closed after that, and a
new firing needs a new request.

**The wait.** If many alerts of the list stop again soon, set `wait_minutes`: a request for one of them is
then answered `waiting`, and the first follow-up after the wait opens it if the alert still fires. The
answer of a follow-up names those that stopped during their wait (`passed`) and those it gave up after a day
in which the alert neither fired nor could be called over (`expired`). To see beforehand what a list and a
wait would do, count from the metrics service's own history:

```
python -m homelabnext.case_open count --metrics-url http://metrics.example.test --self-ending TargetDown,ProbeDown --minutes 15 --days 7
```

or, where the settings are, `count --settings /etc/hnx-case-open/settings.yml`. `fired` is one per name and
instance and firing, `short` of them fired for less than the wait; `on_the_list` and `on_the_list_short` are
the same two for the list. `opened` is the most a person would find in the case store, `closed_again` how many
of those the follow-up closes at most, `left_for_a_person` the ones that are not on the list. The real numbers
can be lower: a muted alert is counted although a mute sends no request, and one of the list that stops after
its wait but before the next follow-up is counted although nobody opens it.

The title is the alert's name, instance, start and the labels `host`, `service`, `name`, `unit`,
`container` and `mountpoint`, each only when it is a plain word. No summary, no description: whoever
writes a metric chooses that text.

**What the site adds.** One file, `/etc/hnx-case-open/settings.yml`, readable by the handler's user:

```yaml
metrics_url: http://metrics.example.test
cases_url: https://cases.example.test           # https only: a key is never sent in clear
cases_ca_file: /etc/hnx-case-open/ca.pem        # only for a private CA
customer_id: 2                                  # the case store's customer the alerts belong to
self_ending: [TargetDown]                       # optional: the alerts whose silence means "over"; none when absent
wait_minutes: 0                                 # optional: open one of these only if it still fires after so long
```

With a wait the handler's user needs one directory it can write, `/var/lib/hnx-case-open`
(`read_write_paths` of its unit). The site also adds one secret, `CASES_KEY`, the key of **an
account of its own** in the case store. DFIR-IRIS has no right "add only". The handler needs
`alerts_read` (to see whether one is open) and `alerts_write`, and the second one also lets a holder
edit, merge and escalate alerts. So give the account those two permissions, no other, and **one
customer of its own**: the product then shows it and lets it change that customer's alerts only,
never a security alert. The product's own call for giving an account a customer also gives it full
access to that customer's cases; set that row's access level to 1 ("deny all") afterwards, since the
handler never opens a case.

The packs `new-critical-alert` and `phishing-report` call `case.open` with a title of their own for a
SIEM event. This handler refuses such params; a site that binds those two supplies its own.

### Closing one alert

The action `alert.close`.

The status hub's one button on a security alert ([status hub](status.md#close-one-alert), ADR-0072).
The action (`workflows/handlers/alert-close.sh`, code in `homelabnext/alert_close.py`) reads the alert
again and then makes one write: status Closed, the resolution (found by name), a note "Closed from the
hub by PERSON: REASON" with the person's note, and the reason in the alert's context. It refuses an
alert that is unknown, already closed, in a case, of a customer whose number the site has not listed, or changed
since the person saw it, and a reason whose resolution the case manager does not have.

**What the site adds.**

- A caller `hnx-hub-closer` with the profile `profile:hub-close`, granted `alert.close` alone (in the
  repository's manifest). It is never an approval relay. The action needs no approval: the broker
  trusts this service for "a person pressed". Add the profile to the risk policy's `applies_to`
  before the hub offers the button (`status_hub_closer`), so that the emergency switch holds it.
- `/etc/hnx-alert-close/settings.yml`, readable by the handler's user:

  ```yaml
  cases_url: https://cases.example.test
  customers: [2]                         # customer numbers: only their alerts are closed
  cases_ca_file: /etc/hnx-alert-close/ca.pem   # only for a private CA
  ```

- The secret `CLOSE_CASES_KEY`, delivered to this handler by name: the key of an account of its own
  with the rights `alerts_read` and `alerts_write`, no other, and no access to any case. With a
  leaked key somebody could read, edit, close, reopen, merge and escalate the alerts of those
  customers, but not delete one. Merging writes into a case of the same customer and answers with
  that case's fields, and escalating makes a new case: the product checks only the customer there.
  The daily check (`hnx status close-check`) turns red on a change no `alert.close` explains, and
  when not one `alert.close` that ended well has its change.
  The case-management module can make the account (`dfir_iris_closers`,
  [its README](../modules/dfir-iris/README.md#accounts-that-close-alerts-optional)).

The product takes no condition on a write, so the handler reads right before it writes; a change in
that instant can be lost.

### Restarting a container (`container.restart`)

One container on one guest, and only where the guest agrees. The request names a `guest`, a
`container` and, as its target, the service the container belongs to (`svc:NAME`, required: a
policy's `target_floors` count on it). The broker's side (`workflows/handlers/container-restart.sh`)
decides nothing. It looks the guest's address up in a file and sends three words over one SSH
connection: `restart CONTAINER SERVICE`.

**The guest decides.** The key opens one program there (a forced command, `restrict`, `from=` the
broker), under an account of its own (`hnx-restart`) that holds no shell and is not in the Docker
group. That program is the site's. What it must do:

- take the two names only from a list that root alone can change, and refuse a service that is not the
  one the list gives the container;
- restart only a running container whose own health check says `unhealthy`; one that is healthy is
  `not-needed`, one a person stopped is `refused`;
- refuse the same container a second time within an hour;
- wait a bounded time (under four minutes: the handler document allows 300 s) and say what health it saw;
- answer one JSON line with `status` (`restarted`, `not-needed` or `refused`) and exit 0 for all three.

The broker's audit record holds that the handler ran and its exit code, not the answer. Let the guest's
program write what it decided to the guest's own journal as well.

It restarts the **container**, never its systemd unit. A unit that starts a compose project acts on
every container of the project, and a unit that runs compose in the foreground with
`--abort-on-container-exit` stops the whole project when one container stops: a container of such a
project does not belong on a list, nor does one whose network another container shares.

**What the site adds** on the broker's host, all root's, readable by the handler's user:

| File in `/etc/hnx-container-restart/` | Holds |
|---|---|
| `guests` | one line per guest: `NAME ADDRESS` |
| `known_hosts` | the guests' host keys; an unknown or changed one ends the request |
| `key` | the private half of the one key |

The action has `requires_approval: true` and is not `relaxable`: a person says yes to each run, also when
the risk gate enforces, although its score is only 2. Letting it run without that yes takes a change of its
own that adds `relaxable: true` here and in the site's manifest. Exit 1 means nothing is known (the
connection broke, say): look at the container before asking again. The pack
`unhealthy-container-restart` is a reference: it names an invented guest, and a site writes its own.

## Running the service

`hnx broker serve` runs the broker on a Unix-domain socket. Who is calling is the **peer's uid**,
read from the kernel (`SO_PEERCRED`, Linux), and mapped through the manifest
(`schemas/broker/manifest` 1.9; example: `examples/broker/manifest.production.yml`):

```yaml
dev_identity: false                       # the CLI's asserted --as is refused (absent = false)
callers:                                  # an agent's system user -> the one profile it acts as
  - {user: hnx-agent-triage, profile: profile:triage}
  - {uid: 2002, profile: profile:reader}
approval_relays:                          # a process that authenticated a person, for one issuer
  - {user: hnx-hub, issuer: sso}
refusal_limit: {max: 60, window_s: 60}    # refused requests per peer per window (the default)
quotas: {pending_per_actor: 20, notify_window_s: 300, calls_per_minute: 60}  # per agent (defaults)
retention: {runs_days: 30, audit_days: 400}  # how long finished state stays on disk (the defaults)
```

**Notifications from `serve`.** `hnx broker serve` pages approval requests (see
[Approvals](#approvals)) and the lane-quota notices through ntfy when it has a topic:
`$HNX_BROKER_NOTIFY_TOPIC`, `--notify-topic-file FILE` (or `$HNX_BROKER_NOTIFY_TOPIC_FILE`), or
`--notify-topic TOPIC`, which is visible to every user in `ps` (if the ntfy server lets anonymous
readers subscribe, the topic is a secret: use the file or the environment). The endpoint is the
`notify` capability (`--registry services.yml`, else `HNX_ENDPOINT_NOTIFY`), never a literal. The
access token is a secret reference, `--notify-token` (or `HNX_BROKER_NOTIFY_TOKEN`) naming
`secret:broker/ntfy-token`, whose value is read at send time from the environment variable it
names (`HNX_SECRET_BROKER_NTFY_TOKEN`, from a systemd credential or env file); a literal token is
refused. `serve` resolves the endpoint and checks the variable at start, and refuses a plaintext
`http` endpoint to another host when a token would cross it, so a notifier that could never send
stops it instead of failing every page; a send that fails later is logged at WARNING (at most
every five minutes) and audited `notify-failed`. State lives in `<state>/notify.json` (a settled
request's page is dropped from it); each agent may send 20 messages an hour on its own budget,
and all agents together 60 an hour. Without a topic there are no notifications, and a lane-quota
refusal is logged at WARNING once per agent and lane instead. The channel's TLP ceiling is the
`tlp_ceiling` of `--registry`'s `notify` row (service schema 2.8: declared once per receiver), else
`--notify-ceiling LABEL` (or `$HNX_BROKER_NOTIFY_CEILING`); a flag that disagrees with the row
stops `serve`, and so does a topic with neither
([ADR-0033](adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md) decision 6: a reader with no
declared ceiling is refused; declare `red` only for a channel only the operators read). A page
labelled above the ceiling is replaced by a content-free
"withheld" notice at the same level, and a page claiming no label is `red`. The broker labels
none of its pages yet, so a ceiling below `red` turns every page into that notice
([modules](modules/egress.md#egress-points-adr-0033-decision-13)). With `--notify-pairs-dir DIR` (or
`HNX_NOTIFY_PAIRS_DIR`), the notifier writes the pairs it holds to `DIR/broker/pairs.json` for the
module census ([modules](modules/loader-deploy.md#the-loader-at-deploy-time), "Notify pairs"). The census reads
`/var/lib/homelabnext/notify-pairs`; `DIR` (root's, `0755`) and `DIR/broker` (the broker user's,
`0755`) are the operator's to make (the `broker` role, [below](#deploying-with-ansible), makes
them for `broker_notify_pairs_dir`), and a unit adds `DIR/broker` to its `ReadWritePaths`. Either one writable by anyone else, or reached through a
link, stops the broker at start.

A peer is listed once, in exactly one role: a caller, a relay, an operator, a Code Mode runner
or a sandbox (`hnx broker validate` refuses a peer listed in two);
user names are resolved when the service starts, and an unknown one stops it. Linux only: macOS
and the BSDs have `getpeereid` instead, which Python does not expose portably, so the server
refuses to start there rather than accept an unauthenticated caller.

- **An unmapped peer** is answered `unknown-caller` before its request is read, and audited
  (`operation: connect`, `caller: uid:<n>`); the server drops only what already arrived, without
  waiting or parsing, and closes.
- **The body never names the actor.** A top-level `actor`, `caller`, `as`, `who`, `profile`,
  `identity`, `uid` or `user` is refused (`actor-in-body`); so is any field the operation does not
  take (`request-invalid`). The broker binds everything to the peer's profile, including the
  `requesting_agent` of a filed proposal.
- **Only a relay approves or denies**, for the human it names; an agent's peer gets
  `not-an-approval-relay`, a relay asking to act gets `not-a-caller`.
- **A caller may be a viewer of the approvals queue** (manifest 1.12, `approvals_view: true` on its
  `callers` entry; absent means false). It may then ask one more read-only operation,
  `approvals-waiting` (`BrokerClient.approvals_waiting()`, no fields): the requests waiting for
  an approver, each only as `request_id`, `action`, `actor`, `target`, `created`, `approved` and
  `approval_state`, never the params, the digest or a note. It is the relay's `pending` without
  its params and without its side effect (it pages no one). A caller without the flag gets
  `not-an-approvals-viewer`, audited like any refusal; a relay, operator, runner or sandbox
  asking gets `not-a-caller` (or its own role's reason). Each answer is audited (audit 1.7,
  `operation: approvals-waiting`, outcome `ok`; the record names no request). The flag only
  lets the peer look: it cannot approve, deny or read a request's content. A voice or chat agent
  that must stay read-only is the use.
- **Every audit record carries the peer** as `via: uid:<n>`.
- **An operator is only a peer the manifest lists** in `operators` (manifest 1.8, `[{uid | user}]`,
  empty by default). No peer is an operator otherwise, root included: an unlisted uid 0 (a
  rootful container's root, a sandbox or helper run as root) is an unmapped peer, refused
  `unknown-caller` like any other. An operator may ask one thing, `agents`
  (`hnx broker agents --socket PATH`): the agent keys the broker serves, each profile the
  manifest both maps a transport peer to and grants something, as `<key>`, names only (no uid,
  grant, action or token). It exists so the deploy's census (role `module_census`,
  [modules](modules.md)) can ask the *running* broker without a secret: the census host's manifest
  lists root (`{uid: 0}`) as an operator. Do not assume every root can read what the answer comes
  from: the lab keeps the manifest and state from container root deliberately, which is why the
  role is opt-in. Each answer is audited (`operation: agents`, outcome `ok`; the record names no
  key), and so is each refusal. Anyone else asking gets `not-the-operator`, and an operator asking
  anything else is refused. A peer is listed once, so a uid listed as an operator and in another
  role is refused by `hnx broker validate`; root listed as a caller (or any other role) is that
  role, never an operator.

```sh
hnx broker serve --manifest /etc/hnx-broker/manifest.yml --state /var/lib/hnx-broker/state \
  --data-root /srv/agents --socket /run/hnx-broker/broker.sock \
  --socket-mode 660 --socket-group hnx-broker-clients
```

The socket is created `0600` (or `--socket-mode`, which may grant nothing to others) and owned by
the service user, `--socket-group` its group; its directory is created `0750` (`0700` without a
group) and the server refuses a directory owned by another user (other than root), one that is
group-writable or open to others, and a file at the socket path that is not a stale socket. A
directory that already exists may be setgid (`2750`, in the clients' group): the socket is then
born in that group and `--socket-group` is not needed, so the server never calls `chown` (the
[systemd unit](#a-systemd-unit) relies on this to deny all of `@privileged`).
Bounds: one request per connection, at most 1 MiB (`--max-request-bytes`) read within 10 s
(`--timeout`, for the whole request, not each read); 32 connections at once for callers, plus 4
kept for approval relays so agents cannot crowd out the hub; more get `busy`.

Refusals are rate limited per peer: a caller, an operator or an unknown peer with more than
`refusal_limit.max` refused requests (any answer but `ok`, whatever its kind: an unknown action,
a malformed request, `unknown-caller`, `not-pending`, `too-many-pending`, a failed handler, ...;
only the broker's own faults are not counted: `internal-error`, `busy`, `audit-unavailable`,
`audit-incomplete`, `secret-unavailable`, `handler-spawn-failed`, `handler-timeout`,
`handler-io-error`, `handler-unit-unavailable`, `handler-unit-failed` and `lane-io-error`, so a
secret-store outage or a full disk never rate-limits a healthy agent) within `refusal_limit.window_s` seconds (manifest 1.4;
default 60 per 60 s) is answered `rate-limited` for the rest of the window, without its request
being parsed. The limit is audited **once per peer and window** (`operation: connect`,
`reason: rate-limited`) and the number of requests it suppressed is logged when the window ends,
so refused requests cannot fill the audit trail. Successful ones are bounded separately: the
per-actor call rate (`quotas.calls_per_minute`, manifest 1.9, default 60 per actor in any 60 s)
counts every operation that writes an audit record for an agent: admitted calls, submits and
token operations, and the owner operations `status` (and `detail` through it), `run` and
`cancel` once the request is found to be the caller's. One past it is refused
`call-rate-exceeded`, audited, and counted here as a refusal, so a loop of granted calls, or of
`ok` status reads, ends rate-limited too; a sandbox's token operation is the exception, its
refusal being bounded by the token's `max_calls` instead (below). The count is conservative: an
operation refused after it was counted (a submit refused `too-many-pending`) still took its
place, and a token operation refused `call-rate-exceeded` still spent one of its execution's
`max_calls`. Retention ([State](#state)) is the other half. Together they bound how fast an agent
can grow the state directory, not its size: a disk too small for what the rate and the retention
allow can still fill, and then every action is refused `audit-unavailable`, so size the state
filesystem for them (or lower them) and alert on its free space. An agent that runs Code Mode may
hold `codemode.max_live_tokens_per_actor` live tokens (4) of `codemode.max_calls` calls each (50)
at once, every one counted against the same rate: give such an agent a `calls_per_minute` of at
least their product (200 with the defaults), or its concurrent executions are refused
`call-rate-exceeded` before their own caps. Approval relays and
the Code Mode runner are exempt (relays as they are from the connection cap). A sandbox's refusals
before a token is admitted are counted per presented token, and requests presenting no known token
count against a per-uid ceiling ten times the limit; refusals after a token was admitted are
bounded by the token's own call cap instead.

### A systemd unit

A dedicated user owns the state; each agent runs as its own user in `hnx-broker-clients` (the
[`agent_users` role](../ansible/roles/agent_users/README.md) makes them, one `hnx-agent-<profile>`
per compiled profile); the hub runs as `hnx-hub`, also in that group. The socket's directory and the state root are made once,
as root, not by systemd: `RuntimeDirectory=` and `StateDirectory=` are reset to `User:Group` for
every command the unit starts, so an `ExecStartPre=+/bin/chgrp` to the clients' (or the relay's)
group is undone before `ExecStart` runs, and the peers then cannot reach the socket (the relay
its `outbox/`). A `tmpfiles.d` line keeps the socket's directory across reboots, **setgid** so
the socket is born in the clients' group and the broker never chowns it:

```text
# /etc/tmpfiles.d/hnx-broker.conf
d /run/hnx-broker 2750 hnx-broker hnx-broker-clients -
```

```ini
# /etc/systemd/system/hnx-broker.service
[Unit]
Description=homelab-next broker (named actions for agents)
After=network.target

[Service]
User=hnx-broker
Group=hnx-broker
ExecStart=/opt/hnx/bin/hnx broker serve --manifest /etc/hnx-broker/manifest.yml \
  --state /var/lib/hnx-broker/state --data-root /srv/agents \
  --socket /run/hnx-broker/broker.sock --socket-mode 660 \
  --handler-sockets /run/hnx-broker-handlers
EnvironmentFile=-/etc/hnx-broker/secrets.env
# 0027, not 0077: the broker creates outbox files 0640 for the relay's group (open's mode is
# masked by the umask), and 0600 ones are quarantined by the relay as unreadable; everything else
# it creates 0600/0700 itself
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/hnx-broker /srv/agents /run/hnx-broker
ProtectHome=yes
PrivateTmp=yes
# other users' processes are invisible, and /proc holds processes only
ProtectProc=invisible
ProcSubset=pid
# serve needs no network: the socket is its only door (each handler unit has its own)
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service
# all of @privileged (it holds @chown): the socket takes its group from the setgid directory
SystemCallFilter=~@privileged @resources

[Install]
WantedBy=multi-user.target
```

`/srv/agents` (the lanes' data root) is writable by `hnx-broker` only; agents read their own
memory there if the operator grants it, never write. Handler secrets come from
`HNX_BROKER_SECRET_<NAME>` in the service's environment (here an environment file readable by
root and the service user only). `ProcSubset=pid` hides `/proc/sys`, so a run claim records no
boot id; that does not weaken the claim. Every claim records the broker `instance` that made it,
and whether that instance lives is read from its `live/<id>` lock (an exclusive `flock` held for
the process's whole life, released by the kernel when it dies, across a reboot too). Only a claim
written before claims named their instance falls back to the claimant's pid and its start time;
without the boot id a recycled pid can at worst make such a claim read `running` when it is not,
never let it run again (`homelabnext.broker.state`).

### Handlers and their users

An exec handler that acts must never run as the broker: it could read and write the broker's
state and rewrite its audit trail. Under the `broker` role **every exec handler runs as a system
user of its own**, and the broker runs none itself.

**How a run happens.** The broker has no privilege to change user (`NoNewPrivileges`, an empty
capability set, no sudo, no polkit rule) and gets none. For each exec action the role installs a
systemd socket unit with `Accept=yes`,
`/run/hnx-broker-handlers/<action>.sock` (`root`, the broker's group, `0660`: only the broker
connects), and a service template that systemd starts once per connection **as the handler's
user**, with the connection as its stdin and stdout. The broker runs with `--handler-sockets
/run/hnx-broker-handlers`: it sends the params, the request's `HNX_BROKER_*` values and the
digest it validated; the unit runs `hnx broker handler-exec`, which runs the pinned program with
every guarantee of [Exec handlers](#exec-handlers) and returns the exit status and the redacted
output. A missing socket is `handler-unit-unavailable` (nothing ran) and an answer that is not
one is `handler-unit-failed` (it may have run); there is no fallback to running in the broker.

**What each side trusts.** The program, the document (argv, timeout, secret names) and the user
are fixed by root-owned files, so a broker that is compromised can only run that handler with
params of its choosing. The unit answers the broker's uid only (`SO_PEERCRED`) and refuses a
digest other than its document's.

**What a handler holds.** Its own user and group; its program and document under
`/etc/hnx-broker-handlers/<action>/` (root-owned, readable by that group, writable by neither);
its own secrets, in a root-only environment file that systemd reads (the broker's `secrets.env`
no longer holds them); the `read_write_paths` and `supplementary_groups` its declaration names.
The unit is fixed and not configurable beyond the declaration: `NoNewPrivileges`, empty
capability sets, `ProtectSystem=strict`, `PrivateTmp`, `PrivateDevices`, `ProtectHome`,
`ProtectProc=invisible`, `SystemCallFilter=@system-service` without `@privileged @resources`,
`PrivateNetwork` unless declared otherwise, and `InaccessiblePaths` over the broker's state,
data, configuration, sockets, backups and the other handlers' sockets.

**The declaration** (`broker_handler_units`, one entry per exec action):

```yaml
broker_handler_units:
  - action: service.status
    user: hnx-h-service-status    # created by the role; must start with hnx-h-
    network: false                # required: true or false
    read_write_paths: []          # required: existing directories, [] for none
    supplementary_groups: []      # optional: the groups of the sockets it needs
```

The role **refuses before anything on the host changes** a manifest with an exec action that has
no entry (whatever the manifest is called), an entry without `network` or `read_write_paths`, two
handlers under one user, a user that is not `hnx-h-*`, a group that is root in effect (`root`,
`sudo`, `docker`, `disk`, ...) or one of the broker's own, and a writable path that overlaps the
broker's files or lies outside `/var/lib`, `/var/log`, `/var/cache`, `/srv` and `/run`. Built-in
handlers (the lanes) run in the broker and need no entry. `network: true` gives the unit the
host's network: the role does not restrict where it connects. A handler dropped from the list
loses its units, files and secrets after the broker restarts; its account stays, so its uid is
never reused.

**Run without the role**, `hnx broker serve` without `--handler-sockets` still runs handlers as
its own user: that is for development, the lab-in-a-box and stand-ins that only report, never for
a handler that acts.

### Deploying with Ansible

`ansible/playbooks/control_plane.yml` deploys this section's units on the capability groups
(`cap_broker`, `cap_status_hub`, `cap_events`; [role interface](role-interface.md)):

| Role | Installs |
|---|---|
| `hnx_runtime` | homelab-next itself: a wheel pinned by sha256 and every dependency by the hashes of the same commit's `constraints/ci.txt` (`pip --require-hashes --only-binary=:all:`), one virtualenv per release under `/opt/hnx/releases/`, switched to (`/opt/hnx/current`, `/opt/hnx/bin/hnx`) only after it installed and passed `pip check`. After the switch every system service with a process still running a replaced release is restarted (`hnx_runtime_restart_stale`, on; `hnx_runtime_restart_exclude` names units to leave): a oneshot in the middle of a run is left to finish and a process outside a system service (a login session) is reported, never signalled; `--check` only reports. A release a live process still runs from is never pruned. `health` fails while a service runs a replaced release, and the `runtime_release` collector of `hardware_metrics` exports it (alert `RuntimeServiceOnReplacedRelease`) |
| `events_bus` | the events bus ([events](events.md)): the pinned NATS server release (sha256), the streams and the operator's user in the bus account and every client in an account of its own that imports only its own calls (a reply subject is not permission-checked: [The bus ACL](#publishing-events-the-outbox-relay)), each user an allow-list and nothing else (the lab's grants), bcrypt-hashed passwords, loopback only until a TLS listener exists, the standing stream and its DLQ provisioned with limits by the operator's user |
| `broker` | the unit above and the relay's, the users and groups, the directories with the modes [State](#state) names, the operator's manifest and handlers (checked by `hnx broker validate` on the host), each exec handler's user and units ([Handlers and their users](#handlers-and-their-users)), the handler secrets and the relay's bus password resolved from their references into 0640 environment files; with `broker_gate_metrics_dir`, the timer that writes the [risk gate's verdicts](#the-test-actions) for the host exporter |
| `status_hub` | `hnx status serve` under `hnx-hub` over the lab's registry, the private tier and the [Approvals page](#front-door-approvals), bound to one address (the edge reaches it, [status hub](status.md#the-private-tier-caddy--auth-proxy--idp-setup)) |

Every secret is a `secret:<name>` reference resolved on the controller by the `hnx_secret` lookup
(OpenBao in a private overlay's deploy). A changed release, manifest, handler, secret or unit
restarts the service it belongs to; a re-run with nothing changed reports `changed=0`, and so does
`--check --diff`. Other services are named by registry id (role interface section 4): the relay's
bus by `broker_relay_events_id` (capability `events`; the endpoint defaults to that row's port on
loopback, the bus having no TLS listener yet), the hub's allowed host by its own row's
`public_hostname`.

**The broker's notifier** (off unless `broker_notify_topic` is set; unset, the unit and its
environment files are as without these settings). The role writes the topic to
`<config_dir>/notify-topic` (the broker user's, `0400`), never into the unit or a command line, and
the token's value into the broker's environment file. It takes the endpoint and the TLP ceiling
from the registry's `notify` row (`broker_notify_id`) unless `broker_notify_endpoint` or
`broker_notify_ceiling` says otherwise. Before anything is written it refuses: a topic without
`broker_network: true`, without an endpoint, without a ceiling (or with one that disagrees with
the row), without a token when the row declares `auth`, and a token that would cross plaintext
`http` to another host. With `broker_notify_pairs_dir` the unit drops `ProcSubset=pid`, so the
pairs record carries the boot id the census needs. `health` reads whether the topic file is there and says so; it sends
nothing, so delivery is not proven until a real page arrives. The host's own firewall must also
let the broker reach the server.

**A bus client on another host** (the StackStorm event bridge) reaches the loopback bus through an
SSH local forward: `events_bus_forward_logins` declares one login per client (`user`, its one
`ed25519`: the base64 of its one ssh-ed25519 public key, `from`: the client's addresses). Each is a system account with no shell
and a locked password, in sshd's allow group, whose root-owned `authorized_keys` line is
`restrict,port-forwarding,permitopen="<the bus>",from="<from>",command="/bin/false" <key>`, and a
sshd `Match User` block (a drop-in under `sshd_config.d`; a Match block in an included file ends
with the file) allows `AllowTcpForwarding local` with `PermitOpen` the bus's own listen address and
port and nothing else: no TTY, no remote forward (`PermitListen none`), no socket, agent or X11
forward, no tunnel, `ForceCommand /bin/false`. The drop-in is staged and goes live only after
`sshd -t` passes and `sshd -T` shows each login held to exactly that; the health hook reads the
same settings from the live configuration. The forward is transport only: the client still signs in
to the bus as its own bus user, whose allow-list is unchanged. This is fewer moving parts than a
TLS listener, which NATS would apply to every client on its one client port (the relay's loopback
connection included), and it opens no new listener: the host's sshd, admitted from the client's
address alone.

* **The manifest and its handlers are validated before they are installed.** Both are staged
  under `<config>/staged/` (`manifest.yml` and `handlers/`, so the staged manifest's `handlers/`
  paths and digests resolve against the staged handlers), checked by the release's own `hnx
  broker validate`, and only then copied over the live `handlers/` and `manifest.yml`; a set that
  fails stops the play with the running broker's manifest and handlers untouched.
* **Every exec handler has a user of its own**, so the role refuses a manifest with an exec
  action that `broker_handler_units` does not declare
  ([Handlers and their users](#handlers-and-their-users)).
* **The release names the interpreter's full version** (`sys.version`) besides its path, so a
  distribution's Python upgrade builds a new virtualenv instead of running the old one on it.
* **`restore` is data only** in all four roles' sense of it: the units are stopped for the copy and
  started again after, ownership and modes are put back as `main` makes them (the state directory
  the relay's group, `0710`, so the relay still reaches `outbox/`), and configuration and unit
  files are left alone.
* **Backup and restore: a restore can re-arm a consumed approval.** The copy merges the backup
  into the state directory and deletes nothing, so restored over a surviving state directory the
  claims and `consumed/` markers written after the backup stay, and nothing runs twice. Restored
  onto an **empty** state directory (the original lost), every approval consumed after the backup
  is unconsumed again: an approved run-once action that ran after the backup was taken can run a
  second time. Before starting the broker on such a restore (`broker_start: false` restores
  without starting it), compare `consumed/` and `claims/` with the audit trail of what ran after
  the backup (a shipped copy, the targets themselves) and deny the requests that already ran
  (`hnx broker deny`), or take backups often enough that the window is acceptable.

**The wheel**, from the commit you deploy and nothing else: a fresh clone (or `git clean -xdf`),
the build backend pinned by hash (`constraints/build.txt`, setuptools from the same lock as
`constraints/ci.txt`) in a throwaway virtualenv, and the commit's time as `SOURCE_DATE_EPOCH`, so
the bytes, and the pinned sha256, are reproducible. Record the backend's version next to the sha:

```sh
git clone --quiet --no-checkout https://github.com/homelab-next/homelab-next.git hnx-build
git -C hnx-build checkout --quiet <commit>          # a fresh tree: nothing untracked is packaged
python3 -m venv /tmp/hnx-build-venv
/tmp/hnx-build-venv/bin/pip install --require-hashes --no-deps -r hnx-build/constraints/bootstrap.txt
/tmp/hnx-build-venv/bin/pip install --require-hashes --no-deps --only-binary=:all: -r hnx-build/constraints/build.txt
cd hnx-build && SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) \
  /tmp/hnx-build-venv/bin/python -m pip wheel --no-deps --no-build-isolation -w dist .
sha256sum dist/homelabnext-*.whl   # -> hnx_runtime_wheel_sha256 (built with setuptools 84.2.1)
```

To run [the scenario](#testing) against the deployed units, run `broker_e2e.py run` as root on
the broker host with the release's interpreter, naming the real peers (`--peer agent=hnx-agent-triage
--peer relay=hnx-hub --peer stranger=65534 --clients-group hnx-broker-clients --relay-user
hnx-broker-relay`), the hub's public name, approver and groups (`--hub-host`, `--approver`,
`--approver-group`, `--viewer-group`), the bus users (`--bus-admin`, `--bus-not-broker`) and the
relay's `--events-target`, `--stream` and `--subject-prefix`; stop `hnx-broker-relay.service`
for the run (one relay per state directory; the scenario's own `--once` passes take its place).
The scenario needs the records lanes of the example manifest, and leaves one approved proposal in
the tree.
**Use scratch names on a real bus**: a stream and prefix of the run's own (granted to the bus users
for the run only) and `--bus-not-broker-durable` a durable no real consumer uses, so the real
bridge never inherits the run's ack floor and the standing stream holds none of its events. The
not-broker user may not create a consumer (nobody but the provisioner may), so the durable is a
pull durable `--bus-admin` creates: declare it in `events_bus_durables` for the not-broker user
(the role then creates it when `events_bus_provision_durables` is on), or let the run create it
as `--bus-admin` (grant that user its `CONSUMER.INFO` and filtered `CONSUMER.CREATE`). The run
deletes that durable again at the end, as `--bus-admin` (grant it
`$JS.API.CONSUMER.DELETE.<stream>.<durable>` for the run; the events bus role lets only its
`events_bus_admin_user` hold a consumer create or delete). On the events bus role every user but
the provisioner lives in an account of its own and names its JetStream calls under
`JS.<account>.API` (`--bus-api-prefix`, default `JS.HNX.API`): grant the run's scratch calls in
`events_bus_users` like any other, and the role renders the imports.
The hub's steps must reach it from a trusted proxy's address (the registry's edge-proxy host), as
the edge would; the lab-in-a-box hub serves plain HTTP (`--plain-http`), while a hub with its mTLS
listener ([status](status.md#the-edge-to-hub-hop-mtls-stage-5)) also needs the edge's client
certificate.

### Publishing events: the outbox relay

The broker never talks to the bus while it decides. Every event it emits (`decision.requested`,
`decision.returned`, `proposal.created`; source `svc:broker`, `BROKER_SOURCE` in
`homelabnext.broker.relay`) is written to `<state>/outbox/<event id>.json` with its place in emit
order, and `hnx broker relay`, a second process under **its own user**, publishes it
(`homelabnext.broker.relay`). A bus outage therefore delays events and never blocks or fails a
decision, and `hnx broker serve` keeps needing no network at all. This relay is the second publish path
ADR-0009 sanctions (the first is the forwarder, [docs/events.md](events.md)): it publishes through
the `EventBus` protocol, whose repeated-id answer it relies on after a crash.

* **In order, at least once.** Each pass publishes the oldest undelivered events (at most
  `--batch`, default 100) one after another, as `<prefix>.<event type>` with the event id as the
  JetStream message id (`Nats-Msg-Id`). Emit order is `queued`, the next value of the persisted
  counter `<state>/outbox.seq`, taken and the outbox file linked under one `flock`: an event
  becomes visible only after every earlier one did, and no clock is involved. An event is marked
  delivered (`relay/delivered/<event id>.json`, a copy of the event with its stream sequence) only
  after the PubAck; a failure that can pass ends the pass, so nothing overtakes an event that
  failed. One relay per state directory (`flock` on `relay/relay.lock`; a second one exits 2).
* **The relay reads `outbox/` and writes only `relay/`.** The broker removes an outbox file once
  `relay/` holds a marker for it (at start and at most once a minute while emitting), so `outbox/`
  holds what is pending and a pass costs O(pending), not O(history); the marker is the copy.
  Delivered markers older than `--retain-days` (default 30) are removed once their outbox file is
  gone. Event ids are unique per emission (the broker's dedupe key names the request or the
  approval), so a removed marker is never needed again; an outbox file written later under a
  removed id would be published again as a new message.
* **Poison never stalls it.** An outbox file that is not an event (not JSON, no id or not its
  file name, no type, a bad `queued`) is quarantined: a record in `relay/quarantine/` (file name,
  reason, time; never its content) and a log line, then skipped; so is a file the relay cannot
  read (`unreadable`: a permission, a directory). A publish the bus refuses for the event itself
  (a permission violation, an invalid subject, a body over `max_payload`) is retried with backoff;
  after `--max-attempts` (default 5; counted in `relay/attempts.json`, so `--once` on a timer
  counts across runs) the event goes to `relay/undeliverable/` and the events after it are
  published. **That breaks per-stream order for
  that event, on purpose**: it will never be delivered, and holding every later decision behind it
  forever turns one bad event into an outage; consumers see a gap, never a reordering of the
  events they do get. If three events in a row end up undeliverable with nothing published in
  between, the bus refuses everything (its ACL or stream is wrong, not the events): the relay
  stops skipping and holds, `state` `fail`. The hold is recorded (`relay/holding`), so a restart
  keeps holding instead of giving up another three events; the first event published clears it. A
  transport failure (no connection, no PubAck, no responders: JetStream restarting or electing a
  leader answers nothing for a while) never makes an event undeliverable.
  `hnx broker relay --state DIR --skip <event id>` marks one by hand (no bus needed; it takes the
  relay lock, so stop the relay first, then start it again). Quarantined and undeliverable records keep `state` at `fail` until the operator
  deletes them (after the broker has pruned the outbox file).
* **The first start supersedes history.** Outbox files from before `queued` (the bare event,
  written by a broker that had no relay) would replay old decisions. A first start (no
  `relay/initialized`) with such files refuses (exit 2) without `--since TIME`: older ones are
  marked `superseded` in `relay/delivered/` and never published, newer ones are published in
  order (before every current event: by `time`, whole seconds, then id).
  `--since 1970-01-01T00:00:00Z` publishes them all.
* **A crash is a duplicate, not a loss.** A relay that dies between the PubAck and the marker
  republishes the same id on restart, and the stream's `duplicate_window` answers with the
  original sequence. Past that window the bus stores it twice; consumers dedupe by event id anyway
  (the StackStorm runtime's `admit` remembers ids for a day). Make the window at least as long as
  you expect a relay to stay down after a crash. The window is the stream's (set when it is
  provisioned); the target's `duplicate_window` is what the relay requires of it, and a stream
  whose window is shorter is refused at start (exit 2), never silently weaker.
* **Backoff.** A refused connection or a missing PubAck drops the connection and waits 1 s,
  doubling to `--backoff-max` (60 s), before retrying the same event.
* **Nothing secret logged.** Logs and the `--stats-file` (written atomically, a `poll-file` status
  source: `pending` (counted by name, nothing parsed), `published`, `undeliverable`,
  `quarantined`, `holding`, `consecutive_failures`, `last_error`, `state` `ok`/`warn`/`fail`)
  name event ids, types and exception classes only, never a body, an endpoint or a credential.
* `--once` publishes what is pending and exits 0, or 1 when something is still pending (the bus is
  down). A batch that was all quarantined does not end it early. Exit 2 is a configuration error (the target file, the adapter, the lock).

The bus comes from a **target file** binding the `events` capability, the same files
`hnx conform run` uses (`compose/lab-in-a-box/broker/events-relay.yml` is the lab's); `--stream` and
`--subject-prefix` name the standing stream (never a scratch one), the endpoint is
`HNX_ENDPOINT_EVENTS` (`nats://` or `tls://`), and the bus credential is a secret *name*. The
password goes only over `tls://` (verified against the system CAs, or `ca_file`) or to a loopback
`nats://`; any other `nats://` endpoint is refused unless the target sets `allow_plaintext: true`
(the lab-in-a-box does, on its own network). A `tls://` client does the TLS handshake before it
reads anything (nats-py's `tls_handshake_first`; nats-py 2.7 or later): a client that waits for
the server's `INFO` to ask for TLS sends its `CONNECT`, password included, in clear to a server (or
a man in the middle) that does not ask. So the server's `tls` block needs `handshake_first: true`
(nats-server 2.10.3 or later), or no `tls://` client can connect:

```text
# nats-server.conf (excerpt)
tls {
  cert_file: "/etc/nats/server.pem"
  key_file: "/etc/nats/server-key.pem"
  handshake_first: true
}
```

The target file:

```yaml
# /etc/hnx-broker-relay/events-target.yml
name: broker-events
capabilities:
  events:
    adapter: homelabnext.conform.adapters.nats_jetstream:make
    config:
      user: hnx-broker
      password_secret: secret:events/broker   # read from HNX_SECRET_EVENTS_BROKER when connecting
      ca_file: /etc/hnx-broker-relay/events-ca.pem  # the bus's CA (tls:// endpoint)
      client_name: hnx-broker-relay
      api_prefix: JS.HNX.API  # its account's import of the bus's JetStream calls (The bus ACL)
      duplicate_window: 86400.0
```

**The relay is its own user.** It holds a network connection and a bus credential, so it gets
nothing else of the broker's: it may traverse the state directory and *read* `outbox/` (through
its group), and it owns `relay/`. It never sees `approvals/`, `claims/`, the audit trail or
`digest.key`, cannot write an outbox file, and publishes an outbox event only if it passes its
envelope and type schema, carries source `svc:broker` and is a `decision.*` or `proposal.*` type
(anything else is quarantined), so a compromised relay is a compromised bus credential, not a
compromised broker. Once, as root:

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin hnx-broker-relay
install -d -o hnx-broker -g hnx-broker-relay -m 0710 /var/lib/hnx-broker/state
install -d -o hnx-broker -g hnx-broker-relay -m 2750 /var/lib/hnx-broker/state/outbox
install -d -o hnx-broker-relay -g hnx-broker -m 2750 /var/lib/hnx-broker/state/relay
# an outbox from an older broker: its files were 0600
chgrp hnx-broker-relay /var/lib/hnx-broker/state/outbox/*.json
chmod 0640 /var/lib/hnx-broker/state/outbox/*.json
```

(`outbox/` is setgid, so the broker's new files get the relay's group; `relay/` is setgid in the
broker's group, which only needs to *see* the relay's markers to remove the outbox files the
relay is done with.)

```ini
# /etc/systemd/system/hnx-broker-relay.service
[Unit]
Description=homelab-next broker outbox relay (outbox -> event bus)
After=network-online.target hnx-broker.service
Wants=network-online.target

[Service]
User=hnx-broker-relay
Group=hnx-broker-relay
StateDirectory=hnx-broker-relay
Environment=HNX_ENDPOINT_EVENTS=tls://events.lab.example
EnvironmentFile=/etc/hnx-broker-relay/relay.env   # HNX_SECRET_EVENTS_BROKER=...
ExecStart=/opt/hnx/bin/hnx broker relay --state /var/lib/hnx-broker/state \
  --events-target /etc/hnx-broker-relay/events-target.yml \
  --stream HOMELABNEXT --subject-prefix lab \
  --stats-file /var/lib/hnx-broker-relay/stats.json
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ReadOnlyPaths=/var/lib/hnx-broker/state/outbox
ReadWritePaths=/var/lib/hnx-broker/state/relay
InaccessiblePaths=/srv/agents /run/hnx-broker
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
```

It needs the `nats` extra (`pip install 'homelabnext[nats]'`). The relay's environment holds only
the bus credential; the broker's handler secrets stay in `hnx-broker.service`. A first start over
an outbox from before the relay needs `--since` once (see above).

**The bus ACL is what makes the source mean something.** A consumer that pins `source:
svc:broker` (the StackStorm bridge, A03's approved-run rule, A01) trusts a field the publisher
writes. Only the broker's NATS user may publish `<prefix>.homelabnext.decision.>` and
`<prefix>.homelabnext.proposal.>`; no other user may, or any process on the bus can forge an
approval for A03 to act on. The lab-in-a-box enforces exactly this
([`compose/lab-in-a-box/config/nats/nats.conf`](../compose/lab-in-a-box/config/nats/nats.conf),
stream `HNXLAB_BROKER`, prefix `hnxlab`; for production substitute your stream, prefix and
passwords, ideally bcrypt hashes from `nats server passwd`), and its broker scenario proves it
(the `bus-acl` step). Every user has an allow-list and nothing else: no `$JS.API.>` wildcard (so
no `STREAM.PURGE`, `STREAM.UPDATE`, `STREAM.DELETE` or `MSG.DELETE`), no `STREAM.CREATE` for the
relay or the bridge (an operator provisions both streams with limits; the relay connects with
`provision=False` and refuses a missing or unbounded stream), **no consumer create for anyone but
the provisioner** (below), and replies on the user's own inbox prefix (`_INBOX.<user>`, the
adapter's default for a `user`), never a shared `_INBOX.>`. That protects a user's replies from
being READ by another client; it does not protect them from forged replies: an arbitrary reply
subject is not checked against the sender's allow-list (nats-server 2.15.1 refuses only the
reserved `_R_`, `_GR_` and `$JS.ACK` replies from a client connection), and a user's inbox is a
subject someone else may be allowed to publish to, so any client that learns an inbox subject
can send a forged reply to it. A client must therefore match each reply by an unguessable token of its own,
as the adapter does (nats-py's `new_inbox()`: a random token per request under the user's prefix,
and it reads only the reply to the inbox it made).

**Clients live in accounts of their own (homelab-next #360, round 5).** An arbitrary reply
subject such as `$JS.API.STREAM.DELETE.<stream>` is not permission-checked (only the reserved
`_R_`, `_GR_` and `$JS.ACK` replies are refused to a client), and JetStream takes a message its own
internal client publishes (a pull's delivery, even a `404` status; an ack's answer) as a request
when it lands on `$JS.API.*`. (An API response aimed there did not reproduce on 2.15.1:
`STREAM.INFO` answered to `STREAM.DELETE` left the stream in place. The account split does not
depend on whether it does.) In one account a user holding nothing but its own durable's
`CONSUMER.MSG.NEXT` could send `PUB $JS.API.CONSUMER.MSG.NEXT.<stream>.<durable>
$JS.API.STREAM.DELETE.<stream> {"batch":1,"no_wait":true}` and the server deleted the stream,
`deny_delete` notwithstanding (verified on 2.15.1; an ack or `CONSUMER.DELETE.<s>.<other>` as the
reply alike), and a `STREAM.INFO` or `CONSUMER.INFO` answered to a stream subject stored the
answer in the stream. Subject permissions cannot say "deliver, but never to the API"; an account
boundary can. So the streams and the provisioner live in the bus account (`HNX`, JetStream on);
every other user lives in an account of its own (`HNX-<user>`, JetStream off) that imports from
`HNX`, as services, exactly the subjects its allow-list names, and `HNX` exports each to that
account alone. Across a service import the server rewrites the reply to a private `_R_.` subject
and routes the answer back into the client's own account, where no JetStream API listens and
nothing but that client's own imports can be reached. A client names its JetStream calls under
`JS.HNX.API` (the import's `to`: an account without JetStream answers `$JS.API.*` itself, "JetStream
not enabled for account"), so the adapter takes `api_prefix: JS.HNX.API` (the relay's events
target, the bridge's and `hnx orchestration consume`'s `--events-api-prefix`; a client left at
the default `$JS.API` is refused its first call, and the adapter's error says "on an
events_bus-managed bus pass api_prefix JS.<account>.API"; the broker role refuses a loopback relay
whose `broker_relay_api_prefix` is not `JS.<events_bus_account>.API` when the bus role's account
is set on the host); acks
(`$JS.ACK.<...>`, a delivery's reply subject) and stream subjects keep their names. `MSG.NEXT` is
exported with `response_type: stream` (a batch answers one request with several messages). The
events bus role renders this from the same `events_bus_users` lists (`hnx_bus_accounts` in
`ansible/plugins/filter/hnx_bus.py`; the lab's block is exactly what it renders, tested), the
broker scenario's `bus-acl` step sends the reply attacks against a real bus, and
`tests/roles` runs them against the pinned server. The relay and the bridge, verbatim from the lab
(`tests/compose` fails when this excerpt and the lab drift apart):

```text
# compose/lab-in-a-box/config/nats/nats.conf (excerpt: the relay's and the bridge's users,
# each in its own account, HNX-hnx-broker and HNX-hnx-st2-bridge)
[
{"user": "hnx-broker", "password": $LAB_EVENTS_BROKER_PASSWORD,
 "permissions": {
   "publish": {"allow": ["hnxlab.homelabnext.decision.>",
                         "hnxlab.homelabnext.proposal.>",
                         "JS.HNX.API.STREAM.INFO.HNXLAB_BROKER",
                         "JS.HNX.API.STREAM.INFO.HNXLAB_BROKER_DLQ"]},
   "subscribe": {"allow": ["_INBOX.hnx-broker.>"]}}},
{"user": "hnx-st2-bridge", "password": $LAB_EVENTS_ST2_BRIDGE_PASSWORD,
 "permissions": {
   "publish": {"allow": ["JS.HNX.API.STREAM.INFO.HNXLAB_BROKER",
                         "JS.HNX.API.STREAM.INFO.HNXLAB_BROKER_DLQ",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-agent-job-accepted",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-agent-job-accepted",
                         "$JS.ACK.HNXLAB_BROKER.st2-agent-job-accepted.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-agent-job-accepted.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-agent-job-failed",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-agent-job-failed",
                         "$JS.ACK.HNXLAB_BROKER.st2-agent-job-failed.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-agent-job-failed.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-agent-job-rejected",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-agent-job-rejected",
                         "$JS.ACK.HNXLAB_BROKER.st2-agent-job-rejected.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-agent-job-rejected.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-decision-returned",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-decision-returned",
                         "$JS.ACK.HNXLAB_BROKER.st2-decision-returned.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-decision-returned.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-ops-alert-firing",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-ops-alert-firing",
                         "$JS.ACK.HNXLAB_BROKER.st2-ops-alert-firing.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-ops-alert-firing.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-proposal-created",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-decision-requested",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-proposal-created",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-decision-requested",
                         "$JS.ACK.HNXLAB_BROKER.st2-proposal-created.*.*.*.*.*",
                         "$JS.ACK.HNXLAB_BROKER.st2-decision-requested.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-proposal-created.*.*.*.*.>",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-decision-requested.*.*.*.*.>"]},
   "subscribe": {"allow": ["_INBOX.hnx-st2-bridge.>"]}}}
]
```

The lab's other users: `hnx-lab-admin` in `HNX` itself (the operator: `STREAM.INFO`/`STREAM.CREATE`
of the stream and its DLQ, `STREAM.MSG.GET` of the stream -- which reads any stored message, every
subject's and every durable's, so no client holds it -- `CONSUMER.INFO` and the filtered `CONSUMER.CREATE` of
the bridge's three durables; it provisions them, with
`homelabnext.conform.adapters.nats_jetstream.provision_streams` and `provision_consumers`, and
reads back what the relay published), and `hnx-conformance` in an account of its own (`CONFORM`),
where `hnx conform run events` creates and deletes its scratch streams without any way to reach
the `HNX` account's subjects or streams. No client connects without a user.

**Only the provisioner creates consumers.** A consumer create (`CONSUMER.CREATE`, the filtered
`CONSUMER.CREATE.<stream>.<durable>.<filter>`, `CONSUMER.DURABLE.CREATE`) takes any configuration,
a push `deliver_subject` included, and the server delivers a push consumer's messages as itself:
the creator's publish allow-list never applies to the deliver subject. A user who may create a
durable can have the stream delivered to any subject, another user's `_INBOX` included (verified
on nats-server 2.15.1: a push durable with `deliver_subject` `_INBOX.<victim>.x` delivered the
stream to the victim's subscription). So the role's provisioner pre-creates every durable a user
reads, a PULL durable (no `deliver_subject`, explicit acks), declared in `events_bus_durables`
(`{stream, durable, user, filter, ack_wait, max_deliver, deliver_policy | replay_s | start_seq}`;
the declaration must keep describing the durable once it exists, a one-run `start_seq` included:
see "A durable keeps the configuration it was created with" below),
and the
user holds only that durable's `CONSUMER.INFO`, `CONSUMER.MSG.NEXT` and its acks; the clients
(`provision=False`: the relay, the StackStorm bridge, `hnx orchestration consume`) bind to it and
refuse a missing or push durable. The role refuses a declared durable with a `deliver_subject`,
any consumer grant that names a durable not declared for that user, two users naming one durable,
and its `health` hook (and every `main` run) fails when `/jsz?consumers=true` on the loopback
monitor lists any consumer with a `deliver_subject`.

**Creating durables is gated: `events_bus_provision_durables` is false by default.** A durable
starts where its `deliver_policy` says at the moment it is created (`new`: only what is published
after it; `all`: the whole stream; `replay_s`: that many seconds back; `start_seq`: from that
stream sequence), so creating one on a
stream that already holds events decides what its consumer will be handed. Turn it on once that
is decided for the stream; until then the role validates the declared durables and creates none.

**A durable keeps the configuration it was created with, and its declaration must keep describing
it.** The provisioner never changes or recreates an existing durable. When one's configuration on
the server differs from its declaration, two things fail. `provision_consumers` (so `main`,
through `hnx-events-provision`) still creates the declared durables that are missing, then fails
with one message naming every drifted durable. The `health` hook fails too (filter
`hnx_bus_durable_drift`, read from the same `/jsz?config=true`, whatever
`events_bus_provision_durables` says). Each names every field that differs, with the live and the
declared value.

- Compared with the declaration: `filter_subject`, `ack_wait`, `max_deliver`, `deliver_policy`,
  `opt_start_seq` (with `start_seq`), `ack_policy`, `replay_policy`. A `replay_s` start time is
  computed at creation, so only its `by_start_time` policy is compared.
- Never set by the provisioner, so any value is drift: `deliver_subject`, `deliver_group`,
  `flow_control`, `idle_heartbeat` and `rate_limit_bps` (a push consumer); `headers_only` (empty
  bodies); `backoff` (replaces `ack_wait`); `filter_subjects`; `pause_until` (delivery stops);
  `inactive_threshold` (the server deletes an idle durable; the role's streams set no
  `consumer_limits` default, so a stream that did would flag every durable); `priority_groups` and
  `priority_policy` (deliveries go to one pinned client); `mem_storage` (the cursor is lost on a
  restart); `direct`, `sourcing`, `sample_freq`.
- Deliberately not compared: the fields the server fills with its own default (`max_ack_pending`,
  `max_waiting`, `num_replicas`, `max_batch`, `max_expires`, `max_bytes`: throughput, not what is
  delivered), `description` and `metadata`.

To fix a drifted durable:

- nats-server refuses to change `deliver_policy`, `opt_start_seq`, `ack_policy`, `replay_policy`,
  `deliver_subject`, `flow_control`, `idle_heartbeat`, `mem_storage`, `direct` or `sourcing` on an
  existing consumer. Delete the durable as the provisioner, then run `main` with
  `events_bus_provision_durables` on to recreate it from its declaration. Its ack floor and
  pending deliveries go with it, and a `deliver_policy: new` durable skips whatever is published
  until it exists again.
- Every other field can be changed in place (`nats consumer edit`, which keeps what is pending).
- Or correct the declaration to match the durable.

A durable created with `start_seq` (to recover events published before it existed) keeps that
`start_seq` declared for good. Switching the declaration back to `deliver_policy: new` fails `main`
and `health`, and the only way to clear that is the recreate above.

**The `events_bus` role enforces the same shape on every deployment** (filters
`hnx_bus_subject_problems` and `hnx_bus_durable_problems`, `ansible/plugins/filter/hnx_bus.py`).
The server's own subjects are an allow-list, not a deny-list: anything under `$JS`, `$KV`, `$O`,
`$SYS` (any subject whose first token starts with `$`) is refused unless it is one of
`$JS.API.INFO`, `STREAM.INFO.<stream>`,
`CONSUMER.INFO|MSG.NEXT.<stream>.<durable>`, or an ack grant in exactly one of the two reply-subject
forms, `$JS.ACK.<stream>.<durable>.*.*.*.*.*` (v1, exactly nine tokens) or
`$JS.ACK._.<account hash>.<stream>.<durable>.*.*.*.*.>` (v2, eleven or more: the domain token is
`_`, the server's when no JetStream domain is set, and the hash is exactly the bus account's,
nats-server's `getHash` of `events_bus_account` -- the sha256 of the name, its first eight bytes
each mod 62 into `0-9A-Za-z`, so `HNX` is `hKkTAyOX` -- so tokens 2-3 can never be a stream and a
durable, nor another account's acks), each on a named stream and durable. (A looser `$JS.ACK.<stream>.<durable>.>` reads as the v2 domain and
hash `<stream>.<durable>` and reaches the acks, and with them `+NXT` pulls, of every stream and
durable.) The provisioner (`events_bus_admin_user`) alone may also hold `STREAM.MSG.GET.<stream>`
(it reads any stored message, every subject's and every durable's), `STREAM.CREATE.<stream>`,
`CONSUMER.CREATE.<stream>.<durable>[.<filter>]`, `CONSUMER.DURABLE.CREATE.<stream>.<durable>` and
`CONSUMER.DELETE.<stream>.<durable>`, and it alone may NOT hold `CONSUMER.MSG.NEXT` or an ack:
it lives in the account JetStream runs in, where a delivery or an ack's answer sent to a reply
subject of its choosing is taken as that request (the deputy the account split closes for every
other user; a reader is a client user with a durable of its own). Its `STREAM.CREATE` must name a
declared stream or its `_DLQ`, and it holds nothing outside its JetStream calls and its own
`_INBOX.<user>`: no stream subject (it publishes no event), no `_R_`/`_GR_`/`_SYS_` subject (in the
bus account `_R_.>` carries every service-import reply: a client's PubAcks and pull deliveries),
and it subscribes to its own `_INBOX` alone (a subscription to `$JS.API.*` in the bus account would
receive the clients' requests). **No user may hold
`STREAM.UPDATE`, the provisioner included**, nor a stream delete, purge, message delete, snapshot
or restore, a consumer listing, or anything of the key-value or object stores. A client's other
grants sit under a declared stream's subject prefix (`<subject_prefix>.<...>`: it publishes events
and nothing else; the rule bounds a client to the declared streams, not to subjects that are "its
own": a client granted `hnx.>` may publish under another client's event types, so keep each
client's list to its own types, as the lab's relay holds `decision.>` and `proposal.>` alone), and none but its own `_INBOX.<user>` may start with `_` (`_R_`, `_GR_`, `_SYS_`
are the server's reply and routing subjects). A user's publish list may be empty only when it
says `subscribe_only: true`, and is then rendered deny-all (`"deny": [">"]`): NATS reads an empty
`allow` list as no restriction at all. Only the provisioner may say it: a client in an account of
its own subscribes to its own `_INBOX` alone, so a client that publishes nothing could receive
nothing either.

The streams the role provisions are created with `deny_delete` and `deny_purge`, so the server
refuses a message delete or a purge to every user whatever its grants; nats-server refuses to
clear either flag on an existing stream ("can not cancel deny message deletes"). **They do not
make the messages final on their own: `STREAM.UPDATE` can still delete messages** by shrinking the
stream's limits (`max_msgs`, `max_bytes`, `max_age`, `max_msgs_per_subject`: the server discards
the oldest to fit) or by dropping subjects, deny flags or not. The evidence a stream holds is
final only while nobody holds `STREAM.UPDATE`, which is why the role grants it to no one. (Nor do
the flags stop `STREAM.DELETE` of the whole stream; that call too the role grants no user.)

**When a stream is full** it does what its `discard` says, and the role leaves the choice to the
stream's declaration (`events_bus_streams`: `discard`, `max_msgs_per_subject`; applied when the
role creates the stream, never to an existing one). `old` (the default, and the existing
`HNX_BROKER`) evicts the oldest messages: whoever can get enough into the stream pushes the
evidence out (the round-5 reply injection did exactly that before the account split). `new`
refuses the publish instead: nothing stored is ever evicted, the relay keeps the event in its
outbox and retries, and the cost is availability, since a full stream refuses every new event
until `max_age` frees room or an operator raises `max_bytes`. `max_msgs_per_subject` (with
`discard: new` only; it sets `discard_new_per_subject`) bounds each subject on its own, so a flood
on one subject is refused without starving the others; size it above the busiest subject's
volume over `max_age`. For an evidence stream created from now on, `discard: new` is the
recommendation. The DLQ always discards old (a refused advisory would be lost silently).

**Detection backstop.** The `health` hook compares `/jsz` with the declaration: a declared stream
or DLQ that is not on the bus fails it (a deleted stream is what a successful `STREAM.DELETE`
leaves), a declared durable that is missing fails it once `events_bus_provision_durables` is on
and is reported until then ("declared, not provisioned"). It also reads the account split back
from the running server (`/accountz`: the accounts, JetStream on in the bus account alone, every
other account importing from the bus account only; `/connz?auth=true`, since `/accountz` lists no
users: every connected user in its own account, the provisioner in the bus account) and fails on
any departure: an account that imports from anywhere but the bus account, or imports a subject
(a `$JS.API.>` added by hand, say) the role does not render for its user. A connection the server
lists before its CONNECT is processed (no user yet: a client mid-handshake, or a TCP probe of the
port) is skipped, since it can do nothing and is closed unless it authenticates; and when
`/connz` reports more connections (`total`) than it returned, the hook fails, because it could not
check them all. It fails as well on any stream in the bus account whose configuration has a
`republish`, `mirror`, `sources` or `subject_transform` (filter `hnx_bus_stream_redirects`; see
below), and it warns, without changing anything, about a stream in the bus account that
lacks `deny_delete` or `deny_purge` (a stream created before the adapter set them, such as
`HNX_BROKER`; the break-glass step below adds them). For alerting between health runs, the role
can add a monitor user (`events_bus_monitor_user`, its password `events_bus_monitor_password_ref`):
an account of its own (`<account>-<user>`) that imports exactly
`$JS.EVENT.ADVISORY.STREAM.DELETED.>`, `$JS.EVENT.ADVISORY.CONSUMER.DELETED.>` and
`$JS.EVENT.ADVISORY.STREAM.UPDATED.>` from the bus account as STREAM imports, may subscribe to
those three alone and publish nothing (tested against the pinned server: a durable the
provisioner deletes reaches it as `CONSUMER.DELETED`). None should ever fire outside a
break-glass step. What subscribes as that user and pages is the site's (the role ships no
watcher); without one, the health hook is the backstop.

**What the ACL cannot close: the provisioner's request bodies.** A grant names a call's subject,
never its body, and nats-server does not stop a stream's `republish.dest` (nor a `mirror`,
`sources` or a `subject_transform`) from pointing into `$JS.API`: what the stream then sends there
is taken as a JetStream request. So whoever holds the provisioner's credential can create a
declared stream that is missing at that moment (the first deploy, a newly declared stream, or one
that went missing and has not been re-created yet) with a republish to
`$JS.API.STREAM.DELETE.<other stream>` and delete that stream, `deny_delete` notwithstanding
(security F1 of #361, reproduced on 2.15.1). Three controls narrow it and none closes it: the
provisioner may create a declared stream (or its DLQ) only; the adapter's `provision_streams`
refuses to send a stream configuration with a republish, mirror, sources or subject transform;
and the `health` hook fails on any stream in the bus account that carries one (none is ever
declared: the role's streams take no such key). The provisioner's credential is the operator's,
and its compromise is detected after the fact (that health failure, the missing-stream check, the
monitor's `STREAM.DELETED` advisory), not prevented. Keep `events_bus_admin_password_ref` out of
every client's reach.

A stream created before the flags keeps its own settings (the role never changes an existing
stream). Adding them in place is a **break-glass step**, done by hand and undone in the same
sitting:

1. after any purge the stream still needs (none is possible after), create a temporary bus
   credential that holds `$JS.API.STREAM.INFO.<stream>` and `$JS.API.STREAM.UPDATE.<stream>` (and
   `_DLQ`), kept OUTSIDE the inventory (a one-off user in a scratch copy of the server
   configuration, or the provisioner's grant added for this run only, never committed);
2. `STREAM.UPDATE` each stream with its current configuration plus `deny_delete: true` and
   `deny_purge: true` (`nats stream edit`; the messages are kept) and check `STREAM.INFO` shows
   both flags and the same message count;
3. remove the grant (or the temporary user), re-run the role, and `grep -c UPDATE
   /etc/hnx-events/nats.conf`: it must print 0. Until it does, the evidence is not final.

### Agents: the MCP tools

`hnx broker mcp --socket PATH` (extra `homelabnext[mcp]`) is a stdio MCP server for one agent. It
connects to the socket as its own process, so the agent acts as the profile its system user maps
to and **no tool takes an identity**. Tools: `broker_actions` (what you may do: each action's tier,
kind, parameters and whether it needs approval, derived from the manifest by `decide()` itself),
`broker_call`, `broker_submit`, `broker_status`, `broker_run`, `broker_cancel`, `broker_pending`
(your own pending requests), and the lane shortcuts `memory_write`, `finding_write` and
`proposal_file`. Where the manifest has a records lane, the
[records tools](#records-lanes-holds-and-preconditions) too. A refusal is a tool error `refused (REASON): MESSAGE`.

An agent's MCP client configuration, started under the agent's own user, is generated from the
[MCP catalog](mcp-catalog.md) ([[mcp-catalog]]), never written by hand:
`hnx mcp catalog render --spec examples/mcp/clients/claude-code.yml` writes
`examples/mcp/clients/claude-code/broker-agent.mcp.json` for the example profile
`profile:broker-agent` (granted `hnx-broker`, `hnx-catalog` and an instance of `notes`), and
`make mcp-check` fails when it drifts. Its `hnx-broker` entry:

<!-- hnx:mcp-render examples/mcp/clients/claude-code/broker-agent.mcp.json hnx-broker -->
```json
{
  "hnx-broker": {
    "args": [
      "broker",
      "mcp",
      "--socket",
      "/run/hnx-broker/broker.sock"
    ],
    "command": "hnx",
    "type": "stdio"
  }
}
```

A compiled agent profile grants it as `hnx-broker` in `grants.mcp`; its catalog record
(`examples/mcp/hnx-broker.yml`) classes each tool, `exec` being the worst a broker action can be,
so a reader profile cannot hold it. What the agent may actually do is still the
broker manifest's grant for its profile. See also [MCP server](mcp.md) ([[mcp]]).

### The CLI against a running broker

Every request command takes `--socket PATH` (or `$HNX_BROKER_SOCKET`) and then asks the running
broker instead of opening the state: `actions`, `call`, `submit`, `status`, `run`, `cancel` and
`pending --mine` act as this process's mapped profile (`--as` is a usage error), `approve`/`deny`
`--as ISSUER:SUBJECT` need this process to be a relay, and `pending` and `audit` list for a relay.
`status` is the owner's full view: the request, its state and verdict, its result, and every
approval filed for it, each with `approver_kind` (`human`, `agent`, or null when the approver is no
longer in the manifest), judged against the manifest when asked. That, not an event's `tier_used`,
is what StackStorm's approved-run rule (A03) trusts ([stackstorm.md](stackstorm.md)).

### Approval relays: the protocol

The hub's Approvals page (behind the SSO front door, [below](#front-door-approvals)) is a relay:
it authenticates a person, then speaks to the socket with `BrokerClient`
(`homelabnext/broker/client.py`). The wire format, for a client in another language:

- connect to the socket as the relay's user; write one JSON object and a newline (or close the
  write side); read one JSON object and a newline; the server closes;
- request `{"v": 1, "op": OP, ...}` with these relay operations (those on records are under
  [Records](#records-lanes-holds-and-preconditions)):

| op | fields | result |
|---|---|---|
| `pending` | - | `{"requests": [{request_id, action, actor, target, params, created, digest, approved, approval_state}]}` |
| `approve` | `request_id`, `approver: {issuer, subject}`, `note` (optional, at most 500 chars, the approval schema's `note.maxLength`); optional, together: `modified_text`, `modified_param`, and `modified_digest` ([approval with changes](#approval-with-changes)) | the approval document (`schemas/broker/approval`) |
| `deny` | as `approve` | the denial document |
| `audit` | optional filters `action`, `caller`, `outcome`, `operation`, `request_id`; `tail` (default 50, 0-500) | `{"records": [...]}` (`schemas/broker/audit`) |
| `fleet-stop` / `fleet-start` | `approver: {issuer, subject}` | `{fleet_stopped, held_by}` ([Fleet stop](#fleet-stop)) |
| `health` | - (an operator may ask it too) | `{status, fleet_stopped, held_by: [{switch, reason}]}` |

- response `{"ok": true, "result": ...}` or `{"ok": false, "error": REASON, "kind": "Denied" |
  "InvalidArguments" | "BrokerError", "message": TEXT}`.

A `pending` row's `approval_state` is what a relay shows and acts on: `none` (show approve and
deny), `valid` (approved, the owner may run it now: no form), `expired` or `consumed` (the earlier
approval can no longer be used: show the form again, a fresh approval is accepted), `invalid`
(the approval no longer matches: show the form). `approved` is `true` exactly when the state is
`valid`; a relay written against the older field keeps working and stops hiding an expired one.

`approver.issuer` must be the relay's own `issuer`, exactly (else `relay-issuer-mismatch`);
`subject` is the person's SSO username: the IdP's `preferred_username` claim, the one claim the
platform names a person by (`homelabnext.edge_identity.USERNAME_CLAIM`; the SSH CA signs from it
too, ADR-0034). The broker then applies the manifest's rules to that person:
`approval-approver-not-allowed`, `approval-self-approved`, `approval-agent-approver`. A relay
never runs, submits or reads a request for itself (`not-a-caller`).

### Sandbox socket framing

A Code Mode sandbox (a `codemode.sandboxes` peer, [above](#code-mode-capability-tokens)) speaks
the same protocol with one addition, so that its token never travels inside a body the broker
parses, audits or names in a log line: the token goes on a **bearer line** of its own.

- **Reading.** A request without a bearer line is read as before: up to its first newline, or up
  to EOF (a client may close its write side instead of sending the newline), within the read
  timeout (`--timeout`), else `request-timeout`. When the first line starts with `hnxcmt_` (the
  prefix every token has; `BEARER_PREFIX` of `homelabnext/broker/tokens.py`), that line is the
  bearer and the read goes on to the next newline or EOF: the body is the line after the bearer,
  and anything after the body's newline is ignored, as it is for every request.
- **Detection.** Any first line without the prefix is the body, as for every other peer: a token
  sent without its prefix, or anything not JSON, is parsed as the body and answered
  `request-malformed`.
- **The bearer line.** At most 256 bytes (`MAX_BEARER_BYTES`) before its newline, else the request
  is answered `request-too-large` without being parsed; a trailing `\r` is stripped and the line
  is decoded as ASCII, a byte that is not ASCII becoming a replacement character, so such a
  bearer is a secret no token has: `token-invalid`, like a well-formed bearer whose secret is
  unknown, wrong or of a token since removed. The body after it keeps the usual limit
  (`--max-request-bytes`), and EOF right after the bearer line is an empty body
  (`request-malformed`).
- **Who sends one.** Only a sandbox, and only with `token-call`, `token-submit` and `token-run`:
  a bearer line from any other peer, and a sandbox's token operation without one, are
  `request-invalid`; so is a body naming a `token` field. `BrokerClient` will not send a malformed
  token (not the prefix, not one printable ASCII line of at most 256 bytes): it raises `Denied`
  with reason `token-invalid` itself, unsent, which is the broker's answer to a secret it does
  not know (the broker would read a line without the prefix as the body: `request-malformed`).
- **Example.** `hnxcmt_<43 characters>\n{"v": 1, "op": "token-call", "action": "dns.lookup",
  "params": {"name": "app-01"}}\n`; the answer is one JSON object as usual. A `token-issue`
  answer carries the new token's secret beside the result, `{"ok": true, "result": {"claims":
  ...}, "secret": "<the token>"}`, never inside it.
- **Versioning.** Requests without a bearer line are unchanged on the wire, and `v` stays 1. A
  future bearer scheme takes a new prefix (or a new `v`), never a new meaning for `hnxcmt_`.

### Front-door approvals

`hnx status serve` with an `approvals:` block in its `agents.yml` serves `/approvals`: the requests
awaiting an approver (action, actor, target, params, created, digest, age) and the recent
decisions, with approve and deny for people in the hub's **approver group**. Setup and the full
list of refusals: [status hub](status.md#the-approvals-page-broker-stage-2b) ([[status]]). In
short:

- the hub runs as its own user (`hnx-hub`), listed once in `approval_relays` with the issuer its
  front door authenticates (`sso`); the people who may approve are in the manifest's `approvers`;
- the page reuses the private tier's front door (trusted proxy, shared secret header, identity
  header), then requires an approver group (none of them a viewer group) to decide;
- the approver sent to the broker is `{issuer: <configured>, subject: <the front door's
  username>}`, never a form field. The username is the IdP's `preferred_username` claim, which the
  reference auth proxy (oauth2-proxy, `--set-xauthrequest`) sends as
  `X-Auth-Request-Preferred-Username` and the generated edge snippet copies; it is **not**
  `X-Auth-Request-User`, which carries the proxy's user-id claim (an email by default, or `sub`)
  that no allowlist names. It is the same claim the SSH CA signs a person's certificate from, so
  the allowlist entry and the certificate name one person once. The username is sent **unchanged**:
  an IdP's usernames may be case-sensitive (`Bob` and `bob` may be two accounts), so the hub does
  not lower-case them, and a username that is not already canonical (lower-case, as the approver
  allowlist names it) cannot decide. Name approvers in the IdP in lower case (the default IdP
  stores them lower case). A username can be renamed by an IdP admin; pinning the approver to the
  IdP's immutable id (the token's `sub` claim, which the auth proxy could pass next to the
  username) is a recommended follow-up: the hub does not receive it today;
- the form carries the request id **and the digest shown**; the hub refuses (`409`) when the
  broker's current digest differs, so a person approves exactly what they read, and the broker
  binds the approval to that digest again; an *Approve with changes* form also carries the edited
  text, which the hub sends with its sha256 and the broker binds as well
  ([approval with changes](#approval-with-changes));
- `POST` only, same-origin `Origin`/`Referer`, an HMAC token bound to the request, the digest and
  the approver; a re-submit is answered "already" and files nothing; every attempt is logged.

### Remote agents

There is no network listener. An agent on another host reaches the broker over SSH, logging in as
its own user on the broker host. The login's one job is a **stdio relay** to the socket:

```sh
ssh hnx-agent-vault@broker-host        # runs only: /usr/bin/socat -t 600 STDIO UNIX-CONNECT:/run/hnx-broker/broker.sock
```

The client end bridges that stdin/stdout to a local Unix socket (or speaks the broker's protocol
over it directly). The peer the broker sees is the `socat` process, which runs as the logged-in
user, so the mapping (`callers:` in the manifest) is the same as for a local agent.

The client half-closes once its request is out. `socat` then waits `-t` seconds for the answer
(`broker_remote_relay_wait_s`, default 600) and drops it after that; its own default is 0.5 s, which loses the
answer of any action slower than that although the action ran. A client of your own half-closes, or closes once
it has its answer: one that does neither and reads to end-of-file holds the connection for the whole `-t`.

An `ssh -L <local socket>:<broker socket>` forward is **not** used: `sshd` denies every local
forward, socket paths included, unless `AllowTcpForwarding` permits local TCP forwards, and
`PermitOpen` cannot name a path, so the only way to allow it also allows forwarding to any TCP
port the account can reach. The relay needs no forwarding at all.

The `broker` role builds this from `broker_remote_peers`:

```yaml
broker_remote_peers:
  - user: hnx-agent-vault
    from: [peer-host-address/32]            # the peer's addresses (a host or a /24 at the widest); never any address
    pubkey: "ssh-ed25519 AAAA... bridge@workstation"   # one public key line, no options
```

For each peer it creates the account like any other peer (its own group, in
`broker_clients_group`, in `broker_remote_ssh_group` so `AllowGroups` admits it) but with a home
under `broker_remote_home` (root-owned, as is its `.ssh`, so the login cannot rewrite its key) and
the shell `/bin/sh`: a forced command runs through the login shell, which `nologin` refuses. Its
`authorized_keys` line is `restrict,from="<from>",command="/usr/bin/socat -t 600 STDIO UNIX-CONNECT:<socket>" <pubkey>`,
and a `Match User` block in `broker_remote_sshd_dropin` sets `DisableForwarding yes`,
`PermitListen none`, `PermitTTY no`, `PermitTunnel no`, `PermitUserRC no` and the same
`ForceCommand`. The drop-in is checked with `sshd -t` before it replaces the live file and again
as part of the whole configuration, and `sshd` is **reloaded**, never restarted. The role refuses a
peer whose user is root, the broker's or the relay's, whose `pubkey` is not exactly one
`ssh-ed25519`/`ecdsa` line, or whose `from` is empty, wider than a /24 (IPv4) or /64 (IPv6), or
open. Other peers (`broker_client_users`) keep `nologin` and no home.

**Adopting a hand-made login.** The `user` module changes an account only where it differs, and
`usermod -d` refuses while the account has a process (an open session), so set
`broker_remote_home` to the parent of the existing home (`/var/lib/hnx-vault-forward` for
`/var/lib/hnx-vault-forward/<user>`) and `broker_remote_sshd_dropin` to the existing drop-in: the
first run then changes no account and rewrites only the file's comment header.

## Walkthrough

From a checkout, with the example manifest (`examples/broker/`: one agent profile `triage`, the
memory, findings, proposals and records lanes, a read-only `service.status`, an approval-gated
`service.restart` and the read-only `dns.lookup`, `dhcp.leases` and `hypervisor.guests` stand-ins).
The records lanes mean the restart names an approved note. It sets `dev_identity: true`, so the
CLI's asserted `--as` drives it directly; start with an empty `runs/broker-demo`:

```sh
export HNX_BROKER_MANIFEST=examples/broker/manifest.yml
export HNX_BROKER_STATE=$PWD/runs/broker-demo/state HNX_BROKER_DATA_ROOT=$PWD/runs/broker-demo/data   # full paths
hnx broker validate "$HNX_BROKER_MANIFEST"

# a lane write: the agent's own memory
R=$(hnx broker submit memory.write --as profile:triage --params '{"name":"queue-notes.md","content":"drains slowly\n"}')
hnx broker run "$R" --as profile:triage          # -> runs/broker-demo/data/memory/triage/queue-notes.md
hnx broker submit memory.write --as profile:triage --params '{"name":"../../x.md","content":"x"}'
                                                  # refused (lane-name-invalid), exit 1

# a read-only handler
S=$(hnx broker submit service.status --as profile:reader --target svc:queue)
hnx broker run "$S" --as profile:reader

# an action that changes a live system names the approved note it carries out
hnx broker submit service.restart --as profile:triage --target svc:queue --params '{"grace_s":30}'
                                                  # refused (record-unlinked)

# so file a proposal into the records inbox, and a person approves it
N=$(hnx broker submit proposal.file --as profile:triage --params \
  '{"note":{"title":"Raise the queue drain timeout","risk":"low","rollback":"set it back"},"body":"Seen twice."}' | cut -d' ' -f1)
hnx broker run "$N" --as profile:triage
NOTE=$(ls runs/broker-demo/data/records/inbox)     # the note just filed
hnx records decide approve "$NOTE" --root runs/broker-demo/data/records --by sso:operator-one

# the approval-gated action, carrying it out
P=$(hnx broker submit service.restart --as profile:triage --target svc:queue --params '{"grace_s":30}' \
  --related "$NOTE" | cut -d' ' -f1)
hnx broker run "$P" --as profile:triage          # refused (approval-required)
hnx broker pending
hnx broker approve "$P" --as sso:triage          # refused (approval-self-approved)
hnx broker approve "$P" --as sso:operator-one
HNX_BROKER_SECRET_DEMO_API_TOKEN=fake-demo-token hnx broker run "$P" --as profile:triage

hnx broker audit --tail 20                        # every outcome above, refusals included
```

`--json` on any command prints machine-readable output; exit status is 0 ok, 1 refused (the reason
is printed), 2 usage error or invalid manifest. `tests/broker/test_broker_cli.py` runs this walkthrough.

## Migrating from a vault proposal queue

The pattern the broker replaces (ADR-0017, "Context") is common enough to have a path off it: a
vault directory where agents may write only into a `proposed/` zone (a guard hook enforcing it), a
dashboard in which a person approves or denies, which moves the file into an `approved/` or
`denied/` directory, a sync job that acts on what was approved, and a `completion-request` note
whose `related:` list closes approved items into `completed/`.

| Vault pattern | Broker |
|---|---|
| a writable zone per agent (guard hook allows writes under `proposed/`, `findings/`, ...) | a **lane** per zone: `proposal.file` (kind `records-inbox`) for `proposed/`, `finding.write` / `memory.write` (kind `files`, per actor) for the others; the guard's allow rules become the manifest's `grants` |
| the dashboard's approve / deny (a file move) | the hub's **Approvals page** (`/approvals`) for actions that need approval: approve/deny bound to the request digest, by a person the front door authenticated |
| the sync job that applies approved items | a **broker run**: each change the job made becomes an action with a pinned handler, `requires_approval: true`; the owner (or a scheduler acting as that profile) runs it once approved, and the approval is consumed exactly once |
| reviewing a proposal note (`proposed/` -> `approved/`) | the records lifecycle ([ADR-0010](adr/0010-records-lifecycle-as-an-api.md)): `hnx records decide approve\|deny NAME --root DIR --by WHO` (`homelabnext.records.decider`) moves inbox notes into `decided/approved` / `decided/denied`; run it as a different OS user from the broker's lanes, since each decided note is a new file the decider's user writes, mode 0640, so agents read `decided/` through its group (a symlink or a hard-linked note is refused); `inbox/` and `decided/` must be on one mount, since a move claims the note with a rename into `decided/.claims/` (across mounts it is refused) |
| `completion-request` with `related:` | a **records-lifecycle transition**: an agent files a `completion-request` note (its own lane, `note_types: [completion-request]`) and the decider's `complete` (`hnx records decide complete NAME`) moves every `related:` item `decided/approved` -> `decided/completed` |
| the guard's audit / the vault's git history | the broker's audit trail: one record per outcome, refusals included, each with the authenticated peer (`via`) |

**Move the existing queue** with `hnx broker import-proposals DIR`. It reads every `*.md` directly
in `DIR` (front-matter + body), maps each proposal to a `proposal.file` lane record and reports
the rest; it is a dry run unless `--apply`:

```sh
hnx broker import-proposals /path/to/old-vault/proposed                 # dry run: what would be filed
hnx broker import-proposals /path/to/old-vault/proposed --default-rollback "revert the change"
hnx broker import-proposals /path/to/old-vault/proposed --apply --socket /run/hnx-broker/broker.sock
```

| records note | taken from | if absent |
|---|---|---|
| `title` | `title`, `summary`, `subject`; else the body's first `# heading` | not imported |
| `risk` | `risk`, `risk_level`, `severity` (`low`, `medium`, `high`; `med`/`moderate` -> `medium`, `critical` -> `high`) | `--default-risk`, else not imported |
| `rollback` | `rollback`, `rollback_plan`, `backout` | `--default-rollback`, else not imported |
| original date | `created`, `date` (a bare date is midnight UTC): kept as provenance `created:<timestamp>`; the filed note's `created` is the broker's clock | the filename's leading date, else the file's mtime |
| `affects`, `related` | the same keys, when valid | dropped and reported |
| `provenance` | `inputs`: `imported-from:<file>`, `requested-by:<original agent>`; `source`: the importing caller | - |
| slug | the original agent's name, then the filename after its date (and that name) | the agent's name, then the title |

`requesting_agent` is never carried over: the broker binds it to the caller doing the import (with
`--socket`, the importer's mapped profile; without it, `--as`, only under `dev_identity`), so an
import cannot file a note as another agent; the original requester survives as provenance.
`status` is dropped (the broker keeps state). A `completion-request` or any other non-proposal
`type` is skipped and reported (close those with the records lifecycle). Every other key is listed
as unmapped. Filenames come from the day of the import and the slug, so a second `--apply` the
same day reports `lane-exists` and adds nothing (a re-run on a later day files the queue again:
run `--apply` once, after a clean dry run); the slug keeps the original agent's name, so two
agents' proposals with the same title get two files, and two source files that would still share
one name are a `conflict` (the second is not filed). Exit status 1 when any file could not be mapped or
filed, or conflicts.

**The import is rate-limited like any agent.** Each file is one `proposal.file` write, so a large
queue meets the proposals lane's write rate (`max_writes_per_hour`, 120 an hour on a shared lane by
default), its per-actor share (`max_files_per_actor`, an eighth of `max_files` by default) and,
over `--socket`, the importer's own `refusal_limit`. The importer stops at the first
`lane-rate-exceeded`, `lane-quota-exceeded` or `rate-limited` and reports every remaining file
`not-attempted` (exit 1) rather than sending each to be refused; re-run `--apply` once the window
clears (the files already filed report `exists`). For a queue of more than about a hundred, raise
the lane's `max_writes_per_hour` and `max_files_per_actor` for the import in the manifest, and set
them back afterwards. A
suggested order: run the broker in `shadow` beside the guard hook, import the queue, point the
agents at the MCP tools, then remove the agents' write access to the old directory.

### The whole vault: `import-vault`

`hnx broker import-vault DIR --map FILE` brings a vault's whole history into the records tree:
what waits, what a person decided, findings, the tasking queue with its holds, deconfliction
entries and recalls. **The folder a note lies in is its state**; its `status:` is not read for it.
It runs offline, as the broker's user (it takes `<state>/broker.lock`, so it refuses while the
broker serves), and writes nothing without `--apply`.

In order:

1. Write the map file (below). Point `--manifest` and `--state` at the broker's own.
2. Stop the broker.
3. Run it without `--apply` until the report has no stop and nothing you want is "not imported".
4. Run it with `--apply`, read the report, start the broker.
5. Then take the agents' write access to the vault away.

```yaml
agents: {scout: "profile:triage"}      # every name the vault calls an agent: needed
holds: {HOLD-20260107-03: service.restart}  # a hold that does not name what it holds
recalls:                               # a marker says neither; the contract needs both
  2026-01-06T1000-recall: {parts: {all: drop the cached copy}, drill: false}
types: {approval-request: proposal}    # a note type of your own -> a records type
folders: {proposed: proposed, ledger: null}  # where each source is; null: there is none
defaults: {risk: medium, rollback: revert, blind: false}
```

The sources and their default folders: `proposed/`, `approved/`, `denied/`, `completed/`,
`findings/` (any depth), `tasking/queue.md` (`### RFI-/TASK-/HOLD-` blocks of `- key: value`
lines), `deconfliction/` (YAML) and `incident/` (recall markers and their acks). A folder that is
not there stops the import unless the map gives it as `null`.

An imported note says `imported: {from, legacy_id, sha256, identity: asserted}` and keeps the old
front matter under `vault`; its decision's sidecar says `decided_by: legacy:...` and `channel:
import`. A legacy id (`TASK-...`, a file name) is kept in `aliases.yml` and `records.read` takes
it. Nothing is guessed: an unmapped name, type, hold target or recall **stops the run** (exit 2);
an item the records contract cannot hold is reported with its reason and left in the vault (exit
1). The report, `<state>/imports/<run>.json`, has every file and queue item with its outcome,
counts per source that must add up, and each records directory's bytes against its cap.

**Writing it all or saying what stays out.** While any item cannot be imported, `--apply`
writes nothing (exit 2) and prints them. `--accept-not-imported N`, with the number the dry run
gave, writes the rest; each hold among them is also named (`--accept-hold ID`), and what such a
hold holds stays out with it. A hold that is not imported and whose target is not known stops the
run.

**Every file is named.** Every file under `DIR` has a row, those in no folder the map names too,
and so has every line of the queue that opens with an item id, fenced or not. No link is
followed. A date in the future is not imported. A run stopped part way is finished by running it
again.

**An imported approval starts nothing.** The records read it `approved`, marked
`imported_approval`; it is not clear to proceed, and a request that needs `approved_record` is
refused `record-imported`. There is no way to approve the same record again: **file a new note
that names the old one and have a person approve that**. Imported holds go on blocking.

**While the vault is still the record** (ADR-0044 decision 12):

- `--apply --incremental` brings an earlier import up to the vault. A waiting note the vault has
  decided is moved as the decider moves one, with a `channel: import` sidecar; an approved one
  now completed gets a completion event; a queue item, ledger entry or recall gets an update,
  close, release or resolve event. What a person decided in the broker since is **kept** and
  never changed. A note's text is never edited: a source whose text changed is named, and so is
  a new note or hold under the name of one the broker decided.
- A hold that names something else now gets a new hold record for it and the old one is
  released. An approval the vault took back (denied, or back to proposed) has no move at the
  broker, so the import **holds** the record ("denied in the vault on DATE"), and the relay does
  not complete it. A record whose source is gone from the vault is named, and left as it is.
- The offline `hnx records decide` checks no hold (it needs a shell as the broker's user): only
  the relay refuses to complete an item the vault denied.
- A record whose source is gone is asked about once: after `--apply` with its number it is
  remembered (`<state>/imports/accepted-gone.json`) and listed apart, outside the number.
- A run that stopped part way is said by the next one, which finishes it
  (`<state>/imports/*.started.json`, `.progress`, `.finished`).
- `--compare` imports the vault into an empty tree of its own, folds it and the broker's tree,
  and lists every difference in: waiting, approved and not completed, denied, findings, held,
  active recalls, open tasks, open ledger entries, and what each record on both sides says. It
  writes nothing to the records, exits 1 when there is one, and prints what it compared and what
  it did not.

Both run offline, like the first import.

## Testing

| Layer | What runs | Where |
|---|---|---|
| unit | the engine, lanes, exec handlers, the socket server (peer map, refusals, modes), the CLI, the outbox (emit order across processes and a clock stepped back; `test_broker_outbox.py`), the outbox relay (ordering, a lost PubAck, a crash before the mark, the bus down, poison and malformed files, `--skip`, the first start, pruning; `test_broker_relay.py`), the MCP tools in memory and over stdio, the hub's Approvals page against a real `hnx broker serve` | `tests/broker/`, `tests/status/test_approvals.py` (`pytest`, every pull request) |
| handlers under their own users | the shim behind a real socket (`test_broker_isolated.py`), the role's refusals and installed units (`tests/roles/test_broker_handler_units.py`), and on a throwaway systemd host the whole role: a probe handler runs as its own user and is refused the broker's state, audit trail, secrets and sockets (`tests/roles/test_broker_handler_units_live.py`) | `tests/broker/`, `tests/roles/` (every pull request); the live one in CI's `handler-units` job |
| scenario, local processes | `compose/lab-in-a-box/broker_e2e.py`'s scenario against a broker socket, a hub subprocess, the agent's `hnx broker mcp` behind a real MCP stdio client and `hnx broker` CLI calls, all as the test's uid (the broker maps each process to a distinct uid by the role it was started with) | `tests/compose/test_lab_broker_e2e.py` (every pull request, with the `mcp` extra) |
| end to end, real uids | the same scenario in the lab-in-a-box: the broker (`hnx-broker`, no network, `manifest.production.yml`), the hub (`hnx-hub`, the relay) and the edge in three containers sharing the socket volume; the edge also runs the broker's outbox relay as its own user, `hnx-broker-relay`, with only the broker's `outbox/` (read-only) and its own `relay/` mounted, against the lab's NATS JetStream (`events`) | the nightly smoke's `broker` check; locally `make lab-broker` (or `make lab-smoke` for the whole lab) |

The scenario's steps, each a line of the report (`broker_e2e.py run --json`, and the smoke's
`broker` check detail):

1. `mcp-tools`: the agent's MCP server lists its tools; `broker_actions` names the profile the
   peer's uid maps to;
2. `memory-write`: `memory_write` lands in `<data-root>/memory/<profile>/`, mode `600`, owned by
   the broker, not the agent;
3. `proposal-file`: `proposal_file` files `records/inbox/<date>-<agent>-<slug>-<tag>.md`; the
   hub's user reads it back through the relay (`records-pending`: its name, type, title, text and
   the peer's profile as requester). No step looks into the records tree, which is closed;
4. `submit-without-record`, `agent-cannot-approve-record`, `record-approve`: the restart without
   `related` is refused (`record-unlinked`), the agent's `records-decide` is refused
   (`not-an-approval-relay`), and the hub's user approves the note for the approver;
5. `submit`, `run-before-approval`: the restart naming the note is pending and `broker_run` is
   refused (`approval-required`);
6. `unknown-caller`: `hnx broker actions` from an unmapped uid is refused before its request is
   read;
7. `agent-cannot-approve`: `hnx broker approve` from the agent's uid is refused
   (`not-an-approval-relay`);
8. `hub-front-door`: `/approvals` without the front-door secret is `403`;
9. `hub-approve`: the edge (the hub's one trusted proxy) reads `/approvals?request=ID` with the
   front-door secret and the approver's identity and groups, takes the form's digest and CSRF
   token, and posts `decision=approve` to `/approvals/decide` with a same-origin `Origin`; `200`;
10. `run-once`, `second-run-refused`: the agent runs it once; a second run is refused
   (`not-pending`);
11. `bus-relay` (with a bus: the lab, and the local test over the JetStream wire fake):
    `hnx broker relay --once` as the relay's uid (`hnx-broker-relay`) publishes the request's `decision.requested` and
    `decision.returned`, in that order, with source `svc:broker` and the event id as
    `Nats-Msg-Id`, and a second pass publishes nothing;
12. `bus-acl` (with a bus): a client without a user is refused; the StackStorm bridge's NATS user
    (`hnx-st2-bridge`) tries to publish a forged `decision.returned` for the request with source
    `svc:broker`, `verdict: accept`, `tier_used: human` and is refused by the server (a permission
    violation), as are its `STREAM.PURGE`, a push consumer create in every form (the filtered
    `CONSUMER.CREATE.<stream>.<durable>.<filter>` included) and `STREAM.UPDATE`; the stream's last
    `decision.returned` is still the broker's; the bridge's user binds to its durable, pulls and
    acks; and the reply-subject attacks (round 5): a pull, an ack and the bridge's and the
    relay's `CONSUMER.INFO`/`STREAM.INFO`, each sent with reply `$JS.API.STREAM.DELETE.<stream>`,
    `CONSUMER.DELETE.<stream>.<durable>`, `STREAM.PURGE.<stream>` and two stream subjects, leave
    the stream, its flags, its last sequence and the durable as they were (on a wire that can set
    a reply subject, nats-py's; `run --bus-api-prefix` names the client accounts' import prefix);
13. `audit`: the relay's `hnx broker audit` holds a record of every step, each with the peer's
    `via: uid:<n>` (agent, unmapped uid and relay).

## Embedding

```python
from homelabnext.broker.service import BrokerService

broker = BrokerService.from_manifest(
    "manifest.yml",
    "/var/lib/hnx-broker/state",
    data_root="/srv/agents",
    bus=event_bus,
    notifier=notifier,
)
broker.call("profile:triage", "memory.write", {"name": "notes.md", "content": "..."})
rid = broker.submit("profile:triage", "service.restart", {"grace_s": 30}, target="svc:queue")
broker.approve(rid, "sso:operator-one")
broker.run("profile:triage", rid)
```

`hnx conform run broker --target broker-reference` runs the capability suite against it.
