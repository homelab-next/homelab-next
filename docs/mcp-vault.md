---
summary: "The scoped vault server: line, section and search reads, newest-first lists, verdicts, waiting proposals, loopback, findings, state writes, a record file."
summary_of: outline:sha256:7275cf33c937ab54
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The scoped vault server: lines, sections, search and state files

[`hnx vault mcp`](mcp.md) reads a snapshot of a notes vault and writes an outbox
([ADR-0057](adr/0057-an-interim-vault-edge-while-agents-move.md)). This page is the part of it
that goes beyond reading a note and creating one: reading a large note in parts, finding a section
or a line, and replacing a whole state file safely. Who is asking, scope rules and settings are
unchanged and are described in [mcp](mcp.md).

## Reading a large note

`read_vault_file(path, offset?, limit?, unit?)` still returns at most `read_max_bytes` per call
(default 24000, cap 64000). `unit` is `bytes` (the default: `offset` and `limit` count bytes, as
always) or `lines`:

* with `unit: lines`, `offset` is the number of lines to skip (0-based) and `limit` the most lines
  to return; the answer has `total_lines`, `offset`, `truncated` and `next_offset`, which is the
  next line to ask for (null at the end). The byte cap still holds per call, so a call may return
  fewer lines than `limit`;
* a single line longer than the cap is returned cut (`line_truncated: true`) and the next call
  starts at the following line, so a read always moves on;
* a line read takes in the whole file, so it refuses a file over 8 MiB.

`md_section(path, heading)` returns one Markdown section: from the ATX heading (`#` to `######`)
to the next heading of the same or a higher level, subsections included. `heading` is the text,
case-insensitive and with white space collapsed (`alpha`), or with its marks to pin the level
(`## Alpha`). Headings inside a fenced code block are ignored; setext headings (an underline) are
not recognised. With no such heading, the one heading that begins with the text is taken (the next
character is no letter or digit); several such are refused and named. A refusal names at most 20
headings, 80 characters each. The answer has `start_line`, `end_line` (1-based), `level`, `other_matches` (the
lines of further headings of that name), and is cut at `read_max_bytes`: `truncated` and
`next_offset`, a line to continue with `read_vault_file` and `unit: lines`.

`md_find(path, pattern, max_hits?, ignore_case?)` finds a **fixed string** (no pattern syntax): at
most `max_hits` lines (default 20, up to 100), each with `line` (1-based), `text` and the line
`before` and `after` (null at the ends); `total_hits` counts every match. Each line is clipped to
200 characters. A pattern is one line of at most 200 characters.

Both read exactly what `read_vault_file` would: the same scope check, the caller's own outbox copy
(and a pending state update, below) before the snapshot.

## Listing a large directory: `list_vault_files(prefix, order?, offset?, limit?)`

Notes are named with a leading date or time, so name descending is newest first. `order` is
`newest` (the default: name descending) or `name` (ascending). In both, `dir/` entries come first
and files after them, each group in the chosen order. `limit` is 1 to `list_max` (default and cap:
`list_max`, 200 unless configured) and `offset` is an integer >= 0; anything else, or another
`order`, is refused with a plain message. The answer has `entries`, `total` (every entry the caller
may see under that prefix, outbox and snapshot together), `offset`, `next_offset` (the offset for
the next page, `null` when done) and `truncated` (more entries follow). To reach the oldest,
page on `next_offset`; the newest are on the first page. Scope is the same as before: a prefix
outside the caller's readable prefixes is refused (the refusal, here and in every read, names the
caller's own entries and nothing about what exists), and pending outbox notes are listed (for
`proposed/` apart from the entries, below).

### `proposed/`: what waits, and what was only filed

The outbox keeps its copy of a proposal after the note left the vault's `proposed/`. So for
`proposed/` the `entries` and their `total` are the snapshot's alone: what waits for a person.
Every answer has `snapshot_time`, the time of the snapshot (UTC), or `null` when it is not known. A
`proposed/` that is empty or not there answers with `total` 0 and that time, so that a reader sees
a sync that stopped; a missing folder without a known time, or a missing snapshot, is an error. A
lane that may write there also gets:

* `outbox_only`: a mark for each proposal that is in the outbox and not in the snapshot's
  `proposed/` (`{"<file name>": "<mark>"}`, the same on every page: at most `limit`, those that
  may still arrive before the `not-waiting` ones, each group cut in the chosen `order`;
  `outbox_only_total` counts them all). A decided one is not among them: it lies in
  `human/`. `read_vault_file` reads each of them, and `fields` covers them too.

| Mark | What the server sees |
|---|---|
| `on-its-way` | no sync has run since the note was written, or only one that may have begun before it |
| `not-waiting` | a sync has run since, and the note is not in `proposed/`: it was settled, withdrawn, answered or refused by the sync. Which of them, the server cannot see |
| `unknown` | the server cannot tell: the time of the last sync is not known, or the snapshot has no `proposed/` folder |

**What the sync must do.** Set the modification time of the folder `snapshot/` at the end of each run,
also when it had nothing to send, and **only of a run that emptied the outbox too**. The server
compares the time a note was written with it. It allows 15 minutes for one run and for two clocks
that differ: so long a note is `on-its-way`, and so soon a run has to end. The server cannot check
that the time is kept this way: if it is renewed while the outbox is not emptied, a proposal that
still waits reads `not-waiting`. A time that is not set, that lies more than those 15 minutes ahead
of the clock, or that is older by more than that than a note the vault already holds is not the last
sync's: every mark is `unknown` then.

## Verdicts: `write_verdict(proposal, verdict, body, severity?, duplicate_of?, superseded_by?, new_items?, modifies_access?, deletes_existing?, affects_other_systems?)`

For an adjudicator (a validator that fact-checks the proposals waiting for a person). The readers
of an adjudication (the approvals console, the validator's own "already judged" test) find it by
**the proposal's file name**, not by the time a note was written, which is what `write_finding`
names it. A lane opts in with `verdicts: true`; it then has `write_verdict` **instead of**
`write_finding` (so the only note it can file is a verdict), needs a `findings_prefix`, and cannot
also write `proposed/`:

```yaml
lanes:
  real:
    findings_prefix: agents/findings/adjudication/
    writable: [agents/findings/adjudication/]
    readable: [proposed/, agents/findings/]
    verdicts: true
```

* **Floor answers.** `modifies_access`, `deletes_existing` and `affects_other_systems` (each `yes`,
  `no` or `unsure`) go into the verdict's front matter, and `write_proposal` takes the same three for
  the filer. `write_proposal` refuses a call without them; on `write_verdict` they are optional. They are mandatory for the auto-decide evaluator: a missing one
  is read as `unsure`, which sets the severity floor to HIGH and leaves the proposal to a person
  (`docs/vault-auto-decide.md`, step 8). Verdicts written before them are therefore HIGH.
* **Name.** The note is `<findings_prefix><proposal>`. `proposal` is a plain file name (no `/`,
  no leading dot, at most 200 characters, ending `.md`) of a note that is in `proposed/` of the
  snapshot at that moment; anything else is refused and nothing is written. A proposal decided
  meanwhile (moved out of `proposed/`) is refused the same way.
* **Front matter.** `type: finding`, `agent`, `date`, `time`, `verdict: LABEL` (unquoted, a line of
  its own: the console reads it with a line-anchored `[A-Z][A-Z-]+`), `status: "LABEL"`,
  `severity`, `title` and `proposal` (both the proposal's name). `LABEL` is one of `VALIDATED`,
  `VALIDATED-WITH-CAVEATS`, `STALE`, `SCOPE-MISMATCH`, `DUPLICATE`, `SUPERSEDED`, `NOT-URGENT`,
  `CONTRADICTED` (the set the validator uses; any other label is refused).
* **The verdict is bound to the text that was read.** The caller first reads the whole proposal with
  `read_vault_file`: from the start, then page by page while the answer is `truncated`. The server
  remembers the sha256 of that text and how far it was read, per agent, lane and proposal.
  `write_verdict` is refused when the proposal was not read, was read in part, or is another text by
  then (`judged another text`; the same when a later page, `md_section` or `md_find` met another
  text). The answer says what to do: read it (again) from the start or on from the named offset,
  then write the verdict. The memory is the server's own (the last 1000 reads): after a restart a
  proposal is read again. A proposal over 8 MiB can be read, not judged. The lane's `readable` list
  has to cover `proposed/`.
* **Stamp (server-side).** The server adds `proposal_sha256` (sha256 of the proposal's bytes in
  `proposed/` of the snapshot, the text that was read) and `written_at` (UTC,
  `YYYY-MM-DDTHH:MM:SSZ`), both double-quoted. A caller cannot set them; an argument of that name
  is ignored. A reader that wants "this verdict judged this text" compares the sha with its own
  sha of the proposal: an edit after the verdict shows as a mismatch.
* **Structured fields (optional).** `duplicate_of`, `superseded_by` and `new_items` are lists of
  at most 10 one-line strings (200 characters each), written as YAML block lists after the stamp.
  `duplicate_of` entries are a file name (looked for in `proposed/`, then each folder under
  `human/`), `proposed/<name>` or `human/<folder>/<name>`; the note keeps the resolved path. A
  `DUPLICATE` verdict without a non-empty `duplicate_of` is refused, and so is any entry that
  names no plain file there, or the proposal itself, so the model must name real files.
  `SUPERSEDED` likewise needs `superseded_by`: files as above, or `event: <text>`. `new_items` is
  what the proposal adds that the duplicates do not cover. Readers treat all of these fields, and
  the stamp, as optional: verdicts filed before they existed have none.
* **Replacing.** A second verdict on the same proposal replaces this lane's own earlier note: a
  hidden temporary file in the same directory, `fsync`, then a `rename`, so a reader sees the old
  note or the new one, never half. This is the only overwrite the server makes. A name that exists
  only in `snapshot/` (a verdict from before, or one already carried into the vault) is refused
  ("already has a verdict"), and a link at the destination is refused, not followed.
* **What the sync must do.** The outbox-to-vault sync of this lab delivers each note once, by path
  and content hash, and refuses a changed copy ("delivered before with different content"), so a
  replaced verdict is not carried into the vault until that sync accepts a replacement of a lane's
  own verdict. An adjudicator should therefore skip a proposal that already has a verdict and
  replace one only when asked to.

## Proposals waiting: `list_proposals_waiting()`

For a reader that only has to say what is waiting on a person (PARLEY, the voice agent). A lane
opts in with `proposals: true`; the tool takes no argument, so there is nothing to word a request
with, and it reads only `proposed/`, `agents/findings/adjudication/` and the file names (no content)
in the three decided folders under `human/`: the lane needs no `readable`
entry (and gets no other read from the flag). The lane below can do nothing else but this:

```yaml
lanes:
  real: {writable: [], proposals: true}
```

* **Which notes.** The plain `.md` files directly in `proposed/` of `snapshot/`, and those of
  `outbox/` that may still arrive there: `mark` is `on-its-way` or `unknown` for these
  ([marks](#proposed-what-waits-and-what-was-only-filed)) and `""` for the others. (A link, a
  sub-folder or another extension is skipped.) Newest first, at most 50; `total` counts
  all of them and `truncated` says more exist. Only the 200 newest names are read, and only the
  first 4096 bytes of each (its front matter), so a large note costs the same as a small one.
* **Filed and not waiting.** A note marked `not-waiting` is left out; `not_waiting` says how many
  there are, `snapshot_time` when the last sync was.
* **Decided notes are not waiting.** The outbox keeps a proposal after a person decided it. A name
  that is only in `outbox/proposed/` and also lies in `snapshot/human/approved/`, `completed/` or
  `denied/` is left out, here and in `list_vault_files("proposed/")`. A new proposal never takes such
  a name (it gets `-2`).
* **Each row.** `name` (the file name), `title` (the front matter's, else the name), `type`,
  `severity`, `status`, `created` (UTC: the front matter's `date` and `time`, else the file's
  modification time), `age_s` (seconds from `created` to now) and `verdict`: the label of the
  verdict filed as `agents/findings/adjudication/<name>` (a `verdict: LABEL` line, or `Verdict:
  LABEL`; `LABEL` is `[A-Z][A-Z-]+`), or `""` when there is none, so the proposal is not yet
  validated. A `VALIDATED` or `VALIDATED-WITH-CAVEATS` label is given only when the verdict's
  `proposal_sha256` is the sha256 of the proposal as it is now; for another text, or without that
  line, the label is `""`. Other labels are shown as they are and not checked against the verdict
  set above: a person is the judge.
* **Text is data.** A title is written by an agent; a client that passes it on treats it as
  untrusted text.

## Loopback for a caller that may only use loopback: `listen_loopback`

`listen_host` stays the one address the server binds. `listen_loopback: true` (only with a
`listen_host` that is not itself loopback) also binds the loopback address on the same `listen_port`, with
the same vault, callers and lanes: one more listener, nothing else changes. Who is asking works
as before, because a loopback connection has a table entry too (local = the peer, remote = the
server, both loopback). PARLEY's settings accept only loopback server URLs, so its server URL is
`http://<loopback address>:<listen_port>/mcp`; the deployment's firewall must not open the port to other
hosts on loopback's behalf (loopback is not reachable from another host).

## A reader of findings: `findings_group_readable`

Everything the server writes is its user's alone (mode 0600). `findings_group_readable: true` (top level,
default false) creates findings and verdicts, and only those, mode 0640. The server's group can then read
them, and a default access list (POSIX ACL) on the findings directory can grant one named reader, which a
0600 create would mask out. Proposals and state-file records stay 0600. The orchestration controller's
findings check is such a reader ([orchestration-controller.md](orchestration-controller.md)).

## State files: `write_state_file(path, body, expected_revision)`

For a file one agent keeps up to date as a whole (an inventory, a dossier, a cursor). It exists
only for a lane that sets `state_files: true` (default false: a lane without it has no such tool, and
an existing lane is unchanged):

```yaml
lanes:
  real:
    findings_prefix: agents/findings/example/
    writable: [agents/findings/example/, agents/state/example/, proposed/]
    state_files: true
```

* **Where.** Only a path under the lane's `writable` entries, never a readable-only path and
  never one outside the root (a path is cleaned as for every tool). Not under `proposed/` or the
  lane's `findings_prefix`: those notes are create-only. A path that holds a create-only note in
  the outbox is refused.
* **Revision.** The revision of a file is the SHA-256 (lower-case hex) of its content, and `""`
  for a file that does not exist or is empty. `read_vault_file` returns `revision` for a path a
  state lane may write. It is the revision *as the server sees the file*: a pending update below,
  else the caller's outbox note, else the snapshot.
* **Compare and swap.** `expected_revision` must equal the current revision (`""` to create).
  Otherwise the call is an error that names the current revision and writes nothing. A body equal to
  the current content writes nothing (`written: false`). `body` is non-empty text without NUL, at
  most 64000 bytes (the listener's request limit is 64 KiB).
* **Serialised.** Writers are serialised in the server and a record number is taken with
  `O_EXCL`, so of several writers with one revision exactly one wins.

* **Append.** `append_state_file(path, body, expected_revision, stamp_fields?, read_until?,
  rows_left?)` is for a file too large to resend: the same lanes, fence and compare-and-swap, but
  `body` is only the new text. The server adds it after the current content (one blank line
  between). Only an empty value, a date or a time is replaced by a stamp; anything else, or a file
  without front matter, is refused. The result is at most 512 KiB, and whatever applies state
  records must accept a record of that size (4 MiB covers the JSON escaping).
  `state_files: append` instead of `true` gives a lane `append_state_file` alone, so it can never
  replace a file with a shorter one.
* **Review stamps.** `stamp_fields` (up to 5 front-matter keys) says "read up to here", so whoever
  reads newer rows next time starts there. The server therefore never stamps the time of the call:
  it needs `read_until` (a time with `Z` or an offset, not in the future) and `rows_left` (matching
  rows after it that were not read), sets the keys to `read_until` and ends the appended text with a
  line that says both. It refuses, writing nothing: "no activity" in the text while `rows_left` is
  above 0, and a line that says unchanged, carried, no exposure or "on our inventory" without
  "last checked YYYY-MM-DD" of a day before today (a line that cites `scope_check` is exempt). It cannot tell whether `rows_left` is true: the
  lake server's `cut_off` answer (docs/mcp-lake.md) is where the caller learns it.
* **Choosing among many files.** `list_vault_files` takes `fields` (up to 5 front-matter keys) and
  returns them per `.md` file of the page.

### A record file: `append_records(records)`

For a lane that may add to one file and do nothing else to it (a tally, a measurement per run). The
settings name the place, the size and the shape; the call names none of them:

```yaml
lanes:
  real:
    findings_prefix: agents/findings/example/
    writable: [agents/findings/example/, agents/state/example/tally.jsonl]
    record_file:
      path: agents/state/example/tally.jsonl
      max_bytes: 32768
      fields:
        day: {type: date}
        seen: {type: integer, min: 0, max: 5000}
        verdict: {type: choice, one_of: [confirmed, undecided]}
        evidence: {type: text, max: 300, nullable: true, about: "where it can be read"}
      rules:
        - {id: evidence, when: {field: verdict, in: [confirmed]}, require: {field: evidence, not_null: true}}
```

* **One place.** `path` is one exact entry of `writable`. The settings are refused when any other
  lane, of this agent or another, may write it. `append_state_file` and `write_state_file` refuse it
  too, so nothing can replace or shorten it.
* **Among findings, only beside the lane's own.** `path` may lie directly in the lane's own
  `findings_prefix` (`agents/findings/example/tally.yml`), where the readers of its findings already
  look; not in a folder below it, among another agent's findings, in the folder of a `verdicts` lane or
  under `proposed/`. It is no finding there: it never ends `.md`, `list_vault_files` names it under
  `record_files` and not among the entries (by its name it would come first, as the newest), and the
  outbox folder in which a run's finding is looked for never holds it. Every other file of that folder
  stays create-only.
* **Two ways to write a record**, by the end of the name: `.jsonl` is one JSON object a line, `.yml`
  or `.yaml` the same line as an item of one YAML list (`- {"day": ...}`).
* **One shape.** A record has every field and no other. `integer` needs `min` and `max`, `text` is
  one line of at most `max` characters, `choice` is a word of `one_of`, `date` is a day not after
  today (UTC); `nullable` allows null. `rules` are the row rules of an acceptance contract
  ([mcp](mcp.md)). The server adds `written_at` and `agent` itself. The tool's schema and description
  say all of it to the caller.
* **Only added.** Up to 20 records a call, all or none, one line each. There is no revision to give:
  the lines go after whatever the file holds when they arrive. A person may mark, remove or empty it at
  any time; nothing waits for the text it was made on, and what was removed does not come back.
* **An end.** At `max_bytes` (1024 to 512 KiB) nothing more is taken; an old record never makes room
  for a new one. The answer to each call says how many bytes are left.
* **Refusals are ordinary answers** (`written: false`, `refused: [...]`), so a run whose records do
  not fit can still write its finding.

The update is one file in the same outbox folder as a state file's (below), with only what it adds:

```json
{
  "format": "hnx-vault-records/1",
  "path": "agents/state/example/tally.jsonl",
  "agent": "example", "lane": "real",
  "seq": 3,
  "revision": "<sha256 of added's UTF-8 bytes>",
  "written": "2027-01-10T09:30:15Z",
  "added": "<the new lines, each with its newline>"
}
```

The server shows the snapshot's file and after it the records on their way: those that are not in the
snapshot and that no sync had the time to take (15 minutes). **The puller must**, in `seq` order and for a
`path` that is the `record_file` of that very agent and lane, add `added` to the file as it finds it
(after a newline, if the last line has none), once per `seq` (its ledger), and refuse what would make the
file larger than `max_bytes` or is not lines of that agent. Lines that are there already count as added: a
run that broke off before it could save its ledger.

### The outbox record, and what the sync must do

A state update is a **new outbox entry**, never a change to an existing file, and never at the
note's own path: findings and proposals keep their create-only semantics unchanged. The server
writes one JSON file per update:

```
outbox/.state/<path with "/" written as %2F>/<seq:06d>-<first 16 hex of revision>.json
```

(`0600`, directories `0750`, created whole through a temporary name and a link, never changed
afterwards, deleted when 201 newer ones stand beside it). The `.state` directory starts with a dot, so no tool of this server can read, list or
write it as a path. The record:

```json
{
  "format": "hnx-vault-state/1",
  "path": "agents/state/example/inventory.json",
  "agent": "example", "lane": "real",
  "seq": 3,
  "base_revision": "<revision this update replaced, or empty>",
  "revision": "<sha256 of content's UTF-8 bytes>",
  "size": 1234,
  "written": "2027-01-10T09:30:15Z",
  "content": "<the whole new file, as a JSON string>"
}
```

The server reads a path's records as a chain (`seq` 1, 2, 3 ...; each `base_revision` is the
previous `revision`) and shows the newest as the file while the snapshot is at the start of the chain
or at one of its results. A snapshot that has moved to any other revision wins (someone else changed
the file): the records are then stale, and a writer must start again from the snapshot's revision
(the server's next `seq` continues; numbers are never reused).

**The puller (on the side that owns the real vault) must**, for each `.state/<name>/` directory,
in `seq` order:

1. check `path` is one that no lane of `agent` may write other than as a state file (refuse a
   path outside the lane's writable entries, and any `path` that is not clean);
2. read the real file's revision (SHA-256 of its bytes, `""` if absent or empty);
3. if it equals `base_revision`: replace the file with `content` (UTF-8, byte for byte; write a
   temporary file in the same directory and rename it over), and note `(path, seq, revision)` in
   the ledger;
4. if it equals `revision`: already applied, skip;
5. otherwise a **conflict** (the real file changed since the agent read it): do not write,
   raise an alert, and stop that path until a person or a newer record resolves it;
6. after the next snapshot has been pushed, a record whose `revision` equals the snapshot's and
   which is not the newest may be deleted (the newest is kept until the snapshot shows it). The server
   itself keeps the newest 201 records of a path and deletes older ones, which nothing can still wait for.

The create-only pull of findings and proposals must skip `.state/` (a hidden segment is never a
note). The puller verifies `revision` against `content` before writing, and refuses a record whose
`format` it does not know. When 200 records of one path are not in the snapshot yet, further updates
there stop ("the sync is behind"), which is the signal that the puller is not running. Records that
the snapshot shows do not count, however many there are.
