<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `cti-research`: Moriarty, the CTI research agent

A feature module ([module manifest](../../docs/modules.md), draft). Moriarty is the name people use for
the scheduled CTI jobs this module runs: each job writes a cited brief on a named subject, shaped for
intelligence work, as a record file. Ids, paths, units and variables all say `cti-research`.

| | |
|---|---|
| Owns | the job table, the source lists (CTI, DIMEFIL), the prompt templates, the driver, the run records, the floors that judge a report |
| Does not own | the research itself (the research service: search, read, summarise, cite, model calls), the schedule and admission (orchestration), the feeds and the public site (`cti-pipeline`) |
| Slots | requires `secrets`, `research` (provisional), `orchestration`; prefers `notify` (without it a status is logged, not sent) |
| Host roles | `worker`: kind `vm`, baseline `base`, 0.5 vCPU, 1 GB, 2 GB. `reader`: 0.2 vCPU, 256 MB, 1 GB, **on the worker's host** (the page reader's slice and egress) |
| Role | `cti_research` (role interface v1); the driver is `hnx_cti_research.py` (stdlib, Python 3.11+) |
| Egress | job units: the research service only, by registry id. Page reader (optional, off by default): internet |
| Schedule | none. The module ships **no timer**; orchestration starts `hnx-<id>@<job>-<lane>.service` (lanes `real`, `shadow`) |
| Release 1 | files only: no lake write, no overlay placement, no screens |

**How a site places it.** Select the module for a `worker` host, grant its egress, set the role
variables (`cti_research_logical_id`, `cti_research_research_id`, the secret references, `cti_research_jobs`)
and declare the unit set in orchestration (`orchestration_job_units`, jobs mapped to agent keys). The
shipped job table holds two **examples** (a weekly threat-landscape brief and a monthly country brief on
a made-up subject); a site supplies its real subjects.

**The job table** (`cti_research_jobs`, job id to):
`report_type` (`brief`), `subject`, `list` (a source list id), `template` (a prompt name), `since_days`,
`tlp` (`clear green amber amber+strict red`, default `amber`), `max_runtime_s`, `max_age_s` (health),
and optionally `min_report_chars`, `min_sources`, `alert_on` (`failure`, the default, or `always`).

**One run** (`hnx-cti-research run --instance <job>-<lane>`): read the dispatcher's run file, sign in
once, start one bounded research (quick mode, two rounds, a wall clock, then terminate), judge, tag,
write `<lane root>/out/<job>/<run_id>.json` (schema `hnx-cti-research/1`) and
`<lane root>/state/<job>.last.json`. Statuses: `ok`; `empty` (no model-failure marker but a report
under `min_report_chars` or fewer than `min_sources` cited sources); `engine_error` (a known
model-failure marker in the report); `timeout`; `engine_unavailable` (a refused or failed sign-in,
never retried, or the service not answering); `no-result` (only general encyclopaedias cited, fewer than
`min_public_hosts` distinct public hosts, or every section of the report `not found`); `private-source` (the
source list holds something that is not public, or the report names something of the site's own: read the
record before another run); `failed` (the research was ok but an alert post was
refused). Only `ok` exits 0.

**The sentence match** (off by default, `cti_research_pages_enabled`): each cited claim is shown the
passage of its source it rests on. It shows that a passage exists, **not that the claim reads it
correctly**. It marks; it never changes a run's status. To turn it on: grant `grants.egress.cti-research.reader:
[internet]`, set the variable. `hnx-cti-research match-show RECORD` prints each claim, outcome, passage
and address.

**Not in release 1:** lake tables, the overlay placement (it waits for the pin to move), moving any job
out of `cti-pipeline`, the hub screens.

## Detail

### The floors, and the lessons behind them

- **`ok` is not "the service said completed"** (LL-655): a report with no findings and no error marker
  is `empty`, a failure, never a success. Defaults 1500 characters and 3 sources, per-job override.
- **What is cited decides, not the model** (`no-result`): the floors count what the report's prose cites
  (addresses and numbered citations), not everything the search turned up; an address the query itself
  gave does not count as a finding. A section that opens "not found" is empty. The research service must be
  able to search, and for more than snippets to fetch pages: a strict egress policy (module `research`)
  lets it read search results only.
- **Public only** (`private-source`), judged by form, nothing is resolved, in two places. The **source list**
  (the service's, and the one it appends to the report): every entry is an http(s) address on a public host,
  none out of a document library. **Anywhere in the text:** the site's own domains
  (`cti_research_private_domains`), its IPv4 ranges (`cti_research_private_networks`) and relative
  `/library/document/` paths. Any other address in the prose is something the report writes about (an
  indicator, a router, a path) and is not judged, so a private address that is not the site's own, cited
  only in the prose, passes this check.
- **A citation of the account's own library** (a chunk of one of its documents): the documents are
  digests of public pages, one entry per page. The service keeps an uploaded markdown file as plain
  text, with no `#` and no `- `: an entry is a title, a line `Source: .. | Published: .. | Marking: .. |
  Confidence: ..` (or `Feed: .. | Published: YYYY-MM-DD HH:MMZ`), then `URL: <page>`, and the digest
  says `Reports: N` or `Items: N` above them. The service's source list has one entry per document
  with one chunk's address for all of its numbers, so each number's own address is read from the
  research's result rows (`/research/api/resources/<id>`). The driver reads that chunk and its
  document with the run's own sign-in and gives the number the address of the entry the chunk lies in;
  where it lies in several, the source list names them (at most 10) as "one of these pages, through a
  digest", and the host floor counts the citation as one. A chunk that starts at a title also names the
  entry before it, after its own: a title that was all markup leaves no line, and those words would be
  that entry's. No citation number changes. It is all or nothing: with a number whose origin is not
  wholly known, or a document in any collection not marked public, the report stays as written and is
  refused `private-source`. The record's `library` then counts each kind and, under `reasons`, why
  numbers are "none", as these words and numbers only (also in `why`): `collections-unreadable`,
  `document-unreadable`, `sources-unreadable` (the result rows), `no-row`, `several-rows`,
  `no-chunk-in-address`, `other-document`, `number-listed-twice`, `no-collection`, `no-such-chunk`,
  `chunk-not-in-text`, `no-page-list` (no entry line in the document), `count-differs`,
  `outside-entries`, `entry-without-address`, `time-up`, `check-failed`, `address-left`,
  `no-source-entry`. A document that names no page per entry (the CVE digests and actor profiles of the
  library this was built against) is `no-page-list`: a report that cites one is always refused. The
  addresses are those of the service's plain text: it drops marks that markdown reads (`_x_` between
  slashes becomes `x`), so a digest's writer should write each address as `<address>`. The record is
  written, status `pending`, before these reads, which have five minutes. Every query ends with a line
  asking the service to open the original page and cite that. `library-check --config-dir DIR --record
  FILE` (run with the job's two credentials) prints what these rules and the publisher check say of a
  kept record, as counts only, and writes nothing.
- **A named publisher and its page** (`publisher_mismatch`, a mark, never a failure): the research
  service's model writes the citation numbers and can write a wrong one. `cti_research_publishers` maps a
  name to its domains; a sentence that names one and cites, but nothing on those domains, is counted with
  its numbers in the record and the last-run summary, and one line, `attention`, beside the report in both
  (numbers only, at most 20; absent when there is none). Read it as "check these": another site may report
  what a publisher said, and a wrong number beside a right one passes. A sentence whose only numbers
  have no listed source is not counted.
- **A refused alert fails the run** (LL-676): a post that raises or answers non-2xx is counted in
  `alerts_failed`; the run still finishes its work and writes its record, then its final status is
  `failed` (when the research was ok) and the exit code is non-zero. No notify service configured is not
  a failure. An alert holds the job name, the lane and a status word, never the subject or report text.
  Alerts go out on any non-`ok` status, and on `ok` for a job with `alert_on: always`.
- **A list that yields nothing while its origin has entries** (LL-683) applies when a job fed by a
  list from a reader moves in; release 1's lists are static files, so nothing is judged yet.
- **Sign in once** per run; a 401 or 429 is `engine_unavailable` and is never retried.

### What goes into a query

Only the template text, the job's subject, one date (`since_days` back), the source list's entries and
one fixed line about the library.
The driver reads no inventory, services file or host list (a test asserts the query is rebuilt exactly
from those). Facts in a record are kept only when they are in the report text and in valid form: CVE
ids, ATT&CK technique ids (`T` and four digits, optionally `.` and three), and DIMEFIL instruments
found as section headings with real content (a "not found" section is not tagged). No model writes a tag.

### The sentence match

**Three programs, three sets of rights.**

| Step | Who | Network | Credentials |
|---|---|---|---|
| the job writes `pages/<lane>/in/<run_id>.json`: the cited addresses and each result's search snippet | the job unit (it gets that one directory, nothing more) | the research service | the account |
| `hnx-<id>-pages.path` starts the reader: text and sha256 per page in `pages/<lane>/got/` | `hnx-<id>-pages`, slice of host role `reader` | internet | none |
| `hnx-<id>-match-<lane>.path` starts the matcher: `<run_id>.match.json` beside the record | the lane's user | none | none |

Path units, not `OnSuccess=` of the job: a record that is not `ok` needs its pages too, and the job unit
starts nothing. A list that arrives while a unit runs is taken by its last look; one that arrives while
the path unit is down waits for the next one.

- **Listed:** the addresses cited in the prose, in order, at most `cti_research_pages_max` (400). Never a
  private address, a library address, the site's own domains or ranges, or anything of a `private-source` record.
- **Reader:** ports 80 and 443; the name is resolved, every address must be global, the connection goes to
  the checked address, and again on each redirect (at most 5). 5 MB a page, 30 s to fetch a page and 30 s to read it, 2 s between
  requests to a host, `cti_research_pages_max_run_s` for one research run's pages. No cookie, no script. Statuses: `ok`,
  `http-error`, `blocked` (401, 403, 429, 451, or a short page that is an access wall), `too-large`, `not-text`, `empty` (under 200 characters:
  a consent wall or a script page), `refused-address`. **A PDF is `not-text`** (a later step). Text past 200,000
  characters is cut and the manifest says so (`cut`). A page's own word for its character set counts only for the usual ones.
- **Matcher:** plain code, the same inputs give the same file. It has a process view of its own (`PrivatePIDs=`,
  systemd 257; an older one starts it without), because the lane's job runs as the same user. A **claim** is what a sentence says up to a
  group of citations, so a sentence that names a source for each of its parts is judged part by part; what
  follows the last citations is judged by itself.
  Names, numbers, dates, CVE, ATT&CK and hash ids and rare words of a claim are looked for in passages of
  at most 300 characters.

  | Outcome | When |
  |---|---|
  | `matched` | a passage of a cited source holds the numbers, ids, dates and most of the words |
  | `weak` | part of the claim only; a number, date or count stands elsewhere on the page; a negation on one side only; the parts are spread over several sources; or only a search snippet or a teaser (a page under 1000 characters) to go by |
  | `not-found` | every cited page was read, and quoted words or a number or id are on none of them, or no passage says enough of the claim |
  | `source-unreadable` | no cited page could be read, or what is missing may stand on one that could not, or past the cut of a long one |
  | `not-judged` | the report's own words: advice, a listing of who or how without a number or date, a comment after the last citation without a number or quotation, or too few words to look for |

  Quoted words (three or more) must stand in their order; capitals, punctuation and quotation marks do not
  count, and "..." or "[...]" may stand for words left out. Numbers are compared by value ("$2.1M" is 2,100,000). Offsets are characters into the saved text
  whose sha256 the row names. A page that changed after the report (a live counter) is `not-found`: the row
  shows what stands there now.
- **A run that is killed** (time, memory) goes last at the next start, and after three tries its pages count as
  not read: the unit fails that once, so that health shows it, and the other runs go on.
- **Kept:** page text and lists under `pages/`, as long as the records (no pruning), with the report's TLP in
  each list and manifest. **Not exported** and not restored; the match files, which hold the short passages
  and are exported with the records, need no page text to be read. A backup of the data root holds both.
- **Counts:** in the match file and `<lane root>/state/<job>.match.json` (`status` shows it beside the last
  run). The record and its hash are never rewritten. The file is `hnx-cti-research-match/1`
  (`schemas/records/cti_research_match.schema.json`).
- **Replay:** `match-replay --config-dir D --data-root D RECORD...` (as the lane's user) lists the pages of
  records that have none (the reader then runs; replay again), matches the rest, and `--sample N --seed S`
  prints N matched and N marked claims for reading by hand. A replayed record has no snippets.

### Data files

In the role's `files/`: `sources/cti.yml` and `sources/dimefil.yml` (id, title, optional
`scheme: dimefil`, entries with `name`, `url` or `domain`, `kind`, and for DIMEFIL the `instruments`),
`prompts/brief.md` and `prompts/country-brief.md` (placeholders `{subject}`, `{since}`, `{sources}`;
defensive wording; cite or say "not found"). Both lists are short public **examples**. A site replaces
a list (`cti_research_source_lists`), appends entries (`cti_research_source_list_entries`) or supplies
prompts (`cti_research_prompts`). The role renders them as JSON under the configuration directory.

### Hooks

- **readiness**: inputs valid (every job names an existing list, a prompt and a known report type),
  systemd, Python 3.11, the dispatcher's user and group, the research service's registry row and an
  accepted connection, secrets resolve by name. It never signs in.
- **health** (read-only, **never signs in**): the driver and data files are installed and the driver is
  the role's; for every job and every placed lane the last run record exists, is `ok`, has
  `alerts_failed` 0, matches its recorded hash and is younger than the job's `max_age_s`. Each lane is
  judged as its own user. A job that has not run yet is **unhealthy** by default (as `cti-pipeline`'s
  freshness check judges it); `cti_research_health_allow_no_run: true` tolerates it until the first run.
  With pages on, the path units of the reader and the matcher must be waiting and their last runs not failed.
- **backup / export / restore / upgrade**: records and summaries are exported as a tree under
  `export/<stamp>/<lane>/`; restore refuses a lane that holds records unless forced, and a running job;
  upgrade validates and re-converges (the driver ships with the role).

### Units

`hnx-<id>@.service` is a hardened `Type=oneshot` template (own cgroup and slice, `ProtectSystem=strict`,
no capabilities, system-call filter, `MemoryMax`); each instance's drop-in names its lane's user, the one
directory it may write (`<data root>/<lane>`), its time budget and its credentials (`LoadCredential=`).
The lane users are separate, so the shadow lane can neither read nor write the real lane's records.
The driver reads the dispatcher's run file through `hnx-dispatch-read` (the run id comes from it).

### Record

`hnx-cti-research/1`: `run_id`, `job`, `lane`, `report_type`, `subject`, `list`, `template`, `status`,
`research_status`, `why`, `tlp`, `started`, `finished`, `tags` (`subject`, `report_type`, `tlp`,
`dimefil`, `cve`, `attack`), `sources` (cited), `report`, `report_sha256`, `query_sha256`,
`alerts_failed`, `engine` (research id, status, sign-in and research timings).

Tests: `tests/modules/test_cti_research_script.py` (the driver against a stand-in service),
`tests/modules/test_cti_research_module.py` (manifest, role, unit, health).
