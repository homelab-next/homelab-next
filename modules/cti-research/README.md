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
| Host role | `worker`: kind `vm`, baseline `base`, 0.5 vCPU, 1 GB, 2 GB |
| Role | `cti_research` (role interface v1); the driver is `hnx_cti_research.py` (stdlib, Python 3.11+) |
| Egress | the research service only, by registry id. No internet: the service fetches the pages |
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
  digests of public pages, one entry per page with a `URL:` line. The service's source list has one
  entry per document with one chunk's address for all of its numbers, so each number's own address is
  read from the research's result rows (`/research/api/resources/<id>`). The driver reads that chunk
  and its document with the run's own sign-in and gives the number the address of the entry the chunk
  lies in; where it lies in several, the source list names them (at most 10) as "one of these pages,
  through a digest", and the host floor counts the citation as one. No citation number changes. It is
  all or nothing: with a number whose origin is not wholly known (no row of its own, no chunk, not
  readable, words outside the entries, more or fewer entries than the digest says it has, an entry
  without one public address), or a document in any collection not marked public, the report stays as
  written and is refused `private-source`, with a count of each in `why` and in the record's
  `library`. A digest without `- URL:` lines (the daily CVE digests and the actor profiles of the
  library this was built against) is always refused. The record is written, status `pending`, before
  these reads, which have five minutes. Every query ends with a line asking the service to open the
  original page and cite that. `library-check --config-dir DIR --record FILE` (run with the job's two
  credentials) prints what these rules and the publisher check say of a kept record, as counts only,
  and writes nothing.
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
