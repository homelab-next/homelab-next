

https://github.com/user-attachments/assets/840097fb-ac3b-4ea9-b161-729f40a0bc90

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `intel-ingest`: threat-intel indicators into the graph store

A feature module ([module manifest](../../docs/modules.md), draft). A daily job pulls the
threat-intel platform's **actionable indicators** (attributes flagged for detection) event by event and
writes them as graph nodes tagged by their source, so the graph carries the platform's indicators.
It began as the old lab's `misp-cortex-ingest`; how it reads is new (below).

| | |
|---|---|
| Needs | `cap:threat-intel` and `cap:graph-store` (both provisional slots), `cap:secrets` |
| Host role | `job`: kind `vm`, baseline `base`, 1 vCPU, 2 GB. Place it where both services answer (the guest that holds them is the natural one) |
| Role | `intel_ingest`: a stdlib script, a oneshot unit and a daily timer. No container, no runtime release |
| Config secrets | the dedicated platform key, the graph account's password, the lab CA (names in `module.yml`) |
| Egress | none declared: both services are slots the module requires |

## How it reads

The job walks events, not pages of attributes: a search that is not narrowed to an event counts every
row of the type first (50 to 200 s a page, measured 2026-12 on a 40 million attribute platform).

1. List every event (id, timestamp, attribute count, published: its signature), 5000 a page.
2. Read each new or changed event, one request per type, with no `limit` and no `order`, and write
   the rows that are due to the graph store in batches of 100. Due: every row of an event never read;
   in one read before, ids above the highest seen in it, or an attribute timestamp at or past the
   event's recorded one (an attribute flagged later gets a new timestamp).
3. Record the event (its signature as listed before the read, the highest id per type, the time). An
   event is recorded only when all its types are written, so a stop or a failure repeats it.
4. With nothing left, read again the events read longest ago, for up to `intel_ingest_reread_s`, in
   case rows changed without the signature changing.

Never-read events are taken newest first, changed ones longest pending first, and whichever of the
two has had less of the run goes next, so neither a big event that changes every day nor the first
pass can starve the other. A failed event is counted, named in the journal, and tried last by later
runs; five events failing for the first time one after another end the run as failed. The id in hand
is written down before each read, so an event that gets the process killed counts as a failure and
goes to the end too. Writing a value twice is a no-op in the graph.

Not seen: a row that changes without its event's signature and without a newer attribute timestamp or
id; an event whose listed attribute count is 0 is recorded without being read. A feed that touches
every attribute's timestamp each day makes its events be written again in full each day.

## State

`state/events.json` holds one record per event, rewritten at most every 5 s and at exit. A file the
job does not understand fails the run; it never starts over (`--full-resync` is the explicit way).
`state/lock` keeps a run started by hand and the timer's apart: the second one says so and exits 0.

The earlier page-walking job's `state.json` is neither read nor written, so a rollback to that job
finds it as it was. It says nothing reliable about what was written: the old walk paged by offset, so
a row that left the result during a walk moved a later row past it unread, and a row flagged or edited
after the walk had passed it was not read again. So every event is read and written once.

After a rollback the new job's metrics file stays and `IntelIngestStale` fires after two days: delete
`<intel_ingest_textfile_dir>/hnx_intel_ingest.prom` and set
`prometheus_alert_intel_ingest_expected: false`.

## How long a run is

- `intel_ingest_max_runtime_s` (default 7200 seconds) bounds a run. It is checked between events and
  between the write batches of 100 inside one; a signal (SIGTERM) is too. An event cut part way is not
  recorded and is read again from its start by the next run. The largest takes about half an hour to
  write, so a limit below that never finishes it: each run says so in the journal, and it stays
  pending. The unit sets no `TimeoutStartSec` or `RuntimeMaxSec`, so the script ends first.
- The next run (the timer, `intel_ingest_oncalendar`, daily) carries on.
- The first pass is about 25 hours of work (measured 2026-12: 8,094 events, 16,098,430 usable rows
  of the ten types): about 7 h of requests, 14 h writing the 12.8 million values the store already
  holds (3.9 ms each) and 4 h writing new ones (4.2 ms each). At 2 h a day that is about two weeks;
  set `intel_ingest_first_pass_max_runtime_s: 64800` (18 h) and it is done in two runs, after which
  the ordinary `intel_ingest_max_runtime_s` applies by itself. A normal day is small (about 6 events
  change).
- A run limit must end before the platform's nightly dump: from the 13:00 UTC start, 18 h ends at
  07:00.
- Memory: the largest event seen had 465,386 rows of one type; reading it took 21 s and 755 MB, so
  `intel_ingest_memory_max` is `2G`.
- For shorter or longer runs a site sets `intel_ingest_max_runtime_s` (at least 60); for more runs a
  day, `intel_ingest_oncalendar`. `intel_ingest_reread_s` (600; 0: none) is the idle re-read's share.

## A service away, low disk

- A read that fails with a refused or broken connection, a timeout or a 5xx is checked against both
  services. If one is away the run waits (`intel_ingest_outage_wait_s`, 600) and reads the event
  again; if it stays away the run pauses (exit 2) and no event counts as failed. If both answer, the
  event is read once more before it counts.
- A value that cannot be a node (the store's `BadTypeValu`) is skipped with a journal line. Any other
  refusal, such as a store that is read-only or an account without the right to write, fails the
  event, which is read again; five in a row end the run with an error.
- `intel_ingest_min_free_gb` (0: off): less free space than this under the state directory ends the
  run with an error. Set it where the graph store is on the same host, which is all it guards.
- A second run started while one is running (by hand; the timer does not start a running unit again)
  says that the lock is held and exits 0.

## Backlog metrics

At the start, every ten minutes and at the end the job writes `hnx_intel_ingest.prom` in
`intel_ingest_textfile_dir` (empty: none), a file the role makes for it, and one journal line with the
position. Each gauge is prefixed `hnx_intel_ingest_`: `events_total`, `events_done`,
`events_pending`, `oldest_pending_age_seconds`, `events_stale` (pending after more than two finished
runs past the first full pass), `events_failed`, `rows_written_last_run` (of this run, while it runs),
`reread_rows_last_run`, `first_pass_done`, `last_recorded_timestamp_seconds` and
`last_finished_timestamp_seconds` (a run that read nothing while something waited does not move it).
The guest's exporter serves them when the site sets `node_exporter_textfile_dir` to that directory.
The alerts are in [`modules/prometheus`](../prometheus/README.md); a site running this module sets
`prometheus_alert_intel_ingest_expected: true` there.

## TLS: ordinary verification, both services

Both services are verified with normal TLS verification, hostname checking on, against one CA bundle
the role writes from two secrets: the lab CA for the platform, and `intel_ingest_graph_ca_ref` for
the graph store. If the graph store's certificate is signed by the lab CA, give the lab CA. If it
keeps its own self-signed certificate (it makes one on first start, keeps it in its data, and a
restored graph brings it along), give **that exact certificate** (PEM): it becomes the trust anchor
for that one service, so any other certificate is rejected. The graph URL's host must be a name the
certificate carries (check its subject alternative names; connect by that name, resolved on the
guest). There is no pin and no unverified path: the script refuses to connect without a CA file.

## Variables

`intel_ingest_hosts` (optional, `[{name, address}]`) writes one marked block to the guest's hosts file, for a service whose certificate carries only a name nothing resolves (the graph store's own self-signed certificate names one fixed name: use it as the URL's host and resolve it here).

Required: `intel_ingest_logical_id`, `intel_ingest_threat_intel_url`, `intel_ingest_graph_url`.
Everything else has a default in `defaults/main.yml`; the graph store's account (name and password
reference) is the site's, ideally with only the permissions to add nodes and run queries.

## Cutover (install, then run once)

1. **Stop the old job first** (the operator): the old job's timer and any running unit, on the old
   host, so exactly one walker writes the graph. The old state then stops changing.
2. To be able to roll back on the new guest, copy the old state file (read-only) there, for example to
   `/var/lib/hnx-modules/<id>/import/state.json`, and set `intel_ingest_state_seed_file` to it. The new
   job does not need it.
3. Install. A seed is **checked** (known types, integer watermarks, pages of 1 or more; empty or
   foreign shapes are refused) and installed **create-only**: a live state is never replaced by the
   seed. `restore` (with `intel_ingest_restore_source`) is the explicit way to replace it.
4. Run once by hand (`systemctl start hnx-<id>.service`) and read: the journal says how many events
   were never read and how many changed, and new nodes appear.

## Hooks

| Hook | What it checks or does |
|---|---|
| `readiness` (the module's preflight) | systemd and python3, the inputs, and every secret in its form (a reference with no value is **named**) |
| `main` | validates, writes the script, the CA bundle, the environment (no secret), the root-only logins file and the units; seeds `state.json` create-only; arms the timer |
| `health` | the script, the environment, the logins and the CA bundle exist, the timer is active, the live state files are this module's form. Nothing is written and neither service is called |
| `export` / `backup` | `events.json` and `state.json` (those there are) under `export/<stamp>/`, built beside and renamed into place |
| `restore` | checks the source, stops the timer, waits 10 minutes for a running job (stop a long run first: it saves and exits), **replaces** the state (an export with no `events.json` removes the live one), arms the timer |
| `upgrade` | no pinned artefact: validates and refuses a live state of another shape; the converge is the install |

## Notes

- The unit's secrets are in a root-only environment file that systemd reads; the job runs as the
  module's own user with no capabilities and a strict filesystem sandbox (state directory writable).
- The script is stdlib only and the product names in it are the product names of the API it talks to:
  the product-names allowlist lists this file for those two products and no other.
