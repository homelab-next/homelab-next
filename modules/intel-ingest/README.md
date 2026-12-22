<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `intel-ingest`: threat-intel indicators into the graph store

A feature module ([module manifest](../../docs/modules.md), draft). A daily job pulls the
threat-intel platform's **actionable indicators** (attributes flagged for detection) per type and
writes them as graph nodes tagged by their source, so the graph carries the platform's indicators.
It is the old lab's `misp-cortex-ingest`, ported with its walk unchanged.

| | |
|---|---|
| Needs | `cap:threat-intel` and `cap:graph-store` (both provisional slots), `cap:secrets` |
| Host role | `job`: kind `vm`, baseline `base`, 1 vCPU, 1 GB. Place it where both services answer (the guest that holds them is the natural one) |
| Role | `intel_ingest`: a stdlib script, a oneshot unit and a daily timer. No container, no runtime release |
| Config secrets | the dedicated platform key, the graph account's password, the lab CA (names in `module.yml`) |
| Egress | none declared: both services are slots the module requires |

## How it reads

The job walks events, not pages of attributes: a search that is not narrowed to an event counts every
row of the type first (50 to 200 s a page, measured 2026-12 on a 40 million attribute platform).

1. List every event (id, timestamp, attribute count, published: its signature), 5000 a page.
2. Read each new or changed event, one request per type, with no `limit` and no `order`, and write
   the rows that are due to the graph store in batches of 100. Due: in an event never read, ids above
   the type's floor; in one read before, ids above the highest seen in it, or an attribute timestamp at
   or past the event's recorded one (an attribute flagged later gets a new timestamp).
3. Record the event (its signature as listed before the read, the highest id per type, the time). An
   event is recorded only when all its types are written, so a stop or a failure repeats it.
4. With nothing left, read again the events read longest ago, for up to `intel_ingest_reread_s`, in
   case rows changed without the signature changing.

Changed events and never-read ones are each taken newest first, and whichever has had less of the run
goes next, so a big event that changes every day cannot starve the backlog. A failed event is counted,
named in the journal and retried by the next run; five failures in a row end the run as failed.
Writing a value twice is a no-op in the graph.

Not seen: a row that changes without its event's signature and without a newer attribute timestamp or
id; an event whose listed attribute count is 0 is recorded without being read. A feed that touches
every attribute's timestamp each day makes its events be written again in full each day.

## State

`state/events.json` holds the floors and one record per event, rewritten at most every 5 s and at exit.
The floors come once from the earlier page-walking job's `state.json` (`{type: {watermark_id,
in_progress}}`): the watermark, or, for a first walk stopped part way, the highest id it had seen (that
walk went in ascending id order). `state.json` is never written, so a rollback to the earlier script
finds it unchanged. A state file the job does not understand fails the run; it never starts over
(`--full-resync` is the explicit way).

## How long a run is

- `intel_ingest_max_runtime_s` (default 7200 seconds) bounds a run. It is checked between events: the
  event in hand is finished. A signal (SIGTERM) stops at the next batch of 100 and repeats that event.
- The next run (the timer, `intel_ingest_oncalendar`, daily) carries on. The first pass over all
  events takes several runs.
- For shorter or longer runs a site sets `intel_ingest_max_runtime_s` (at least 60); for more runs a
  day, `intel_ingest_oncalendar`. `intel_ingest_reread_s` (600; 0: none) is the idle re-read's share.

## Backlog metrics

After each run the job writes `hnx_intel_ingest.prom` in `intel_ingest_textfile_dir` (empty: none),
each gauge prefixed `hnx_intel_ingest_`: `events_pending`, `oldest_pending_age_seconds`,
`events_stale` (pending after more than two finished runs past the first full pass), `events_failed`,
`rows_written_last_run`, `reread_rows_last_run`, `first_pass_done` and
`last_finished_timestamp_seconds`. The guest's exporter serves them when the site sets
`node_exporter_textfile_dir` to that directory. The alerts are in
[`modules/prometheus`](../prometheus/README.md); a site running this module sets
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

## Cutover: carrying the state over (install, then run once)

1. **Stop the old job first** (the operator): the old job's timer and any running unit, on the old
   host, so exactly one walker writes the graph. The old state then stops changing.
2. Copy the old state file (read-only) to the new guest, for example
   `/var/lib/hnx-modules/<id>/import/state.json`, and set `intel_ingest_state_seed_file` to it.
3. Install. The state is **checked** (known types, integer watermarks, pages of 1 or more; empty or
   foreign shapes are refused) and installed **create-only**: a live state is never replaced by the
   seed. `restore` (with `intel_ingest_restore_source`) is the explicit way to replace it.
4. Prerequisite for the seed to mean anything: the new platform's attribute **ids are the old ones**.
   If they differ, do not seed (a floor above the new ids skips them).
5. Run once by hand (`systemctl start hnx-<id>.service`) and read: the journal says how many events
   were never read and how many changed, and new nodes appear.

## Hooks

| Hook | What it checks or does |
|---|---|
| `readiness` (the module's preflight) | systemd and python3, the inputs, and every secret in its form (a reference with no value is **named**) |
| `main` | validates, writes the script, the CA bundle, the environment (no secret), the root-only logins file and the units; seeds `state.json` create-only; arms the timer |
| `health` | the script, the environment, the logins and the CA bundle exist, the timer is active, the live state files are this module's form. Nothing is written and neither service is called |
| `export` / `backup` | `events.json` and `state.json` (those there are) under `export/<stamp>/`, built beside and renamed into place |
| `restore` | checks the source, stops the timer, waits for a running job, **replaces** the state (an export with no `events.json` removes the live one), arms the timer |
| `upgrade` | no pinned artefact: validates and refuses a live state of another shape; the converge is the install |

## Notes

- The unit's secrets are in a root-only environment file that systemd reads; the job runs as the
  module's own user with no capabilities and a strict filesystem sandbox (state directory writable).
- The script is stdlib only and the product names in it are the product names of the API it talks to:
  the product-names allowlist lists this file for those two products and no other.
