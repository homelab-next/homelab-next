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

## The walk (LL-504)

A type's first walk reads everything, oldest first. Every later walk reads newest first and stops at the
watermark. Types are walked in this order: `ip-src`, `ip-dst`, `domain`, `hostname`, `url`, `email-src`,
`email-dst`, `md5`, `sha1`, `sha256`. The platform orders its reply only by the `order` parameter, and
the job checks each reply's order: a wrong one fails that type and leaves its state where it was.

Per attribute type, page by page (1000 rows), each page is written to the graph store in
chained batches of 100 and then **checkpointed atomically** (`tmp` + rename) before the next page.
The state is `{type: {watermark_id, in_progress: null | {page, newest_id, low_id}}}`: every attribute up
to the watermark is taken; `in_progress` is where a stopped walk resumes. When a walk ends, the
watermark becomes the highest id the first walk saw, or the highest id on the first page of a later
walk, so rows that arrive during it are taken by the next one. Re-ingesting a value is a
no-op in the graph (set semantics), so a crash between a write and its checkpoint only repeats a page.

Pages are offsets, so rows deleted on the platform can move unread rows into an earlier page. Before
using a page after the first, the job reads the one row in front of it and steps back a page if the
walk has not covered that row. (A deletion together with as many new rows, both between those two
requests, would not be seen.) A row that only becomes actionable after the watermark passed its id is
not picked up.

The walk pages by offset, so a cold type is expensive (that is what the checkpoint and the cap are
for, and why this state is worth keeping). **Do not start a cold walk of the big types on a
guest that is also importing**: the platform's database is the shared bottleneck.

## How long a run is

- One run is bounded by time only: `intel_ingest_max_runtime_s` (default 7200 seconds). It is checked
  before each page, so the page in hand finishes. Each page is up to 1000 rows, written in batches of
  100 (both fixed in the script).
- A stopped run keeps its place: the state is saved after every page, and the next run (the timer,
  `intel_ingest_oncalendar`, daily) resumes there. A large backlog is taken over several runs.
- For shorter or longer runs, a site sets `intel_ingest_max_runtime_s` (at least 60). For more runs a
  day, it sets `intel_ingest_oncalendar`.

## Backlog metrics

After each run the job writes gauges per `type` to `hnx_intel_ingest.prom` in
`intel_ingest_textfile_dir` (empty: none): `hnx_intel_ingest_rows_last_run` (absent for a failed type),
`_watermark_id`, `_newest_id` (asked of the platform before the walk), `_walk_unfinished`,
`_walk_unfinished_since_timestamp_seconds` and `_behind_runs`. The guest's exporter serves them when the
site sets `node_exporter_textfile_dir` to that directory. The two alerts are in
[`modules/prometheus`](../prometheus/README.md). The counters are in `state/backlog.json`, which is not
exported: after a restore they start again.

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
3. Install. The state is **checked** (this module's form: known types, integer watermarks, pages of 1
   or more; empty or foreign shapes are refused) and installed **create-only**: a live state is never
   replaced by the seed. `restore` (with `intel_ingest_restore_source`) is the explicit way to
   replace it.
4. Prerequisite for the seed to mean anything: the new platform's attribute **ids are the old
   ones** (it was restored from the old database, ids preserved). Compare the counts and the highest
   id per type before the first run; if the ids differ, do not seed (a watermark above the new ids
   skips them): start cold, or re-derive the watermarks.
5. Run once by hand (`systemctl start hnx-<id>.service`) and read: the journal says `resuming at
   page N` for each in-progress type, the state's `in_progress.page` advances, new nodes appear.

## Hooks

| Hook | What it checks or does |
|---|---|
| `readiness` (the module's preflight) | systemd and python3, the inputs, and every secret in its form (a reference with no value is **named**) |
| `main` | validates, writes the script, the CA bundle, the environment (no secret), the root-only logins file and the units; seeds the state create-only; arms the timer |
| `health` | the script, the environment, the logins and the CA bundle exist, the timer is active, the live state is this module's form. Nothing is written and neither service is called |
| `export` / `backup` | the state under `export/<stamp>/state.json`, built beside and renamed into place |
| `restore` | checks the source, stops the timer, waits for a running job, **replaces** the state, arms the timer |
| `upgrade` | no pinned artefact: validates and refuses a live state of another shape; the converge is the install |

## Notes

- The unit's secrets are in a root-only environment file that systemd reads; the job runs as the
  module's own user with no capabilities and a strict filesystem sandbox (state directory writable).
- The script is stdlib only and the product names in it are the product names of the API it talks to:
  the product-names allowlist lists this file for those two products and no other.
