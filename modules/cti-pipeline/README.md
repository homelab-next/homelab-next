

https://github.com/user-attachments/assets/2367f048-7b1e-4ca4-926b-4d5029245ade

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `cti-pipeline`: threat-intelligence pipeline jobs, real and shadow, run by orchestration

A feature module (bundle `soc`, group `threat-intel`). It runs a site-built threat-intelligence app
(ingest, extraction, analysis, the CVE line, actor rotation, the site render, episodes) as
**module-owned job units** that the orchestration controller starts, one per job and lane:

```text
controller (exec runner) -> hnx-session-dispatch -> systemctl start --wait hnx-<id>@<job>-<lane>.service
                                                     (polkit: the controller's user, this set's units only)
     -> hnx-cti-run (as the lane's user, in the unit's sandbox) -> the job's steps, in order
```

The module never publishes. Every lane stages what it renders (`publishable/` under its root) and hands it
off to a per-lane directory ([Handoff](#handoff-to-the-publishing-module)); the publishing module owns all
egress to a public host. The shadow lane writes only its own lake schema
and its own lane root, so it can run beside the real lane (or before it exists) without touching
anything the real lane relies on.

**The run file (the dispatcher's contract v3).** PID 1 never reads it. The unit joins the
run-file group `hnx-<service>_<id>` (`SupplementaryGroups=`, created by the orchestration role; at
most 32 characters, so with the default service `orchestrator` the instance id is at most 15), and
`hnx-cti-run` opens `/var/lib/hnx-dispatch/<service>/<id>/%i.json` itself as the lane's user with
`O_NOFOLLOW|O_NONBLOCK`. It refuses anything but a regular file with one link that is owned by the
controller's user (`cti_pipeline_dispatch_owner`), writable by no one else and at most 256 KiB, so
a link, a directory, a FIFO or a hard link at that path is refused before anything is read. A
parse error (deep nesting included) is a refusal. The file's `version` (2), `job`, `lane` and
`unit` must be this instance's; its `run_id`, `agent_key` and `dispatch_id` (32 hex) must be well
formed; its `dispatched_at` must be within the 30-day keep window and at most an hour ahead. The
dispatch is then consumed: `<lane root>/hnx-consumed/<dispatch_id>` is created exclusively, and a
copied run file (the same dispatch) is refused. The dispatch is consumed before the release is pinned, so
a start refused after it ("the release went away") burns that dispatch; the controller's retry is a
new dispatch, so nothing is lost. The key is never the run id: the controller
reuses it across a run's retries and failovers, and each of those runs. Markers older than the
keep window are pruned (regular files named as a dispatch id, by lstat, never a link).

## Why job units, not sessions inside the controller

A controller session runs as the controller's user, in its cgroup and sandbox, and can read its
store (docs/orchestration-controller.md, "The trust boundary"). These jobs need their own writable
data root, several credentials and egress the controller does not have. So the session is a thin
trigger (the orchestration module's dispatcher) and the job runs under PID 1 in its **own** unit,
user, sandbox and credentials: no secret of the job ever enters the controller's cgroup,
environment or `/proc` view. Each job also has a process view of its own (`PrivatePIDs=`, systemd 257
or later; the role refuses an older one), so a job given fewer credentials than another job of its lane
sees nothing of that one. Same-name runs serialise on the instance (the dispatcher locks it),
which replaces the old `flock` serialisation; the profiles' `min_context` / `exclusive` carry the
LLM sizing (the controller's admission), not this module.

## The artefact

The site builds the app once on the control host (never on the guest) and pins it:
`cti_pipeline_artefact` (its path) and `cti_pipeline_artefact_sha256`. It is a tar (gzip allowed):

```text
hnx-artefact.json   {"name": ..., "version": ..., "commit": ..., "packages": [...]}   (name and version required;
                    packages: the top-level packages a shadow-lane `{python} -m` may run)
app/                the application tree; the job's code, never written at run time
requirements.txt    optional: every wheel, pinned with --hash (built from the app's lock file)
wheels/             optional: those wheels, for the guest's Python and architecture
```

Install (`files/cti_artefact.py install`): the copy on the guest is hashed and **refused unless it
is the pin**, before anything is unpacked; only regular files and directories are unpacked (a
link, a device, an absolute or climbing path, a backslash, a control character, a repeated entry,
over 20 000 entries or 2 GiB: refused) into `releases/.<sha16>.incoming`; the venv is built there
offline (`pip --no-index --no-deps --require-hashes --only-binary=:all:` from `wheels/`; with no
requirement, a venv without pip); the pin is recorded in `.hnx-installed` and the directory is
then renamed to `releases/<sha16>`, given to root and the module's group (read only; nobody else
reads it) and `current` switched to it. A wrong or broken artefact never
touches the release in use. A second run with the same pin changes nothing. The venv is always run
as `venv/bin/python` (never a generated script), which is why the rename does not break it.
Releases past `cti_pipeline_keep_releases` are pruned (never the current one, and never one a job
runs: the wrapper resolves `current` once at start, rewrites `{app}` and `{python}` to that release
for the whole run, and holds a shared lock on its `.hnx-installed`; prune takes an exclusive,
non-blocking one and keeps a release in use for a later prune). An install that lands mid-job
changes only the jobs started after it.

## Jobs

`cti_pipeline_jobs` is role data (the overlay's), one entry per job:

```yaml
cti_pipeline_jobs:
  fresh:
    steps:                                  # argv lists, run in order in the lane root; the first failure ends the job
      - ["{python}", "{app}/run.py", "--stage", "ingest"]
      - ["{python}", "{app}/run.py", "--stage", "extract", "--extract-limit", "150"]
    timeout_s: 14400                        # the unit's TimeoutStartSec
    max_age_s: 7200                         # health: the last success is at most this old (0: not judged)
    lanes: [real, shadow]                   # default: every deployed lane
    env: {EXTRACT_MAX_BODY_CHARS: "48000"}  # merged over the lane's env
    refs: [FEED_USERNAME, FEED_PASSWORD]    # the lane secrets this job gets (default: all of the lane's)
```

A step's first element is `{python}`, `{app}/<path>` or an absolute path. Placeholders, replaced
whole in arguments and environment values by the wrapper: `{python}` (the current release's venv
python), `{app}` (its app tree), `{lane_root}`, `{config}` and `{lake_ca}` (the lab CA, when
`cti_pipeline_lake_ca_ref` is set) and `{synapse_ca}` (the graph store's own certificate, when
`cti_pipeline_synapse_ca_ref` is set: a job names it in its env so it trusts that certificate alone). The working directory is the lane root, so an app that uses
relative `data/`, `state/`, `podcast/` and `dist/` finds its own lane's. That directory is the
lane's to write, so python must never import from it: the wrapper sets `PYTHONSAFEPATH=1` for every
step of both lanes (`-m <pkg>` and a script never put the working directory on the import path),
and neither the env nor a credential may set it or `PYTHONPATH`, `PYTHONHOME`, `PYTHONUSERBASE`,
`PYTHONSTARTUP`, `PYTHONINSPECT` or `PYTHONPLATLIBDIR`; the app imports from the release's venv only.

The app's old-lab wrapper scripts (`scripts/run_scheduled_episode.sh`, the podcast) `cd` into
`CTI_APP_DIR` (default `/opt/cti-agent`, which no lane has) and run `"$UV_BIN" run python <script>`
(there is no uv in a lane). The role installs a stand-in beside the wrapper,
`<install dir>/bin/hnx-cti-uv`: it takes only `run python <script> [args]` and runs `<script>`
from the pinned release's app tree with the release's python, which it finds in `HNX_CTI_APP`:
`hnx-cti-run` sets that to the release's app tree for every step (a reserved name: a job's env may
not set it, as no `HNX_*` name). A job that runs such a script names the other two in its env, so
the script works in the lane root, where `podcast/` is the lane's:

```yaml
  podcast-weekly:
    steps:
      - ["{app}/scripts/run_scheduled_episode.sh", "weekly"]
    env: {CTI_APP_DIR: "{lane_root}", UV_BIN: /opt/hnx/cti/bin/hnx-cti-uv,
          CTI_LOG_DIR: "{lane_root}/podcast"}
```

The podcast also runs `ffmpeg`: list it in `cti_pipeline_host_packages` (the role installs them).

Each job and lane is one unit instance, `hnx-<id>@<job>-<lane>.service`: the template unit
(`templates/job.service.j2`) plus a drop-in per declared instance
(`hnx-<id>@<job>-<lane>.service.d/50-hnx-lane.conf`) naming the lane's user, the one directory it
may write (`ReadWritePaths=<data root>/<lane>`), its time budget and its credentials, and a job
spec per instance (`<config>/jobs/<job>-<lane>.json`, root's). The template alone runs nothing: the
wrapper refuses an instance with no spec. An instance the site no longer declares loses its spec
and its drop-in.

## Lanes: what keeps the shadow lane from publishing

| | real | shadow |
|---|---|---|
| user | `hnx-<id>` | `hnx-<id>-shadow` |
| writable | `<data root>/real/` | `<data root>/shadow/` |
| secrets | `cti_pipeline_lane_refs.real` files | `cti_pipeline_lane_refs.shadow` files only |
| lake schema (forced) | `cti_pipeline_lake_schema.real` | `cti_pipeline_lake_schema.shadow` (must end in `_shadow`) |
| publish mode (forced) | `stage` | `stage` |
| run files it can read | both lanes' (see below) | both lanes' (see below) |

Both lane users join the one run-file group the dispatcher's contract gives a set
(`hnx-<service>_<id>`), so while a real-lane run file exists the shadow lane's user can read it (its
`task` text; never a secret, and never consumable or changeable: the file is the controller's, the
marker directory each lane's own). A group per lane needs a later contract from the orchestration
module.

- The lake schema and the publish mode are **forced** into the environment last (the variable
  names are `cti_pipeline_lake_schema_env` and `cti_pipeline_publish_mode_env`, the app's own);
  the role refuses an env or a job that sets either, and refuses a shadow schema that does not end
  in `_shadow` or equals the real one.
- The role refuses, and the wrapper refuses again at every start, a shadow-lane job that runs a
  program off the allowlist below (its text could splice a name past any check), and one whose
  step arguments or env values name the real schema as a token: case-insensitively (a lake folds
  unquoted identifiers), after quotes, backticks and backslashes are deleted, bounded by white
  space, `= , : ; | < > +`, a dot (`cti.items`, `catalog.cti.items`), a quote, a backtick or a
  bracket. Only the module `{python} -m` names is exempt (code, not a table). A script file a step
  runs is not read: the grant below is what holds.
- A shadow-lane step runs only what is on an allowlist: `{python} -m <module>` or
  `{python} {app}/<script>` (no interpreter option before them), an `{app}/<path>`, or an absolute
  path the site lists in `cti_pipeline_shadow_programs` (default none). A shell, another
  interpreter, inline code or a command runner (`find -exec`, `xargs`, `timeout`, `nice`, `flock`,
  `script`) is never on it unless the site lists it. `{python} -m` runs only the app's own
  packages, `<pkg>` or `<pkg>.<sub>`: those of `cti_pipeline_shadow_modules`, or, when the site lists
  none, the artefact's `hnx-artefact.json` `packages` (none declared: no `-m` at all). The
  interpreter's own entry points (`timeit`, `pdb`, `cProfile`, `trace`, `http.server`, `runpy`,
  `code`) run code or commands taken from their arguments, so they are never allowed, and no
  interpreter module or installer (`pip`, `setuptools`, `ensurepip`, `wheel`) is ever accepted as
  one of the app's packages (the installer, the role and the wrapper all refuse it). Every
  `{app}/...` argument, once filled and normalised, must stay inside the release's app tree.
- The wrapper also refuses a shadow spec whose schema is not a shadow schema, any spec whose
  publish mode is not `stage`, and a run whose dispatcher lane differs from the instance's.
- **The lake grant is the real control; the environment is a convenience.** The forced variable
  is what the app is told, and the token check catches the obvious ways around it, but only the
  lake can make writing the real schema impossible. The shadow lane's lake credential must be one
  whose grants cover only `*_shadow` schemas (write) and, at most, read on the real one. The
  overlay's lake query user for the shadow lane enforces that; never give the shadow lane the
  real lane's lake credential.
- Each lane root is its user's alone (0700), so the shadow lane can neither write nor read the
  real lane's store; its credentials come only from its own lane's root-only files.
- Secrets are only ever in the module's own namespace (`cti-pipeline/` in the secret store): a publishing
  credential (another module's) cannot be given to a lane at all.

## Credentials

`cti_pipeline_lane_refs` maps each lane to `{NAME: <reference>}`, every reference in the module's
own namespace (`cti-pipeline/<name>` in the secret store). The role
writes each value to `<config>/credentials/<lane>/<NAME>` (root-only, 0600: the module's one
on-disk form), and the instance's drop-in loads it with `LoadCredential=NAME:<that file>`. PID 1
reads it as root and places it in the unit's private credentials directory; `hnx-cti-run` reads it
from there (every credential the unit loaded: the job spec holds no credential name) and exports
it **only into the job's step processes** (never a file, an argument or the log). A name is either
an env value or a credential, never both (the role refuses it, and the wrapper again at start). The
wrapper's log carries constants, the instance and counters only: nothing read from the spec, the
environment, the run file or a credential reaches it. A file the site no longer
declares is removed.

## Health, readiness

Readiness: systemd (257 or later), an interpreter that can build a venv (`python3-venv`), the pinned artefact on
the control host, every secret in its form, and the gateway's and lake's registry rows when named.

Health (read-only): the current release is the pin; the wrapper, the template, every spec and
drop-in exist; the release imports the app (`cti_pipeline_import_check`); the gateway answers a
**real-sized** request (`cti_pipeline_gateway_probe_max_tokens`, at least what a job asks for)
with **non-empty content** (a reasoning model given a small budget spends it on thought and
returns nothing; HTTP 200 alone passes a broken tier); the lake query service answers over the lab
CA; and in each **active lane** (`cti_pipeline_active_lanes`: `[shadow]` during the shadow window,
`[real]` after the switch) every job with a `max_age_s` last ended ok within it. The freshness command
(`hnx-cti-state freshness`) prints each job that is not fresh first, one plain line a job
(`NOT FRESH <job>: <why> [age, limit]`), then the JSON verdict of every job, so a page or a log
line that keeps only the start names the failed job and the reason. The wrapper writes
the record it judges, `<lane root>/hnx-runs/<job>.json` (`ok`, `exit`, `started_at`,
`finished_at`, the run id).

## Backup, export, restore

Export and restore run as root on a tree the lane's user owns, and that user runs code that reads
the internet, so neither ever follows a path the lane controls. Both first block the lane's units
(`systemctl mask --runtime` on each declared instance, then a wait, up to
`cti_pipeline_quiesce_wait_s`, until none runs; always unmasked afterwards): the dispatcher's start
then fails and the controller retries it later. The lane's units are the declared instances and any
other instance of the lane systemd still has loaded (a job the site just removed may still run). A
play that dies before it unmasks (the control node, the connection) leaves runtime masks: every
install lifts them (`systemctl unmask --runtime`, idempotent), and health fails while any job
unit is masked. While an export or restore runs, `<data root>/.quiesced-<lane>` marks its lane: an
install converging meanwhile (a scheduled deploy during a backup) leaves that lane's masks alone,
and treats a marker older than `cti_pipeline_quiesce_marker_max_age_s` as left by a play that died
(it unmasks the lane, warns and removes the marker). A marker not owned by the role's owner is
ignored, with a warning. **Health fails during a backup window**: the
lane's units are masked on purpose while the export runs.

An export (`hnx-cti-state/1`, `files/cti_state.py`) is a directory: `cti.db` (the store and its
`-wal` copied through descriptors that never follow a link, then made one consistent file by the
database's backup API and integrity-checked), `counts.json` (every table's rows), `files/<rel>` (every file
of the lane's `cti_pipeline_state_dirs`, the live store and its `-wal`/`-shm` excluded),
`listing.jsonl` (path, size, sha256) and `manifest.json`. It is built beside its name and renamed
when complete. The export hook writes `<data root>/export/<lane>-<stamp>/` for every lane that has
a store and keeps `cti_pipeline_keep_exports`. Every directory is opened relative to its parent
with `O_DIRECTORY|O_NOFOLLOW` and must be the entry that was listed (device and inode), every file
with `O_NOFOLLOW`; a link, a special file, a file with more than one link or an entry swapped
mid-walk refuses the export; the backup hook runs it and writes the backup
manifest (the configuration directory is not in it: it holds the secrets and is re-rendered).

Restore (`-e cti_pipeline_restore_source=<dir> -e cti_pipeline_restore_lane=real`), with the lane's
units blocked as above: the export is **checked first, writing nothing**: every file listed with
its size and sha256 and nothing unlisted, no link, the store's integrity check, and its row counts
**equal** to `counts.json` (and to `cti_pipeline_restore_expect_counts`, the source's own counts at
copy time, when given); a zero-table export is an error, never a pass. Then the store and the files
are staged in a root-owned sibling of the lane root, `<data root>/.restore-<lane>-<stamp>/` (the
lane's user cannot touch the data root), and given to the lane's user there; through descriptors
of the lane root and the stage, each replaced entry is moved aside as
`<dir>.before-restore-<stamp>` and the staged one renamed in (a rename never follows a link, so a
link planted in the lane root is only moved aside). Nothing is deleted.

Moving in from another host: run `cti_state.py export <its working tree> <dest> --include data
--include state --include podcast` there (the same layout as a lane root), copy `<dest>` to the
guest and restore it with the source's counts.

`cti_pipeline_db_dump: true` copies the real lane's `data/cti.db` (not the shadow lane's) every night (`cti_pipeline_db_dump_calendar`, 08:10 UTC) with SQLite's online
backup while the module runs: `integrity_check` on the copy, one previous copy, mode 0600, lowest CPU and
I/O priority, into `<export>/db/`, with its own last-run record. Off by default.

## The app contract (what the app must read)

- its lake schema from `cti_pipeline_lake_schema_env` and its publish mode from
  `cti_pipeline_publish_mode_env` (`stage`: write the site and episodes as publishable items under
  `publishable/`, never push);
- everything else it needs (the gateway's URL and model, the lake's URL and CA file, the feed and
  enrichment services, the notifier) from the lane env and the lane secrets;
- relative state paths (`data/`, `state/`, `podcast/`, `dist/`), which resolve in the lane root.

## The prompt guard

A job that calls the `claude` CLI sends a prompt to a hosted model outside the lab. The label check
(TLP admission) judges the label, not the text, so the role puts the prompt check in front of the
CLI ([egress](../../docs/modules/egress.md), "Prompt check"):

- `cti_pipeline_claude_cli` declares the CLI; `cti_pipeline_prompt_guard` (default `true`) puts
  `hnx prompt-check exec` in front of it. The role writes a wrapper under the CLI's own name in
  `<install dir>/guard/` (root's, 0755) and `hnx-cti-run` puts that directory first on the steps'
  `PATH`, so the app's lookup finds the wrapper and the app is unchanged. The wrapper reads the
  prompt from stdin, checks it and starts the real CLI (the declared path) with the same bytes.
- `cti_pipeline_prompt_guard_mode`: `enforce` (default; a refused prompt is not sent, the job sees a
  failed call, exit 3) or `observe` (the would-be refusal is recorded and the call goes through:
  the first days on real prompts, to see the false-refusal rate). `cti_pipeline_prompt_guard_settings`
  carries the other settings (`max_bytes`, `raw_log_max_lines`, `raw_log_max_share`,
  `raw_log_share_min_lines`, `denylist_file`, `allow`; never `mode`), written to
  `<config>/prompt-check-<lane>.json`, one per lane. A call whose arguments are not the allowed shape (print mode, `--model`,
  `--output-format`, `--max-turns`, an empty `--tools=`, `--strict-mcp-config`) is refused in `enforce`; in `observe` it is recorded and the call goes, with the content classes recorded too. In `observe` a prompt the check could not read or finish is recorded with `checked: false`, never as clean.
- Each call adds one JSON line to `<lane root>/hnx-prompt-check/records.jsonl` (lane user's, 0600):
  time, caller (`<id>:<job>`), provider and model name, the prompt's SHA-256 and size, the verdict,
  the classes with counts and line numbers, the rule version. Never the prompt or a matched value.
  The file is not exported or restored and is not pruned: lines are a few hundred bytes.
- **Readiness fails** when the CLI is declared and `cti_pipeline_prompt_guard` is `false`, or when
  `cti_pipeline_prompt_guard_hnx` (default `/opt/hnx/bin/hnx`, the runtime release) does not carry
  `prompt-check release` (and so `exec`); the converge refuses such a release too. A site that declares no CLI has no wrapper and none is left behind.
- Limits: the guard bounds, it does not prove. The app could call the real CLI by its full path (it
  looks it up by name today); a secret with no recognisable shape passes. The wrapper's and the
  settings' owner is root, so a job cannot change them.

## Releasing a held prompt

In `enforce`, a prompt refused for what it holds (or because it could not be read) is kept in
`<lane root>/hnx-prompt-held/<sha256>` (lane user's, 0600; `cti_pipeline_prompt_hold_max_items` per
lane, default 50, oldest dropped). An operator, meaning root through `sudo`, can let exactly those
bytes through once. Nothing to set: this is on whenever the guard is.

```sh
S=/etc/hnx/<id>/prompt-check-real.json      # or -shadow
sudo /opt/hnx/bin/hnx prompt-check held --settings $S             # digests, times, sizes, classes
sudo /opt/hnx/bin/hnx prompt-check show <sha256> --settings $S    # read the text before releasing it
sudo /opt/hnx/bin/hnx prompt-check release <sha256> --by NAME --settings $S
```

`withdraw <sha256> --settings $S` takes an unused release back.

- The next call with the same bytes runs; its record says `allowed`, the classes found, the
  `release_id` and `released_by`. The call after it is refused again. To allow one more, release again.
- Only the same bytes: a job that puts the time or newer articles in its prompt sends another
  prompt, with another digest, and is refused again.
- A release file that is not a regular file of root's, is writable by others or names another digest
  is ignored; the record says why in one word (`release_ignored`).
- Never releasable, and not held: a call shape the guard does not allow, and a fault in the check.
  A prompt over 10 MB is not held; its digest is in the record.
- A held file is the refused text itself, any secret in it included, and is in the guest's disk backups.
- **The limit.** The marker that says a release was used lives in the hold folder, which the job's own
  account can delete. "One use" protects against accident and shows in the records (two lines with one
  `release_id`), not against a hostile job.

## What was refused

A job whose prompt was refused only lacks its item; nothing tells anyone. To see what a lane's jobs
were refused and no release has let through since (digest, times, caller, classes; never text):

```sh
# <data root>: cti_pipeline_data_root; the lane is real or shadow
sudo /opt/hnx/bin/hnx prompt-check refused --record-file <data root>/real/hnx-prompt-check/records.jsonl --hours 24
```

Exit 0 none, 1 some, 2 could not measure ([the command](../../docs/modules/egress.md#prompt-check-model-requests)).

## What the overlay sets

- the selection: `cti-pipeline` (the instance id, a slug of up to 24 characters: it is the unit
  set's name) placed on a guest's `worker` role; `grants.egress.cti-pipeline.worker: [internet]`;
- `group_vars/mod_cti_pipeline_worker.yml`: `cti_pipeline_logical_id`, the artefact and its pin,
  `cti_pipeline_jobs`, `cti_pipeline_env`, `cti_pipeline_lane_refs`, `cti_pipeline_lake_schema`,
  `cti_pipeline_active_lanes`, the probes' registry ids;
- **the orchestration module's side, in the same change** (modules/orchestration README, "Module
  job units"): `orchestration_job_units: [{name: <cti_pipeline_logical_id>, jobs: {<agent key>:
  <job>, ...}, lanes: [...]}]` (every job named there must be one of `cti_pipeline_jobs`, in a lane
  it runs), `orchestration_runner_dispatch: true`, and one profile per agent key. If the
  orchestration module's run-file directory, user or job log directory differ from their
  defaults, set `cti_pipeline_dispatch_dir`, `cti_pipeline_dispatch_owner` and
  `cti_pipeline_job_logs_dir` to match;
- the secrets under `cti-pipeline/` in the secret store.

## Handoff to the publishing module

A lane root is its user's alone (0700), so what a lane stages in `<lane root>/publishable/` never
reaches the publishing module by itself. The handoff carries it, without widening any lane root:

```text
<lane root>/publishable/<kind>/<id>/        (the app's staged item: files + sidecar.json)
     -- after every step of a job succeeded, hnx-cti-run, as the lane's user -->
<handoff dir>/<lane>/<kind>/<id>/           (default /var/lib/hnx-handoff/<set>/<lane>/...)
     -- read by that lane's group only (publishing_gate_extra_groups) -->
publishing: publishing_gate_lane_sources [{lane, dir}] -> gated, STAGED ONLY under staging/lane-<lane>/
            publishing_gate_live_source {lane: real, dir} -> the one directory that is deployed (the switch)
```

* **Per-lane directory and group.** `<handoff dir>` is root's, `0711` (traversable, not listable). Each
  lane's directory under it is the lane user's, group `hnx-<set>-out-<lane>` (`cti_pipeline_handoff_group`),
  mode `2750`: the lane's own group reads it and nothing else does, so the shadow lane's items and the real
  lane's never share a path or a reader, and the shadow lane's user cannot read the real lane's. The
  groups are system groups this role creates; the publishing module's user joins the one it reads
  (`publishing_gate_extra_groups: [hnx-<set>-out-shadow]`), and the publishing module creates it too if it
  installs first (the order of the two modules does not matter). At the cutover the publishing user also joins
  the real lane's group and names its directory as `publishing_gate_live_source` (publishing's README, "The live
  source").
* **The item format is publishing's** ([its README](../publishing/README.md#an-item)): `<kind>/<id>/` with
  the files and `sidecar.json`. The handoff copies items whole and judges nothing about their content
  (the gate does): a new one is built beside as `.tmp-<hex>` (files `0640`, directories `0750`, whatever the
  unit's `UMask=0077`) and renamed in, so a reader sees all of an item or none. An item already handed off
  with the same bytes is left alone; **a changed item under a name already handed off is a conflict** and is
  never overwritten (a published id never changes); a symlink, hard link, device or an item with no
  `sidecar.json` is `refused`; entries that are not item directories (a `latest` link the app keeps) are
  `skipped`. **A conflict or refusal does not fail the job** (its work is done and the other items are
  carried): the counters go in the run record and the log (never content) and the **item ids** go in the run
  record (`handoff_conflicts`, `handoff_refused`). The **health hook fails** while the last run of any job in an
  active lane reports any (`cti_state.py handoff-health`), naming the ids. **To clear one:** remove the stale
  `<handoff dir>/<lane>/<kind>/<id>` (a conflict: the already handed-off copy no longer matches the lane's
  item), or fix or drop the unusable item in the lane's `publishable/` (a refusal); the next run of that job no
  longer reports it, and health passes. With `cti_pipeline_manage_accounts: false` the per-lane groups must
  already exist (the role asserts it instead of chowning to a missing group).
* **One at a time.** Jobs of a lane that end together hand off one after the other (a lock on the lane root),
  so the second finds the first one's items in place and leaves them alone.
* **A stop during the handoff.** While a step runs, a stop (`systemctl stop`, the time budget) is orderly:
  the step gets SIGTERM and up to 60 seconds, and the run record says `exit` 143. During the handoff no step
  runs, and systemd does not wait for the first process of a view of its own: the job is ended at once and
  the record stays at `running`. No new item is lost by it: a copied one is there whole or not at all, a half-built
  `.tmp-` one is pruned after a day, the freshness check judges the run before, and the next run hands off
  what is missing.
* **Pruning.** Handed-off items the lane no longer stages are pruned (the newest `cti_pipeline_handoff_keep`
  of them stay, nothing younger than an hour goes, half-built leftovers go after a day); what the lane still
  stages is never pruned (it would only be copied again). Only directories the wrapper made, directly
  under the lane's kind directory, never a link, are removed.
* **Expiring staged items.** `cti_pipeline_stage_keep_days` (`{site: 14}`) removes the lane's staged items of
  that kind older than the UTC stamp in their name, before the pruning above; empty (default): nothing goes. The
  newest 20 stay, and so does anything not handed off, in conflict or refused; a failed removal is only counted.
* **Nothing goes live from here.** The shadow lane's items are read by publishing as a stage-only source
  (publishing never deploys or uploads from it, in any mode). The real lane's directory stays unread
  until the cutover repoints publishing at it.
* `cti_pipeline_handoff_enabled: false` turns it all off (no directory, group or copy).

## Host preconditions

What the module needs on the guest and no module provides, with the check that fails clearly:

| Needs | Provided by | Check |
|---|---|---|
| the app artefact, a venv from `cti_pipeline_python` | this role (the artefact pin) | readiness: the pin, `import venv, ensurepip, sqlite3` |
| the dispatcher's user and run-file group | the orchestration role | readiness: `getent` |
| the `claude` CLI (the app's in-job fallback, D1: local model first) | **no module**: the site installs it | readiness, when `cti_pipeline_claude_cli` names a path: it must exist and `--version` must exit 0, and the prompt guard must be on (`cti_pipeline_prompt_guard`, see "The prompt guard"); the message says how to supply it. The path must be outside `/home` and `/root` (the units use `ProtectHome=yes`). Empty: the site does not declare the fallback |
| distribution packages a job runs (`ffmpeg` for the podcast) | this role, from `cti_pipeline_host_packages` | the job fails with the app's own message when one is missing (the podcast: `ffmpeg normalization failed`) |
| node, npm, wrangler | not needed here | the Pages deploy is the publishing module's, and only in `live` |
| the `hnx` runtime release | not needed for the jobs; needed for the prompt guard when the claude CLI is declared | readiness: `<cti_pipeline_prompt_guard_hnx> prompt-check release --help` must exit 0 |

## Known limits (stated, not hidden)

- **No registry row.** The module serves nothing on a port; its health is the role's hook.
- **In-lab services with no slot.** The egress policy reaches the slots the module requires or
  prefers and the internet (global unicast only). An in-lab service that fills no slot (a feed
  reader, an enrichment service, a research service, a graph store) is neither, so under the
  egress policy those stages are dropped until such a service has a slot or a feature row this
  module can name. The lab's metasearch service is one: the `web-search` slot is an **optional**
  egress target of the worker (`grants.egress.cti-pipeline.worker: [internet, svc:web-search]` in a
  site that selects it), which the collect stage reaches through the app's `SEARXNG_URL`.
- The units are never enabled: nothing runs a job but the dispatcher (or an operator writing a run
  file and starting the unit by hand).
