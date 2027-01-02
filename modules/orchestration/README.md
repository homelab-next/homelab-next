

https://github.com/user-attachments/assets/e3d60dc5-59da-4899-9e60-6cb05b230098

<!-- SPDX-License-Identifier: Apache-2.0 -->
# orchestration: the agent-session controller

Fills the `orchestration` slot (privileged, stateful) with this repository's own controller
(`orchestrator/cmd/controller`, ADR-0026; [docs/orchestration-controller.md](../../docs/orchestration-controller.md)).
It admits whole agent sessions: each job is one runner session, admitted against live backend
load, retried a bounded number of times, moved to another backend when it fails, and cancelled on
request, with capacity held only by live work.

| | |
|---|---|
| Slot | `orchestration` (adapter `homelabnext.conform.adapters.orchestrator:make`, features `admission`, `fault-injection`) |
| Registry row | `orchestration` (renamed to the instance the site selects), `protocol: http`, port 8088, `health: /healthz`, `metrics: /metrics` with a bearer credential, `auth: own`, an example `public_hostname` (no route unless the site grants `grants.public_routes`) |
| Host role | `server`: one VM (2 vCPU, 2 GiB, 20 GiB by default), baseline `base` |
| Role | `role:orchestration`, hooks `main`, `health`, `readiness`, `backup`, `restore`, `upgrade`, `export` |
| Runner | `exec`, the controller's one built-in kind; the default command is a smoke session that needs no model |
| Egress | none declared; the controller calls nothing itself. A session reaches a model only through the gateway, and the events forwarder is a configured URL |

## Why a pinned binary under systemd, not the wheel and not a container

The controller is Go: the `hnx` wheel (role `hnx_runtime`) does not carry it (`MANIFEST.in` prunes
`orchestrator/`), so there is nothing for `hnx_runtime` to install. The lab-in-a-box builds it into
a container, but a container here would need a published image to pin by digest, and this repository
publishes none; building on the guest would put a Go toolchain and the network on a host that runs
agents. So the module follows the `hnx_runtime` model for a file: the binary is **built once on the
control host, pinned by sha256, copied to the guest, hashed where it landed and refused unless it is
the pin** (a wrong binary never touches the release in use: it is hashed under its own name first).
It then runs as the repository's own example unit, hardened (`ProtectSystem=strict`,
a seccomp filter, no capabilities, `TasksMax`/`MemoryMax`), under its own
system user, inside the module role's slice (`hnx_module_slice`). That unit is also the better
sandbox for the exec runner: the sessions the controller starts inherit the unit's filter, namespaces
and bounds, which a container's would not add to.

`make orchestration-binary` builds the pinned artefact (`build/hnx-controller`, static, `-trimpath`,
no VCS stamp, no build id) and prints its sha256. The same source and Go toolchain give the same
bytes, so the control host and CI agree on the pin; a different toolchain gives a different hash,
which is a new pin, never a silent change.

## What the role renders

| Path (defaults) | Content | Owner, mode |
|---|---|---|
| `/opt/hnx/orchestration/releases/<sha16>/controller`, `current`, `bin/controller` | the pinned binary and the links the unit runs | root, 0755 |
| `/etc/hnx/orchestration/controller.yaml` | the configuration, from the variables below | root:service group, 0640 |
| `/etc/hnx/orchestration/controller.check.yaml` | the same configuration without the events credential path: what `controller check` judges before `controller.yaml` is written | root:service group, 0640 |
| `/etc/hnx/orchestration/api-tokens.yaml` | each caller's **sha256 digest**, never a token | root:service group, 0640 |
| `/etc/hnx/orchestration/profiles/*.yaml` | the site's profile files (`orchestration_profiles_src`) plus, while the runner is the smoke session, the health check's one agent | root:service group, 0640 |
| `/etc/hnx/orchestration/homes/<backend>/` | the runner home of each backend; with a gateway, a `config.yaml` naming the gateway's URL and the backend's role alias, and the gateway key | root:service group, 0750 / 0640 |
| `/etc/hnx/orchestration/events.token` | the events forwarder's bearer token (only with a forwarder); the unit's `LoadCredential=` reads it as root and the controller reads the copy under `/run/credentials/<unit>/` at start | root, 0600 |
| `/var/lib/hnx-modules/orchestration/` | the data root: `controller.db`, `runs/`, `usage/`, `export/` | service user, 0750 / 0700 |
| `/etc/systemd/system/hnx-<instance>.service` | the unit | root, 0644 |
| `/etc/credstore.encrypted/hnx-agent-<key>.gateway-key` | with `orchestration_runner_kind: profile`: each agent profile's gateway key, sealed with the host's key | root, 0600 |
| `/etc/systemd/system/hnx-agent-<key>@.service`, `/etc/hnx/agents/<key>/grants.json`, `/etc/polkit-1/rules.d/50-hnx-agent-runs.rules` | with `orchestration_runner_kind: profile`: what `controller agent-units` renders for the agent profiles | root, 0644; root:`hnx-agent-<key>`, 0640; root, 0644 |

A changed binary, unit, configuration, home, catalog or events token **restarts** the controller
(it cancels its own running sessions on SIGTERM); a changed token file is **SIGHUP** (`systemctl
reload`, no restart); a changed profile set is `POST /admin/reload-profiles`. A converged host
restarts nothing (second run `changed=0`). A restart, a SIGHUP or a profile reload stays owed (a
`*-pending` mark in the install directory) until it has succeeded, so a run that stops in between is
finished by the next: a withdrawn token does not stay valid.

A restart, and the stop before a migration, end the running jobs. Name their systemd units in
`orchestration_job_wait_units` (patterns; default none) and the role asks systemd right before either, waiting
up to `orchestration_job_wait_s` seconds (900; 0 asks once). If one still runs, or `systemctl` cannot say, the
run fails with nothing stopped and the next run does what is owed (a reload owed with it waits too).

Before any of it, the role runs the controller's own
`controller check` as the service user, on `controller.check.yaml`; `controller.yaml` is written only
once the check accepts it, so a refused configuration never replaces the one the running controller
restarts on. The check copy names no events credential: `/run/credentials/<unit>/` exists only inside
the running unit, whose `ExecStartPre` checks it there (LL-658).

## Settings (the overlay's `group_vars`)

Required: `orchestration_logical_id`, `orchestration_binary` (absolute path on the control host),
`orchestration_binary_sha256`, `orchestration_profiles_src` (a directory of `*.yaml` profiles on the
control host). Everything else has a default; the ones that size the service:

| Setting | Meaning |
|---|---|
| `orchestration_acceptance_dir` | a directory already on the host of acceptance contracts, `<agent_key>.yml` each ([the schema](../../docs/orchestration-controller.md)); empty: no run is verified. `controller check` refuses an invalid one before `controller.yaml` is written. Contracts are read at start, and a changed contract alone restarts nothing: restart the unit. Checks that read findings need `orchestration_tree_root` |
| `orchestration_fleet_stop_dir` | the fleet stop's directory (default `/etc/hnx-fleet-stop`, root's, 0755): while `<dir>/stop` exists, or the directory is missing, no agent run starts ([Fleet stop](../../docs/orchestration-controller.md)). The role creates it and never touches what is in it. `""`: no stop file, only for a rollback to a release that does not know the key |
| `orchestration_tree_root` | the shared tree's root on the host (the findings directories lie under it: `orchestration_scope.findings_root` plus each profile's path scope). The role grants no access: the site gives the service user read access. Empty: no findings check, finding checks unchecked |
| `orchestration_findings_check` | with a tree root: `record` (default) logs a job that wrote no finding and changes nothing; `enforce` fails it. A contract whose finding check allows none (`min: 0`) exempts its profile |
| `orchestration_concurrency` | jobs running at once over every backend (the admission pass is once a second) |
| `orchestration_backends` | the pool, in order (the first is the local backend): `{name, role, max_concurrent, max_context, weight, tags, needs_interlock, endpoint, health_url, load_probe_urls, context_length}` |
| `needs_interlock` (per backend) | calls to that backend take **one exclusive lease** (a lock file under the unit's runtime directory) released when the holder's session ends; `orchestration_interlock_wait_timeout_seconds` is how long a job waits for it before falling over to the next backend |
| `orchestration_api_max_unfinished_per_caller` | one submitter's queued + admitted + running jobs at most (a 429 past it); the API also refuses a caller's 2001st job in an hour |
| `orchestration_runner_timeout_seconds`, `_job_timeout_seconds`, `_stall_timeout_seconds`, `_max_turns` | the bounds of one attempt, a job's whole attempt chain, a stalled session and a session's model turns |
| `orchestration_orphan_grace_seconds` | how long a job may have no live executor before the orphan sweep ends it |
| `orchestration_tasks_max`, `orchestration_memory_max` | the unit's bounds over the controller **and every session together** |
| `orchestration_runner_argv` (+ `_usage_args`, `_toolsets_args`, `_exit_classes`, `_env_allowlist`) | the exec runner's command; **the default is the smoke session**, a real agent's command is the site's |
| `orchestration_runner_dispatch`, `orchestration_job_units` | the exec runner's command is the dispatcher, which runs each agent's session as its module's job unit ("Module job units" below) |
| `orchestration_agent_probe`, `_probe_systemd_run`, `_probe_python` | health's post-deploy probe of the run units (default on; the host's `systemd-run` and `python3`): a transient unit under the installed template's own `IPAddressDeny=`/`IPAddressAllow=` and syscall properties asks the gateway's `/healthz`, so a unit that cannot reach the gateway is a failed health check, not an empty journal (LL-703). Each profile's granted network MCP servers are then asked from a unit that also runs as the template's `User=`, which is how those servers know the caller (LL-705) |
| `orchestration_runner_kind`, `orchestration_agent_profiles`, `orchestration_agent_body` | `profile`: one controller runs the job units on the exec runner and the listed agent profiles on the agent runner's unit launcher ("Agent profiles" below) |

## Run packs (off by default)

With `orchestration_run_pack_records_dir` (and `_command`, `_report_command`, `_user`; runner kind
`profile`) the role writes the controller's `run_pack` block, makes the records directory and
renders `hnx-run-pack@.service`, `hnx-run-report@.service` and `hnx-run-retire.service`. The
memory user must be able to write the memory state's directory and the memory index directory. The
pack unit runs as the memory user with no group of the controller's:
it reads what that user and its own groups read, and world-readable files. The records directory
is the service group's with the setgid bit. A profile then opts in with `prompt_context.run_pack: true`
([A job's prompt](../../docs/orchestration-controller.md)). The memory user and the files the
command reads must be on the host already, except the memory's state and deny files (`--state
PATH`, `--deny PATH` in the command): the role runs `hnx agent memory init` for them as root. Their
directories must be there: the state's belongs to the memory user, the deny file's to root, writable
by nobody else. The installation the command names must be root's: the role checks the program and the
directories above it before it runs it, not what the program loads from elsewhere.

A memory pass needs two more things in the pack command: `--agents PATH` (the status hub's agents
config, which names the activity store) and `--sources /etc/hnx-run-pack/sources.json`, the file the
role writes from `orchestration_run_pack_sources` (each profile's own source; empty or null for one that has none here, for instance where records only
arrive by push: its passes see reports and packs, no step records). The unit gets no write
access to the store: the helper reads it without making a file. The memory user must be able to read
the store and, while they are there, its `-wal` and `-shm`; the role changes no owner or mode for
that.

## The memory passes' timer (off by default)

`orchestration_memory_consolidate_ref` switches it on: the `secret:` reference of a token that an
entry of `orchestration_extra_callers` names with the scope `consolidate` and no other
([ADR-0050](../../docs/adr/0050-agent-memory-is-consolidated-offline-by-a-stronger-model.md)).

```yaml
orchestration_extra_callers:
  - {name: memory-consolidate, secret: "secret:orchestration/consolidate-token", scopes: [consolidate]}
orchestration_memory_consolidate_ref: secret:orchestration/consolidate-token
orchestration_memory_consolidate_notify: {topic: example-topic, token_ref: "secret:orchestration/consolidate-notify", ceiling: red}
```

The role then installs `hnx-memory-consolidate.service` and `.timer`, which run
`hnx agent memory consolidate --due` as the memory user (`orchestration_run_pack_user`). It needs
the run pack with `orchestration_run_pack_sources`, and `orchestration_memory_index_dir`. The
program, `--profile`, `--policy`, `--lock`, `--state` and `--deny` are the pack command's, each as
two words; the profiles given to the timer are those of `orchestration_agent_profiles` with
`memory_consolidation`, and none at all is refused. The profiles and the memory user must be on the
host, and the user must read the profiles. The notifier (`topic`, `token_ref`, `ceiling`, and `id`,
the notify service's registry id, default `notify`) is required: the command refuses `--due`
without one.

**When.** `orchestration_memory_consolidate_calendar`, by default every 20 minutes from 01:00 to
03:40 UTC, each spread over 5 minutes; set the site's quiet hours, because a profile cannot run
while its pass does. A look submits only what is due. A daily look would skip every other night, as
the last pass ended later than the look 24 hours before; with several looks a pass starts a little
later each night, and now and then a night is skipped before it is early again. The timer is not
persistent: a look missed while the host was off is not made up in the day. A pass submitted late in
the window, or queued behind a run of its profile, can still run past it.

**Order.** The timer starts only after the controller answers its token. A run of the role stops it
before it restarts or migrates the controller, and so does `restore`. A run that fails in between
leaves it stopped; the next good run starts it. A stopped timer stays enabled, so a reboot starts it
again.

**Secrets and state.** Both tokens are root's files in the configuration directory and reach the
unit as systemd credentials. The unit copies them into its own run directory, mode 0400, because the
command refuses a token file its group can read. A failed run leaves the unit failed (the
failed-unit alerts) and is in the timer's last-run record. Emptying the reference stops, disables
and removes the units, the token and settings files and the last-run record. The notifier's state in
`/var/lib/hnx-memory-consolidate` is kept.

## Module job units: a job that runs as its module's own unit

A job that is a module's pipeline rather than an agent (a scheduled ingest, a site build, a
report) must not run inside the controller: a session shares the controller's user, its sandbox
and its `MemoryMax`, and can read `controller.db` ("Known limits" below). With
`orchestration_runner_dispatch: true` the exec runner's command is the **dispatcher**
(`hnx-session-dispatch`, installed beside the controller), which runs each session as a systemd
unit the module ships, under PID 1, in the module's own cgroup, user, sandbox and credentials:

```yaml
orchestration_runner_dispatch: true
orchestration_job_units:
  - name: cti                       # the unit set: units hnx-cti@<job>-<lane>.service
    jobs:                           # agent key (a profile's agent_key) -> job (the instance's first part)
      cti-hourly: fresh
      cti-publish: publish
    lanes: [real, shadow]           # default: both
    overlap: skip                   # default wait; skip coalesces a session into the run in progress
```

| What | Where (defaults) | Owner, mode |
|---|---|---|
| the dispatcher | `/opt/hnx/orchestration/bin/hnx-session-dispatch` | root, 0755 |
| the run-file reader the job runs | `/opt/hnx/orchestration/bin/hnx-dispatch-read` | root, 0755 |
| the dispatch table (agent key -> set and job) | `/etc/hnx/orchestration/dispatch.json` | root:service group, 0640; the dispatcher refuses one owned by anyone else or writable by group or others |
| one polkit rule per set | `/etc/polkit-1/rules.d/49-hnx-<service>-<set>.rules` | root, 0644 |
| each set's group | `hnx-<service>_<set>` (a system group; at most 32 characters, so the set name is at most 32 - 5 - len(service); 15 with the default service `orchestrator`) | created by the role |
| the run directory of a set | `/var/lib/hnx-dispatch/<service>/<set>/` (parents root 0755) | service user : `hnx-<service>_<set>`, **2750** (setgid) |
| the run file of each instance | `/var/lib/hnx-dispatch/<service>/<set>/<job>-<lane>.json` | service user : `hnx-<service>_<set>`, 0640; removed when the run ends |
| the lock of each instance | `/var/lib/hnx-modules/orchestration/dispatch/<set>/<job>-<lane>.lock` | service user, 0700 / 0600 |
| the log file of each instance | `/var/log/hnx-jobs/<set>/<job>-<lane>.log` | root:service group, 0640 (directory root, 0750) |

**One session.** The runner gives the session `HNX_AGENT_KEY`, `HNX_LANE` and `HNX_RUN_ID`. The
dispatcher looks the agent up in the table, takes the instance's lock (a second session of the same
job and lane waits for it: same-name jobs run one after the other; a set declared `overlap: skip`
instead answers `skipped` with exit 0 at once and starts or stops nothing, so a scheduled job's
next firing coalesces into the run in progress rather than queueing behind it: a waiting session
holds a controller slot and its attempt ceiling runs while it waits, so hourly firings of a
multi-hour job piled up, starved the other agents of slots, and a waiter that finally got the lock
was cut off by its ceiling mid-run, 2026-11-24), refuses with exit 75 a unit it
finds already running (started by hand; classed `concurrency-limited`, a wait the controller asks
again after, unless `orchestration_runner_exit_classes` names 75), writes the run file, notes where
the unit's log ends, and runs `systemctl start --wait hnx-<set>@<job>-<lane>.service`. When the
unit ends it removes the run file and answers one JSON object: `outcome` (`done`, `skipped`, `failed`, `busy`,
`refused` or `cancelled`), `unit`, `result` and `exec_main_status` (from `systemctl show`, which
needs no polkit), and `log_tail`, the end (`orchestration_dispatch_tail_bytes`, 16 KiB) of what
**this run** appended to the unit's log. Success is exit 0 and the answer on stdout; a failed unit
is exit 1, the answer on stderr (the runner keeps stderr), and the unit's failed state is reset. Its
last field is `why`: up to two error lines from what this run appended to the log (scanned up to
32 MiB from the end, preferring real causes over a runner's closing step-status line, else the last
line), in 220 characters, because the controller keeps only both ends of a failure as its reason. A
job that fails without writing why to its log cannot be explained here. A
cancel (the runner's SIGTERM to the session's group; any later signal is ignored) queues the stop
with `systemctl stop --no-block` (so the runner's kill grace cannot cut it off), waits up to 4 s for
it, resets a failed state, removes the run file and exits 143; a cancel while the session still
waits for the lock starts nothing. A systemctl call that hangs past 30 s is part of the answer, never
a traceback. An unknown agent, a lane the set does not run, a run id that is not
`[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`, a task over 64 KiB (refused, never cut short) and an untrusted
table are exit 2 before anything is started.

**The module's log is the session's answer.** `log_tail` is stored by the controller with the job
(and shown to whoever reads the job): a module job must **never write a secret to its log**.

### The run file (the contract a module job implements)

The run file is read by **the job's own process, as the module's user** — never by PID 1, never
with `LoadCredential=` or `EnvironmentFile=`. (Root reading a path in a directory the controller's
user owns would let that user point a link at any file, directory or socket and have root read it
into the module's unit.) What a link or a planted file can reach is then only what the module's user
could read anyway.

* **Path**: `/var/lib/hnx-dispatch/<service>/<set>/<job>-<lane>.json` (`orchestration_dispatch_run_root`,
  then the controller's service id, `orchestrator` by default), i.e.
  `/var/lib/hnx-dispatch/<service>/<set>/%i.json` in the unit.
* **Access**: the directory is the controller's (`orchestration_user`), group
  `hnx-<service>_<set>` (the slugs hold no `_`, so the name is unambiguous), 2750; the file 0640,
  same group by the setgid directory. The module's unit gets read access with
  `SupplementaryGroups=hnx-<service>_<set>`; nothing else changes on the module's user.
* **Format** (contract v3, run file `version` 2): one JSON object, UTF-8, at most 256 KiB:
  `{"version": 2, "dispatch_id": 32 lower-case hex (fresh and random per dispatch), "run_id": str, "lane": "real"|"shadow", "agent_key": str, "job": str,
  "unit": "hnx-<set>@<job>-<lane>.service", "task": str (at most 64 KiB), "dispatched_at":
  "YYYY-MM-DDTHH:MM:SSZ"}`.
* **Validation, before anything is used** (all of it is `hnx-dispatch-read`):
  open with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (a link is refused, a FIFO never blocks), then on
  that descriptor `fstat`: a regular file, `st_nlink == 1`, `st_uid` the controller's uid, not
  writable by group or others, `st_size` at most 256 KiB; then the content: `version` 1, `job` and
  `lane` equal to the instance's (`%i` = `<job>-<lane>`), `unit` equal to the unit's own name,
  `run_id` matching `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`, `agent_key` an agent key, `task` and
  `dispatch_id` matching `[0-9a-f]{32}`, `dispatched_at` `YYYY-MM-DDTHH:MM:SSZ` no older than the
  keep window (30 days) and no more than an hour ahead. A JSON error of any kind, nesting too deep
  included, is the same refusal. Anything else is refused and nothing more is read.
* **Replay**: the **dispatch id** (never the run id: the controller keeps a run's id across its
  retries and failovers, and each of those is a new dispatch that must run) is recorded as consumed,
  a marker created with `O_CREAT | O_EXCL | O_NOFOLLOW` in a directory of the job's own
  (`--consumed-dir`); a dispatch id seen before is refused. The dispatcher also removes the run file
  when the run ends (and on a cancel), so a start without a dispatcher finds none.
* **Pruning**: on each read, markers older than the keep window (`--keep-days`, 30) are removed
  (only regular files named like a dispatch id; a link is never followed). A run file dispatched
  before that window is refused, so a pruned marker never reopens a replay.

The reader the role installs does all of it and prints the checked JSON:

```ini
[Service]
Type=oneshot
User=<the module's own user>
SupplementaryGroups=hnx-<service>_<set>
# the job's first step, as the module's user: exit 1 and nothing read on any refusal
ExecStart=/bin/sh -c 'run=$(/opt/hnx/orchestration/bin/hnx-dispatch-read --dir /var/lib/hnx-dispatch/<service>/<set> --instance %i --owner hnx-orchestrator --consumed-dir <a directory of the job's>) && exec <the job> ...'
# opened by PID 1 before it drops to the unit's user, in a root directory the controller cannot
# write: the file the role made keeps its owner and mode, so the controller's group reads it and the
# controller is never in the journal's group
StandardOutput=append:/var/log/hnx-jobs/<set>/%i.log
StandardError=inherit
```

A module may implement the same checks in its own code instead of running the reader; the checks
above are the contract either way. The lane is the instance's last part; a unit picks its lane's
settings from it (an `env.real` / `env.shadow` of its own, say).

**The polkit rule** grants the service user (`orchestration_user`) the action
`org.freedesktop.systemd1.manage-units` with the verbs `start`, `stop`, `ref` (systemctl's
`start --wait` pins the unit with `Unit.Ref` while it waits, so its result stays readable) and
`reset-failed` on exactly the set's declared units, compared as whole names (never a prefix or a
pattern), and answers `NOT_HANDLED` to everything else, so polkit's default (authentication
required) applies: never `restart`, `reload`, `kill`, `set-property` or `clean`, never another unit,
never `manage-unit-files` or `reload-daemon`. The grant exists only with the dispatcher:
`orchestration_job_units` is refused unless `orchestration_runner_dispatch` is true (otherwise the
runner's sessions are arbitrary agent code holding it). The rule file is named by the service
(`49-hnx-<service>-<set>.rules`), so two controllers on one host do not overwrite each other's.
A rule this role wrote for a set the site no longer declares is removed (only a file whose **first
line** is the role's marker for this service); run directories and logs are kept. `remove.yml`
deletes the rules and the table. A host without `/etc/polkit-1/rules.d` refuses the job units.

Facts behind the design: a spike on a deployed controller (2026-11-19, a plain unit in a clone of
the controller's sandbox) proved that `systemctl start --wait` and `stop` reach PID 1 over the
system bus socket, which `ProtectSystem=strict`, `NoNewPrivileges` and the empty capability set do
not touch, that polkit names the caller by its uid, and that a unit the rule does not name is
refused. The rest is systemd's behaviour (read in its v257 source by the review), held here by
tests against a stand-in and not yet run on a host: the `unit` detail of a template instance is its
full name (`hnx-<set>@<job>-<lane>.service`, never the template), which the rule compares whole;
the verbs are `start`, `stop`, `ref` and `reset-failed`; a unit left failed starts again with
`start`; and a second `start` of a running oneshot merges into the first run's job (it would answer
the first run's result), which is why the dispatcher locks and checks `is-active` first.

**Settings.** `orchestration_runner_dispatch` needs `orchestration_job_units` and the reverse, and
the runner's own `orchestration_runner_argv`, `_usage_args` and `_toolsets_args` left at their
defaults (the dispatcher is the whole command); the health check's round trip does not run through
it (its agent has no unit), so `orchestration_health_job: yes` is refused with it. The controller's
unit gains `ReadWritePaths=` on its run directory (`<run root>/<service>`) when job units are
declared (a restart). Two controllers on one host declaring the same set get separate directories
and groups (and rule files); the unit names `hnx-<set>@...` and the log directory stay per set, so
those two would still share units: do not declare one set in two services.
`orchestration_job_logs_dir`, `orchestration_polkit_rules_dir`, `orchestration_dispatch_run_root`,
`orchestration_job_run_group`, `orchestration_dispatch_systemctl` and
`orchestration_dispatch_table_owner_uid` (0) exist for tests.

## Agent profiles: the runner chosen per profile

`orchestration_runner_kind: profile` makes one controller run both runners (ADR-0051 decision
18): the module job units' agents stay on the exec runner behind the dispatcher, exactly as
above, and the profiles listed in `orchestration_agent_profiles` run on the agent runner's unit
launcher, each attempt its own systemd unit `hnx-agent-<key>@<run id>.service` as its own user
`hnx-agent-<key>`. There is one queue and one admission count: `orchestration_concurrency` and
each backend's `max_concurrent` and interlock see a job, never which runner runs it. The default,
`orchestration_runner_kind: exec`, renders what it always did, byte for byte
(`tests/roles/test_orchestration_runner_kinds.py` holds the configuration and the unit to golden
files written before this setting existed).

```yaml
orchestration_runner_kind: profile
orchestration_runner_dispatch: true          # required: the exec runner's command is the dispatcher
orchestration_job_units:                     # these agents stay on the exec runner
  - {name: intel, jobs: {intel-refresh: refresh}}
orchestration_agent_profiles:                # these run on the agent runner
  - {key: triage-analyst, gateway_key: "secret:orchestration/agents/triage-analyst-gateway-key"}
orchestration_agent_body:                    # the agent-runtime provider's body (its own role installs it)
  - /opt/hnx/agent-runtime/venv/bin/python
  - -I
  - /opt/hnx/agent-runtime/tree/runner_body.py
orchestration_gateway_id: llm-gateway        # required: each backend's role is an agent session's model role
```

What the role does with it, in order:

1. **Validates.** The selection needs the dispatcher, one or more job units and the gateway. An
   agent profile's key is a slug of at most 22 characters, listed once, and never a job unit's
   agent: a profile has one runner. Each profile names its own gateway key reference. No setting
   takes the dispatcher from a declared job unit's agent: `orchestration_runner_kind: agent` (the
   agent runner alone) is refused, naming every agent the job units declare, because a run unit
   is an unprivileged agent user that can start no module's unit and all of their jobs would
   stop.
2. **Renders `runner.kind: profile`**: `runner.profiles.exec` is the agent keys of
   `orchestration_job_units` (derived, never a second list), `runner.profiles.agent` the agent
   profiles, and no default, so a profile file that is on neither is refused by `controller
   check` before `controller.yaml` is written. `runner.agent.model_roles` is each backend's
   `role`; a backend's `home` stays the exec runner's.
3. **Creates the agent users** with the [`agent_users`](../../ansible/roles/agent_users/README.md)
   role (one user, group and output root per agent profile; the controller's user joins each
   group), when `orchestration_manage_accounts` is true. Its own settings (`agent_users_prune`,
   `agent_users_output_size`, ...) are read from the play as usual.
4. **Seals each profile's gateway key on the host**: `systemd-creds encrypt --with-key=host
   --name=gateway-key`, the key on standard input, the result
   `<credstore>/hnx-agent-<key>.gateway-key` (root's, 0600), which the profile's unit template
   loads with `LoadCredentialEncrypted=`. The key is in no command line, no other file, no log
   and no diff. A sealed file differs every time it is made, so the role opens the one on the
   host and seals again only when the key differs.
5. **Runs `controller agent-units`** on the configuration it is about to check: each agent
   profile's unit template and grants file, and the one polkit rule
   (`50-hnx-agent-runs.rules`) that lets the controller's user start and stop those profiles'
   run units and nothing else. It asks first (`--check`) and writes only on a difference. A job
   unit's agent gets no template, no grants file, no user and no name in that rule.
6. **Checks, then writes** `controller.yaml` and the unit, as always. Under this kind the unit
   may write under the agent output root and does not set `RestrictSUIDSGID=` (the controller
   makes each run's output directory setgid, so what the run writes stays in the profile's
   group).

| Setting | Meaning |
|---|---|
| `orchestration_runner_kind` | `exec` (default) or `profile` |
| `orchestration_agent_profiles` | `[{key, gateway_key}]`: the agent runner's profiles and each one's own gateway key reference |
| `orchestration_agent_body` | the runner body's command: an absolute program and its arguments (the runtime's interpreter and the body's path in its tree) |
| `orchestration_agent_exit_classes` | a body's exit status to `backend-fault`, `concurrency-limited` or `turn-failed` (the provider's manifest names them) |
| `orchestration_agent_memory_max`, `_tasks_max`, `_cpu_quota` | each run unit's bounds (4G, 512, 200%) |
| `orchestration_agent_resolver_addresses` | addresses a run unit may reach besides the gateway's and its granted servers' (the site's resolvers) |
| `orchestration_agent_gateway_container_addresses` | the gateway container's own address(es) on this host, from the gateway module's `gateway_container_address`: docker rewrites a connection to the published port to the container's address before the unit's `IPAddressAllow=` sees it, so a run reaches the gateway only if that fixed address is allowed (one plain address each, nothing wider) |
| `orchestration_agent_output_root`, `_config_root`, `_credstore` | where the output roots, the grants files and the sealed keys are |

Limits, stated: the host needs systemd 257 or later (`controller check` refuses an older one);
the gateway's host name must resolve on the host at the render (`IPAddressAllow=` is rendered
from addresses, and an unresolved name fails closed); the unit template, grants file and sealed
key of a profile that is no longer listed are left on the host (the polkit rule no longer names
it, so the controller cannot start it; its user goes only with `agent_users_prune`); the gateway's
telemetry reader key (`gateway_usage_key_file`) is set only with `orchestration_gateway_usage_key_ref`; without it a session's own usage claims are
not corroborated against the gateway's records; and the exec runner's sessions (the dispatcher)
still run as the controller's user, which is in every agent group, which is why the exec
runner's command must be the dispatcher under this kind.

## Sizing a job: min_context and exclusive

A profile sizes its job with `backend_affinity`: `min_context` (a backend is eligible only when
its declared `max_context` is at least that; a backend that declares none fails it) and
`exclusive: true` (the run has its backend alone: it drains the backend and leases it once its load
reads 0). A backend's `max_context` must equal its gateway role's `max_context_tokens` (`hnx gen
gateway render --check` holds it); the window is raised on the role and the engine, never declared
larger than the engine serves.

`controller check` (run before every restart, and as the unit's `ExecStartPre`) refuses a profile
whose `backend_affinity` no configured local backend meets when the job has no cloud leg
(`local_only`, or no `backends.cloud`): such a job fails with no local capacity at every attempt, so
it would never run. That is a deploy-time refusal, not a job that silently never runs.

What this means for a module job (a pipeline whose own requests are sized per call, such as the
CTI rollups): set `min_context` to what the job's **largest local request** needs and that a
backend serves today, `exclusive` for a job that needs the pool to itself, and keep the decision
about a request that no local window can hold **inside the job**: it measures each request, runs it
locally when it fits, and sends only a real overflow to its own fallback, counting each one in its
log (which the dispatcher returns as the answer) for a watch to alert on. The controller's cloud leg
is not that fallback: with a module job unit the controller runs the unit, not the model calls.
A profile that asks for more than any backend serves (a 262144 window on a 131072 role, say) is
refused by the check until the role's window is raised.

## Profiles are data

The module ships no agent. `orchestration_profiles_src` is a directory on the control host holding
the site's profile files (`agent_key`, `toolsets`, `local_only`, `max_attempts`, prompt context,
`grants`, ...), copied as they are; a `*.yaml` the site no longer has is removed from the host (a
file only, directly in the profiles directory). An empty directory is refused, not served. Grants
need `orchestration_grants_catalog_src` (the render of `hnx mcp catalog render --client
orchestrator`); without it no profile may declare grants. `controller check` judges the whole set
before anything restarts.

## Callers, tokens and scopes

Four callers are fixed (their scopes are the controller's), more can be added with
`orchestration_extra_callers`. Each token is a secret of 32 to 256 characters of `A-Za-z0-9._~+/=-`
(no space: the broker's handler refuses one), distinct from every other caller's; only its sha256
reaches the host. Generate each with `openssl rand -base64 36 | tr '+/' '-_' | tr -d '\n='` and
store it in OpenBao at `secret/orchestration/<name>` (field `value`):

| Secret | Caller | Scope | Who holds it |
|---|---|---|---|
| `secret:orchestration/admin-token` | `operator` | admin | the operator's tooling and this role's health hook and profile reload |
| `secret:orchestration/jobs-token` | `broker` | jobs | the broker's `agent.job.submit` handler (`ORCHESTRATOR_JOBS_TOKEN`) |
| `secret:orchestration/status-token` | `status-hub` | read | the status hub's queue-summary poll |
| `secret:orchestration/metrics-token` | `metrics` | metrics | the metrics scraper (the row's `metrics.auth`) |
| `secret:orchestration/events-token` | | | only with `orchestration_events_forwarder_url` |
| `secret:orchestration/gateway-key` | | | only with `orchestration_gateway_id` |

A missing or malformed one fails `readiness` (and `main`) naming the form, before any file is
written. The API is bearer-authenticated; there is no unauthenticated mode here.

The broker's token is marked `names_actors`, so each job it submits records the actor it is for
(ADR-0045 decision 9), and `orchestration_broker_resubmit_actors` (default the retry pack's,
`profile:workflow-agents`) may resubmit any of its runs. The role asks the pinned binary which of
these keys it reads and writes only those, so an older pin gets a file without them.
All actors behind the broker's token share its per-caller limits (a known limit).

A caller that only needs to stop the fleet gets `scopes: [stop]` in `orchestration_extra_callers`;
starting it again takes `admin`.

## Model calls: the gateway only

The controller sends nothing to a backend. With `orchestration_gateway_id` set (the gateway's id in
the registry), each backend's home gets a `config.yaml` whose `model.base_url` is the gateway's
registry URL and `model.default` the backend's **role alias** (`role:` in `orchestration_backends`,
required then, forbidden without). The role refuses a gateway that resolves to an IP address or to
plain http (without `orchestration_allow_plain_http`), and refuses any rendered value that names a
private IPv4 literal, WSL or `/mnt/<drive>/`: nothing here may depend on an operator's workstation.
A backend's `endpoint`, `health_url` and `load_probe_urls` stay on the engine (probes only, as the
docs say).

## Telemetry

* **Metrics**: `GET /metrics` (series `hnx_orchestrator_*`) needs the `metrics` scope; the registry
  row's `metrics.auth` names `secret:orchestration/metrics-token`, so the metrics module's generated
  scrape job sends it. `hnx_orchestrator_agent_jobs_failed_total{agent}` counts the runs that ended
  failed per agent: the metrics module's `AgentJobFailed` reads it, because a dispatched job unit is
  reset once its result is read and so never shows as a failed unit.
  `hnx_orchestrator_agent_last_job_failed{agent}` (1 or 0) and
  `hnx_orchestrator_agent_last_job_finished_timestamp_seconds{agent}` say how each agent's latest
  finished job ended and when, so a failure a later job answered (a retry that succeeded) is told
  from one nothing did: a site's invariant reads the pair (a latest job that stays failed for 30
  minutes). Both start empty at a controller start, as the counters do.
  `hnx_orchestrator_agent_tool_runs{agent,server,tool}` counts the agent's finished runs of the last
  72 hours that called the tool at least once, `..._runs_with_error` those of them in which a call of it
  ended other than `ok`, `..._runs_without_success` those in which none ended `ok` (runs, not calls; 0
  is written). A call that the server refused and the agent corrected is an error, not a run without
  success. Shadow runs count, as they do in `agent_last_job_failed`; memory passes do not. A tool that
  gave nothing in every one of at least 3 runs:
  `hnx_orchestrator_agent_tool_runs_without_success == hnx_orchestrator_agent_tool_runs and hnx_orchestrator_agent_tool_runs >= 3`.
  All three are read from the store, so a restart keeps them: at most every 5 minutes, among the
  newest 5,000 jobs. At most 2,000 label sets, most errors first
  (`hnx_orchestrator_agent_tool_runs_left_out` counts the rest). A failed read leaves all of these out and
  sets `hnx_orchestrator_agent_tool_runs_read_ok` to 0.
  `hnx_orchestrator_agent_prompt_tokens_max{agent}`, read with them, is the largest prompt of one model
  call (cached input included) in those runs: compare it with the model's context window to see an agent
  outgrow it before a run fails as `ContextExceeded`. Runs with a call of unknown size are left out.
  `hnx_orchestrator_agent_runs_checked{agent}` and `..._runs_rejected`, read with them, count those runs that
  the agent's acceptance contract decided and rejected. A contract in shadow mode only records: its
  rejected run ends `done`, also one skipped because the job was still running, so an invariant has to
  read these two.
* **Events**: with `orchestration_events_forwarder_url` the controller emits
  `homelabnext.agent.job.finished` and `agent.job.failed` (and `agent.job.accepted` / `.rejected` for a run with an acceptance contract) through its durable outbox, source
  `svc:<instance>` ([orchestration telemetry](../../docs/orchestration-telemetry.md)). The bearer
  token comes from `secret:orchestration/events-token` through a root-only file loaded as a systemd
  credential (never an environment variable, so it is not in the controller's `/proc/<pid>/environ`) and is
  never given to a session. Empty: events are off.
* **Status**: the status hub polls `GET /admin/queue-summary` with the read token (a status source
  the site adds to its copy of the row). That token also lists every caller's job summaries. A page that
  needs only the counts gets its own caller in `orchestration_extra_callers` with `scopes: [status]`.

## Health, readiness

`health`: unit active; `/healthz`; no token refused; a jobs token refused on an admin route and on
`/metrics`; admin, status and metrics tokens each work; the token file on the host holds the
current digests (a rotation applied); and, while the runner is the smoke session
(`orchestration_health_job: auto`), a job submitted with the broker's token runs to `done` with the
session's answer. That round trip leaves one finished job row (a deviation from "health does not
mutate", stated in the hook). A real agent's command is never started by a health check.
`readiness`: systemd and `setpriv` on the host, the pinned binary and the profiles on the control
host, every credential in its form, the gateway in the registry.

## Backup, export, restore

The store is one SQLite file. `backup` and `export` write `export/{controller.db, jobs.jsonl,
listing.jsonl}` as the service user: a consistent online copy of the database, **every row as
jsonl** (the slot's neutral format: one `{"table", "row"}` per line), and a sha256 listing with row
counts; `backup` names only the data root in `backup-manifest.json`: the configuration directory holds the events token (`events.token`) and each runner home's `config.yaml` carries the gateway key, and it is re-rendered from the role's variables and the secret store by `install.yml`, so it is deliberately not in the file backup. A VM-level backup of the guest does carry them: protect that backup store accordingly. A
database that is not a controller store, or fails `integrity_check`, is an error, never an empty
export. One finding passes, here and in `restore`, and the run says so in one line: rows missing from
an index on an expression, when a throwaway copy checks `ok` with that index built anew. The host's
SQLite may compute the expression differently from the controller's (`julianday` of a time ending in
00.99975 s: 01.000 s in 3.46.1, 00.999 s from 3.49.0 on); the check never changes the store. A wrong
entry in such an index reads the same while the number of entries is right: the table is whole then, and
`REINDEX` by the controller's own SQLite version repairs the index. `restore` (`orchestration_restore_source`) checks the export without writing (owner, modes,
a closed file set, single-link regular files, sizes, sha256, row counts, integrity, the job count),
stops the unit, installs only the database (staged, hashed as staged and integrity-checked;
the replaced store, with its `-wal` and `-shm`, is moved aside whole as
`controller.db.<YYYYMMDD>.before-restore` (a restore refuses when one exists, so it never overwrites
a kept store; delete it yourself when you no longer need it), then the copy is renamed into place, 0600), and starts the unit again whatever happened. On start the controller
reconciles: a job that was `running` becomes `failed` (never run a second time), `admitted` becomes
`queued`. The export holds task text and answers: it is owner-only, like the database.

`orchestration_db_dump: true` copies `controller.db` every night (`orchestration_db_dump_calendar`, 08:10 UTC) with SQLite's online
backup while the module runs: `integrity_check` on the copy, one previous copy, mode 0600, lowest CPU and
I/O priority, into `<export>/db/`, with its own last-run record. Off by default.

## Run tokens and the budget backstop

Both off by default ([what they do](../../docs/orchestration-controller.md)); a site that sets neither gets the same files as before.

| Setting | Meaning |
|---|---|
| `orchestration_run_token_keys` | `[{kid, secret}]`, one or two (rotation); the first signs. The kids and keys are the gateway's `run_tokens`. Kind `profile` only |
| `orchestration_broker_run_token_keys` | the same for the broker: the kids and keys of its manifest's `run_token_keys`; never a gateway key |
| `orchestration_run_usage_gateway_url` | the gateway the backstop reads spend from (https, by name) |
| `orchestration_run_usage_key_ref` | `secret:` reference of that gateway's telemetry reader key |
| `orchestration_recall_broker_socket` | the broker's socket, to do the controller's part of an incident recall; empty (default) is off. The broker's manifest lists the service user's uid with `recall.status` alone, the grant saying `recall_sees_all: true`. Update every consumer of `orchestration_export` 1.3 first |
| `orchestration_recall_broker_group`, `orchestration_recall_tick_seconds` | the socket's clients' group (`hnx-broker-clients`) and how often it is read (10) |

The keys are root's files the unit takes as systemd credentials; `controller check` reads them when the unit starts, not during the
play. A session of the exec runner runs as the controller's user and could read them, as it could the events token; an agent
profile's session runs as its own user. A run gets a token only when its profile file has `budgets` and `gateway_key_alias`; the
profile files are the site's (nothing renders them from the compiled agent profiles).

A site that lists `budgets` or `gateway_key_alias` in a profile's extension keys (`profile_extensions`) has to rename them: the
controller reads them itself now.

**Upgrade and rollback.** The release adds three columns to the store, so its first run needs `orchestration_migrate=true`
("Upgrade"). Rolling back: the previous release runs on the migrated database, but first empty the three settings above and take
`budgets` and `gateway_key_alias` out of the profile files, or it refuses to start.

## Upgrade

Build the new binary, then `playbooks/upgrade.yml -e orchestration_binary=<new> -e
orchestration_target_binary_sha256=<sha>`: the hook validates and records the bump, the store is
exported, then the role converges on the new pin (the old release is kept, `orchestration_keep_releases`).

**A schema change is asked about, never discovered by a restart.** Every run of the role, upgrade
playbook or not, asks the incoming binary (`controller db-status`, read-only, as the service user,
while the old controller runs) whether it can open the existing database, before it switches the
`current` link:

* nothing to migrate: the run is as it always was, and a converged run reports `changed=0`;
* a migration is pending and `orchestration_migrate` is false (the default): the run fails before
  the link moves and before any restart; the old controller keeps running. The message names the
  pending change. Run again with `-e orchestration_migrate=true`, which works whether or not the
  pin already names the new binary (a normal run, not only `upgrade.yml`; `upgrade.yml` itself accepts a
  target equal to the pin only with `orchestration_migrate=true` and a migration really pending, asked of the
  binary already on the host);
* a migration is pending and `orchestration_migrate` is true: the configuration directory is copied
  (owner-only, `<install dir>/pre-migration-config`), rendered and checked with the incoming binary,
  the unit is stopped, the store is migrated behind a new `export/migrate-<time>.bak` and asked about
  again. Only then does `current` move; the dispatcher, the agent units and the controller's unit are
  written and the unit is started. A failure before the database is migrated puts the configuration
  back, leaves the link and the unit as they were and starts the old controller; a failure after it
  keeps the new release and starts that (going back: below). Either way the run
  fails, naming both the reason and what was found: the release `current` names, and whether the
  controller answers `/healthz`. A run that is interrupted leaves the copy, and the next run uses it;
* `current` already names the incoming release while its migration is pending (a run that did not
  finish): the run says so, and a failed migration cannot be rolled back to another release;
* the controller cannot tell (`db-status` exits with anything but 0 or 3, or cannot be run): the run
  fails, and is never taken for "current";
* a binary from before `db-status` answers `unknown command`: refused too, unless
  `orchestration_accept_no_db_status` is true (default false). Then it is deployed without anyone
  asking whether it can open the database. No other failure is accepted by it;
* `--check`: a pending migration is reported and nothing changes. A binary not yet on the host
  cannot be asked; the run says so and the real run asks.

Releases past `orchestration_keep_releases` are removed only at the end of a run that brought the
controller up, and never the one `current` named when the run started.

Roll back by pointing the pin at the previous release's sha256. A migration that only added columns
needs no restore: the store has no schema version number, and the older binary ignores columns it does
not know. The run finds out by asking it (`controller db-status`): "current" means it opens the store
as it is; if it cannot open it, restore the backup from before the migration. A release from before
`db-status` cannot be asked and also needs `-e orchestration_accept_no_db_status=true`.

## Known limits (stated, not hidden)

* **The API is plain http and binds loopback.** `orchestration_bind` defaults to loopback and
  `validate` refuses a plain LAN address (`hnx_edge_bind_problem`; an overlay address of this guest
  may be listed in `orchestration_edge_link_addresses`): the caddy edge, which serves the TLS, forwards
  to it, and callers (the broker's `ORCHESTRATOR_JOBS_URL`, the metrics scraper, the status hub) use
  `https://<public hostname>` of the site's own row (a `public_hostname` and `grants.public_routes`). The controller has no TLS of its own.
* **Sessions run as the controller's own user** (the exec runner; a module job unit run through
  the dispatcher is the exception: it runs as its module's user, under PID 1): they can read `controller.db`,
  other runs' directories and the runner homes (the gateway key). That is the controller's documented
  trust boundary until the agent runtime's unit launcher exists; run only agents whose output you
  would let read this host's controller state. What the unit does and does not give: the
  controller sets itself not dumpable (`PR_SET_DUMPABLE 0`), so a session cannot read its
  `/proc/<pid>/environ`, memory or descriptors, and it holds no secret in its environment (the
  events token is a systemd credential file; caller tokens are only digests); the empty environment
  allowlist keeps secrets out of a session's own environment. **It does not stop a session from
  reading files its user can read**: `controller.db`, other runs' directories, the runner homes (the
  gateway key) and the credential file under `/run/credentials/<unit>/`. `ProtectProc=invisible` is
  not a boundary between them (it hides other users' processes, and sessions share the controller's
  uid), so it is no longer claimed. A real boundary needs the sessions under another uid: the agent
  runner's unit launcher, which `orchestration_runner_kind: profile` gives the listed agent profiles
  ("Agent profiles" above); the exec runner's sessions are as described here.
* **jsonl is export only.** The neutral copy leaves; the way back is the database copy. Importing
  jsonl into a controller is not built.
* `deadline` is not claimed: the job API takes no per-run deadline (the runner's job timeout is one
  value for every job).
* A session that makes the cloud re-run is not wired: the cloud backend is not configurable here
  (`local_only` profiles; cloud is a decision about the gateway's roles and TLP ceilings).

## Using it in a site (what the overlay adds)

The overlay carries every real value ([selection](../../docs/modules/selection.md),
[registry rows](../../docs/modules/registry-rows.md), [apply path](../../docs/modules/apply.md)):

1. **The binary**, built once on the control host: `make orchestration-binary` (static, trimmed,
   no VCS stamp or build id; prints the sha256). The overlay pins the path and the sha256
   (`orchestration_binary`, `orchestration_binary_sha256`); the role refuses any other bytes.
2. **A guest file** (`lab/guests/<name>.yml`): a VM, baseline `base`, resources covering the
   footprint (2 vCPU, 2 GiB, 20 GiB), `firewall_rules` admitting the broker, the status hub and the
   metrics scraper on tcp 8088 and SSH from the deploy host, and a `backup:` policy.
3. **The selection** (`lab/modules.yml`): `hosts.<name>: {guest: guest:<name>}` and
   `slots.orchestration: [{provider: orchestration, instance: <instance>, placement: {server: <name>}}]`.
4. **The registry row** (`lab/services.yml`): the module's `orchestration` row renamed to the
   instance, `host` the guest's name, plus the lab's own `standing`, `backup_job`, `scope`, and the
   status source (the read caller's secret) if the status hub polls `/admin/queue-summary`.
5. **The secrets**, by name: `orchestration/admin-token`, `jobs-token`, `status-token`,
   `metrics-token`; `orchestration/events-token` only with an events forwarder and
   `orchestration/gateway-key` only with a gateway. Only their sha256 digests reach the host.
6. **Grants**: `jobs-token` to the broker, `status-token` to the status hub, `metrics-token` to the
   metrics scraper (the credentials above marked `holder: granted`).
7. **The role's variables** (`group_vars/mod_orchestration_server.yml`): `orchestration_logical_id`,
   `orchestration_binary`, `orchestration_binary_sha256`, `orchestration_profiles_src`, and as
   wanted `orchestration_backends`, `orchestration_gateway_id`, `orchestration_events_forwarder_url`,
   `orchestration_grants_catalog_src`. No private address, WSL path or `/mnt` path is accepted.
8. **Apply**: `docker_engine` is not needed; the rendered `modules.yml` twice (the second
   `changed=0`), then `checks/orchestration.yml`, then the smoke session through the broker once the
   TLS front below exists.

## Conformance

`conformance/target.yml` binds the shared adapter; CI runs the whole suite strict, with process
fault injection, against this module's binary (`make orchestration-conformance`,
`tools/orchestration_conformance.py`). The adapter sends the token in `HNX_ORCHESTRATION_TOKEN`
(scopes `jobs` and `admin`), which that harness makes for its run. A run needs the conformance
session as the controller's runner, so it cannot be pointed at a deployed instance, whose runner is
the site's. `hnx modules check` holds the target to the slot's adapter.

## The TLS front for the broker (decided: the caddy edge)

The broker's `agent.job.submit` handler requires an **https** `ORCHESTRATOR_JOBS_URL`; the
controller serves plain http on 8088 (loopback) and has no TLS of its own. The decision (2026-11-28) is
the first option below; the second is the alternative that was not taken:

* **The platform's caddy edge on an internal name** (`modules/caddy`): a route
  `orchestration.<lab domain>` to `<guest>:8088`, certificate from the lab's internal CA, the
  row's `tls` changed to `internal` and `edge_tls.ca` naming the CA, with the broker host trusting
  that CA. One certificate story for the whole lab, the CA's renewal is already automated, and the
  firewall can then admit only the edge on 8088.
* **A local proxy on the guest** (a TLS terminator on 443 in front of the loopback port 8088): the
  controller could then bind loopback only, but this adds a second certificate lifecycle and a
  second unit to this module.

**Recommendation: the caddy edge on an internal name.** The lab already operates it and its CA, a
local proxy would duplicate both for one service, and the edge also lets the guest firewall shrink
to the edge alone. The cost is that orchestration depends on the edge being up for submissions,
which is acceptable (a failed submit is retried by the broker; running jobs are unaffected). The
change is a registry/overlay change plus a Caddy route, not a change to this role.
