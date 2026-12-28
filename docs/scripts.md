---
summary: 'Scripts: what counts as one, the hnx-script header, trigger discovery, the catalog checks, running a check by id and positive controls.'
summary_of: outline:sha256:53a7bbecfd256fbd
---
# Scripts: header, catalog and the checks that keep it true

Every script in the tree carries a small machine-readable header. The headers generate the
[script catalog](scripts/catalog.md) ([JSON](scripts/catalog.json)), and three checks keep the
catalog honest (checklist section M):

| Row | Command | Fails when |
|---|---|---|
| M-01 | `hnx scripts catalog --check` | a script has no header or an invalid one, two scripts share an id, or the committed catalog differs from what the headers produce now |
| M-02 | `hnx scripts reality` | something runs a file that has no header, a scheduled exec resolves to no catalogued script, an active script has no caller, or a header's `trigger` list differs from the callers found in the tree |
| M-04 | `hnx scripts runner-lint` | a `kind: check` script is not run by the invariants criteria its header names, a criterion runs a script that is not marked as a check, a timer runs a check directly, a scheduled criterion has no positive control, or a fixture control cannot be given to its check |

All three run in `make check` (`make scripts-check`), in CI (`schemas` job) and as the criteria
M-01, M-02 and M-04 of the [invariants register](../examples/registers/invariants.yml). Exit codes:
0 ok, 1 findings, 2 usage error or an unreadable allowlist. `hnx scripts list [--json]` prints the
entries; `hnx scripts catalog` rewrites the two catalog files (commit them with the header change).

## What counts as a script

A script is a file that is executed as a program rather than imported:

* every `*.py`, `*.sh` and `*.bash` file, every `*.py.j2` and `*.sh.j2` template (a script a role
  or profile installs on a host), and every file that starts with `#!`;
* **except** these classes, which are not scripts:

  | Path | Why |
  |---|---|
  | `homelabnext/` | package modules: run through `hnx` or `python -m`, never as files; the CLI's `COMMANDS` table is their catalog |
  | `tests/`, `tools/tests/` | test code: pytest imports it |
  | `conformance/` | suites, protocols and fakes the suites import |
  | `ansible/plugins/` | Ansible loads plugins; nothing executes them |
  | `examples/codemode/*/prelude.py` | a profile's generated Code Mode runtime prelude (`hnx codemode gen`): source the runner rebuilds and its executor runs inside a program's sandbox, never a file run |
  | `conftest.py`, `setup.py` | pytest configuration and the build backend's hook |

* **plus** any file in those classes that something runs as a program. A fake under
  `conformance/fakes/` that a compose service starts is a script there: it carries a header, and
  `hnx scripts reality` reports a run file that has none.

The tree is `git ls-files` in a checkout (a directory walk elsewhere), so scratch files are not
scripts until they are tracked.

A document is never a script, whatever its first line says: `.md`, `.rst`, `.txt`, `.yml`,
`.yaml`, `.json`, `.toml`, `.csv` and `.html` files are not read for a header. Two scripts with one
id are a catalog problem, and `hnx scripts run` runs neither.

## The header

A YAML block in comments, introduced by the exact line `# hnx-script:` within the first 40 lines
(after the shebang, the SPDX line and any usage comment). Every following line that starts with
`#` and at least two spaces belongs to it; the first line that does not ends it. The schema is
[`schemas/platform/script_header.schema.json`](../schemas/platform/script_header.schema.json).

```text
#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: hermetic-lint
#   kind: check
#   purpose: Fail when test code reads the wall clock or unseeded randomness directly.
#   owner: maintainers
#   trigger: [ci:ci/lint, make:hermetic-lint]
#   invariant: [Q-11]
#   inputs: every .py under tests/ and tools/tests/ (or the files named)
#   outputs: one line per finding
#   exit:
#     "0": clean
#     "1": findings
"""Gate: test code reads neither the wall clock nor unseeded randomness directly."""
```

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | unique slug, the catalog key |
| `kind` | yes | `check` decides whether a standing property of the repository or the platform holds (exit 0 = it holds); `tool` is run by a person, a make target, CI or another script for one run's purpose; `job` is a one-shot task an orchestrator starts; `service` is a long-running process |
| `status` | no | `active` (default) must have a caller; `deprecated` may have none |
| `purpose` | yes | one sentence |
| `owner` | yes | a team or area slug, never a person |
| `trigger` | yes | every caller, in the grammar below, exactly as `hnx scripts reality` finds them; `manual` for a person. A script with many callers writes the list one entry per line (`#     - timer:x/y`, a YAML block list, sorted), so two changes that add a caller touch different lines and merge cleanly |
| `inputs`, `outputs` | yes | a sentence or a list |
| `exit` | yes | exit-code contract, code to meaning; `0` always documented. A check also documents a failing code in 1..99, because the invariants runner reads 1..99 as fail and 100 or more as could-not-measure |
| `invariant` | checks only | the criteria ids that run it: a central `X-NN` or a module's `<module>/<slug>` |
| `fixture_arg` | no, checks only | the option through which the check takes a fixture instead of the live source, for example `--input` |
| `input_args` | no, checks only | its other options that make it judge chosen data or rules instead of the live ones; see "Recorded inputs" below |
| `data` | no, checks only | files of its module the check reads beside itself, as module-relative paths; `hnx invariants units` installs them with it on a host |
| `source_tree` | no, checks only | `true`: the check reads the source tree at large, so a host's unit records a criterion that runs it as `skip`, "not run on hosts". One exception: for `core-recovery/end-of-life`, `hnx invariants units` reads what it needs from the tree and installs that beside it |
| `installs_to` | no | the absolute path a role installs it at, so a unit's `ExecStart` resolves to it |

## Triggers: callers are discovered, never declared

`hnx scripts reality` finds every caller in the tree and compares the set with the header's
`trigger` list, both ways: a caller missing from the header and a trigger nothing backs are both
findings.

| Trigger | Found where |
|---|---|
| `make:T` | a recipe line of target `T` in the root `Makefile` names the script (simple variable assignments are expanded) |
| `ci:W/J` | a `run:` step of job `J` in `.github/workflows/W.yml`; a workflow with `on: schedule` is a timer |
| `pre-commit:H` | the `entry` of hook `H` in `.pre-commit-config.yaml` |
| `compose:S/V` | service `V` of the compose stack in directory `S` runs it (`command`/`entrypoint`, mapped back to the repository through the Dockerfile's `COPY` lines) |
| `script:I` | catalogued script `I` names it on a non-comment line |
| `code:P` | package module `P` loads it with `paths.checkout_tool("NAME")` |
| `fleet-unit:N` | entry `N` of a fleet_units spec (`fleet_unit_specs` globs) execs it: a timer |
| `timer:R/U` | role `R` ships `U.timer` and `U.service`, and the service's `ExecStart` runs it: a timer |
| `role:R`, `profile:P` | a task file of role `R` (any YAML file of profile `P`) names a script shipped inside it |

An `exec`/`ExecStart` resolves to a script through its `installs_to` path or by ending in the
script's repository path; `hnx` itself is the platform's entry point. A scheduled exec that
resolves to neither is a scheduled job nobody catalogued, and fails M-02 unless
`external_exec` names it with a reason.

Invariant criteria (the registers' and the modules') are found the same way: a criterion runs a script
when its `observable` names the script's path or starts with its `installs_to` path, or, for a plugin criterion, when a string in the registered check function's body
does (comments and docstrings do not count). M-04 compares that with the header's `invariant` list.

## Checks run in one place

A `kind: check` script runs through the invariants runner: a criterion's observable (or plugin)
runs it, and the platform schedules `hnx invariants run`, which pages once on a newly red
criterion (L-03). A timer, fleet unit or scheduled workflow that runs a check directly fails M-04:
such a check pages on its own terms, and the one page that says whether every invariant holds no
longer knows about it. CI and make targets may still run a check directly; they gate a change,
they do not watch the fleet.

**Declared exception: host scans that alert on a change.** M-04 is about checks of the repository
or the platform. A role may ship a `kind: job` scan of its own host on a role timer that alerts,
state-diffed, when the host's own set changes (what needs a restart, which package files fail
their digest, which maintenance steps of the lake fail): the alert names one host's state, which no invariant criterion reads, and the
health of the scan itself is the freshness of its state file (docs/compute-model.md, the
control's health column). Each such scan is listed here; `tests/scripts/test_host_scan_alerts_declared.py`
fails when a timer-run script whose `outputs` name an alert is missing from the list, or a listed
one no longer alerts:

<!-- host-scan-alerts -->
- `needrestart-check` (control `restart-required`)
- `needrestart-reboot-check` (control `restart-required`, the pending-reboot alert)
- `lynis-dpkg-verify` (control `host-assessment`, the package integrity sweep)
- `lake-maintenance` (module `trino`, the lake's snapshot expiry and orphan-file removal: one alert when the set of failing steps changes)
- `prometheus-alert-notify` (module `prometheus`, not a host scan: it relays the metrics service's own firing alerts, whose rules are the checks, to the notify service state-diffed; its health is the last-send record the role's `health` hook reads)
- `prometheus-incident-notify` (module `prometheus`, not a host scan: it folds the alerts of one failed host into one changing notification; while it has no good run, `prometheus-alert-notify` posts those alerts)
- `ntfy-deadman-watch` (module `ntfy`, not a host scan: the dead-man for things that cannot report their own death, so the check cannot be a criterion the metrics guest runs; one alert when a heartbeat topic goes silent and one when it returns, state-diffed; its health is the last-run record the role's `health` hook reads)
<!-- /host-scan-alerts -->

## Run a check by id

`hnx scripts run <component>/<script id> [args]` runs one catalogued check, without a shell, with
the words after the id as typed (a `--` included), and exits with its code, or with 128 plus the
signal number when a signal killed it. The component is the module of a script under `modules/<id>/`, the role under
`ansible/roles/<role>/`, the profile under `profiles/<name>/`, else the top directory
(`tools/leak-scan`). An unknown or ambiguous id, a script that is no check and a template are
refused by name with exit 100 (could not measure). `runner-lint` reports a register criterion whose
`scripts run` command would be refused.

## Recorded inputs

A criterion's observable may give a check neither its `fixture_arg` nor any of its `input_args`:
the live run would judge chosen data and read as a pass of the live system
(`hnx scripts runner-lint` and `hnx invariants controls` refuse it). The check is found by its path,
installed path or `scripts run` name, also inside a quoted command and after a `cd`.

Not seen: an option or a script name held in a shell variable, and a wrapper script that adds them.
Not refused, though they take a path or narrow the run, because a site or CI sets them for the real
thing: `end-of-life --site`, `leak_scan --denylist`, `--allow-skip` and `--groups`,
`product_name_lint --overlay`, `role_lint --inventory` and `--playbook`, `caddy_lint --caddy`,
`fix_has_test --range`, `go_test_policy`'s options that describe one CI run, `--base` and
`--ci-base` everywhere, and positional paths.

## Positive controls

A criterion with a `cadence` has a `positive_control` (ADR-0049 decision 7), so there is proof that
its check can fail. It is `{fixture: <path>}`, a bad input under the root, or
`{seeded: <procedure>}`, a lab procedure. `hnx invariants controls <register> [--root DIR]` runs
each fixture control: the criterion's observable is one `hnx scripts run` command (two other forms below), and the
script's `fixture_arg` and the fixture path are added after its own arguments, and an
observable that already gives a recorded input, or `--`, is refused. The check must exit 1 to 99.

Two other observables take a fixture. The `installs_to` path of a catalogued check (a role's
installed copy): the control runs the tree's script. And an `hnx` command listed in
`PLATFORM_FIXTURE_ARGS` of [`homelabnext/scripts/run.py`](../homelabnext/scripts/run.py), which is no
script and so has no header: `hnx lake source-census` and `hnx agent-ops check` take
`--control FILE`. A check given a recorded input says so on each verdict line, and writes no state.

An observable never gives such an option itself: a live run would judge the recorded input and
read as a pass. `runner-lint` refuses it, for the registers' criteria and the modules'. Two
scripts with one `installs_to` are a catalog problem.

| Exit | `hnx invariants controls` |
|---|---|
| 0 | every fixture control was caught |
| 1 | a check passed on its bad fixture |
| 100 | a control could not run (no script, option or fixture, `--` in the observable, a script that does not parse, a crash, a usage error, output that is not UTF-8, exit 100 or more, a timeout, any other error) |
| 2 | the register is not valid |

A limit: the header contract does not say where a check prints its findings, so an exit of 1 to 99
counts as caught also when the check only wrote to stderr (a missing program, say) and never read
the fixture. A check should exit 100 or more when it cannot measure.

Seeded controls are listed as not run, with their count. `runner-lint` reads the criteria of the
registers and of every module manifest.
[`tools/positive_control.allow.yml`](../tools/positive_control.allow.yml) lists the scheduled
criteria that have no control yet. It only shrinks.

## The reviewed allowlist

[`tools/scripts.allow.yml`](../tools/scripts.allow.yml) holds the settings (which invariants
registers and fleet_units specs to read) and three lists, each entry a script id (or an exec path)
with the reason:

* `uncalled`: an active script with no caller in the tree (an operator runs it by hand);
* `not_in_runner`: a check that no criterion runs;
* `external_exec`: a scheduled exec that is a product binary, not a script of this repository.

An entry that no longer matches anything is itself a finding, so the list cannot rot.
