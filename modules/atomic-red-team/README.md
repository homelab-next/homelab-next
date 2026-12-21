<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `atomic-red-team`: scheduled self-audit with a reviewed set of scenario tests

**Lab-internal audit and research module.** **External or third-party use requires explicit permission from the operator.**
It is a draft (`status: draft`, `0.1.0`), not a general-purpose or published tool, and the operator
decides where it lands.

A feature module ([module manifest](../../docs/modules.md)). It pins the upstream
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) scenario library (YAML tests mapped to
MITRE ATT&CK) to one commit and runs a short, reviewed list of read-only tests **on the guest it is
installed on, against that guest only**, from a weekly systemd timer. One JSON record per run is written
to a directory. It is not a slot provider, listens on nothing and has no public route.

| | |
|---|---|
| Kind | feature; no slot, no registry row, no secret |
| Host role | `assessor`: kind `vm`, **exposure `isolated`**, baseline `base`; 1 vCPU, 512 MB, 2 GB (fits the Phase B assessment guest with room to spare) |
| Role | `atomic_red_team` (role interface v1) |
| Egress | install and upgrade only, optional; a site mirror (`atomic_red_team_repo_url`) removes it; runs open none |

## What it does

- **Checkout.** A blobless, depth 1, sparse checkout of the one pinned commit
  (`atomic_red_team_upstream_commit`, a full hash; HEAD is checked against it) holding only the folders of
  the listed techniques, a few megabytes instead of hundreds. The library's own runner is not used: the
  small standard-library-plus-YAML runner in `files/hnx_art_run.py` is, because the guests are Linux and
  nothing else needs fetching.
- **Reviewed tests.** `atomic_red_team_techniques` lists each test as `{technique, test (guid), why}`.
  Defaults, all Linux, unelevated discovery (checked against the pinned commit):

  | Technique | Test (guid, first 8) | What it does |
  |---|---|---|
  | T1082 | `cccb070c` List OS Information | `uname`, release files |
  | T1016 | `c141bbdb` System Network Configuration Discovery | `netstat`, `arp`, `ifconfig` listings |
  | T1033 | `2a9b677d` System Owner/User Discovery | `users`, `w`, `who` |

- **What the runner refuses.** Any test not in the list; one that does not support Linux, uses another
  executor than sh or bash, needs elevation or calls `sudo`; and one whose prerequisite check fails (its
  install command is never run, it is recorded `prereq-missing`). A test's cleanup always runs. The unit
  runs as an unprivileged user with no network and writes only its runs directory.
- **Records.** `<data root>/runs/<stamp>.json` (per test: outcome, exit code, UTC start and end, output
  sha256 and size), `<stamp>.output.txt` and `last-run.json`. Health judges the last run's age and the
  pinned commit. An owner hold (`atomic_red_team_held_reason`) pauses the timer.
- **Lake emitter: stubbed.** The run records are meant to land in the lake's assessment-run table. The
  table's writer contract is not in this repository, so `atomic_red_team_emit_table` must stay empty and a
  TODO marks it; the record shape is the hand-off point.

## Adding a test

Review the test in the pinned commit, add `{technique, test, why}` and converge. Raising the pin
(`upgrade.yml`) never adds tests by itself.

## Lifecycle

`install.yml`, `upgrade.yml`, `remove.yml` (export first). Data kept on removal: the data root.
