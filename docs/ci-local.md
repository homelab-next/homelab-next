---
summary: 'tools/ci-local: run the CI jobs your diff selects (tests with time budgets, coverage, key-order, conformance) before a push; one-line verdict.'
summary_of: outline:sha256:8aa1fe863a654c1d
---
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ci-local: the CI jobs of your diff, run before you push

CI holds no surprises: `.github/workflows/ci.yml` is in the checkout, and the `lane` job picks what a
pull request runs by calling the **base commit's** `tools/test_selection.py` (and `tools/docs_lane.py`).
`tools/ci-local` makes the same two calls and runs what they select, so a red that CI would find
(a suite over its time budget, a coverage part, the key-order rerun, the conformance suite) is found
before the push.

```bash
tools/ci-venv                    # once per checkout: .venv-ci (git-ignored), editable install of THIS checkout
tools/ci-local --fast            # before a push: see "Fast mode" below
tools/ci-local                    # base: merge base with origin/main (fetch first)
tools/ci-local --base origin/main --keep-going
tools/ci-local --dry-run          # the selection and the plan, nothing run
PY=/path/to/python tools/ci-local   # another interpreter, held to the same check
```

| job | what it runs | as CI runs it |
|---|---|---|
| `precheck` | `make precheck` against the base | the `precheck` job |
| `leak-scan-commits` | the commit step of CI's `leak-scan` job: the commit messages (`git log --format=%B BASE..HEAD \| tools/leak_scan.py --stdin`), `--check-authors` and `--history` of the range (precheck does not run these; a message holding an address-shaped token such as a systemd unit written with an at sign fails it) | `leak-scan` |
| `test` | the selected suite, `-n auto --dist loadfile`, `HNX_TEST_IGNORE` and `HNX_REQUIRE_*` as CI sets them, inside `sudo -n unshare --net` as an unprivileged user; the per-suite time budgets of `tests/suite_policy.py` warn when exceeded and fail the run above twice the budget (`--suite-times` names the tightest ones). Docs-only diffs run the tests that read documentation | the `test` shards together, `test-ok` |
| `coverage` | `tools/coverage_floor.py --part I/N` for each part the selection touches (the floor and the suite budgets at the coverage run's 2x scale) | `coverage (I/N)` |
| `keyorder` | `make test-role-keyorder` when the selection reruns any role test | `test-role-keyorder` |
| `orchestration-conformance` | the controller built, `make controller-check`, and the strict suite on the exec, profile-agent, profile-exec and agent kinds | `orchestration-conformance` |

**The interpreter.** `tools/ci-local` and the hook never use whatever `python` is on the PATH (a hook's shell has no
venv on it, and a shared venv is often an editable install of *another* checkout, so tests would run the wrong
code). They use `.venv-ci` of this checkout, or `PY`, and refuse an interpreter unless it has the ruff that
`constraints/ci-tools.in` pins (CI's), `pytest-xdist` and a `homelabnext` imported from this checkout. When it is not so they stop with
`pre-push: no CI venv for this checkout; run tools/ci-venv (<why>)`. `tools/ci-venv` makes or repairs it
(`uv venv -p 3.13`, `uv pip install -e ".[dev,test,lake,mcp,ansible]" "ruff==<that version>"`) and puts its `bin` first on the
PATH of every job, so `make` finds `python`.

**Fast mode** (`--fast`): what to run before a push. It keeps `precheck`, `leak-scan-commits`, `test` and
`coverage`, and a change to shared code no longer selects everything. `test` runs every suite outside
`tests/roles` and `tests/modules` (the repo-wide guards: CI runs them whole on every change). In
`tests/modules` it runs the changed test files, the tests of the affected roles and modules, and the ones that
walk the trees or name no subject. `tests/roles` is most of the suite's time: there a file that runs a playbook
runs only when it changed, reads a changed helper, or names a changed role or module itself (CI also runs the
ones that merely refer to it, and the ones that walk the trees). A test file whose text names a changed file
(a Python file's stem, another unplaced file's whole name) is always kept. `coverage` runs only the parts whose tests or units the change touches. The key-order rerun and the
conformance suite are left to CI, so a fast `PASS` does not promise CI's. The verdict line says `(fast)`.

**`PASS-PARTIAL`.** A changed path that is no role, module, test or document (a plugin, `ansible.cfg`,
`pyproject.toml`, `tests/suite_policy.py`, `homelabnext/`, `tools/`) leaves test files out that may well
exercise it. A fast run that would otherwise pass then ends `PASS-PARTIAL` (exit 5, 0 with `--hook`): the
summary lists each such path, the verdict line says how many test files did not run, and the hook lets
the push go while showing that line and the paths. A `PASS-HOST`, `INCOMPLETE` or `FAIL` line says it too.
Run `tools/ci-local` without `--fast` to run them.

**Failures of the host.** When `test`, `coverage` or `keyorder` fails, what failed is run again at BASE on the
same host, in a worktree with its own venv (`uv`, under `~/.cache/hnx-ci-local/`, removed afterwards). A test
is `HOST` only when it fails at both with the same message **through the same traceback frames** (file,
function, source line) and the branch changes none of those files. It is `FAIL` when it passes at BASE or is
new, when its worker crashed, and when there is no traceback to compare (a collection error,
`pytest.fail(pytrace=False)`). Only process ids, temporary names, times, addresses and ports from 32768 up are
ignored in a message. Nothing is compared when BASE already holds HEAD. A suite over its time budget is `HOST`
only when it is over at BASE too and HEAD took at most 1.25 times as long; both times are printed. A run whose
only failures are `HOST` ends `PASS-HOST` (exit 4, 0 with `--hook`), lists them, and the hook lets the push go
(`HNX_CI_LOCAL_STRICT=1` refuses it). It is not a `PASS`: CI is still the judge. A run that was killed or also
failed as a whole (a temporary directory left behind), a failure naming no test (a coverage floor) or a BASE
that cannot be run stays `FAIL`. When a coverage part's tests fail for the host's reasons its floor is not
evaluated (and the part stops at its first failing group), so the verdict is `INCOMPLETE` with
`SKIPPED-coverage-floor` and the hook refuses the push. `precheck` is not compared.

The last line is the verdict, for a report to quote:

```
ci-local: PASS precheck test coverage keyorder orchestration-conformance 1604s
ci-local: FAIL precheck FAIL-test NOTRUN-coverage NOTRUN-keyorder NOTRUN-orchestration-conformance 212s
ci-local: INCOMPLETE precheck test SKIPPED-orchestration-conformance SKIPPED-go-tests 340s
```

* Every child starts in a session of its own with a mark of its own in its environment. When it ends, or the
  run is stopped (SIGTERM, SIGINT, SIGHUP unless it was ignored, as under `nohup`; an error), every process
  carrying that mark gets TERM, then KILL after 10 seconds, before the BASE checkout is removed. A detached
  process inherits the mark. A process without it is never signalled: what a test starts with a cleaned
  environment and does not end itself is left running. Without `/proc` (not Linux) only the direct child is ended.
* `FAIL` stops at the first failed job (`--keep-going` runs the rest) and prints the tail of its log; every log
  is under `build/ci-local/`.
* A job this host cannot run prints `SKIPPED-<job>` and the reason, and the verdict is `INCOMPLETE`, never
  `PASS`: no Go toolchain (conformance and the Go tests), no `sudo -n unshare` (the loopback-only namespace),
  a Python without CI's extras (`test,lake,mcp,ansible`), or no Linux `pidfd`. Run the missing jobs on a
  Linux seat with those, or say `INCOMPLETE` in the report.
* **Run it first, then push.** A complete run (`--fast` or not) writes `build/ci-local/stamp.json` (the tree hash of HEAD and the
  verdict). The pre-push hook (`tools/install-prepush-hook.sh`, per clone or worktree; re-run it to replace an old
  `make precheck` hook) runs nothing: it checks for a stamp of the same tree, under 12 hours old, that passed, and
  refuses the push otherwise (`pre-push: ... run tools/ci-local first`). Why: git opens its SSH connection before it
  runs the hook, and a hook of 9-14 minutes let the connection idle out (`git push` exit 141); the stamp also stops
  precheck running twice. On `INCOMPLETE` the stamp passes the hook only when every skip is about the host
  (`HNX_CI_LOCAL_STRICT=1` refuses it). A run with `--only` or `--skip` writes no stamp. Never `git push --no-verify`.
* The stamp lets an `INCOMPLETE` push through only when every skip is about the host
  (`SKIPPED-orchestration-conformance`, `SKIPPED-go-tests`, `SKIPPED-netns`). A skipped `precheck`, `test`, `keyorder` or
  `coverage`, or a dirty tree (`SKIPPED-clean-tree`: what ran is not the pushed commit), blocks it. It also refuses a
  push of any commit other than the checked-out one, and runs nothing for a pure deletion. A Go build that fails is
  a `FAIL`, not a skip.
* Not covered (CI's precheck job runs them, `make precheck` does not): the reverse-proxy gate that CI requires
  (`HNX_` variable named in ci.yml's precheck job: here it skips silently without the binary), the edge-module test with
  `HNX_EDGE_SERVER_REQUIRED=1`, `hnx --help`, `hnx registry validate`, `hnx custom check`. Every job has a time limit
  (the test job 3 h, the others 1 h); a timeout is a `FAIL`.
* `test`, `keyorder` and the conformance runs see the host as a runner would, so that a test cannot lean on what a lab
  seat happens to have: PATH has the CI venv, Go and the system directories only; `/etc/hnx*`, `/etc/homelabnext*`,
  `/var/lib/hnx*`, `/var/lib/homelabnext*`, `/opt/hnx*` and `/usr/local/lib/{hnx,homelabnext}*` are unreadable and
  `/usr/local/libexec` is empty (a mount namespace of the run's own; the host is not changed); where the host lacks
  `docker` or `podman`, a stand-in that fails takes its place. The run prints what it hid. `make precheck` runs no role
  test: run the ones you touched with `tools/ci-local --exec -- python -m pytest tests/roles/test_<name>.py`.
  Not hidden: your home directory, and other software the host has and a runner does not.
* A time budget is wall-clock. A host slower or busier than a CI runner can overrun a budget CI keeps, and a
  faster one can keep a budget CI overruns; the output names the tightest suites (`tightest budgets`) so a
  figure near 100 % is visible before CI sees it. `HNX_SUITE_BUDGET_SCALE` is passed through to the
  suite plugin.
* A full run (a change to shared code selects everything) takes as long as the whole suite on this host's CPUs;
  `--only precheck,test` or `--skip keyorder` shorten it and make the verdict `INCOMPLETE`.

CI's selection is a floor, not a promise: it reads the diff, and the merge queue runs everything.

## The pre-push routine

A documented routine, in this order (the review is a step you take, not a hook):

1. `tools/ci-venv` (once per checkout, or when `tools/ci-local` says there is no CI venv).
2. Review the diff with the pr-review-toolkit before the first push of a pull request: the skill
   `pr-review-toolkit:review-pr`, or its agents `code-reviewer`, `silent-failure-hunter` and
   `pr-test-analyzer` one at a time on a loaded host. Fix the real findings; a rejected one gets a reason in
   the pull request description.
3. `tools/ci-local --fast`, to the end (the hook only checks its stamp, so it cannot be skipped). Quote its last line in the
   report. Never `git push --no-verify`.
4. The privacy scan of exactly the pushed range, then push.
