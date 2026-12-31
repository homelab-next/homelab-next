# Contributing to HomelabNext

Thanks for helping. The project is contract-first: a change is welcome when a stranger can run its
tests on a laptop with no network and no private context.

## Ground rules

1. **Sign off every commit** (Developer Certificate of Origin): `git commit -s`. The sign-off
   certifies you may submit the work under Apache-2.0. Commit with your GitHub noreply address
   (Settings -> Emails); CI's leak-scan job rejects any other author or committer e-mail. (CI's
   `dco` job, which failed a pull request on a missing `Signed-off-by:`, was dropped on
   2026-11-25 for speed; the sign-off is still the rule, and the merging maintainer checks it.)
2. **Every schema change ships an example and a negative** (an input that must be rejected).
   Evolution is additive within a major version (ADR-0001). A schema whose ADR is still proposed
   may be a **draft** (`"x-draft": "<why, naming the ADR>"`): it has no frozen baseline and may
   change until the ADR is accepted, when removing `x-draft` and `tools/schema_check.py --freeze`
   freeze it. A frozen copy is written by `--freeze` and nothing else: with `--base` (as CI runs
   it), a file new under `schemas/_frozen/` must be byte-identical to the live schema at its own
   version. So run `--freeze` last in a change (after any description edit to the same schema),
   and a version that was never frozen is fixed forward (bump and freeze the next minor), never
   backfilled from history.
3. **Every library ships a fake**, and the fake passes the conformance test for its capability.
4. **No raw endpoints.** Addresses come from the registry; an unset endpoint raises, it never
   defaults (ADR-0002). `tools/no_raw_endpoints.py` gates this.
5. **No real identifiers, ever.** Use `example.internal`, `192.0.2.0/24`, `198.51.100.0/24`,
   `203.0.113.0/24`, `2001:db8::/32`, MACs `00:00:5e:00:53:xx`, account id `123456789012`, and role
   names such as `hv-01`. This covers code, tests, fixtures, docs, commit messages and branch names.
6. **Records are identified by uids; numbers are computed.** Every lesson, runbook and strategy
   record carries a `uid` (a UUIDv7: `hnx records uid` prints one) and lives in `<uid>.md`; links
   name uids, and no record stores a number (ADR-0019). The number it is shown with (`LL 3`,
   `PIR 2.1`) is computed from its type, parent and `order`, so nothing is allocated, renumbered
   or resolved at merge time and two pull requests never collide. A new lesson is a new file
   `examples/registers/lessons/<uid>.md` (format, lifecycle, reviews and the review process:
   [docs/registers.md](docs/registers.md)). CI checks that no record of the base branch vanished,
   that no uid repeats and that every record carries its uid (`make ids-check`). A record is never
   deleted: a solved lesson is retired (a pitfall, by the mechanism that replaced it) or
   incorporated (a practice, into a runbook). Invariant ids are the checklist's row ids; one that
   was wrong is tombstoned under the register's `retired:` block with a `reason:` (and
   `replaced_by:`), never deleted.
   Machine state is never edited inside a record: reviews, recurrences and verification runs are
   append-only event files in `<record>.events/` (`hnx registers events add`), and a status change
   is a `register-transition` intent in the records inbox that `hnx registers decide` applies
   (ADR-0014, [docs/registers.md](docs/registers.md#events-and-derived-state)). Scripts write
   scratch output only under `homelabnext.runs.run_dir(run_id)` or `build/`
   (`make run-output-lint`).
7. **A contract change needs an ADR** (copy `docs/adr/_template.md`; one file, five headings).
8. Python >= 3.11, standard library first. Every pull request and push runs the suite on 3.13,
   the Python every lab guest runs; 3.11 (the requires-python floor) runs nightly on `main`
   (`.github/workflows/nightly.yml`, job `test-floor`), so a defect only 3.11 shows is fixed after
   the fact. 3.12 and 3.14 are best-effort: a defect only they show is fixed when it is found (as
   3.14's `fromisoformat` and JSON depth were), with a test that pins the verdict on every version
   rather than a newer interpreter's. New dependencies go in an extra in
   `pyproject.toml`, must be permissively licensed (LGPL only as an unmodified dependency; a separately run tool
   such as ansible-core is the ADR-0011 decision 4 exception), and are justified in the PR. Each
   package `constraints/` pins and each image a compose stack runs has a reviewed licence entry
   in `tools/licences.yml` (`make licence-check`).
   CI installs every package from the hash-pinned `constraints/ci.txt`; regenerate it with
   `make constraints` (needs `uv`) in the same PR.
9. Tests do not use the network, wall-clock time or unseeded randomness. Anything needing a real
   server is marked `@pytest.mark.live` and never runs in default CI. Enforced: an unmarked test
   that connects beyond loopback or resolves a non-local name fails (`tests/network_guard.py`), CI
   runs the suite in a network namespace with only loopback (so a subprocess a test starts cannot
   reach out either), and
   `make hermetic-lint` rejects direct clock and unseeded-random calls in test code, and any
   clock read in `homelabnext/` that is not the default or fallback of an injectable clock/`now`.
   Every component ships tests (`make component-tests`), and the security-critical units (the
   broker, the scope guard, the agent's grant ceiling and the TLP ceilings among them; `UNITS` in
   `tools/coverage_floor.py` is the one list) keep >= 80% line coverage, each from its own tests
   (`make coverage`).
   Suites stay trustworthy (`tests/suite_policy.py`, see "Skips, quarantine and time budgets").
10. Every Python, shell, YAML, TOML, Go and Jinja template file starts with
    `# SPDX-License-Identifier: Apache-2.0` (in Go: `// SPDX-License-Identifier: Apache-2.0` on line 1;
    in a template: `{# SPDX-License-Identifier: Apache-2.0 -#}`, which renders nothing;
    `tools/check_spdx.py` lists the suffixes it checks).

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pre-commit install          # optional; a fast subset of CI's checks (plus whitespace fixers)
tools/install-prepush-hook.sh   # a push needs a tools/ci-local --fast verdict for the tree (in each clone or worktree)
make precheck               # every static gate, in parallel: what CI's first job runs (~2 min)
make check                  # precheck's gates plus the whole suite and the coverage floor
```

### Before you push: `make precheck`

**Run `make precheck` before every push** (agents included: CI runs it beside the test matrix, and a red
precheck fails the pull request whatever the matrix says). It runs every static gate in one parallel `make -k -j` run
(`tools/precheck.sh`, the Makefile's `precheck-run` target): ruff check and format, the schema
and generated-docs checks (`docs facts`, systems and capability pages, the scripts catalog and
`scripts reality`), the allowlist, product-name, copy-paste and `tools/experimental.yml` ratchets
against the base, the review tier and swap gate, register ids, `shared_helpers_lint`, the leak,
private-overlay and hygiene scans, `no_raw_endpoints`, `product_name_lint`, `role_lint`, SPDX,
the changelog check, the invariants register's fast criteria, gofmt, vet and staticcheck when `orchestrator/`
changed and Go is installed, the `static` pytest rules, and the direct tests of the changed modules and
roles from every test folder (`tools/precheck_modules.py`: the changed test files, and those whose name or
text names the module or role; it prints which ran, and that CI runs the rest; in CI it runs nothing). Where
`sudo -n unshare` is allowed they run as on CI's runner: no network, its PATH, and the folders that installed modules left on your
machine hidden; elsewhere it says that they see your machine. It
ends with `precheck: OK in Ns`, or `precheck: FAILED in Ns: <targets>` naming each failed target
(each target's output is grouped above). The base is the merge base with `origin/main` (fetch
first); `BASE=<rev>` overrides it, and with no `origin/main` the ratchets are skipped and it says
so. Outside CI a machine takes one run per 16 CPUs at a time (at least one; `PRECHECK_SLOTS=N` sets
another number, `0` does not wait), and the others wait and say so. A machine with less than 12 GB of
memory refuses (exit 3) unless you say `PRECHECK_SMALL_MACHINE=1`: when memory runs out the kernel ends other programs too. Where that is more than one, each
run takes its share of the CPUs, both as `make`'s job count and as `PYTEST_XDIST_AUTO_NUM_WORKERS`
(what `pytest -n auto` starts); `PRECHECK_JOBS` or a `PYTEST_XDIST_AUTO_NUM_WORKERS` of your own
wins. `tools/install-prepush-hook.sh` installs a git pre-push hook that asks for a `tools/ci-local --fast` verdict
(`make precheck`, the commit leak scan, the repo-wide suites and your change's tests; `PASS`, `PASS-PARTIAL`
when some test files were not run, or `PASS-HOST`
when what failed also fails at BASE on your host; see docs/ci-local.md) in the clone or worktree
it runs in (`git push --no-verify` skips it, and must not be used). The precheck also reads every line your commits added
(`leak_scan.py --history BASE..HEAD`, in the ratchets), so a private address committed and deleted
again fails the push, as it fails CI; a file your change deleted that a merge of `main` brought back without a conflict
fails it too (`tools/brought_back.py`; it happens to a branch stacked on a pull request that the queue squashed); and a new file git does not track yet fails the static run by
name (`tools/tests/test_no_untracked_files.py`), because the git-based gates cannot see it: `git add`
it first (`HNX_ALLOW_UNTRACKED=1` waives the rule for one run).

A **`static` test** is a pytest rule that only reads the repository and runs no product: a grep
or parse of the tree (no template reads a naive UTC `now()`, every role timer writes a last-run
record, the CI file keeps its shape, every pin has an upstream). Mark it `@pytest.mark.static`;
the files carrying the marker are the selection, run by `make static-tests` on every CPU, and the
test shards leave it out (`-m "... and not static and not perf"`). A test that asserts a
wall-clock bound (a linear-time parse, a scan that finishes in seconds) is `@pytest.mark.perf`:
it runs in the nightly workflow on a quiet runner, never on a pull request.

## The leak scan

`make leak-scan` runs `tools/leak_scan.py` over the files git tracks (plus untracked files that are
not ignored). It looks for generic shapes only: private, CGNAT and public IPv4 addresses (outside
the documentation ranges), IPv6 outside `2001:db8::/32`, MACs, non-documentation e-mail, private
TLDs, workstation paths, secret-variable names, keyed password/secret/token values, cloud keys, PEM
blocks, tokens and high-entropy strings. `python3 tools/leak_scan.py --list` prints them all. A file
it cannot read as text (binary, over 5 MB) fails the run unless `--allow-skip GLOB` names it.

A reviewed false positive is suppressed with an end-of-line marker `scrub-allow: <reason>` (a few
plain words). It waives only what precedes it on that line, never a secret-shaped hit and never a
deny-list term, and CI prints every suppression (pattern names and reason, not the line).

In CI the scanner also reads every line added by the commits of a pull request
(`--history BASE..HEAD`), so a value committed and deleted again is still caught, and checks that
every author and committer e-mail is a noreply address (`--check-authors`).
`make leak-scan-history RANGE=origin/main..HEAD` runs the history scan locally.

### Your own names: the run-time deny-list

The built-in patterns know nothing about any real lab. Your own identifiers (domain, host names,
user names, paths, project code names) go in a private deny-list file that is never committed:

```bash
mkdir -p ~/.config/homelabnext && chmod 700 ~/.config/homelabnext
cat > ~/.config/homelabnext/denylist.txt <<'TXT'
# one term per line, matched case-insensitively on word boundaries; `re:` starts a regex
mylab.example
nas-basement
re:hv-[0-9]{3}
TXT
export HNX_DENYLIST=~/.config/homelabnext/denylist.txt   # e.g. in your shell profile
make leak-scan                                           # the tree, with your terms
make leak-scan-history RANGE=origin/main..HEAD           # what you are about to push
```

The pre-commit hooks read the same variable. A hit prints only `term on deny-list line N`, never the
term itself, so CI logs and screenshots do not leak the list. Deny-list hits cannot be suppressed
with `scrub-allow`. An empty or missing file is an error (exit 2), not a silent pass.

## Hygiene lints

Part of `make check` and CI; each reviewed exception lives in one allowlist file with a reason,
and an entry that no longer excuses anything fails the lint.

- `tools/shared_helpers_lint.py` (M-03): no private notify, state-file or lake-query helper
  outside `homelabnext/notify`, `homelabnext/state` and `homelabnext/lake` (AST; test code is out
  of scope). Allowlist: `tools/shared_helpers.allow.yml` (`path`, `rule`, `reason`).
- `tools/dup_check.py` (M-03, textual side): no copy-pasted Python beyond the committed baseline
  `tools/dup_check.baseline.json` (stdlib `tokenize`; runs of at least 50 tokens and 5 lines,
  compared exactly, comments, docstrings and module-level imports ignored; test code,
  `schemas/_frozen/` and generated files out of scope). The baseline is keyed by content hash, so
  moving code does not touch it, and it only shrinks: a removed clone is a stale entry that fails
  until `make dup-baseline` drops it, and an update that would raise the duplicated-line total is
  refused unless `--update-baseline --allow-increase "<reason>"` records why. CI runs it with
  `--ci-base`, so a hand edit to the baseline (its parameters or its clones) that the base
  commit's baseline does not allow fails unless it records such an increase. The helpers lint
  above is the semantic side (a re-implemented seam, copied or not); a copied seam helper trips
  both and the one fix clears both. `--mode normalised` (identifiers and literals abstracted)
  finds renamed copies too, as an audit.
- `tools/tls_verify_lint.py` (F-07): no `verify=False`, unverified SSL context, `CERT_NONE`,
  `check_hostname=False` or silenced urllib3 warnings in Python, and no
  `validate_certs`/`verify_ssl`/`insecure_skip_verify`-style key turning verification off in YAML
  or JSON (role tasks are also covered by role-lint RL013). Allowlist:
  `tools/tls_verify.allow.yml` (no such file today: create it on first need; a missing one is
  read as empty), or `tls-verify: allow <reason>` on the line.
- `tools/caddy_lint.py` (F-23): over every Caddy config in the tree (`git ls-files`: Caddyfiles
  and their templates and imports, markdown fences, Caddyfiles in YAML, Caddy JSON/YAML, the
  `caddy` generator's output for each registry), in a config with a `forward_auth` anywhere
  every site that runs it or proxies deletes the identity headers first at site level with no
  matcher (`request_header -*auth-request*` and `-*auth_request*`: the strip of the declared
  identity-header set, `homelabnext.edge_identity`, as the generator writes it; the IdP's own
  site is exempt), every `forward_auth` sits in a `route`, with no matcher, after a delete (site level
  or in the route) of each header its `copy_headers` sets in every `-`/`_` spelling; no header directive sets, adds
  or copies an identity header (`copy_headers A>B` is the way to rename one), or rewrites one
  through a `*` field; no FastCGI `env` sets an
  identity CGI variable or a client-chosen value (only `REMOTE_USER`, `AUTH_USER` and
  `REDIRECT_REMOTE_USER` may take the IdP's answer, after the site-level strip: PHP rebuilds
  `PHP_AUTH_*` from the client's `Authorization`; and if the app falls back to the
  `Remote-User` header, strip `Remote-User`/`Remote_User` too, or use
  `copy_headers X-Auth-Request-User>Remote-User` with
  `env REMOTE_USER {http.request.header.Remote-User}`); no `forward_auth` (or forward-auth site proxy)
  dials a request placeholder (`dial`); what the lint cannot read (a heredoc, `{$ENV}` in
  directive position, a header name that is a placeholder, an import outside the tree, a
  `forward_auth` in a `.conf` nothing imports, a Python string or a caddy-docker-proxy label)
  fails closed; and every Caddy pin (registry `impl: caddy`,
  `caddy_*version` keys, any `.../caddy` image, Dockerfile `FROM`/`COPY --from` and `xcaddy
  build`, `caddy=` packages, `go.mod`, `.env`) is 2.11.2 or later. With a `caddy` binary on PATH
  (or `HNX_CADDY`) it also judges Caddy's own `caddy adapt` JSON; CI pins one and requires it,
  and a local run without one says what it skipped. Exceptions: `caddy-lint: allow <reason>` on
  the line, or `tools/caddy_lint.allow.yml` (a file path, the `rules` it excuses and a reason).
  It guards against accidental misconfiguration: Caddy config authors are trusted and reviewed,
  and deliberate obfuscation is left to review.
- `tools/workstation_refs.py` (F-17): runtime configuration (roles, playbooks, inventory, compose,
  examples, generator templates, golden outputs) names no home directory, workstation path or
  host, and no role step runs on the Ansible control node. Allowlist:
  `tools/workstation_refs.allow.yml` (`path`, optional `match`, `reason`), or
  `workstation-ref: allow <reason>` on the line.
- `tools/allowlist_ratchet.py`: the suppression lists only grow by a reviewed change. It counts
  the `allow:` globs of `tools/product_names.yml`, the entries of
  `tools/no_raw_endpoints.allow.yml` and of `tools/scripts.allow.yml`, the `allow:` entries of
  the other gates' `tools/*.allow.yml` files (an absent one counts as empty), the accepted results of
  `tools/codeql.baseline.json`, and the lines
  carrying a `scrub-allow` or an inline `no-raw-endpoint: allow` marker, and holds each count to
  `tools/allowlist_counts.yml`. A list above its count fails: raise the count in the same change
  (a code-owned file, so the raise is the code owner's to review). A list below its count fails
  too, with the number to lower it to (`make allowlist-counts`). The list files also have a
  digest of their sorted entries there, so an entry edited in place (a glob widened, a path
  swapped, a reason reworded) fails until `make allowlist-counts` records it; a marker's count is
  of marked lines only, and a marked line edited in place is reviewed in its own file's diff. The
  counts file must sit under an explicit CODEOWNERS path rule, not the catch-all; with
  `--base`/`--ci-base` a count raised or a digest changed since the base is printed, and fails
  unless the base's CODEOWNERS puts the counts file there. CI's precheck job runs it (`make precheck`,
  the ratchets target) with `--base`, the change's own copy; with the base-code `trusted-gates` job
  dropped (operator 2026-11-25, speed first) the `/tools/` code-owner review is what stands between a
  change and an edit of `tools/allowlist_ratchet.py` that always passes. Each other gate's `tools/*.allow.yml` is a list named after the
  file, so a new one has no count until one is reviewed in; with `--base`, a list the base has no
  count for rises from 0. What it deliberately leaves out, with why, is its `NOT_RATCHETED`: the
  two shrink-only baselines (their own ratchets), `.gitleaks.toml`'s `[[allowlists]]` (its own
  CODEOWNERS rule), and, as a follow-up, the other inline markers (`run-output: allow`,
  `# hermetic: allow`, `gitleaks:allow` and the edge-config, workstation-ref and tls-verify
  lints' own); a `tools/*.baseline.json` in neither table fails its tests.
- `tools/published_media.json`: the one list of published-media path prefixes (`docs/explorer/`, the
  self-contained HTML explorers, and `docs/video/`, the narrated videos), each with a `reason`.
  Published as-is, those files are not read by the content checks: `no_raw_endpoints`, `leak_scan`
  (path scans and the added lines of `--history`), `private_leak_check`, `product_name_lint` (X-11)
  and `hygiene` each skip them, all through `homelabnext/published_media.py`, and each prints a
  `skipped published media under ...` line, so the skip is never silent. Prefixes only, no globs, a
  malformed list is an error; `tools/tests/test_published_media.py` holds the list to exactly those two
  folders, so a third is a reviewed change to that test and to the code-owned `tools/`.
- `make keyring-check` (M-12): `examples/keyring/keyring.json` is exactly what
  `hnx agent keyring build examples/keyring/sources.yml` generates (`make keyring` rebuilds it).

## Skips, quarantine and time budgets

`tests/suite_policy.py` runs with every `pytest` invocation:

- **No silent skips.** A skip's reason must match one of the `skip_reasons` patterns in
  `[tool.pytest.ini_options]` (an optional extra or external tool is absent, the platform cannot run
  the test). Anything else, including a bare `@pytest.mark.skip`, fails. Prefer
  `pytest.importorskip("module")` for optional extras, and `require_tool("<tool>")`
  (`tests/suite_policy.py`) for an external tool: it returns the tool's path or skips with
  "<tool> is not installed", and fails instead where `HNX_REQUIRE_TOOLS=<tool>,...` (or the older
  `HNX_REQUIRE_GO=1`, for `go`) says the tool must be there; CI sets it where it installs tools.
  A genuinely new legitimate cause is a reviewed one-line addition to `skip_reasons`.
  A test must not probe for its tool itself (`shutil.which` then `pytest.skip` or `return False`, or
  a `skipif` on the euid): `HNX_REQUIRE_TOOLS` could never fail it, and the check would skip in CI
  forever. Use `require_nft_check()` (nft in a user and network namespace), `require_dnsmasq()` or
  `require_root_setpriv()`; CI's `real-tools` job installs nft and dnsmasq, runs as root where
  needed and requires them (it feeds no aggregate check: the operator requires `real-tools`
  on `main` themselves, see TODO.md). `tests/gates/test_suite_policy.py` fails on a new probe (its
  baseline of older ones only shrinks).
- **Quarantine, not deletion, for a flaky test:**
  `@pytest.mark.quarantine(owner="<team-or-handle>", until="YYYY-MM-DD", reason="<what is flaky>")`.
  The test still runs but cannot break the build; all three fields are required, the date may be at
  most 90 days ahead, and on expiry the test fails until it is fixed or the quarantine is renewed.
- **Go tests** follow the same rules through `tools/go_test_policy.py`, which CI's go job runs on
  every Go module's `go test -json` stream: the same `skip_reasons`, quarantines and privileged
  (root-only) tests listed in the module's `skips.yml` with the same fields and 90-day limit. A
  skip states its reason in the call, on one line: `t.Skip("docker not available")`, never
  `t.SkipNow()`, `t.Skipf(...)` or a message built elsewhere, in a test or in a helper
  (`--check-sources` reads every `.go` file of the module, `testdata/` and `_*` directories
  included since a test can import a package there, and rejects those, because the stream
  shows only the last line before `--- SKIP`). A package whose test files declare a `Test` or
  `Fuzz` function, or an `Example` with an `// Output:` comment, must report at least one test in
  the run (`--expect-tests`), so a `TestMain` that exits before `m.Run` fails; test files with
  only benchmarks, helpers or examples without output run nothing and need not (an output-less
  example still satisfies `component_tests`). One limit of the stream: a parent test that fails
  silently (`t.Fail()`) next to a quarantined subtest is tolerated with it, so fail with a message.
- **Time budgets.** Each suite (a test file's first two directories, e.g. `tests/lake`) has a budget
  (`suite_budget_default`, `suite_budgets`); a suite over it is warned about,
  and one over twice it fails the run. `pytest --suite-times`
  prints the table; `HNX_SUITE_BUDGET_SCALE=3` scales every budget on a slow machine.
  `tests/roles` starts the session's independent first role runs (`rolerun.first_run`, every
  module's) together, one per CPU and at most 8 at once, and `run_cases(..., parallel=True)`
  splits a long list of stand-alone cases over as many processes; `HNX_ROLERUN_WORKERS=N` sets the number (any positive integer of up to four
  digits: an explicit value is not capped), and a bad value stops the session at start.
- **Change-aware selection.** On a pull request whose every changed path lies in a role
  (`ansible/roles/<role>/`, `modules/<module>/roles/<role>/`), a module, a `test_*.py` or the docs
  lane, CI leaves out the files of `tests/roles` and `tests/modules` that name other roles and
  modules, reruns the key-order check (`test-role-keyorder`) for the same files only, and runs
  the coverage floor only for the units the change touches. Anything else (`homelabnext/`,
  `tools/`, a `conftest.py` or test helper, `pyproject.toml`, the workflows, a path nobody
  placed) runs everything, and so do the `full-ci` label, the merge queue (but for video links,
  below; the queue does not see the label) and the nightly. A push to
  main runs everything only when the queue did not run every one of its commits green; else it just saves the
  caches (`.github/workflows/ci.yml`, the comment above `jobs:`).
  `tools/test_selection.py` holds the rules and their limits; CI runs main's copy
  (`python tools/test_selection.py --repo . --shards 96 --keyorder-shards 40 --coverage-parts 17 PATH...`
  shows what a change would select). What a selection wrongly leaves out is found by the full
  run on main after the merge.
- **Video links.** A change that only adds empty lines and
  `https://github.com/user-attachments/assets/<uuid>` lines to the root `README.md` or a
  `modules/<name>/README.md` takes the docs lane on the pull request and in the merge queue: the
  static gates, the scans and the tests that read a README, not the shards
  (`tools/docs_lane.py` holds the rule).
- **Shards.** CI runs the suite as 48 jobs: `pytest --shard I/48
  --shard-report FILE` runs the I-th of the 48 parts and writes what it
  collected, ran and timed (and what each test took). Whole test files are dealt out from the recorded seconds per
  file in `tests/shard_timings.json` (heaviest first, to the shard with the least work so far), and a shard leaves the
  other files out of the collection, so it imports only its own. A file over 60 s is split into parts whose tests the
  shards that hold them divide between them; a file that names `shard_by_module` is never split. A file the timings do
  not know weighs 5 s. The kept tests run heaviest file first, so pass `--no-loadscope-reorder` with
  `--dist loadfile`. With no recorded files, or when one test is named (`::`), every shard collects everything and
  keeps its share of the tests. Do not rely on another test file being collected (an import path or a stub it
  sets up): your shard may not have it. Refresh the timings from a green run's shard reports (the `shard-3.13-*`
  artifacts, downloaded into one folder) with `python -m tests.shard_report --write-timings tests/shard_timings.json DIR`;
  `test-ok` warns when tests the file does not know take more than a fifth of the time. Each shard holds the budgets
  on its own share of each suite; the `test-ok` job (`python -m tests.shard_report --groups 3.13 DIR`) fails unless
  every shard passed, all dealt the same files, every part of every file ran in exactly one shard, the shards that
  share a file collected the same tests in it and ran each exactly once, and each suite's time summed over the shards
  is within twice its budget. A module- or session-scoped fixture runs, and is timed, once per shard that
  uses it, so the summed time can exceed a whole run's; a module marked
  `pytestmark = pytest.mark.shard_by_module` goes to one shard whole, so its module fixtures run
  once (the packaging builds do). Branch protection requires `test-ok`, the
  one stable check name. Locally, `make test` still runs the suite whole.

## CodeQL results

`codeql.yml` analyses Python, Go and the workflows, and `tools/sarif_gate.py` then fails the job on
a new result: level `error`, or a `security-severity` of 4.0 or more (ADR-0048, decision 2). A
result marked as suppressed in the SARIF counts like any other. A result is known by rule, path and
CodeQL's line fingerprint, so a moved line is not new. The script that judges is the base commit's.
Until the base has one, the run says that nothing is gated and passes.

Fix the result if you can. To accept one instead (a false positive, or a risk taken on purpose):

1. Copy the rule, path and fingerprint from the gate's `new:` line into
   `tools/codeql.baseline.json`, and say why in `reason`, which may not be empty:

   ```json
   {"results": [{"rule": "py/example-rule", "path": "tools/example.py",
                 "fingerprint": "0123456789abcdef:1", "reason": "why this is accepted"}]}
   ```

2. Run `make allowlist-counts` with `--grow`
   (`python tools/allowlist_ratchet.py --update --grow .`), so that the code owner of
   `tools/allowlist_counts.yml` sees the list grow.

An entry whose result is gone fails the gate too: remove it, then run `make allowlist-counts`.
Dismissing an alert on GitHub does not clear the gate: the analysis reports the result all the same.
A result about a whole file has the fingerprint `file`.

## Random-input tests (fuzz)

A Go function that takes input from outside the process has a fuzz target beside it
(`func FuzzX(f *testing.F)`), with seeds in `testdata/fuzz/FuzzX/`, its property stated in words
and a deliberately wrong reference that the property must fail for (ADR-0048). `go test` runs the
seeds on every pull request. The `fuzz` workflow (`tools/fuzz_targets.py`) searches beyond them:
30 seconds for each target a pull request's Go change reaches, five minutes for every target at
night. It is not a required check. A failing input is kept as the run's `fuzz-inputs` artifact and
the message names the command that runs it again; commit that input with the fix.

A Python function of the same kind has a property test with Hypothesis (a test dependency only;
nothing in `homelabnext/` imports it): a file named `test_*_properties.py` beside the module's
tests, each test decorated with `PROFILE` of `tests/hypothesis_profiles.py`, with one test that
shows the property fails against a deliberately wrong reference. Pull requests run the `ci`
profile (100 examples, the same ones every time). The `fuzz` workflow's nightly run uses `nightly`
(ten times as many, new ones): a failure prints its smallest example and the run keeps it as the
`property-failures` artifact. Run it that way with `HNX_HYPOTHESIS_PROFILE=nightly`, and commit a
failing input as an `@example` with the fix.

Whether a path stays inside a folder is judged by `homelabnext/_paths.py` (`escape`), not by a
helper of your own: `make helpers-lint` fails on a new one. Its verdicts are in
`conformance/fixtures/path_containment_vectors.json`, which the Go test of `pathscope.Within`
reads too.

## Keeping pins current

Every third-party version is pinned exactly where it can be (the exceptions, such as uv,
are reported as unpinned below): actions by commit SHA with a version comment,
packages by hash (`constraints/ci.txt`), images by `tag@sha256`, downloaded tools by version and
checksum. A release younger than 14 days is left alone (dependabot's `cooldown`, `make
constraints`' `--exclude-newer`), so a bad release has time to be pulled first.

- **Dependabot** (`.github/dependabot.yml`) raises actions (this repository's workflows and the
  example overlay's), the hashed constraints, the lab-in-a-box compose images and Dockerfiles,
  and the pre-commit hook revisions. `tests/packaging/test_dependabot.py` fails on a listed
  directory that does not exist and on a manifest no entry watches.
- **The real stack on a bump**: a pull request that touches anything the lab-in-a-box reads (its
  compose file, config and Dockerfiles, what the images copy in, `pyproject.toml`,
  `constraints/`, the CI jobs that run it; the list is `LAB_PATHS` in `tools/lab_paths.py`, and
  its test re-derives it from the compose file) runs CI's `lab-in-a-box` job, the nightly's smoke,
  so an image or package bump, Dependabot's included, is green only once the stack has come up
  and passed. It needs no secret, so a Dependabot run (read-only token, no Actions secrets) runs
  it as is. The same decision starts `lab-gateway`, the optional LLM gateway profile (only the
  gateway and what it depends on, 576 MB; docs/llm-gateway.md) with the `inference` suite against
  its target. `lab-ok` is the required check for both: it passes when both passed, or when nothing
  they read changed and both were skipped. `make lab-smoke` runs the same locally. Most pull
  requests run it, by design: the broker image copies nearly all of `homelabnext/`, `schemas/` and
  `examples/`, so a change there changes the image under test. Do not narrow `LAB_PATHS` to save
  runner time; a skipped stack is a green check that tested nothing. Step-level inputs (`setup.py`,
  `capabilities.yml`, `registry/`) are listed by hand: a new step that reads another file adds it.
- **Licences of images**: `make licence-check` needs a reviewed entry for every image a compose
  stack runs or builds `FROM`, but a tag bump of a listed image passes it unread. A pull request
  that moves an image (or a Dockerfile's base) to a new minor or major release re-reads that
  release's licence and updates `tools/licences.yml` if it changed; say so in the pull request.
- **One version, several places**: `tools/tests/test_pin_consistency.py` fails when copies
  disagree (ruff in any file that pins it, the lab NATS image and CI's
  nats-server, an image pinned twice, CI's caddy and the example registries, an action at two
  SHAs, a version a document names). A dependabot pull request that moves one copy fails it;
  finish it in the same pull request.
- **What dependabot cannot parse** (role `*_version`/`*_image` defaults, CI `*_VERSION` and
  checksum pairs, `GO_VERSION`, the Terraform provider constraint, unpinned uv):
  `tools/pin_freshness.py report` compares each with its upstream past the same cooldown, and the
  weekly `pin-freshness` workflow keeps the result in one issue ("Pin freshness"). It never fails
  a pull request. A new pin of that kind needs its upstream in `SOURCES` in that file
  (`python3 tools/pin_freshness.py inventory --check`, also a unit test).
- **A digest pin must still exist upstream** (liveness, the other half of freshness): a registry
  may prune a digest that is no longer its tag's current one, and a deploy pulling it then
  fails with a 404 (the Greenbone feed images, then the scanner image, 2026-11-29). The weekly
  `image-pin-liveness` workflow runs `tools/image_pin_liveness.py`, which asks each registry's
  manifest API whether every `repo:tag@sha256:...` in role defaults and vars, the compose files
  and the Dockerfiles is still served, and lists a dead pin with the digest its tag serves now
  (exit 1 dead, 100 a registry could not be asked); a dead pin fails the run and opens or
  updates one issue. Fix it by moving the tag and digest together, in every file that names
  them. Data that upstream re-publishes (feeds) floats on its channel tag instead of a digest.
- **Security releases waiting out the cooldown**: a release that carries a security fix is still
  held for 14 days, and the bump is its own pull request once the cooldown clears.  **The one
  exception:** a toolchain or dependency release that fixes an advisory `govulncheck` or
  `pip-audit` reports as reachable, and so fails a required check (on main or every open pull
  request), is taken at once, past no cooldown.  Its digest or checksum is verified as for any
  bump (below, "Bumping by hand"), and its CHANGELOG entry names the advisory id and says the
  cooldown was waived for it.  Go 1.27.4 is the precedent: released 2026-11-10, taken 2026-11-11
  for GO-2026-6859, which failed `go-ok`.  A fix that no required check reports waits out the
  cooldown like any other release. Pending as of
  2026-11-08:
  - NATS 2.15.2 (security fixes, among them bounds on stream-state recovery) for the lab events
    image and CI's `NATS_SERVER_VERSION`; it clears about 2026-11-09.
  - Open WebUI 0.12.4 and 0.12.5, each opening with an upstream security advisory whose fixes are
    not listed, for the `open_webui` role; they clear about 2026-11-08 and 2026-11-12.

  Remove an item here when its bump lands.
- **Bumping by hand**: take an action's SHA from `git ls-remote https://github.com/OWNER/REPO
  refs/tags/TAG^{} refs/tags/TAG` (the peeled `^{}` commit for an annotated tag), a binary's
  checksum from the release's own checksums file, a Go tool's from `go mod download -json`
  (its `Sum`, as hex), a wheel's from PyPI's file listing. Never type one in.

## Changelog rotation

`CHANGELOG.md` must stay under the 512 KB large-file limit (CI "large files" check and the
`check-added-large-files` pre-commit hook). When it passes about 400 KB, move the oldest
`[Unreleased]` entries, verbatim and in their original groups, into a new
`docs/changelog/unreleased-archive-<first>-to-<last>.md` (each archive file also under 512 KB), keep
the newest entries under `## [Unreleased]` with a pointer line to the archive, and leave the
released sections where they are. Or cut a release. Never delete entries. New entries go at the top
of `[Unreleased]`.

A release (0.2.0 is the example): run `tools/changelog_compile.py`, move all entries, those of the
archive files too, word for word into `docs/changelog/<version>-*.md`, and write the
`## [<version>]` section of `CHANGELOG.md` by hand: one line per change that matters to a reader,
at most 300 characters, ending in a link, `### Breaking` first. The release workflow reads only that
section. Raise `homelabnext/_version.py` in the same pull request; a maintainer pushes the tag after
the merge.

`tools/check_changelog.py --base $(BASE)` runs in `make precheck` and on every pull request: for each `changelog.d/*.md` added or changed since the merge base, every bullet joined to one line is at most 300 characters and names a pointer (a markdown link, an `ADR-NNNN` reference, a `#NNN` number or a `docs/` path); unchanged fragments are never judged (ADR-0046 step 9).
`tools/check_changelog.py --cadence` runs in `.github/workflows/nightly.yml` and fails (no page) when the newest `## [X.Y.Z] - DATE` section is more than 28 days old; there is no entry-count trigger.

## Bug fixes carry a regression test

A bug fix is a commit whose subject is a conventional-commit fix (`fix: ...`, `fix(scope): ...`) or
whose message has a `Fixes: <issue or description>` trailer. Use one of them for every fix, and in
the same commit add or change a test that **fails without the fix and passes with it** (write the
test first and watch it fail). CI's `regression-tests` job (`tools/fix_has_test.py --prove`, the base
commit's copy, so a change cannot loosen the rule that judges it) checks both halves for every commit
of a pull request, and reports a fix it cannot prove as a **warning annotation**, never a failed run
(operator 2026-11-25: speed first, fixed after the fact): a fix must touch a test file, and its test modules,
run on the fix's parent commit, must have at least one failing test. One rule covers Python and Go:
a test that fails on the parent only because it does not build, collect or import counts as failing
only if every such error names a symbol (or module, or Go package) that the fix's own diff adds;
any other build, collection or import error, and any error that is not a failing test, means the
fix cannot be proven. A fix whose only test files are fixtures, `conftest.py` or other non-test
files (outside a Go package's `testdata/`) cannot be proven either. All of these are reported,
never passed. `make fix-check` runs the first half locally
(`make fix-check PROVE=1` both). A fix that cannot have a test (a documentation typo, a CI setting)
says why in a trailer, `No-regression-test: <reason>`; the gate lists every waiver.

## Experimental and frozen components

`tools/experimental.yml` lists the components taken out of the blocking set
([docs/build-order.md](docs/build-order.md), "Experimental and frozen components"): their tests,
gates, invariants and code block no merge. So the list only shrinks. CI's precheck job (`make precheck`,
the ratchets target) runs `tools/experimental.py ratchet --base` against the change, and fails when the
list adds a component, a `tests:` or `code:` path not equal to or under one the base lists, a gate,
an invariant, a conformance capability, or a key the base's rules refuse. It also fails when the
change's own `tools/experimental.py` assigns `LIST` or `MARKER` other than the base's does (read as
text): those decide which list the test marker reads. Removing an entry (the way back into the
blocking set), moving one between components, and editing `why`, `until`, `status` or `docs` are
free. Growth is the operator's decision: they apply the `experimental-growth` label to the pull
request, and growth passes only on the CI run that applying the label triggers. The label approves
the head it was applied to and no later one: a further push, or any other label change, runs the
check again without it, so apply it on the final diff, and to approve a new head remove the label
and apply it again. Agents never apply that label; to take something out of the blocking set, open
the pull request and ask for it. A push to `main` is not checked (its pull request was), so the
guarantee rests on branch protection requiring pull requests. `python tools/experimental.py ratchet
--base origin/main` runs the check locally.

## Adding a capability

1. Contract: a schema (with example and negative) or a Python protocol, listed in `docs/interfaces.md`.
2. Fake: an in-memory implementation.
3. Conformance test under `conformance/<capability>/` that the fake passes and a deliberately broken
   fake fails, naming the check.
4. Adapter for a real product, kept behind the same contract and `live`-marked where it needs a server.
5. ADR if the contract introduces a new rule.

## Merge conflicts in shared files

Several files are touched by many PRs at once. Resolve them the same way every time:

- `docs/scripts/catalog.md` / `catalog.json` (generated): take either side, then run
  `python3 -m homelabnext.cli scripts catalog`. Rows are sorted by id, one per line; two new scripts
  whose rows are neighbours still collide, and regenerating fixes it. Never use a `merge=union`
  attribute on the JSON.
- `trigger:` in a script header: one entry per line; on a conflict keep the union of both sides.
- `docs/README.md` index (generated): take either side, run `python3 -m homelabnext.cli docs index generate`.
- A page's `summary_of:` line: take either side, then
  `python3 -m homelabnext.registers summaries --restamp <path>`.
- `CHANGELOG.md`: keep both sides' entries. Better, do not edit it: add `changelog.d/<slug>.md`
  (see "Changelog fragments" below).

## Changelog fragments

To avoid every PR editing the same top lines of `CHANGELOG.md`, a PR may add one file,
`changelog.d/<slug>.md`, instead: optional front matter `group: Added|Changed|Fixed|Security|Breaking`
(default `Added`), then the entry text (the leading `- ` is optional, no headings). Nothing
requires a fragment and `CHANGELOG.md` entries still work. Whoever cuts a release (or rotates the
changelog, above) first runs `python3 tools/changelog_compile.py`: it puts the entries at the top
of their group in `## [Unreleased]` and deletes the fragments; `--check` only validates them (an optional argument names another changelog file).

## Pull requests

A new or changed component gets a [threat model](docs/threat-models/README.md) (15 minutes, from the template), and a security-sensitive pull request runs `/security-review` on its branch.

Small, one concern, green `make precheck` before every push (CI's first job), green `make check`
before review. Describe what a reviewer can run. The maintainers read each
new top-level directory once for identifiers before it ships in a release.

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
