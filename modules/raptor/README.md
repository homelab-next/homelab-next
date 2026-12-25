

https://github.com/user-attachments/assets/e80dcdd2-5b0a-495d-a6da-2b38ff119ef4

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `raptor`: self-assessment of the lab's own code and systems, on an isolated guest

A feature module ([module manifest](../../docs/modules.md)) that packages
[RAPTOR](https://github.com/gadievron/raptor) (MIT, Gadi Evron and co-authors; a Claude-Code-native
security self-assessment framework: static analysis with Semgrep, LLM-assisted review of findings,
software composition analysis) on **its own isolated guest**, so the lab can assess **its own code and
its own lab-owned systems**. It is **not a slot provider** and has no conformance target. It only
packages the tool: which targets are assessed, and when, is the operator's, and the module cannot
widen that on its own (see "Targets: the allowlist"). It fits ADR-0056 (defensive agents adapt the
lab's defences by self-audit and self-validation) as the code-review and self-assessment workbench,
and ADR-0030 (agents act only through the broker): nothing here gives an agent a channel, a run is
started by a person, and a gateway key, where one is installed, is its own principal's (ADR-0045).

**Scope:** self-audit, self-assessment and code review of lab-owned code and lab-owned hosts. Use
against anything the lab does not own requires explicit permission, and the allowlist is how that is
kept true. Upstream states that its reports support human review and do not certify that a codebase
is secure; the same holds here.

| | |
|---|---|
| Kind | feature, no slot, no registry row, no public route, no SSO, no reverse proxy, **no timer** |
| Product release | upstream tag `v3.1.0` (`raptor_version`), its commit pinned too (`raptor_source_commit`) |
| Licence | MIT (upstream `LICENSE`); each tool keeps its own terms: Semgrep LGPL-2.1, Bandit, gosec and Snyk CLI Apache-2.0, CodeQL the [GitHub CodeQL Terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md), not open source (below); upstream's `THIRD_PARTY_NOTICES.md` also applies |
| Host role | `server`: kind `vm`, **exposure `isolated`**, baseline `base`, footprint 8 vCPU, 32 GB, 100 GB |
| Role | `raptor` (role interface v1), a plain role (no container) |
| Requires | `cap:secrets`; prefers `cap:inference` (the gateway, a switch that is off by default) |
| Egress | install and upgrade only, optional, a proxy will do; a repository scan has no network at all (see Egress) |

## Placement: an isolated guest, and only one

The module's host role declares `exposure: isolated`, so the loader **refuses the selection** unless
the host it lands on is marked `isolated: true` by the site. The module picks no VLAN, address or VM
id: those are the overlay's. A guest that is not isolated never gets this role.

The generated network policy gives an `isolated` role an empty chain, but that chain holds only what
runs in the module's slice, and a run is started by hand, outside it. **What the guest itself can reach
is the site's rules for it**: its guest record must drop outbound traffic (`firewall_rules.policy_out`)
and list what it needs; the loader refuses an isolated host whose guest nothing holds
([selection](../../docs/modules/selection.md#hosts-that-are-guests)). The module
declares what that is (below); it does not open it.

## What the role does

- **User and directories.** A dedicated system user (`hnx-raptor`, no login, no password, never root)
  whose home (`<data root>/home`, 0700) and workspace (`<data root>/workspace`, 0700) are confined to
  the data root (`/var/lib/hnx-modules/raptor`), and which writes only those and the results
  directory (the bundle folder, `<data root>/bundles`, it can only read). The code (`src/`, `venv/`) and the configuration (`/etc/hnx-raptor`) are root's, so a
  run cannot change what runs the next one.
  The one exception is `src/out`, the service user's: upstream creates it (its logs) on every start and
  stops if it cannot. It also wants `src/codeql_dbs` and `src/engine/schemas` to exist; those stay root's.
- **Source.** `git clone` of `https://github.com/gadievron/raptor.git` at the tag `raptor_version`
  into `<data root>/src` (first clone depth 1, `force`). The remote's tag must name `raptor_source_commit`
  before anything is fetched, and the checked-out `HEAD` must equal it after: a tag that moved is refused
  and the checkout that was there stays. A checkout already at that commit is left
  without contacting the remote (a local edit to a tracked file is still reset).
- **Environment.** A virtualenv at `<data root>/venv` built with upstream's own documented
  prerequisites for the standalone CLI: Python 3.13 or newer (checked), the release's pinned
  `requirements.txt`, and Semgrep at `raptor_semgrep_version` (upstream: "Semgrep is needed for
  default source scans"). **Claude Code is not installed**, see "Models".
- **Configuration.** `/etc/hnx-raptor/config.json` (root:group 0640, no secret: the allowlist and the
  paths), `rules.json` beside it (below) and, only with the gateway switched on, `gateway.env`.
- **The wrapper** `/usr/local/bin/hnx-raptor` (`files/hnx_raptor.py`, standard library only).
- **The rules, then a sample scan** (the next two sections).

## The rules: fetched at the install, never by a scan

Upstream can ask Semgrep's registry for eleven rule packs. The role fetches them once, as root, with
upstream's own `cache-packs.py`, into upstream's cache, and writes `/etc/hnx-raptor/rules.json`: per
pack the sha256 of its content and its number of rules, and when it was fetched.

- **They cannot be pinned.** The registry has no versions and upstream's tool has no option for one, so
  the record says what was installed; it cannot promise the same content for the next install. (Two packs
  that upstream asks for as `python-django` and `python-flask` exist in the registry only as `django` and
  `flask`; the role stores those under upstream's names.)
- A fetch in which one pack is missing or empty changes nothing and fails the install; so does one while a
  run is going (they share a lock).
- A converge fetches only where the cache is not as recorded. `raptor_rules_refresh: true` for one
  converge fetches the current rules; findings can then differ with the same code and the same release.
- **A pack that differs from its record is not like a missing one.** Only root should be able to write
  there, so somebody may have altered what the scans since then relied on (a fetch that broke off half way,
  on a full disk for example, leaves the same difference). `hnx-raptor rules check` names
  it, and the converge prints the name before it fetches the pack again.
- Every scan compares the cache with the record before and after (see "Results").

## The sample scan

`hnx-raptor selftest` scans a tiny sample that comes with the wrapper as a run would: as the service
user, with the cached rules and no network. It succeeds only if the scan is complete and gives the
sample's one known finding. The install and the upgrade end with it and the health hook repeats it, so a
framework that starts and finds nothing is red. It took 20 seconds where it was measured, starts no run and leaves
nothing in the results.

## Tools installed

| Tool | Version setting | Where (under the data root) | Comes from, and how it is checked |
|---|---|---|---|
| Semgrep | `raptor_semgrep_version` | `venv/bin/semgrep` | pip, version pin |
| Bandit | fixed (`files/bandit-requirements.txt`) | `bandit/bin/bandit` | pip, every wheel by hash |
| gosec (with Debian's `golang-go`) | `raptor_gosec_version` + `raptor_gosec_sha256` | `bin/gosec` | github.com release tarball, sha256 |
| CodeQL bundle, **off** | `raptor_codeql_version` + `raptor_codeql_sha256` | `codeql/codeql/codeql` | github.com `codeql-bundle` release, sha256 |
| Snyk CLI, **off** | `raptor_snyk_version` + `raptor_snyk_sha256` | `bin/snyk` | static.snyk.io, sha256 |

A download that does not match its sum stops the install. The health hook runs each installed tool
as the service user and requires the pinned version.

**After a repository scan the wrapper also runs Bandit and gosec** over the same checkout (this
release of RAPTOR calls neither, and calls CodeQL only with `--codeql`, which the wrapper does not
pass; CodeQL and Snyk are never started). Each has its own limit of 30 minutes, writes SARIF beside
the combined report (`bandit.sarif`, converted from Bandit's JSON, and `gosec.sarif`) and has an entry
under `tools` in `summary.json`: `state` (`ran`, `not run`, `read nothing`, `crashed`, `timed out`), `reason`, and
for a run `findings` by severity. `bandit.sarif` holds MEDIUM and HIGH only; the number of LOW
findings is in the summary. Findings never fail a run. A tool that crashed, timed out or left code unread
that is no [known gap](#known-gaps) makes it `degraded`; one for which the repository has no code (`not run`)
does not. Both ignore `nosec` comments, as upstream's Semgrep pass ignores `nosem`.

Neither tool takes its settings from the assessed code (its `.bandit` files are not read). Where a
tool read fewer files than the checkout holds (a file that does not parse, cgo files, files a build tag
leaves out, files with type errors, an unreadable directory), `reason` says how many and `unread` names them.
Where it read **none** of the files that are there for it, its state is `read nothing`, and there are no
`findings`: no finding would look clean.

gosec reads each `go.mod` of the checkout with the guest's own Go toolchain and downloads nothing
(`GOTOOLCHAIN=local`, `GOPROXY=off`). A module that needs a newer Go than the guest's (Debian's), or
dependencies that are not vendored, is **not analysed**: `reason` names it and why. Go files under no
`go.mod` are not read either.

`raptor_golang_apt_release: trixie-backports` takes `golang-go` (and only that, with the Go packages it depends on)
from that release of the guest's apt sources, also over an older one, and each converge then takes the newest there.
Emptying the setting again does not downgrade Go. The health hook prints the version gosec works with, and a module
that Go is too old for is named with both versions.

A person can also run the tools by hand, for example
`sudo -H -u hnx-raptor /var/lib/hnx-modules/raptor/bin/gosec ./...`. **A hand run is not held to the
allowlist**: whoever runs it chooses the target.

### Known gaps

Some code stays unread however often it is scanned. `raptor_known_gaps` (empty by default) names such code, so
that `degraded` keeps meaning "something is wrong that nobody knew of". An invented example:

```yaml
raptor_known_gaps:
  - target: bundle:project            # an entry of raptor_targets, a bundle without the commit
    tool: bandit                      # or gosec
    not_read: legacy/import_old.py    # ONE file, by its path inside the repository
    why: Python 2, kept for reference and never run.
  - target: bundle:project
    tool: gosec
    not_read: module dependencies     # these words, for gosec only
    why: The bundle holds no Go dependencies and the scan has no network.
```

- If everything a tool left unread is listed for that target and tool, the run is `succeeded` and `detail`
  says `2 known gaps: ...` with the entries. One unread file that is not listed makes it `degraded`, and
  `detail` names it. There is no share and no threshold.
- An entry whose file is read again, or is not in the scanned commit, is named as no longer needed. That
  does not change the outcome.
- A crash, a time limit, missing rules, unreadable metrics or an unreadable report is never covered.
- No wildcard, folder, absolute path or `..`: the role and the wrapper refuse such an entry and name it.

**`module dependencies` covers one thing only**: a Go module does not load because packages of modules that its
`go.mod` requires are not there. A Go that is too old for the module (`raptor_golang_apt_release` helps), a package missing from the module itself or
from `go.mod`, a replacement folder that is gone, or a `vendor` folder that does not fit is another reason, and
stays unlisted. So does a `go.mod` for Go 1.16 or older with missing dependencies: there Go stops before it says
which package is missing. While a module does not load, nothing else that is wrong in it can be seen. The way out
is to bring the dependencies along (vendored in the repository); bringing them beside the bundle is not built.

### CodeQL and Snyk are off by default

- **CodeQL** (`raptor_codeql_enabled: true`). The CodeQL terms permit it for academic research, for
  demonstration and for open source code under an OSI-approved licence. Analysing private code, and
  automated use, need a GitHub Code Security (Advanced Security) licence. Switch it on only where your
  use is covered. The bundle is about 1 GB downloaded and several GB unpacked.
- **Snyk** (`raptor_snyk_enabled: true`). Snyk is a hosted service: `snyk test` and `monitor` send
  dependency data, and `snyk code test` uploads **source code**, to Snyk's cloud. It does nothing
  without an account. The role never runs `snyk auth`, installs no token and reads none; an operator
  may run `sudo -H -u hnx-raptor /var/lib/hnx-modules/raptor/bin/snyk auth`. The guest then also needs
  a network rule to Snyk, which this module does not declare. Removing the module deletes the token
  file; revoke the token at Snyk as well. Switching Snyk off removes the binary, not a token.

## After a scan: understand, validate, patch

A scan calls no model. These steps ask the site's gateway and are off unless `raptor_gateway_enabled`.

```text
sudo -u hnx-raptor hnx-raptor findings <scan run> [text]   # id, level, tool, rule, file:line
sudo hnx-raptor validate <scan run> <finding id>...        # confirmed, not_confirmed or undecided
sudo hnx-raptor patch <validate run> <finding id>          # a diff file, for a confirmed finding only
sudo hnx-raptor understand bundle:<name>@<commit>          # what the code does, where input enters
```

- **Same walls as a scan.** The command starts as root only to read the gateway key, then is the service
  user for good. It takes a run id, or a bundle or a path: no host, URL, model or option. It reads the
  target again, and upstream's inventory runs with no network. The one connection is to the gateway, with
  no proxy and no redirect, labelled TLP:red, so only a local model can serve it.
- **Repository text is data.** Comments and docstrings are blanked before the model sees a file. A verdict
  stands only with a quoted line of code that the program finds at that file and line among those shown.
  An answer that does not parse is `undecided`, and so is a finding in a file whose comments cannot be told
  (no rule for its type, or Python that does not parse): nothing of such a file is shown. **It is still a model's opinion**: a string in the code can
  try to steer it, and a quoted line shows that the line is there, not that the reasoning is right.
- **"Not confirmed" is a hint for a person, never a clearance.** No finding disappears by it: the scan's
  report stays as it is, `validation.json` keeps the finding with its verdict and evidence, the summary counts
  `not_confirmed` on its own, and a `validate` run that did not confirm everything it judged exits **4**
  (0 means all confirmed). Blanking comments cannot be complete and strings in the code stay visible.
- **A patch is a file** (`report/patch-<id>.diff`), built by the program from the checked edit of the
  finding's file. Nothing applies, commits or sends it. Comments the model did not see can be lost in the
  replaced lines; `comment_lines_dropped` counts them.
- **Results** are runs like a scan's (`validation.json`, `patch.json`, `understanding.json`). The screen
  shows counts, rule ids, file names and line numbers, never code.
- **Limits** per run: `raptor_max_findings` (10), `raptor_max_files` (12, for `understand`),
  `raptor_max_model_tokens` (300000), `raptor_analysis_timeout_s` (3600). A run that hits one, or ends
  without the patch asked for, is `incomplete` (exit 1); so is one with an answer that did not parse.
- **Not offered:** exploits, proofs of concept against anything running, fuzzing, web or agent modes.

Why not upstream's own: `understand` and `validate` run inside a Claude Code session
(`.claude/commands/understand.md` and `validate.md`, "you are the LLM"), and `patch` is `raptor.py agentic`,
whose providers take no endpoint of ours (below). Its source inventory (`core/inventory`) is used.

## Models: only through the site's gateway

The module installs **no provider credential**, and by default no gateway key either. With
`raptor_gateway_enabled: true` the role writes `/etc/hnx-raptor/gateway.env` with exactly two variables: the
gateway's base URL (`raptor_gateway_base_url`) and **this instance's own gateway key**, read by name from the
secret store (`raptor_gateway_key_ref`, default `secret:raptor/gateway-key`; the role refuses a reference
outside the `raptor/` namespace, and the key is a per-principal key in the gateway's own spec, ADR-0045,
never the gateway's admin key). The file is root's, mode 0600, written in a `no_log` task: the user a scan
runs as cannot read it. The health hook refuses it if it names anything else, and uses the key once, to ask
the gateway for its model list (`GET /v1/models`: read-only, no model is called). Switched off again, the
file is removed. The model is the role `raptor_model_role` (`main-reasoner`), which the key must allow.
**With the gateway off the guest needs no network rule to it.**

### Can RAPTOR and Claude Code be pointed at the lab gateway? No, not at this pin

Read against upstream `v3.1.0` (`docs/llm.md`, `docs/installation.md`, `core/llm/*`) and this
repository's gateway (`docs/gateway.md`, ADR-0022, ADR-0038). Nothing is patched, shimmed or proxied to
get around it:

1. **The lab's gateway has no Anthropic-compatible route for callers.** It serves
   `POST /v1/chat/completions`, `/v1/embeddings` and `/v1/systemone` (OpenAI protocol) and `GET /v1/models`
   and `/v1/usage`. Anthropic's protocol appears only as an **upstream** translation (a deployment behind
   a role can be an Anthropic model; the caller still speaks the OpenAI protocol). There is no
   `POST /v1/messages` for a client to call.
2. **Claude Code cannot use it.** Claude Code speaks the Anthropic Messages protocol to its base-URL
   setting, so it cannot be pointed at this gateway, and its other mode is a subscription login (a
   provider credential on the guest, which this module forbids). It is therefore not installed. Upstream
   treats it as optional for the standalone CLI (`docs/installation.md`: "optional if you only need the
   standalone CLIs").
3. **RAPTOR's OpenAI-compatible providers take no custom endpoint here.** Its `openai` provider builds
   the client from a fixed provider table (`PROVIDER_ENDPOINTS`), a `models.json` `api_base` is read only
   on a narrow fallback path, and the `ollama` provider takes a host but sends no key (the gateway would
   refuse it).
4. **RAPTOR's Anthropic provider does read its SDK's base-URL and key variables**, so it could be pointed
   at a gateway that serves Anthropic's Messages protocol to callers. The lab gateway is not that today
   (point 1), and adding the route is a gateway change with its own ADR and conformance suite, so this
   module does not set those variables.

So **models only through the gateway is enforced** (no other credential or endpoint exists on the
guest). Upstream's model modes are not offered; the three steps above ask the gateway themselves. A scan
(`scan` of a repository, `web` against a listed lab-owned host) calls no model and gets no credential.

### Web search (SearXNG): this release cannot use one

RAPTOR v3.1.0 has no search client: SearXNG is named nowhere in its source, and the only web search in it
is Claude Code's own `WebSearch` tool, for the agents of `packages/cve_env` (`cve_env/config.py`), which
need a model and which neither `scan` nor `web` starts. A setting for the lab's search service would have
no effect, so there is none and the manifest does not ask for `svc:web-search`.

## Targets: the allowlist

`raptor_targets` is a list in the instance's group variables, **empty by default, which means nothing
is runnable**. Each entry is one of:

| Entry | Meaning | What runs |
|---|---|---|
| `repo:/srv/example/code` | an absolute path on the guest | `raptor.py scan --repo <path>` |
| `repo:https://git.example.org/team/project.git` | an https git URL, no credentials | shallow-cloned into the workspace for the run, scanned, removed |
| `bundle:project` | the git bundle `<data root>/bundles/project.bundle` | the commit named at the start is checked out into the workspace for the run, scanned, removed |
| `host:app.example.org` | a lab-owned DNS name (no address, no port) | `raptor.py web --url https://app.example.org` |

The wrapper canonicalises what it is given (host names lower-cased, no `..`, no trailing slash, no
space, no credentials in a URL) and runs a target only if it **equals** an entry (a bundle is run as
`bundle:<name>@<commit>`; its entry has no commit). Anything else is
refused with exit 2 before any file is written or process started. The role's validation applies the
same grammar to the list, so a malformed entry fails the deploy rather than being skipped.

```text
hnx-raptor list                       # the allowlist (no output: nothing is runnable)
sudo -u hnx-raptor hnx-raptor probe  # can the framework start? runs nothing
sudo -u hnx-raptor hnx-raptor selftest  # scan the built-in sample
hnx-raptor rules check                # are the cached rules the ones installed?
hnx-raptor check <target-spec>        # exit 0 if listed, 2 if not; runs nothing
sudo -u hnx-raptor hnx-raptor run <target-spec>
hnx-raptor runs                       # one summary line per past run, and any that never ended
```

Runs are **operator-started only**: there is no timer, unit or cron entry, and a test holds that. A run
as any user but the service user is refused (exit 3), and so is a second run while one is going, or any run while an install is unfinished (exit 2).
The child gets a minimal environment (no inherited variables, no proxy, no credential), runs in the
workspace, and is stopped at `raptor_run_timeout_s` and recorded `timed-out`.

### A repository from a git bundle

For code the guest cannot or should not fetch itself (a private repository, a guest without internet):

```text
git bundle create project.bundle HEAD    # where the repository is; then copy the file to the guest, and there:
sudo install -o root -g hnx-raptor -m 0640 project.bundle /var/lib/hnx-modules/raptor/bundles/
sudo -u hnx-raptor hnx-raptor run bundle:project@<40 or 64 hex commit>
```

The folder and the file must belong to root or to `raptor_admin_user` (empty by default; it then owns the
folder, but reaches it without `sudo` only as a member of the group `hnx-raptor`, because the data root is
closed to everybody else), be no link, and not be writable for the service user, so an earlier scan cannot
have replaced what the next one reads. The bundle must be complete (`git bundle verify`) and hold the commit. Each check
has its own message and exit 2, and git's own messages are not repeated, because they quote the
repository. A link in the repository is checked out as a small text file, so no scan follows it to another
file of the guest (in a `repo:/path` target links are real). So a linked `.go` file or `vendor` folder is not
read either: its Go module does not load, and the result says so.

**What stays on the guest.** The checkout is removed after the run; the report is not. Like every report it
holds snippets of the code it found something in, and so do its exports. For a private repository keep both
on the guest and pass on only counts, rule ids and file names (`detail` and `reason` in the summary can quote
a tool's error message, and that a word of the code). The bundle stays until you delete it.

**No `host:` targets on a guest that holds a private repository.** A `host:` run has the guest's network and
runs as the user who can read the bundles and every earlier report.

### No network in a scan

Every repository scan, with Bandit and gosec, runs in a network namespace that has no interface, not even
a working loopback: no connection can succeed, whatever the guest's firewall allows, and a rule that is
not cached cannot be fetched. Only git's clone of a `repo:https://` target and a `host:` assessment (its
work is a connection) have the guest's network. Every scan also has a process namespace that ends with
the wrapper, so a killed run leaves no process. Both need the kernel's unprivileged user namespaces
(on by default in Debian); where they are refused the run is refused too (exit 2) and says so.

**Not closed:** the guest's Unix sockets. A scan can still reach the local resolver's (so a name lookup can
leave the guest) and the system bus.

RAPTOR's own sandbox (Linux namespaces, Landlock, seccomp) is upstream's and unchanged; without the
package `uidmap`, which the role does not install, it uses its Landlock level.

## Results and the summary record

Each run writes `<data root>/results/<run id>/`: `report/` (upstream's output tree for the run, set
through `RAPTOR_OUT_DIR`), `run.log` and **`summary.json`**, and appends the same record to
`results/index.jsonl` when it ends:

```json
{"schema": "hnx-raptor-run/1", "run_id": "20261212T101500Z-ab12cd34", "target": "repo:/srv/example/code",
 "mode": "scan", "started_utc": "2026-12-12T10:15:00Z", "ended_utc": "2026-12-12T10:21:09Z",
 "outcome": "succeeded", "exit_code": 0, "report_path": "<data root>/results/<run id>/report", "detail": "",
 "semgrep_failed_packs": {"count": 0, "names": []}, "dropped_registry_packs": {"count": 0, "names": []},
 "tools": {"semgrep": {"state": "ran", "reason": "", "findings": {"high": 4, "medium": 9, "low": 0}},
           "bandit": {"state": "ran", "reason": "", "findings": {"high": 0, "medium": 2, "low": 9}},
           "gosec": {"state": "not run", "reason": "no go.mod in the repository"}}}
```

`mode` is `scan` (a repository) or `web` (a host). `outcome`:

| `outcome` | Exit | Meaning |
|---|---|---|
| `succeeded` | 0 | every rule pack ran with the content installed, and what Bandit or gosec left unread, if anything, is on the list of [known gaps](#known-gaps); `detail` then names the entries |
| `degraded` | 1 | upstream ended well, but a rule pack failed, was dropped, is not in the cache or differs from `rules.json` (before or after the scan); no file was scanned; `scan_metrics.json` or `combined.sarif` is missing, partial or without a Semgrep run; Bandit or gosec crashed, timed out or left code unread that is no known gap; or an install ran during the scan, one that changed nothing included. `detail` names the tool and the reason |
| `failed`, `timed-out` | 1 | upstream, the clone or the checkout failed; the time limit was reached |
| `refused` | 2 | the bundle is damaged or does not hold the commit |
| `interrupted` | 128 + the signal | the run was stopped. If it was killed outright, the next run writes this |
| `unfinished` | | the record written at the start: the run is going, or was killed and no run came after it |

Up to 0.2.0 `degraded` was called `incomplete`, and a Bandit or gosec that broke or left code unread did not
change the outcome.
`semgrep_failed_packs` and `dropped_registry_packs` (count and names) are in the summary. **Do not read
upstream's `total_files_scanned` as the number of files scanned**: it is the count of the first pack that
read any (1 in a scan of a repository with 9369 files); only its zero means something. Count Semgrep findings as `tools.semgrep` in the summary does, from `combined.sarif`: upstream's `scan_metrics.json`
adds up every pack's rows before deduplication and reads no level from the rule, so its totals are higher and its `error` count lower. Reports
are for human review.

## The secret

| Secret (default name) | Holds |
|---|---|
| `raptor/gateway-key` (only with `raptor_gateway_enabled`) | this instance's own gateway key (16 or more printable characters), a caller key in the gateway's spec scoped to the roles the site allows it |

Rotating it is changing the secret and converging: the env file is rewritten.

## Egress

Install and upgrade need the internet: the pinned clone from github.com, `pip`, the gosec (and, where
on, CodeQL) releases on github.com, the rules from semgrep.dev and, where on, the Snyk binary on
static.snyk.io. That is declared as one **optional** entry (`to: [internet]`); a site that lists
`internet` under `grants.egress.raptor.server` opts in, and removes the grant after the install.

**Or through a proxy:** `raptor_install_proxy: http://proxy.example.org` (with its port where it has one; empty by
default, no credentials in it) goes to git, pip, the tool downloads and the rule fetch, and to nothing else. It must
let the guest reach `github.com` and where it redirects downloads (`*.githubusercontent.com`),
`pypi.org`, `files.pythonhosted.org` and `semgrep.dev`. Debian's packages use the guest's own apt settings.

At run time a scan of a path or a bundle needs **nothing**. An allowlisted `repo:https://` target needs
its git host, a `host:` target that host, and the gateway, where it is switched on, only the health
hook. A manifest cannot name a site's hosts, so those rules are the site's own, by address, and should
list the same targets as `raptor_targets`.

## Hooks

| Hook | What it checks or does |
|---|---|
| `main` | validates, removes an old gateway key where the gateway is off, creates the user and directories, installs the packages, refuses to put an older release back, installs the wrapper and its configuration, marks the install unfinished, clones the pinned source, builds the environment, fetches the rules where the cache is not as recorded, scans the sample, and last records the installed release and takes the mark away |
| `readiness` | the inputs are valid and, with the gateway on, its key resolves in its form (preflight) |
| `health` | the last install was finished, the checkout is the pinned commit, the environment imports upstream's runtime and Semgrep is at the pin, the cached rules are as recorded, **the sample scan finds its finding** (no network needed), each tool is at its pin, the wrapper lists exactly the configured allowlist, and there is no env file, or, with the gateway on, one that is root's, 0600 and holds only the gateway variables, and the gateway accepts this instance's key for its model list (read-only; `raptor_probe_gateway: false` skips it) |
| `backup` | writes a fresh export, then a manifest naming the results and export directories (not the configuration directory, which holds the key) |
| `restore` | `-e raptor_restore_source=<snapshot>`: checks the snapshot, then adds its files to the results; an existing run is never overwritten |
| `upgrade` | validates a newer release and its commit and records it as pending; the playbook exports, then converges (re-clone, commit check, reinstall) |
| `export` | writes the open-format exit copy (below); before the first run there is nothing to export and none is written |

Run an upgrade with `-e raptor_target_version=<vX.Y.Z> -e raptor_target_commit=<commit>`
(`git rev-parse <tag>^{commit}`); it needs the install-time egress again. **Then set `raptor_version` and
`raptor_source_commit` in the settings to the same release**: a converge whose settings still name an
older one is refused, where it used to put the old release back without a word. It goes by
`/etc/hnx-raptor/installed.json`, which only the last step of a complete install writes, so after an upgrade
that broke off you can run it again or converge on the old settings. Until one of them has gone through,
`/etc/hnx-raptor/installing` is there and no run starts, because the source and the tools may be of two
releases. To go back from a complete one, remove
`<data root>/src` first. **Remove** exports the
results first, then deletes the env file (the key), the wrapper and the configuration; the data root
(with the export, and any bundles) and the service user are kept for the operator to archive or delete.

## Data

One dataset, `runs`, kept forever: every file under the results directory. The export
(`export/<stamp>/files/<key>` plus `listing.jsonl`: key, size, sha256, dataset) is staged in a sibling
directory and renamed into place, regular files only (a link or special file is skipped and counted),
never overwriting an earlier snapshot; the restore refuses a traversing key, a link, a second hard
link, an unlisted or altered file, a duplicate key and an empty listing before it writes. The key and
the allowlist are never in a snapshot. The restore runs as root, which reads the snapshot; every
write in the results directory is made as that directory's owner.

## Operator-owed, in the overlay

1. **The guest and its placement**: an isolated guest (8 vCPU, 32 GB, 100 GB), marked `isolated: true`
   in the selection's host, with the module's `server` role on it, whose guest record drops outbound
   traffic.
2. **`raptor_logical_id`** in the group variables for `mod_raptor_server`.
3. **The allowlist** `raptor_targets`, deliberately, the bundles it names, and the guest's rules allowing
   exactly its addresses and hosts.
4. **The way out for the install or upgrade**: the grant `grants.egress.raptor.server: [internet]` for
   that change only, or `raptor_install_proxy`.
5. Only for the gateway: `raptor_gateway_enabled`, `raptor_gateway_base_url`, the key
   `raptor/gateway-key` in the secret store and a matching caller key in the gateway's spec (a
   per-principal key, ADR-0045). For `validate` and the others also: the guest's way out to the gateway's
   address and port.

## Known limits

- Upstream's LLM modes are not offered (see "Models"). `understand`, `validate` and `patch` are this
  module's own, smaller than upstream's: no hypothesis stages, no exploitability score, no test of a patch.
  Callers are found by function name, so a context can show the wrong caller or miss one. Comments are
  blanked by rules per file type; outside Python these are simple ones and an unusual construct can slip by.
- Upstream says of itself that it is "not polished software" and mostly AI-generated; its
  `requirements.txt` pins versions but not hashes, so the environment is as reproducible as the
  pinned versions are, not byte for byte; the pin is the source commit. The rules are recorded, not pinned.
- A run has a time limit and one runs at a time, but no memory limit of its own and no place in the
  module's slice: it is a plain process of the service user.
- Upstream keeps files it could not parse in its own report; the summary does not count them.
- Standard-library wrapper, no TLS or SSO: access is a shell on the isolated guest.
- `host:` targets run upstream's `web` mode against a lab-owned application; point it only at systems
  the lab operates and at times the owner has agreed.
