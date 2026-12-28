---
summary: 'The conformance harness: one suite per capability run against any target, how mutants prove a suite can fail, adding a suite, and the X-10 exporter.'
summary_of: outline:sha256:c505d756852960b7
---
# Conformance harness

A capability is *replaceable* when a stranger can prove a replacement honours the same contract
as the incumbent, without reading either implementation.  The conformance harness is that proof:
one **suite** per capability, run against any **target** that implements the capability's
contract.  The same suite passes the in-memory fake, the incumbent product and the candidate that
replaces it.

```
conformance/protocols/   the contract: a small typing.Protocol per capability (+ error types)
conformance/fakes/       an in-memory implementation per capability, and its deliberately broken twin
conformance/suites/      the checks: SUITE, make_fake(), MUTANTS - one module per capability
conformance/<cap>/       test_conformance_<cap>.py: runs the suite under pytest (what invariant X-04 looks for)
conformance/targets/     example target files naming a real implementation
homelabnext/conform/     the harness: suite format, runner, targets, report, `hnx conform`, X-10
```

The reference page of each suite, [docs/capabilities/](capabilities/README.md), is generated
from these files (`hnx docs capabilities generate`; `hnx docs capabilities check` in `make check`
and CI): the Protocol operations and signatures, the data shapes and errors, the check table, the
fake, the target-file adapters with their product limits, and the integration steps.

## Running

```bash
hnx conform list                      # the eighteen capabilities (also: hnx conform --list)
hnx conform list --all                # plus the extended suites (backup, dns, edge, broker-tokens,
                                      # orchestration-features, migration, log-pipeline,
                                      # agent-runner)
hnx conform run object-store          # against the in-memory fake
hnx conform run all --out build/conform.json
hnx conform run secrets --contract-version 1.0     # the checks live at one contract version
hnx conform run secrets --target broken            # a defective fake: must FAIL, naming the check
hnx conform run object-store --target staging      # a real service, see "Targets" below
hnx conform mutants                   # prove every core suite catches its broken fakes
hnx conform mutants broker-tokens     # an extended suite's, named ("all" is the core ones)
hnx conform mutants --all             # every suite's mutants, the extended ones too
hnx conform report --json             # capabilities without a passing test
python -m pytest -q conformance       # the same checks under pytest, one test per check
HNX_CONFORM_TARGET=staging python -m pytest conformance/object-store
```

`hnx conform` needs a source checkout (suites live in `conformance/`); `--root DIR` points at one.
Exit codes follow the repository convention: `0` ok, `1` a check failed, too few checks executed
(or a capability has no passing test), `2` misconfiguration (including a `--check` id no suite
has, a waiver the suite cannot honour, a `--contract-version` above the suite's or one no check
names, a `builtin:` other than `fake`, `broken` or
`broken:<mutant>`, or an adapter missing an endpoint or credential), `100` the run could not be
measured (the subject could not be built, for example the service is unreachable - neither a
pass nor a failure).  When several capabilities run (`run all`, `report`), each gets a verdict
(`pass`, `fail`, `misconfigured`, `unmeasured`) and the exit code is the first of `1`, `2`,
`100` that any verdict calls for: one real failure exits `1` however many others could not be
measured, so an outage never hides a failure.  An adapter's missing setting is recorded for its
capability and the others still run.  `--out` creates its directory.

`hnx conform run` fails a capability that executed fewer than six checks (or, with `--check`,
none of the selected ones): skips do not count, so a subject on which everything skips cannot
pass.  Under pytest, each `conformance/<cap>/` module also has a `..._enough_checks_executed`
test for the same reason.

## What a suite is

```python
from homelabnext.conform.core import Mutant, Suite

SUITE = Suite("object-store", "S3-like blobs", "conformance.protocols.object_store:ObjectStore")


@SUITE.check("put-get-roundtrip", "bytes written are the bytes read back")
def _(store):  # the subject: any implementation of the Protocol
    store.put("b", "k", b"x")
    assert store.get("b", "k") == b"x"
```

* A check is a function of the **subject**.  It passes by returning, fails by raising
  `AssertionError` (the message is the evidence) or when the subject raises something unexpected.
  A check never raises into the runner.
* **Skipping is the suite's decision, never the subject's.**  Only a check declared
  `skippable=True` may raise `Skip(reason)`, and only from the suite module itself.  A `Skip`
  that comes out of the subject (an adapter that raises the harness's own exception), or from a
  check not declared skippable, is a **failure**.
* Every check gets a **fresh subject** from the target's factory; subjects with `close()` are
  closed.  Real-service adapters give each subject its own namespace so checks stay independent
  (`conformance.suites._util.uniq()` and `HNX_CONFORM_NONCE` namespace what a check creates).
* **Severity.** `must` is part of the contract: a failure fails the capability.  `should` is
  expected behaviour: it is reported, and fails the run only with `--strict`.  A `must` check can
  never be waived.
* **Features.** Optional abilities are a set of names on the subject or in the target file, of
  two kinds.  *Product* features (`streaming`, `embeddings`, `wildcards`, `metadata`) describe
  what the implementation offers: a check with `requires=[...]` is skipped, not failed, when one
  is absent.  *Test hooks* (`clock-control`, `fault-injection`, `approval-control`: an
  approver's decision on a pending request, `decide_request(request_id, verdict)`) only let the
  suite reach a state:
  a `must` check that needs an undeclared hook is **`untested`**, which fails the capability like
  a failure, so not declaring a hook is never a way around a MUST.  The product decides first: a
  check that needs both a product feature and a hook skips when the product feature is absent
  (a target without `admission` has no capacity for a killed worker to leak), and is
  `untested` only when the product is there and the hook is not.  Security properties do not
  hide behind a hook at all: token and lease expiry use `tick()` when the subject has it and
  otherwise wait in real time (a one-second ttl).  Skips never count as a pass of anything.
* **Waivers.** A target may waive a `should` check with a written reason; the report shows it.
* **A second subject.** A check about two of them (an export imported into another store) takes
  one with `homelabnext.conform.core.another_subject(subject)`, from the same factory.
* **The `portable` checks need throwaway stores.**  `import_` replaces all a store holds, so these
  checks (in every suite that has them) write only into a store whose adapter
  has `disposable = True` and that shows nothing through its contract; else the check fails as
  *not proved*.  An adapter takes `disposable` from its target's settings and never sets it by
  default.  The look alone is no protection: a contract does not list all a product can hold.  The
  other checks of a suite do write into any store they are given, beside what is there.  A factory
  that cannot make a second such store leaves the two-store checks not proved.
* **Real products that can leave.**  The `s3`, `openbao` and `dns_zone` adapters in
  `homelabnext.conform.adapters` have `export` and `import_` when the target's `config` sets
  `portable: true` (add `portable` to the binding's `features` too); `disposable: true` marks a
  throwaway store for the checks.  To move a real store, name what is to move: S3
  `bucket_prefix` (`""` for every bucket the key may list), OpenBao `scratch: false` and
  `namespace`, DNS `zone`.  A per-run prefix or a scratch namespace without `disposable` is
  refused.  **An import removes what the export does not hold** (every other bucket under the
  prefix, so all of them when `bucket_prefix` is empty).  An export needs `export_ceiling: red`
  (below).  Two settings guard a mistyped name, the
  same in all three: an export that found nothing is refused without `allow_empty_export: true`,
  and on a store that is not `disposable` an import that would remove anything is refused before
  the first write, with the number and the first names, without `allow_removal: true`.  The importing OpenBao store needs `identity_file` (its `age` key).  What each leaves
  behind and refuses is in its module text, on the capability's page.  None has been run against
  a real server.
* **An export goes only to a place that may hold it** (ADR-0040 decision 6, ADR-0033).  These
  three adapters refuse `export` before they read anything unless the target's `config` sets
  `export_ceiling`.  Their contracts show no TLP labels, so an export is `red`, a sealed one too,
  and only `export_ceiling: red` lets one through.  The setting says what the place you pass as
  the destination may hold; the adapter cannot check that.  The fakes do not check it.  Checklist
  X-14 (`homelabnext.conform.portability`) reports each stateful slot as there, waived
  (`tools/slot_exports.yml`), broken or missing.
* **A manifest is not a signature.**  It and an export's index catch damage (a file cut, changed
  or missing), not a person who rewrites both.
* Each suite has 6 to 24 checks, at least six of them `must`: one check per clause of the
  Protocol docstring, so a suite says something and a failure names what broke.  The ceiling
  keeps a suite one readable file and a run against a real service short; a contract with more
  clauses than that is two capabilities.  Do not fold a second clause into an existing check to
  stay under it: a check named for redaction that also fails when a deferred run is broken sends
  the reader to the wrong place.
* Errors are the Protocol's own exception types.  An adapter translates its client library's
  errors into them; that translation is part of what is being proved.

## Contract versions

Every suite has a `version` (`MAJOR.MINOR.PATCH`, `1.0.0` for most of them); its first two
parts are the **contract version** ([ADR-0041](adr/0041-capability-contracts-are-versioned.md)).  A check
says where it sits in that history, and a protocol module does the same for its members, data types,
fields and constants:

```python
SUITE.check("delete-is-idempotent", "...", since="1.1")  # arrives at 1.1
SUITE.check("old-listing", "...", until="2.0")  # removed at 2.0
SUITE.check("quota", "...", severity_since={"should": "1.0", "must": "1.3"})  # raised at 1.3
SINCE = {"ObjectStore.delete": "1.1"}  # in the protocol module: qualified name -> version
UNTIL = {"ObjectStore.old_list": "2.0"}
```

**A new data type, field, enum member or constant** needs its tag in the same `SINCE` map of the protocol
module the suite names, or it changes every frozen version and the gate refuses it:

```python
SINCE = {
    "ObjectLock": "1.1",  # a data type or exception, by class name
    "ObjectInfo.tier": "1.1",  # a field of a data type, or a member of an enum: Type.name
    "MAX_PART_BYTES": "1.1",  # a constant of __all__
}
```

The surface of an older version leaves them out, so it stays as it was frozen. A method of a data type is
`Type.method`. What arrives in a minor must not break a caller of the one before: a field needs a default and
stands last or is keyword-only, and a new exception derives from one the older version already has. Otherwise
it is a new major. An attribute a Protocol inherits is a member like its own. `UNTIL` takes the same names. A new name inside a set
constant cannot be tagged.

`hnx conform run CAP --contract-version X.Y` runs
exactly the checks whose `since` is at most `X.Y` and whose `until`, if any, is above it, each at
the severity it has there (`CheckSpec.severity_at`).  `testing.satisfies_protocol(subject, suite,
version)` is the protocol check at that version: a member newer than it is not required, one it
has already removed is not either.  Without the option a run is made at the suite's newest
contract version.  A version above `Suite.version`, not `MAJOR.MINOR`, or that no `since` names
(`versions.minors`), that the lock lacks or marks `removed`, is misconfiguration, exit `2`.
Each run in the JSON result and each capability in the report carries `contract_version`,
`suite_version` and `suite_digest` (the suite's import closure; `suite_sha256` stays the file's hash), all optional
fields of `homelabnext.conform.report/1`, so an older report still reads.  The first tags are `1.1`: the `trace-context` and `run-budgets` checks of `inference`, and the fleet stop, run budgets and run traces of `orchestration` (`FleetStop`, `Budgets`, `Tracing` and nine `orchestration-features` checks); every other check is `1.0`.

### The CI matrix

CI runs each implementation in this repository at every contract version it claims
(`versions` in its target), once per claim.  `homelabnext/conform/matrix.py` gives each target file
to one CI job, or names why no job can run it; a test fails on an entry in no job or in two.

```sh
hnx conform matrix                        # every claim and its job
hnx conform matrix run --job precheck     # the in-process claims (make conform-check runs it)
hnx conform run inference --target FILE --claimed     # at every version that target claims
```

The other jobs use `--claimed` or, in a module test with a stand-in server, `claimed_checks`.
The fake is run at every minor the lock holds, and each mutant must be caught at every version
held, of any major, that runs its check.  A report (and invariant X-10) runs a target at the versions it claims; its
entry carries the newest one, and when there are several, `versions` with what each showed.

### The lock

`conformance/versions/<capability>.json` ([schema](../schemas/conform/contract_versions.schema.json)) holds one
entry per contract version: the surface extracted from the code at that version (checks, protocol members,
data types, constants, features, schemas; no documentation), its status (`live`,
`deprecated`, `removed`) and a list of patch records `{patch, suite_digest, closure, date, retroactive}`.
`suite_digest` covers the suite's whole in-repository import closure (its protocol, helpers such as `_util`,
fakes, any `homelabnext` module it reaches, but not `homelabnext.conform`), hashed as syntax trees with
docstrings removed, so a helper edit changes every suite that imports it and a comment edit changes nothing.

```
hnx conform versions list [CAP] [--json]    # versions, statuses, newest patch; exit 1 if a lock lags Suite.version
hnx conform versions freeze CAP | --all      # write or extend a lock; never rewrites an entry or record
```

`freeze` refuses a changed surface (that is a new contract version) and a changed digest without a higher
patch in `Suite.version`. While two majors are held, one module serves both, so `freeze` also gives the newest
minor of each older major a patch record.

`tools/contract_check.py` (`make gates`) judges every change against the lock. With `--base` it also refuses
a mutant of the base that is gone, or fails another check, while a version still held runs its check;
a renamed mutant is a deleted one and a new one. A `NOTE` line, which fails nothing, reports a new minor or
major that a patch or a minor would have covered.

### A new major, deprecation and removal

Major N+1 lands in the same suite and protocol. What it removes stays, tagged `until="N+1.0"` (checks) or
listed in the protocol's `UNTIL` map (members); a changed signature is a new member (`since`) and an `until` on
the old one. Tagging leaves the frozen N.x entries as they were. In the release that first ships N+1, set N's
lock entries to `deprecated` with `deprecated_in: <release>`: they run as before, the result and the report
say `deprecated`, and the module loader warns of a `requires`, `prefers` or claim that names one.

N is marked `removed`, and its `until`-tagged code deleted, in one change. `tools/contract_check.py` refuses it
unless a dated release after `deprecated_in` is in `CHANGELOG.md`, 30 days have passed since `deprecated_in`,
and nothing in the tree names major N. A release with no date, one dated in the future or one named twice is an
error. Only with `--base` does it also refuse a step from `live` to `removed` in one change, and a new or
changed `deprecated_in` older than the base's newest release. A
removed version does not run, and the loader refuses a module that names one.

```
hnx conform versions consumers CAP --major N [--json]   # requires, prefers, claims, target files; exit 1 if any
```

## Targets

A target maps capabilities to adapters.  `fake` and `broken[:MUTANT]` are built in.  Anything
else is a file (YAML or JSON).  A spec containing `/` or ending in `.yml`, `.yaml` or `.json` is a
path (`./staging.yml` for a file in the current directory); a bare word is a *name*, resolved
only from `conformance/targets/NAME.yml` and then `$HNX_CONFORM_TARGETS` - never from the current
directory, so a stray file there cannot stand in for a named target:

```yaml
name: staging
capabilities:
  object-store:
    adapter: my_adapters.s3:make_store     # callable(**config) -> subject
    config: {namespace: conformance}       # keyword arguments; never a raw URL
    features: [metadata]
    waive: {list-unicode-keys: "backend normalises keys"}   # SHOULD checks only
    versions: ["1.0"]                      # contract versions claimed
```

`versions` lists at most one minor per major, the highest the implementation meets
([ADR-0041](adr/0041-capability-contracts-are-versioned.md) decision 4). The harness does not read
it yet. The targets and modules in this repository must declare it (`tools/contract_check.py`); a
site's own files may leave it out. `hnx modules check --site ... --reports report.json` warns about
a required version no report proves ([how a swap works](modules/swap-flow.md)).

**Contract version claims** ([ADR-0041](adr/0041-capability-contracts-are-versioned.md) decision 7).
A swap's re-check holds the incoming provider's claim (`contract_versions`) against the version each
dependant asks for: an unmet requirement blocks (`checks.version: fails`), an unmet preference falls
back. The cutover gate takes conformance reports (`reports=`) and refuses a required version that no
report proves: the report ran the incoming provider's adapter at that minor or a higher one, its
`suite_digest` is a patch record of the version's lock, and it passed every MUST check. A report
made before reports carried a version is "not judged" and proves nothing. A provider with no claim
is read as `1.0`; a `provisional` one claims nothing. An unmet requirement is refused for this
repository's modules and a warning where the site's own are involved (its module asks, or its
provider declares no claim; behind a `provisional` provider it is "not judged"). A site's claim of a
version no lock holds is a warning too. The wheel carries the locks. Two providers behind one shared adapter cannot be told apart
by a report.

A target file is validated against `schemas/conform/target.schema.json` before it is used, and
`capabilities.yml` against `schemas/conform/capabilities.schema.json`: a key either schema does not
name (`confg:`, `capabilites:`) is refused with exit `2`, not ignored.

The adapter module must be importable (`pip install` it or put its directory on `PYTHONPATH`).
It resolves its own endpoint through the registry resolver (ADR-0002), reads credentials at call
time, and never holds a secret in a `repr`.  The same suite then runs unchanged:

```bash
hnx conform run object-store --target staging
```

**Trust model.**  Conformance assumes an *honest* adapter.  The adapter is imported and runs in
the harness's process with the harness's permissions: the suite proves that an implementation
meets the contract, it is not a sandbox, and it cannot catch an adapter written to deceive it
(one that patches the harness, inspects the suite, or prints a fake report).  Review an adapter
like any other code you run.  To make a result attributable, every run and report records its
provenance: the sha256 of each suite file, the git SHA of the checkout (when there is one) and
the adapter's dotted path and module file (`provenance` in `run --json` and in each report
entry, `git_sha` at the top of the report).

`conformance/targets/lake-iceberg.yml` is a worked example: the real Iceberg lake adapter on a
temporary SQLite catalog passes the same `lake-query` and `lake-catalog` suites as `FakeLake`
(`pip install 'homelabnext[lake]'`).  Without the extra the run is `could not measure`, not a
failure.  From Python: `homelabnext.conform.run("object-store", {"adapter": "pkg.mod:factory"})`.

## The capabilities

The <!-- hnx:gen:fact:capability-count-word -->eighteen<!-- /hnx:gen --> names are fixed by `docs/interfaces.md`.  Contracts that already have a library
(lake, notify, records, detections, context, projects) reuse it; the rest are the Protocols in
`conformance/protocols/`.

| Capability | Contract (Protocol) | Properties the suite pins |
|---|---|---|
| `lake-query` | `LakeClient` read side | bound parameters (many injection shapes, two placeholders, verbatim round trip), ordering, no duplicate rows, UTC instants, struct columns, errors |
| `lake-catalog` | `LakeClient` write/catalog side | idempotent replay, content-key dedup, atomic rejection, naive timestamps refused, source marks |
| `object-store` | `ObjectStore` | round trips, binary safety, etag tracks content, ordered paginated listing, `..` keys never escape, bucket isolation, error types |
| `inference` | OpenAI-compatible client | models list, requested model echoed, 4xx for unknown models, determinism, streaming, embeddings |
| `fast-classifier` | `Classifier` | label only from the offered set, confidence in [0, 1], determinism, no guessing |
| `notify` | `Sender` + `NotifyTarget` | exactly-once delivery, fidelity, one page per state change, one recovery, failed send retried |
| `cases` | `CaseStore` | dedup, promotion links, dismissal needs a reason, status machine, closed cases reject notes |
| `events` | `EventBus` | order, ack/nack, bounded redelivery, DLQ, msg-id dedup, independent durables, at-least-once across a consumer restart, settle once |
| `orchestration` | `Orchestrator` | idempotency key runs once, bounded retries, cancel, isolation |
| `broker` | `Broker` | per-command allowlist, validated arguments, one audit record per call, secret arguments redacted by schema on every outcome, handler errors opaque, deferred requests bound to their caller (another caller's read, run or cancel is `Denied` with reason `not-request-owner` and audited) |
| `secrets` | `SecretStore` | versions, leases (expiry, unknown ids, ttl > 0), **no value in any error, cause chain, traceback or repr** |
| `idp` | `IdentityProvider` | forged (splice, alg=none, empty or tampered signature), altered, expired, revoked and garbage tokens are always `InvalidToken`, on JWTs and compact tokens alike |
| `records` | `RecordsTarget` | validated notes, agent lane only, never overwrite, completion of approved notes only and all-or-nothing, `..` names refused on every verb; 1.2 (feature `lifecycle`, `RecordsLifecycleTarget`): tasks, holds, findings, the ledger, recalls, a person's decisions and each refusal, and an export that keeps every event |
| `detections` | `DetectionTarget` | must-fire fire, must-not-fire stay silent, deterministic, no mutation |
| `context` | `ContextStore` | mandatory exact scope (nothing outside it as a hit, snippet, error or relation path), inactive records excluded, relation outranks keywords, deterministic order with ties by id, budget prefix, re-index replaces, delete removes, hostile text, byte-exact content and digest |
| `projects` | `ProjectStore` | the board rules (a step belongs to an open project, a project closes in the same write as its last step and stays closed, a finished item carries a result, blocks hold), UUIDv7 uids, idempotent create by external key, optimistic versions (a stale one conflicts, every change adds one), a complete change feed, links that resolve, no cycles; also proved on OpenProject over a recorded fake (`tests/projects`) |
| `codemode-executor` | `CodeExecutor` | one program per fresh sandbox (ADR-0031 decision 5), in the vocabulary of `schemas/codemode`: no connection or name lookup but the broker endpoint (served where the executor declares, `broker_bind`), no caller environment, files or token in the sandbox environment, CPU, resident-memory, wall-clock and output caps end the run as `limit` naming the cap, the call cap refuses a call as `call-cap-reached`, nothing survives into the next run, an oversized value comes back as a truncated prefix of its pinned JSON, errors are `{kind, message}` with a bounded single-line message, a denial's reason reaches the program, a pending call pauses the run however the program catches it, programs over 65536 characters or not UTF-8 text are refused; the client-side pause and call cap are behaviour, the broker's refusal on the token (CM-5) is the enforcement; checks hold their programs per language and a declared language without one is untested; the reference fake forks each run from a warm process and puts it behind an audit hook, test-only and not a boundary |
| `codemode-runner` | `CodemodeRunner` | the handler of `codemode.execute` (ADR-0031 decisions 2, 6, 7 and 10), asked through the broker as an agent: a result that is the `schemas/codemode/execution_result` (the actor, the program's code digest, every call with its request ids, printed output as single lines), a broker refusal reaching the program as `broker.Denied` with the broker's reason and recorded as a denied call (with request ids once the broker built the request, none for a token refusal), a `journal_step` record of every call the broker answered with a request id, a submit pausing the run with `pending` naming it and nothing sent after, a resume answering journalled steps from the journal (`replayed`) and running the paused request by its id without sending a journalled step again, a resume refusing a call that differs from the journal's, a denied pause told to the program as `request-denied`, and the broker's `call-cap-reached` ending the run `limit` (`calls`); proved over the fake broker and the reference service (`broker-reference`), with the forking test executor |

Extended suites (listed with `--all`, not among the eighteen; each has a contract page like the
core ones): `backup` (immutable snapshots,
verified restores, retention), `dns` (zone semantics the registry's aliases rely on), `edge`
(reverse-proxy routing and forward-auth hygiene), `broker-tokens` (the broker's Code Mode tokens),
`migration` (a stateful slot's export and its validated `import_`: the import MUST of ADR-0027
follow-up 7, see [modules](modules/data.md#data-and-lifecycle-safety)), `log-pipeline` (the runtime
label the model-runtime detections match, from the guest model's table and the observed address,
and the TLP label the lake stores, from the route's declaration, never the event's own; see
[log pipeline](log-pipeline.md)), `agent-runner` (the `agent-runtime` slot's contract, ADR-0051:
a session spec in, a usage stream and an answer out, classes from typed signals with the gateway
corroborating what it records, the run's key and trace on every call, servers only from the
grants file, the gateway pinned outside the spec, a bounded stream; its fake is the reference
runtime under the development launcher, `conformance/fakes/agent_runner_launcher.py`. A
provider's target supplies only its runner body's argv and `exit_classes`
(`adapter: conformance.fakes.agent_runner_launcher:make`) and so runs under the reference
launcher, which a launcher's own target certifies: no target can skip the checks of the
launcher's rules) and
`orchestration-features`, then `endpoint-forensics` (the fleet, and hunts from an allow-listed catalogue: an artifact outside it
refused before the server is asked, one hunt per caller's key and a limit a day, pages per source with a stated cut and whether the hunt is settled; its subject carries seeding hooks, so a
live server is not a target), `ioc-enrichment` (one observable analysed at a TLP label: nothing sent above an analyzer's
maximum, the submitter's ceiling raising the job, no unfinished job read as an answer), `cti-graph` (bounded queries of an intel graph that cannot write: read-only proved in each
call, every cut said, labels as the graph says them now, a STIX 2.1 export), and `threat-intel` (reading a threat-intelligence platform without
losing an indicator: lookup, changed since a mark, a STIX 2.1 export, labels never loosened; its
subject also carries the hooks that add and withdraw records, so a live platform is not a target; the same holds for `cti-graph` and `ioc-enrichment`).
`orchestration-features` holds the optional features of the `orchestration`
contract (clauses f-j): priority ordering (a SHOULD, needing a reported limit), shadow runs on the
shadow lane only with one unfinished per job, placement constraints (tags, minimum context,
exclusive), local-only jobs never re-run on cloud, a run list with each run once in its
state, the fleet stop, run budgets, run traces and authentication. Each of its checks requires its own feature, so a target that declares none of them skips
the suite ([orchestration-controller.md](orchestration-controller.md)). It is a suite of its own
because the `orchestration` suite would reach the 24-check ceiling with these checks. Its priority check is a
`should` (ordering is observable only while one slot is free), so its defect, a queue served first
come first served, is pinned by a test (`tests/conform/test_conform_orchestration_features.py`)
rather than registered as a mutant.

## Proving the suite can fail: mutants

A test that cannot fail proves nothing.  Every suite module defines `MUTANTS`: deliberately
defective fakes (the lake returns duplicate rows, notify sends twice, secrets leaks a value in an
error, the broker audits secret arguments, ...), each mapped to the check that must catch it:

```python
MUTANTS = {
    "error-leaks-value": Mutant(
        LeakyErrorSecretStore,
        "errors-never-contain-values",
        "the invalid-path error echoes the submitted values",
    )
}
```

`hnx conform mutants` (the core suites; name an extended one to run its own, or pass `--all`
for every suite) and
`tests/conform_sweeps/test_conform_mutants.py` (every suite, extended ones included) assert each mutant is
caught **by that check**, and for the newer suites (`ONLY_ITS_OWN` there: `agent-runner`, `broker-tokens`, `codemode-executor`,
`codemode-runner`, `log-pipeline`, `migration`, `orchestration-features`, `threat-intel`, `cti-graph`, `ioc-enrichment`) by that check alone, so a regression in a suite shows up as a named check, not as silence.  The named check
must be a `must` that always executes against the mutant (not `skippable`, and every feature it
`requires` declared by the mutant: `Mutant(..., features=frozenset({"admission"}))` says what the
mutant's factory supports, and the mutant runs with those declared): a mutant caught only by a
check that can skip proves nothing about a target on which it skips, and the report counts it as
not caught.  Each conformance gap fixed in a suite ships with the mutant that reproduces it.

**Model the Protocol's clauses, not only the defects you expect.**  A suite that pins only what
its own mutants model passes anything else: a review wrote sixteen defects, each breaking one
sentence of a Protocol docstring, and every one passed its suite - a broker whose `submit` skipped
the allowlist (anyone could queue any command and run it as its owner), an event bus whose stale
`ack` swallowed the live redelivery's `nack` (the reference fake itself did this), records whose
`approve` overturned a denial, secrets that read version `0` as the latest or deleted only the
newest version, an identity provider that matched scopes as substrings, an object store whose
`delete` reached every bucket.  So, when writing or reviewing a suite:

* walk the Protocol docstring sentence by sentence and name the check that fails a subject
  breaking it;
* a second way into the same operation (the broker's `submit`/`run` next to `call`) gets every
  gate the first one has;
* probe the boundary values the type allows, not only the obvious bad one (version `0` and `-1`
  as well as `9`; a `nan` or `inf` ttl as well as `-5`);
* write state twice before checking it is all gone, write it again after deleting it, and change
  what the caller handed over after the call (and what a call handed back);
* name the error a refusal raises, and check that each way in leaves the audit record the
  Protocol promises, refused or not;
* a clause about concurrency (records: "a decision is atomic") is checked with
  `conformance.suites._util.interleavings`: an unpaused run finds the lines of the subject's own
  package (wherever it is installed) and a few of the other source it calls; then, for each line,
  one operation is stopped before it and the other runs whole in between.  The same schedules run
  every time, and a wait only decides when to resume a paused operation, never a verdict.  It
  catches a check-then-act window inside one operation; it cannot catch a race that needs both
  operations preempted (a lock file taken by check-then-create), one behind a network call, or
  one in code it does not trace, so such a check is a `should` that says so, and a run with
  nothing to pause at is "could not judge", not a pass.

A second review of the tightened suites found seventeen more (a broker that kept the caller's
argument mapping and so ran what was changed after validation, a stale `term` that dead-lettered
the live redelivery, a namesake that replaced an approved note, a secret history revived by a
`put` after `delete`, a space-delimited scope claim that turned `"read admin"` into `admin`, a
flat `bucket+key` namespace), and a verify pass of those fixes thirteen more (WorkQueue retention,
a dead-letter list in client memory, a crash loop the reference fake never dead-lettered, a
cached lease shared between holders, a scope gate reading the unverified payload, form-decoded
and case-folded keys, a dotted flat key space, redaction by a name guess, a refusal echoing the
value it refused) plus six racy records deciders.  Each plausible defect is registered in its suite's `MUTANTS`, the one table of
broken fake -> the check that must fail it; `tests/conform_sweeps/test_conform_protocol_mutants.py`
keeps the record, by name, of which ones review found.

### How to review a suite

A review writes subjects that break one clause of the Protocol each and runs them through the
suite.  An escape is a finding, but not every escape is worth a check.  **The stopping rule:** an
escaped mutant ranks above a nit only if it models a behaviour that a real adapter for that
product class plausibly ships - name the product, the configuration or the common pattern it
models (JetStream's WorkQueue retention, a case-insensitive filesystem under a directory store,
an HTTP front end that form-decodes keys, a logging filter that redacts by name).  A contrived
mutant - one that breaks the clause in a way no implementation would by accident - is a nit:
note it, and do not grow the suite for it.  Only plausible mutants are registered in `MUTANTS`.

Judged contrived in the verify pass, and so not registered: a provider that compares scopes after
NFKC normalisation (the scope grammar is now printable ASCII, so `scope-enforced` refuses the
fullwidth form anyway), and a `Denied` that carries the refused request as an attribute (already
caught).  The records deciders it wrote are plausible, but `decide-is-atomic` is a `should`, so
they are pinned by tests rather than as `must` mutants.

The suites cover the protocol, not the handler behind it.  The broker's `ArgSpec` checks the
shape of arguments, not their content: a validated `str` is still untrusted caller input, and the
command handler is the trust boundary (`conformance/protocols/broker.py`).

## The exporter and invariant X-10

`hnx conform report --json` emits `homelabnext.conform.report/1`:

```json
{"schema": "homelabnext.conform.report/1", "target": "fake", "ok": true,
 "verdicts": {"pass": 18, "fail": 0, "unmeasured": 0, "misconfigured": 0},
 "capabilities": {"secrets": {"suite": true, "passing": true, "verdict": "pass", "executed": 11,
                              "failed_must": [], "mutants": [{"name": "...", "detected": true}],
                              "provenance": {"suite_sha256": "...", "tree_sha256": "...",
                                             "git_sha": "...", "dirty": false,
                                             "adapter": "builtin:fake"}}},
 "capabilities_without_passing_test": []}
```

`verdict` is `fail` for no suite, a failing `must` check, too few checks, or a mutant not caught
(or none to catch); `unmeasured` or `misconfigured` only when nothing else failed.  Provenance
says what produced a result: `suite_sha256` hashes the suite file, `tree_sha256` every `.py`
file under `conformance/suites`, `protocols` and `fakes` (the shared check code a suite imports),
`dirty` whether the checkout had uncommitted changes (so `git_sha` alone does not name the code
that ran), and an adapter binding also records `adapter_file` and its `adapter_sha256`.

A capability has a **passing test** when its suite exists, executes at least six checks, has no
failing `must` check, and (on the `fake` target) catches every one of its mutants.  Capabilities
named in `capabilities.yml` but lacking a suite are listed too.

`capabilities.yml` at the repository root is the list of capabilities this tree declares (the eighteen
names, one per line under `capabilities:`).  One reader validates it
(`homelabnext.conform.registry.declared_capabilities`): the `capabilities` key must be present
and hold a non-empty list of distinct names, or the report exits `2` and X-04 and X-10 report
an error, never a pass with nothing tested.  The exporter, the graph and invariants X-04 and X-10 read it, so a
deployment that adds a capability adds it there and must then ship its suite, or the report and the
invariants go red.  It is a source-tree file: the wheel does not carry it (without it the exporter
falls back to the built-in eighteen).  `make conform-check` (`tools/conform_coverage.py`) runs
`hnx conform list` and `hnx conform report --json` and fails if any blocking capability lacks a
passing test. The report leaves out the capabilities of frozen or experimental components
(`homelabnext.conform.registry.EXPERIMENTAL`, the `conform` lists of `tools/experimental.yml`:
`codemode-executor`, `codemode-runner`; `projects` stays blocking because it also checks the OpenProject
adapter) unless one is named with `--capability`, and
records them under `experimental_skipped`, so a frozen suite blocks neither the gate nor X-10;
`make experimental` runs `hnx conform report --capability` for each; `make conform` runs every core suite against the built-in fakes (`hnx conform run all`; the
extended suites run under pytest), and the nightly workflow (and CI's `lab-in-a-box` job, on a
pull request that can affect the stack) runs `hnx conform run all` after the lab-in-a-box smoke.

`homelabnext/conform/plugins/x10_conformance.py` is the invariant plugin **X-10, "every
capability has a passing conformance test"** (pillar X; X-04 only asks that a test file
exists).  It runs `hnx conform report --out FILE` and fails naming each capability and why.  It
reads the report from that file, never from the process output (an adapter can print anything),
requires the `homelabnext.conform.report/1` schema, and reports *could not measure* when the
verdict and the exit code disagree.  Register it with the
entry point `x10_conformance = "homelabnext.conform.plugins.x10_conformance:register"` in group
`homelabnext.invariants.checks`, or run `hnx invariants run REGISTER --plugins-dir
homelabnext/conform/plugins`, and add a criterion with `evidence: plugin` and `plugin: X-10`.
Set `HNX_CONFORM_TARGET` to run the invariant against a real target.

## Adding a capability suite

1. **Contract.** Add `conformance/protocols/<name>.py`: a `typing.Protocol`, the error types,
   and a docstring stating the rules in prose.  Reuse a library Protocol when one exists.
2. **Fake.** Add `conformance/fakes/<name>.py`: an in-memory implementation with a `features`
   set, injected clocks, no network.  Add the broken twin(s) next to it.
3. **Suite.** Add `conformance/suites/<name_with_underscores>.py` with `SUITE`, `make_fake()` and
   `MUTANTS`: 6 to 24 checks, at least six `must`, each with an id (`kebab-case`), a one-line
   summary and a precise assertion message.  Test errors and negative cases, not only the happy
   path.
4. **Wire it.** Add the name to `CAPABILITIES` (core, only by changing `docs/interfaces.md`) or to
   `EXTENDED` in `homelabnext/capability_names.py`; add
   `conformance/<name>/test_conformance_<name>.py` (copy any sibling); for a core capability add it
   to `capabilities.yml`.
5. **Prove it.** `python -m pytest -q tests/conform conformance` must pass: the fake passes with
   no skips, each mutant is caught by its named check.  A new check ships with a fake update in
   the same change (`docs/interfaces.md` section 6): checks are never removed, only added.

## Findings recorded while building the suites

* The DuckDB-backed lake adapters return `time` columns as naive UTC datetimes while `FakeLake`
  returns aware ones (documented in `homelabnext/lake/duck.py`).  The contract therefore pins the
  *instant* (aware UTC, or a naive wall time that is UTC), not the Python type.
