# SPDX-License-Identifier: Apache-2.0
"""Additive-evolution: a v1.0 document must validate against every v1.x schema."""

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
KNOWN = sc.known_ids(ROOT)
OWNED = ["ids", "events", "records", "registers", "platform"]
SCHEMAS = [
    p
    for p in sc.schema_files(ROOT, OWNED)
    if p.relative_to(ROOT / "schemas").as_posix() != "platform/service.json"
    and not sc.is_draft(json.loads(p.read_text()))
]
#: schemas still drafts (x-draft; the module loader already reads some): no frozen baseline, free
#: to change, even after their ADR is accepted, until a reviewed change freezes them; joining or
#: leaving this set is a reviewed change
DRAFTS = {
    "status/answers.schema.json",  # ADR-0072 part 1: nobody has read the file for real yet
    "status/case_alerts.schema.json",  # ADR-0072 part 2: no exporter runs it for real yet
    "agent/run_pack_request.schema.json",  # ADR-0068 step 2: no controller sends it yet
    "agent/run_pack_result.schema.json",  # ADR-0068 step 2: no controller reads it yet
    "agent/run_report_outcome.schema.json",  # ADR-0068 step 4: no controller reads it yet
    "agent/run_report_request.schema.json",  # ADR-0068 step 4: no controller sends it yet
    "events/agent.memory.consolidated.schema.json",  # ADR-0050: emitted from step 7
    "agent/task_eval.schema.json",  # ADR-0047 step 10: draft until the runner mode has used it
    "events/agent.handoff.requested.schema.json",  # the agent event triggers design: no producer ships yet
    "broker/risk_policy.schema.json",  # ADR-0054: the broker does not serve it yet
    "broker/auto_decide.schema.json",  # the auto-decide plan, rung 2: nothing acts on it yet
    "conform/contract_versions.schema.json",  # ADR-0041: the contract lock, draft until the gate (PR 5)
    "registers/cutover_row.schema.json",
    "registers/cutover_revocation.schema.json",
    "registers/adr_index.schema.json",  # the hub's app does not read it yet
    "registers/agent_roster.schema.json",
    "platform/module.schema.json",
    "platform/lake_table.schema.json",
    "platform/module_selection.schema.json",
    "platform/slot.schema.json",
    "platform/module_swap.schema.json",
    "platform/interface.schema.json",
    "platform/module_lock.schema.json",
    "platform/export_manifest.schema.json",
    "platform/module_inventory.schema.json",
    "platform/novelty_spec.schema.json",
    "platform/ai_answer.schema.json",
    "platform/gateway_config.schema.json",
    "platform/orchestrator_profile.schema.json",
    "ocsf/novelty_finding.v1.json",
    "codemode/execution_request.schema.json",
    "codemode/execution_result.schema.json",
    "codemode/token.schema.json",
    "codemode/journal_step.schema.json",
    # the phone app's data: draft until the owner has decided the ADR-0013 amendment
    "status/app_brief.schema.json",
    "status/app_home.schema.json",
    "status/app_projects.schema.json",
    "status/app_reading.schema.json",
    "status/app_request.schema.json",
    "status/app_requests.schema.json",
    "status/app_site.schema.json",
    "status/agent_answers.schema.json",  # what a sent agent found, draft until it has run for real
    "status/approved_items.schema.json",  # the record of the page "Approved, not done yet"
    "status/brief.schema.json",  # PRJ-074: the daily brief document, draft until it has run for real
    "status/fleet_record.schema.json",  # ADR-0035, its first step
    "status/lab_map.schema.json",  # the layout of the page "Lab map"
    "status/file_results.schema.json",  # the file behind the page "Files handed in"
    "status/attack_tests.schema.json",  # the file behind the page "Attack tests"
    "status/memory_page.schema.json",  # ADR-0070: draft until the memory page has run for real
    "status/memory_note.schema.json",  # ADR-0070: draft until picking has run for real
    "agent/ledger_value.schema.json",  # ADR-0035 step 2: nothing calls the ledger yet
    "telemetry/agent_span.schema.json",  # ADR-0047 step 8: draft until the collector has run for real
}


def _major(path) -> int:
    return sc.parse_id(json.loads(path.read_text()))[1]


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.relative_to(ROOT / "schemas").as_posix())
def test_current_schema_is_additive_over_frozen_v1_0(path):
    """Additive over the x.0 baseline of its own major; a major bump (a breaking change, ADR-0001:
    the registers' lesson and runbook 2.0 require a uid, ADR-0019) keeps every earlier major's
    baseline frozen, for the migration that reads it."""
    major = _major(path)
    for m in range(1, major + 1):
        assert sc.frozen_path(ROOT, path, m, 0).is_file(), f"missing baseline {m}.0 of {path}"
    old = json.loads(sc.frozen_path(ROOT, path, major, 0).read_text())
    new = json.loads(path.read_text())
    assert sc.additive_problems(old, new, sc.parse_id(new)[0], f"{major}.0", KNOWN) == []


# examples of a feature added after the 1.0 freeze (1.0 rightly refuses them)
NEWER_THAN_1_0 = {
    "note.hold.md": "records/note 1.5: type hold",
    "note.recall.md": "records/note 1.5: type recall",
    "note.recall-ack.md": "records/note 1.5: type recall-ack",
    "note.deconfliction.md": "records/note 1.5: type deconfliction",
    "note.register-transition.md": "records/note 1.1: type register-transition",
    "note.strategy-transition.md": "records/note 1.3: type strategy-transition",
    "note.strategy-rfi.md": "records/note 1.3: type strategy-rfi",
    "register_event.value.yml": "registers/register_event 1.1: event value",
    "register_event.value-finding.yml": "registers/register_event 1.1: event value",
    "register_event.review-audit.yml": "registers/register_event 1.2: review role audit",
    "register_event.rekey.yml": "registers/register_event 1.3: event rekey",
    "note.register-transition-legacy-code.md": "records/note 1.1: type register-transition",
    "site.tailnet-deploy.yml": "platform/site 1.2: tailnet.deploy",
    "model_store.speech.json": "platform/model_store 1.1: the tts-server engine",
    "model_store.stt.json": "platform/model_store 1.2: the stt-server engine",
    "site.port-mirror.yml": "platform/site 1.3: port kind mirror, mirror_from",
    "decision.returned.agent-approved.json": "events/decision.returned 1.1: tier_used agent",
    "decision.returned.policy-approved.json": "events/decision.returned 1.4: tier_used policy",
    "approval.approved-by-policy.json": "broker/approval 1.2: policy",
    "manifest.policy.json": "broker/manifest 1.16: approvers of kind policy",
    "agent.job.failed.auto-retried.json": "events/agent.job.failed 1.1: auto_retry_scheduled",
    "agent.job.finished.traced.json": "events/agent.job.finished 1.3: trace_id, budget",
    "agent.job.finished.recall.json": "events/agent.job.finished 1.4: recall",
    "agent.job.finished.pass.json": "events/agent.job.finished 1.5: purpose",
    "agent.job.failed.resource-limit.json": "events/agent.job.failed 1.4: reason resource-limit",
    "agent.job.failed.rejected.json": "events/agent.job.failed 1.5: reason rejected",
    "mcp_server.broker.yml": "platform/mcp_server 1.1: acts_via",
    "mcp_server.direct.yml": "platform/mcp_server 1.1: acts_via, direct_reason",
    "mcp_server.codemode.yml": "platform/mcp_server 1.2: class codemode",
    "mcp_server.labelled.yml": "platform/mcp_server 1.3: tlp",
    "mcp_server.bound.yml": "platform/mcp_server 1.4: binds, root",
    "customization.full.maintained.json": "platform/customization 1.1: maintained_upstream",
    "script_header.check.yml": "platform/script_header 1.1: fixture_arg",
    "script_header.module-check.yml": "platform/script_header 1.2: a module's criterion id",
    "invariant.module.json": "registers/invariant 1.1: the module form",
}


@pytest.mark.parametrize("name", sorted(NEWER_THAN_1_0))
def test_an_example_newer_than_1_0_names_a_version_its_schema_really_has(name):
    """Excusing an example from the 1.0 check claims a later minor added its feature: the schema
    must carry that version (its $id at or past it) and a frozen copy of it, or the excuse hides an
    additive change that never bumped the id."""
    ref, _, _ = NEWER_THAN_1_0[name].partition(":")
    schema_ref, ver = ref.split()
    major, minor = (int(x) for x in ver.split("."))
    path = ROOT / "schemas" / f"{schema_ref}.schema.json"
    _, cur_major, cur_minor = sc.parse_id(json.loads(path.read_text()))
    assert (cur_major, cur_minor) >= (major, minor), f"{path.name} is {cur_major}.{cur_minor}"
    assert sc.frozen_path(ROOT, path, major, minor).is_file(), f"no frozen {ver} of {path.name}"


# changed after their version was frozen, before this test existed: the next change to one of
# these bumps its id (and the entry goes); nothing may join the list
#: (empty: the three status schemas once here differed from their frozen 1.0 only by the newline
#: guard, which the checker's own rule, used below, counts as the same contract)
UNBUMPED: dict[str, str] = {}
FROZEN_AT_CURRENT = [
    p
    for p in sc.schema_files(ROOT)
    if (pid := sc.parse_id(json.loads(p.read_text())))
    and sc.frozen_path(ROOT, p, pid[1], pid[2]).is_file()
]


@pytest.mark.parametrize(
    "path", FROZEN_AT_CURRENT, ids=lambda p: p.relative_to(ROOT / "schemas").as_posix()
)
def test_a_change_after_the_freeze_bumps_the_id(path):
    """A schema whose $id names a frozen version validates exactly what that frozen copy does:
    an additive change (agent.job.failed's four fields, the stackstorm binding's approved_run)
    is a new minor with its own frozen copy, never an edit under the old $id."""
    rel = path.relative_to(ROOT / "schemas").as_posix()
    _, major, minor = sc.parse_id(json.loads(path.read_text()))
    frozen = json.loads(sc.frozen_path(ROOT, path, major, minor).read_text())
    # the checker's own rule (documentation and a newline guard aside, the same contract)
    same = sc.same_version_problems(frozen, json.loads(path.read_text())) == []
    assert same or rel in UNBUMPED, f"{rel} changed since {major}.{minor} was frozen: bump $id"
    assert not (same and rel in UNBUMPED), f"{rel} is no longer drifted: drop it from UNBUMPED"


@pytest.mark.static
def test_the_agent_job_failed_1_1_negative_is_what_1_1_added():
    """The new negative (auto_retry_scheduled false) is refused by 1.1 and, as the open 1.0 data
    shows, was accepted by 1.0: it tests the 1.1 field, not something 1.0 already refused."""
    path = ROOT / "schemas/events/agent.job.failed.schema.json"
    neg = sc.load_instance(ROOT / "schemas/events/negative/agent.job.failed.auto-retry-false.json")
    assert sc.errors_for(json.loads(path.read_text()), neg, REG)
    assert sc.errors_for(json.loads(sc.frozen_path(ROOT, path, 1, 0).read_text()), neg, REG) == []


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.relative_to(ROOT / "schemas").as_posix())
def test_v1_0_examples_validate_against_current_schema(path):
    """The frozen v1.0 schema accepted these examples; the current v1.x must still accept them."""
    frozen = json.loads(sc.frozen_path(ROOT, path, 1, 0).read_text())
    current = json.loads(path.read_text())
    for f in sc.instances_for(path, "examples"):
        doc = sc.load_instance(f)
        if f.name not in NEWER_THAN_1_0 and _major(path) == 1:
            assert sc.errors_for(frozen, doc, REG) == [], f.name
        assert sc.errors_for(current, doc, REG) == [], f.name


# ----- the evolution rules themselves, on a worked v1.0 -> v1.1 example -----
V10 = {
    "$id": "https://schemas.example.internal/homelabnext/events/demo/1.0",
    "type": "object",
    "properties": {"a": {"type": "string", "maxLength": 10}, "kind": {"enum": ["x", "y"]}},
    "required": ["a"],
}
DOC10 = {"a": "hello", "kind": "x"}


def v11(mutator):
    s = copy.deepcopy(V10)
    s["$id"] = s["$id"].replace("1.0", "1.1")
    mutator(s)
    return s


def test_worked_example_additive_changes_pass_and_old_document_still_validates():
    def add(s):
        s["properties"]["b"] = {"type": "integer"}  # new optional property
        s["properties"]["kind"]["enum"].append("z")  # widened enum
        s["properties"]["a"]["maxLength"] = 20  # relaxed bound
        s["properties"]["a"]["description"] = "documented"  # annotation

    new = v11(add)
    assert sc.is_additive(V10, new) == []
    assert sc.errors_for(new, DOC10, REG) == []
    assert sc.errors_for(new, {**DOC10, "b": 3, "kind": "z"}, REG) == []


@pytest.mark.parametrize(
    "label,mutator",
    [
        ("new required", lambda s: s["required"].append("b")),
        ("removed property", lambda s: s["properties"].pop("kind")),
        ("narrowed enum", lambda s: s["properties"]["kind"].__setitem__("enum", ["x"])),
        ("tightened bound", lambda s: s["properties"]["a"].__setitem__("maxLength", 3)),
        ("narrowed type", lambda s: s["properties"]["a"].__setitem__("type", "integer")),
        ("closed object", lambda s: s.__setitem__("additionalProperties", False)),
        ("new pattern", lambda s: s["properties"]["a"].__setitem__("pattern", "^z")),
        ("new minLength", lambda s: s["properties"]["a"].__setitem__("minLength", 2)),
    ],
)
def test_breaking_changes_are_detected(label, mutator):
    assert sc.is_additive(V10, v11(mutator)), label


def test_breaking_change_really_breaks_a_v1_document():
    broken = v11(lambda s: s["required"].append("b"))
    assert sc.errors_for(broken, DOC10, REG)  # proves the detector is guarding something real


def test_checker_flags_non_additive_schema_in_repo(tmp_path):
    import shutil

    shutil.copytree(ROOT / "schemas", tmp_path / "schemas")
    p = tmp_path / "schemas/registers/lesson.schema.json"
    s = json.loads(p.read_text())
    s["required"].append("owner")
    p.write_text(json.dumps(s))
    probs = sc.check_repo(tmp_path, ["registers"])
    assert any("not additive" in x.message and "owner" in x.message for x in probs)


def test_major_bump_is_allowed_to_break(tmp_path):
    import shutil

    shutil.copytree(ROOT / "schemas", tmp_path / "schemas")
    p = tmp_path / "schemas/registers/lesson.schema.json"
    s = json.loads(p.read_text())
    s["required"].append("owner")
    base, _, ver = s["$id"].rpartition("/")
    s["$id"] = f"{base}/{int(ver.split('.')[0]) + 1}.0"  # the next major
    p.write_text(json.dumps(s))
    probs = [
        x
        for x in sc.check_repo(tmp_path, ["registers"])
        if "lesson.schema.json" in x.where and "additive" in x.message
    ]
    assert probs == []


@pytest.mark.parametrize(
    ("old", "new", "additive"),
    [
        ("^[a-z]+$", "^[a-z]+$(?!\\n)", True),  # ECMA-262 `$` is end of input: same language
        ("^a$|^b$", "^a$|^b$(?!\\n)", True),
        ("^[a-z]+\\$", "^[a-z]+\\$(?!\\n)", False),  # an escaped dollar is a literal
        ("^[a-z]+$", "^[a-z]+$(?!\\r)", False),
        ("^[a-z]+$", "^[a-y]+$(?!\\n)", False),
        ("^[a-z]+", "^[a-z]+(?!\\n)", False),  # no closing anchor: a real tightening
    ],
)
def test_a_trailing_newline_guard_is_the_only_pattern_change_proved_compatible(old, new, additive):
    s_old = {"type": "string", "pattern": old}
    assert (sc.is_additive(s_old, {**s_old, "pattern": new}) == []) is additive


def test_the_newline_guard_rejects_what_python_alone_accepted():
    """Python's ``$`` matches before a trailing newline; the guard closes that, nothing else."""
    old, new = {"pattern": "^[a-z]+$"}, {"pattern": "^[a-z]+$(?!\\n)"}
    assert sc.errors_for(old, "abc\n", REG) == []  # the defect, under Python's re
    assert sc.errors_for(new, "abc\n", REG) and sc.errors_for(new, "abc", REG) == []


# ----- draft schemas (x-draft): not frozen until their ADR is accepted -----
@pytest.mark.static
def test_the_draft_schemas_are_exactly_the_listed_ones():
    found = {
        p.relative_to(ROOT / "schemas").as_posix()
        for p in sc.schema_files(ROOT)
        if sc.is_draft(json.loads(p.read_text()))
    }
    assert found == DRAFTS


@pytest.mark.parametrize("rel", sorted(DRAFTS))
def test_a_draft_has_no_frozen_copy_and_passes_strict(rel):
    path = ROOT / "schemas" / rel
    _, major, minor = sc.parse_id(json.loads(path.read_text()))
    assert not sc.frozen_path(ROOT, path, major, minor).is_file()
    assert sc.check_schema(ROOT, path, sc.build_registry(ROOT), strict=True) == []


def _draft_repo(tmp_path):
    """A copy of the schemas where platform/module is a draft with no frozen copy."""
    import shutil

    shutil.copytree(ROOT / "schemas", tmp_path / "schemas")
    p = tmp_path / "schemas/platform/module.schema.json"
    s = json.loads(p.read_text())
    s["x-draft"] = "ADR-0027 (proposed): a test draft"
    p.write_text(json.dumps(s))
    sc.frozen_path(tmp_path, p, 1, 0).unlink(missing_ok=True)
    return p


def test_a_frozen_copy_of_a_draft_is_an_error(tmp_path):
    p = _draft_repo(tmp_path)
    dest = sc.frozen_path(tmp_path, p, 1, 0)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(p.read_text())
    probs = sc.check_repo(tmp_path, ["platform"], strict=True, only=["platform/module.schema.json"])
    assert any("draft schema has a frozen copy" in x.message for x in probs)


def test_freeze_skips_a_draft_and_removing_x_draft_requires_a_baseline(tmp_path):
    p = _draft_repo(tmp_path)
    assert all("module.schema.json" not in str(w) for w in sc.freeze(tmp_path))
    s = json.loads(p.read_text())
    del s["x-draft"]
    p.write_text(json.dumps(s))
    probs = sc.check_repo(tmp_path, ["platform"], strict=True, only=["platform/module.schema.json"])
    assert any("no frozen baseline" in x.message for x in probs)


def test_an_empty_x_draft_is_refused(tmp_path):
    p = _draft_repo(tmp_path)
    s = json.loads(p.read_text())
    s["x-draft"] = " "
    p.write_text(json.dumps(s))
    probs = sc.check_repo(tmp_path, ["platform"], strict=True, only=["platform/module.schema.json"])
    assert any("x-draft must say why" in x.message for x in probs)


def _bump(s, version):
    s["$id"] = s["$id"].rsplit("/", 1)[0] + "/" + version


@pytest.mark.parametrize(
    "rel",
    [
        "platform/guest.schema.json",
        "platform/swap_record.schema.json",
        "platform/capability.schema.json",
    ],
)
def test_x_draft_on_a_released_major_is_refused_even_with_a_minor_bump(tmp_path, rel):
    """Negative: x-draft cannot lift the additivity gate off a frozen schema, whatever the version."""
    import shutil

    shutil.copytree(ROOT / "schemas", tmp_path / "schemas")
    p = tmp_path / "schemas" / rel
    s = json.loads(p.read_text())
    _, major, minor = sc.parse_id(s)
    optional = next(k for k in s["properties"] if k not in s.get("required", []))
    s["properties"].pop(optional)  # a non-additive change
    _bump(s, f"{major}.{minor + 1}")
    s["x-draft"] = "ADR-0000 (proposed): a planted bypass"
    p.write_text(json.dumps(s))
    probs = sc.check_repo(tmp_path, ["platform"], strict=True, only=[rel])
    assert any("x-draft on a released major" in x.message for x in probs), probs
    # a new major may still be drafted: it has no frozen baseline of its own major
    _bump(s, f"{major + 1}.0")
    p.write_text(json.dumps(s))
    probs = sc.check_repo(tmp_path, ["platform"], strict=True, only=[rel])
    assert not any("x-draft on a released major" in x.message for x in probs), probs


def _copy_schemas(tmp_path):
    import shutil

    shutil.copytree(ROOT / "schemas", tmp_path / "schemas")
    return tmp_path / "schemas/platform"


def _rename(d, old, new):
    (d / f"{old}.schema.json").rename(d / f"{new}.schema.json")
    for kind in ("examples", "negative"):
        for f in list((d / kind).glob(f"{old}.*")):
            f.rename(d / kind / (new + f.name[len(old) :]))


def test_baselines_follow_the_id_not_the_file_name(tmp_path):
    """Negative: renaming capability.schema.json does not shed its frozen 1.0 baseline, so x-draft
    with a breaking change is still refused."""
    d = _copy_schemas(tmp_path)
    s = json.loads((d / "capability.schema.json").read_text())
    s["properties"].pop(next(k for k in s["properties"] if k not in s.get("required", [])))
    s["x-draft"] = "ADR-0000 (proposed): a planted rename"
    (d / "capability.schema.json").write_text(json.dumps(s))
    _rename(d, "capability", "capability_v2")
    probs = [x.message for x in sc.check_repo(tmp_path, strict=True)]
    assert any("draft schema has a frozen copy of its own version" in m for m in probs), probs
    assert any("x-draft on a released major" in m for m in probs), probs


def test_two_files_with_one_id_are_refused(tmp_path):
    """Negative: a second file carrying swap_record 1.2's $id would win $ref resolution."""
    d = _copy_schemas(tmp_path)
    (d / "zzswap_record.schema.json").write_text((d / "swap_record.schema.json").read_text())
    for kind in ("examples", "negative"):
        for f in (d / kind).glob("swap_record.*"):
            (d / kind / ("zz" + f.name)).write_text(f.read_text())
    probs = [x.message for x in sc.check_repo(tmp_path, strict=True)]
    assert any("/platform/swap_record/1.2 is also carried by" in m for m in probs), probs


def test_a_frozen_name_no_live_schema_carries_is_refused(tmp_path):
    """Negative: renaming a schema's $id orphans its frozen copies."""
    d = _copy_schemas(tmp_path)
    s = json.loads((d / "capability.schema.json").read_text())
    s["$id"] = s["$id"].replace("/platform/capability/", "/platform/capability-renamed/")
    (d / "capability.schema.json").write_text(json.dumps(s))
    probs = [x.message for x in sc.check_repo(tmp_path, strict=True)]
    assert any("frozen platform/capability is carried by no live schema" in m for m in probs)


def test_a_new_frozen_file_must_be_a_copy_of_its_live_schema(tmp_path):
    """Negative: with --base, what is new under _frozen/ is what --freeze writes (a byte copy of
    the live schema at its own version), never arbitrary content or another file type, which
    would be a baseline for the additive check and outside the lints that skip the frozen tree."""
    import shutil
    import subprocess

    _copy_schemas(tmp_path)

    def git(*a):
        subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)

    git("init", "-q")
    git("add", "schemas")
    git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "base")
    live = tmp_path / "schemas/platform/capability.schema.json"
    major, minor = sc.parse_id(json.loads(live.read_text()))[1:]
    frozen = tmp_path / "schemas/_frozen"
    good = frozen / f"{major}.{minor}" / "platform" / "capability-copy.schema.json"
    good.parent.mkdir(parents=True, exist_ok=True)
    # a copy under a name no live schema has is not a copy of its live schema
    shutil.copy(live, good)
    other = frozen / f"{major}.{minor}" / "platform" / "notes.md"
    other.write_text("anything\n")
    wrong_version = frozen / "9.9" / "platform" / "capability.schema.json"
    wrong_version.parent.mkdir(parents=True)
    shutil.copy(live, wrong_version)
    edited = frozen / f"{major}.{minor}" / "platform" / "guest.schema.json"
    probs = {p.where: p.message for p in sc.frozen_added(tmp_path, "HEAD")}
    assert "not a copy of the live" in probs[good.relative_to(tmp_path).as_posix()]
    assert "only a frozen copy" in probs[other.relative_to(tmp_path).as_posix()]
    assert "is not version 9.9" in probs[wrong_version.relative_to(tmp_path).as_posix()]
    assert edited.relative_to(tmp_path).as_posix() not in probs  # at the base: not new
    # what --freeze writes passes
    for f in (good, other, wrong_version):
        f.unlink()
    exact = frozen / f"{major}.{minor}" / "platform" / "capability.schema.json"
    if exact.exists():
        exact.unlink()
        git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "drop")
    shutil.copy(live, exact)
    assert sc.frozen_added(tmp_path, "HEAD") == []


def test_frozen_is_append_only_against_the_base(tmp_path):
    """Negative: with --base, deleting capability 1.0's only frozen copy (which lifts the gate for a
    draft) or editing a frozen file is refused; adding one is not."""
    import subprocess

    _copy_schemas(tmp_path)

    def git(*a):
        subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)

    git("init", "-q")
    git("add", "schemas")
    git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "base")
    assert sc.frozen_lost(tmp_path, "HEAD") == []
    (tmp_path / "schemas/_frozen/1.0/platform/capability.schema.json").unlink()
    g = tmp_path / "schemas/_frozen/1.0/platform/guest.schema.json"
    g.write_text(g.read_text() + " ")
    (tmp_path / "schemas/_frozen/1.0/platform/new.schema.json").write_text("{}")
    probs = {p.where: p.message for p in sc.frozen_lost(tmp_path, "HEAD")}
    assert "removed" in probs["schemas/_frozen/1.0/platform/capability.schema.json"]
    assert "changed" in probs["schemas/_frozen/1.0/platform/guest.schema.json"]
    assert len(probs) == 2
    assert sc.main(["--root", str(tmp_path), "--base", "HEAD"]) == 1


def _git_repo(tmp_path):
    import subprocess

    def git(*a):
        return subprocess.run(
            [
                "git",
                "-C",
                str(tmp_path),
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                *a,
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init", "-q")
    return git


def test_ci_base_is_the_pr_base_or_the_push_tip_or_head_parent(tmp_path):
    """A pull request's unreadable base is an error, never a skip; a push whose previous tip is
    zero (a new branch) or gone (a force-push) falls back to HEAD^; a root commit has none."""
    git = _git_repo(tmp_path)
    (tmp_path / "a").write_text("1")
    git("add", "a")
    git("commit", "-qm", "one")
    one = git("rev-parse", "HEAD")
    assert sc.ci_base(tmp_path, "push", "", sc.ZERO_SHA) == (
        None,
        "none: a root commit (a new branch: the push's previous tip is zero)",
    )
    (tmp_path / "a").write_text("2")
    git("commit", "-qam", "two")
    assert sc.ci_base(tmp_path, "pull_request", one, "") == (one, "the pull request's base")
    for bad in ("", "f" * 40):
        with pytest.raises(ValueError, match="pull request's base"):
            sc.ci_base(tmp_path, "pull_request", bad, "")
    assert sc.ci_base(tmp_path, "push", "", one) == (one, "the push's previous tip")
    assert sc.ci_base(tmp_path, "push", "", sc.ZERO_SHA) == (
        one,
        "HEAD^ (a new branch: the push's previous tip is zero)",
    )
    assert sc.ci_base(tmp_path, "push", "", "f" * 40) == (
        one,
        f"HEAD^ (the push's previous tip {'f' * 40} is not fetchable (a force-push))",
    )
    assert sc.ci_base(tmp_path, "merge_group", one, "") == (one, "the pull request's base")
    for event in ("workflow_dispatch", "schedule", "pull_request_target", ""):
        with pytest.raises(
            ValueError, match="only push, pull_request and merge_group have a base rule"
        ):
            sc.ci_base(tmp_path, event, one, one)


def test_ci_base_refuses_a_shallow_push_with_no_parent(tmp_path):
    """Negative: in a depth-1 clone HEAD^ is missing because history was cut, not because HEAD is
    a root commit, so a push there is an error rather than a pass with no base."""
    import subprocess

    src = tmp_path / "src"
    src.mkdir()
    git = _git_repo(src)
    for n in ("1", "2"):
        (src / "a").write_text(n)
        git("add", "a")
        git("commit", "-qm", n)
    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", f"file://{src}", str(shallow)],
        check=True,
        capture_output=True,
    )
    with pytest.raises(ValueError, match="the checkout is shallow"):
        sc.ci_base(shallow, "push", "", sc.ZERO_SHA)


def test_ci_base_from_the_environment_prints_the_base_and_fails_a_bad_pr_base(
    tmp_path, monkeypatch, capsys
):
    import shutil

    shutil.copytree(ROOT / "schemas", tmp_path / "schemas")
    git = _git_repo(tmp_path)
    git("add", "schemas")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    (tmp_path / "schemas/_frozen/1.0/platform/capability.schema.json").unlink()
    git("commit", "-qam", "drop capability's only frozen copy")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("HNX_PUSH_BEFORE", sc.ZERO_SHA)  # a branch creation: HEAD^ instead
    assert sc.main(["--root", str(tmp_path), "--ci-base"]) == 1
    out = capsys.readouterr().out
    assert f"append-only _frozen/ base: {base} (HEAD^" in out
    assert "capability.schema.json: frozen at" in out and "removed" in out
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("HNX_PR_BASE", "f" * 40)
    assert sc.main(["--root", str(tmp_path), "--ci-base"]) == 1
    assert "is not readable" in capsys.readouterr().err


def test_frozen_symlinks_and_byte_changes_are_refused(tmp_path):
    """Negative: a symlinked baseline is refused; a CRLF rewrite that a text filter would hide is
    still a change (hash-object --no-filters); a quoted (non-ASCII) frozen path is read exactly
    (ls-tree -z), so an untouched one is not reported."""
    import shutil

    shutil.copytree(ROOT / "schemas", tmp_path / "schemas")
    fz = tmp_path / "schemas/_frozen/1.0/platform"
    (fz / "capabilité.json").write_text("{}")
    (tmp_path / ".gitattributes").write_text("*.json text eol=crlf\n")
    git = _git_repo(tmp_path)
    git("add", ".")
    git("commit", "-qm", "base")
    assert sc.frozen_lost(tmp_path, "HEAD") == []
    g = fz / "guest.schema.json"
    g.write_bytes(g.read_bytes().replace(b"\n", b"\r\n"))
    c = fz / "capability.schema.json"
    c.unlink()
    c.symlink_to(tmp_path / "schemas/platform/capability.schema.json")
    probs = {p.where: p.message for p in sc.frozen_lost(tmp_path, "HEAD")}
    assert "changed" in probs["schemas/_frozen/1.0/platform/guest.schema.json"]
    assert "now a symlink" in probs["schemas/_frozen/1.0/platform/capability.schema.json"]
    assert len(probs) == 2
    probs = [p.message for p in sc.check_repo(tmp_path, strict=True)]
    assert "a frozen baseline is a symlink (copy the file)" in probs


def test_a_symlinked_frozen_root_is_refused(tmp_path):
    """Negative: schemas/_frozen itself as a symlink (to a copy that could be edited freely)."""
    import shutil

    shutil.copytree(ROOT / "schemas", tmp_path / "schemas")
    real = tmp_path / "elsewhere"
    (tmp_path / "schemas/_frozen").rename(real)
    (tmp_path / "schemas/_frozen").symlink_to(real)
    probs = [p.message for p in sc.check_repo(tmp_path, strict=True)]
    assert "schemas/_frozen is a symlink (it is a directory)" in probs


# ----- dependentSchemas, dependentRequired and a new anyOf/oneOf are judged, not waved through -----
def _mcp(version: str) -> dict:
    path = ROOT / "schemas" / "_frozen" / version / "platform" / "mcp_server.schema.json"
    return json.loads(path.read_text())


def test_mcp_server_1_1s_dependent_schemas_are_additive():
    """acts_via and direct_reason are new properties: their dependentSchemas can only constrain a
    document that carries them, which no 1.0 document did."""
    assert sc.is_additive(_mcp("1.0"), _mcp("1.1")) == []


@pytest.mark.parametrize(
    ("base", "mutate"),
    [
        # the review's repros: each one breaks documents the old schema accepted
        ("1.1", lambda s: s["dependentSchemas"].update(status={"required": ["acts_via"]})),
        ("1.0", lambda s: s.update(dependentSchemas={"tools": {"required": ["acts_via"]}})),
        ("1.0", lambda s: s.update(dependentRequired={"tools": ["acts_via"]})),
        ("1.0", lambda s: s.update(anyOf=[{"required": ["acts_via"]}])),
        ("1.0", lambda s: s.update(oneOf=[{"required": ["capabilities"]}])),
        ("1.1", lambda s: s["dependentSchemas"]["acts_via"].update(required=["capabilities"])),
    ],
)
def test_a_tightening_dependent_or_alternative_is_not_additive(base, mutate):
    old = _mcp(base)
    new = copy.deepcopy(old)
    mutate(new)
    assert sc.is_additive(old, new), new


def test_a_new_alternative_the_old_schema_implies_is_additive():
    """customization 1.2 moved review_by from required into anyOf [required review_by, ...]:
    every old document has review_by, so it meets the first branch."""
    old = {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]}
    new = {"type": "object", "properties": {"a": {"type": "string"}},
           "anyOf": [{"required": ["a"]}, {"required": ["b"]}]}  # fmt: skip
    assert sc.is_additive(old, new) == []
    new["anyOf"] = [{"required": ["b"]}]
    assert sc.is_additive(old, new)


# ----- VERIFY1: a new alternative is proven only from constraints the check really compares -----
_CLOSED = {"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "string"}},
           "required": ["a"], "additionalProperties": False,
           "$defs": {"strict": {"required": ["b"]}, "short": {"maxLength": 0}}}  # fmt: skip
_OPEN = {"type": "object", "properties": {"a": {"type": "string"}, "l": {"type": "array"}},
         "required": ["a"]}  # fmt: skip


@pytest.mark.parametrize(
    ("old", "change", "broken"),
    [
        # oneOf: {a, b} met both branches and now fails "exactly one"
        (_CLOSED, {"oneOf": [{"required": ["a"]}, {"required": ["b"]}]}, {"a": "x", "b": "y"}),
        # a $ref branch was never compared, so any definition passed as "implied"
        (_CLOSED, {"anyOf": [{"$ref": "#/$defs/strict"}]}, {"a": "x"}),
        # a property the old schema left open (additional properties allowed)
        (_OPEN, {"anyOf": [{"properties": {"z": {"type": "string"}}}]}, {"a": "x", "z": 1}),
        (_OPEN, {"anyOf": [{"additionalProperties": {"type": "integer"}}]}, {"a": "x", "q": "s"}),
        (
            _OPEN,
            {
                "properties": {
                    "a": {"type": "string"},
                    "l": {"type": "array", "anyOf": [{"items": {"type": "integer"}}]},
                }
            },
            {"a": "x", "l": ["s"]},
        ),
        (
            _OPEN,
            {
                "properties": {
                    "a": {"type": "string"},
                    "l": {"type": "array", "anyOf": [{"contains": {"type": "integer"}}]},
                }
            },
            {"a": "x", "l": ["s"]},
        ),
        # a new $ref, or a property widened into an anyOf of one
        (
            _CLOSED,
            {
                "properties": {
                    "a": {"type": "string", "$ref": "#/$defs/short"},
                    "b": {"type": "string"},
                }
            },
            {"a": "x"},
        ),
        # a dependentSchemas key a pattern property already admitted
        (
            {"type": "object", "patternProperties": {"^x-": {}}, "additionalProperties": False},
            {"dependentSchemas": {"x-new": {"required": ["zz"]}}},
            {"x-new": 1},
        ),
    ],
)
def test_a_new_alternative_that_breaks_documents_is_not_additive(old, change, broken):
    from jsonschema import Draft202012Validator as V

    new = {**copy.deepcopy(old), **copy.deepcopy(change)}
    assert V(old).is_valid(broken) and not V(new).is_valid(broken)  # the probe is a real break
    assert sc.is_additive(old, new), new


@pytest.mark.parametrize("key", ["dependentSchemas", "dependentRequired"])
def test_removing_a_dependent_entry_is_additive(key):
    """Removing one entry removes a constraint: every old document stays valid."""
    entry = {"b": {"required": ["a"]}, "a": {"required": ["a"]}} if key == "dependentSchemas" \
        else {"b": ["a"], "a": ["a"]}  # fmt: skip
    old = {**_CLOSED, key: entry}
    new = {**_CLOSED, key: {"a": entry["a"]}}
    assert sc.is_additive(old, new) == []
    assert sc.is_additive(_CLOSED, {**_CLOSED, "oneOf": [{"required": ["a"]}]}) == []


# ----- a version names one contract: same-version content, missing minors, retargeted refs -----
def _minor_copy(tmp_path, rel="platform/guest.schema.json"):
    import shutil

    shutil.copytree(ROOT / "schemas", tmp_path / "schemas")
    p = tmp_path / "schemas" / rel
    return p, json.loads(p.read_text())


def _problems(tmp_path, rel, strict=True):
    return sc.check_repo(tmp_path, [rel.split("/")[0]], strict=strict, only=[rel])


def test_a_change_under_a_frozen_id_beyond_descriptions_is_refused(tmp_path):
    """The published 1.x contract changed in place (events/envelope added assetid at 1.0): even an
    additive edit needs the next minor, because a consumer pinned to the id was promised the
    frozen document."""
    p, s = _minor_copy(tmp_path)
    s["properties"]["a_new_optional_field"] = {"type": "string"}  # additive, yet the same $id
    p.write_text(json.dumps(s))
    msgs = [x.message for x in _problems(tmp_path, "platform/guest.schema.json")]
    assert any("copy beyond descriptions" in m and "a_new_optional_field" in m for m in msgs), msgs
    # a bump without its baseline is the other half of the same rule
    _bump(s, "1.99")
    p.write_text(json.dumps(s))
    msgs = [x.message for x in _problems(tmp_path, "platform/guest.schema.json")]
    assert not any("copy beyond descriptions" in m for m in msgs)
    assert any("no frozen baseline at 1.99" in m for m in msgs), msgs


def test_descriptions_and_the_newline_guard_stay_allowed_under_a_frozen_id(tmp_path):
    p, s = _minor_copy(tmp_path, "platform/mcp_server.schema.json")
    s["description"] = "reworded"
    s["title"] = "reworded"
    s["properties"][next(iter(s["properties"]))]["description"] = "reworded"
    guarded = 0

    def unguard(node):
        nonlocal guarded
        if isinstance(node, dict):
            for k, v in list(node.items()):
                if k == "pattern" and isinstance(v, str) and v.endswith("$(?!\\n)"):
                    node[k] = v[: -len("(?!\\n)")]  # a frozen copy before the guard was added
                    guarded += 1
                else:
                    unguard(v)
        elif isinstance(node, list):
            for v in node:
                unguard(v)

    unguard(s)
    assert guarded
    p.write_text(json.dumps(s))
    msgs = [x.message for x in _problems(tmp_path, "platform/guest.schema.json")]
    assert not any("copy beyond descriptions" in m for m in msgs), msgs


def test_a_property_named_description_is_content_not_an_annotation(tmp_path):
    """Only the keyword is documentation: a field called ``description`` is part of the contract."""
    p, s = _minor_copy(tmp_path, "platform/capability.schema.json")
    s["properties"].setdefault("description", {"type": "string"})
    s["properties"]["description"] = {"type": "integer"}  # stricter, under the same $id
    p.write_text(json.dumps(s))
    msgs = [x.message for x in _problems(tmp_path, "platform/capability.schema.json")]
    assert any("copy beyond descriptions" in m for m in msgs), msgs


def test_a_missing_minor_baseline_is_a_warning_and_an_error_when_strict(tmp_path):
    p, s = _minor_copy(tmp_path, "platform/model_roles.json")
    major, minor = sc.parse_id(s)[1:]
    sc.frozen_path(tmp_path, p, major, minor).unlink(missing_ok=True)
    warn = _problems(tmp_path, "platform/model_roles.json", strict=False)
    err = _problems(tmp_path, "platform/model_roles.json", strict=True)

    def hit(xs):
        return [x for x in xs if f"no frozen baseline at {major}.{minor}" in x.message]

    assert [x.severity for x in hit(warn)] == ["warning"]
    assert [x.severity for x in hit(err)] == ["error"]


@pytest.mark.static
def test_every_non_draft_schema_has_a_baseline_at_its_own_minor():
    for p in sc.schema_files(ROOT):
        s = json.loads(p.read_text())
        pid = sc.parse_id(s)
        if pid and not sc.is_draft(s):
            assert sc.frozen_path(ROOT, p, pid[1], pid[2]).is_file(), p.name


_ENV_REF = "https://schemas.example.internal/homelabnext/events/envelope/{}"
_ENV_KNOWN = frozenset(_ENV_REF.format(v) for v in ("1.0", "1.1"))


def _env_bump(wrap, ver="1.1"):
    """``wrap(ref)`` with the reference at 1.0 (old) and at ``ver`` (new)."""
    return wrap({"$ref": _ENV_REF.format("1.0")}), wrap({"$ref": _ENV_REF.format(ver)})


def test_a_ref_retargeted_to_a_later_minor_of_the_same_schema_is_additive():
    def wrap(r):
        return {"allOf": [r]}

    old, new11 = _env_bump(wrap)
    assert sc.is_additive(old, new11, known=_ENV_KNOWN) == []
    assert sc.is_additive(old, wrap({"$ref": _ENV_REF.format("1.0")}), known=_ENV_KNOWN) == []
    assert sc.is_additive(
        old, wrap({"$ref": _ENV_REF.format("2.0")}), known=_ENV_KNOWN
    )  # another major
    assert sc.is_additive(new11, old, known=_ENV_KNOWN)  # never back
    other = {"allOf": [{"$ref": _ENV_REF.format("1.1").replace("envelope", "other")}]}
    assert sc.is_additive(old, other, known=_ENV_KNOWN)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # a wider negated subschema narrows: "b" was accepted, now it is refused
        ({"not": {"enum": ["a"]}}, {"not": {"enum": ["a", "b"]}}),
        # disjoint branches that now share "c": a "c" matches both and fails oneOf
        (
            {"oneOf": [{"enum": ["a"]}, {"enum": ["b"]}]},
            {"oneOf": [{"enum": ["a", "c"]}, {"enum": ["b", "c"]}]},
        ),
        # the same, reached through a local definition the negation uses
        (
            {"$defs": {"x": {"enum": ["a"]}}, "not": {"$ref": "#/$defs/x"}},
            {"$defs": {"x": {"enum": ["a", "b"]}}, "not": {"$ref": "#/$defs/x"}},
        ),
        # a definition the used one refers to in turn
        (
            {
                "$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"enum": ["a"]}},
                "not": {"$ref": "#/$defs/a"},
            },
            {
                "$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"enum": ["a", "b"]}},
                "not": {"$ref": "#/$defs/a"},
            },
        ),
        # a local pointer that is no definition
        (
            {"properties": {"p": {"enum": ["a"]}}, "not": {"$ref": "#/properties/p"}},
            {"properties": {"p": {"enum": ["a", "b"]}}, "not": {"$ref": "#/properties/p"}},
        ),
    ],
    ids=[
        "not-enum-widened",
        "oneOf-branches-overlap",
        "defs-used-under-not",
        "defs-chain-under-not",
        "non-def-pointer-under-not",
    ],
)
def test_any_change_where_widening_narrows_is_not_additive(old, new):
    """Below not, if, oneOf (or a capped contains) only an unchanged subschema is provably
    additive, and a local definition such a position uses is held the same way."""
    assert sc.is_additive(old, new), (old, new)
    assert sc.is_additive(old, json.loads(json.dumps(old))) == []


def _kinds(job_ref):
    branch = {"type": "object", "required": ["kind"]}
    return {
        "$defs": {
            "a": {**branch, "properties": {"kind": {"const": "a"}}},
            "job": {**branch, "properties": {"kind": {"const": "job"}, "event": job_ref}},
        },
        "oneOf": [{"$ref": "#/$defs/a"}, {"$ref": "#/$defs/job"}],
    }


def test_a_discriminated_one_of_widens_like_any_monotone_position():
    """Branches that each require ``kind`` pinned to a distinct const can never both match, so a
    later-minor ``$ref`` bump inside one is additive; without the discriminator it is not."""
    old, new = _kinds({"$ref": _ENV_REF.format("1.0")}), _kinds({"$ref": _ENV_REF.format("1.1")})
    assert sc.is_additive(old, new, known=_ENV_KNOWN) == []
    for doc in (old, new):  # the same kind on both branches: no longer discriminated
        doc["$defs"]["a"]["properties"]["kind"]["const"] = "job"
    assert sc.is_additive(old, new, known=_ENV_KNOWN)
    old, new = _kinds({"$ref": _ENV_REF.format("1.0")}), _kinds({"$ref": _ENV_REF.format("1.1")})
    for doc in (old, new):  # 1 and 1.0 are the same const: not discriminated
        doc["$defs"]["a"]["properties"]["kind"]["const"] = 1
        doc["$defs"]["job"]["properties"]["kind"]["const"] = 1.0
    assert sc.is_additive(old, new, known=_ENV_KNOWN)
    old, new = _kinds({"$ref": _ENV_REF.format("1.0")}), _kinds({"$ref": _ENV_REF.format("1.1")})
    for doc in (old, new):  # kind not required on one branch: not discriminated either
        doc["$defs"]["a"]["required"] = []
    assert sc.is_additive(old, new, known=_ENV_KNOWN)


def test_a_def_used_under_not_is_strict_also_for_a_later_minor_ref():
    old = {"$defs": {"x": {"$ref": _ENV_REF.format("1.0")}}, "not": {"$ref": "#/$defs/x"}}
    new = {"$defs": {"x": {"$ref": _ENV_REF.format("1.1")}}, "not": {"$ref": "#/$defs/x"}}
    assert sc.is_additive(old, new, known=_ENV_KNOWN)
    # the same definition used only from a monotone position stays additive
    mono_old = {"$defs": {"x": {"$ref": _ENV_REF.format("1.0")}}, "allOf": [{"$ref": "#/$defs/x"}]}
    mono_new = {"$defs": {"x": {"$ref": _ENV_REF.format("1.1")}}, "allOf": [{"$ref": "#/$defs/x"}]}
    assert sc.is_additive(mono_old, mono_new, known=_ENV_KNOWN) == []


def test_a_later_minor_ref_must_name_a_live_or_frozen_schema():
    old, ghost = _env_bump(lambda r: {"allOf": [r]}, "1.9")
    assert sc.is_additive(old, ghost, known=_ENV_KNOWN)  # 1.9 exists nowhere
    assert sc.is_additive(old, ghost)  # nothing known: nothing resolves


@pytest.mark.parametrize(
    "wrap",
    [
        lambda r: {"not": r},
        lambda r: {"if": r, "then": {"required": ["a"]}},
        lambda r: {"oneOf": [r, {"required": ["a"]}]},
        lambda r: {"contains": r, "maxContains": 2},
        lambda r: {"properties": {"x": {"not": r}}},  # nested: still negative
        lambda r: {"not": {"allOf": [r]}},
    ],
    ids=["not", "if", "oneOf", "contains+maxContains", "under-properties", "under-not-allOf"],
)
def test_a_later_minor_ref_is_not_additive_where_widening_is_not_monotone(wrap):
    """A wider schema under ``not`` rejects more, as under ``if`` (a different branch applies),
    ``oneOf`` (two branches may now match) and ``contains`` capped by ``maxContains``."""
    old, new = _env_bump(wrap)
    assert sc.is_additive(old, new, known=_ENV_KNOWN)
    assert (
        sc.is_additive(old, wrap({"$ref": _ENV_REF.format("1.0")}), known=_ENV_KNOWN) == []
    )  # unchanged


@pytest.mark.parametrize(
    "wrap",
    [
        lambda r: {"allOf": [r]},
        lambda r: {"anyOf": [r, {"required": ["a"]}]},
        lambda r: {"properties": {"x": r}},
        lambda r: {"items": r},
        lambda r: {"contains": r},
        lambda r: {"propertyNames": r},
        lambda r: {"if": {"required": ["a"]}, "then": r, "else": r},
    ],
    ids=["allOf", "anyOf", "properties", "items", "contains", "propertyNames", "then-else"],
)
def test_a_later_minor_ref_stays_additive_where_widening_is_monotone(wrap):
    old, new = _env_bump(wrap)
    assert sc.is_additive(old, new, known=_ENV_KNOWN) == []


def test_the_registry_resolves_a_ref_to_a_frozen_only_version(tmp_path):
    """A frozen copy that refers to an older minor of another schema still resolves."""
    reg = sc.build_registry(ROOT)
    for ver in ("1.0", "1.1"):
        uri = f"https://schemas.example.internal/homelabnext/events/envelope/{ver}"
        assert reg.get_or_retrieve(uri).value.contents["$id"] == uri
