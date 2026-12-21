# SPDX-License-Identifier: Apache-2.0
import json
import re
import shutil

import pytest
import yaml
from register_helpers import U

from homelabnext.registers import (
    RegisterError,
    build_all,
    load_register,
    render,
    render_invariants,
    render_lessons,
    render_runbooks,
    validate_lessons,
)
from homelabnext.registers.__main__ import main as registers_main


def test_example_registers_render_html_and_json(examples, tmp_path):
    written = build_all(examples, tmp_path)
    assert {p.name for p in written} == {
        f"{n}.{x}" for n in ("lessons", "runbooks", "invariants") for x in ("html", "json")
    }
    data = json.loads((tmp_path / "lessons.json").read_text())
    assert data["count"] == 5 and data["active"] == 3
    assert data["by_kind"] == {"pitfall": 3, "practice": 2}
    assert data["by_status"] == {
        "active": 1,
        "controlled": 1,
        "incorporated": 1,
        "open": 1,
        "retired": 1,
    }
    html = (tmp_path / "lessons.html").read_text()
    archive = html.index("<h2>Archive</h2>")
    assert html.index(f'<article id="{U["LL-002"]}">') > archive  # retired pitfall
    assert html.index(f'<article id="{U["LL-004"]}">') > archive  # incorporated practice
    assert html.index(f'<article id="{U["LL-001"]}">') < archive
    # anchored by uid, shown by the computed number, in number order
    assert f'<article id="{U["LL-001"]}"><h3>LL 1 Certificate expired' in html
    assert html.index("<h3>LL 1 ") < html.index("<h3>LL 3 ") < html.index("<h3>LL 5 ")
    assert [e["label"] for e in data["lessons"]] == [f"LL {n}" for n in range(1, 6)]
    rb = json.loads((tmp_path / "runbooks.json").read_text())
    rb1 = next(r for r in rb["runbooks"] if r["uid"] == U["RB-001"])
    assert rb1["label"] == "RB 1"
    assert rb1["related_lessons"] == [U["LL-001"], U["LL-005"]]  # active, sharing `systems`
    rb_html = (tmp_path / "runbooks.html").read_text()
    assert f'<a href="lessons.html#{U["LL-001"]}">LL 1</a>' in rb_html


def test_html_is_self_contained(examples, tmp_path):
    build_all(examples, tmp_path)
    for p in tmp_path.glob("*.html"):
        t = p.read_text()
        assert t.startswith("<!doctype html>")
        assert not re.search(r"<script|<link|<img|@import|url\(|src=|https?://", t), p.name


def test_output_is_escaped(lessons):
    lessons["lessons"][0]["title"] = "<script>alert(1)</script> title"
    html, _ = render_lessons(lessons)
    assert "<script>alert" not in html and "&lt;script&gt;" in html


def test_rebuild_is_idempotent(examples, tmp_path):
    build_all(examples, tmp_path)
    mt = {p.name: p.stat().st_mtime_ns for p in tmp_path.iterdir()}
    build_all(examples, tmp_path)
    assert mt == {p.name: p.stat().st_mtime_ns for p in tmp_path.iterdir()}


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda l: l.pop("root_cause"), "root_cause"),
        (lambda l: l.update(root_cause="short"), "root_cause"),
        (
            lambda l: l.update(root_cause="The operator was not careful, plain human error."),
            "person",
        ),
        (lambda l: l.pop("preventive_control"), "preventive_control"),
        (
            lambda l: l.update(preventive_control="Everyone should be careful next time"),
            "exhortation",
        ),
        (lambda l: l.pop("verification"), "verification"),
        (lambda l: l["verification"].pop("expected"), "expected"),
        (lambda l: l["verification"].update(observable="manual inspection of it"), "falsifiable"),
        (lambda l: l.pop("contributing_factor"), "contributing_factor"),
        (lambda l: l.update(status="solved"), "status"),
        (lambda l: l.update(uid="LL-7"), "`uid` must be a canonical UUIDv7"),
        (lambda l: l.update(type="runbook"), "`type` must be lesson"),
        (lambda l: l.update(order="first"), "`order` must be a number"),
        (lambda l: l.update(related=["RB-001"]), "is a legacy numbered code"),
        (lambda l: l.update(date="yesterday"), "date"),
        (lambda l: l.update(systems=[]), "systems"),
        (lambda l: l.update(recurrences=-1), "recurrences"),
        (lambda l: l.update(surprise=1), "unknown field"),
    ],
)
def test_lesson_defects_are_fatal(lessons, mutate, needle):
    mutate(lessons["lessons"][0])
    with pytest.raises(RegisterError) as ei:
        render_lessons(lessons)
    assert needle in str(ei.value)


def test_open_lesson_without_control_needs_reason(lessons):
    entry = lessons["lessons"][2]
    assert entry["status"] == "open" and "preventive_control" not in entry
    validate_lessons(lessons)  # honest open entry is accepted
    del entry["open_reason"]
    with pytest.raises(RegisterError, match="open_reason"):
        validate_lessons(lessons)


def test_all_problems_reported_together(lessons):
    lessons["lessons"][0].pop("root_cause")
    lessons["lessons"][1].pop("symptom")
    with pytest.raises(RegisterError) as ei:
        validate_lessons(lessons)
    assert len(ei.value.problems) == 2


def test_duplicate_id_is_fatal(lessons):
    lessons["lessons"].append(dict(lessons["lessons"][0]))
    with pytest.raises(RegisterError, match=f"duplicate uid {U['LL-001']}"):
        validate_lessons(lessons)


def test_runbook_step_without_verify_is_fatal(examples):
    rb = load_register(examples / "runbooks")
    del rb["runbooks"][0]["steps"][1]["verify"]
    with pytest.raises(RegisterError, match="step 2: every step needs its own `verify`"):
        render_runbooks(rb)


def test_invariants_render_with_live_results(examples):
    inv = yaml.safe_load((examples / "invariants.yml").read_text())
    green = {
        "last_run": "2026-01-01",
        "results": {
            c["id"]: {"status": "pass", "evidence": "ok"}
            for c in inv["criteria"]
            if c["evidence"] in ("auto", "plugin")
        },
    }
    html, doc = render_invariants(inv, green)
    assert doc["verdict"] == "ALL INVARIANTS HOLD" and "ALL INVARIANTS HOLD" in html
    red = json.loads(json.dumps(green))
    red["results"]["Q-09"] = {"status": "fail", "evidence": "LICENSE missing"}
    html, doc = render_invariants(inv, red)
    assert doc["verdict"].startswith("1 red") and "LICENSE missing" in html
    _, doc = render_invariants(inv, None)  # no results: untested counts against
    assert doc["verdict"] != "ALL INVARIANTS HOLD"


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda c: c.pop("remediation"), "remediation"),
        (lambda c: c.update(evidence="sometimes"), "evidence"),
        (lambda c: c.update(id="Z-01"), "not declared"),
        (lambda c: c.update(expect_regex="("), "expect_regex"),
        (lambda c: c.pop("observable"), "observable"),
    ],
)
def test_invariant_defects_are_fatal(examples, mutate, needle):
    inv = yaml.safe_load((examples / "invariants.yml").read_text())
    mutate(inv["criteria"][0])
    with pytest.raises(RegisterError, match=needle):
        render_invariants(inv)


def test_build_is_atomic_when_any_register_is_invalid(examples, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    for n in ("lessons", "runbooks"):
        shutil.copytree(examples / n, src / n)
    (src / "invariants.yml").write_text((examples / "invariants.yml").read_text())
    bad = yaml.safe_load((src / "invariants.yml").read_text())
    del bad["criteria"][0]["remediation"]
    (src / "invariants.yml").write_text(yaml.safe_dump(bad))
    out = tmp_path / "out"
    with pytest.raises(RegisterError):
        build_all(src, out)
    assert not out.exists()


def test_cli_exit_codes(examples, tmp_path, capsys):
    assert registers_main(["build", str(examples), str(tmp_path / "o")]) == 0
    src = tmp_path / "src"
    src.mkdir()
    (src / "lessons.yml").write_text("lessons:\n- id: LL-001\n  title: broken entry here\n")
    assert registers_main(["build", str(src), str(tmp_path / "o2")]) == 1
    assert "FATAL" in capsys.readouterr().err


# --- retired ids: tombstones for ids that were wrong, validated and rendered ---------------------


def test_example_tombstones_render_with_their_replacement(examples, tmp_path):
    build_all(examples, tmp_path)
    doc = json.loads((tmp_path / "invariants.json").read_text())
    assert doc["retired_legacy"]["F-02"]["replaced_by"] == "L-07"
    assert {c["id"] for c in doc["criteria"]}.isdisjoint(doc["retired"])
    html = (tmp_path / "invariants.html").read_text()
    # an earlier use is anchored apart, so the checklist row's own criterion can take #F-02
    assert '<article id="legacy-F-02">' in html and '<a href="#L-07">L-07</a>' in html


def test_a_legacy_id_may_also_be_live_but_not_both_tombstones(examples):
    inv = yaml.safe_load((examples / "invariants.yml").read_text())
    crit = dict(inv["criteria"][0], id="F-01")
    inv["criteria"].append(crit)
    assert render_invariants(dict(inv))  # live F-01 beside its earlier use: fine
    inv["retired"] = {"F-01": {"reason": "tombstoned twice over, which is ambiguous"}}
    with pytest.raises(RegisterError, match="both"):
        render_invariants(inv)


@pytest.mark.parametrize(
    "tomb, needle",
    [
        ({"Q-09": {"reason": "reused while still live"}}, "also a live entry"),
        ({"F-77": {"reason": "points at nothing real", "replaced_by": "F-99"}}, "not a live"),
        ({"F-77": {"replaced_by": "Q-09"}}, "reason"),
        ({"F-77": {"reason": "a field nobody reads", "when": "x"}}, "unknown field"),
        ({"F-NEW": {"reason": "never a checklist row, never cited"}}, "is not a criterion id"),
        ({"F-77": "just a string"}, "must be a mapping"),
        (["F-77"], "`retired` must be a mapping"),
    ],
)
def test_bad_tombstones_are_fatal(examples, tomb, needle):
    inv = yaml.safe_load((examples / "invariants.yml").read_text())
    inv["retired"] = tomb
    with pytest.raises(RegisterError, match=re.escape(needle)):
        render_invariants(inv)


def test_lessons_and_runbooks_have_no_tombstones(lessons):
    """A uid is never reused, so a records register has no `retired:` block (ADR-0019)."""
    assert validate_lessons(lessons)
    lessons["retired"] = {"LL-099": {"reason": "merged into another lesson on review"}}
    with pytest.raises(RegisterError, match=r"unknown key\(s\) \['retired'\]"):
        validate_lessons(lessons)


def test_repo_root_skips_an_empty_git_directory(tmp_path, monkeypatch):
    # an empty .git left in a shared temporary directory made builds below it resolve
    # retired_by paths against that directory (tests/cli test_invariants_and_registers_reachable)
    (tmp_path / ".git").mkdir()
    src = tmp_path / "a" / "src"
    src.mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "a")
    assert render.repo_root(src) == tmp_path / "a"


def test_repo_root_takes_a_real_git_directory_and_a_worktree_file(tmp_path):
    real = tmp_path / "real"
    (real / ".git").mkdir(parents=True)
    (real / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (real / "src").mkdir()
    assert render.repo_root(real / "src") == real
    wt = tmp_path / "wt"
    (wt / "src").mkdir(parents=True)
    (wt / ".git").write_text("gitdir: /elsewhere/.git/worktrees/wt\n")
    assert render.repo_root(wt / "src") == wt
