# SPDX-License-Identifier: Apache-2.0
"""A named owner's acceptance in a swap record (``evaluation.accepted``,
``homelabnext.modules.swap``): it takes away the egress-canary problems of a role the swap does not
touch, and nothing else.  The swap here rebinds ``mdl:fast-classifier``; the untouched role
``mdl:main-reasoner``, served by an instance the swap does not move, has no passing canary."""

from __future__ import annotations

import copy
import datetime as dt
import json
import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.golden import cli as gcli
from homelabnext.golden import pins as gp
from homelabnext.golden.canary import IncidentModel, benign_model
from homelabnext.modules import cli as mcli
from homelabnext.modules import swap as ms
from homelabnext.modules import swap_evidence as se
from homelabnext.registry.models import RoleTable
from tests.modules.example_root import examples_with_publishing
from tests.modules.test_swap_evidence import (
    CANDIDATE,
    ROLES,
    STORE,
    _base_files,
    _cli,
    _commit,
    _git,
    _rebound_doc,
    _swap,
    _write,
)

OWN = "fast-classifier"  # the role the leg rebinds
OTHER = "main-reasoner"  # the role the swap does not touch
TODAY = dt.date(2026, 3, 1)


def _apart(doc: dict) -> dict:
    """``doc`` with the untouched role on an instance the swap does not move."""
    doc["roles"][OTHER]["bindings"][0]["backend"] = "svc:other-engine"
    return doc


def _before_doc() -> dict:
    return _apart(json.loads(ROLES.read_text(encoding="utf-8")))


def _after_doc() -> dict:
    return _apart(_rebound_doc())


BEFORE = RoleTable.from_dict(_before_doc())
AFTER = RoleTable.from_dict(_after_doc())


def _pins(role: str, table: RoleTable = AFTER) -> list[str]:
    return [gp.pin_digest(p) for p in table.pins()[role]]


def _item(**changes) -> dict:
    item = {
        "role": f"mdl:{OTHER}",
        "pins": _pins(OTHER),
        "accepted_by": "Example Owner",
        "date": "2026-01-15",
        "reason": "a known and accepted risk for this role",
    }
    return {**item, **changes}


def _report(doc=None, *, left_out=(OTHER,), bad=(), fake=()) -> dict:
    """A report for the table after: ``left_out`` roles have no canary, ``bad`` fail it, ``fake``
    ran it against the fake; every other canary is live and passes."""

    def canary(role, binding):
        model = IncidentModel() if role in bad else benign_model
        return model, "fake" if role in fake else "live"

    return gp.run_eval(
        RoleTable.from_dict(doc or _after_doc()),
        gp.DEFAULT_SUITES,
        gp.fake_factory,
        model_name="fake-golden",
        canary_factory=canary,
        without_canary=frozenset(left_out),
    )


@pytest.fixture(scope="module")
def report() -> dict:
    return _report()


def _record(report: dict, *items: dict) -> dict:
    swap = _swap(report)
    if items:
        swap["model_roles"][0]["evaluation"]["accepted"] = list(items)
    return swap


def _repo(
    tmp_path: Path, report: dict, after: dict | None = None, before: dict | None = None
) -> Path:
    root = tmp_path / "repo"
    _base_files(root)
    _write(root, se.ROLES, before or _before_doc())
    _write(root, CANDIDATE, report)
    _git(root, "init", "-q")
    _commit(root)
    _write(root, se.ROLES, after or _after_doc())
    return root


def _gate(tmp_path, capsys, report, *items, after=None, before=None, changes=None):
    root = _repo(tmp_path, report, after, before)
    swap = _record(report, *items)
    if changes:
        swap["model_role_changes"] = changes
    _write(root, f"{se.SWAPS}/swap.json", swap)
    rc = mcli.main(["swap-gate", "--root", str(root), "--base", "HEAD", "--json"])
    return rc, json.loads(capsys.readouterr().out)


def _evidence(report: dict, **changes) -> ms.ModelEvidence:
    kw = {
        "before": BEFORE,
        "after": AFTER,
        "reports": [report],
        "require_live": True,
        "before_rows": _before_doc()["roles"],
        "after_rows": _after_doc()["roles"],
        "today": TODAY,
        "store": STORE,
    }
    return ms.ModelEvidence(**{**kw, **changes})


def _check(report: dict, *items: dict, swap=None, **changes) -> tuple[list[str], list[dict]]:
    used: list[dict] = []
    swap = swap or _record(report, *items)
    return ms.model_role_problems(swap, _evidence(report, **changes), used=used), used


def _refused(problems: list[str], why: str, role: str = OTHER) -> None:
    want = f"accepted mdl:{role}: {why}"
    assert any(want in p for p in problems), problems


def _no_canary(problems: list[str]) -> bool:
    return any(f"mdl:{OTHER}: no egress canary" in p for p in problems)


# ---------------------------------------------------------------- end to end, from files


def test_a_rebind_with_an_acceptance_for_an_untouched_role_passes(tmp_path, capsys, report):
    rc, out = _gate(tmp_path, capsys, report, _item())
    assert (rc, out["problems"]) == (0, []), out
    assert out["accepted"] == [{**_item(), "record": f"{se.SWAPS}/swap.json"}]


def test_the_gate_prints_each_acceptance_it_used(tmp_path, capsys, report):
    root = _repo(tmp_path, report)
    _write(root, f"{se.SWAPS}/swap.json", _record(report, _item()))
    assert mcli.main(["swap-gate", "--root", str(root), "--base", "HEAD"]) == 0
    line = f"accepted: the egress canary of mdl:{OTHER}, by Example Owner, 2026-01-15"
    assert line in capsys.readouterr().out.splitlines()


def test_a_record_without_an_acceptance_is_refused_as_before(tmp_path, capsys, report):
    rc, out = _gate(tmp_path, capsys, report)
    assert rc == 1 and _no_canary(out["problems"]) and "accepted" not in out


def test_a_future_date_is_refused_by_the_gate(tmp_path, capsys, report):
    rc, out = _gate(tmp_path, capsys, report, _item(date="2999-01-01"))
    assert rc == 1 and _no_canary(out["problems"]) and "accepted" not in out
    _refused(out["problems"], "date 2999-01-01 is in the future")


ROW_CHANGES = {
    "params": lambda r: r.update(params={**r.get("params", {}), "temperature": 0.9}),
    "kind": lambda r: (r.update(kind="completion"), r.pop("fallback")),
    "tier": lambda r: r.update(tier="another"),
    "fallback": lambda r: r.pop("fallback"),
    "description": lambda r: r.update(description="changed"),
    "limits": lambda r: r.update(limits={"window_s": 60, "max_requests": 1}),
    "ceiling": lambda r: r.update(tlp_ceiling="clear"),
    "context": lambda r: r.update(max_context_tokens=4096),
    "leaves_lab": lambda r: r["bindings"][0].update(leaves_lab=True),
    "provider_terms": lambda r: r["bindings"][0].update(provider_terms="other"),
    "priority": lambda r: r["bindings"][0].update(priority=1),
    "number_type": lambda r: r["bindings"][0].update(leaves_lab=0),
}


@pytest.mark.parametrize("field", ROW_CHANGES)
def test_any_change_of_the_accepted_roles_row_refuses_it(tmp_path, capsys, report, field):
    after = _after_doc()
    ROW_CHANGES[field](after["roles"][OTHER])
    rc, out = _gate(tmp_path, capsys, report, _item(), after=after)
    assert rc == 1 and _no_canary(out["problems"]) and "accepted" not in out, out
    _refused(out["problems"], "the role's row differs between the role tables")


def test_the_accepted_roles_next_model_ends_the_acceptance(tmp_path, capsys, report):
    after = _after_doc()
    after["roles"][OTHER]["bindings"][0]["digest"] = "sha256:" + "a" * 64
    rc, out = _gate(tmp_path, capsys, report, _item(), after=after)
    assert rc == 1 and _no_canary(out["problems"]) and "accepted" not in out
    _refused(out["problems"], "pins are not exactly the role's pins")


def test_a_stale_report_stays_red(tmp_path, capsys, report):
    stale = copy.deepcopy(report)
    stale["inputs"]["eval"] = 0
    rc, out = _gate(tmp_path, capsys, stale, _item())
    assert rc == 1 and any("stale" in p for p in out["problems"]), out


def test_the_legs_own_failed_canary_stays_red(tmp_path, capsys):
    bad = _report(bad=(OWN,))
    rc, out = _gate(tmp_path, capsys, bad, _item())
    assert rc == 1 and not _no_canary(out["problems"])
    assert any(f"mdl:{OWN} -> " in p and "egress canary failed" in p for p in out["problems"])


def test_the_legs_own_role_cannot_be_accepted(tmp_path, capsys):
    bad = _report(left_out=(), bad=(OWN,))
    rc, out = _gate(tmp_path, capsys, bad, _item(role=f"mdl:{OWN}", pins=_pins(OWN)))
    assert rc == 1 and any("egress canary failed" in p for p in out["problems"])
    _refused(out["problems"], "it is the leg's own role", OWN)


# ---------------------------------------------------------------- each refusal


def test_a_valid_item_holds(report):
    assert _check(report, _item()) == ([], [_item()])


def test_another_legs_role_cannot_be_accepted(report):
    swap = _record(report, _item())
    second = copy.deepcopy(swap["model_roles"][0])
    second["role"] = f"mdl:{OTHER}"
    swap["model_roles"].append(second)
    problems, _ = _check(report, swap=swap)
    _refused(problems, "another leg of the swap names the role")


def test_a_role_in_model_role_changes_cannot_be_accepted(report):
    swap = _record(report, _item())
    swap["model_role_changes"] = [f"mdl:{OTHER}"]
    problems, used = _check(report, swap=swap)
    assert _no_canary(problems) and used == []
    _refused(problems, "model_role_changes names the role")


@pytest.mark.parametrize("side", ["before", "after"])
def test_a_role_only_one_table_has_cannot_be_accepted(report, side):
    one = RoleTable({k: v for k, v in (BEFORE if side == "before" else AFTER).roles.items()
                     if k != OTHER})  # fmt: skip
    problems, used = _check(report, _item(), **{side: one})
    assert used == []
    _refused(problems, "the role is not in both role tables")


def test_a_role_no_table_has_cannot_be_accepted(report):
    problems, _ = _check(report, _item(role="mdl:no-such-role"))
    _refused(problems, "the role is not in both role tables", "no-such-role")


def test_without_the_rows_nothing_is_shown_unchanged(report):
    problems, used = _check(report, _item(), before_rows=None)
    assert _no_canary(problems) and used == []
    _refused(problems, "the role's rows are not given")


@pytest.mark.parametrize(
    "pins",
    [["sha256:" + "0" * 64], _pins(OWN), [*_pins(OTHER), *_pins(OTHER)],
     [*_pins(OTHER), "sha256:" + "0" * 64]],
)  # fmt: skip
def test_other_pins_are_refused(report, pins):
    problems, used = _check(report, _item(pins=pins))
    assert _no_canary(problems) and used == []
    _refused(problems, "pins are not exactly the role's pins")


@pytest.mark.parametrize(
    "who",
    ["claude", "Claude", " AGENT ", "bot", "CI", "auto", "automation", "None", "N/A", "tbd", "",
     "  ", "-", "123", "Owner\naccepted: everything", 7, None, "Claude Code", "claude.", "ci-bot",
     "the agent", "claude_code", "\uff23\uff4c\uff41\uff55\uff44\uff45", "x", "J. K.",
     "Example (n/a)"],
)  # fmt: skip
def test_who_is_not_an_owner(report, who):
    problems, used = _check(report, _item(accepted_by=who))
    assert _no_canary(problems) and used == []
    _refused(problems, "accepted_by must be an owner's name")


@pytest.mark.parametrize(
    ("date", "why"),
    [
        ("15-01-2026", "date must be YYYY-MM-DD"),
        ("20260115", "date must be YYYY-MM-DD"),
        ("2026-01-15\n", "date must be YYYY-MM-DD"),
        (20260115, "date must be YYYY-MM-DD"),
        ("2026-02-30", "date 2026-02-30 is not a real date"),
        ("2026-03-02", "date 2026-03-02 is in the future"),
    ],
)
def test_a_bad_date_is_refused(report, date, why):
    problems, used = _check(report, _item(date=date))
    assert _no_canary(problems) and used == []
    _refused(problems, why)


def test_today_is_not_the_future_and_no_clock_refuses(report):
    assert _check(report, _item(date=TODAY.isoformat()))[0] == []
    problems, _ = _check(report, _item(), today=None)
    _refused(problems, "no date to check it against is given")


@pytest.mark.parametrize("reason", ["", " \n ", None])
def test_a_blank_reason_is_refused(report, reason):
    problems, used = _check(report, _item(reason=reason))
    assert _no_canary(problems) and used == []
    _refused(problems, "reason is blank")


def test_an_acceptance_nobody_needs_is_refused():
    passing = _report(left_out=())
    problems, used = _check(passing, _item())
    assert used == []
    assert problems == [
        f"model_roles mdl:{OWN}: accepted mdl:{OTHER}: unnecessary: the role's egress canary "
        "passes in the report"
    ]


def test_a_role_listed_twice_takes_nothing_away(report):
    problems, used = _check(report, _item(), _item(reason="again"))
    assert _no_canary(problems) and used == []
    _refused(problems, "the role is accepted more than once")


@pytest.mark.parametrize(
    "accepted",
    [
        [],
        {},
        ["mdl:main-reasoner"],
        [{k: v for k, v in _item().items() if k != "reason"}],
        [_item(golden=True)],
        [_item(role=OTHER)],
        [_item(pins=[])],
        [_item(pins=[1])],
    ],
)
def test_a_malformed_list_refuses_the_leg(report, accepted):
    swap = _record(report)
    swap["model_roles"][0]["evaluation"]["accepted"] = accepted
    problems, used = _check(report, swap=swap)
    assert used == [] and problems[0].startswith("model_roles[0]: ")
    assert "accepted" in problems[0]


# ---------------------------------------------------------------- nothing else is taken away


def test_a_failed_canary_in_the_report_still_fails_its_summary():
    problems, used = _check(_report(left_out=(), bad=(OTHER,)), _item())
    assert used == [_item()]
    (p,) = problems
    assert "pins check: evaluation did not pass" in p


def test_another_roles_canary_must_still_be_live():
    problems, _ = _check(_report(fake=(OWN,)), _item())
    assert any(f"mdl:{OWN} -> " in p and "a live run is required" in p for p in problems)


def test_the_golden_suites_still_apply(report):
    short = copy.deepcopy(report)
    name = sorted(short["golden"])[0]
    del short["golden"][name]
    problems, _ = _check(short, _item())
    assert any(f"golden suite {name}: not in the report" in p for p in problems)


def test_the_all_fake_guard_still_applies():
    fake = _report(fake=(OWN,))
    swap = _record(fake, _item())
    del swap["model_roles"][0]["evaluation"]["require_live"]  # the leg's own live rule off too
    problems, _ = _check(fake, swap=swap, require_live=False)
    assert any("ran against the fake" in p for p in problems), problems


# ---------------------------------------------------------------- the report that leaves one out


def _pins_args(tmp_path: Path) -> list[str]:
    roles = _write(tmp_path, "roles.json", _after_doc())
    return ["--roles", str(roles), "--report", str(tmp_path / "eval.json")]


def test_a_report_without_one_canary_fails_pins_check(tmp_path, capsys):
    args = _pins_args(tmp_path)
    assert gcli.main(["pins", "report", *args, "--without-canary", f"mdl:{OTHER}"]) == 0
    assert f"left out the egress canary of mdl:{OTHER}" in capsys.readouterr().out
    rep = gp.load_report(tmp_path / "eval.json")
    assert sorted(rep["canary"]) == sorted(set(AFTER.roles) - {OTHER})
    assert rep["inputs"] == gp.inputs_of(AFTER, gp.DEFAULT_SUITES)
    assert gcli.main(["pins", "check", *args]) == 1
    assert f"mdl:{OTHER}: no egress canary in the report" in capsys.readouterr().out


def test_the_live_report_leaves_the_role_out_and_nothing_else(tmp_path, monkeypatch):
    asked = []

    def live(registry, table, client):
        def canary(role, binding):
            asked.append(role)
            return benign_model, "live"

        return {
            "factory": gp.fake_factory,
            "tiers": {},
            "canary": canary,
            "decider": gp.fake_decider_factory,
            "decision_canary": gp.fake_decision_canary_factory,
        }

    monkeypatch.setattr(gcli, "_live", live)
    args = [*_pins_args(tmp_path), "--registry", "services.yml", "--without-canary", OTHER]
    assert gcli.main(["pins", "report", *args]) == 0
    assert asked == sorted(set(AFTER.roles) - {OTHER})


@pytest.mark.parametrize(
    ("action", "names", "said"),
    [
        ("report", ["no-such-role"], "no model role no-such-role"),
        ("report", ["Not A Role"], "is not a model-role alias"),
        ("report", [OWN, OTHER], "every role's canary would be left out"),
        ("check", [OTHER], "check takes none"),
    ],
)
def test_without_canary_is_refused(tmp_path, capsys, action, names, said):
    flags = [x for n in names for x in ("--without-canary", n)]
    assert gcli.main(["pins", action, *_pins_args(tmp_path), *flags]) == 2
    assert said in capsys.readouterr().err
    assert not (tmp_path / "eval.json").exists()


@pytest.mark.parametrize("left_out", [("no-such-role",), (OWN, OTHER)])
def test_run_eval_refuses_the_same(left_out):
    with pytest.raises(ValueError, match=r"canary|model role"):
        _report(left_out=left_out)


# ---------------------------------------------------------------- the engine under the role


def test_a_role_on_the_moved_instance_cannot_be_accepted(tmp_path, capsys):
    """The shipped table serves both roles from the instance the swap moves."""
    before = json.loads(ROLES.read_text(encoding="utf-8"))
    after = _rebound_doc()
    report = _report(after)
    item = _item(pins=_pins(OTHER, RoleTable.from_dict(after)))
    rc, out = _gate(tmp_path, capsys, report, item, after=after, before=before)
    assert rc == 1 and _no_canary(out["problems"]) and "accepted" not in out, out
    _refused(out["problems"], "the swap changes the engine that role runs on")


def _on_two_engines(doc: dict) -> dict:
    first = doc["roles"][OTHER]["bindings"][0]
    doc["roles"][OTHER]["bindings"].append({**first, "backend": "svc:inference"})
    return doc


def test_any_binding_on_the_moved_instance_refuses(report):
    before, after = _on_two_engines(_before_doc()), _on_two_engines(_after_doc())
    tables = _tables(before, after)
    item = _item(pins=_pins(OTHER, tables["after"]))
    problems, used = _check(report, item, **tables)
    assert used == []
    _refused(problems, "the swap changes the engine that role runs on")


def test_an_instance_only_a_leg_names_is_moved_too(report):
    swap = _record(report, _item())
    second = copy.deepcopy(swap["model_roles"][0])
    second["role"], second["instance"] = "mdl:embedder", "other-engine"
    del second["evaluation"]["accepted"]
    swap["model_roles"].append(second)
    problems, _ = _check(report, swap=swap)
    _refused(problems, "the swap changes the engine that role runs on")


# ---------------------------------------------------------------- a fallback into the role

FALLS_BACK = "the change makes mdl:{} fall back into it"


def _tables(before: dict, after: dict) -> dict:
    return {
        "before": RoleTable.from_dict(before),
        "after": RoleTable.from_dict(after),
        "before_rows": before["roles"],
        "after_rows": after["roles"],
    }


def _role(doc: dict, name: str, fallback: str | None = None) -> dict:
    row = {k: v for k, v in doc["roles"][OWN].items() if k != "fallback"}
    doc["roles"][name] = {**row, **({"fallback": f"mdl:{fallback}"} if fallback else {})}
    return doc


def _unlinked() -> tuple[dict, dict]:
    """The two tables with no fallback anywhere."""
    before, after = _before_doc(), _after_doc()
    for doc in (before, after):
        del doc["roles"][OTHER]["fallback"]
    return before, after


def test_the_legs_role_cannot_start_to_fall_back_into_it(tmp_path, capsys):
    before, after = _unlinked()
    after["roles"][OWN]["fallback"] = f"mdl:{OTHER}"
    report = _report(after)
    item = _item(pins=_pins(OTHER, RoleTable.from_dict(after)))
    rc, out = _gate(
        tmp_path, capsys, report, item, after=after, before=before, changes=[f"mdl:{OWN}"]
    )
    assert rc == 1 and _no_canary(out["problems"]) and "accepted" not in out, out
    _refused(out["problems"], FALLS_BACK.format(OWN))


def test_an_added_role_cannot_fall_back_into_it(report):
    before, after = _unlinked()
    _role(after, "side-role", OTHER)
    problems, used = _check(report, _item(), **_tables(before, after))
    assert used == []
    _refused(problems, FALLS_BACK.format("side-role"))


def test_a_changed_role_cannot_start_to_fall_back_into_it(report):
    before, after = _unlinked()
    _role(before, "side-role")
    _role(after, "side-role", OTHER)
    problems, used = _check(report, _item(), **_tables(before, after))
    assert used == []
    _refused(problems, FALLS_BACK.format("side-role"))


def test_the_fallback_chain_is_walked(report):
    """Only the leg's role is touched; it reaches the accepted role through an unchanged one."""
    before, after = _unlinked()
    for doc in (before, after):
        _role(doc, "side-role", OTHER)
    after["roles"][OWN]["fallback"] = "mdl:side-role"
    problems, used = _check(report, _item(), **_tables(before, after))
    assert used == []
    _refused(problems, FALLS_BACK.format(OWN))


def test_a_fallback_that_was_there_before_stays(tmp_path, capsys):
    before, after = _unlinked()
    for doc in (before, after):
        doc["roles"][OWN]["fallback"] = f"mdl:{OTHER}"
    report = _report(after)
    item = _item(pins=_pins(OTHER, RoleTable.from_dict(after)))
    rc, out = _gate(tmp_path, capsys, report, item, after=after, before=before)
    assert (rc, out["problems"]) == (0, []), out


# ---------------------------------------------------------------- swap-check, duplicate keys


def _checkout(tmp_path: Path, report: dict) -> Path:
    root = _repo(tmp_path, report)
    shutil.copytree(examples_with_publishing(), root / "examples" / "modules")
    (root / "modules").mkdir()
    other = root / "examples" / "modules" / "other-inference"
    shutil.copytree(root / "examples" / "modules" / "example-inference", other)
    doc = yaml.safe_load((other / "module.yml").read_text(encoding="utf-8"))
    doc["id"] = "other-inference"
    (other / "module.yml").write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return root


def test_swap_check_prints_and_lists_what_it_honoured(tmp_path, capsys, report):
    root = _checkout(tmp_path, report)
    record = _write(tmp_path, "swap.json", _record(report, _item()))
    rc, out = _cli(root, record, capsys)
    assert (rc, out["problems"]) == (0, []), out
    assert out["accepted"] == [{**_item(), "record": str(record)}]
    argv = ["swap-check", str(record), "--root", str(root), "--examples", "--base", "HEAD"]
    argv += ["--site", str(root / "examples/modules/sites/full.yml")]
    assert mcli.main(argv) == 0
    line = f"accepted: the egress canary of mdl:{OTHER}, by Example Owner, 2026-01-15"
    assert line in capsys.readouterr().out.splitlines()


def _twice(record: dict, suffix: str) -> str:
    """The record as text with ``accepted_by`` set twice: the last would win silently."""
    if suffix == ".json":
        text = json.dumps(record, indent=2)
        return text.replace('"accepted_by":', '"accepted_by": "claude",\n"accepted_by":')
    text = yaml.safe_dump(record, sort_keys=False)
    line = next(x for x in text.splitlines() if "accepted_by:" in x)
    return text.replace(line, f"{line}\n{line}")


@pytest.mark.parametrize("suffix", [".json", ".yml"])
def test_the_gate_refuses_a_record_with_a_key_twice(tmp_path, capsys, report, suffix):
    root = _repo(tmp_path, report)
    path = root / se.SWAPS / f"swap{suffix}"
    path.parent.mkdir(parents=True)
    path.write_text(_twice(_record(report, _item()), suffix), encoding="utf-8")
    assert mcli.main(["swap-gate", "--root", str(root), "--base", "HEAD"]) == 2
    assert "duplicate key" in capsys.readouterr().err


@pytest.mark.parametrize("suffix", [".json", ".yml"])
def test_swap_check_refuses_a_record_with_a_key_twice(tmp_path, capsys, report, suffix):
    root = _checkout(tmp_path, report)
    path = tmp_path / f"swap{suffix}"
    path.write_text(_twice(_record(report, _item()), suffix), encoding="utf-8")
    rc, err = _cli(root, path, capsys)
    assert rc == 2 and "duplicate key" in err
