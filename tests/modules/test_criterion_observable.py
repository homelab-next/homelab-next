# SPDX-License-Identifier: Apache-2.0
"""What a module's criterion may run (ADR-0049 decision 7): ``hnx scripts run`` of a check the
module catalogues, or the module's own plugin.  Anything else is refused at load, except the
in-tree criteria ``tools/criterion_observable.allow.yml`` lists with their exact command."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import rules as mr

ROOT = Path(__file__).resolve().parents[2]
ALLOW = yaml.safe_load((ROOT / mr.OBSERVABLE_ALLOW).read_text(encoding="utf-8"))["allow"]
RUN = "/opt/hnx/bin/hnx scripts run"
HEADER = """\
#!/usr/bin/env python3
# hnx-script:
#   id: {sid}
#   kind: {kind}
#   purpose: A check of the test module.
#   owner: maintainers
#   trigger: [manual]
#   inputs: nothing
#   outputs: one line
#   exit: {{"0": ok, "1": red}}
"""


def _criterion(observable: str, evidence: str = "auto") -> dict:
    return {"id": "m/x", "evidence": evidence, "observable": observable}


@pytest.fixture
def module(tmp_path):
    (tmp_path / "m" / "checks").mkdir(parents=True)
    for sid, kind in (("good", "check"), ("writer", "tool")):
        (tmp_path / "m" / "checks" / f"{sid}.py").write_text(HEADER.format(sid=sid, kind=kind))
    return tmp_path / "m"


def _problems(module, observable, **kw):
    return mr.observable_problems([_criterion(observable)], "m", module, **kw)


@pytest.mark.parametrize(
    "text",
    [f"{RUN} m/good", f"{RUN} m/good --part a --age=3 site/file.yml", "hnx scripts run m/good"],
)
def test_the_modules_own_catalogued_check_is_allowed(module, text):
    assert _problems(module, text) == []


@pytest.mark.parametrize(
    "text",
    [
        "/opt/hnx/bin/hnx lake source-census",
        "/usr/local/libexec/x/check",
        "test -e /etc/x",
        "./hnx scripts run m/good",
        f"{RUN} other/good",
        f"{RUN} m/absent",
        f"{RUN} m/writer",  # not kind: check
        f"{RUN} m/good; id",
        f"{RUN} m/good && id",
        f"{RUN} m/good | cat",
        f"{RUN} m/good > /tmp/x",
        f"{RUN} m/good `id`",
        f"{RUN} m/good $(id)",
        f"{RUN} m/good $HOME",
        f"{RUN} m/good a#;id",  # a shell lexer drops the rest as a comment, the shell does not
        f"{RUN} m/good\nid",
    ],
)
def test_any_other_form_is_refused_with_the_fix(module, text):
    (problem,) = _problems(module, text)
    assert "criterion m/x: module m may not run" in problem
    assert "scripts run m/<script id>" in problem and "evidence: plugin" in problem


@pytest.mark.parametrize("evidence", ["manual", "plugin"])
def test_a_criterion_that_runs_no_command_is_not_judged(module, evidence):
    cr = _criterion("read the report", evidence)
    assert mr.observable_problems([cr], "m", module) == []


@pytest.mark.parametrize(
    "arg", ["-h", "--help", "--he", "--control=x.json", "--fixture", "--records x", "--rec=x"]
)
def test_an_argument_that_answers_without_looking_is_refused(module, arg):
    header = HEADER.format(sid="good", kind="check") + "#   input_args: [--records]\n"
    (module / "checks" / "good.py").write_text(header)
    (problem,) = _problems(module, f"{RUN} m/good {arg}")
    assert "answers from a help text or a recorded input" in problem
    assert _problems(module, f"{RUN} m/good --criterion x --hours 3") == []


def test_an_allowed_entry_excuses_its_exact_command_only(module):
    allowed = {("m/x", "old-check run")}
    assert _problems(module, "old-check run", allowed=allowed) == []
    assert _problems(module, "old-check run --other", allowed=allowed)


OLD = "/opt/hnx/bin/hnx agent-ops check --criterion trace-complete"


def _load(path):
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def _listed_tree(top: Path) -> Path:
    """A tree with a copy of a module whose one criterion keeps an older command, and the list that
    excuses exactly that (the shipped list is empty)."""
    mod_dir = top / "modules" / "agent-ops"
    shutil.copytree(ROOT / "modules" / "agent-ops", mod_dir)
    path = mod_dir / "criteria" / "criteria.yml"
    doc = _load(path)
    doc["criteria"][0]["observable"] = OLD
    path.write_text(yaml.safe_dump(doc))
    listed = top / mr.OBSERVABLE_ALLOW
    listed.parent.mkdir()
    entry = {"id": doc["criteria"][0]["id"], "observable": OLD, "reason": "older form"}
    listed.write_text(yaml.safe_dump({"allow": [entry]}))
    return mod_dir


def _refused(mod_dir: Path, roots) -> list[str]:
    found = mr.module_problems(_load(mod_dir / "module.yml"), mod_dir, {}, _load, roots)
    return [p for p in found if "may not run this observable" in p]


def test_the_loader_refuses_and_only_the_public_tree_is_excused(tmp_path):
    """The rule is part of ``module_problems``: an in-tree module keeps a listed command; the same
    manifest outside the public tree (a site's own module) is refused."""
    mod_dir = _listed_tree(tmp_path)
    assert _refused(mod_dir, (tmp_path / "modules",)) == []
    assert len(_refused(mod_dir, (tmp_path / "elsewhere",))) == 1


def test_an_installed_hnx_reads_the_list_of_the_tree_the_modules_are_in(tmp_path, monkeypatch):
    """A site's CI and its deploys run an installed ``hnx`` over a checkout's modules: this code is
    then in no checkout, and the listed criteria must pass all the same (2026-12-27: they did not,
    and every site check of this repository's own modules failed)."""
    monkeypatch.setenv("HNX_DATA_DIR", str(ROOT))  # an installed copy carries its own schemas
    monkeypatch.setattr(mr.paths, "checkout_root", lambda: None)
    mod_dir = _listed_tree(tmp_path / "tree")
    assert _refused(mod_dir, (tmp_path / "tree" / "modules",)) == []
    # the list is that tree's own: a copy of the module without it gets no exception
    bare = tmp_path / "bare" / "modules" / "agent-ops"
    shutil.copytree(mod_dir, bare)
    assert _refused(bare, (tmp_path / "bare" / "modules",))


def test_every_entry_of_the_allow_file_is_still_needed_and_has_a_reason():
    found = {}
    for manifest in sorted((ROOT / "modules").glob("*/module.yml")):
        doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        for e in (doc.get("contributes") or {}).get("invariants", []):
            crit = yaml.safe_load((manifest.parent / e["file"]).read_text(encoding="utf-8"))
            for c in crit["criteria"]:
                if mr.observable_problems([c], doc["id"], manifest.parent):
                    found[c["id"]] = c["observable"]
    assert {e["id"]: e["observable"] for e in ALLOW} == found
    assert all(e["reason"].strip() for e in ALLOW)
