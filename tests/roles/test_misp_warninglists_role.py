# SPDX-License-Identifier: Apache-2.0
"""Role ``misp``, the warning lists (tasks/warninglists.yml), run on localhost: a fake ``docker``
runs the role's own script with a fake ``curl`` that answers as the platform's controller does
(MISP 2.5.44, app/Controller/WarninglistsController.php: ``index`` and ``toggleEnable``)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_cases, run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "modules" / "misp" / "roles" / "misp"
KEY = "k" * 20 + "7" * 20

_DOCKER = r"""
import os, sys
open(LOG, "a").write("docker " + " ".join(sys.argv[1:]) + "\n")
os.execvp("sh", ["sh", "-c", sys.argv[-1]])
"""

_CURL = r"""
import json, sys
args = sys.argv[1:]
open(LOG, "a").write("curl " + " ".join(args) + "\n")
config = sys.stdin.read()
if 'header = "Authorization: KEY"' not in config:
    sys.exit(22)
url = args[-1]
state = json.load(open(STATE))
if url.endswith("/warninglists/index"):
    rows = [{"Warninglist": row} for row in state["lists"]]
    print(json.dumps({"Warninglists": rows}))
elif url.endswith("/warninglists/toggleEnable"):
    body = json.loads(args[args.index("-d") + 1])
    assert set(body) == {"id", "enabled"} and args[args.index("-X") + 1] == "POST"
    open(LOG, "a").write("toggle " + json.dumps(body, sort_keys=True) + "\n")
    if state["refuse"]:
        print(json.dumps({"saved": False, "errors": "Warninglist(s) could not be toggled."}))
    else:
        ids = [str(i) for i in body["id"]]
        if state["partly"]:
            ids = ids[:1]
        for row in state["lists"]:
            if row["id"] in ids:
                row["enabled"] = bool(body["enabled"])
        json.dump(state, open(STATE, "w"))
        print(json.dumps({"saved": True, "success": "done"}))
else:
    sys.exit(22)
"""

# one name is a part of another: an exact name must not take both
NAMES = {"1": "List of a", "2": "List of a, more", "3": "List of b", "4": "List of c"}


def _platform(tmp_path, on=(), **flags):
    bindir = tmp_path / "fakebin"
    bindir.mkdir(exist_ok=True)
    log, state = repr(str(tmp_path / "calls.log")), repr(str(tmp_path / "state.json"))
    fake(bindir / "docker", _DOCKER.replace("LOG", log))
    fake(bindir / "curl", _CURL.replace("LOG", log).replace("STATE", state).replace("KEY", KEY))
    lists = [{"id": i, "name": n, "enabled": i in on} for i, n in NAMES.items()]
    doc = {"lists": lists, "refuse": False, "partly": False, **flags}
    (tmp_path / "state.json").write_text(json.dumps(doc))


def _run(tmp_path, wanted, *, check=False, key=KEY):
    return run_role(
        tmp_path, str(ROLE), "warninglists",
        {
            "misp_dir": str(tmp_path / "compose"),
            "misp_warninglists_enabled": wanted,
            "misp_admin_key_ref": "secret:test/admin",
        },
        env={
            "PATH": f"{tmp_path / 'fakebin'}:{os.environ['PATH']}",
            "HNX_SECRET_TEST_ADMIN": key,
        },
        verbose=True, check=check,
    )  # fmt: skip


def _on(tmp_path):
    return {
        x["id"] for x in json.loads((tmp_path / "state.json").read_text())["lists"] if x["enabled"]
    }


def _toggles(tmp_path):
    log = (tmp_path / "calls.log").read_text().splitlines()
    return [json.loads(x.removeprefix("toggle ")) for x in log if x.startswith("toggle ")]


def _changed(r):
    return int(r.stdout.rsplit("changed=", 1)[1].split()[0])


def test_exactly_the_named_lists_end_on_and_a_second_run_changes_nothing(tmp_path):
    _platform(tmp_path, on={"3", "4"})
    r = _run(tmp_path, ["List of a", "List of c"])
    assert r.returncode == 0, r.stdout + r.stderr
    assert _on(tmp_path) == {"1", "4"} and _changed(r) == 2
    assert _toggles(tmp_path) == [{"enabled": 1, "id": [1]}, {"enabled": 0, "id": [3]}]
    again = _run(tmp_path, ["List of a", "List of c"])
    assert again.returncode == 0 and _changed(again) == 0, again.stdout + again.stderr
    assert len(_toggles(tmp_path)) == 2
    calls = (tmp_path / "calls.log").read_text()
    assert KEY not in calls + r.stdout + r.stderr + again.stdout + again.stderr


def test_a_dry_run_reports_and_changes_nothing(tmp_path):
    _platform(tmp_path, on={"3"})
    r = _run(tmp_path, ["List of a"], check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _on(tmp_path) == {"3"} and _toggles(tmp_path) == [] and _changed(r) == 1
    assert "to switch on: ['List of a']; to switch off: ['List of b']" in r.stdout


def test_a_dry_run_before_the_key_is_accepted_says_so_and_a_real_run_fails(tmp_path):
    _platform(tmp_path)
    r = _run(tmp_path, ["List of a"], check=True, key="w" * 40)
    assert r.returncode == 0 and "were not read" in r.stdout, r.stdout + r.stderr
    r = _run(tmp_path, ["List of a"], key="w" * 40)
    assert r.returncode != 0 and "could not be read" in r.stdout
    assert "w" * 40 not in r.stdout + r.stderr


def test_a_name_the_platform_does_not_have_is_named_and_nothing_is_switched(tmp_path):
    _platform(tmp_path, on={"3"})
    r = _run(tmp_path, ["List of a", "list of b"])  # the case differs
    assert r.returncode != 0 and 'no warning list named \\"list of b\\"' in r.stdout, r.stdout
    assert _on(tmp_path) == {"3"} and _toggles(tmp_path) == []


@pytest.mark.parametrize(
    ("flags", "why"),
    [({"refuse": True}, "did not save"), ({"partly": True}, "are not the ones")],
)
def test_an_answer_of_200_that_did_not_save_fails_the_run(tmp_path, flags, why):
    _platform(tmp_path, on={"3", "4"}, **flags)
    r = _run(tmp_path, ["List of a"])
    assert r.returncode != 0 and why in r.stdout, r.stdout + r.stderr


def test_the_option_is_validated(tmp_path):
    base = {
        "misp_logical_id": "cti",
        "misp_admin_email": "admin@example.test",
        "misp_admin_org": "Example",
        "misp_bind": f"192.0.2.{10}",
    }
    bad = ["List of a", [""], ["  "], [3], ["a", "a"], {"a": 1}]
    cases = [{"misp_warninglists_enabled": v} for v in [[], ["a", "b"], *bad]]
    out = run_cases(tmp_path, str(ROLE), "validate", base, cases)
    assert [failed for failed, _ in out] == [False, False] + [True] * len(bad), out


def test_the_role_leaves_the_lists_alone_unless_some_are_named_and_does_it_after_the_keys():
    tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    names = [t.get("ansible.builtin.include_tasks") for t in tasks]
    at = names.index("warninglists.yml")
    assert at > names.index("keys.yml")
    assert tasks[at]["when"] == "misp_start | bool and misp_warninglists_enabled | length > 0"
    assert (
        yaml.safe_load((ROLE / "defaults/main.yml").read_text())["misp_warninglists_enabled"] == []
    )
