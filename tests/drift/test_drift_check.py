# SPDX-License-Identifier: Apache-2.0
"""``hnx drift`` (ADR-0004 decision 5): a fake ansible-playbook stands in for every host."""

from __future__ import annotations

import datetime as dt
import json
import stat
import sys
from pathlib import Path

import yaml

from homelabnext import cli
from homelabnext.drift import cli as drift
from homelabnext.registers.schema import validate_invariants

ROOT = Path(__file__).resolve().parents[2]
NOW = dt.datetime(2026, 12, 19, 4, 30, tzinfo=dt.UTC)

CLEAN = "PLAY [x]\nTASK [Gathering Facts]\nok: [h1]\nPLAY RECAP\nh1 : ok=3 changed=0 unreachable=0 failed=0 skipped=0\n"
DRIFTED = (
    "TASK [Write the config]\nchanged: [h1]\n--- before\n+++ after\n-token=hunter2\n"
    "TASK [Start]\nok: [h1]\nPLAY RECAP\nh1 : ok=4 changed=1 unreachable=0 failed=0 skipped=0\n"
)
BROKEN = (
    "TASK [x]\nfatal: [h1]: UNREACHABLE!\nPLAY RECAP\nh1 : ok=0 changed=0 unreachable=1 failed=0\n"
)


def fake_ansible(table: dict[str, tuple[int, str]]):
    seen: list[list[str]] = []

    def run(argv: list[str], timeout: int) -> tuple[int, str]:
        seen.append(argv)
        return table[Path(argv[-1]).name]

    return run, seen


def test_each_playbook_is_unchanged_changed_or_failed_and_runs_in_check_mode():
    run, seen = fake_ansible(
        {"a.yml": (0, CLEAN), "b.yml": (2, DRIFTED), "c.yml": (4, BROKEN), "d.yml": (1, "")}
    )
    doc = drift.check(["/p/a.yml", "/p/b.yml", "/p/c.yml", "/p/d.yml"], "/inv", run=run, now=NOW)
    rows = doc["roles"]
    assert rows["a"] == {"status": "unchanged"}
    assert (
        rows["b"]["status"] == "unchanged" or rows["b"]["status"] == "failed"
    )  # rc 2 is a failure
    run, _ = fake_ansible({"b.yml": (0, DRIFTED)})
    rows = drift.check(["/p/b.yml"], "/inv", run=run, now=NOW)["roles"]
    assert rows["b"] == {"status": "changed", "changed_tasks": ["Write the config"], "changed": 1}
    assert doc["roles"]["c"]["status"] == doc["roles"]["d"]["status"] == "failed"
    assert doc["summary"] == {"changed": 0, "unchanged": 1, "failed": 3}
    for argv in seen:
        assert argv[:5] == ["ansible-playbook", "-i", "/inv", "--check", "--diff"]
        assert argv[-1].startswith("/p/")


def test_the_diff_text_is_never_stored():
    run, _ = fake_ansible({"b.yml": (0, DRIFTED)})
    doc = drift.check(["/p/b.yml"], "/inv", run=run, now=NOW)
    assert "hunter2" not in json.dumps(doc)


def test_exit_codes_changed_beats_failed_and_failed_is_not_a_pass():
    run, _ = fake_ansible({"a.yml": (0, CLEAN), "b.yml": (0, DRIFTED), "c.yml": (4, BROKEN)})
    code = lambda names: drift.exit_code(  # noqa: E731
        drift.check([f"/p/{n}.yml" for n in names], "/i", run=run, now=NOW)
    )
    assert code("a") == 0
    assert code("ab") == 1
    assert code("abc") == 1
    assert code("ac") == 100


def _write(tmp_path: Path, table, when=NOW) -> Path:
    run, _ = fake_ansible(table)
    path = tmp_path / "out" / "results.json"
    drift.write(drift.check([f"/p/{n}" for n in table], "/inv", run=run, now=when), path)
    return path


def test_the_document_is_written_atomically_group_readable_and_judged_by_verdict(tmp_path):
    path = _write(tmp_path, {"a.yml": (0, CLEAN)})
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert not [p for p in path.parent.iterdir() if p != path]
    assert drift.verdict(path, 3600, NOW) == (0, "1 role playbooks unchanged in check mode")
    code, text = drift.verdict(path, 3600, NOW + dt.timedelta(hours=2))
    assert code == 100 and "stopped running" in text
    path = _write(tmp_path, {"a.yml": (0, CLEAN), "b.yml": (0, DRIFTED)})
    assert drift.verdict(path, 3600, NOW) == (1, "would change: b")
    path = _write(tmp_path, {"a.yml": (0, CLEAN), "c.yml": (4, BROKEN)})
    assert drift.verdict(path, 3600, NOW) == (100, "could not be checked: c")
    assert drift.verdict(tmp_path / "none.json", 3600, NOW)[0] == 100
    (tmp_path / "bad.json").write_text("{")
    assert drift.verdict(tmp_path / "bad.json", 3600, NOW)[0] == 100


def test_the_command_end_to_end_with_a_fake_ansible_playbook_on_disk(tmp_path, capsys):
    fake = tmp_path / "fake-ap"
    fake.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "print(open(sys.argv[-1]).read())\n"
        "assert '--check' in sys.argv and '--diff' in sys.argv\n"
    )
    fake.chmod(0o755)
    pbs = []
    for name, body in {"ok": CLEAN, "drifted": DRIFTED}.items():
        pb = tmp_path / f"{name}.yml"
        pb.write_text(body)
        pbs.append(str(pb))
    out = tmp_path / "res.json"
    rc = cli.main(
        ["drift", "check", "-i", "/inv", "--out", str(out), "--ansible-playbook", str(fake), *pbs]
    )
    assert rc == 1
    doc = json.loads(out.read_text())
    assert {n: r["status"] for n, r in doc["roles"].items()} == {
        "ok": "unchanged",
        "drifted": "changed",
    }
    assert json.loads(capsys.readouterr().out) == doc
    assert cli.main(["drift", "verdict", str(out)]) == 1
    assert (
        cli.main(
            [
                "drift",
                "check",
                "-i",
                "/inv",
                "--ansible-playbook",
                str(tmp_path / "missing"),
                pbs[0],
            ]
        )
        == 100
    )


def test_the_readmes_criterion_is_a_valid_register_row_naming_the_verdict_command():
    text = (ROOT / "modules/lab-checks/README.md").read_text()
    block = text.split("<!-- criterion: role-drift -->\n```yaml\n")[1].split("```")[0]
    (row,) = yaml.safe_load(block)
    reg = validate_invariants(
        {"pillars": [{"letter": "N", "title": "Lab"}], "criteria": [dict(row)]}
    )
    assert [c["id"] for c in reg["criteria"]] == [row["id"]]
    assert row["observable"].startswith("hnx drift verdict ") and "unchecked" in row["statement"]
