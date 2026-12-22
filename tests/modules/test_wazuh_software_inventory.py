# SPDX-License-Identifier: Apache-2.0
"""The wazuh role's software inventory metrics: what is selected, escaped and refused."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import yaml

SCRIPT = (
    Path(__file__).resolve().parents[2] / "modules/wazuh/roles/wazuh/files/hnx_wazuh_software.py"
)
_spec = importlib.util.spec_from_file_location("hnx_wazuh_software", SCRIPT)
sw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sw)

NOW = 1_800_000_000.0
DATA = {
    "desk-01": {
        "seen": NOW - 60,
        "programs": [["Example Browser", "12.0.1"], ['Odd "name"\n\\', "1"]],
        "os": [["Example OS", "10"]],
        "extensions": [
            ["chrome", "aaaabbbb", "Example Ext", "1.2", 0],
            ["ie", " ", "Helper", "3", 1],
        ],
    }
}


def test_render_writes_names_versions_and_ids() -> None:
    text, missing, counts = sw.render(["desk-01"], DATA, NOW, ["*"])
    assert missing == [] and counts == {"software": 3, "extensions": 1, "left_out": 1}
    assert (
        'siem_software_info{agent="desk-01",product="Example Browser",version="12.0.1"} 1' in text
    )
    assert 'product="Odd \\"name\\"\\\\"' in text
    assert 'extension_id="aaaabbbb",name="Example Ext",version="1.2",enabled="no"' in text
    assert "Helper" not in text  # an Internet Explorer object is no browser extension
    assert f'siem_software_inventory_read_timestamp_seconds{{agent="desk-01"}} {int(NOW)}' in text


def test_an_agent_without_inventory_is_missing_not_empty() -> None:
    text, missing, _ = sw.render(["desk-01", "gone"], DATA, NOW, ["*"])
    assert missing == ["gone"]
    assert 'agent="gone"' not in text


def test_the_reader_selects_no_user_or_path_column(tmp_path: Path) -> None:
    db = tmp_path / "queue" / "db"
    db.mkdir(parents=True)
    g = sqlite3.connect(db / "global.db")
    g.execute("create table agent (id integer, name text, last_keepalive integer)")
    g.execute("insert into agent values (7, 'desk-01', 100)")
    g.commit()
    a = sqlite3.connect(db / "007.db")
    a.execute("create table sys_programs (name text, version text, location text)")
    a.execute("insert into sys_programs values ('Tool', '2.0', '/home/someone/tool')")
    a.execute("create table sys_osinfo (os_name text, os_version text)")
    a.execute("insert into sys_osinfo values ('Example OS', '10')")
    a.commit()  # no extensions table: an older manager
    reader = sw.READER.replace("/var/ossec/queue/db", str(db))
    out = subprocess.run(
        [sys.executable, "-I", "-", "desk-01", "nobody"],
        input=reader, capture_output=True, text=True, check=True,
    )  # fmt: skip
    got = json.loads(out.stdout)
    assert got == {
        "desk-01": {
            "seen": 100,
            "programs": [["Tool", "2.0"]],
            "os": [["Example OS", "10"]],
            "extensions": [],
        }
    }
    for column in ("user_id", "package_path", "profile", "location"):
        assert column not in sw.READER


def test_a_manager_that_cannot_be_read_keeps_the_old_file(tmp_path: Path, monkeypatch) -> None:
    out = tmp_path / "a" / "siem_software.prom"
    out.parent.mkdir()
    out.write_text("old\n")

    def boom(*_a, **_k):
        raise subprocess.CalledProcessError(1, ["docker"])

    monkeypatch.setattr(sw, "read_manager", boom)
    args = ["--compose-file", "c.yml", "--out", str(out), "--agent", "desk-01", "--product", "*"]
    assert sw.main(args) == 1
    assert out.read_text() == "old\n"
    monkeypatch.setattr(sw, "read_manager", lambda *_a, **_k: DATA)
    assert sw.main(args) == 0
    assert "siem_browser_extension_info{" in out.read_text()
    assert sw.main([*args, "--agent", "gone"]) == 1


def test_a_changed_product_filter_removes_the_old_metrics_before_the_new_run() -> None:
    role = SCRIPT.parents[1]
    unit = (role / "templates/hnx-wazuh-software.service.j2").read_text()
    out = "{{ wazuh_textfile_dir }}/siem_software.prom"
    # the filter is part of the unit, so a changed list is a changed unit
    assert "wazuh_software_inventory_products" in unit and f"--out {out} " in unit
    block = next(
        t["block"]
        for t in yaml.safe_load((role / "tasks/software.yml").read_text())
        if t["name"] == "Install the software inventory writer and its units"
    )
    remove = [
        i
        for i, t in enumerate(block)
        if t.get("ansible.builtin.file", {}) == {"path": out, "state": "absent"}
    ]
    start = [
        i
        for i, t in enumerate(block)
        if "hnx-wazuh-software.service" in t.get("ansible.builtin.command", {}).get("argv", [])
    ]
    assert len(remove) == 1 and len(start) == 1 and remove[0] < start[0]
    for changed in ("wazuh_software_units", "wazuh_software_writer"):
        assert f"{changed} is changed" in block[remove[0]]["when"]
        assert changed in [t.get("register") for t in block[: remove[0]]]


def test_an_agent_with_only_an_operating_system_was_not_measured() -> None:
    text, missing, _ = sw.render(
        ["desk-01"], {"desk-01": {"os": [["Example OS", "10"]]}}, NOW, ["*"]
    )
    assert missing == ["desk-01"] and "Example OS" not in text


def test_one_unreadable_database_leaves_the_others(tmp_path: Path) -> None:
    g = sqlite3.connect(tmp_path / "global.db")
    g.execute("create table agent (id integer, name text, last_keepalive integer)")
    g.executemany("insert into agent values (?, ?, 1)", [(1, "broken"), (2, "fine")])
    g.commit()
    a = sqlite3.connect(tmp_path / "002.db")
    a.execute("create table sys_programs (name text, version text)")
    a.execute("insert into sys_programs values (cast(x'41ff' as text), '1')")
    a.commit()
    out = subprocess.run(
        [sys.executable, "-I", "-", "broken", "fine"],
        input=sw.READER.replace("/var/ossec/queue/db", str(tmp_path)),
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    got = json.loads(out.stdout)
    assert list(got) == ["fine"] and got["fine"]["programs"] == [["A\ufffd", "1"]]


def test_only_matching_programs_are_named(tmp_path: Path, monkeypatch, capsys) -> None:
    programs = [
        ["Example Browser", "1"],
        ["Example Browser Helper", "2"],
        ["Editor++ (x64)", "3"],
        ['Quoted "Browser"\nsecret_metric 1', "4"],
        ["Hidden Tool", "5"],
    ]
    data = {"desk-01": {"programs": programs, "os": [["Example OS", "10"]]}}
    monkeypatch.setattr(sw, "read_manager", lambda *_a, **_k: data)
    out = tmp_path / "a" / "siem_software.prom"
    out.parent.mkdir()
    args = ["--compose-file", "c.yml", "--out", str(out), "--agent", "desk-01"]
    wanted = ["--product=Example Browser", "--product=Editor++ (x64)", "--product=Quoted*"]
    assert sw.main([*args, *wanted]) == 0
    text, said = out.read_text(), capsys.readouterr()
    assert 'product="Example Browser",version="1"' in text
    assert 'product="Editor++ (x64)",version="3"' in text
    assert 'product="Quoted \\"Browser\\"secret_metric 1",version="4"' in text
    assert "\nsecret_metric" not in text
    assert 'siem_software_left_out{agent="desk-01"} 2' in text
    assert "software=4 extensions=0 left_out=2" in said.out
    for name in ("Hidden Tool", "Helper"):
        assert name not in text + said.out + said.err

    assert sw.main(args) == 0  # no pattern: no program, the operating system still comes
    text, said = out.read_text(), capsys.readouterr()
    assert [line for line in text.splitlines() if line.startswith("siem_software_info{")] == [
        'siem_software_info{agent="desk-01",product="Example OS",version="10"} 1'
    ]
    assert 'siem_software_left_out{agent="desk-01"} 5' in text
    for name, _ in programs:
        assert name not in text + said.out + said.err


def test_only_the_extensions_of_matching_browsers_are_named() -> None:
    data = {
        "desk-01": {
            "programs": [["Google Chrome", "1"]],
            "extensions": [
                ["chrome", " ", "Listed Ext", "1", 1],
                ["opera", "bbbb", "Unlisted Ext", "2", 1],
                ["ie", "cccc", "Helper Object", "3", 1],
                ["unknown", "dddd", "Stray Ext", "4", 1],
            ],
        }
    }
    text, _, counts = sw.render(["desk-01"], data, NOW, ["Google Chrome", "Internet*"])
    assert 'browser="chrome",extension_id="Listed Ext"' in text  # no id: the name stands in
    assert counts == {"software": 1, "extensions": 1, "left_out": 3}
    for gone in ("Unlisted", "bbbb", "Helper", "cccc", "Stray", "dddd"):
        assert gone not in text
    text, _, counts = sw.render(["desk-01"], data, NOW, [])
    assert counts == {"software": 0, "extensions": 0, "left_out": 5}
    assert "siem_browser_extension_info{" not in text
