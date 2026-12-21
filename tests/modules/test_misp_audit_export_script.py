# SPDX-License-Identifier: Apache-2.0
"""hnx_misp_audit_export.py against a fake docker client: the first run, a normal run, hostile titles,
bulk summaries, a crash between the lines and the state, a reset table, a `change` that never leaves
the database, and the batch and run limits."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules/misp/roles/misp/files/hnx_misp_audit_export.py"

# a stand-in for ``docker compose ... exec``: it reads the SQL on standard input, answers the highest-id
# query and the batch query from the JSON file FAKE_ROWS (rows with the database's own column names),
# builds each row's object the way the SQL does (``change`` only as a flag) and logs every statement
FAKE_DOCKER = r"""
import json, os, re, sys
sql = sys.stdin.read()
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({"argv": sys.argv[1:], "sql": sql, "env_has_pwd": "MYSQL_PWD" in os.environ}) + "\n")
if os.environ.get("FAKE_FAIL"):
    sys.stderr.write("ERROR 2002 (HY000): Can't connect to local server\n")
    sys.exit(1)
rows = sorted(json.load(open(os.environ["FAKE_ROWS"])), key=lambda r: r["id"])
if "MAX(id)" in sql:
    at = int(re.search(r"WHERE id = (\d+)", sql).group(1))
    hit = [r for r in rows if r["id"] == at]
    made = hit[0]["created"] if hit else "NULL"
    print(f"{max([r['id'] for r in rows] or [0])}\t{made}")
    sys.exit(0)
after = int(re.search(r"WHERE id > (\d+)", sql).group(1))
limit = int(re.search(r"LIMIT (\d+)", sql).group(1))
for r in [r for r in rows if r["id"] > after][:limit]:
    ip = r.get("ip")
    o = {"misp_id": r["id"], "misp_created": r["created"], "misp_user_id": r["user_id"], "misp_org_id": r["org_id"],
         "misp_authkey_id": r.get("authkey_id"), "misp_ip": ip, "misp_request_type": r.get("request_type", 0),
         "misp_request_id": r.get("request_id"), "misp_action": r["action"], "misp_model": r["model"],
         "misp_model_id": r["model_id"], "misp_model_title": r.get("model_title"), "misp_event_id": r.get("event_id"),
         "misp_change_present": 1 if r.get("change") else 0}
    print(json.dumps(o).encode().hex().upper())  # as the database: HEX() answers in uppercase
"""


V4 = "192.0.2.5"  # no-raw-endpoint: allow documentation-range address, synthetic
V6 = "2001:db8::7"  # no-raw-endpoint: allow documentation-range address, synthetic


def load():
    spec = importlib.util.spec_from_file_location("hnx_misp_audit_export", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Env:
    def __init__(self, tmp_path: Path, monkeypatch):
        self.dir = tmp_path
        self.rows_file = tmp_path / "rows.json"
        self.log = tmp_path / "docker.log"
        self.state = tmp_path / "state" / "state.json"
        self.state.parent.mkdir()
        self.out = tmp_path / "audit.json"
        self.docker = tmp_path / "docker"
        self.docker.write_text(f"#!{sys.executable}\n{FAKE_DOCKER}")
        self.docker.chmod(self.docker.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("FAKE_ROWS", str(self.rows_file))
        monkeypatch.setenv("FAKE_LOG", str(self.log))
        monkeypatch.delenv("FAKE_FAIL", raising=False)
        self.rows: list[dict] = []
        self.mod = load()

    def set_rows(self, rows):
        self.rows = rows
        self.rows_file.write_text(json.dumps(rows))

    def run(self, *extra, bulk=("add:Attribute",), capsys=None):
        argv = ["--compose-file", str(self.dir / "docker-compose.yml"), "--state", str(self.state),
                "--out", str(self.out), "--docker", str(self.docker)]  # fmt: skip
        for b in bulk:
            argv += ["--bulk", b]
        return self.mod.main(argv + list(extra))

    def lines(self):
        if not self.out.exists():
            return []
        return [json.loads(x) for x in self.out.read_text().splitlines()]

    def last_id(self):
        return json.loads(self.state.read_text())["last_id"]


@pytest.fixture
def env(tmp_path, monkeypatch):
    return Env(tmp_path, monkeypatch)


def row(i, **kw):
    r = {"id": i, "created": f"2026-12-01 10:00:{i % 60:02d}", "user_id": 7, "org_id": 1, "action": "edit",
         "model": "Event", "model_id": i, "model_title": f"event {i}", "event_id": i}  # fmt: skip
    r.update(kw)
    return r


def test_first_run_starts_at_the_current_end_and_writes_nothing(env, capsys):
    env.set_rows([row(i) for i in range(1, 6)])
    assert env.run() == 0
    assert env.lines() == [] and env.last_id() == 5
    assert "first run" in capsys.readouterr().out
    assert oct(env.state.stat().st_mode & 0o777) == "0o600"


def test_first_run_backfill_starts_at_the_first_row(env):
    env.set_rows([row(i) for i in range(1, 4)])
    assert env.run("--backfill") == 0
    assert [x["misp_id"] for x in env.lines()] == [1, 2, 3] and env.last_id() == 3


def test_a_normal_run_writes_only_new_rows_in_the_field_set(env):
    env.set_rows([row(1)])
    env.run()
    env.set_rows([row(1), row(2, ip=V6, authkey_id=9), row(3, ip=V4)])
    assert env.run() == 0
    a, b = env.lines()
    assert a == {"hnx_source": "misp-audit", "misp_id": 2, "misp_created": "2026-12-01T10:00:02Z",
                 "misp_user_id": 7, "misp_org_id": 1, "misp_authkey_id": 9, "misp_ip": V6,
                 "misp_request_type": 0, "misp_request_id": None, "misp_action": "edit",
                 "misp_model": "Event", "misp_model_id": 2, "misp_model_title": "event 2",
                 "misp_event_id": 2, "misp_change_present": False}  # fmt: skip
    assert b["misp_ip"] == V4 and env.last_id() == 3
    assert env.run() == 0 and len(env.lines()) == 2  # nothing new: nothing appended
    assert oct(env.out.stat().st_mode & 0o777) == "0o640"


def test_titles_with_quotes_newlines_unicode_and_emoji_survive(env):
    titles = ['say "hi" \\ back', "line1\nline2\r\nline3", "café ☃ 中文", "party \U0001f389\U0001f680",
              "sep" + chr(0x2028) + "and" + chr(0x85) + "next", "tab\there", "\\\"escaped\\\""]  # fmt: skip
    env.set_rows([row(1)])
    env.run()
    env.set_rows([row(1)] + [row(2 + i, model_title=t) for i, t in enumerate(titles)])
    assert env.run() == 0
    raw = env.out.read_bytes()
    assert raw.isascii() and raw.count(b"\n") == len(titles)  # one physical line per row
    assert [x["misp_model_title"] for x in env.lines()] == titles


def test_bulk_pairs_become_one_summary_per_run_action_model_and_user(env):
    env.set_rows([row(1)])
    env.run()
    rows = [row(1)]
    rows += [row(2 + i, action="add", model="Attribute", user_id=0) for i in range(5)]  # 2..6
    rows += [
        row(7, action="add", model="Attribute", user_id=4),
        row(8, action="edit", model="Attribute"),
    ]
    env.set_rows(rows)
    assert env.run() == 0
    out = env.lines()
    summaries = [x for x in out if x.get("misp_summary")]
    assert len(summaries) == 2 and len(out) == 3
    s0 = next(s for s in summaries if s["misp_user_id"] == 0)
    assert (s0["misp_count"], s0["misp_first_id"], s0["misp_last_id"]) == (5, 2, 6)
    assert (
        s0["misp_action"] == "add"
        and s0["misp_model"] == "Attribute"
        and s0["hnx_source"] == "misp-audit"
    )
    assert [x["misp_id"] for x in out if not x.get("misp_summary")] == [8]  # an edit is never bulk


def test_a_user_scoped_bulk_entry_never_swallows_a_persons_deletion(env):
    env.set_rows([row(1)])
    env.run()
    env.set_rows([row(1), row(2, action="soft_delete", model="Attribute", user_id=0),
                  row(3, action="soft_delete", model="Attribute", user_id=12)])  # fmt: skip
    assert env.run(bulk=("soft_delete:Attribute:0",)) == 0
    out = env.lines()
    assert [x.get("misp_summary") for x in out].count(True) == 1
    assert [x["misp_id"] for x in out if not x.get("misp_summary")] == [3]


def test_a_crash_between_the_lines_and_the_state_repeats_lines_and_loses_none(env, monkeypatch):
    env.set_rows([row(1)])
    env.run()
    env.set_rows([row(i) for i in range(1, 5)])
    real = env.mod.save_state

    def boom(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(env.mod, "save_state", boom)
    with pytest.raises(KeyboardInterrupt):
        env.run()
    assert [x["misp_id"] for x in env.lines()] == [
        2,
        3,
        4,
    ] and env.last_id() == 1  # on disk, state behind
    monkeypatch.setattr(env.mod, "save_state", real)
    assert env.run() == 0
    assert [x["misp_id"] for x in env.lines()] == [2, 3, 4, 2, 3, 4] and env.last_id() == 4
    assert not list(env.state.parent.glob("*.tmp"))


def test_a_reset_table_fails_once_loudly_and_the_next_run_exports_from_its_first_row(env, capsys):
    env.set_rows([row(i) for i in range(1, 11)])
    env.run()
    assert env.last_id() == 10
    env.set_rows([row(1), row(2)])  # the table was emptied and refilled
    assert env.run() == 1
    assert "RESET" in capsys.readouterr().err and env.lines() == [] and env.last_id() == 0
    assert env.run() == 0
    assert [x["misp_id"] for x in env.lines()] == [1, 2] and env.last_id() == 2


def test_a_different_row_at_the_states_id_is_a_reset_too(env, capsys):
    env.set_rows([row(i) for i in range(1, 4)])
    env.run()
    env.set_rows(
        [row(i, created="2027-01-01 00:00:00") for i in range(1, 6)]
    )  # refilled past the old end
    assert env.run() == 1 and "RESET" in capsys.readouterr().err and env.last_id() == 0


def test_change_is_never_selected_or_written(env):
    secret = "token " + "x" * 8 + " marker"
    env.set_rows([row(1)])
    env.run()
    env.set_rows([row(1), row(2, action="edit", model="AuthKey", change=secret), row(3, change="")])
    assert env.run() == 0
    assert secret not in env.out.read_text()
    a, b = env.lines()
    assert a["misp_change_present"] is True and b["misp_change_present"] is False
    assert "change" not in {k for x in env.lines() for k in x}
    for entry in map(json.loads, env.log.read_text().splitlines()):
        sql = entry["sql"]
        assert "SELECT" in sql and not any(
            w in sql.upper() for w in ("INSERT", "UPDATE", "DELETE", "DROP")
        )
        if "LIMIT" in sql:  # the batch query: the column is only tested, never returned
            assert sql.count("`change`") == 2 and "`change` IS NOT NULL AND LENGTH(`change`)" in sql
        else:
            assert "change" not in sql
        assert "READ ONLY" in sql


def test_no_credential_is_on_a_command_line_or_in_the_client_environment(env, monkeypatch):
    monkeypatch.setenv(
        "MYSQL_PWD", "hunter2-not-for-the-client"
    )  # whatever the unit's environment holds
    env.set_rows([row(1)])
    env.run()
    for entry in map(json.loads, env.log.read_text().splitlines()):
        argv = " ".join(entry["argv"])
        assert "hunter2" not in argv and "-p" not in entry["argv"] and "--password" not in argv
        assert (
            '"$MYSQL_PASSWORD"' in argv
        )  # read inside the database container, from its own environment
        assert entry["sql"].count("hunter2") == 0


def test_the_batch_and_run_limits_bound_the_work_and_the_next_run_continues(env, capsys):
    env.set_rows([row(1)])
    env.run()
    env.set_rows([row(i) for i in range(1, 12)])  # ids 2..11 are new
    assert env.run("--batch-rows", "3", "--max-rows", "7") == 0
    assert [x["misp_id"] for x in env.lines()] == [2, 3, 4, 5, 6, 7, 8] and env.last_id() == 8
    assert "more remain" in capsys.readouterr().out
    queries = [json.loads(x)["sql"] for x in env.log.read_text().splitlines() if "LIMIT" in x]
    assert [q.rsplit("LIMIT ", 1)[1].split(";")[0] for q in queries][-3:] == ["3", "3", "1"]
    assert env.run("--batch-rows", "3", "--max-rows", "7") == 0
    assert [x["misp_id"] for x in env.lines()][-3:] == [9, 10, 11] and env.last_id() == 11


def test_a_failing_client_changes_nothing_and_says_why_without_a_credential(
    env, monkeypatch, capsys
):
    env.set_rows([row(1)])
    env.run()
    env.set_rows([row(1), row(2)])
    monkeypatch.setenv("FAKE_FAIL", "1")
    assert env.run() == 1
    assert "2002" in capsys.readouterr().err and env.lines() == [] and env.last_id() == 1


def test_an_unreadable_state_is_refused_not_silently_restarted(env, capsys):
    env.set_rows([row(1)])
    env.state.write_text("{not json")
    assert env.run() == 2 and "unreadable" in capsys.readouterr().err and env.lines() == []


def test_textfile_gauges_are_written_atomically(env):
    env.set_rows([row(1)])
    env.run()
    env.set_rows([row(i) for i in range(1, 5)])
    prom = env.dir / "audit.prom"
    assert (
        env.run("--textfile", str(prom), "--textfile-owner", os.environ.get("USER") or "root") == 0
    )
    text = prom.read_text()
    assert (
        "hnx_misp_audit_export_last_id 4\n" in text
        and "hnx_misp_audit_export_ids_remaining 0\n" in text
    )
    assert "hnx_misp_audit_export_rows_last_run 3\n" in text
    assert not list(env.dir.glob("*.tmp"))


@pytest.mark.parametrize(
    "bad", ["add", "add:", "add:Attr ibute", "add:Attribute:x", "add:Attribute:1,", ":Model"]
)
def test_a_malformed_bulk_entry_is_a_usage_error(env, bad):
    env.set_rows([row(1)])
    assert env.run(bulk=(bad,)) == 2
