# SPDX-License-Identifier: Apache-2.0
"""``hnx recovery dumps check``: every state, older and hostile manifests, the exit codes."""

from __future__ import annotations

import copy
import datetime
import json
import os
from pathlib import Path

import pytest
import yaml

from homelabnext.recovery import cli, dumps

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime.datetime(2026, 11, 22, 12, 0, tzinfo=datetime.timezone.utc)  # noqa: UP017
ENTRY = {
    "engine": "sql",
    "method": "pg-dump",
    "schedule": "24h",
    "retain": 14,
    "rto": "4h",
    "rpo": "24h",
    "dump": {"app": "catalog", "job": "postgres", "image": "catalog"},
}


def registry(tmp_path, entry=ENTRY, drop=()):
    doc = yaml.safe_load((ROOT / "examples/services.yml").read_text())
    for row in doc["services"].values():
        row.pop("recovery", None)
    if entry:
        row = doc["services"]["lake-catalog"]
        row["recovery"] = {"catalog-db": {k: v for k, v in entry.items() if k not in drop}}
    path = tmp_path / "services.yml"
    path.write_text(yaml.safe_dump(doc))
    return path


def manifest(hours_ago=2.0, **job):
    created = (NOW - datetime.timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "schema": dumps.SCHEMA,
        "app": "catalog",
        "created": created,
        "jobs": {"postgres": {"engine": "postgres", "files": ["catalog.dump"], **job}},
        "images": {"catalog": "registry.example.com/catalog:v0.14.1@sha256:" + "a" * 64},
    }


def run(tmp_path, capsys, docs, entry=ENTRY, drop=()):
    folder = tmp_path / "manifests"
    folder.mkdir(exist_ok=True)
    for i, doc in enumerate(docs):
        (folder / f"{i}.json").write_text(doc if isinstance(doc, str) else json.dumps(doc))
    argv = ["check", "--registry", str(registry(tmp_path, entry, drop)), "--json"]
    rc = dumps.main([*argv, "--manifests", str(folder)], clock=lambda: NOW)
    out, err = capsys.readouterr()
    return rc, json.loads(out), err


def one(tmp_path, capsys, docs, **kw):
    rc, out, _ = run(tmp_path, capsys, docs, **kw)
    (row,) = out["entries"]
    return rc, row


def test_a_young_dump_is_ok_and_the_older_format_without_optional_fields_reads(tmp_path, capsys):
    old = manifest()
    del old["images"]
    rc, row = one(tmp_path, capsys, [old])
    assert (rc, row["state"], row["notes"]) == (0, "ok", [])
    assert (row["row"], row["entry"]) == ("lake-catalog", "catalog-db")


@pytest.mark.parametrize(
    "doc, state",
    [
        (manifest(hours_ago=25), "too-old"),
        (manifest(stale=True), "too-old"),
        (manifest(files=[]), "missing"),
        ({**manifest(), "jobs": {}}, "missing"),
        (manifest(engine="mysql"), "wrong-method"),
        (manifest(engine="something-new"), "wrong-method"),
        (manifest(hours_ago=-5), "not-judged"),
        ({**manifest(), "app": "other"}, "not-judged"),
    ],
)
def test_each_state_that_is_not_ok_fails(tmp_path, capsys, doc, state):
    rc, row = one(tmp_path, capsys, [doc])
    assert (rc, row["state"]) == (1, state), row


def test_a_clock_a_little_ahead_is_believed(tmp_path, capsys):
    assert one(tmp_path, capsys, [manifest(hours_ago=-0.5)])[1]["state"] == "ok"


def test_no_manifest_no_declaration_two_manifests_and_no_entry_are_never_green(tmp_path, capsys):
    assert one(tmp_path, capsys, [])[1]["why"] == "no manifest of catalog was handed in"
    rc, row = one(tmp_path, capsys, [manifest()], drop=("dump",))
    assert (rc, row["state"]) == (1, "not-judged")
    rc, row = one(tmp_path, capsys, [manifest(), manifest()])
    assert (rc, row["state"]) == (1, "not-judged")
    rc, out, _ = run(tmp_path, capsys, [], entry=None)
    assert rc == 1 and out == {"ok": False, "entries": [], "errors": []}


def test_another_image_tag_than_the_rows_version_is_a_note_not_a_failure(tmp_path, capsys):
    doc = manifest()
    doc["images"]["catalog"] = "registry.example.com/catalog:v0.13.0@sha256:" + "b" * 64
    rc, row = one(tmp_path, capsys, [doc])
    assert (rc, row["state"]) == (0, "ok")
    assert row["notes"] == ["written with image tag '0.13.0', the row is at 0.14.1"]


@pytest.mark.parametrize(
    "bad",
    [
        "not json",
        "[" * 100_000,
        "[1]",
        " " * (dumps.MANIFEST_CAP + 1),
        {**manifest(), "schema": "other/1"},
        {**manifest(), "app": ["catalog"]},
        {**manifest(), "app": "a\x1b[2J"},
        {**manifest(), "created": 12},
        {**manifest(), "jobs": []},
        {**manifest(), "jobs": {"postgres": "x"}},
        manifest(engine=["postgres"]),
        manifest(files="catalog.dump"),
        manifest(stale="no"),
        {**manifest(), "images": {"catalog": 1}},
    ],
)
def test_a_hostile_manifest_is_unreadable_and_exits_2(tmp_path, capsys, bad):
    rc, out, err = run(tmp_path, capsys, [bad])
    assert rc == 2 and out["ok"] is False and len(out["errors"]) == 1
    assert out["entries"][0]["state"] == "not-judged" and "unreadable manifest" in err


def test_a_fifo_is_refused_without_hanging(tmp_path, capsys):
    fifo = tmp_path / "manifest.json"
    os.mkfifo(fifo)
    argv = ["check", "--registry", str(registry(tmp_path)), "--manifests", str(fifo)]
    assert dumps.main(argv, clock=lambda: NOW) == 2
    assert "not a regular file" in capsys.readouterr().err


def test_usage_errors_exit_2_and_the_hnx_command_reaches_it(tmp_path, capsys):
    reg = str(registry(tmp_path))
    assert cli.main(["dumps", "check", "--registry", reg, "--manifests", "/nonexistent/x"]) == 2
    assert cli.main(["dumps", "check", "--registry", str(tmp_path / "none.yml")]) == 2
    assert cli.main(["dumps", "check", "--registry", reg, "--now", "today"]) == 2
    capsys.readouterr()
    assert cli.main(["dumps", "check", "--registry", reg]) == 1
    assert "NOT-JUDGED" in capsys.readouterr().out


def _two_rows(tmp_path, host="mon-core"):
    path = registry(tmp_path)
    doc = yaml.safe_load(path.read_text())
    other = doc["services"]["lake-query"]
    other["recovery"] = copy.deepcopy(doc["services"]["lake-catalog"]["recovery"])
    other["host"] = host
    path.write_text(yaml.safe_dump(doc))
    return path, doc["services"]["lake-catalog"]["host"]


def _states(capsys, path, *manifests):
    argv = ["check", "--registry", str(path), "--json", "--manifests", *manifests]
    rc = dumps.main(argv, clock=lambda: NOW)
    rows = json.loads(capsys.readouterr().out)["entries"]
    return rc, {r["row"]: r["state"] for r in rows}


def test_two_rows_naming_one_job_need_the_manifest_bound_to_each_host(tmp_path, capsys):
    path, host = _two_rows(tmp_path)
    one_file, two_file = tmp_path / "a.json", tmp_path / "b.json"
    one_file.write_text(json.dumps(manifest()))
    two_file.write_text(json.dumps(manifest(hours_ago=3)))
    both = {"lake-catalog": "not-judged", "lake-query": "not-judged"}
    assert _states(capsys, path, str(one_file)) == (1, both)
    assert _states(capsys, path, f"{host}={one_file}") == (
        1,
        {"lake-catalog": "ok", "lake-query": "not-judged"},
    )
    assert _states(capsys, path, f"{host}={one_file}", f"mon-core={two_file}") == (
        0,
        {"lake-catalog": "ok", "lake-query": "ok"},
    )


def test_two_rows_on_one_host_naming_one_job_are_never_judged(tmp_path, capsys):
    path, host = _two_rows(tmp_path, host="lake-core")
    file = tmp_path / "a.json"
    file.write_text(json.dumps(manifest()))
    both = {"lake-catalog": "not-judged", "lake-query": "not-judged"}
    assert _states(capsys, path, f"{host}={file}") == (1, both)


def test_a_manifest_bound_to_another_host_is_not_the_rows(tmp_path, capsys):
    path = registry(tmp_path)
    file = tmp_path / "a.json"
    file.write_text(json.dumps(manifest()))
    assert _states(capsys, path, f"mon-core={file}") == (1, {"lake-catalog": "not-judged"})
    assert dumps.main(["check", "--registry", str(path), "--manifests", f"nope={file}"]) == 2


def test_a_time_at_the_end_of_the_calendar_is_a_usage_error_not_a_traceback(tmp_path, capsys):
    file = tmp_path / "a.json"
    file.write_text(json.dumps(manifest()))
    argv = ["check", "--registry", str(registry(tmp_path)), "--manifests", str(file)]
    assert dumps.main([*argv, "--now", "9999-12-31T23:59:59Z"]) == 2
    assert "hnx recovery dumps:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "job",
    [
        {"files": [""]},
        {"files": ["globals.sql"]},
        {"files": ["../x.dump"]},
        {"dumps": {"catalog.dump": {"fingerprint": {}}}},
        {"dumps": {"catalog.dump": {"size": 0}}},
    ],
)
def test_a_job_that_holds_no_real_dump_is_missing(tmp_path, capsys, job):
    rc, row = one(tmp_path, capsys, [manifest(**job)])
    assert (rc, row["state"]) == (1, "missing"), row


def test_an_empty_database_beside_one_with_tables_is_fine(tmp_path, capsys):
    files = ["catalog.dump", "globals.sql", "postgres.dump"]
    dumped = {
        "catalog.dump": {"fingerprint": {"public.t": 0}},
        "postgres.dump": {"fingerprint": {}},
    }
    assert one(tmp_path, capsys, [manifest(files=files, dumps=dumped)])[1]["state"] == "ok"


@pytest.mark.parametrize(
    "dumped", [[], {"catalog.dump": "x"}, {"catalog.dump": {"fingerprint": []}}]
)
def test_a_dump_record_of_the_wrong_type_is_unreadable(tmp_path, capsys, dumped):
    assert run(tmp_path, capsys, [manifest(dumps=dumped)])[0] == 2


def test_an_empty_path_is_refused_and_never_the_current_folder(tmp_path, capsys, monkeypatch):
    (tmp_path / "a.json").write_text(json.dumps(manifest()))
    path = registry(tmp_path)
    monkeypatch.chdir(tmp_path)
    for given in ("lake-core=", ""):
        assert dumps.main(["check", "--registry", str(path), "--manifests", given]) == 2
        assert "empty path" in capsys.readouterr().err


@pytest.mark.parametrize("how", ["file", "link", "copy"])
def test_one_manifest_handed_in_for_two_hosts_proves_neither(tmp_path, capsys, how):
    path, host = _two_rows(tmp_path)
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
    first = tmp_path / "one" / "a.json"
    first.write_text(json.dumps(manifest()))
    second = first
    if how == "link":
        (tmp_path / "three").symlink_to(tmp_path / "one")
        second = tmp_path / "three"
    elif how == "copy":
        (tmp_path / "two" / "b.json").write_text(first.read_text())
        second = tmp_path / "two"
    both = {"lake-catalog": "not-judged", "lake-query": "not-judged"}
    assert _states(capsys, path, f"{host}={first}", f"mon-core={second}") == (1, both)
