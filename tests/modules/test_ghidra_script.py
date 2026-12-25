# SPDX-License-Identifier: Apache-2.0
"""The static-analysis module's driver, ``modules/ghidra/roles/ghidra/files/hnx_ghidra_analyze.py``.

A stand-in ``analyzeHeadless`` (no Ghidra, no JDK) writes the files the real post-script writes, so
the driver's own rules are tested: only regular files named by their own sha256 reach Ghidra, a
wrong name or hash and a link are moved aside, an analysis that hangs is killed and recorded as a
timeout, a failure is an outcome and not a crash, and the export, check and restore refuse an unsafe
or inconsistent snapshot before writing.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules" / "ghidra" / "roles" / "ghidra" / "files" / "hnx_ghidra_analyze.py"
spec = importlib.util.spec_from_file_location("hnx_ghidra_analyze_under_test", SCRIPT)
drv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drv)

STUB = """#!@PY@
import json, os, sys
a = sys.argv
mode = open(os.path.join(os.path.dirname(a[0]), "mode")).read().strip()
if mode == "hang":
    import time
    time.sleep(60)
if mode == "fail":
    sys.exit(3)
out = a[a.index("-postScript") + 2]
if mode == "nometa":
    sys.exit(0)
open(os.path.join(out, "functions.jsonl"), "w").write(
    json.dumps({"name": "main", "entry": "00401000"}) + "\\n"
    + json.dumps({"name": "f2", "entry": "00401010"}) + "\\n")
open(os.path.join(out, "imports.jsonl"), "w").write(json.dumps({"library": "L", "name": "n"}) + "\\n")
open(os.path.join(out, "strings.jsonl"), "w").write("")
os.makedirs(os.path.join(out, "decompiled"))
open(os.path.join(out, "decompiled", "00401000.c"), "w").write("int main(){}")
json.dump({"format": "Executable and Linking Format (ELF)", "arch": "x86", "bits": 64,
          "endian": "little", "compiler": "gcc", "language_id": "x86:LE:64:default",
          "decompiled_count": 1}, open(os.path.join(out, "meta.json"), "w"))
"""


@pytest.fixture
def lab(tmp_path):
    ghidra = tmp_path / "ghidra" / "support"
    ghidra.mkdir(parents=True)
    exe = ghidra / "analyzeHeadless"
    exe.write_text(STUB.replace("@PY@", sys.executable))
    exe.chmod(0o755)
    (ghidra / "mode").write_text("ok")
    old = os.umask(0o027)  # the unit's UMask: results come out 0640 and directories 0750
    d = {n: tmp_path / n for n in ("inbox", "projects", "results", "rejected", "scripts", "home")}
    for p in d.values():
        p.mkdir()
    yield tmp_path, d
    os.umask(old)


def args(tmp, d, *extra):
    return [
        "run", "--inbox", str(d["inbox"]), "--projects", str(d["projects"]),
        "--results", str(d["results"]), "--rejected", str(d["rejected"]),
        "--ghidra-dir", str(tmp / "ghidra"), "--scripts-dir", str(d["scripts"]),
        "--home", str(d["home"]), "--java-home", "/usr/lib/jvm/none", "--settle-s", "0", *extra,
    ]  # fmt: skip


def deliver(inbox, data=b"\x7fELF-fixture", name=None):
    sha = hashlib.sha256(data).hexdigest()
    (inbox / (name or sha)).write_bytes(data)
    return sha


def summary(results, sha):
    return json.loads((results / f"{sha}.json").read_text())


def test_a_delivered_file_is_analysed_once_and_summarised(lab, capsys):
    tmp, d = lab
    sha = deliver(d["inbox"])
    assert drv.main(args(tmp, d)) == 0
    s = summary(d["results"], sha)
    assert s["outcome"] == "ok" and s["sha256"] == sha and s["size"] == 12
    assert (s["format"], s["arch"], s["bits"]) == ("Executable and Linking Format (ELF)", "x86", 64)
    assert (s["function_count"], s["imports_count"], s["strings_count"]) == (2, 1, 0)
    assert s["analysis_start"].endswith("Z") and s["analysis_end"] >= s["analysis_start"]
    assert (d["results"] / sha / "decompiled" / "00401000.c").read_text() == "int main(){}"
    assert not (d["results"] / f"{sha}.partial").exists()
    assert list(d["inbox"].iterdir()) == []  # the file is deleted after its analysis
    assert (d["results"] / f"{sha}.json").stat().st_mode & 0o777 == 0o640
    deliver(d["inbox"])  # the same bytes again: not analysed twice
    before = (d["results"] / f"{sha}.json").read_text()
    assert drv.main(args(tmp, d)) == 0 and (d["results"] / f"{sha}.json").read_text() == before
    assert list(d["inbox"].iterdir()) == []
    assert "1 file(s) analysed" in capsys.readouterr().out


def test_keep_dir_keeps_the_file_read_only(lab):
    tmp, d = lab
    sha = deliver(d["inbox"])
    assert drv.main(args(tmp, d, "--keep-dir", str(tmp / "kept"))) == 0
    kept = tmp / "kept" / sha
    assert kept.is_file() and kept.stat().st_mode & 0o777 == 0o400


def test_a_wrong_name_a_wrong_hash_a_link_and_a_directory_never_reach_ghidra(lab):
    tmp, d = lab
    (tmp / "ghidra" / "support" / "mode").write_text("fail")  # would show as an outcome if reached
    deliver(d["inbox"], name="not-a-hash")
    deliver(d["inbox"], b"content", name="f" * 64)  # named like a hash but is not its hash
    (d["inbox"] / ("e" * 64)).symlink_to("/etc/passwd")
    (d["inbox"] / ("d" * 64 + "x")).mkdir()
    deliver(d["inbox"], b"pending", name=".partial.part")  # a sender still writing: left alone
    assert drv.main(args(tmp, d)) == 0
    assert sorted(p.name for p in d["inbox"].iterdir()) == [".partial.part"]
    assert len(list(d["rejected"].iterdir())) == 4
    assert list(d["results"].iterdir()) == []
    assert os.path.exists("/etc/passwd")  # the link was moved, never followed


def test_an_oversized_file_is_rejected(lab):
    tmp, d = lab
    deliver(d["inbox"], b"x" * 100)
    assert drv.main(args(tmp, d, "--max-file-bytes", "50")) == 0
    assert len(list(d["rejected"].iterdir())) == 1 and list(d["results"].iterdir()) == []


def test_a_recent_file_waits_for_the_next_run(lab):
    tmp, d = lab
    sha = deliver(d["inbox"])
    a = args(tmp, d)
    a[a.index("--settle-s") + 1] = "3600"
    assert drv.main(a) == 0
    assert (d["inbox"] / sha).exists() and list(d["results"].iterdir()) == []


def test_the_run_its_delivery_started_waits_for_the_file_to_settle(lab):
    tmp, d = lab
    sha = deliver(d["inbox"])
    a = args(tmp, d)
    a[a.index("--settle-s") + 1] = "1"
    assert drv.main(a) == 0
    assert summary(d["results"], sha)["outcome"] == "ok" and list(d["inbox"].iterdir()) == []


def test_a_hung_analysis_is_killed_and_recorded_as_a_timeout(lab):
    tmp, d = lab
    (tmp / "ghidra" / "support" / "mode").write_text("hang")
    sha = deliver(d["inbox"])
    assert drv.main(args(tmp, d, "--timeout-s", "1")) == 0
    s = summary(d["results"], sha)
    assert s["outcome"] == "timeout" and "killed after 1 s" in s["detail"]
    assert list(d["inbox"].iterdir()) == []


def test_a_failed_analysis_is_an_outcome_and_can_be_retried(lab):
    tmp, d = lab
    mode = tmp / "ghidra" / "support" / "mode"
    mode.write_text("fail")
    sha = deliver(d["inbox"])
    assert drv.main(args(tmp, d)) == 0
    assert summary(d["results"], sha)["outcome"] == "error"
    mode.write_text("nometa")
    deliver(d["inbox"])
    assert drv.main(args(tmp, d)) == 0
    assert "meta.json" in summary(d["results"], sha)["detail"]
    mode.write_text("ok")
    deliver(d["inbox"])  # an earlier failure does not block a later success
    assert drv.main(args(tmp, d)) == 0
    assert summary(d["results"], sha)["outcome"] == "ok"


def test_a_missing_install_is_a_refusal(lab, capsys):
    tmp, d = lab
    a = args(tmp, d)
    a[a.index("--ghidra-dir") + 1] = str(tmp / "nowhere")
    assert drv.main(a) == 2
    assert "analyzeHeadless" in capsys.readouterr().err


# ----------------------------------------------------------------------------- the object tree


@pytest.fixture
def data(tmp_path):
    root = tmp_path / "data"
    for rel, body in {
        "results/a.json": b"{}",
        "results/a/functions.jsonl": b"x\n",
        "projects/a.rep/db": b"db",
        "inbox/sample": b"never exported",
        "analysed/sample": b"never exported",
    }.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
    (root / "results" / "link").symlink_to("/etc/passwd")
    (root / "export").mkdir()
    return root


def snapshot_of(data):
    assert drv.main(["export", str(data), str(data / "export")]) == 0
    (snap,) = (data / "export").iterdir()
    return snap


def test_export_lists_only_the_two_datasets_and_check_and_restore_round_trip(data, tmp_path):
    snap = snapshot_of(data)
    rows = [json.loads(ln) for ln in (snap / "listing.jsonl").read_text().splitlines()]
    assert sorted(r["key"] for r in rows) == [
        "projects/a.rep/db", "results/a.json", "results/a/functions.jsonl",
    ]  # fmt: skip
    assert {r["dataset"] for r in rows} == {"results", "projects"}
    assert drv.main(["check", str(snap)]) == 0
    fresh = tmp_path / "fresh"
    assert drv.main(["restore", str(snap), str(fresh)]) == 0
    assert (fresh / "projects" / "a.rep" / "db").read_bytes() == b"db"
    assert not (fresh / "inbox").exists() and not (fresh / "results" / "link").exists()


def test_nothing_to_export_is_honest_and_not_a_failure(tmp_path, capsys):
    empty = tmp_path / "empty"
    (empty / "export").mkdir(parents=True)
    assert drv.main(["export", str(empty), str(empty / "export")]) == 0
    assert "nothing to export" in capsys.readouterr().out
    assert list((empty / "export").iterdir()) == []


@pytest.mark.parametrize(
    "tamper",
    [
        lambda s: (s / "files" / "results" / "a.json").write_bytes(b"changed"),
        lambda s: (s / "files" / "results" / "extra").write_bytes(b"unlisted"),
        lambda s: (s / "listing.jsonl").write_text(""),
        lambda s: (s / "listing.jsonl").write_text(
            json.dumps({"key": "results/../../x", "size": 0, "sha256": "0"}) + "\n"
        ),
        lambda s: (s / "listing.jsonl").write_text(
            json.dumps({"key": "inbox/a", "size": 0, "sha256": "0"}) + "\n"
        ),
        lambda s: (s / "listing.jsonl").unlink(),
        lambda s: os.link(s / "files" / "results" / "a.json", s / "files" / "results" / "hard"),
    ],
)
def test_check_and_restore_refuse_an_unsafe_snapshot_before_writing(data, tmp_path, tamper, capsys):
    snap = snapshot_of(data)
    tamper(snap)
    target = tmp_path / "target"
    assert drv.main(["check", str(snap)]) == 2
    assert drv.main(["restore", str(snap), str(target)]) == 2
    assert not target.exists()
    assert "refused" in capsys.readouterr().err


def test_run_as_root_the_restore_reads_as_root_and_writes_as_the_datasets_owner(
    data, tmp_path, monkeypatch
):
    snap, tree = snapshot_of(data), tmp_path / "tree"
    for name in ("results", "projects"):
        (tree / name).mkdir(parents=True)
    owner = (tree / "results").stat()
    who = {"uid": 0, "gid": 0}
    seen = []
    monkeypatch.setattr(os, "geteuid", lambda: who["uid"])
    monkeypatch.setattr(os, "getegid", lambda: who["gid"])
    monkeypatch.setattr(os, "seteuid", lambda uid: who.update(uid=uid))
    monkeypatch.setattr(os, "setegid", lambda gid: who.update(gid=gid))
    monkeypatch.setattr(os, "setgroups", lambda groups: seen.append(("groups", tuple(groups))))
    real_open, mkdir, move = open, os.mkdir, os.replace

    def note(what, path):
        # inside a dataset: what its owner could have planted a link into
        inside = str(path).startswith((f"{tree}/results/", f"{tree}/projects/"))
        if inside or str(path).startswith(str(snap / "files")):
            seen.append((what, who["uid"], who["gid"]))

    def opening(path, mode="r", *args, **kwargs):
        note("read" if mode.startswith("r") else "write", path)
        return real_open(path, mode, *args, **kwargs)

    def making(path, *args, **kwargs):
        note("mkdir", path)
        return mkdir(path, *args, **kwargs)

    def moving(src, dst):
        note("rename", dst)
        return move(src, dst)

    rows = drv.listing(snap)  # checked before the watching starts
    monkeypatch.setattr(drv, "listing", lambda snapshot: rows)
    monkeypatch.setattr("builtins.open", opening)
    monkeypatch.setattr(os, "mkdir", making)
    monkeypatch.setattr(os, "replace", moving)
    before = os.umask(0o077)
    try:
        assert drv.restore(snap, tree) == 0
        assert os.umask(0o077) == 0o077
    finally:
        os.umask(before)
    for what, uid, gid in [row for row in seen if row[0] != "groups"]:
        assert (uid, gid) == ((0, 0) if what == "read" else (owner.st_uid, owner.st_gid)), what
    assert {row[0] for row in seen} == {"groups", "read", "mkdir", "write", "rename"}
    assert ("groups", (owner.st_gid,)) in seen
    assert who == {"uid": 0, "gid": 0}
    assert stat.S_IMODE((tree / "projects" / "a.rep").stat().st_mode) == 0o755
    assert stat.S_IMODE((tree / "results" / "a.json").stat().st_mode) == 0o644


def sidecar(inbox, sha, **over):
    doc = {"sid": "sid-123", "sha256": sha, "submitted_utc": "2026-12-01T10:00:00Z",
           "source": "assemblyline", **over}  # fmt: skip
    (inbox / f"{sha}.json").write_text(json.dumps(doc))


def test_the_sidecar_sid_is_carried_into_the_summary_and_removed_with_its_file(lab):
    tmp, d = lab
    sha = deliver(d["inbox"])
    sidecar(d["inbox"], sha)
    assert drv.main(args(tmp, d)) == 0
    s = summary(d["results"], sha)
    assert (s["sid"], s["source"], s["submitted_utc"]) == (
        "sid-123", "assemblyline", "2026-12-01T10:00:00Z",
    )  # fmt: skip
    assert list(d["inbox"].iterdir()) == []
    assert [p.name for p in d["results"].iterdir() if p.suffix == ".json"] == [f"{sha}.json"]


@pytest.mark.parametrize(
    "over", [{"sha256": "0" * 64}, {"sid": "../x"}, {"sid": ""}, {"sid": 5}, {"sid": "a b"}]
)
def test_a_sidecar_that_is_not_in_form_gives_no_sid_but_the_file_is_still_analysed(lab, over):
    tmp, d = lab
    sha = deliver(d["inbox"])
    sidecar(d["inbox"], sha, **over)
    assert drv.main(args(tmp, d)) == 0
    s = summary(d["results"], sha)
    assert s["outcome"] == "ok" and s["sid"] is None


def test_a_file_with_no_sidecar_has_no_sid(lab):
    tmp, d = lab
    sha = deliver(d["inbox"])
    assert drv.main(args(tmp, d)) == 0
    assert summary(d["results"], sha)["sid"] is None


def test_a_sidecar_waits_for_its_file_then_is_rejected_when_the_file_never_comes(lab):
    tmp, d = lab
    sha = hashlib.sha256(b"later").hexdigest()
    sidecar(d["inbox"], sha)
    assert drv.main(args(tmp, d)) == 0
    assert (d["inbox"] / f"{sha}.json").exists() and list(d["rejected"].iterdir()) == []
    assert drv.main(args(tmp, d, "--sidecar-wait-s", "-1")) == 0
    assert not (d["inbox"] / f"{sha}.json").exists() and len(list(d["rejected"].iterdir())) == 1


def test_an_oversized_sidecar_is_ignored_and_removed_with_its_file(lab):
    tmp, d = lab
    sha = deliver(d["inbox"])
    (d["inbox"] / f"{sha}.json").write_text(json.dumps({"sid": "x" * 10000}))
    assert drv.main(args(tmp, d)) == 0
    assert summary(d["results"], sha)["sid"] is None and list(d["inbox"].iterdir()) == []
