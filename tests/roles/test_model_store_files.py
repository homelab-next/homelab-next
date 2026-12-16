# SPDX-License-Identifier: Apache-2.0
"""The model_store role's ``model_store_files`` module: one call reads every file of an entry,
with the meaning of ``ansible.builtin.stat`` followed (exists, size, sha256) and unfollowed
(islnk, lnk_source) that fetch_entry.yml and verify_entry.yml read."""

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

# the repo's own ansible/ dir also imports as "ansible": ask for what the module really imports
pytest.importorskip("ansible.module_utils.basic")

MODULE = (
    Path(__file__).resolve().parents[2] / "ansible/roles/model_store/library/model_store_files.py"
)


@pytest.fixture(scope="module")
def mod():
    spec = importlib.util.spec_from_file_location("model_store_files", MODULE)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def entry(tmp_path: Path) -> tuple[Path, Path]:
    """A hub-cache repository: blobs/ plus a snapshot whose config.json links to its blob."""
    top = tmp_path / "models--example-org--example"
    blobs, snap = top / "blobs", top / "snapshots" / ("a" * 40)
    blobs.mkdir(parents=True)
    snap.mkdir(parents=True)
    body = b"fake config of example\n"
    blob = blobs / hashlib.sha256(body).hexdigest()
    blob.write_bytes(body)
    (snap / "config.json").symlink_to(Path("../../blobs") / blob.name)
    (snap / "model.safetensors").write_bytes(b"fake weights" * 1000)
    return top, snap


def test_a_regular_file_and_a_link_into_its_blobs(mod, tmp_path):
    top, snap = entry(tmp_path)
    files = [{"path": "config.json", "size": 23}, {"path": "model.safetensors"}]
    cfg, weights = mod.read_entry(str(snap), files, checksum=True)
    assert cfg["item"] == files[0]  # echoed, so the tasks read r.item as they did from a loop
    body = b"fake config of example\n"
    assert cfg["stat"] == {
        "exists": True,
        "size": len(body),
        "checksum": hashlib.sha256(body).hexdigest(),
    }
    blob = top / "blobs" / hashlib.sha256(body).hexdigest()
    assert cfg["link"] == {
        "exists": True, "islnk": True, "lnk_source": str(blob.resolve()), "via": None
    }  # fmt: skip
    data = (snap / "model.safetensors").read_bytes()
    assert weights["stat"]["checksum"] == hashlib.sha256(data).hexdigest()
    assert weights["link"] == {"exists": True, "islnk": False, "via": None}


def test_a_snapshot_link_out_of_its_blobs_reports_where_it_resolves(mod, tmp_path):
    """The bytes match, but the link leaves the store: lnk_source names the outside file, which
    verify_entry.yml refuses (it is not under the entry's directory or its blobs/)."""
    top, snap = entry(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_bytes((snap / "config.json").read_bytes())
    (snap / "config.json").unlink()
    (snap / "config.json").symlink_to(outside)
    (r,) = mod.read_entry(str(snap), [{"path": "config.json"}], checksum=True)
    assert (
        r["stat"]["exists"]
        and r["stat"]["checksum"] == hashlib.sha256(outside.read_bytes()).hexdigest()
    )
    assert r["link"]["islnk"] and r["link"]["lnk_source"] == str(outside.resolve())
    assert not r["link"]["lnk_source"].startswith((str(snap) + "/", str(top / "blobs") + "/"))


def test_a_file_under_a_linked_subdirectory_names_the_link(mod, tmp_path):
    """A split model's shards sit in a quant subdirectory: when that directory is a link, each
    shard is a regular file (islnk false) whose bytes live wherever the link points, so the module
    names the linked directory (verify_entry.yml refuses it); a real subdirectory names none."""
    _, snap = entry(tmp_path)
    (snap / "Q8_0").mkdir()
    (snap / "Q8_0" / "m-00001-of-00002.gguf").write_bytes(b"one")
    (r,) = mod.read_entry(str(snap), [{"path": "Q8_0/m-00001-of-00002.gguf"}], True)
    assert r["link"] == {"exists": True, "islnk": False, "via": None}
    outside = tmp_path / "outside"
    (snap / "Q8_0").rename(outside)
    (snap / "Q8_0").symlink_to(outside)
    (r,) = mod.read_entry(str(snap), [{"path": "Q8_0/m-00001-of-00002.gguf"}], True)
    assert r["stat"]["exists"] and r["link"]["islnk"] is False
    assert r["link"]["via"] == "Q8_0"
    # a deeper link is named by its own path, the first one on the way
    (snap / "Q8_0").unlink()
    (snap / "a" / "b").mkdir(parents=True)
    (snap / "a" / "b" / "c").symlink_to(outside)
    (r,) = mod.read_entry(str(snap), [{"path": "a/b/c/m-00001-of-00002.gguf"}], True)
    assert r["link"]["via"] == "a/b/c"


def test_sizes_only_reads_no_bytes(mod, tmp_path, monkeypatch):
    _, snap = entry(tmp_path)

    def boom(path):
        raise AssertionError(f"hashed {path} in a sizes-only pass")

    monkeypatch.setattr(mod, "sha256_file", boom)
    out = mod.read_entry(str(snap), [{"path": "config.json"}, {"path": "model.safetensors"}], False)
    assert [r["stat"] for r in out] == [
        {"exists": True, "size": 23, "checksum": None},
        {"exists": True, "size": 12000, "checksum": None},
    ]


def test_missing_and_dangling_files_do_not_exist(mod, tmp_path):
    _, snap = entry(tmp_path)
    (snap / "dangling").symlink_to(tmp_path / "nowhere")
    gone, dangling = mod.read_entry(str(snap), [{"path": "gone"}, {"path": "dangling"}], True)
    assert gone["stat"] == {"exists": False} and gone["link"] == {"exists": False, "via": None}
    # followed: absent (stat follow:true says so); unfollowed: a link to where it would resolve
    assert dangling["stat"] == {"exists": False}
    assert dangling["link"] == {
        "exists": True,
        "islnk": True,
        "lnk_source": str((tmp_path / "nowhere").resolve()),
        "via": None,
    }


def test_a_directory_has_no_checksum(mod, tmp_path):
    _, snap = entry(tmp_path)
    (snap / "sub").mkdir()
    (r,) = mod.read_entry(str(snap), [{"path": "sub"}], True)
    assert r["stat"]["exists"] and r["stat"]["checksum"] is None


def test_hashing_is_in_blocks(mod, tmp_path, monkeypatch):
    big = tmp_path / "big"
    big.write_bytes(bytes(range(256)) * 41)
    monkeypatch.setattr(mod, "BLOCK", 1000)  # 10496 bytes: eleven reads, the last one short
    assert mod.sha256_file(str(big)) == hashlib.sha256(big.read_bytes()).hexdigest()


def test_an_absolute_path_never_replaces_the_entry_dir(mod, tmp_path):
    _, snap = entry(tmp_path)
    (r,) = mod.read_entry(str(snap), [{"path": str(snap / "model.safetensors")}], False)
    assert r["stat"] == {"exists": False}  # <dir>//abs/path, as the template joined it


def export(tmp_path: Path) -> tuple[Path, list[dict]]:
    """A trainer-written export: two listed files, one in a subdirectory."""
    run = tmp_path / "exports" / "2026-10-01-run"
    (run / "sub").mkdir(parents=True)
    (run / "config.json").write_bytes(b"{}\n")
    (run / "sub" / "model.safetensors").write_bytes(b"weights\n")
    return run, [{"path": "config.json"}, {"path": "sub/model.safetensors"}]


def test_a_clean_export_has_no_strays(mod, tmp_path):
    run, files = export(tmp_path)
    assert mod.walk_entry(str(run), files) == []
    assert mod.walk_entry(str(tmp_path / "absent"), files) == []  # skipped, as the role does


def test_the_walk_reports_links_special_and_unlisted_files_without_following(mod, tmp_path):
    run, files = export(tmp_path)
    outside = tmp_path / "outside"
    (outside / "deep").mkdir(parents=True)
    (outside / "deep" / "secret").write_text("x\n")
    (run / "x").symlink_to(tmp_path / "host-passwd")  # dangling or not, a link is a link
    (run / "linked-dir").symlink_to(outside)  # a link to a directory: listed, never entered
    os.mkfifo(run / "sub" / "pipe")
    (run / "notes.txt").write_text("unlisted\n")
    os.link(run / "config.json", tmp_path / "second-name")  # a listed file with another name
    assert mod.walk_entry(str(run), files) == [
        "config.json (hard-linked: 2 links)",
        "linked-dir (a link)",
        "notes.txt (not in the manifest)",
        "sub/pipe (a special file)",
        "x (a link)",
    ]


def test_the_walk_refuses_an_entry_directory_that_is_a_link(mod, tmp_path):
    run, files = export(tmp_path)
    (tmp_path / "exports" / "linked").symlink_to(run)
    assert mod.walk_entry(str(tmp_path / "exports" / "linked"), files) == [
        ". (the entry directory is a link)"
    ]
    assert mod.walk_entry(str(run / "config.json"), files) == [". (the entry is not a directory)"]


def test_the_module_walks_only_when_asked(tmp_path):
    run, files = export(tmp_path)
    (run / "x").symlink_to("/nonexistent-target")
    rc, out = run_module(tmp_path, {"dir": str(run), "files": files, "checksum": False})
    assert rc == 0 and "strays" not in out
    rc, out = run_module(tmp_path, {"dir": str(run), "files": files, "walk": True})
    assert rc == 0 and out["strays"] == ["x (a link)"]


def test_the_walk_allows_the_files_of_every_entry_of_the_run(mod, tmp_path):
    """Two export entries may share a run (the key is (source, run, quant)): each entry's walk
    allows both entries' files, as homelabnext.models.store.check_disk unions them."""
    run, files = export(tmp_path)
    (run / "model-q4.gguf").write_bytes(b"q4\n")
    assert mod.walk_entry(str(run), files) == ["model-q4.gguf (not in the manifest)"]
    union = [f["path"] for f in files] + ["model-q4.gguf"]
    assert mod.walk_entry(str(run), files, union) == []
    os.link(run / "model-q4.gguf", tmp_path / "other-name")
    assert mod.walk_entry(str(run), files, union) == ["model-q4.gguf (hard-linked: 2 links)"]


# Root can chown to another account; an unprivileged run (CI) can only "take" for itself, which
# still shows every mode the lock sets and every file it must leave alone.
if os.geteuid() == 0:
    import pwd

    _NOBODY = pwd.getpwnam("nobody")
    OWNER = (_NOBODY.pw_uid, _NOBODY.pw_gid)
else:
    OWNER = (os.getuid(), os.getgid())


def trainer_written(run: Path) -> None:
    for p in [run, *run.rglob("*")]:
        if not p.is_symlink():
            p.chmod(0o2777 if p.is_dir() else 0o666)


def modes(*paths: Path) -> list[int]:
    return [p.lstat().st_mode & 0o7777 for p in paths]


def test_the_lock_takes_a_clean_export_by_descriptor(mod, tmp_path):
    run, files = export(tmp_path)
    trainer_written(run)
    (run / "sub" / "model.safetensors").chmod(0o777)  # executable for someone: X keeps it so
    assert mod.lock_entry(str(run), files, *OWNER) == ([], True)
    assert modes(run, run / "sub", run / "config.json", run / "sub" / "model.safetensors") == [
        0o750,
        0o750,
        0o640,
        0o750,
    ]  # u=rwX,g=rX,o= with the trainers' setgid cleared, as ansible.builtin.file sets it
    assert {(p.stat().st_uid, p.stat().st_gid) for p in [run, *run.rglob("*")]} == {OWNER}
    assert mod.lock_entry(str(run), files, *OWNER) == ([], False)  # idempotent
    assert mod.lock_entry(str(tmp_path / "absent"), files, *OWNER) == ([], False)


def test_the_lock_refuses_strays_without_touching_a_file_or_a_link_target(mod, tmp_path):
    """exports/<run>/x -> a host file: nothing is opened through the link, no listed file is
    taken, and the directories stay closed (0700) for an operator to clean."""
    run, files = export(tmp_path)
    host = tmp_path / "host-passwd"
    host.write_text("root:x:0:0::/root:/bin/sh\n")
    host.chmod(0o644)
    (run / "x").symlink_to(host)
    (run / "sub" / "notes.txt").write_text("unlisted\n")
    trainer_written(run)
    before = host.stat()
    strays, changed = mod.lock_entry(str(run), files, *OWNER)
    assert strays == ["sub/notes.txt (not in the manifest)", "x (a link)"] and changed
    after = host.stat()
    assert (after.st_mode, after.st_uid, after.st_gid) == (
        before.st_mode,
        before.st_uid,
        before.st_gid,
    )
    assert modes(run / "config.json", run / "sub" / "notes.txt") == [0o666, 0o666]
    assert modes(run, run / "sub") == [0o700, 0o700]


def test_the_lock_refuses_an_entry_directory_that_is_a_link(mod, tmp_path):
    run, files = export(tmp_path)
    trainer_written(run)
    (tmp_path / "exports" / "linked").symlink_to(run)
    assert mod.lock_entry(str(tmp_path / "exports" / "linked"), files, *OWNER) == (
        [". (the entry directory is a link)"],
        False,
    )
    assert modes(run) == [0o2777]


def test_the_lock_never_follows_a_swap_after_it_opened_the_entry(mod, tmp_path, monkeypatch):
    """The F01 race: exports/<run> renamed and replaced by a link to / between a check and the
    chown.  The lock holds the directory it opened (O_NOFOLLOW), not its path, so a swap after
    the open leaves the link's target alone; a swap of a subdirectory for a link between its
    lstat and its open is refused (O_NOFOLLOW), never entered."""
    run, files = export(tmp_path)
    trainer_written(run)
    root = tmp_path / "pretend-root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "shadow").write_text("secret\n")
    (root / "etc" / "shadow").chmod(0o600)
    moved = tmp_path / "exports" / "moved"
    real_listdir, real_stat, swapped = os.listdir, os.stat, []

    def listdir_then_swap(fd):
        names = real_listdir(fd)
        if not swapped:  # the trainer's renameat2 loop, landing right after the open
            swapped.append(True)
            run.rename(moved)
            run.symlink_to(root)
        return names

    def lstat_then_swap(name, *a, **kw):
        st = real_stat(name, *a, **kw)
        if name == "sub" and not (moved / "sub").is_symlink():  # between its lstat and its open
            (moved / "sub").rename(moved / "sub-real")
            (moved / "sub").symlink_to(root / "etc")
        return st

    monkeypatch.setattr(mod.os, "listdir", listdir_then_swap)
    monkeypatch.setattr(mod.os, "stat", lstat_then_swap)
    strays, _ = mod.lock_entry(str(run), files, *OWNER)
    assert strays == ["sub (changed while it was read)"]
    assert modes(root, root / "etc", root / "etc" / "shadow") == [0o755, 0o755, 0o600]
    assert {p.stat().st_uid for p in [root, *root.rglob("*")]} == {os.getuid()}
    assert modes(moved) == [0o700]  # the directory it opened is the one it closed


def test_the_lock_leaves_a_listed_file_swapped_for_another_regular_file(mod, tmp_path, monkeypatch):
    """Between the lstat and the open a listed file is replaced by a different regular file (not
    a link, so O_NOFOLLOW does not refuse it): ``_open_at`` sees another inode than the walk saw,
    reports it as changed while it was read and neither chowns nor chmods the stand-in."""
    run, files = export(tmp_path)
    trainer_written(run)
    real_stat, swapped = os.stat, []
    # the swapped-out file stays open: freed, its inode number could go to a file another test process
    # is writing, and the lock would then (rightly) answer that the listed file is still held
    original = (run / "config.json").open("rb")

    def stat_then_swap(name, *a, **kw):
        st = real_stat(name, *a, **kw)
        if name == "config.json" and not swapped:
            swapped.append(True)
            stand_in = run / "stand-in"
            stand_in.write_text("not the file the walk listed\n")
            stand_in.chmod(0o666)
            stand_in.replace(run / "config.json")  # a new inode, still a regular file
        return st

    monkeypatch.setattr(mod.os, "stat", stat_then_swap)
    with original:
        strays, _ = mod.lock_entry(str(run), files, *OWNER)
    assert swapped
    assert strays == ["config.json (changed while it was read)"]
    after = (run / "config.json").lstat()
    assert stat.S_ISREG(after.st_mode) and after.st_nlink == 1
    assert after.st_mode & 0o7777 == 0o666  # left as the swapper made it
    assert (run / "config.json").read_text() == "not the file the walk listed\n"


def test_the_top_directory_is_closed_and_the_stores_before_it_is_listed(mod, tmp_path, monkeypatch):
    """Nobody else may add a name to a directory once it is listed, so the entry directory must
    already be owned by the store and 0700 at the moment ``os.listdir`` reads it."""
    run, files = export(tmp_path)
    trainer_written(run)
    assert modes(run) == [0o2777]  # the trainers' directory, open to everyone
    real_listdir, seen = os.listdir, []

    def listdir_and_look(fd):
        if not seen:  # the first listing is the top directory's
            st = os.fstat(fd)
            seen.append((st.st_uid, st.st_gid, st.st_mode & 0o7777))
        return real_listdir(fd)

    monkeypatch.setattr(mod.os, "listdir", listdir_and_look)
    assert mod.lock_entry(str(run), files, *OWNER) == ([], True)
    assert seen == [(*OWNER, 0o700)]


def test_the_lock_changes_nothing_in_check_mode(mod, tmp_path):
    run, files = export(tmp_path)
    trainer_written(run)
    assert mod.lock_entry(str(run), files, *OWNER, apply=False) == ([], True)
    assert modes(run, run / "config.json") == [0o2777, 0o666]


def run_module(tmp_path: Path, args: dict) -> tuple[int, dict]:
    a = tmp_path / "args.json"
    a.write_text(json.dumps({"ANSIBLE_MODULE_ARGS": args}))
    p = subprocess.run([sys.executable, str(MODULE), str(a)], capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


def test_the_module_answers_in_one_call(tmp_path):
    _, snap = entry(tmp_path)
    files = [{"path": "config.json"}, {"path": "model.safetensors"}, {"path": "gone"}]
    rc, out = run_module(tmp_path, {"dir": str(snap), "files": files, "checksum": False})
    assert rc == 0 and out["changed"] is False
    assert [r["stat"]["exists"] for r in out["results"]] == [True, True, False]
    rc, out = run_module(tmp_path, {"dir": str(snap), "files": [{"size": 1}]})
    assert rc != 0 and out["failed"] and "without a path" in out["msg"]


# ------------------------------------------------- F55: take an export only once no writer is left


def _hold(path: Path, mode: str):
    """A separate process holding ``path`` open (r+b: for writing, rb: read only)."""
    p = subprocess.Popen(
        [
            sys.executable,
            "-c",
            f"import sys; f = open({str(path)!r}, {mode!r}); print('ready', flush=True); sys.stdin.read()",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert p.stdout.readline().strip() == "ready"
    return p


def _release(p) -> None:
    p.stdin.close()
    p.wait(timeout=10)


def test_the_lock_refuses_while_a_trainer_still_holds_a_write_descriptor(mod, tmp_path):
    run, files = export(tmp_path)
    trainer_written(run)
    target = run / "sub" / "model.safetensors"
    holder = _hold(target, "r+b")
    try:
        held: list[str] = []
        strays, _ = mod.lock_entry(str(run), files, *OWNER, holders=held)
        assert strays == []
        assert len(held) == 1 and f"pid {holder.pid}" in held[0] and "model.safetensors" in held[0]
        assert stat.S_IMODE(target.stat().st_mode) != 0o640  # nothing was taken
    finally:
        _release(holder)
    held = []
    assert mod.lock_entry(str(run), files, *OWNER, holders=held) == ([], True)
    assert held == [] and stat.S_IMODE(target.stat().st_mode) == 0o640


def test_a_read_only_holder_does_not_block_the_lock(mod, tmp_path):
    run, files = export(tmp_path)
    trainer_written(run)
    holder = _hold(run / "sub" / "model.safetensors", "rb")
    try:
        held: list[str] = []
        assert mod.lock_entry(str(run), files, *OWNER, holders=held) == ([], True)
        assert held == []
    finally:
        _release(holder)


def test_the_lock_waits_for_a_holder_that_lets_go(mod, tmp_path):
    import threading

    run, files = export(tmp_path)
    trainer_written(run)
    holder = _hold(run / "sub" / "model.safetensors", "r+b")
    threading.Timer(1.5, _release, args=(holder,)).start()
    held: list[str] = []
    assert mod.lock_entry(str(run), files, *OWNER, wait_s=20, holders=held) == ([], True)
    assert held == []
