# SPDX-License-Identifier: Apache-2.0
"""Sealed exports (compose_app, job kind ``sealed``): a copy of state that holds secrets, encrypted to a public
key while it is read, and tools/sealed_copy.py, with which the holder of the private key proves or restores it.

Every test that encrypts runs twice: with a stand-in for ``age`` that writes files of age's layout, and with the
real program where it is installed. Keys and data are invented, keys are made for one test."""

from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import random
import resource
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from rolerun import calls, fake, run_cases
from test_compose_app_export_timer import role_vars

from tests.suite_policy import require_tool

ROOT = Path(__file__).resolve().parents[2]
FILES = ROOT / "ansible/roles/compose_app/files"
MARK = "invented-text-4711"  # what no written file may hold
# a well-formed key of 32 zero bytes, which belongs to nobody
NOBODY = "age1" + "q" * 52 + "5cu47z"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


runner = load(FILES / "hnx-export-run.py", "hnx_export_run_sealed")
watch = load(FILES / "hnx-export-watch.py", "hnx_export_watch_sealed")
opener = load(ROOT / "tools/sealed_copy.py", "sealed_copy")

# age's file layout with toy cryptography: header with one X25519 stanza, 16-byte nonce, 64 KiB chunks with a tag
STAND_IN = r"""
import base64, hashlib, os, sys
A = ALPHABET
def bech32(hrp, data):
    bits = int.from_bytes(data, "big") << 4
    vals = [bits >> 5 * i & 31 for i in range(51, -1, -1)]
    def poly(v):
        c = 1
        for x in v:
            t = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
            for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
                c ^= g if t >> i & 1 else 0
        return c
    head = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    p = poly(head + vals + [0] * 6) ^ 1
    return hrp + "1" + "".join(A[x] for x in vals + [p >> 5 * (5 - i) & 31 for i in range(6)])
def h(*parts): return hashlib.sha256(b"|".join(parts)).digest()
def b64(raw): return base64.b64encode(raw).rstrip(b"=")
def un64(text): return base64.b64decode(text + b"=" * (-len(text) % 4))
def public(secret): return bech32("age", h(secret.encode()))
def secret_in(raw):
    found = [x for x in raw.decode().split() if x.startswith("AGE-SECRET-KEY-1")]
    if not found: sys.exit("age: error: no secret keys found")
    return found[0]
def xor(key, i, data):
    pad = hashlib.shake_256(key + str(i).encode()).digest(len(data))
    return (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(len(data), "big")
def tag(key, i, last, data): return h(key, str(i).encode(), str(last).encode(), data)[:16]
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
out = sys.stdout.buffer
if name == "age-keygen" and args[0] == "-o":
    s = bech32("age-secret-key-", os.urandom(32)).upper()
    with open(args[1], "w") as f: f.write("# public key: " + public(s) + "\n" + s + "\n")
elif name == "age-keygen":
    print(public(secret_in(open(args[1], "rb").read() if len(args) > 1 else sys.stdin.buffer.read())))
elif args[0] == "-r":
    key = os.urandom(16); mask = h(args[1].encode())[:16]
    body = xor(mask, 0, key); body += h(mask, key)[:16]
    head = b"age-encryption.org/v1\n-> X25519 " + b64(os.urandom(32)) + b"\n" + b64(body) + b"\n---"
    out.write(head + b" " + b64(h(key, head)) + b"\n" + os.urandom(16))
    i, chunk = 0, sys.stdin.buffer.read(65536)
    while True:
        after = sys.stdin.buffer.read(65536)
        c = xor(key, i, chunk); out.write(c + tag(key, i, not after, c))
        if not after: break
        i, chunk = i + 1, after
else:
    raw = sys.stdin.buffer.read() if args[2] == "-" else open(args[2], "rb").read()
    mask = h(public(secret_in(raw)).encode())[:16]
    data = open(args[3], "rb").read()
    lines = data.split(b"\n", 4)
    body = un64(lines[2]); key = xor(mask, 0, body[:16])
    if h(mask, key)[:16] != body[16:]: sys.exit("age: error: no identity matched any of the recipients")
    data = data[data.index(b"\n--- ") + 49 + 16:]
    parts = [data[i:i + 65552] for i in range(0, len(data), 65552)]
    for i, part in enumerate(parts):
        c, t = part[:-16], part[-16:]
        if tag(key, i, i == len(parts) - 1, c) != t: sys.exit("age: error: failed to decrypt and authenticate payload chunk")
        out.write(xor(key, i, c))
"""


@pytest.fixture(params=["stand-in", "real"])
def age(request, tmp_path, monkeypatch):
    """age and age-keygen on PATH, and a key made for this test."""
    if request.param == "real":
        for name in ("age", "age-keygen"):
            require_tool(name)
    else:
        (tmp_path / "bin").mkdir()
        for name in ("age", "age-keygen"):
            fake(tmp_path / "bin" / name, STAND_IN.replace("ALPHABET", repr(runner.BECH32)))
        monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("HNX_EXPORT_STAGE_ROOT", str(tmp_path / "stage-root"))
    monkeypatch.setattr(runner, "QUIET_S", 0)
    return new_key(tmp_path, "key.txt")


def new_key(tmp_path, name):
    path = tmp_path / name
    subprocess.run(["age-keygen", "-o", str(path)], check=True, capture_output=True)
    asked = subprocess.run(["age-keygen", "-y", str(path)], check=True, capture_output=True)
    return SimpleNamespace(
        path=str(path),
        recipient=asked.stdout.decode().strip(),
        secret=next(x for x in path.read_text().split() if x.startswith("AGE-SECRET-KEY-1")),
    )


def source(tmp_path, files):
    root = tmp_path / "srv" / "app" / "state"
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return root


SETTINGS = {
    "config.xml": f"<ApiKey>{MARK}</ApiKey>",
    "users/a.json": f'{{"password": "{MARK}"}}',
    "users/.hidden": MARK,
    "cache/big": "x" * 1000,
}


def manifest(tmp_path, recipient, root, **job):
    export = tmp_path / "var" / "backups" / "app" / "db"
    entry = {"service": "settings", "engine": "sealed", "path": str(root), "take": ["*"], **job}
    doc = {"app": "app", "export_dir": str(export), "jobs": [entry], "images": {}}
    if recipient is not None:
        doc["encrypt_to"] = recipient
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(doc))
    path.chmod(0o600)
    return str(path), export


def run(path, sleep=lambda s: None):
    return runner.main(["--manifest", path], sleep=sleep)


def tree(folder):
    return {
        str(p.relative_to(folder)): p.read_bytes() for p in Path(folder).rglob("*") if p.is_file()
    }


def every_written_byte(*roots):
    return b"".join(
        p.read_bytes() for r in roots if r.exists() for p in r.rglob("*") if p.is_file()
    )


def leftovers(export):
    return [p.name for p in export.iterdir() if p.name.startswith(".")]


# ---------------------------------------------------------------- making the copy


def test_a_folder_is_encrypted_and_only_the_key_s_holder_reads_it(age, tmp_path, capsys):
    root = source(tmp_path, SETTINGS)
    mf, export = manifest(tmp_path, age.recipient, root, exclude=["cache"])
    assert run(mf) == 0
    copy = export / "settings" / "settings.tar.age"
    assert sorted(p.name for p in copy.parent.iterdir()) == [
        "settings.tar.age",
        "settings.tar.age.json",
    ]
    assert stat.S_IMODE(copy.stat().st_mode) == 0o600
    assert stat.S_IMODE(copy.parent.stat().st_mode) == 0o700
    written = every_written_byte(export, tmp_path / "stage-root")
    assert MARK.encode() not in written and b"a.json" not in written
    assert not (tmp_path / "stage-root").exists()  # the folder of clear copies is not even made
    facts = json.loads((export / "settings" / "settings.tar.age.json").read_text())
    assert facts["files"] == 3 and facts["size"] == copy.stat().st_size
    assert facts["recipient"] == runner.fingerprint(age.recipient)
    # no checksum of the clear data: it would let the file's finder test guesses
    assert set(facts) == {
        *(
            "schema",
            "name",
            "created",
            "file",
            "size",
            "sha256",
            "files",
            "stream_bytes",
            "recipient",
        )
    }
    whole = json.loads((export / "manifest.json").read_text())
    assert whole["jobs"]["settings"] == {
        "engine": "sealed",
        "files": ["settings.tar.age", "settings.tar.age.json"],
        "size": copy.stat().st_size,
    }
    assert (
        f"{facts['sha256']}  settings/settings.tar.age\n" in (export / "listing.sha256").read_text()
    )
    capsys.readouterr()
    assert opener.main(["check", "--key", age.path, str(copy)]) == 0
    said = capsys.readouterr().out
    assert said.startswith("good") and "3 file(s)" in said and MARK not in said
    assert opener.main(["restore", "--key", age.path, str(copy), str(tmp_path / "back")]) == 0
    assert MARK not in capsys.readouterr().out
    assert tree(tmp_path / "back") == {
        n: t.encode() for n, t in SETTINGS.items() if n != "cache/big"
    }
    assert stat.S_IMODE((tmp_path / "back").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "back" / "config.xml").stat().st_mode) == 0o600


@pytest.mark.parametrize("mode", ["wal", "delete"])
def test_a_database_that_is_being_written_to_comes_out_consistent(age, tmp_path, mode):
    root = source(tmp_path, {"config.xml": MARK})
    db = root / "app.db"
    con = sqlite3.connect(db, check_same_thread=False, isolation_level=None)
    con.execute(f"PRAGMA journal_mode={mode}")
    con.execute("CREATE TABLE a (n INTEGER PRIMARY KEY, t TEXT)")
    con.execute("CREATE TABLE b (n INTEGER PRIMARY KEY, t TEXT)")
    stop, wrote = threading.Event(), threading.Event()

    def write():
        n = 0
        while not stop.is_set():
            n += 1
            con.execute("BEGIN IMMEDIATE")
            con.execute("INSERT INTO a VALUES (?, ?)", (n, MARK * 20))
            con.execute("INSERT INTO b VALUES (?, ?)", (n, MARK * 20))
            con.execute("COMMIT")
            if n == 50:
                wrote.set()

    writer = threading.Thread(target=write)
    writer.start()
    try:
        assert wrote.wait(30)
        mf, export = manifest(tmp_path, age.recipient, root)
        assert run(mf) == 0
    finally:
        stop.set()
        writer.join()
        con.close()
    assert MARK.encode() not in every_written_byte(export)
    copy = str(export / "settings" / "settings.tar.age")
    assert opener.main(["restore", "--key", age.path, copy, str(tmp_path / "back")]) == 0
    assert sorted(tree(tmp_path / "back")) == ["app.db", "config.xml"]  # no journal beside it
    back = sqlite3.connect(tmp_path / "back" / "app.db")
    assert back.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    counts = [back.execute(f"SELECT count(*), max(n) FROM {t}").fetchone() for t in "ab"]
    back.close()
    assert counts[0] == counts[1] and counts[0][0] == counts[0][1] >= 50


def test_a_damaged_database_is_no_copy(age, tmp_path, capsys):
    root = source(tmp_path, {"config.xml": MARK})
    with sqlite3.connect(root / "app.db") as con:
        con.execute("CREATE TABLE a (n, t)")
        con.executemany("INSERT INTO a VALUES (?, ?)", [(n, "x" * 200) for n in range(500)])
    con.close()
    with open(root / "app.db", "r+b") as fh:
        fh.seek(4096 * 3)
        fh.write(b"\xff" * 4096)
    mf, export = manifest(tmp_path, age.recipient, root)
    assert run(mf) == 1
    assert "app.db" in capsys.readouterr().err and not (export / "settings").exists()


def test_a_database_this_sqlite_cannot_check_is_copied_and_said(age, tmp_path, monkeypatch):
    root = source(tmp_path, {})
    root.mkdir(parents=True)
    with sqlite3.connect(root / "app.db") as con:
        con.execute("CREATE TABLE a (n)")
    con.close()

    def cannot(db, label):
        raise sqlite3.OperationalError("no such collation sequence: PRODUCT")

    monkeypatch.setattr(runner, "integrity", cannot)
    mf, export = manifest(tmp_path, age.recipient, root)
    assert run(mf) == 0
    note = json.loads((export / "manifest.json").read_text())["jobs"]["settings"]["note"]
    assert "app.db copied but not checked" in note


def test_a_file_that_vanishes_during_the_run_is_a_note(age, tmp_path, monkeypatch):
    root = source(tmp_path, SETTINGS)
    listed = runner.sealed_sources

    def then_gone(job):
        found = listed(job)
        (root / "users/a.json").unlink(missing_ok=True)
        return found

    monkeypatch.setattr(runner, "sealed_sources", then_gone)
    mf, export = manifest(tmp_path, age.recipient, root)
    assert run(mf) == 0
    facts = json.loads((export / "settings" / "settings.tar.age.json").read_text())
    assert facts["files"] == 3 and "1 file(s) vanished" in facts["note"]
    assert opener.main(["check", "--key", age.path, str(export / "settings/settings.tar.age")]) == 0


@pytest.mark.parametrize(
    "files, job, why",
    [
        ({"config.xml": MARK}, {"take": ["config.xml", "gone.db"]}, "nothing in"),
        ({"cache/x": "x"}, {"exclude": ["cache"]}, "0 file(s)"),
        ({"config.xml": MARK}, {"min_files": 2}, "less than the 2 file(s)"),
        ({"config.xml": MARK}, {"min_bytes": 100_000}, "100000 bytes it must have"),
    ],
)
def test_an_empty_or_small_source_fails_and_the_last_good_copy_stays(
    age, tmp_path, capsys, files, job, why
):
    root = source(tmp_path, SETTINGS)
    mf, export = manifest(tmp_path, age.recipient, root)
    assert run(mf) == 0
    before = tree(export)
    shutil.rmtree(root)
    source(tmp_path, files)
    mf, export = manifest(tmp_path, age.recipient, root, **job)
    assert run(mf) == 1
    assert why in capsys.readouterr().err
    assert tree(export) == before and not leftovers(export)


@pytest.mark.parametrize(
    "bad",
    [
        "",
        None,
        "age1...",
        "PUT-THE-PUBLIC-KEY-HERE",
        "typo",
        "upper",
        "private",
        "ssh-ed25519 AAAA x",
    ],
)
def test_a_missing_or_malformed_key_is_refused_before_anything_is_read(
    age, tmp_path, monkeypatch, capsys, bad
):
    given = {
        "typo": age.recipient[:-10]
        + ("q" if age.recipient[-10] != "q" else "p")
        + age.recipient[-9:],
        "upper": age.recipient.upper(),
        "private": age.secret,
    }.get(bad, bad)
    root = source(tmp_path, SETTINGS)
    mf, export = manifest(tmp_path, "x", root)
    doc = json.loads(Path(mf).read_text())
    doc["encrypt_to"] = given
    Path(mf).write_text(json.dumps(doc))

    def read(job):
        raise AssertionError("a source was looked at")

    monkeypatch.setattr(runner, "sealed_sources", read)
    assert run(mf) == 2
    said = "".join(capsys.readouterr())
    assert "nothing was read" in said and not export.exists()
    assert not given or given not in said  # what stands there by mistake may be a secret
    assert bad != "private" or "PRIVATE" in said


def test_a_key_age_itself_refuses_and_a_missing_age_stop_before_anything_is_read(
    age, tmp_path, monkeypatch, capsys
):
    root = source(tmp_path, SETTINGS)
    mf, export = manifest(tmp_path, age.recipient, root)
    empty = tmp_path / "empty"
    empty.mkdir()
    fake(empty / "age", "import sys; sys.exit('age: error: unknown recipient')")
    monkeypatch.setenv("PATH", str(empty))
    assert run(mf) == 2 and "does not take the key" in capsys.readouterr().err
    (empty / "age").unlink()
    assert run(mf) == 2 and "age is not installed" in capsys.readouterr().err
    assert not export.exists()


def wrapped(tmp_path, monkeypatch, body):
    """Put a misbehaving ``age`` before the one on PATH; it passes the first look at the key."""
    real = shutil.which("age")
    (tmp_path / "wrap").mkdir()
    fake(
        tmp_path / "wrap" / "age",
        "import subprocess, sys\n"
        f"def real(data, *more):\n    return subprocess.run([{real!r}, *sys.argv[1:], *more], input=data, capture_output=True).stdout\n"
        "data = sys.stdin.buffer.read()\n"
        "if not data:\n    sys.stdout.buffer.write(real(data)); sys.exit(0)\n" + body,
    )
    monkeypatch.setenv("PATH", f"{tmp_path / 'wrap'}{os.pathsep}{os.environ['PATH']}")


@pytest.mark.parametrize(
    "body, why",
    [
        ("sys.stdout.buffer.write(real(data)); sys.exit('age: error: broke')", "age exit 1"),
        ("sys.stdout.buffer.write(real(data)[:-20])", "expected"),
        ("sys.stdout.buffer.write(data)", "not an age file"),
        (f"sys.stdout.buffer.write(real(data, '-r', {NOBODY!r}))", "exactly one public key"),
    ],
    ids=["exit code", "cut off", "clear text", "a second key"],
)
def test_what_age_did_wrong_is_no_copy(age, tmp_path, monkeypatch, capsys, body, why):
    if "'-r'" in body:  # the stand-in takes one key: write the second stanza by hand
        body = "out = real(data); i = out.index(b'\\n---'); sys.stdout.buffer.write(out[:i] + b'\\n-> X25519 AAAA\\nBBBB' + out[i:])"
    root = source(tmp_path, SETTINGS)
    mf, export = manifest(tmp_path, age.recipient, root)
    wrapped(tmp_path, monkeypatch, body)
    assert run(mf) == 1
    assert why in capsys.readouterr().err
    assert not (export / "settings").exists() and not leftovers(export)


def test_a_full_disk_is_a_failure_and_leaves_no_piece(age, tmp_path):
    root = source(tmp_path, {"noise": random.Random(4711).randbytes(1 << 20)})
    mf, export = manifest(tmp_path, age.recipient, root)
    done = subprocess.run(
        [sys.executable, str(FILES / "hnx-export-run.py"), "--manifest", mf],
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536)),
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1 and "FAILED: age exit" in done.stderr, done.stderr
    assert not (export / "settings").exists() and not leftovers(export)
    assert not (export / "manifest.json").exists()


@pytest.mark.parametrize("extra", [-1, 0, 1])
def test_the_expected_length_holds_at_a_chunk_s_edge(age, tmp_path, extra):
    """age ends a stream of whole 64 KiB chunks without an empty one: the length check has to know."""
    out = tmp_path / "x.age"
    clear = 3 * 65536 + extra
    with open(out, "w+b") as fh:
        subprocess.run(
            ["age", "-r", age.recipient], input=b"x" * clear, stdout=fh.fileno(), check=True
        )
        assert runner.check_sealed(fh.fileno(), clear) == out.stat().st_size
        with pytest.raises(RuntimeError, match="expected"):
            runner.check_sealed(fh.fileno(), clear + 1)


# ---------------------------------------------------------------- files that belong together


def test_quiet_files_are_taken_again_until_none_of_them_changed(age, tmp_path, monkeypatch):
    root = source(tmp_path, {"log.db": b"L1" * 5000, "state.db": b"S1" * 5000})
    copied, pauses, add = [], [], runner.add_sealed

    def and_then_a_write(tar, name, path, kind, notes):
        done = add(tar, name, path, kind, notes)
        copied.append(name)
        if len(copied) == 1:  # the first file is read, the second not yet: both are written
            (root / "log.db").write_bytes(b"L2" * 5000)
            (root / "state.db").write_bytes(b"S2" * 5000)
        return done

    monkeypatch.setattr(runner, "add_sealed", and_then_a_write)
    mf, export = manifest(tmp_path, age.recipient, root, quiet=True, take=["log.db", "state.db"])
    assert run(mf, pauses.append) == 0
    assert pauses == [runner.SEAL_PAUSE_S]
    copy = str(export / "settings/settings.tar.age")
    assert opener.main(["restore", "--key", age.path, copy, str(tmp_path / "back")]) == 0
    assert {v[:2] for v in tree(tmp_path / "back").values()} == {b"L2", b"S2"}


def test_a_quiet_byte_copy_of_an_open_database_holds_what_only_its_log_has(
    age, tmp_path, monkeypatch
):
    """The case of a database only its application can open: file and log are taken as they stand."""
    monkeypatch.setattr(runner, "is_sqlite", lambda path: False)
    root = source(tmp_path, {"salt": "s"})
    con = sqlite3.connect(root / "user.db", isolation_level=None)
    con.execute("PRAGMA journal_mode=wal")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE a (n)")
    con.execute("PRAGMA wal_checkpoint")
    con.executemany("INSERT INTO a VALUES (?)", [(n,) for n in range(200)])
    mf, export = manifest(tmp_path, age.recipient, root, quiet=True, compress=False)
    assert run(mf) == 0  # the application still has it open
    copy = str(export / "settings/settings.tar.age")
    assert opener.main(["restore", "--key", age.path, copy, str(tmp_path / "back")]) == 0
    con.close()
    assert sorted(tree(tmp_path / "back")) == ["salt", "user.db", "user.db-wal"]
    back = sqlite3.connect(tmp_path / "back" / "user.db")
    assert back.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert back.execute("SELECT count(*) FROM a").fetchone() == (200,)
    back.close()


def test_files_that_never_rest_fail_after_the_tries(age, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(runner, "QUIET_S", 10**6)  # younger than this for the whole test
    root = source(tmp_path, {"state.db": b"S1"})
    pauses = []
    mf, export = manifest(tmp_path, age.recipient, root, quiet=True)
    assert run(mf, pauses.append) == 1
    assert len(pauses) == runner.SEAL_TRIES - 1
    assert "20 times in a row" in capsys.readouterr().err and not leftovers(export)


PS, STOP, START = "ps --status running --services", "stop app worker", "start app worker"


def stopping(tmp_path, monkeypatch, recipient, root):
    """A manifest whose project is stopped for the copy, and a docker that notes its calls; two of the project's
    services run, none when the file ``idle`` is there, and ``start`` fails while ``stuck`` is."""
    log = tmp_path / "docker.log"
    (tmp_path / "docker-bin").mkdir()
    fake(
        tmp_path / "docker-bin" / "docker",
        "import os, sys\n"
        f"with open({str(log)!r}, 'a') as f: f.write(' '.join(sys.argv[4:]) + '\\n')\n"
        f"if sys.argv[4] == 'ps' and not os.path.exists({str(tmp_path / 'idle')!r}): print('app\\nworker')\n"
        f"sys.exit(sys.argv[4] == 'start' and os.path.exists({str(tmp_path / 'stuck')!r}))\n",
    )
    monkeypatch.setenv("PATH", f"{tmp_path / 'docker-bin'}{os.pathsep}{os.environ['PATH']}")
    mf, export = manifest(tmp_path, recipient, root, quiet=True, stop_service=True)
    doc = {**json.loads(Path(mf).read_text()), "compose_file": "/srv/app/docker-compose.yml"}
    Path(mf).write_text(json.dumps(doc))
    return mf, export, lambda: log.read_text().splitlines()


def test_a_project_that_never_rests_is_stopped_for_the_copy_and_started_again(
    age, tmp_path, monkeypatch
):
    root = source(tmp_path, {"state.db": b"S1"})
    mf, export, said = stopping(tmp_path, monkeypatch, age.recipient, root)
    read, seen = runner.seal_stream, []

    def and_note(*args):
        seen.append(said())
        assert (export / runner.STOPPED).read_text() == "app\nworker\n"
        return read(*args)

    monkeypatch.setattr(runner, "seal_stream", and_note)
    assert run(mf) == 0
    assert seen == [[PS, STOP]] and said() == [PS, STOP, START]
    assert (export / "settings" / "settings.tar.age").is_file()
    assert not (export / runner.STOPPED).exists()


def test_a_project_somebody_stopped_is_copied_and_stays_stopped(age, tmp_path, monkeypatch):
    root = source(tmp_path, {"state.db": b"S1"})
    mf, export, said = stopping(tmp_path, monkeypatch, age.recipient, root)
    (tmp_path / "idle").touch()
    assert run(mf) == 0
    assert said() == [PS] and (export / "settings" / "settings.tar.age").is_file()


@pytest.mark.parametrize("why", ["age breaks", "it still changes", "no key"])
def test_whatever_happens_the_project_runs_again(age, tmp_path, monkeypatch, why):
    root = source(tmp_path, {"state.db": b"S1"})
    recipient = age.recipient if why != "no key" else NOBODY[:-1] + "q"
    if why == "age breaks":
        wrapped(tmp_path, monkeypatch, "sys.exit('age: error: broke')")
    if why == "it still changes":
        monkeypatch.setattr(runner, "QUIET_S", 10**6)
    mf, export, said = stopping(tmp_path, monkeypatch, recipient, root)
    if why == "no key":  # nothing is stopped for a copy that cannot be made
        assert run(mf) == 2 and not (tmp_path / "docker.log").exists()
        return
    assert run(mf) == 1
    assert said() == [PS, STOP, START] * (2 if why == "it still changes" else 1)
    assert not (export / "settings").exists() and not leftovers(export)


def endless(tmp_path, monkeypatch, recipient):
    """A run whose age takes the key and then never ends, at the moment the project stands still."""
    root = source(tmp_path, {"state.db": b"S1"})
    real, begun = shutil.which("age"), tmp_path / "begun"
    os.mkfifo(begun)
    (tmp_path / "wrap").mkdir()
    fake(
        tmp_path / "wrap" / "age",
        "import subprocess, sys, time\ndata = sys.stdin.buffer.read(1)\n"
        f"if not data:\n    sys.exit(subprocess.run([{real!r}, *sys.argv[1:]], input=b'').returncode)\n"
        f"open({str(begun)!r}, 'w').close()\nsys.stdin.buffer.read()\ntime.sleep(20)\n",
    )
    monkeypatch.setenv("PATH", f"{tmp_path / 'wrap'}{os.pathsep}{os.environ['PATH']}")
    mf, export, said = stopping(tmp_path, monkeypatch, recipient, root)
    # held open by a source that never ends, not by the clock
    os.utime(root / "state.db", (1, 1))
    job = subprocess.Popen([sys.executable, str(FILES / "hnx-export-run.py"), "--manifest", mf])
    begun.open().close()  # waits for the other end
    return job, mf, export, said


def test_a_unit_that_runs_out_of_time_starts_the_project_and_leaves_no_piece(
    age, tmp_path, monkeypatch
):
    job, _, export, said = endless(tmp_path, monkeypatch, age.recipient)
    job.terminate()
    assert job.wait(60) == 1
    assert said() == [PS, STOP, START]
    assert not leftovers(export) and not (export / "settings").exists()


def test_after_a_kill_the_unit_s_last_step_starts_the_project(age, tmp_path, monkeypatch):
    job, mf, export, said = endless(tmp_path, monkeypatch, age.recipient)
    job.kill()
    job.wait(60)
    assert said() == [PS, STOP] and (export / runner.STOPPED).exists()
    again = [sys.executable, str(FILES / "hnx-export-run.py"), "--manifest", mf, "--start-again"]
    (tmp_path / "stuck").touch()
    assert subprocess.run(again, check=False).returncode == 1  # said, and still written down
    assert (export / runner.STOPPED).exists()
    (tmp_path / "stuck").unlink()
    assert subprocess.run(again, check=False).returncode == 0
    assert said() == [PS, STOP, START, START] and not (export / runner.STOPPED).exists()
    assert (
        subprocess.run(again, check=False).returncode == 0
    )  # and after a good run it does nothing
    assert said() == [PS, STOP, START, START]


def test_the_next_run_starts_what_a_power_cut_left_stopped(age, tmp_path, monkeypatch, capsys):
    root = source(tmp_path, {"state.db": b"S1"})
    mf, export, said = stopping(tmp_path, monkeypatch, age.recipient, root)
    export.mkdir(parents=True)
    (export / runner.STOPPED).write_text("app\nworker\n")
    assert run(mf) == 0
    assert said() == [START, PS, STOP, START]
    (export / runner.STOPPED).write_text("--help\n")
    assert run(mf) == 2 and "does not name services" in capsys.readouterr().err


def test_a_new_file_beside_quiet_ones_counts_as_a_change(age, tmp_path, monkeypatch):
    root = source(tmp_path, {"state.db": b"S1"})
    before = runner.state_of(runner.sealed_sources({"path": str(root), "take": ["*"]})[0])
    (root / "state.db-new").write_bytes(b"x")
    assert runner.state_of(runner.sealed_sources({"path": str(root), "take": ["*"]})[0]) != before


@pytest.mark.parametrize("mode", ["wal", "delete"])
def test_a_write_to_a_database_among_quiet_files_counts_as_a_change(tmp_path, mode):
    root = source(tmp_path, {"beside": "x"})
    con = sqlite3.connect(root / "app.db", isolation_level=None)
    con.execute(f"PRAGMA journal_mode={mode}")
    con.execute("CREATE TABLE t (s TEXT)")

    def state():
        return runner.state_of(runner.sealed_sources({"path": str(root), "take": ["*"]})[0])

    before = state()
    assert state() == before
    con.execute("INSERT INTO t VALUES (?)", ("x" * 9000,))
    assert state() != before
    con.close()


def test_taking_the_folder_itself_ends(tmp_path):
    found, _ = runner.sealed_sources({"path": str(source(tmp_path, {"a/b": "x"})), "take": ["."]})
    assert sorted(found) == ["tree", "tree/a", "tree/a/b"]


@pytest.mark.parametrize("kind", ["dir", "link"])
def test_a_folder_that_became_a_file_is_no_entry_without_its_data(tmp_path, kind):
    (tmp_path / "x").write_text("now a file")
    with tarfile.open(tmp_path / "t.tar", "w") as tar, pytest.raises(runner.Moved):
        runner.add_sealed(tar, "tree/x", str(tmp_path / "x"), kind, [])


def test_an_opaque_database_keeps_its_journal_and_loses_its_shared_memory(tmp_path):
    """An encrypted database cannot be opened here: its write-ahead log belongs to it, the -shm never does."""
    names = {"a.db": b"noise", "a.db-wal": b"w", "a.db-shm": b"s", "lonely-shm": b"x"}
    root = source(tmp_path, names)
    with sqlite3.connect(root / "b.db") as con:
        con.execute("CREATE TABLE t (n)")
    con.close()
    (root / "b.db-journal").write_bytes(b"j")
    found, _ = runner.sealed_sources({"path": str(root), "take": ["*"]})
    assert {n: kind for n, (_, kind) in found.items()} == {
        "tree/a.db": "file",
        "tree/a.db-wal": "file",
        "tree/b.db": "sqlite",
        "tree/lonely-shm": "file",
    }


def test_links_are_not_followed_and_sockets_are_left_out(age, tmp_path):
    root = source(tmp_path, {"config.xml": MARK})
    (tmp_path / "outside").write_text("outside")
    (root / "link").symlink_to(tmp_path / "outside")
    os.mkfifo(root / "pipe")
    os.link(root / "config.xml", root / "second-name")
    mf, export = manifest(tmp_path, age.recipient, root)
    assert run(mf) == 0
    copy = str(export / "settings/settings.tar.age")
    assert opener.main(["restore", "--key", age.path, copy, str(tmp_path / "back")]) == 0
    assert tree(tmp_path / "back") == {
        "config.xml": MARK.encode(),
        "second-name": MARK.encode(),
    }
    (tmp_path / "srv" / "app" / "alias").symlink_to(root)
    mf, _ = manifest(tmp_path, age.recipient, tmp_path / "srv" / "app", take=["alias/config.xml"])
    assert run(mf) == 1


# ---------------------------------------------------------------- the job list


@pytest.mark.parametrize(
    "recipient, job",
    [
        (None, {}),  # sealed and no key at all
        (NOBODY, {"engine": "tree", "take": None}),  # a clear copy in a manifest with a key
        (NOBODY, {"take": []}),
        (NOBODY, {"take": "config.xml"}),
        (NOBODY, {"take": ["/etc/passwd"]}),
        (NOBODY, {"take": ["a/../../b"]}),
        (NOBODY, {"excludes": ["cache"]}),  # a misspelt word is not dropped without a sound
        (NOBODY, {"min_files": 0}),
        (NOBODY, {"min_bytes": "10"}),
        (NOBODY, {"quiet": "yes"}),
        (NOBODY, {"stop_service": True}),  # and no compose file to stop it by
        (NOBODY, {"path": "/srv"}),
    ],
)
def test_a_job_list_that_would_not_do_what_it_says_is_refused(tmp_path, recipient, job):
    mf, export = manifest(tmp_path, recipient, tmp_path / "srv" / "app" / "state", **job)
    assert run(mf) == 2 and not export.exists()


def test_the_key_nobody_holds_is_well_formed():
    assert runner.recipient_problem(NOBODY) is None


def test_two_runs_at_once_do_not_sweep_each_other_s_work(age, tmp_path, capsys):
    root = source(tmp_path, SETTINGS)
    mf, export = manifest(tmp_path, age.recipient, root)
    (export / ".settings.new-1-dead").mkdir(parents=True)  # what a killed run left
    held = os.open(export, os.O_RDONLY)
    fcntl.flock(held, fcntl.LOCK_EX)
    assert run(mf) == 2 and "another run" in capsys.readouterr().err
    assert leftovers(export) == [".settings.new-1-dead"]
    os.close(held)
    assert run(mf) == 0 and not leftovers(export)


# ---------------------------------------------------------------- the key holder's program


@pytest.fixture
def copy(age, tmp_path, capsys):
    mf, export = manifest(tmp_path, age.recipient, source(tmp_path, SETTINGS))
    assert run(mf) == 0
    capsys.readouterr()
    return export / "settings" / "settings.tar.age"


def test_another_key_a_cut_off_file_and_a_changed_byte_are_not_good(age, copy, tmp_path, capsys):
    other = new_key(tmp_path, "other.txt")
    assert opener.main(["check", "--key", other.path, str(copy)]) == 1
    assert "made for the key" in capsys.readouterr().out
    whole = copy.read_bytes()
    copy.write_bytes(whole[:-30])
    assert opener.main(["check", "--key", age.path, str(copy)]) == 1
    assert "cut off or changed" in capsys.readouterr().out
    copy.write_bytes(whole[:-30] + bytes([whole[-30] ^ 1]) + whole[-29:])
    assert opener.main(["check", "--key", age.path, str(copy)]) == 1
    assert "checksum" in capsys.readouterr().out


def test_age_s_own_answer_counts_when_the_manifest_was_changed_with_the_file(
    age, copy, tmp_path, capsys
):
    """Whoever can change the copy can change the manifest beside it: decrypting still tells."""
    whole, facts_file = copy.read_bytes(), Path(str(copy) + ".json")
    facts = json.loads(facts_file.read_text())

    def rewrite(data, **change):
        copy.write_bytes(data)
        import hashlib

        fresh = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        facts_file.write_text(json.dumps({**facts, **fresh, **change}))

    for data, change, why in (
        (whole[:-30], {}, "could not decrypt all of it"),
        (whole, {"files": 9}, "its manifest says 9"),
        (whole, {"stream_bytes": 1}, "in 1"),
        (b"no age file at all", {}, "not an age file"),
    ):
        rewrite(data, **change)
        assert opener.main(["check", "--key", age.path, str(copy)]) == 1
        assert why in capsys.readouterr().out
    other = new_key(tmp_path, "other.txt")
    rewrite(whole, recipient=runner.fingerprint(other.recipient))
    assert opener.main(["check", "--key", other.path, str(copy)]) == 1
    assert "this key does not open it" in capsys.readouterr().out
    facts_file.unlink()
    assert opener.main(["check", "--key", age.path, str(copy)]) == 1
    assert "nothing to compare with" in capsys.readouterr().out


def test_restore_wants_a_new_folder_and_a_broken_copy_never_looks_whole(
    age, copy, tmp_path, capsys
):
    there = tmp_path / "there"
    there.mkdir()
    assert opener.main(["restore", "--key", age.path, str(copy), str(there)]) == 2
    assert "is there already" in capsys.readouterr().err and not list(there.iterdir())
    facts_file = Path(str(copy) + ".json")
    facts_file.write_text(json.dumps({**json.loads(facts_file.read_text()), "files": 9}))
    assert opener.main(["restore", "--key", age.path, str(copy), str(tmp_path / "back")]) == 1
    assert "not a whole copy" in capsys.readouterr().out
    assert not (tmp_path / "back").exists() and (tmp_path / "back.incomplete").is_dir()


def test_the_key_is_typed_or_a_file_and_never_an_argument(age, copy, monkeypatch, capsys):
    monkeypatch.setattr(opener.getpass, "getpass", lambda prompt: f" {age.secret.lower()}\n")
    assert opener.main(["check", str(copy)]) == 0
    monkeypatch.setattr(opener.getpass, "getpass", lambda prompt: age.secret[:-1])
    assert opener.main(["check", str(copy)]) == 2
    assert opener.main(["check", "--key", age.secret, str(copy)]) == 2
    assert opener.main(["check", "--key", "/no/such/file", str(copy)]) == 2
    said = "".join(capsys.readouterr())
    assert age.secret not in said and age.secret[:-1] not in said


@pytest.mark.parametrize("name", ["../evil", "tree/../../evil", "/evil", "tree//evil"])
def test_a_name_that_would_leave_the_folder_is_refused(name):
    with pytest.raises(opener.Wrong, match="leave the folder"):
        opener.target("/x", name)


def test_owners_are_set_only_by_root_and_modes_come_back(age, tmp_path, monkeypatch, capsys):
    """The folders on the way to a named file too: an application that cannot write there cannot open its database."""
    root = source(tmp_path, {"data/deep/app.conf": MARK, "data/deep/other": "x"})
    modes = {"data": 0o750, "data/deep": 0o770, "data/deep/app.conf": 0o640}
    for name, mode in modes.items():
        (root / name).chmod(mode)
    mf, export = manifest(tmp_path, age.recipient, root, take=["data/deep/*.conf"])
    assert run(mf) == 0
    copy, back = export / "settings" / "settings.tar.age", tmp_path / "back"
    args = ["restore", "--owners", "--key", age.path, str(copy), str(back)]
    monkeypatch.setattr(opener.os, "geteuid", lambda: 1000)
    assert opener.main(args) == 2 and "only root" in capsys.readouterr().err
    monkeypatch.setattr(opener.os, "geteuid", lambda: 0)
    seen = {}
    monkeypatch.setattr(
        opener.os,
        "chown",
        lambda path, uid, gid: seen.update({path.split(".incomplete/")[1]: (uid, gid)}),
    )
    assert opener.main(args) == 0
    assert seen == dict.fromkeys(modes, (os.getuid(), os.getgid()))
    assert {n: stat.S_IMODE((back / n).stat().st_mode) for n in modes} == modes
    assert stat.S_IMODE(back.stat().st_mode) == 0o700


# ---------------------------------------------------------------- the watch


def test_the_watch_sees_a_sealed_copy_that_is_old_cut_off_or_too_small(age, copy, tmp_path):
    mf = tmp_path / "manifest.json"
    item = {"name": "app", "dir": str(copy.parent.parent), "job_list": str(mf)}
    cfg = {"guest": "g", "exports": [item]}
    created = watch.created_of(json.loads((copy.parent.parent / "manifest.json").read_text()))

    def said(at=created + 60):
        return watch.metrics(cfg, {}, at)

    assert 'hnx_export_present{guest="g",export="app"} 1' in said()
    assert "hnx_export_created_timestamp_seconds" in said(
        created + 10**6
    )  # its age is the check's to judge
    doc = json.loads(mf.read_text())
    doc["jobs"][0]["min_bytes"] = copy.stat().st_size + 1
    mf.write_text(json.dumps(doc))
    assert 'hnx_export_present{guest="g",export="app"} 0' in said()
    doc["jobs"][0]["min_bytes"] = 1
    mf.write_text(json.dumps(doc))
    copy.write_bytes(copy.read_bytes()[:-1])
    assert 'hnx_export_present{guest="g",export="app"} 0' in said()


def test_a_copy_that_stands_for_a_failed_run_is_still_held_to_its_length(age, tmp_path):
    source(tmp_path, {"one/a": MARK, "two/b": MARK})
    mf, export = manifest(tmp_path, age.recipient, tmp_path / "srv/app/state/one")
    doc = json.loads(Path(mf).read_text())
    doc["jobs"].append(
        {**doc["jobs"][0], "service": "other", "path": str(tmp_path / "srv/app/state/two")}
    )
    Path(mf).write_text(json.dumps(doc))
    assert run(mf) == 0
    shutil.rmtree(tmp_path / "srv/app/state/one")
    assert run(mf) == 1
    kept, copy = (
        json.loads((export / "manifest.json").read_text()),
        export / "settings/settings.tar.age",
    )
    assert (
        kept["jobs"]["settings"]["stale"]
        and kept["jobs"]["settings"]["size"] == copy.stat().st_size
    )
    cfg = {"guest": "g", "exports": [{"name": "app", "dir": str(export), "job_list": mf}]}
    at = watch.created_of(kept) + 60
    assert 'hnx_export_present{guest="g",export="app"} 1' in watch.metrics(cfg, {}, at)
    copy.write_bytes(copy.read_bytes()[:-1])
    assert 'hnx_export_present{guest="g",export="app"} 0' in watch.metrics(cfg, {}, at)


# ---------------------------------------------------------------- the role

SEALED = {
    "name": "app-settings",
    "kind": "sealed",
    "path": "/srv/app/config",
    "take": ["config.xml", "db/app.db"],
    "quiet": True,
    "min_files": 2,
}


CLEAR = {"name": "s", "kind": "tree", "path": "/srv/app/state"}
INSTALLED = {
    "seals": [SEALED],
    "stops": [{**SEALED, "stop_service": True}],
    "clear": [CLEAR],
}
REFUSED = {
    "no key": ([SEALED], ""),
    "a placeholder": ([SEALED], "PUT-THE-PUBLIC-KEY-HERE"),
    "the private half": ([SEALED], "AGE-SECRET-KEY-1" + "Q" * 58),
    "a clear job beside it": ([SEALED, CLEAR], NOBODY),
    "a misspelt word": ([{**SEALED, "excludes": ["x"]}], NOBODY),
    "a path outside": ([{**SEALED, "take": ["../other"]}], NOBODY),
    "nothing to take": ([{k: v for k, v in SEALED.items() if k != "take"}], NOBODY),
}


@pytest.fixture(scope="module")
def role(tmp_path_factory):
    """One playbook run for all the cases above: an application of its own for each."""
    root = tmp_path_factory.mktemp("role")
    cases = {**{n: (files, NOBODY) for n, files in INSTALLED.items()}, **REFUSED}
    given = role_vars(root, spec={"services": {}})
    done = run_cases(
        root,
        "compose_app",
        "export_timer",
        given,
        [
            {
                "compose_app_name": name.replace(" ", "-"),
                "compose_app_export_manifest": str(root / f"{name.replace(' ', '-')}.json"),
                "compose_app_export_files": files,
                "compose_app_export_recipient": recipient,
                "compose_app_export_age_package": "",  # nothing is installed by a test
            }
            for name, (files, recipient) in cases.items()
        ],
    )
    return SimpleNamespace(
        done=dict(zip(cases, done, strict=True)),
        manifest=lambda name: root / f"{name}.json",
        unit=lambda name: (root / "units" / f"hnx-export-{name}.service").read_text(),
        units={p.name for p in (root / "units").iterdir()},
        manifests={p.stem for p in root.glob("*.json")},
        calls=calls(root),
    )


def test_the_role_hands_a_sealed_job_and_the_key_to_the_script(role):
    assert role.done["seals"] == (False, "")
    doc = json.loads(role.manifest("seals").read_text())
    assert doc["encrypt_to"] == NOBODY and "compose_file" not in doc
    job = {k: v for k, v in SEALED.items() if k not in ("name", "kind")}
    assert doc["jobs"] == [{"service": "app-settings", "engine": "sealed", **job}]
    assert runner.load_manifest(str(role.manifest("seals"))) == doc
    unit = role.unit("seals")
    assert "\nMemorySwapMax=0\n" in unit and "\nLimitCORE=0\n" in unit
    assert "--start-again" not in unit  # it stops nothing
    assert "systemctl enable --now hnx-export-seals.timer" in role.calls


def test_the_role_names_the_compose_file_of_a_project_to_stop(role):
    assert role.done["stops"] == (False, "")
    path = role.manifest("stops")
    assert runner.load_manifest(str(path))["compose_file"].endswith("/docker-compose.yml")
    assert role.unit("stops").endswith(
        f"\nExecStopPost=/usr/local/libexec/homelabnext/hnx-export-run --manifest {path} --start-again\n"
    )


def test_a_clear_export_gets_no_key_and_no_new_limits(role):
    assert role.done["clear"] == (False, "")
    assert "encrypt_to" not in json.loads(role.manifest("clear").read_text())
    assert "MemorySwapMax" not in role.unit("clear")


@pytest.mark.parametrize("name", REFUSED)
def test_the_role_installs_nothing_it_would_have_to_do_in_clear(role, name):
    failed, said = role.done[name]
    files, recipient = REFUSED[name]
    # the key and the company of a sealed job are one check; its own words are looked at job by job, in a loop
    about_the_key = recipient != NOBODY or CLEAR in files
    why = "needs compose_app_export_recipient" if about_the_key else "One or more items failed"
    assert failed and why in said
    assert recipient in ("", NOBODY) or recipient not in said
    own = name.replace(" ", "-")
    assert own not in role.manifests
    assert not {f"hnx-export-{own}.service", f"hnx-export-{own}.timer"} & role.units
