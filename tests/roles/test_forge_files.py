# SPDX-License-Identifier: Apache-2.0
"""The forge role's two helper scripts (modules/<id>/roles/<id>/files), run against real archives:
the helper reads a dump's counts and a content fingerprint and refuses a schema it does not know or
an instance with no account; the restore script places a dump into the data directory beside what
is there, takes only what it may, and refuses every path, member and state it must before it writes."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml
from forge_front import ENCRYPTED_ROWS, dump_sql, make_dump

ROOT = Path(__file__).resolve().parents[2]


def _files_dir() -> Path:
    for d in sorted((ROOT / "modules").iterdir()):
        m = d / "module.yml"
        if m.is_file() and "forge" in (
            yaml.safe_load(m.read_text()).get("provides", {}).get("slots") or {}
        ):
            return d / "roles" / d.name / "files"
    raise AssertionError("no module fills the forge slot")


FILES = _files_dir()
P = FILES.parent.name  # the module id, which is the product the restore speaks
sys.dont_write_bytecode = True
sys.path.insert(0, str(FILES))


def _load(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


(HELPER_PATH,) = FILES.glob("hnx_*.py")
(RESTORE_PATH,) = FILES.glob("*_restore.py")
helper = _load(HELPER_PATH)
restore = _load(RESTORE_PATH)


@pytest.fixture
def data(tmp_path):
    d = tmp_path / "srv" / "app" / "data"
    d.mkdir(parents=True)
    return d


def cfg(data, zpath, **kw):
    return {
        "data": str(data),
        "zip": str(zpath),
        "uid": os.getuid(),
        "gid": os.getgid(),
        "stamp": "20261116T120000Z",
        **kw,
    }


# ----------------------------------------------------------------------------- the helper


def test_counts_and_fingerprint_come_from_the_dump_and_move_with_the_content(tmp_path):
    a = make_dump(tmp_path / "a.zip")
    b = make_dump(tmp_path / "b.zip", admin_hash="changed")
    fa, fb = helper.dbcounts({"zip": str(a)}), helper.dbcounts({"zip": str(b)})
    assert fa["counts"] == {
        "users": 2,
        "orgs": 1,
        "repos": 2,
        "issues": 0,
        "public_keys": 0,
        "access_tokens": 0,
        "packages": 0,
    }
    assert fa["counts"] == fb["counts"]  # a changed password hash moves no count ...
    assert (
        fa["fingerprint"]["user"] != fb["fingerprint"]["user"]
    )  # ... and does move the fingerprint
    assert fa["fingerprint"]["repository"] == fb["fingerprint"]["repository"]


def test_the_database_file_gives_the_same_facts_as_the_dump_it_was_built_from(tmp_path):
    z = make_dump(tmp_path / "a.zip")
    db = tmp_path / "x.db"
    sqlite3.connect(db).executescript(dump_sql())
    assert helper.dbcounts({"db": str(db)}) == helper.dbcounts({"zip": str(z)})


@pytest.mark.parametrize("kw, message", [
    ({"users": 0, "orgs": 0}, "no account"),
])  # fmt: skip
def test_an_instance_with_no_account_is_an_error_not_a_zero(tmp_path, kw, message):
    z = make_dump(tmp_path / "a.zip", **kw)
    with pytest.raises(helper.HelperError, match=message):
        helper.dbcounts({"zip": str(z)})


def test_a_schema_it_does_not_know_and_a_dump_without_sql_are_refused(tmp_path):
    db = tmp_path / "other.db"
    sqlite3.connect(db).executescript("CREATE TABLE unrelated (id INTEGER);")
    with pytest.raises(helper.HelperError, match="not an instance database"):
        helper.dbcounts({"db": str(db)})
    z = tmp_path / "nosql.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("repos/a/b.git/HEAD", "x")
    with pytest.raises(helper.HelperError, match=r"no .*sql"):
        helper.dbcounts({"zip": str(z)})


def test_the_command_line_contract_reports_one_line_and_echoes_nothing(tmp_path):
    secret = "s" * 24
    r = subprocess.run([sys.executable, "-I", str(HELPER_PATH), "signin"], input=json.dumps({"admin_password": secret}),
                       capture_output=True, text=True)  # fmt: skip
    assert r.returncode == 1 and secret not in r.stderr and len(r.stderr.strip().splitlines()) == 1
    r = subprocess.run(
        [sys.executable, "-I", str(HELPER_PATH), "nope"], input="{}", capture_output=True, text=True
    )
    assert r.returncode == 2


# ----------------------------------------------------------------------------- the restore script


def test_it_places_the_instance_and_takes_only_what_it_may(tmp_path, data):
    z = make_dump(tmp_path / "d.zip")
    out = restore.restore(cfg(data, z))
    assert sorted(out["restored"]) == ["avatars", "git/repositories", f"{P}.db", "jwt"]
    assert (
        (data / "git" / "repositories" / "labs" / "alpha.git" / "HEAD")
        .read_text()
        .startswith("ref:")
    )
    assert (data / "avatars" / "a.png").is_file() and (data / "jwt" / "private.pem").is_file()
    for never in ("ssh", "log", "app.ini", ".restore-stage"):
        assert not (data / never).exists(), never
    assert out["counts"]["repos"] == 2 and out["aside"] == [] and out["leftover"] == []
    assert helper.dbcounts({"db": str(data / f"{P}.db")})["counts"] == out["counts"]
    for p in (data / "git", data / f"{P}.db", data / "git" / "repositories" / "labs"):
        assert p.stat().st_uid == os.getuid()


def test_what_is_there_is_renamed_aside_never_deleted_and_a_second_restore_keeps_both(
    tmp_path, data
):
    z = make_dump(tmp_path / "d.zip")
    restore.restore(cfg(data, z))
    (data / "git" / "repositories" / "labs" / "alpha.git" / "marker").write_text("first")
    (data / f"{P}.db-wal").write_text("w")
    out = restore.restore(cfg(data, z, stamp="20261116T130000Z"))
    aside = sorted(Path(p).name for p in out["aside"])
    assert aside == [f"{P}.db-wal.before-restore.20261116T130000Z", f"{P}.db.before-restore.20261116T130000Z",
                     "repositories.before-restore.20261116T130000Z"] or "repositories.before-restore.20261116T130000Z" in aside  # fmt: skip
    old = (
        data
        / "git"
        / "repositories.before-restore.20261116T130000Z"
        / "labs"
        / "alpha.git"
        / "marker"
    )
    assert old.read_text() == "first"
    assert not (data / "git" / "repositories" / "labs" / "alpha.git" / "marker").exists()


def test_a_stamp_already_used_stops_the_run_and_undoes_what_it_did(tmp_path, data):
    z = make_dump(tmp_path / "d.zip")
    restore.restore(cfg(data, z))
    (data / f"{P}.db.before-restore.20261116T130000Z").write_text("taken")
    (data / "git" / "repositories" / "marker").write_text("live")
    with pytest.raises(restore.RestoreError, match="already exists"):
        restore.restore(cfg(data, z, stamp="20261116T130000Z"))
    assert (data / "git" / "repositories" / "marker").read_text() == "live"  # untouched
    assert (data / f"{P}.db").is_file() and not (data / ".restore-stage").exists()


@pytest.mark.parametrize(
    "name", ["../escape", "repos/../../escape", "/abs/path", "repos/a\\b", "data/avatars/../../x"]
)
def test_a_member_that_could_leave_the_directory_is_refused_before_anything_is_written(
    tmp_path, data, name
):
    z = make_dump(tmp_path / "d.zip", extra=[(name, "x")])
    with pytest.raises(restore.RestoreError, match="refusing the member"):
        restore.restore(cfg(data, z))
    assert not (data / f"{P}.db").exists() and not (data / ".restore-stage").exists()
    assert not (tmp_path / "escape").exists()


def test_a_symbolic_link_member_is_refused(tmp_path, data):
    z = make_dump(tmp_path / "d.zip")
    with zipfile.ZipFile(z, "a") as f:
        info = zipfile.ZipInfo("repos/labs/alpha.git/link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        f.writestr(info, "/etc/passwd")
    with pytest.raises(restore.RestoreError, match="symbolic link"):
        restore.restore(cfg(data, z))
    assert not (data / f"{P}.db").exists() and not (data / ".restore-stage").exists()


def test_a_dump_with_no_repository_is_refused_unless_it_is_allowed(tmp_path, data):
    z = make_dump(tmp_path / "d.zip", repos=())
    with pytest.raises(restore.RestoreError, match="vacuous"):
        restore.restore(cfg(data, z))
    assert not (data / f"{P}.db").exists() and not (data / ".restore-stage").exists()
    out = restore.restore(cfg(data, z, allow_empty=True))
    assert out["counts"]["repos"] == 0


def test_an_unknown_schema_is_refused_and_the_stage_is_cleaned(tmp_path, data):
    z = tmp_path / "d.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr(f"{P}-db.sql", "CREATE TABLE unrelated (id INTEGER);")
        f.writestr("repos/a/b.git/HEAD", "x")
    with pytest.raises(helper.HelperError, match="not an instance database"):
        restore.restore(cfg(data, z))
    assert not (data / ".restore-stage").exists() and not (data / f"{P}.db").exists()


def test_a_leftover_stage_is_never_touched(tmp_path, data):
    (data / ".restore-stage").mkdir()
    (data / ".restore-stage" / "keep").write_text("evidence")
    with pytest.raises(restore.RestoreError, match="left by an earlier restore"):
        restore.restore(cfg(data, make_dump(tmp_path / "d.zip")))
    assert (data / ".restore-stage" / "keep").read_text() == "evidence"


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/srv",
        "/srv/app",
        "relative/dir",
        "/srv/../etc/x/y",
        "/srv/app//data",
        "/srv/app/data/",
    ],
)
def test_a_data_path_that_is_shallow_or_not_canonical_is_refused(tmp_path, path):
    with pytest.raises(restore.RestoreError):
        restore.restore(cfg(path, make_dump(tmp_path / "d.zip")))


def test_a_data_path_through_a_symbolic_link_is_refused(tmp_path, data):
    link = tmp_path / "srv" / "app" / "alias"
    link.symlink_to(data)
    with pytest.raises(restore.RestoreError, match="not a real directory"):
        restore.restore(cfg(link, make_dump(tmp_path / "d.zip")))


def test_a_live_path_that_is_a_symbolic_link_is_refused(tmp_path, data):
    (data / "avatars").symlink_to(tmp_path)
    with pytest.raises(restore.RestoreError, match="symbolic link"):
        restore.restore(cfg(data, make_dump(tmp_path / "d.zip")))
    assert not (data / ".restore-stage").exists()


def test_the_archive_must_be_a_regular_file(tmp_path, data):
    z = make_dump(tmp_path / "d.zip")
    link = tmp_path / "l.zip"
    link.symlink_to(z)
    with pytest.raises(restore.RestoreError, match="not a regular file"):
        restore.restore(cfg(data, link))
    with pytest.raises(restore.RestoreError, match="not a regular file"):
        restore.restore(cfg(data, tmp_path / "missing.zip"))


# ----------------------------------------------------------------------------- SQL from an export


def _dump_with(tmp_path, statement: str) -> Path:
    z = tmp_path / "hostile.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr(f"{P}-db.sql", statement + "\n" + dump_sql())
        f.writestr("repos/labs/alpha.git/HEAD", "ref: refs/heads/main\n")
    return z


HOSTILE = [
    "ATTACH DATABASE '{p}' AS x; CREATE TABLE x.t (a);",
    "VACUUM INTO '{p}';",
]


@pytest.mark.parametrize("statement", HOSTILE)
def test_an_export_that_attaches_a_database_is_refused_by_the_helper_and_creates_no_file(
    tmp_path, statement
):
    target = tmp_path / "written-by-the-sql"
    z = _dump_with(tmp_path, statement.format(p=target))
    with pytest.raises(helper.HelperError, match="SQL was refused"):
        helper.dbcounts({"zip": str(z)})
    assert not target.exists()


@pytest.mark.parametrize("statement", HOSTILE)
def test_the_restore_refuses_it_too_as_root_would_run_it_and_creates_no_file(
    tmp_path, data, statement
):
    target = tmp_path / "written-by-the-sql"
    z = _dump_with(tmp_path, statement.format(p=target))
    with pytest.raises(helper.HelperError, match="SQL was refused"):
        restore.restore(cfg(data, z))
    assert not target.exists()
    assert not (data / ".restore-stage").exists() and not (data / f"{P}.db").exists()


def test_the_attached_database_limit_is_zero_where_the_library_has_it(tmp_path):
    conn = helper.sql_connection(":memory:")
    if hasattr(conn, "setlimit"):
        assert conn.getlimit(sqlite3.SQLITE_LIMIT_ATTACHED) == 0
    conn.close()


# ----------------------------------------------------------------------------- secrets in an export


def test_the_configuration_is_left_out_of_the_archive_and_nothing_else(tmp_path):
    z = make_dump(
        tmp_path / "a.zip", extra=(("custom/conf/app.ini", "[security]\nSECRET_KEY=x\n"),)
    )
    out = tmp_path / "b.zip"
    got = helper.strip_config(str(z), str(out))
    assert sorted(got["left_out"]) == ["app.ini", "custom/conf/app.ini"]
    with zipfile.ZipFile(z) as a, zipfile.ZipFile(out) as b:
        assert [n for n in a.namelist() if not n.endswith("app.ini")] == b.namelist()
        assert b.testzip() is None
        assert all(b.read(n) == a.read(n) for n in b.namelist())
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    # it never overwrites, and a failed copy leaves nothing behind
    with pytest.raises(FileExistsError):
        helper.strip_config(str(z), str(out))
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    with pytest.raises(zipfile.BadZipFile):
        helper.strip_config(str(bad), str(tmp_path / "c.zip"))
    assert not (tmp_path / "c.zip").exists()


def test_the_restore_takes_no_configuration_from_an_archive_that_has_one(tmp_path, data):
    z = make_dump(tmp_path / "a.zip")  # its top-level app.ini is not a member the restore takes
    restore.restore(cfg(data, z))
    assert not (data / "app.ini").exists()


VALUES = {"secret_key": "k" * 40, "internal_token": "i" * 60, "jwt_secret": "j" * 43}


def test_a_fingerprint_is_the_same_for_the_same_secret_and_reveals_no_value():
    a, b = helper.secret_fingerprints(VALUES), helper.secret_fingerprints(dict(VALUES))
    assert a == b and len(set(a.values())) == 3
    assert not any(v in str(a) for v in VALUES.values())
    assert (
        helper.secret_fingerprints({**VALUES, "secret_key": "x" * 40})["secret_key"]
        != a["secret_key"]
    )


@pytest.mark.parametrize("name", sorted(VALUES))
def test_a_secret_that_is_not_the_exports_is_refused_by_name_and_without_either_value(name):
    want = helper.secret_fingerprints(VALUES)
    assert helper.secretfp({"values": VALUES, "expect": want})["fingerprints"] == want
    other = {**VALUES, name: "z" * 44}
    with pytest.raises(helper.HelperError) as e:
        helper.secretfp({"values": other, "expect": want})
    assert (
        name in str(e.value) and VALUES[name] not in str(e.value) and "z" * 44 not in str(e.value)
    )


@pytest.mark.parametrize("want", [None, {}, {"secret_key": "a"}, "text"])
def test_an_export_that_records_no_fingerprints_cannot_be_restored(want):
    with pytest.raises(helper.HelperError, match="no fingerprint"):
        helper.secretfp({"values": VALUES, "expect": want})


def test_a_missing_secret_is_an_error():
    with pytest.raises(helper.HelperError, match="internal_token"):
        helper.secret_fingerprints({**VALUES, "internal_token": ""})


# ----------------------------------------------------------------------------- a SECRET_KEY never set
FRESH = {**VALUES, "secret_key": "f" * 43}


def _db(**kw) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.executescript(dump_sql(**kw))
    return conn


def test_the_tables_read_are_the_ones_the_fixture_can_fill():
    assert sorted(ENCRYPTED_ROWS) == sorted(helper.APP_KEY_USES)


def test_rows_the_key_does_not_encrypt_are_not_counted_and_each_one_it_does_is():
    assert helper.app_key_uses(_db()) == dict.fromkeys(helper.APP_KEY_USES, 0)
    for table in helper.APP_KEY_USES:
        uses = helper.app_key_uses(_db(encrypted=[table]))
        assert uses[table] == 1 and sum(uses.values()) == 1, table


def test_a_column_that_is_not_json_counts_as_holding_a_secret():
    conn = _db()
    conn.execute("INSERT INTO login_source VALUES (2, 2, 'odd', 'not json')")
    assert helper.app_key_uses(conn)["login_source"] == 1


@pytest.mark.parametrize("drop", ["DROP TABLE task", "ALTER TABLE webhook DROP COLUMN header_authorization_encrypted"])  # fmt: skip
def test_an_unknown_schema_is_an_error_not_a_zero(drop):
    conn = _db()
    conn.execute(drop)
    with pytest.raises(helper.HelperError, match=r"cannot prove|lacks columns"):
        helper.app_key_uses(conn)


def _builtin_manifest(**proof) -> dict:
    return {
        "secret_key_source": helper.KEY_BUILTIN,
        "app_key_fingerprints": helper.secret_fingerprints(VALUES, helper.OTHER_SECRET_NAMES),
        "secret_key_unused_proof": helper.unused_key_proof(dict.fromkeys(helper.APP_KEY_USES, 0))
        | proof,
    }


def test_a_fresh_key_is_accepted_only_for_a_proved_export_and_the_archive_is_proved_again(tmp_path):
    clean = make_dump(tmp_path / "clean.zip")
    got = helper.check_app_key(
        {"values": FRESH, "origin": "generated", "manifest": _builtin_manifest(), "zip": str(clean)}
    )
    assert got == {"secret_key": "fresh"}
    # the manifest says zero, the archive holds a row: the archive wins
    dirty = make_dump(tmp_path / "dirty.zip", encrypted=["two_factor"])
    with pytest.raises(helper.HelperError, match="two_factor: 1 rows"):
        helper.check_app_key(
            {
                "values": FRESH,
                "origin": "generated",
                "manifest": _builtin_manifest(),
                "zip": str(dirty),
            }
        )


@pytest.mark.parametrize("manifest, origin, values, message", [
    (_builtin_manifest(), "source", FRESH, "cannot be carried"),
    ({"app_key_fingerprints": helper.secret_fingerprints(VALUES)}, "generated", FRESH, "has its own SECRET_KEY"),
    ({**_builtin_manifest(), "secret_key_unused_proof": None}, "generated", FRESH, "no proof"),
    (_builtin_manifest(rules="1.0.0"), "generated", FRESH, "no proof"),
    (_builtin_manifest(encrypted_rows=dict.fromkeys(helper.APP_KEY_USES, 0) | {"secret": 1}), "generated", FRESH, "records rows"),
    (_builtin_manifest(), "generated", {**FRESH, "secret_key": helper.BUILTIN_APP_KEY}, "built-in default"),
    (_builtin_manifest(), "generated", {**FRESH, "jwt_secret": "z" * 43}, "jwt_secret is not the source's"),
    (_builtin_manifest(), "other", FRESH, "origin must be one of"),
    ({**_builtin_manifest(), "secret_key_source": "guessed"}, "generated", FRESH, "unknown SECRET_KEY source"),
])  # fmt: skip
def test_every_way_a_key_does_not_fit_the_export_is_refused(
    tmp_path, manifest, origin, values, message
):
    clean = make_dump(tmp_path / "clean.zip")  # the archive is clean: only the named fault is left
    with pytest.raises(helper.HelperError, match=message):
        helper.check_app_key(
            {"values": values, "origin": origin, "manifest": manifest, "zip": str(clean)}
        )


@pytest.mark.parametrize("zpath", [None, ""])
def test_a_fresh_key_without_the_archive_to_prove_again_is_refused(zpath):
    cfg = {"values": FRESH, "origin": "generated", "manifest": _builtin_manifest()}
    if zpath is not None:
        cfg["zip"] = zpath
    with pytest.raises(helper.HelperError, match="needs the export's archive"):
        helper.check_app_key(cfg)


@pytest.mark.static
def test_the_encrypted_table_list_is_the_one_audited_for_the_pinned_release():
    """APP_KEY_USES was read from the pinned release's source: bumping the image fails here until
    the list is audited again against the new release and APP_KEY_USES_RULES follows it."""
    defaults = yaml.safe_load((FILES.parent / "defaults" / "main.yml").read_text())
    tag = defaults[f"{P}_image"].split("@")[0].rsplit(":", 1)[1]
    manifest = yaml.safe_load((FILES.parents[2] / "module.yml").read_text())
    assert tag.removesuffix("-rootless") == helper.APP_KEY_USES_RULES
    assert str(manifest["product"]["version"]) == helper.APP_KEY_USES_RULES


def test_a_source_with_its_own_key_is_copied_as_before():
    manifest = {
        "app_key_fingerprints": helper.secret_fingerprints(VALUES)
    }  # an older export says nothing
    assert helper.check_app_key({"values": VALUES, "origin": "source", "manifest": manifest}) == {
        "secret_key": "copied"
    }
    with pytest.raises(helper.HelperError, match="secret_key is not the source's"):
        helper.check_app_key({"values": FRESH, "origin": "source", "manifest": manifest})


# The product's dumper (xorm, sqlite to sqlite) writes a string holding a control character as a
# unistr() literal, which only SQLite 3.50 and later know; Debian 13's Python links 3.46.
UNISTR = r"unistr('line\000aend \u00e9\+01F600 \U0001F600 back\\slash')"
UNISTR_VALUE = "line\nend \u00e9\U0001f600 \U0001f600 back\\slash"


def test_an_exports_unistr_literal_reads_as_the_string_it_spells():
    conn = helper.sql_connection(":memory:")
    assert conn.execute(f"SELECT {UNISTR}").fetchone()[0] == UNISTR_VALUE
    assert conn.execute("SELECT unistr(NULL)").fetchone()[0] is None


@pytest.mark.parametrize("bad", [r"\q", r"\00", r"\+11FFFF", "\\"])
def test_a_malformed_unistr_escape_is_refused(bad):
    conn = helper.sql_connection(":memory:")
    with pytest.raises(sqlite3.Error):
        conn.execute("SELECT unistr(?)", (bad,)).fetchone()


def test_a_dump_whose_sql_uses_unistr_is_read(tmp_path):
    extra = f"CREATE TABLE notice (id INTEGER PRIMARY KEY, description TEXT);\nINSERT INTO notice VALUES (1, {UNISTR});\n"
    z = make_dump(tmp_path / "a.zip", sql_extra=extra)
    assert helper.dbcounts({"zip": str(z)}) == helper.dbcounts(
        {"zip": str(make_dump(tmp_path / "b.zip"))}
    )


# --------------------------------------------------- the data directory is the container user's

STAMP = "20261116T120000Z"
SIDE = ("-wal", "-shm", "-journal")
WRITTEN = [
    ".restore-stage",
    f"{P}.db",
    *(f"{P}.db{s}" for s in SIDE),
    *(f"{P}.db{s}.before-restore.{STAMP}" for s in ("", *SIDE)),
    "git",
    "git/repositories",
    f"git/repositories.before-restore.{STAMP}",
    *restore.DATA_DIRS,
    *(f"{d}.before-restore.{STAMP}" for d in restore.DATA_DIRS),
]


def _tree(root: Path) -> dict:
    """Every name below ``root``: kind, mode, owner and content."""
    out = {}
    for cur, dirs, files in os.walk(root):
        for name in (*dirs, *files):
            p = Path(cur, name)
            st = p.lstat()
            link = stat.S_ISLNK(st.st_mode)
            content = (
                os.readlink(p) if link else p.read_bytes() if stat.S_ISREG(st.st_mode) else None
            )
            out[p.relative_to(root).as_posix()] = (st.st_mode, st.st_uid, st.st_gid, content)
    return out


def _occupied(data: Path) -> None:
    """A live instance: a database with a sidecar, repositories and a data directory."""
    (data / "git" / "repositories" / "old.git").mkdir(parents=True)
    (data / "git" / "repositories" / "old.git" / "HEAD").write_text("ref: old\n")
    (data / "avatars").mkdir()
    (data / "avatars" / "old.png").write_text("old")
    (data / f"{P}.db").write_text("old database")
    (data / f"{P}.db-wal").write_text("old wal")


@pytest.mark.parametrize("name", WRITTEN)
@pytest.mark.parametrize("to", ["file", "directory"])
def test_a_link_planted_at_a_written_name_is_refused_or_not_followed(tmp_path, data, name, to):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("keep")
    (data / name).parent.mkdir(exist_ok=True)
    (data / name).symlink_to(outside if to == "directory" else outside / "keep")
    before = _tree(outside)
    with contextlib.suppress(restore.RestoreError, OSError):  # refused
        restore.restore(cfg(data, make_dump(tmp_path / "d.zip")))
    assert _tree(outside) == before


def _as_root(monkeypatch, data, *, lock_the_data_root=False):
    """The run sees root; the identity it switches to is recorded.  ``lock_the_data_root``: while
    it is the owner, the folder above ``data`` really cannot be entered, as on a guest."""
    who = {"uid": 0, "gid": 0}

    def seteuid(uid):
        who.update(uid=uid)
        if lock_the_data_root:
            data.parent.chmod(0o000 if uid else 0o755)

    monkeypatch.setattr(os, "geteuid", lambda: who["uid"])
    monkeypatch.setattr(os, "getegid", lambda: who["gid"])
    monkeypatch.setattr(os, "seteuid", seteuid)
    monkeypatch.setattr(os, "setegid", lambda gid: who.update(gid=gid))
    monkeypatch.setattr(os, "setgroups", lambda groups: None)
    return who


def test_run_as_root_every_write_in_the_data_directory_is_made_as_its_owner(
    tmp_path, data, monkeypatch
):
    _occupied(data)
    z = make_dump(tmp_path / "d.zip")
    owner = data.stat()
    who = _as_root(monkeypatch, data)
    work = str(tmp_path / "work")
    os.mkdir(work)
    monkeypatch.setattr("tempfile.tempdir", work)
    seen = []
    real = {n: getattr(os, n) for n in ("open", "mkdir", "rename", "rmdir", "chmod", "lchown")}

    def inside(path) -> bool:
        path = str(path)
        if not path.startswith("/"):
            return Path.cwd().is_relative_to(data)
        return path.startswith(str(data) + os.sep)

    def watch(name, writes):
        def call(path, *args, **kwargs):
            if inside(path) and writes(args):
                seen.append((name, str(path), who["uid"], who["gid"]))
            return real[name](path, *args, **kwargs)

        monkeypatch.setattr(os, name, call)

    for name in ("mkdir", "rename", "rmdir", "chmod", "lchown"):
        watch(name, lambda args: True)
    watch("open", lambda args: bool(args[0] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)))
    restore.restore(cfg(data, z))
    assert {row[0] for row in seen} >= {"open", "mkdir", "rename", "rmdir"}
    wrong = [row for row in seen if row[2:] != (owner.st_uid, owner.st_gid)]
    assert wrong == []
    assert who == {"uid": 0, "gid": 0}


def test_the_owner_needs_no_right_on_the_data_root(tmp_path, data, monkeypatch):
    """The data root is root's alone on a guest: nothing may be named from above ``data``."""
    _occupied(data)
    z = make_dump(tmp_path / "d.zip")
    _as_root(monkeypatch, data, lock_the_data_root=True)
    here = os.getcwd()
    try:
        out = restore.restore(cfg(data, z))
    finally:
        data.parent.chmod(0o755)
    assert os.getcwd() == here
    assert str(data / f"{P}.db.before-restore.{STAMP}") in out["aside"] and out["leftover"] == []
    assert helper.dbcounts({"db": str(data / f"{P}.db")})["counts"] == out["counts"]


def test_run_as_root_a_data_directory_of_another_user_is_refused(tmp_path, data, monkeypatch):
    z = make_dump(tmp_path / "d.zip")
    _as_root(monkeypatch, data)
    with pytest.raises(restore.RestoreError, match="does not belong"):
        restore.restore(cfg(data, z, uid=os.getuid() + 1))
    assert list(data.iterdir()) == []


@pytest.mark.parametrize("after", [False, True], ids=["before-the-rename", "after-the-rename"])
def test_a_swap_that_is_cut_off_at_any_step_is_undone(tmp_path, data, monkeypatch, after):
    _occupied(data)
    z = make_dump(tmp_path / "d.zip")
    before = _tree(data)
    real = os.rename
    for step in range(1, 30):
        calls = []

        def cut(src, dst, step=step, calls=calls):
            calls.append(src)
            if len(calls) == step and not after:
                raise KeyboardInterrupt
            real(src, dst)
            if len(calls) == step:
                raise KeyboardInterrupt

        monkeypatch.setattr(os, "rename", cut)
        try:
            restore.restore(cfg(data, z))
        except KeyboardInterrupt:
            assert _tree(data) == before, f"cut at rename {step}"
        else:
            break
    assert step > 6  # every rename of the swap was a cut point


def test_a_restore_leaves_the_owners_and_modes_it_always_left(tmp_path, data):
    old = os.umask(0o022)
    try:
        restore.restore(cfg(data, make_dump(tmp_path / "d.zip")))
    finally:
        os.umask(old)
    got = {k: (stat.S_IMODE(m), u, g) for k, (m, u, g, _) in _tree(data).items()}
    me = (os.getuid(), os.getgid())
    assert got[f"{P}.db"] == (0o644, *me)
    assert got["avatars/a.png"] == (0o600, *me)
    assert got["git"] == (0o750, *me)
    assert got["git/repositories"] == (0o755, *me)
    assert got["git/repositories/labs/alpha.git"] == (0o750, *me)


def test_an_end_after_the_swap_leaves_the_restored_instance_whole(tmp_path, data, monkeypatch):
    _occupied(data)
    z = make_dump(tmp_path / "d.zip")
    real = os.rmdir
    for step in range(1, 30):
        calls = []

        def cut(path, *a, step=step, calls=calls, **k):
            real(path, *a, **k)
            calls.append(path)
            if len(calls) == step:
                raise KeyboardInterrupt

        monkeypatch.setattr(os, "rmdir", cut)
        stamp = f"2026111{step:02d}T1200"
        try:
            restore.restore(cfg(data, z, stamp=stamp))
        except KeyboardInterrupt:
            assert helper.dbcounts({"db": str(data / f"{P}.db")})["counts"]["repos"] == 2
            assert (data / "git" / "repositories" / "labs" / "alpha.git" / "HEAD").is_file()
            shutil.rmtree(data / restore.STAGE, ignore_errors=True)
        else:
            break
    assert step > 1


#: the script as the role runs it, told to stop right after its first rename
_STOPPED = """
import os, runpy, signal, sys
real, how = os.rename, int(sys.argv[2])
def rename(src, dst):
    real(src, dst)
    os.rename = real
    os.kill(os.getpid(), how)
os.rename = rename
sys.argv = [sys.argv[1]]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGHUP])
def test_a_run_that_is_told_to_stop_during_the_swap_undoes_it(data, tmp_path, how):
    _occupied(data)
    z = make_dump(tmp_path / "d.zip")
    before = _tree(data)
    r = subprocess.run(
        [sys.executable, "-B", "-c", _STOPPED, str(RESTORE_PATH), str(int(how))],
        input=json.dumps(cfg(data, z)),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 128 + how, r.stdout + r.stderr
    assert _tree(data) == before
