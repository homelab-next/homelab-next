# SPDX-License-Identifier: Apache-2.0
"""The media role's check for new files (files/hnx_media_new_files.py), against an invented server
database and library definitions: which video files count, what the database has to list, the
metrics, and that "could not measure" never reads as a pass. The clock is moved instead of the
files: a file's inode change time cannot be set."""

from __future__ import annotations

import json
import os
import runpy
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules/media/roles/media/files/hnx_media_new_files.py"
DATABASE = runpy.run_path(str(SCRIPT))["DATABASE"]  # the server's, where the script looks


def file(path: Path, data: str = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)
    return path


def database(config: Path, paths=(), table="BaseItems") -> Path:
    db = config.joinpath(*DATABASE)
    db.parent.mkdir(parents=True, exist_ok=True)
    db.unlink(missing_ok=True)
    con = sqlite3.connect(db)
    con.execute(f"create table {table} (Path text, MediaType text)")
    con.executemany(f"insert into {table} values (?, 'Video')", [(str(p),) for p in paths])
    con.commit()
    con.close()
    return db


def libraries(config: Path, *folders) -> None:
    """One library definition per (kind, folder)."""
    shutil.rmtree(config / "root", ignore_errors=True)
    (config / "root" / "default").mkdir(parents=True)
    for n, (kind, folder) in enumerate(folders):
        d = config / "root" / "default" / f"lib{n}"
        d.mkdir()
        if kind != "mixed":
            (d / f"{kind}.collection").write_text("")
        (d / "options.xml").write_text(
            f"<LibraryOptions><PathInfos><MediaPathInfo><Path>{folder}</Path>"
            "</MediaPathInfo></PathInfos></LibraryOptions>"
        )


@pytest.fixture
def lib(tmp_path):
    root = tmp_path / "library"
    root.mkdir()
    return root


def run(lib, listed=(), hours_later=2.0, folders=None, args=(), db=True):
    config = lib.parent / "config"
    if db:
        database(config, listed)
    libraries(config, *(folders if folders is not None else [("movies", lib)]))
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--library", str(lib), "--config-dir", str(config),
         "--hours", "1", "--now", str(time.time() + hours_later * 3600), *args],  # hermetic: allow a file's ctime is always the real clock
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )  # fmt: skip


def counts(lib, *a, **kw) -> dict:
    r = run(lib, *a, **kw)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_a_listed_file_passes_and_an_unlisted_one_is_counted_without_its_name(lib):
    a = file(lib / "Example Film" / "Example Film.mkv")
    b = file(lib / "Invented Story" / "Invented Story.mp4")
    assert counts(lib, listed=[a, b]) == {"checked": 2, "missing": 0, "oldest_hours": 0}
    r = run(lib, listed=[a])
    assert json.loads(r.stdout) == {"checked": 2, "missing": 1, "oldest_hours": 2}
    assert "Invented" not in r.stdout + r.stderr


def test_a_file_counts_once_it_has_been_there_long_enough_and_for_good(lib):
    file(lib / "Example Film.mkv")
    assert counts(lib, hours_later=10 / 60)["checked"] == 0
    assert counts(lib, hours_later=240) == {"checked": 1, "missing": 1, "oldest_hours": 240}


def test_a_folder_moved_in_counts_from_its_arrival_not_from_its_files(lib):
    """Moving a folder changes its ctime, not that of the files in it."""
    outside = lib.parent / "outside" / "Invented Film"
    file(outside / "extra-folder" / "Invented Film.mkv")
    time.sleep(1.2)
    outside.rename(lib / "Invented Film")
    moved = (lib / "Invented Film").lstat().st_ctime
    file_ctime = (lib / "Invented Film" / "extra-folder" / "Invented Film.mkv").lstat().st_ctime
    assert moved - file_ctime >= 1
    just_before = (
        file_ctime
        + 3600
        + 0.5
        - time.time()  # hermetic: allow a file's ctime is always the real clock
    ) / 3600  # an hour after the file, not the move
    assert counts(lib, hours_later=just_before)["checked"] == 0
    assert counts(lib, hours_later=1.01)["missing"] == 1


def test_an_old_modification_time_does_not_hide_a_new_arrival(lib):
    f = file(lib / "Example Film.mkv")
    os.utime(f, (0, 0))
    assert counts(lib)["missing"] == 1


@pytest.mark.parametrize(
    "name",
    [
        "Film/sample.mkv",
        "Film/sample1.mkv",  # 12.2 on: numbered sample and trailer files are extras too
        "Film/Trailer2.mkv",
        "Film/Film-sample.mkv",
        "Film/Film.sample.mkv",
        "Film/Sample/clip.mkv",
        "Film/trailer.mp4",
        "Film/Film-trailer2.mp4",
        "Film/trailers/one.mp4",
        "Film/Extras/one.mkv",
        "Film/Behind The Scenes/one.mkv",
        "Film/Film-behindthescenes.mkv",
        ".hidden.mkv",
        ".hidden/Film.mkv",
        "Film/._Film.mkv",
        "Film/BDMV/STREAM/00001.m2ts",
        "Film/VIDEO_TS/VTS_01_1.vob",
        "downloads/incomplete/Film.mkv",
        "downloads/_UNPACK_Film/Film.mkv",
        "Film/Film.mkv.part",
        "Film/poster.jpg",
        "@eaDir/Film.mkv",
    ],
)
def test_what_the_server_does_not_list_by_design_does_not_count(lib, name):
    file(lib / name)
    assert counts(lib)["checked"] == 0


@pytest.mark.parametrize("second", ["Invented Saga - Part 2.mkv", "Invented Saga cd2.avi"])
def test_a_later_part_is_left_out_only_beside_its_first_part_and_never_in_shows(lib, second):
    file(lib / "Saga" / second)
    assert counts(lib)["missing"] == 1  # alone, it is its own video
    first = file(lib / "Saga" / second.replace("2.", "1."))
    assert counts(lib, listed=[first]) == {"checked": 1, "missing": 0, "oldest_hours": 0}
    got = counts(lib, listed=[first], folders=[("tvshows", lib)])
    assert got == {"checked": 2, "missing": 1, "oldest_hours": 2}


def test_an_empty_ignore_file_leaves_its_folder_out_and_one_with_patterns_is_not_read(lib):
    file(lib / "Box" / ".ignore", "\n")
    file(lib / "Box" / "deeper" / "Film.mkv")
    assert counts(lib)["checked"] == 0
    file(lib / "Box" / ".ignore", "*.nfo\n")
    assert counts(lib)["missing"] == 1


@pytest.mark.parametrize("where", ["at", "above"])
def test_an_ignore_file_at_or_above_a_library_folder_is_not_a_pass(lib, where):
    file(lib / "Box" / "deeper" / "Film.mkv")
    file((lib / "Box" / "deeper" if where == "at" else lib / "Box") / ".ignore", "")
    r = run(lib, folders=[("movies", lib / "Box" / "deeper")])
    assert r.returncode == 2 and ".ignore" in r.stderr, r.stderr


def test_a_listed_path_that_is_not_utf8_is_not_printed(lib):
    file(lib / "Film.mkv")
    config = lib.parent / "config"
    with sqlite3.connect(database(config, [lib / "Film.mkv"])) as con:
        raw = b"/library/Invented \xff Title.mkv"
        con.execute("insert into BaseItems values (cast(? as text), 'Video')", (raw,))
    r = run(lib, db=False)
    assert r.returncode == 0 and json.loads(r.stdout)["missing"] == 0, r.stderr
    assert "Invented" not in r.stdout + r.stderr


def test_links_and_empty_files_do_not_count(lib):
    file(lib / "a" / "empty.mkv", "")
    target = file(lib / "a" / "data.bin")
    (lib / "a" / "link.mkv").symlink_to(target)
    assert counts(lib)["checked"] == 0


def test_only_the_folders_of_video_libraries_count(lib):
    film = file(lib / "movies" / "Film.mkv")
    file(lib / "music" / "clip.mp4")
    file(lib / "downloads" / "completed" / "Film.mkv")
    file(lib / "shows" / "loose.mkv")  # not in a series folder
    episode = file(lib / "shows" / "Invented Show" / "Invented Show S01E01.mkv")
    home = file(lib / "home" / "clip.mp4")
    folders = [
        ("movies", lib / "movies"),
        ("music", lib / "music"),
        ("tvshows", lib / "shows"),
        ("mixed", lib / "home"),
        ("movies", "%AppDataPath%/collections"),
    ]
    got = counts(lib, listed=[film, episode, home], folders=folders)
    assert got == {"checked": 3, "missing": 0, "oldest_hours": 0}


def test_the_metrics_file_holds_counts_and_ages_only(lib):
    file(lib / "Invented Story.mkv")
    out = lib.parent / "media_new_files.prom"
    before = int(time.time())  # hermetic: allow a file's ctime is always the real clock
    r = run(lib, args=["--out", str(out)])
    assert r.returncode == 0, r.stderr
    values = dict(line.split() for line in out.read_text().splitlines() if line[0] != "#")
    stamp = int(values.pop("hnx_media_new_files_timestamp_seconds"))
    assert before <= stamp <= time.time()  # hermetic: allow a file's ctime is always the real clock
    assert values == {
        "hnx_media_new_files_checked": "1",
        "hnx_media_new_files_missing": "1",
        "hnx_media_new_files_oldest_hours": "2",
    }
    assert out.stat().st_mode & 0o777 == 0o600
    assert "Invented" not in out.read_text() + r.stdout + r.stderr
    assert not list(out.parent.glob(".hnx-media-new-files-*"))


@pytest.mark.parametrize(
    "broken, words",
    [
        ("no table", "no such table: BaseItems"),
        ("no database", "cannot be read"),
        ("not a database", "cannot be queried"),
    ],
)
def test_a_database_that_cannot_answer_is_not_a_pass_and_writes_nothing(lib, broken, words):
    file(lib / "Invented Story.mkv")
    config = lib.parent / "config"
    out = lib.parent / "media_new_files.prom"
    out.write_text("old")
    db = database(config, table="Other" if broken == "no table" else "BaseItems")
    if broken == "no database":
        db.unlink()
    elif broken == "not a database":
        db.write_text("not a database, only some words " * 100)
    r = run(lib, args=["--out", str(out)], db=False)
    assert r.returncode == 2 and words in r.stderr, r.stderr
    assert "Invented" not in r.stderr
    assert out.read_text() == "old"


def test_a_missing_or_unreadable_folder_is_not_a_pass(lib):
    r = run(lib, folders=[("movies", lib / "gone")])
    assert r.returncode == 2 and "cannot be read" in r.stderr
    if os.getuid() != 0:
        locked = lib / "locked"
        locked.mkdir(mode=0)
        try:
            r = run(lib)
        finally:
            locked.chmod(0o700)
        assert r.returncode == 2 and "cannot be read" in r.stderr and "locked" not in r.stderr


@pytest.mark.parametrize("folders", [[], [("music", "{lib}")], [("movies", "/elsewhere")]])
def test_no_video_library_under_the_path_is_not_a_pass(lib, folders):
    r = run(lib, folders=[(k, p.format(lib=lib)) for k, p in folders])
    assert r.returncode == 2 and "no video library" in r.stderr
