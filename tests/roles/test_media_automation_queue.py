# SPDX-License-Identifier: Apache-2.0
"""The stalled-repair helper's queue check, run for real on a scratch library against fake
manager and torrent client answers: which completed, never-imported downloads are removed (and
blocklisted or not), and every case that must be left alone."""

from __future__ import annotations

import importlib.util
import logging
import os
import sys
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "modules/media-automation/roles/media_automation/files/stalled-torrent-repair.py"
)
MIB = 1024 * 1024
NO_FILES = "No files found are eligible for import in "
HASH = "AB" * 20


@pytest.fixture
def sr():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("stalled_repair_queue", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def done(tmp_path):
    root = tmp_path.resolve() / "media"
    completed = root / "downloads" / "qbittorrent" / "completed"
    completed.mkdir(parents=True)
    (root / ".hnx-media-library").write_text("")
    return completed


def make(folder: Path, **files: int) -> Path:
    for name, size in files.items():
        f = folder / name.replace("__", "/")
        f.parent.mkdir(parents=True, exist_ok=True)
        with f.open("wb") as fh:
            fh.truncate(size)
    return folder


def record(path, message, n=1, **over):
    r = {
        "id": n,
        "downloadId": HASH,
        "title": f"release {n}",
        "status": "completed",
        "trackedDownloadState": "importPending",
        "protocol": "torrent",
        "outputPath": str(path),
        "statusMessages": [{"title": "x", "messages": [message]}],
    }
    r.update(over)
    return r


def torrent(path, **over):
    t = {"hash": HASH.lower(), "progress": 1, "state": "stalledUP", "content_path": str(path)}
    t.update(over)
    return t


def entry(name, priority=1, size=5 * MIB):
    return {"name": name, "priority": priority, "size": size}


def judge(sr, done, records, t=None, files=None, problem=""):
    return sr.judge(records, str(done), problem, t, files)


# ------------------------------------------------------------------------ a sample/readme video only


def test_a_folder_holding_only_a_readme_video_is_removed_and_blocklisted(sr, done):
    rel = make(done / "Show S01E01", **{"readme__readme.mkv": MIB})
    r = [record(rel, "Sample")]
    assert judge(sr, done, r)[0] == "blocklist"
    assert judge(sr, done, r, torrent(rel), [entry("readme/readme.mkv")])[0] == "blocklist"


@pytest.mark.parametrize(
    "extra",
    [
        "Show.S01E01.mkv",
        "album__track.flac",
        "Show.S01E01.rar",
        "disc.iso",
        "no_extension",
        "The.Sample.S01E01.mkv",
    ],
)
def test_any_other_file_beside_the_sample_keeps_the_download(sr, done, extra):
    rel = make(done / "Show", **{"sample.mkv": MIB, extra: MIB})
    action, reason = judge(sr, done, [record(rel, "Sample")])
    assert action == "keep" and "other files" in reason


def test_a_large_file_only_named_like_a_sample_is_kept(sr, done):
    rel = make(done / "Film", **{"film-sample.mkv": 400 * MIB})
    assert judge(sr, done, [record(rel, "Sample")])[0] == "keep"


def test_a_skipped_real_video_in_the_torrent_keeps_the_sample_folder(sr, done):
    rel = make(done / "Show", **{"sample.mkv": MIB})
    files = [entry("Show/sample.mkv"), entry("Show/Show.S01E01.mkv", priority=0)]
    action, reason = judge(sr, done, [record(rel, "Sample")], torrent(rel), files)
    assert action == "keep" and "excluded file names" in reason


def test_nothing_but_junk_is_removed_and_blocklisted(sr, done):
    rel = make(done / "Fake", **{"setup.exe": MIB, "info.nfo": 10})
    assert judge(sr, done, [record(rel, NO_FILES + str(rel))])[0] == "blocklist"


@pytest.mark.parametrize(
    "files", [{"sample.mkv": 400 * MIB}, {"Show.The.Free.Sample.mkv": MIB, "a.nfo": 1}]
)
def test_a_video_is_a_fake_only_when_the_manager_calls_it_a_sample(sr, done, files):
    rel = make(done / "Show", **files)
    assert judge(sr, done, [record(rel, NO_FILES)])[0] == "keep"


def test_a_large_readme_video_the_manager_calls_a_sample_is_a_fake(sr, done):
    """Seen live: about a gigabyte, a few minutes long."""
    rel = make(done / "Show", **{"readme__readme.mkv": 1100 * MIB})
    assert judge(sr, done, [record(rel, "Sample")])[0] == "blocklist"


def test_a_path_below_the_torrents_own_folder_is_kept(sr, done):
    album = make(done / "Album", **{"01.flac": MIB})
    action, _ = judge(
        sr, done, [record(album / "CD1", NO_FILES)], torrent(album), [entry("Album/01.flac")]
    )
    assert action == "keep"


@pytest.mark.parametrize(
    "state, progress", [("stoppedUP", 1), ("stoppedDL", 0.4), ("somethingNew", 1)]
)
def test_the_stall_pass_never_deletes_a_stopped_or_finished_torrent(sr, state, progress):
    t = {"hash": "h", "state": state, "progress": progress, "name": "n"}
    prior = {"h": {"progress": progress, "since": 0}}
    assert sr.find_stalled([t], prior, 90000.0, 24)[0] == []


def test_the_stall_pass_still_takes_missing_files_and_a_stalled_download(sr):
    torrents = [
        {"hash": "a", "state": "missingFiles", "progress": 1},
        {"hash": "b", "state": "stalledDL", "progress": 0.2},
    ]
    prior = {"a": {"progress": 1, "since": 0}, "b": {"progress": 0.2, "since": 0}}
    assert len(sr.find_stalled(torrents, prior, 90000.0, 24)[0]) == 2


def test_an_empty_folder_is_kept(sr, done):
    (done / "Empty").mkdir()
    assert judge(sr, done, [record(done / "Empty", NO_FILES)])[0] == "keep"


# ------------------------------------------------------------------------ the folder is not there


def test_a_missing_folder_is_removed_without_a_blocklist_entry(sr, done):
    gone = done / "Album"
    r = [record(gone, NO_FILES + str(gone), protocol="TorrentDownloadProtocol")]
    assert judge(sr, done, r)[0] == "remove"
    assert judge(sr, done, r, torrent(gone), [entry("Album/01.mp3")])[0] == "remove"


def test_files_the_client_was_told_to_skip_are_reported_not_removed(sr, done):
    """Seen live: every track has priority 0 (the excluded-names list held *.mp3), so the folder
    was never made. A new grab would be skipped the same way."""
    gone = done / "Album"
    files = [entry("Album/01.mp3", 0), entry("Album/cover.jpg", 0)]
    action, reason = judge(sr, done, [record(gone, NO_FILES)], torrent(gone, progress=0), files)
    assert action == "keep" and "excluded file names" in reason


def test_a_missing_folder_of_a_release_with_only_an_executable_is_blocklisted(sr, done):
    gone = done / "Fake"
    action, _ = judge(
        sr, done, [record(gone, NO_FILES)], torrent(gone, progress=0), [entry("Fake/Fake.exe", 0)]
    )
    assert action == "blocklist"


@pytest.mark.parametrize(
    "case",
    ["outside", "traversal", "the_root", "not_completed", "not_pending", "usenet", "mixed_records"],
)
def test_a_download_outside_the_rules_is_kept(sr, done, case):
    path = done / "Gone"
    over = {
        "outside": {"outputPath": str(done.parent / "Gone")},
        "traversal": {"outputPath": str(done) + "/../Gone"},
        "the_root": {"outputPath": str(done)},
        "not_completed": {"status": "downloading"},
        "not_pending": {"trackedDownloadState": "importBlocked"},
        "usenet": {"protocol": "usenet"},
    }.get(case, {})
    records = [record(path, NO_FILES, **over)]
    if case == "mixed_records":
        records.append(record(path, NO_FILES, n=2, status="downloading"))
    assert judge(sr, done, records)[0] == "keep"


@pytest.mark.parametrize(
    "over, files",
    [
        ({"progress": 0.5}, [entry("a.mkv")]),
        ({"state": "moving"}, [entry("a.mkv")]),
        ({"content_path": "/elsewhere/Gone"}, [entry("a.mkv")]),
        ({}, None),
        ({}, []),
    ],
)
def test_a_torrent_the_client_is_not_done_with_is_kept(sr, done, over, files):
    gone = done / "Gone"
    assert judge(sr, done, [record(gone, NO_FILES)], torrent(gone, **over), files)[0] == "keep"


def test_a_library_that_is_not_mounted_keeps_everything(sr, done):
    media = done.parents[2]
    assert sr.completed_root_problem(str(media), ".hnx-media-library", str(done)) == ""
    (media / ".hnx-media-library").unlink()
    problem = sr.completed_root_problem(str(media), ".hnx-media-library", str(done))
    assert "not mounted" in problem
    assert judge(sr, done, [record(done / "Gone", NO_FILES)], problem=problem)[0] == "keep"


def test_a_missing_parent_a_link_and_an_unreadable_folder_are_not_proof(sr, done):
    assert judge(sr, done, [record(done / "a" / "b", NO_FILES)])[0] == "keep"
    (done / "link").symlink_to(done.parents[2])
    assert judge(sr, done, [record(done / "link", NO_FILES)])[0] == "keep"
    held = make(done / "Held", **{"setup.exe": 1})
    (held / "inner").symlink_to(done)
    assert judge(sr, done, [record(held, NO_FILES)])[0] == "keep"
    if os.getuid() != 0:
        locked = make(done / "Locked", **{"setup.exe": 1})
        locked.chmod(0)
        try:
            assert judge(sr, done, [record(locked, NO_FILES)])[0] == "keep"
        finally:
            locked.chmod(0o755)


def test_another_message_is_only_reported_with_it(sr, done):
    rel = make(done / "Ep", **{"Ep.mkv": MIB})
    message = "Not a quality revision upgrade for existing episode file(s)"
    assert judge(sr, done, [record(rel, message)]) == ("keep", message)


# ------------------------------------------------------------------------ the pass


class Fake:
    """The managers' and the client's answers, and every DELETE made."""

    def __init__(self, sr, monkeypatch, done, records: dict, page=200):
        self.deleted: list[str] = []
        self.asked: list[str] = []
        for app in ("sonarr", "radarr", "lidarr"):
            monkeypatch.setenv(f"{app.upper()}_URL", f"http://{app}.invalid")
        monkeypatch.setenv("MEDIA_ROOT", str(done.parents[2]))
        monkeypatch.setattr(sr, "_api_key_from_container", lambda app: "k")

        def arr_get(base, key, path):
            self.asked.append(base + path)
            rs = records.get(base.split("//")[1].split(".")[0], [])
            n = int(path.split("page=")[1].split("&")[0])
            return {"totalRecords": len(rs), "records": rs[(n - 1) * page : n * page]}

        def urlopen(req, timeout=0):
            assert req.get_method() == "DELETE"
            self.deleted.append(req.full_url)

        monkeypatch.setattr(sr, "arr_get", arr_get)
        monkeypatch.setattr(sr.urllib.request, "urlopen", urlopen)
        monkeypatch.setattr(sr, "qbit_torrents", lambda cookie: [])


def gone(done, n, **over):
    return record(done / f"Gone{n}", NO_FILES, n=n, downloadId=f"{n:040d}", **over)


def test_every_manager_is_read_and_removals_never_search_again(sr, done, monkeypatch, caplog):
    fake_dir = make(done / "Fake", **{"setup.exe": 1})
    fake = Fake(
        sr,
        monkeypatch,
        done,
        {
            "sonarr": [record(fake_dir, NO_FILES, n=7)],
            "lidarr": [gone(done, 1), gone(done, 2)],
        },
        page=1,
    )
    with caplog.at_level(logging.INFO):
        sr.queue_pass("c", dry_run=False)
    assert fake.deleted == [
        "http://sonarr.invalid/api/v3/queue/7?removeFromClient=true&blocklist=true&skipRedownload=true",
        "http://lidarr.invalid/api/v1/queue/1?removeFromClient=true&blocklist=false&skipRedownload=true",
        "http://lidarr.invalid/api/v1/queue/2?removeFromClient=true&blocklist=false&skipRedownload=true",
    ]
    assert caplog.text.count("QUEUE REMOVED") == 3
    assert "read the queues of sonarr, radarr, lidarr" in caplog.text


def test_a_season_pack_is_one_removal(sr, done, monkeypatch):
    path = done / "Pack"
    rs = [record(path, NO_FILES, n=1), record(path, NO_FILES, n=2)]
    fake = Fake(sr, monkeypatch, done, {"sonarr": rs})
    sr.queue_pass("c", dry_run=False, cap=10)
    assert len(fake.deleted) == 1


def test_the_cap_and_the_dry_run(sr, done, monkeypatch, caplog):
    fake = Fake(sr, monkeypatch, done, {"radarr": [gone(done, n) for n in range(1, 5)]})
    with caplog.at_level(logging.INFO):
        sr.queue_pass("c", dry_run=False, cap=2)
    assert len(fake.deleted) == 2 and caplog.text.count("the limit of 2 removals") == 2
    fake.deleted.clear()
    caplog.clear()
    with caplog.at_level(logging.INFO):
        sr.queue_pass("c", dry_run=True, cap=3)
    assert fake.deleted == [] and caplog.text.count("DRY RUN would remove") == 3


def test_a_client_list_that_cannot_be_read_removes_nothing(sr, done, monkeypatch, caplog):
    fake = Fake(sr, monkeypatch, done, {"radarr": [gone(done, 1)]})

    def down(cookie):
        raise OSError("down")

    monkeypatch.setattr(sr, "qbit_torrents", down)
    sr.queue_pass("c", dry_run=False)
    assert fake.deleted == [] and "was not read" in caplog.text


def test_an_unreadable_manager_is_named_and_the_others_still_run(sr, done, monkeypatch, caplog):
    fake = Fake(sr, monkeypatch, done, {"lidarr": [gone(done, 1)]})
    real = sr.arr_get

    def broken(base, key, path):
        if "sonarr" in base:
            raise OSError("down")
        return real(base, key, path)

    monkeypatch.setattr(sr, "arr_get", broken)
    with caplog.at_level(logging.INFO):
        sr.queue_pass("c", dry_run=False)
    assert len(fake.deleted) == 1
    assert "could not read the queue of sonarr" in caplog.text
    assert "read the queues of radarr, lidarr" in caplog.text


@pytest.mark.parametrize(
    "active, limit, warns",
    [(5, 512 * 1024, True), (4, 512 * 1024, False), (9, 0, False), (9, 50 * MIB, False)],
)
def test_many_downloads_under_a_low_cap_is_one_line(sr, monkeypatch, caplog, active, limit, warns):
    monkeypatch.setattr(sr, "qbit_get", lambda cookie, path: {"dl_rate_limit": limit})
    torrents = [{"state": "downloading"}] * active + [{"state": "stalledUP"}] * 9
    with caplog.at_level(logging.INFO):
        sr.report_low_cap("c", torrents)
    assert ("LOW DOWNLOAD CAP" in caplog.text) is warns
