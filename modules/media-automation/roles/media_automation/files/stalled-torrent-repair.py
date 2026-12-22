#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: media-stalled-repair
#   kind: job
#   purpose: Remove and re-search a torrent whose progress has not moved for the stall window, and clear already-imported torrents and queue items that can never be imported.
#   owner: operator
#   trigger: [timer:media_automation/stalled-repair, role:media_automation]
#   inputs: the torrent client and the three library managers over their web interfaces (their API keys read from each config.xml), the completed-downloads folder, the state file
#   outputs: removals and re-searches through those interfaces, the state file, and journal lines
#   installs_to: /usr/local/libexec/homelabnext/hnx-media-stalled-repair
#   exit:
#     "0": ran
#     "2": the torrent client could not be reached
"""Carried by the media-automation module (modules/media-automation/roles/media_automation/files): do not edit on the host.

Remove + re-search any torrent whose download progress has not moved in >=24h (operator
request 2026-08-27, generalizing a manual cleanup pass that hand-fixed 17 torrents
stuck at 0% with "missingFiles" state -- the operator's own framing: "allow it to remove and
find new for any torrent that is same progress across a 24 hour period... a simple memory of
name and progress percentage and date timestamp").

METHOD
  A small JSON state file remembers, per torrent hash, the progress last observed and the
  timestamp that progress was FIRST seen at (not the last check time -- progress changing at
  all resets the clock; only genuinely FROZEN progress accumulates age). A torrent whose
  progress is identical to the last observation, and that observation is >= STALL_HOURS old,
  is stalled: delete it from qBittorrent (deleteFiles=true -- its partial data cannot resume
  a fresh grab anyway), then resolve its release title to a Sonarr episode / Radarr movie via
  each app's own /parse endpoint (same mechanism confirmed live during the manual cleanup this
  generalizes) and trigger a search for a replacement.

  Paused/queued/checking states are exempt entirely -- a torrent qBittorrent is deliberately
  not feeding is not "stalled", it is doing exactly what it was told; only states where the
  app IS actively trying to progress (downloading, stalledDL, missingFiles, error, ...)
  accumulate stall age.

SAFETY
  Read-only by default in the sense that matters: only ever deletes a torrent that has been
  observed making zero progress for a FULL STALL_HOURS window, keyed by its own hash (never
  guesses from title similarity). A torrent this script has never seen before always gets one
  full stall-hours window of grace before it is eligible for removal, even if it happens to be
  stuck at 0% the very first time it's observed.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("stalled-torrent-repair")

QBIT_URL = os.environ.get("QBIT_URL", "")
QBIT_USER = os.environ.get("QBIT_USER", "admin")
QBIT_PASS = os.environ.get("QBIT_PASS", "")
SONARR_URL = os.environ.get("SONARR_URL", "")
RADARR_URL = os.environ.get("RADARR_URL", "")
STATE_FILE = Path(
    os.environ.get(
        "STALLED_TORRENT_STATE", "/var/lib/hnx-modules/media-automation/state/stalled-torrents.json"
    )
)
STALL_HOURS = float(os.environ.get("STALLED_TORRENT_HOURS", "24"))

# Paused/queued/checking states are BY DESIGN not progressing -- never accumulate stall age.
EXEMPT_STATES = {
    "pausedDL",
    "pausedUP",
    "stoppedDL",  # the 5.x names of the paused states
    "stoppedUP",
    "queuedDL",
    "queuedUP",
    "checkingDL",
    "checkingUP",
    "checkingResumeData",
    "moving",
    "allocating",
    "metaDL",
}
# Completed/seeding states -- "is this download progressing" doesn't apply once it's done.
DONE_STATES = {"uploading", "stalledUP", "queuedUP", "pausedUP", "stoppedUP", "forcedUP"}

CATEGORY_APP = {"tv-sonarr": "sonarr", "radarr": "radarr"}

# --- Already-imported torrents stuck in missingFiles (2026-09-07) ------------------------
# A THIRD distinct shape, different again from both checks below: qBittorrent's own
# `missingFiles` state means "the file(s) this torrent tracks are no longer at their expected
# path" -- which the EXISTING progress-stall pass above already treats as stall-worthy (it is
# not in EXEMPT_STATES/DONE_STATES), but that pass's action (delete + trigger a FRESH *arr
# search) is WRONG for the common, benign cause: the *arr app already successfully imported
# this exact download (its own history shows a `downloadFolderImported` event for this
# torrent's hash) and the source copy is gone because import MOVED or hardlink-then-pruned it,
# not because the download failed. Confirmed live 2026-09-07 for the real case that surfaced
# this ("Colin from Accounts S03E08"): Sonarr's own /api/v3/history shows `downloadFolderImported`
# at 2026-09-07T03:40:28Z for the exact torrent hash still sitting in qBittorrent's queue at
# 0%/missingFiles hours later. Triggering a fresh episode/movie search for already-owned
# content wastes indexer/bandwidth budget and would re-grab a DUPLICATE of something already in
# the library -- the correct action here is simply removing the stale qBittorrent entry (there
# is nothing left to delete on disk; the file already lives in the library under a different
# path), with NO re-search.
#
# Runs BEFORE the progress-stall pass for exactly this reason: a torrent this check removes
# must never also reach find_stalled()'s stall-then-research action on some later run.
IMPORTED_EVENT_TYPES = ("downloadFolderImported",)


def find_imported_missing_files(torrents: list[dict], imported_hashes: set[str]) -> list[dict]:
    """Pure function. `imported_hashes` is a set of LOWERCASE torrent hashes drawn from *arr
    history downloadId fields for IMPORTED_EVENT_TYPES events. Matches only torrents currently
    in qBittorrent's `missingFiles` state whose hash appears in that set -- a torrent that is
    missingFiles but was NEVER actually imported (e.g. a genuinely broken/incomplete download)
    is correctly left for the progress-stall pass instead, which will eventually re-search it."""
    matched = []
    for t in torrents:
        h = (t.get("hash") or "").lower()
        if t.get("state") == "missingFiles" and h in imported_hashes:
            matched.append(t)
    return matched


def fetch_imported_hashes(base: str, key: str, page_size: int = 200) -> set[str]:
    """GET /api/v3/history (most recent `page_size` records — currently-tracked qBittorrent
    torrents are inherently recent, so this does not need to page through the whole history)
    and return the lowercased downloadId of every IMPORTED_EVENT_TYPES record."""
    hist = arr_get(
        base, key, f"/api/v3/history?pageSize={page_size}&sortKey=date&sortDirection=descending"
    )
    records = (hist or {}).get("records", []) if isinstance(hist, dict) else []
    return {
        r["downloadId"].lower()
        for r in records
        if r.get("eventType") in IMPORTED_EVENT_TYPES and r.get("downloadId")
    }


# --- Stuck *arr queue items (completed, waiting to import) -------------------------------------
# A download the torrent client calls finished that the library manager can never import sits in
# the manager's queue for good. Removing one deletes data, so a removal needs all of: the item is
# completed and import-pending, its path is inside the completed-downloads folder, and what is on
# disk (and what the client says the torrent holds) proves the case. Everything else is only
# reported. LL-200: a removal never searches again at once (skipRedownload=true), because an
# immediate search returns the same fake.
#
#   only a sample/readme video  -> remove and blocklist (a fake)
#   nothing but junk (exe, nfo) -> remove and blocklist (a fake)
#   the folder does not exist   -> remove, NO blocklist (the release was not bad)
#   the client skipped wanted files (its excluded-file-names list) -> report: removing it would
#       only fetch the same files to be skipped again

QUEUE_APPS = {
    "sonarr": ("SONARR_URL", "v3"),
    "radarr": ("RADARR_URL", "v3"),
    "lidarr": ("LIDARR_URL", "v1"),
}
NO_FILES_MARKER = "No files found are eligible for import"
SAMPLE_MESSAGE = "Sample"
VIDEO_SUFFIXES = frozenset([".mkv", ".mp4", ".avi", ".mov", ".wmv", ".m4v", ".webm", ".ts"])
# files that are never the content of a release; anything not listed here (and not a decoy video)
# counts as possibly wanted, archives and disc images included
JUNK_SUFFIXES = frozenset(
    [
        ".exe",
        ".scr",
        ".lnk",
        ".bat",
        ".cmd",
        ".com",
        ".msi",
        ".vbs",
        ".js",
        ".jse",
        ".ps1",
        ".jar",
        ".apk",
        ".pif",
        ".zipx",
        ".nfo",
        ".txt",
        ".url",
        ".htm",
        ".html",
        ".sfv",
        ".md5",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
    ]
)
SAMPLE_MAX_BYTES = 300 * 1024 * 1024
MAX_REMOVALS = int(os.environ.get("STALLED_QUEUE_MAX_REMOVALS", "10"))
# the "many downloads, low total cap" report
BUSY_DOWNLOADS = 5
LOW_CAP_BYTES = 2 * 1024 * 1024


def file_kind(name: str, size: int) -> str:
    """ "decoy" (a sample/readme video), "junk", or "other" (possibly wanted: keeps the item)."""
    stem, suffix = os.path.splitext(os.path.basename(name).lower())
    if suffix in VIDEO_SUFFIXES:
        if stem in ("sample", "readme"):
            return "decoy"
        if size < SAMPLE_MAX_BYTES and re.search(r"[.\-_ \[(]sample[\])]?$", stem):
            return "decoy"
        return "other"
    return "junk" if suffix in JUNK_SUFFIXES else "other"


def is_inside(path: str, root: str) -> bool:
    return os.path.isabs(path) and os.path.normpath(path) == path and path.startswith(root + os.sep)


def completed_root_problem(media_root: str, marker: str, completed_root: str) -> str:
    """ "" when the library is mounted (or marked) and the completed folder can be listed. A
    folder that "does not exist" proves nothing on a library that is not there."""
    if not (os.path.ismount(media_root) or os.path.isfile(os.path.join(media_root, marker))):
        return f"the library {media_root} is not mounted"
    if os.path.realpath(completed_root) != completed_root:
        return f"{completed_root} is or lies behind a link"
    try:
        os.listdir(completed_root)
    except OSError as exc:
        return f"{completed_root} cannot be read ({exc.strerror})"
    return ""


def _raise(exc: OSError) -> None:
    raise exc


def read_folder(path: str) -> list[tuple[str, int]] | None:
    """The (name, size) of every file at `path`; None when `path` does not exist and its parent
    can be listed. Raises OSError for anything that leaves the answer unsure (a link, a special
    file, a permission or input/output error)."""
    parent = os.path.dirname(path)
    if os.path.realpath(parent) != parent:
        raise OSError(f"{parent} is or lies behind a link")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        os.listdir(parent)
        return None
    if stat.S_ISREG(st.st_mode):
        return [(os.path.basename(path), st.st_size)]
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"{path} is a link or a special file")
    files = []
    for dirpath, dirnames, filenames in os.walk(path, onerror=_raise, followlinks=False):
        for name in dirnames + filenames:
            entry = os.lstat(os.path.join(dirpath, name))
            if stat.S_ISREG(entry.st_mode):
                files.append((name, entry.st_size))
            elif not stat.S_ISDIR(entry.st_mode):
                raise OSError(f"{name} is a link or a special file")
    return files


def messages_of(record: dict) -> list[str]:
    texts = [record.get("errorMessage") or ""]
    for sm in record.get("statusMessages") or []:
        texts.extend(str(m) for m in (sm.get("messages") or []))
    return [t for t in texts if t]


def is_stuck(record: dict) -> bool:
    return (
        record.get("status") == "completed"
        and record.get("trackedDownloadState") == "importPending"
    )


def judge(
    records: list[dict],
    completed_root: str,
    root_problem: str,
    torrent: dict | None,
    torrent_files: list[dict] | None,
) -> tuple[str, str]:
    """What to do with one download's queue records (a season pack has several): ("blocklist" |
    "remove" | "keep", reason). `torrent` is the client's entry (None: it has none),
    `torrent_files` its file list (None: not read)."""
    if not all(is_stuck(r) for r in records):
        return "keep", "not every record of it is completed and waiting to import"
    texts = [t for r in records for t in messages_of(r)]
    sample = any(t.strip() == SAMPLE_MESSAGE for t in texts)
    no_files = any(NO_FILES_MARKER in t for t in texts)
    if not (sample or no_files):
        return "keep", "; ".join(dict.fromkeys(texts)) or "no message"
    if "torrent" not in str(records[0].get("protocol", "")).lower():
        return "keep", "not a torrent download"
    paths = {r.get("outputPath") or "" for r in records}
    path = paths.pop() if len(paths) == 1 else ""
    if not is_inside(path, completed_root):
        return "keep", f"its path {path!r} is not inside {completed_root}"
    if root_problem:
        return "keep", root_problem

    skipped_wanted = False
    release_kinds: list[str] = []
    if torrent is not None:
        content = torrent.get("content_path") or ""
        if not is_inside(content, completed_root) or not (
            content == path or is_inside(content, path)
        ):
            return "keep", "the torrent client holds it at another path"
        if not torrent_files:
            return "keep", "the torrent's file list could not be read"
        # with every file skipped the client has nothing to fetch and says progress 0 (seen live)
        all_skipped = all(f.get("priority") == 0 for f in torrent_files)
        if str(torrent.get("state")).startswith(("moving", "checking")) or (
            torrent.get("progress") != 1 and not all_skipped
        ):
            return "keep", "the torrent client has not finished with it"
        for f in torrent_files:
            kind = file_kind(f.get("name", ""), f.get("size", 0))
            release_kinds.append(kind)
            skipped_wanted = skipped_wanted or (f.get("priority") == 0 and kind == "other")
    if skipped_wanted:
        return "keep", (
            "the torrent client skipped files of it (check its excluded file names): "
            "a new grab would be skipped the same way"
        )

    try:
        files = read_folder(path)
    except OSError as exc:
        return "keep", f"the folder could not be checked: {exc}"
    if files is None:
        if not no_files:
            return "keep", "the folder is gone, but the manager did not report missing files"
        if release_kinds and "other" not in release_kinds:
            return "blocklist", "the release holds only junk or samples"
        return "remove", "the folder does not exist"
    kinds = [file_kind(name, size) for name, size in files]
    if not kinds:
        return "keep", "the folder is empty"
    if "other" in kinds or "other" in release_kinds:
        return "keep", "the folder or the torrent holds other files"
    if sample and "decoy" in kinds:
        return "blocklist", "only a sample/readme video"
    if no_files and "decoy" not in kinds:
        return "blocklist", "no video or audio file in the folder"
    return "keep", "the manager's message and the files do not agree"


def fetch_queue(base: str, key: str, api: str) -> list[dict]:
    records: list[dict] = []
    for page in range(1, 51):
        got = arr_get(base, key, f"/api/{api}/queue?page={page}&pageSize=200")
        batch = got["records"]
        records += batch
        if not batch or len(records) >= got.get("totalRecords", 0):
            break
    return records


def remove_queue_item(base: str, key: str, api: str, item_id, blocklist: bool) -> None:
    """skipRedownload=true always (LL-200)."""
    req = urllib.request.Request(
        base
        + f"/api/{api}/queue/{item_id}?removeFromClient=true"
        + f"&blocklist={'true' if blocklist else 'false'}&skipRedownload=true",
        method="DELETE",
        headers={"X-Api-Key": key},
    )
    urllib.request.urlopen(req, timeout=20)


def qbit_get(cookie: str, path: str):
    req = urllib.request.Request(QBIT_URL + path, headers={"Cookie": cookie})
    return json.loads(urllib.request.urlopen(req, timeout=20).read())


def queue_pass(cookie: str, dry_run: bool, cap: int = MAX_REMOVALS) -> None:
    """Judge every completed-but-not-imported download of each manager; remove at most `cap`."""
    media_root = os.environ.get("MEDIA_ROOT", "/srv/media")
    completed_root = os.environ.get(
        "COMPLETED_ROOT", os.path.join(media_root, "downloads", "qbittorrent", "completed")
    )
    root_problem = completed_root_problem(
        media_root, os.environ.get("LIBRARY_MARKER", ".hnx-media-library"), completed_root
    )
    try:
        by_hash = {str(t.get("hash", "")).lower(): t for t in qbit_torrents(cookie)}
    except Exception as exc:
        logger.warning("queue check: skipped, the torrent client's list was not read: %s", exc)
        return
    checked: list[str] = []
    removed = kept = tried = 0
    for app, (env_var, api) in QUEUE_APPS.items():
        base = os.environ.get(env_var, "")
        key = _api_key_from_container(app) if base else ""
        if not key:
            logger.warning("queue check: %s skipped (%s or its API key is missing)", app, env_var)
            continue
        try:
            records = fetch_queue(base, key, api)
        except Exception as exc:
            logger.warning("queue check: could not read the queue of %s: %s", app, exc)
            continue
        checked.append(app)
        downloads: dict[str, list[dict]] = {}
        for r in records:
            downloads.setdefault(str(r.get("downloadId") or r.get("id")).lower(), []).append(r)
        for download_id, group in downloads.items():
            if not any(is_stuck(r) for r in group):
                continue
            title = group[0].get("title", "?")
            torrent = by_hash.get(download_id)
            files = None
            if torrent is not None:
                try:
                    files = qbit_get(cookie, f"/api/v2/torrents/files?hash={download_id}")
                except Exception as exc:
                    logger.warning("queue check: no file list for %s: %s", title, exc)
            action, reason = judge(group, completed_root, root_problem, torrent, files)
            if action != "keep" and tried >= cap:
                action, reason = "keep", f"the limit of {cap} removals per run is reached"
            if action == "keep":
                kept += 1
                logger.info("QUEUE KEPT (%s): %s: %s", app, title, reason)
                continue
            how = "and blocklist" if action == "blocklist" else "without blocklist"
            tried += 1
            if dry_run:
                removed += 1
                logger.info("DRY RUN would remove %s (%s): %s: %s", how, app, title, reason)
                continue
            try:
                remove_queue_item(base, key, api, group[0]["id"], action == "blocklist")
                removed += 1
                logger.info("QUEUE REMOVED %s (%s): %s: %s", how, app, title, reason)
            except Exception as exc:
                kept += 1
                logger.warning("queue check: failed to remove %s item %s: %s", app, title, exc)
    logger.info(
        "queue check: %d %s, %d left in place; read the queues of %s",
        removed,
        "would be removed (dry run)" if dry_run else "removed",
        kept,
        ", ".join(checked) or "no manager",
    )


def report_low_cap(cookie: str, torrents: list[dict]) -> None:
    """One log line, no page: a low total download cap behind many active downloads."""
    active = sum(
        t.get("state") in ("downloading", "stalledDL", "forcedDL", "metaDL") for t in torrents
    )
    if active < BUSY_DOWNLOADS:
        return
    try:
        limit = int(qbit_get(cookie, "/api/v2/transfer/info").get("dl_rate_limit") or 0)
    except Exception as exc:
        logger.warning("could not read the torrent client's speed limit: %s", exc)
        return
    if 0 < limit < LOW_CAP_BYTES:
        logger.warning(
            "LOW DOWNLOAD CAP: %d downloads active under a total limit of %d KiB/s",
            active,
            limit // 1024,
        )


def _api_key_from_container(app: str) -> str:
    """Reads the app's own auto-generated API key from its config.xml in the module's data root
    (APP_CONFIG_ROOT/<app>/config.xml, read-only to this unit): deliberately not duplicated in the
    secret store, it is an internal self-generated key, and reading it live is correct even if it
    is ever regenerated. The name is kept (the callers pass the app's name)."""
    root = os.environ.get("APP_CONFIG_ROOT", "/var/lib/hnx-modules/media-automation/config")
    try:
        text = (Path(root) / app / "config.xml").read_text(encoding="utf-8")
        m = re.search(r"<ApiKey>([^<]+)</ApiKey>", text)
        return m.group(1) if m else ""
    except Exception as exc:
        logger.warning("could not read API key of %s: %s", app, exc)
        return ""


def qbit_login() -> str:
    req = urllib.request.Request(
        QBIT_URL + "/api/v2/auth/login",
        data=urllib.parse.urlencode({"username": QBIT_USER, "password": QBIT_PASS}).encode(),
        method="POST",
    )
    resp = urllib.request.urlopen(req, timeout=15)
    return resp.headers.get("Set-Cookie", "").split(";")[0]


def qbit_torrents(cookie: str) -> list[dict]:
    req = urllib.request.Request(QBIT_URL + "/api/v2/torrents/info", headers={"Cookie": cookie})
    return json.loads(urllib.request.urlopen(req, timeout=20).read())


def qbit_delete(cookie: str, torrent_hash: str) -> None:
    req = urllib.request.Request(
        QBIT_URL + "/api/v2/torrents/delete",
        data=f"hashes={torrent_hash}&deleteFiles=true".encode(),
        method="POST",
        headers={"Cookie": cookie},
    )
    urllib.request.urlopen(req, timeout=15)


def arr_get(base: str, key: str, path: str):
    req = urllib.request.Request(base + path, headers={"X-Api-Key": key})
    return json.loads(urllib.request.urlopen(req, timeout=20).read())


def arr_post(base: str, key: str, path: str, payload: dict):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode(),
        method="POST",
        headers={"X-Api-Key": key, "Content-Type": "application/json"},
    )
    return json.loads(urllib.request.urlopen(req, timeout=20).read())


def load_state() -> dict:
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    tmp.replace(STATE_FILE)  # atomic — a killed run must never leave a half-written state file


def find_stalled(
    torrents: list[dict], prior_state: dict, now: float, stall_hours: float = STALL_HOURS
) -> tuple[list[dict], dict]:
    """Pure function, the actual decision logic -- see module docstring. Returns
    (stalled_torrents, next_state). `next_state` already excludes stalled torrents (they're
    about to be deleted; if deletion fails for some reason, the NEXT run will just see them as
    "new" again and give them a fresh grace window, which is the safe direction to fail in)."""
    next_state: dict = {}
    stalled: list[dict] = []
    for t in torrents:
        h = t.get("hash")
        state = t.get("state")
        if not h or state in EXEMPT_STATES or state in DONE_STATES:
            continue  # not tracked -- no stale clock accumulates while paused/queued/done
        progress = t.get("progress")
        if progress == 1 and state not in ("missingFiles", "error"):
            continue  # finished: this pass deletes data, the queue pass judges these
        prev = prior_state.get(h)
        if prev is None or prev.get("progress") != progress:
            next_state[h] = {"name": t.get("name"), "progress": progress, "since": now}
            continue
        age_hours = (now - prev["since"]) / 3600.0
        if age_hours >= stall_hours:
            stalled.append(t)
        else:
            next_state[h] = prev  # unchanged — keep the ORIGINAL since-timestamp
    return stalled, next_state


def repair_one(cookie: str, torrent: dict, sonarr_key: str, radarr_key: str) -> dict:
    """Delete one stalled torrent and trigger a replacement search. Returns a result dict for
    logging; never raises -- one bad torrent must not abort the whole run."""
    name = torrent.get("name", "")
    category = torrent.get("category", "")
    result = {"name": name, "hash": torrent.get("hash"), "deleted": False, "researched": False}
    try:
        qbit_delete(cookie, torrent["hash"])
        result["deleted"] = True
    except Exception as exc:
        result["error"] = f"delete failed: {exc}"
        return result

    app = CATEGORY_APP.get(category)
    if app is None:
        result["error"] = f"no re-search: unrecognized category {category!r}"
        return result
    try:
        if app == "sonarr":
            if not sonarr_key:
                result["error"] = "no re-search: the library manager API key is unavailable"
                return result
            parsed = arr_get(
                SONARR_URL, sonarr_key, "/api/v3/parse?title=" + urllib.parse.quote(name)
            )
            eps = parsed.get("episodes") or []
            if not eps:
                result["error"] = "no re-search: sonarr could not parse release title"
                return result
            arr_post(
                SONARR_URL,
                sonarr_key,
                "/api/v3/command",
                {"name": "EpisodeSearch", "episodeIds": [e["id"] for e in eps]},
            )
            result["researched"] = True
        else:
            if not radarr_key:
                result["error"] = "no re-search: the library manager API key is unavailable"
                return result
            parsed = arr_get(
                RADARR_URL, radarr_key, "/api/v3/parse?title=" + urllib.parse.quote(name)
            )
            movie = parsed.get("movie")
            if not movie:
                result["error"] = "no re-search: radarr could not parse release title"
                return result
            arr_post(
                RADARR_URL,
                radarr_key,
                "/api/v3/command",
                {"name": "MoviesSearch", "movieIds": [movie["id"]]},
            )
            result["researched"] = True
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        result["error"] = f"re-search failed: {exc}"
    return result


def notify(title: str, body: str) -> None:
    """The result of a pass goes to the journal (the unit's log); there is no notification endpoint."""
    logger.info("%s: %s", title, body)


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--dry-run",
        action="store_true",
        default=os.environ.get("STALLED_TORRENT_DRY_RUN") == "1",
        help="Log what would be removed/researched; touch no state, delete nothing.",
    )
    args = ap.parse_args()

    try:
        cookie = qbit_login()
        torrents = qbit_torrents(cookie)
    except Exception as exc:
        logger.error("could not reach qBittorrent: %s", exc)
        return 2
    report_low_cap(cookie, torrents)

    # --- First pass: already-imported torrents stuck in missingFiles ----------------------
    # Runs before find_stalled() so a torrent this removes never also reaches the
    # stall-then-research action on this or a later run (see the module-level comment above
    # find_imported_missing_files for why that combination would be wrong).
    sonarr_key_early = _api_key_from_container("sonarr")
    radarr_key_early = _api_key_from_container("radarr")
    imported_hashes: set[str] = set()
    for app_base, app_key in ((SONARR_URL, sonarr_key_early), (RADARR_URL, radarr_key_early)):
        if not app_key:
            continue
        try:
            imported_hashes |= fetch_imported_hashes(app_base, app_key)
        except Exception as exc:
            logger.warning(
                "imported-missing-files check: could not read history from %s: %s", app_base, exc
            )

    already_imported = find_imported_missing_files(torrents, imported_hashes)
    removed_imported = []
    for t in already_imported:
        name = t.get("name", "?")
        if args.dry_run:
            logger.info("DRY RUN would remove already-imported missingFiles torrent: %s", name)
            continue
        try:
            qbit_delete(cookie, t["hash"])
            removed_imported.append(name)
            logger.info("ALREADY-IMPORTED MISSINGFILES REMOVED: %s", name)
        except Exception as exc:
            logger.warning("imported-missing-files check: failed to remove %s: %s", name, exc)
    if removed_imported and not args.dry_run:
        notify(
            "stalled-torrent-repair: already-imported torrent(s) removed",
            f"{len(removed_imported)} torrent(s) removed -- content was already successfully "
            f"imported (confirmed via *arr history), the qBittorrent entry was just stale:\n\n"
            + "\n".join(f"- {n}" for n in removed_imported),
        )
    # Never re-process an already-imported torrent as a progress-stall candidate this run.
    removed_hash_set = {t["hash"] for t in already_imported} if not args.dry_run else set()
    torrents = [t for t in torrents if t.get("hash") not in removed_hash_set]

    prior_state = load_state()
    now = time.time()
    stalled, next_state = find_stalled(torrents, prior_state, now)

    if not stalled:
        if not args.dry_run:
            save_state(next_state)
        logger.info("no stalled torrents (checked %d, %d tracked)", len(torrents), len(next_state))
    else:
        # NOTE: this branch used to `return 0` when `stalled` was empty, which meant the
        # unimportable-queue-item pass below NEVER RAN on the (common) case of "no
        # progress-stalled torrents this hour" -- caught in this same change, before it ever
        # shipped, by a live test run whose log showed only "no stalled torrents" with no trace
        # of the second pass at all.
        sonarr_key = _api_key_from_container("sonarr")
        radarr_key = _api_key_from_container("radarr")

        results = []
        for t in stalled:
            if args.dry_run:
                logger.info(
                    "DRY RUN would remove+research: %s (%.0f%%, category=%s)",
                    t.get("name"),
                    (t.get("progress") or 0) * 100,
                    t.get("category"),
                )
                continue
            r = repair_one(cookie, t, sonarr_key, radarr_key)
            results.append(r)
            tag = (
                "OK" if r["researched"] else ("DELETED, NO RESEARCH" if r["deleted"] else "FAILED")
            )
            logger.info(
                "%s: %s%s", tag, r["name"], f" ({r.get('error')})" if r.get("error") else ""
            )

        if not args.dry_run:
            save_state(next_state)
            researched = sum(1 for r in results if r["researched"])
            problems = [r for r in results if r.get("error")]
            # Constant title, counts in the body (LL-208): this is a one-shot "action taken"
            # report, and a count in the title made every run its own permanent status.json row.
            notify(
                "stalled-torrent-repair: stalled torrent(s) removed",
                f"{len(stalled)} removed; {researched}/{len(stalled)} re-searched "
                f"successfully.\n\n"
                + "\n".join(f"- {r['name']}: {r.get('error', 'ok')}" for r in results),
            )
            if problems:
                logger.warning("%d/%d had a problem (see log above)", len(problems), len(stalled))

    # --- Second, independent pass: stuck *arr queue items. ALWAYS runs, whatever the stall pass
    # did; its own errors never undo it.
    queue_pass(cookie, args.dry_run)

    return 0


if __name__ == "__main__":
    sys.exit(main())
