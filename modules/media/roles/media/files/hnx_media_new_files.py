#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: media-new-files
#   kind: tool
#   purpose: Count the video files of the library folders that are not in the media server's database, so a download the server never picked up is noticed within hours, not at the next full scan.
#   owner: platform
#   trigger: [timer:media/hnx-media-new-files, role:media]
#   installs_to: /usr/local/libexec/homelabnext/hnx-media-new-files
#   inputs: "--library DIR --config-dir DIR --hours N [--out FILE [--owner USER]] [--now EPOCH]; reads the library folder, the server's library definitions and its database (read-only)"
#   outputs: "with --out the textfile metrics (atomic rename, 0600), else one JSON line; counts and ages only, never a title or a path"
#   exit:
#     "0": measured (files the server does not list are a number, not a failure)
#     "2": usage error, or it could not measure (the reason on stderr); the metrics file is left as it is
"""Which video files of the library the media server does not list (modules/media/README.md).

The paths the server lists come from its own database (``data/jellyfin.db``, opened read-only):
no API key on the host and no large query. The module pins the server's version, so the schema is
known; an upgrade that changes it shows up as "could not measure", never as a pass. The libraries
(folders and kind) come from ``root/default/<library>/`` (``options.xml`` and ``<kind>.collection``).

Only folders of a video library under ``--library`` are walked. Every video file that has been in
place for at least ``--hours`` is judged: "in place since" is the newest inode change time (ctime: a
moved or hard-linked download keeps its old mtime) of the file and of each folder between the library
folder and the file, since moving a folder changes its ctime and not that of the files in it. Left
out, after the server's 12.4 rules (IgnorePatterns, DotIgnoreIgnoreRule, VideoExtraRules,
VideoFileStackingRules): hidden files and folders, a folder with an empty .ignore file, extras,
samples and trailers, later parts of a stacked video whose first part is beside it (not in a shows
library), disc folders, unfinished downloads, links and empty files. In doubt a file is left out. A
.ignore file at or above a library folder is "could not measure".
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path


def fail(why: str):
    sys.stderr.write("media: " + why + "\n")
    sys.exit(2)


# the server's database, in its config directory
DATABASE = ("data", "jellyfin.db")
_EXTENSIONS = (
    ".3g2 .3gp .amv .asf .avi .bivx .divx .dv .dvr-ms .f4v .fli .flv .iso .m2t .m2ts .m2v"
    " .m4v .mkv .mk3d .mov .mp4 .mpe .mpeg .mpg .mts .mxf .nsv .nuv .ogm .ogv .pva .qt .rm"
    " .rmvb .strm .svq3 .tp .ts .ty .viv .vp3 .webm .wmv .wtv .xvid"
)
VIDEO = frozenset(_EXTENSIONS.split())
# folders the server ignores or takes for extras, and the download clients' unfinished work
FOLDERS = frozenset(
    (
        "metadata",
        "ps3_update",
        "ps3_vprm",
        "extrafanart",
        "extrathumbs",
        "lost+found",
        "subs",
        "temprec",
        "tempsbe",
        "eadir",
        "@eadir",
        "#recycle",
        "@recycle",
        "$recycle.bin",
        "system volume information",
        "sample",
        "samples",
        "minta",
        "trailers",
        "backdrops",
        "theme-music",
        "behind the scenes",
        "deleted scenes",
        "interviews",
        "scenes",
        "shorts",
        "featurettes",
        "extras",
        "extra",
        "other",
        "clips",
        "video_ts",
        "bdmv",
        "incomplete",
        "intermediate",
    )
)
EXTRA_NAMES = frozenset(("sample", "trailer", "minta"))
EXTRA_SUFFIXES = (
    "-trailer",
    ".trailer",
    "_trailer",
    "- trailer",
    "-sample",
    ".sample",
    "_sample",
    "- sample",
    ".minta",
    "-scene",
    "-clip",
    "-interview",
    "-behindthescenes",
    "-deleted",
    "-deletedscene",
    "-featurette",
    "-short",
    "-extra",
    "-other",
)
# a part of a stacked video (cd1, part 2, pt-b): the server lists the first part's path only
STACKED = re.compile(
    r"^(?P<name>.*?)(?:(?<=[\])}])|[ _.-]+)[(\[]?(?P<kind>cd|dvd|part|pt|dis[ck])[ _.-]*"
    r"(?P<number>[0-9]+|[a-d])[)\]]?$"
)


def skipped_folder(name):
    n = name.lower()
    return n.startswith((".", "_unpack_", "_failed_")) or n.endswith(".trickplay") or n in FOLDERS


def listed_by_design(name):
    stem, ext = os.path.splitext(name.lower())
    bare = stem.rstrip("0123456789")
    return (
        not name.startswith(".")
        and ext in VIDEO
        and bare not in EXTRA_NAMES  # the server numbers them too: sample1, trailer2
        and not bare.endswith(EXTRA_SUFFIXES)
    )


def later_parts(names):
    """The names that are a later part of a stacked video whose first part is among ``names``."""
    firsts, later = set(), {}
    for name in names:
        part = STACKED.match(os.path.splitext(name.lower())[0])
        if part:
            key = (part["name"], part["kind"])
            if part["number"].lstrip("0") in ("1", "a"):
                firsts.add(key)
            else:
                later[name] = key
    return {name for name, key in later.items() if key in firsts}


def utf8(path):
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def unreadable(error):
    fail("a folder of the library cannot be read (" + str(error.strerror) + ")")


def under(path, top):
    return path == top or path.startswith(top + "/")


def read_plain(path):
    """The bytes of a regular file under 1 MiB, never through a link and never blocking on a FIFO:
    the config tree is the container's."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1 << 20:
            fail("a library definition is not a plain file")
        return f.read()


def video_folders(config, root):
    """Folder -> whether files directly in it count (not in a shows library), for every folder of a
    video library under ``root``."""
    wanted = {}
    base = os.path.join(config, "root", "default")
    try:
        for name in sorted(os.listdir(base)):
            library = os.path.join(base, name)
            if not os.path.isdir(library):
                continue
            entries = os.listdir(library)
            if "options.xml" not in entries:
                continue
            kinds = [e[: -len(".collection")].lower() for e in entries if e.endswith(".collection")]
            kind = kinds[0] if kinds else "mixed"
            if kind not in ("movies", "tvshows", "homevideos", "musicvideos", "mixed"):
                continue
            options = ET.fromstring(read_plain(os.path.join(library, "options.xml")))
            for element in options.findall("PathInfos/MediaPathInfo/Path"):
                location = os.path.normpath(element.text or ".")
                if under(location, root):
                    wanted[location] = wanted.get(location, False) or kind != "tvshows"
    except OSError as e:
        fail("the library definitions cannot be read (" + str(e.strerror) + ")")
    except ET.ParseError:
        fail("a library definition is not well-formed XML")
    if not wanted:
        fail("the server has no video library with a folder under the library path")
    return wanted


def keep_bytes(value: bytes) -> str:
    """A path that is not valid UTF-8 reads as it does from the file system; the default decoding
    fails with the path in its message, which would reach the journal."""
    return value.decode("utf-8", "surrogateescape")


def listed_paths(config):
    db = os.path.join(config, *DATABASE)
    try:
        if not stat.S_ISREG(os.lstat(db).st_mode):
            fail("the server's database is not a plain file")
        con = sqlite3.connect("file:" + urllib.parse.quote(db) + "?mode=ro", uri=True, timeout=10)
        try:
            con.text_factory = keep_bytes
            query = "select Path from BaseItems where MediaType='Video' and Path is not null"
            return {row[0] for row in con.execute(query)}
        finally:
            con.close()
    except OSError as e:
        fail("the server's database cannot be read (" + str(e.strerror) + ")")
    except sqlite3.Error as e:
        fail("the server's database cannot be queried (" + str(e) + ")")


def ignored_at_or_above(folder):
    while True:
        if os.path.isfile(os.path.join(folder, ".ignore")):
            return True
        if folder == os.path.dirname(folder):
            return False
        folder = os.path.dirname(folder)


def ignores_all(folder):
    """An empty (or blank) .ignore leaves the folder out. One with patterns is not interpreted."""
    path = os.path.join(folder, ".ignore")
    if not os.path.isfile(path):
        return False
    with open(path, "rb") as f:
        return not f.read(4096).strip()


def settled_files(wanted, hours, now):
    """Path -> seconds in place, of the files that count and are there for at least ``hours``."""
    settled = {}
    try:
        for location, not_shows in sorted(wanted.items()):
            os.listdir(location)  # a missing or unreadable location fails, never counts as empty
            if ignored_at_or_above(location):
                fail("a .ignore file at or above a library folder hides it, nothing can be judged")
            moved = {location: 0.0}  # folder -> the newest ctime from the library folder down to it
            for here, dirs, files in os.walk(location, onerror=unreadable):
                if here != location and ignores_all(here):
                    dirs[:] = []
                    continue
                dirs[:] = [d for d in dirs if not skipped_folder(d)]
                for d in dirs:
                    below = os.path.join(here, d)
                    try:
                        moved[below] = max(moved[here], os.lstat(below).st_ctime)
                    except FileNotFoundError:
                        moved[below] = moved[here]
                if here == location and not not_shows:
                    continue
                names = [n for n in files if listed_by_design(n)]
                skipped = later_parts(names) if not_shows else set()
                for name in names:
                    path = os.path.join(here, name)
                    if name in skipped or not utf8(path):
                        continue
                    try:
                        st = os.lstat(path)
                    except FileNotFoundError:
                        continue
                    age = now - max(moved[here], st.st_ctime)
                    if stat.S_ISREG(st.st_mode) and st.st_size > 0 and age >= hours * 3600:
                        settled[path] = age
    except OSError as e:
        fail("the library cannot be read (" + str(e.strerror) + ")")
    return settled


def write_atomic(out, text, owner):
    fd, tmp = tempfile.mkstemp(prefix=".hnx-media-new-files-", dir=out.parent)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        if owner and Path(tmp).owner() != owner:
            shutil.chown(tmp, user=owner)  # mkstemp made it 0600: only its owner reads it
        os.replace(tmp, out)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--library", required=True)
    ap.add_argument("--config-dir", required=True, help="the server's config directory")
    ap.add_argument("--hours", type=int, required=True)
    ap.add_argument("--now", type=float, default=0, help="0: the host's clock")
    ap.add_argument("--out", type=Path, help="write textfile metrics here")
    ap.add_argument("--owner")
    a = ap.parse_args()
    now = a.now or time.time()
    listed = listed_paths(a.config_dir)
    wanted = video_folders(a.config_dir, os.path.normpath(a.library))
    settled = settled_files(wanted, a.hours, now)
    missing = [age for path, age in settled.items() if path not in listed]
    got = {
        "checked": len(settled),
        "missing": len(missing),
        "oldest_hours": int(max(missing) // 3600) if missing else 0,
    }
    if a.out:
        values = {**got, "timestamp_seconds": int(time.time())}
        text = "".join(
            f"# TYPE hnx_media_new_files_{k} gauge\nhnx_media_new_files_{k} {v}\n"
            for k, v in values.items()
        )
        try:
            write_atomic(a.out, text, a.owner)
        except (OSError, LookupError) as e:
            fail("the metrics file cannot be written (" + type(e).__name__ + ")")
    print(json.dumps(got))


if __name__ == "__main__":
    main()
