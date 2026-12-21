#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: media-qbittorrent-settings
#   kind: tool
#   purpose: Set the declared speed and queue keys in the [BitTorrent] section of qBittorrent.conf, or say which of them differ.
#   owner: operator
#   trigger: [role:media_automation]
#   inputs: the settings file, the values as one JSON object
#   outputs: the settings file (only with --apply), and the names of the keys that differ
#   exit:
#     "0": done (the keys that differ are listed; "no settings file" when there is none yet)
#     "1": refused, a bad value or a settings file that is a link
"""Carried by the media-automation module. It never prints a line of the file (it holds the web
interface password hash), only key names. The client rewrites the file when it exits, so the role
applies a change only with the client stopped."""

import argparse
import json
import os
import stat
import sys
import tempfile

SECTION = "[BitTorrent]"
# name -> (key in the file, kind)
KEYS = {
    "download_limit_kib": ("Session\\GlobalDLSpeedLimit", "limit"),
    "upload_limit_kib": ("Session\\GlobalUPSpeedLimit", "limit"),
    "queueing_enabled": ("Session\\QueueingSystemEnabled", "bool"),
    "max_active_downloads": ("Session\\MaxActiveDownloads", "count"),
    "max_active_torrents": ("Session\\MaxActiveTorrents", "count"),
    "max_active_uploads": ("Session\\MaxActiveUploads", "count"),
    "alternative_speed_limit_enabled": ("Session\\UseAlternativeGlobalSpeedLimit", "bool"),
}
MINIMUM = {"limit": 0, "count": -1}


def wanted(given):
    if not isinstance(given, dict):
        raise ValueError("the settings are a JSON object")
    out = {}
    for name, raw in given.items():
        value = str(raw)
        if name not in KEYS:
            raise ValueError(f"unknown setting {name!r} (known: {', '.join(KEYS)})")
        key, kind = KEYS[name]
        if kind == "bool":
            if value.lower() not in ("true", "false"):
                raise ValueError(f"{name}: true or false")
            out[key] = value.lower()
        else:
            if int(value) < MINIMUM[kind]:
                raise ValueError(f"{name}: at least {MINIMUM[kind]}")
            out[key] = str(int(value))
    return out


def edit(text, settings):
    """(new text, names of the keys that differ); every other line is kept as it is."""
    lines = text.split("\n")
    start = next((i for i, line in enumerate(lines) if line.strip() == SECTION), None)
    if start is None:
        if lines[-1] == "":
            lines.pop()
        lines += ["", SECTION, ""]
        start = len(lines) - 2
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("[")), len(lines))
    changed, missing = [], dict(settings)
    for i in range(start + 1, end):
        key, sep, value = lines[i].partition("=")
        if sep and key in missing:
            new = missing.pop(key)
            if value.strip() != new:
                lines[i] = f"{key}={new}"
                changed.append(key)
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    lines[end:end] = [f"{k}={v}" for k, v in missing.items()]
    return "\n".join(lines), changed + list(missing)


def main(argv=None):
    p = argparse.ArgumentParser(description="Set declared keys in qBittorrent.conf.")
    p.add_argument("--conf", required=True)
    p.add_argument("--uid", type=int, required=True, help="the apps' user, who owns the file")
    p.add_argument("--gid", type=int, required=True)
    p.add_argument("--apply", action="store_true", help="write (default: only say what differs)")
    p.add_argument("--settings", required=True, help="JSON object of name: value")
    a = p.parse_args(argv)
    try:
        settings = wanted(json.loads(a.settings))
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    # the directory is the client's to write: root does not follow what it finds there
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(a.gid)
        os.setuid(a.uid)
    try:
        info = os.lstat(a.conf)
    except FileNotFoundError:
        print("no settings file")
        return 0
    if not stat.S_ISREG(info.st_mode):
        print("refused: the settings file is not a plain file", file=sys.stderr)
        return 1
    with open(a.conf, encoding="utf-8", errors="surrogateescape", newline="") as f:
        new, changed = edit(f.read(), settings)
    for key in changed:
        print(f"differs: {key}")
    if changed and a.apply:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(a.conf), prefix=".qbt-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                f.write(new)
                os.fchmod(f.fileno(), stat.S_IMODE(info.st_mode))
            os.replace(tmp, a.conf)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
