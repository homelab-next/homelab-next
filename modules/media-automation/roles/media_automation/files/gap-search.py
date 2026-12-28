#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: media-gap-search
#   kind: job
#   purpose: Start one search each night for recently aired, monitored episodes that are still missing, so a release that passed while the library manager was down is looked for again, and count what stays missing.
#   owner: operator
#   trigger: [timer:media_automation/gap-search, role:media_automation]
#   inputs: the TV library manager over its web interface (its API key read from its config.xml); "--publish SRC --out FILE --owner USER" (root) reads the metrics a run left in SRC
#   outputs: one EpisodeSearch command (nothing removed, blocklisted or changed), textfile metrics, journal lines with counts
#   installs_to: /usr/local/libexec/homelabnext/hnx-media-gap-search
#   exit:
#     "0": ran (a search already running starts nothing)
#     "2": could not measure (app unreachable, bad answer, cut-off list), or the metrics could not be published
"""Carried by the media-automation module (modules/media-automation/roles/media_automation/files): do not edit on the host.

The library manager takes a release only when it passes by in the feed; what passed while it was down
stays missing. Each run reads the monitored missing episodes, takes those aired inside the window that
are not in the download queue and were not searched lately, and starts ONE EpisodeSearch for the newest.

The run is the apps' user and writes its metrics to its own runtime directory. The textfile directory
of the host exporter is shared, so a second step (``--publish``, root) checks every line of that file
against the few forms this script writes and puts it there atomically.

Titles are private (what people watch): they reach the metrics only with GAP_SEARCH_NAME_EPISODES=1
and never the journal. The API key is never in argv, a log line or an error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

PREFIX = "hnx_media_gap_search_"
PAGE_SIZE = 250
MAX_PAGES = 200
MAX_NAMED = 20
LABEL_MAX = 100
# what a label keeps; no quote, no backslash, no line break
LABEL_CHARS = r"\w .,'!?&():+#-"
METRIC_LINE = re.compile(
    rf"# TYPE {PREFIX}[a-z_]+ gauge"
    rf"|{PREFIX}[a-z_]+ [0-9]+"
    rf'|{PREFIX}episode\{{episode="[{LABEL_CHARS}]{{1,{LABEL_MAX}}}"\}} 1'
)


class Unmeasured(Exception):
    """The answer cannot be trusted; the text is one of our own, never the app's."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # the key is not carried to another address


def say(text: str) -> None:
    print("media gap search: " + text, flush=True)


def api_key(config_root: str) -> str:
    try:
        text = (Path(config_root) / "sonarr" / "config.xml").read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        raise Unmeasured("the library manager's config.xml cannot be read") from None
    m = re.search(r"<ApiKey>([A-Za-z0-9]+)</ApiKey>", text)
    if not m:
        raise Unmeasured("no API key in the library manager's config.xml")
    return m.group(1)


def call(base: str, key: str, path: str, payload: dict | None = None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    headers = {"X-Api-Key": key, "Content-Type": "application/json"}
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(base + path, data=data, headers=headers)
    try:
        with opener.open(req, timeout=60) as resp:
            return json.loads(resp.read())
    except Exception as exc:
        # the class name only: an error's text can carry the request
        what = path.split("?")[0]
        raise Unmeasured(f"{what} did not answer properly ({type(exc).__name__})") from None


def every_record(base: str, key: str, path: str) -> list[dict]:
    """All pages of a paged list; a list that ends before its own total is not a list."""
    got: dict[int, dict] = {}
    for page in range(1, MAX_PAGES + 1):
        answer = call(base, key, f"{path}page={page}&pageSize={PAGE_SIZE}")
        try:
            total = answer["totalRecords"]
            records = answer["records"]
            before = len(got)
            got.update({r["id"]: r for r in records})
            if type(total) is not int or total < 0:
                raise Unmeasured("a list without a total")
        except (KeyError, TypeError):
            raise Unmeasured("a list in an unexpected form") from None
        if len(got) >= total:
            return list(got.values())
        if len(got) == before:
            break
    raise Unmeasured("a list was cut off before its total")


def seconds(value) -> float | None:
    """Epoch seconds of the app's UTC time, None when it has none."""
    if value is None:
        return None
    try:
        text = re.sub(r"\.\d+", "", value).replace("Z", "+00:00")
        return datetime.fromisoformat(text).timestamp()
    except (TypeError, ValueError):
        raise Unmeasured("a time in an unexpected form") from None


def label(episode: dict) -> str:
    try:
        number = f"S{int(episode['seasonNumber']):02d}E{int(episode['episodeNumber']):02d}"
        title = str(episode["series"]["title"])
    except (KeyError, TypeError, ValueError):
        raise Unmeasured("an episode without its show or number") from None
    title = " ".join(re.sub(rf"[^{LABEL_CHARS}]", " ", title).split())
    return f"{title[: LABEL_MAX - len(number) - 1]} {number}".strip()


def searching(commands) -> bool:
    try:
        return any(
            c["name"].lower().endswith("search") and c["status"].lower() in ("queued", "started")
            for c in commands
        )
    except (KeyError, TypeError, AttributeError):
        raise Unmeasured("the command queue is in an unexpected form") from None


def run(base: str, key: str, now: float, settings: dict) -> tuple[dict, list[str]]:
    """(counts, names of the long-missing episodes). Starts at most one search."""
    missing = every_record(base, key, "/api/v3/wanted/missing?includeSeries=true&monitored=true&")
    queued = {r.get("episodeId") for r in every_record(base, key, "/api/v3/queue?")}
    oldest = now - settings["days"] * 86400
    newest = now - settings["grace_hours"] * 3600
    window = []
    for e in missing:
        aired = seconds(e.get("airDateUtc"))
        if e.get("monitored") is True and aired is not None and oldest <= aired <= newest:
            window.append((aired, e))
    window.sort(key=lambda x: (x[0], x[1]["id"]), reverse=True)
    long_missing = [e for aired, e in window if aired < now - settings["report_days"] * 86400]
    due = []
    for _aired, e in window:
        last = seconds(e.get("lastSearchTime"))
        if e["id"] not in queued and (last is None or last < now - settings["again_days"] * 86400):
            due.append(e["id"])
    due = due[: settings["max"]]
    names = []
    if settings["name_episodes"]:
        names = list(dict.fromkeys(label(e) for e in long_missing))[:MAX_NAMED]

    searched = 0
    busy = searching(call(base, key, "/api/v3/command"))
    if busy:
        say("a search is still running, none started")
    elif due and settings["dry_run"]:
        say(f"dry run, would search {len(due)} episodes")
    elif due:
        answer = call(base, key, "/api/v3/command", {"name": "EpisodeSearch", "episodeIds": due})
        if not isinstance(answer, dict) or "id" not in answer:
            raise Unmeasured("the search command was not accepted")
        searched = len(due)
    counts = {
        "checked": len(missing),
        "missing": len(window),
        "searched": searched,
        "long_missing": len(long_missing),
    }
    return counts, names


def metrics(values: dict, names: list[str]) -> str:
    text = "".join(f"# TYPE {PREFIX}{k} gauge\n{PREFIX}{k} {v}\n" for k, v in values.items())
    if names:
        text += f"# TYPE {PREFIX}episode gauge\n"
        text += "".join(f'{PREFIX}episode{{episode="{n}"}} 1\n' for n in names)
    return text


def unmeasured_metrics(now: float) -> str:
    return metrics({"measured": 0, "timestamp_seconds": int(now)}, [])


def write_atomic(out: Path, text: str, owner: str | None) -> None:
    """Never a half file and never through a planted link; only ``owner`` reads it."""
    part = out.with_name(f".{out.name}.part")  # not *.prom: the exporter leaves it alone
    part.unlink(missing_ok=True)
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        if owner and part.owner() != owner:
            shutil.chown(part, user=owner)
        part.replace(out)
    finally:
        part.unlink(missing_ok=True)


def read_left(path: Path) -> str | None:
    """The run's file, never through a link; None unless every line is one this script writes."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return None
            raw = f.read(65537)
        text = raw.decode("utf-8")
    except (OSError, UnicodeError):
        return None
    lines = text.split("\n")
    if len(raw) > 65536 or lines.pop() != "" or not lines:
        return None
    return text if all(METRIC_LINE.fullmatch(x) for x in lines) else None


def publish(source: Path, out: Path, owner: str | None) -> int:
    text = read_left(source)
    try:
        write_atomic(out, text or unmeasured_metrics(time.time()), owner)
    except (OSError, LookupError) as exc:
        say(f"the metrics file cannot be written ({type(exc).__name__})")
        return 2
    if text is None:
        say("the run left no usable metrics, published as not measured")
        return 2
    return 0


def main(argv: list[str] | None = None, now: float | None = None) -> int:
    env = os.environ
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true", default=env.get("GAP_SEARCH_DRY_RUN") == "1")
    ap.add_argument("--publish", type=Path, help="put a run's metrics file at --out")
    ap.add_argument("--out", type=Path, help="write the textfile metrics here")
    ap.add_argument("--owner")
    a = ap.parse_args(argv)
    if a.publish:
        if not a.out:
            ap.error("--publish needs --out")
        return publish(a.publish, a.out, a.owner)
    now = time.time() if now is None else now
    try:
        settings = {
            k: int(env.get("GAP_SEARCH_" + k.upper(), default))
            for k, default in (
                ("days", 60),
                ("grace_hours", 24),
                ("again_days", 3),
                ("max", 20),
                ("report_days", 7),
            )
        }
        settings["name_episodes"] = env.get("GAP_SEARCH_NAME_EPISODES") == "1"
        settings["dry_run"] = a.dry_run
        key = api_key(env.get("APP_CONFIG_ROOT", "/var/lib/hnx-modules/media-automation/config"))
        counts, names = run(env.get("SONARR_URL", ""), key, now, settings)
        text = metrics({"measured": 1, **counts, "timestamp_seconds": int(now)}, names)
        say(", ".join(f"{k} {v}" for k, v in counts.items()))
        code = 0
    except Unmeasured as exc:
        say(f"could not measure: {exc}")
        text, code = unmeasured_metrics(now), 2
    if a.out:
        write_atomic(a.out, text, a.owner)
    return code


if __name__ == "__main__":
    sys.exit(main())
