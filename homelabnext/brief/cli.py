# SPDX-License-Identifier: Apache-2.0
"""``hnx brief``: the daily brief.

``write --config FILE [--date D] [--now T] [--replace]``  read the lake, write the day's document
``check --config FILE``  load the settings (the module's health hook); no lake
``show --config FILE [--date D]``  one stored brief as text

The brief covers the 24 hours that end at ``window_end_hour`` UTC.  A date that is already
written is left alone unless ``--replace``, or it says that a source could not be read.  Nothing here notifies anyone and nothing deletes.

Exit: 0 written, or already written; 1 written but a source could not be read (the document says
so, and the failed unit shows it); 2 settings or lake login unusable, or the document could not
be written; 100 an unexpected error.
"""

from __future__ import annotations

import argparse
import sys
import traceback
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from homelabnext import __version__
from homelabnext._cliargs import iso_when
from homelabnext.lake.errors import LakeError

from . import build, store, words
from .notices import read_notices
from .settings import BriefSettings, SettingsError, load_settings
from .sources import SourceError, read_alerts, read_fired, read_senders, windows

__all__ = ["main", "make_document"]

CREDENTIAL_REF = "secret:daily-brief/reader-password"
DEFAULT_USER = "daily-brief"


def _now() -> datetime:
    return datetime.now(UTC)


def _open_lake(settings: BriefSettings) -> Any:
    from homelabnext.lake.cli import open_engine

    return open_engine(settings.lake, credential_ref=CREDENTIAL_REF, default_user=DEFAULT_USER)


def window_end(now: datetime, hour: int, day: date | None = None) -> datetime:
    """The end of the window of ``day`` (default: of the newest window that has ended)."""
    end = datetime.combine(day or now.astimezone(UTC).date(), time(hour), tzinfo=UTC)
    if end > now:
        if day is not None:
            raise SettingsError(f"the window of {day.isoformat()} has not ended yet")
        end -= timedelta(days=1)
    return end


def make_document(
    lake: Any, settings: BriefSettings, end: datetime, generated_at: datetime
) -> dict[str, Any]:
    """Each source is read on its own: a failed one fails its section, or its notice, only."""
    space = f"{settings.lake['catalog']}.{settings.lake.get('namespace', 'soc')}"
    spans = windows(end)
    sections: dict[str, Any] = {}
    try:
        found = [read_fired(lake, space, w, settings.fired) for w in spans]
        fired = build.fired_section(found, end, settings.fired)
        try:  # the detail of the cards: without it the cards stand
            shown = build.rules_shown(fired, found[0])
            alerts = read_alerts(lake, space, spans[0], settings.fired, shown)
            sections["fired"] = build.with_alerts(fired, alerts, settings.fired)
        except (SourceError, LakeError) as exc:
            print(f"hnx brief: the alerts were not read: {exc}", file=sys.stderr)
            sections["fired"] = build.without_alerts(fired, str(exc))
    except (SourceError, LakeError) as exc:
        sections["fired"] = build.failed(str(exc))
    try:
        seen = [read_senders(lake, space, w, settings.blind.max_names) for w in spans]
        sections["blind_spots"] = build.blind_section(seen, end, settings.blind)
    except (SourceError, LakeError) as exc:
        sections["blind_spots"] = build.failed(str(exc))
    return build.document(
        end=end,
        generated_at=generated_at,
        release=__version__,
        sections=sections,
        notices=read_notices(settings.notices),
    )


def _text(doc: dict[str, Any]) -> str:
    out = [f"Daily brief {doc['date']}", "", doc["summary"]["text"], "", "Needs you:"]
    out += [f"- {i['text']}" for i in doc["needs_you"]] or ["- nothing this brief can see"]
    for name, heading in words.NAMES.items():
        section = doc["sections"][name]
        out += ["", f"{heading}: {section['status'].replace('_', ' ')}"]
        for row in section.get("rows", ()):
            out.append(
                f"- {words.SEVERITY[row['severity_id']]} {row['title']} on "
                f"{words.where_text(row['hosts'], row['host'], row.get('host_names', ()))}: "
                f"{row['count_24h']} in 24 h, "
                f"{words.reading_text(row['reading'], row['trend'], row['first_in_window'])}"
            )
        for gone in section.get("silent", ()):
            out.append(f"- silent: {gone['name']}, last seen {gone['last_seen']}")
    # titles and names come from events: no control character reaches a terminal
    return "\n".join("".join(c for c in line if c.isprintable()) for line in out)


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx brief", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, text in (("write", "write the day's brief"), ("check", "load the settings"),
                       ("show", "one stored brief as text")):  # fmt: skip
        p = sub.add_parser(name, help=text)
        p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
        if name != "check":
            p.add_argument("--date", type=date.fromisoformat, help="the UTC date (YYYY-MM-DD)")
        if name == "write":
            p.add_argument("--now", type=iso_when, help="the clock (ISO 8601 with offset)")
            p.add_argument("--replace", action="store_true", help="overwrite a written date")
    return ap


def _write(ns: argparse.Namespace, settings: BriefSettings, open_lake: Callable,
           clock: Callable) -> int:  # fmt: skip
    now = ns.now or clock()
    end = window_end(now, settings.window_end_hour, ns.date)
    day = end.date().isoformat()
    replace = ns.replace
    if not replace and day in store.dates(settings.briefs_dir):
        # a brief that says a source could not be read is written again; a whole one, or a file
        # that cannot be read (BriefError, exit 2), is left as it is
        written = store.read(settings.briefs_dir, day)
        if not any(s["status"] == "failed" for s in written["sections"].values()):
            print(f"hnx brief: {day} is already written")
            return 0
        replace = True
    doc = make_document(open_lake(settings), settings, end, now)
    path = store.write(settings.briefs_dir, doc, replace=replace)
    if path is None:
        print(f"hnx brief: {day} is already written")
        return 0
    broken = [n for n, s in doc["sections"].items() if s["status"] == "failed"]
    print(f"hnx brief: wrote {path}")
    if broken:
        for name in broken:
            print(f"hnx brief: {name}: {doc['sections'][name]['error']}", file=sys.stderr)
        return 1
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    open_lake: Callable[[BriefSettings], Any] = _open_lake,
    clock: Callable[[], datetime] = _now,
) -> int:
    ns = _parser().parse_args(argv)
    try:
        settings = load_settings(ns.config)
        if ns.cmd == "write":
            return _write(ns, settings, open_lake, clock)
        if ns.cmd == "show":
            found = store.dates(settings.briefs_dir)
            day = ns.date.isoformat() if ns.date else (found[0] if found else "")
            if not day:
                print("hnx brief: no brief has been written yet", file=sys.stderr)
                return 1
            print(_text(store.read(settings.briefs_dir, day)))
        else:
            print("hnx brief: settings ok")
        return 0
    except (SettingsError, store.BriefError, LakeError) as exc:
        print(f"hnx brief: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"hnx brief: {exc.strerror or 'I/O error'}: {exc.filename or ''}", file=sys.stderr)
        return 2
    except Exception:
        traceback.print_exc()
        return 100
