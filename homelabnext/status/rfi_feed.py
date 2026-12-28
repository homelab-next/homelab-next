# SPDX-License-Identifier: Apache-2.0
"""The RFI feed: what is waiting in the vault, as one small JSON file for the hub's Kanban page.

The first Kanban column (``rfi``, "Open RFIs/Tasks") is not a register file: it mirrors the vault's
open tasks (``tasking/queue.md``) and its approved items that are not built yet
(``human/approved/``).  A *vault snapshot* (a directory with ``tasking/queue.md``,
``human/approved/``, ``human/completed/`` and ``proposed/``) is read by :func:`export_feed` into a
document of titles and metadata only (never a body), and :func:`load_feed` is the hub's side: it
judges that document and says, in words, why it cannot be trusted.  A column that cannot be
measured must never look like an empty one, so every failure is a :class:`FeedState` with
``ok=False`` and a reason.

``hnx status rfi-feed --snapshot DIR --out FILE [--prom FILE]`` is the exporter (run by a timer next
to the snapshot).  It also recounts the snapshot with a second, simpler pass and writes the
metrics gauges (text exposition format) an invariant reads: ``hnx_rfi_feed_items`` (what the feed carries),
``hnx_rfi_feed_snapshot_items`` (the recount), ``hnx_rfi_feed_count_difference`` (absolute
difference; absent whenever the measurement is not trustworthy, so the invariant reads "could
not measure" and not "pass"), ``hnx_rfi_feed_snapshot_age_seconds`` and
``hnx_rfi_feed_check_timestamp_seconds``.

The document, ``hnx-rfi-feed/1``::

    {"format": "hnx-rfi-feed/1", "generated_at": "2027-01-15T08:00:00Z",
     "snapshot": {"age_s": 120},
     "counts": {"tasks": 1, "approved": 2, "total": 3, "completion_filed": 1},
     "tasks": [{"id", "title", "created", "ltov"}],                     # soonest ltov first
     "approved": [{"file", "title", "agent", "date", "kind", "completion_filed"}]}  # oldest first

or, when the export failed, ``{"format", "generated_at", "error": "<why>"}``.  The snapshot's age is
the age of the snapshot directory itself (the vault edge sync builds the directory afresh and
swaps it in whole, so its modification time is the sync time).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import math
import os
import re
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import UniqueKeyStrDateLoader
from homelabnext.state import atomic_write_text

__all__ = [
    "FEED_FILE",
    "FORMAT",
    "FeedError",
    "FeedState",
    "export_feed",
    "load_feed",
    "main",
    "parse_iso",
    "recount",
]

FORMAT = "hnx-rfi-feed/1"
FEED_FILE = "rfi-feed.json"
MAX_FEED_BYTES = 8 * 1024 * 1024
#: the most items of one kind the hub keeps; a feed with more is "not measured", never cut
MAX_ITEMS = 10_000
MAX_TITLE = 300
#: front matter is read to its closing line, and no further than this
MAX_FRONT_MATTER_BYTES = 256 * 1024
MAX_QUEUE_BYTES = 16 * 1024 * 1024
#: the age past which the snapshot or the feed is too old to show (hub default and exporter default)
DEFAULT_STALE_AFTER_S = 2 * 3600
LTOV_MIN = dt.timedelta(hours=24)
LTOV_MAX = dt.timedelta(days=7)

_ITEM_HEADING = re.compile(r"^### ((?:RFI|TASK|HOLD)-\d{8}-\d{2})[ \t]*$", re.M)
_FIELD = re.compile(r"^-\s*(\w+):\s*(.*)$")
_CLOSED = re.compile(r"^(done|resolved|answered|closed)\b", re.I)
_FILE_DATE = re.compile(r"^(\d{4}-\d{2}-\d{2})-(.+)\.md$")
_APPROVED_REF = re.compile(r"(?:^|/)human/approved/([^/]+)$")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


class FeedError(Exception):
    """The snapshot could not be read; the message is what the page says."""


# --- reading the snapshot ----------------------------------------------------------------------


def _iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        out = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return out if out.tzinfo else out.replace(tzinfo=dt.UTC)


def _read_text(path: Path, limit: int) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(limit + 1)
    except OSError as exc:
        raise FeedError(f"{path.name} cannot be read: {exc.strerror or 'I/O error'}") from None
    if len(raw) > limit:
        raise FeedError(f"{path.name} is larger than {limit // (1024 * 1024)} MiB")
    return raw.decode("utf-8", "replace")


def _front_matter(path: Path) -> dict[str, Any]:
    """The YAML front matter of a vault note, and nothing of its body.  A note without one, or
    with one that does not close within the bound, is ``{}``; a front matter that is not valid
    YAML falls back to its single-line ``key: value`` fields."""
    try:
        with path.open("rb") as fh:
            head = fh.read(MAX_FRONT_MATTER_BYTES).decode("utf-8", "replace")
    except OSError:
        return {}
    if not head.startswith("---"):
        return {}
    end = head.find("\n---", 3)
    if end < 0:
        return {}
    raw = head[3:end]
    try:
        doc = yaml.load(raw, Loader=UniqueKeyStrDateLoader)
    except (yaml.YAMLError, RecursionError, ValueError):
        doc = None
    out: dict[str, Any] = dict(doc) if isinstance(doc, dict) else {}
    for key in ("title", "agent", "date", "type"):
        if not out.get(key):
            m = re.search(rf"^{key}:[ \t]*(.+?)[ \t]*$", raw, re.M)
            if m:
                out[key] = m.group(1).strip().strip("\"'")
    return out


def _text(value: Any, limit: int) -> str:
    if value is None or isinstance(value, (dict, list)):
        return ""
    return " ".join(str(value).split())[:limit]


def _blocks(queue_text: str) -> list[tuple[str, dict[str, str]]]:
    heads = list(_ITEM_HEADING.finditer(queue_text))
    out = []
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(queue_text)
        fields: dict[str, str] = {}
        for line in queue_text[m.end() : end].splitlines():
            fm = _FIELD.match(line)
            if fm and fm.group(1) not in fields:
                fields[fm.group(1)] = fm.group(2).strip()
        out.append((m.group(1), fields))
    return out


def _check_headings(queue_text: str) -> None:
    """A heading that looks like an item (a dated id) and that the item pattern misses means the
    queue's format changed: a failed measurement, never zero tasks."""
    if not re.search(r"(?m)^## Open tasks[ \t]*$", queue_text):
        # an empty or half-written file has no items either: without the section it is not a queue
        raise FeedError("tasking/queue.md has no '## Open tasks' section (empty or half-written)")
    loose = len(re.findall(r"(?m)^###[ \t]+\S*\d{8}\S*", queue_text))
    if loose > len(_ITEM_HEADING.findall(queue_text)):
        raise FeedError("tasking/queue.md has item headings this exporter does not recognise")


def _is_open(fields: Mapping[str, str]) -> bool:
    # anything that is not recognisably closed is open: an unknown status word must not hide an item
    return not _CLOSED.match(fields.get("status", "").strip())


def _ltov(fields: Mapping[str, str], now: float) -> tuple[dt.datetime, dt.datetime]:
    """``(created, effective ltov)`` by the queue's rules: missing or unreadable is created plus
    7 days; otherwise clamped to [created + 24 h, created + 7 d]."""
    created = parse_iso(fields.get("created")) or dt.datetime.fromtimestamp(now, dt.UTC)
    raw = parse_iso(fields.get("ltov") or fields.get("ltiov"))
    if raw is None:
        return created, created + LTOV_MAX
    return created, min(max(raw, created + LTOV_MIN), created + LTOV_MAX)


def _queue_text(snapshot: Path) -> str:
    path = snapshot / "tasking" / "queue.md"
    if not path.is_file():
        raise FeedError("tasking/queue.md is missing from the snapshot")
    return _read_text(path, MAX_QUEUE_BYTES)


def _approved_files(snapshot: Path) -> list[Path]:
    folder = snapshot / "human" / "approved"
    if not folder.is_dir():
        raise FeedError("human/approved/ is missing from the snapshot")
    try:
        # the folder's own README says what the folder is for: it is no item
        return sorted(
            p
            for p in folder.iterdir()
            if p.suffix == ".md" and p.name.lower() != "readme.md" and p.is_file()
        )
    except OSError as exc:
        raise FeedError(
            f"human/approved/ cannot be listed: {exc.strerror or 'I/O error'}"
        ) from None


def _completion_filed(snapshot: Path) -> set[str]:
    """File names of approved items that a completion request in ``proposed/`` lists under
    ``related:``.  Only front matter is read."""
    filed: set[str] = set()
    folder = snapshot / "proposed"
    if not folder.is_dir():
        return filed
    try:
        notes = sorted(p for p in folder.iterdir() if p.suffix == ".md" and p.is_file())
    except OSError as exc:
        raise FeedError(f"proposed/ cannot be listed: {exc.strerror or 'I/O error'}") from None
    for note in notes:
        fm = _front_matter(note)
        if _text(fm.get("type"), 40) != "completion-request":
            continue
        related = fm.get("related")
        for ref in related if isinstance(related, list) else []:
            m = _APPROVED_REF.search(str(ref).strip())
            if m:
                filed.add(m.group(1))
    return filed


def _snapshot_age(snapshot: Path, now: float) -> int:
    try:
        return max(0, int(now - snapshot.stat().st_mtime))
    except OSError as exc:
        raise FeedError(f"the snapshot cannot be read: {exc.strerror or 'I/O error'}") from None


def export_feed(snapshot: Path | str, now: float) -> dict[str, Any]:
    """The feed document for ``snapshot`` at ``now``; :class:`FeedError` when it cannot be read.
    A missing ``tasking/queue.md`` or ``human/approved/`` is a failed measurement, never zero."""
    snap = Path(snapshot)
    if not snap.is_dir():
        raise FeedError("the snapshot directory is missing or not a directory")
    age = _snapshot_age(snap, now)
    queue = _queue_text(snap)
    _check_headings(queue)
    files = _approved_files(snap)
    filed = _completion_filed(snap)

    tasks = []
    for tid, fields in _blocks(queue):
        if not _is_open(fields):
            continue
        created, ltov = _ltov(fields, now)
        tasks.append(
            (
                ltov,
                {
                    "id": tid,
                    "title": _text(fields.get("action"), MAX_TITLE) or tid,
                    "created": created.isoformat(),
                    "ltov": ltov.isoformat(),
                },
            )
        )
    tasks.sort(key=lambda t: (t[0], t[1]["id"]))

    approved = []
    for path in files:
        fm = _front_matter(path)
        m = _FILE_DATE.match(path.name)
        slug = m.group(2) if m else path.stem
        date = _text(fm.get("date"), 20)[:10]
        if not _DATE.fullmatch(date):
            date = m.group(1) if m else ""
        approved.append(
            {
                "file": path.name,
                "title": _text(fm.get("title"), MAX_TITLE) or slug.replace("-", " "),
                "agent": _text(fm.get("agent"), 60) or "unknown",
                "date": date,
                "kind": _text(fm.get("type"), 40),
                "completion_filed": path.name in filed,
            }
        )
    # oldest first; an undated item sorts last (missing is not "most overdue")
    approved.sort(key=lambda a: (a["date"] == "", a["date"], a["file"]))

    n_filed = sum(1 for a in approved if a["completion_filed"])
    return {
        "format": FORMAT,
        "generated_at": _iso(now),
        "snapshot": {"age_s": age},
        "counts": {
            "tasks": len(tasks),
            "approved": len(approved),
            "total": len(tasks) + len(approved),
            "completion_filed": n_filed,
        },
        "tasks": [t for _, t in tasks],
        "approved": approved,
    }


def recount(snapshot: Path | str) -> tuple[int, int]:
    """``(approved files, open tasks)`` of a snapshot by a second, plainer pass: a count of the
    ``.md`` files in ``human/approved/`` (its README aside) and of the queue's item headings whose
    block does not carry a closed status.  The invariant compares this with the feed."""
    snap = Path(snapshot)
    approved = len(_approved_files(snap))
    text = _queue_text(snap)
    parts = re.split(r"(?m)^### (?=(?:RFI|TASK|HOLD)-\d{8}-\d{2}[ \t]*$)", text)[1:]
    tasks = 0
    for part in parts:
        status = re.search(r"(?m)^-\s*status:\s*(.*)$", part)
        if not (status and _CLOSED.match(status.group(1).strip())):
            tasks += 1
    return approved, tasks


# --- the hub's side ----------------------------------------------------------------------------


@dataclass(frozen=True)
class FeedState:
    """What the hub knows of the feed.  ``ok`` False means "not measured" and ``reason`` says why;
    ``age_s`` is the age of the *content*: the feed's age plus the snapshot's age when it was
    made (None when unknown)."""

    ok: bool
    reason: str = ""
    age_s: float | None = None
    generated_at: str = ""
    tasks: tuple[Mapping[str, str], ...] = field(default_factory=tuple)
    approved: tuple[Mapping[str, Any], ...] = field(default_factory=tuple)

    @property
    def total(self) -> int:
        return len(self.tasks) + len(self.approved)

    @property
    def completion_filed(self) -> int:
        return sum(1 for a in self.approved if a.get("completion_filed"))


def _not_measured(reason: str, age_s: float | None = None, generated_at: str = "") -> FeedState:
    return FeedState(False, reason, age_s, generated_at)


def _clean_tasks(items: Sequence[Any]) -> tuple[Mapping[str, str], ...]:
    out = []
    for it in items:
        if isinstance(it, Mapping) and it.get("id"):
            out.append(
                {
                    "id": _text(it.get("id"), 40),
                    "title": _text(it.get("title"), MAX_TITLE),
                    "created": _text(it.get("created"), 40),
                    "ltov": _text(it.get("ltov"), 40),
                }
            )
    return tuple(out)


def _clean_approved(items: Sequence[Any]) -> tuple[Mapping[str, Any], ...]:
    out = []
    for it in items:
        name = os.path.basename(_text(it.get("file"), 200)) if isinstance(it, Mapping) else ""
        if name:
            out.append(
                {
                    "file": name,
                    "title": _text(it.get("title"), MAX_TITLE),
                    "agent": _text(it.get("agent"), 60),
                    "date": _text(it.get("date"), 20),
                    "kind": _text(it.get("kind"), 40),
                    "completion_filed": it.get("completion_filed") is True,
                }
            )
    return tuple(out)


def _human(seconds: float) -> str:
    h, m = divmod(int(seconds) // 60, 60)
    return f"{h // 24}d {h % 24}h" if h >= 24 else f"{h}h {m}m"


def load_feed(
    path: Path | str, now: float, *, stale_after_s: float = DEFAULT_STALE_AFTER_S
) -> FeedState:
    """Read and judge the feed at ``path``.  Missing, unreadable, malformed, an error document, an
    item count above :data:`MAX_ITEMS`, or content older than ``stale_after_s``: not measured."""
    p = Path(path)
    try:
        size = p.stat().st_size
    except FileNotFoundError:
        return _not_measured(f"{p.name} not found in the register directory")
    except OSError as exc:
        return _not_measured(f"{p.name} cannot be read: {exc.strerror or 'I/O error'}")
    if size > MAX_FEED_BYTES:
        return _not_measured(f"{p.name} is too large ({size} bytes)")
    try:
        with p.open("rb") as fh:
            raw = fh.read(MAX_FEED_BYTES + 1)
    except OSError as exc:
        return _not_measured(f"{p.name} cannot be read: {exc.strerror or 'I/O error'}")
    if len(raw) > MAX_FEED_BYTES:
        return _not_measured(f"{p.name} is too large")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return _not_measured(f"{p.name} is not valid JSON")
    if not isinstance(doc, dict):
        return _not_measured(f"{p.name} is not a JSON object")
    if doc.get("format") != FORMAT:
        return _not_measured(f"{p.name} has an unknown format (want {FORMAT})")
    gen = parse_iso(doc.get("generated_at"))
    if gen is None:
        return _not_measured(f"{p.name} has no readable generated_at")
    if gen.timestamp() - now > 300:
        return _not_measured(
            f"{p.name} is dated in the future (generated_at {_text(doc.get('generated_at'), 40)})"
        )
    feed_age = max(0.0, now - gen.timestamp())
    generated_at = _text(doc.get("generated_at"), 40)
    if "error" in doc:
        # no age: the document's own time is when the failure was noted, not the age of any data
        return _not_measured(
            f"the feed reports: {_text(doc['error'], 300) or 'an unnamed error'}",
            generated_at=generated_at,
        )
    counts, tasks, approved = doc.get("counts"), doc.get("tasks"), doc.get("approved")
    if not isinstance(counts, dict):
        return _not_measured(f"{p.name} has no counts object", feed_age, generated_at)
    if not isinstance(tasks, list):
        return _not_measured(f"{p.name} has no tasks list", feed_age, generated_at)
    if not isinstance(approved, list):
        return _not_measured(f"{p.name} has no approved list", feed_age, generated_at)
    snap = doc.get("snapshot")
    snap_age = snap.get("age_s") if isinstance(snap, dict) else None
    if (
        not isinstance(snap_age, (int, float))
        or isinstance(snap_age, bool)
        or not math.isfinite(snap_age)
        or snap_age < 0
    ):
        return _not_measured(
            f"{p.name} does not say how old the snapshot was", feed_age, generated_at
        )
    age = feed_age + float(snap_age)
    for key, items in (("tasks", tasks), ("approved", approved)):
        n = counts.get(key)
        if not isinstance(n, int) or isinstance(n, bool) or n != len(items):
            return _not_measured(
                f"{p.name} counts.{key} does not match its {key} list (the file is damaged or cut)",
                age,
                generated_at,
            )
    if len(tasks) > MAX_ITEMS or len(approved) > MAX_ITEMS:
        return _not_measured(
            f"{p.name} carries more than {MAX_ITEMS} items of one kind, more than the hub keeps",
            age,
            generated_at,
        )
    if feed_age > stale_after_s:
        return _not_measured(
            f"the feed was made {_human(feed_age)} ago, older than the {_human(stale_after_s)} "
            "limit (the export or the push stopped)",
            age,
            generated_at,
        )
    if age > stale_after_s:
        return _not_measured(
            f"the vault snapshot behind the feed is {_human(age)} old, older than the "
            f"{_human(stale_after_s)} limit (the vault sync stopped)",
            age,
            generated_at,
        )
    kept_tasks, kept_approved = _clean_tasks(tasks), _clean_approved(approved)
    if len(kept_tasks) != len(tasks) or len(kept_approved) != len(approved):
        return _not_measured(
            f"{p.name} has entries that are not items (dropped, so the count would be wrong)",
            age,
            generated_at,
        )
    return FeedState(True, "", age, generated_at, kept_tasks, kept_approved)


# --- the exporter ------------------------------------------------------------------------------


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, text, mode=0o644)


def _prom(
    now: float, items: int | None, recounted: int | None, age: int | None, diff_ok: bool
) -> str:
    rows = [
        ("hnx_rfi_feed_check_timestamp_seconds", "When the exporter last ran.", int(now)),
    ]
    if items is not None:
        rows.append(
            ("hnx_rfi_feed_items", "Open tasks plus approved items the feed carries.", items)
        )
    if recounted is not None:
        rows.append(
            (
                "hnx_rfi_feed_snapshot_items",
                "The same count taken again from the snapshot.",
                recounted,
            )
        )
    if age is not None:
        rows.append(("hnx_rfi_feed_snapshot_age_seconds", "Age of the vault snapshot.", age))
    if diff_ok and items is not None and recounted is not None:
        rows.append(
            (
                "hnx_rfi_feed_count_difference",
                "Absolute difference of the two counts; absent when the measurement is not trustworthy.",
                abs(items - recounted),
            )
        )
    return "".join(f"# HELP {n} {h}\n# TYPE {n} gauge\n{n} {v}\n" for n, h, v in rows)


def main(argv: Sequence[str] | None = None, *, clock: Callable[[], float] = time.time) -> int:
    ap = argparse.ArgumentParser(
        prog="hnx status rfi-feed",
        description="export the vault snapshot's open tasks and approved items as one JSON file "
        "(titles and metadata only) for the hub's Kanban page",
    )
    ap.add_argument("--snapshot", required=True, help="the vault snapshot directory")
    ap.add_argument("--out", required=True, help="the feed file to write (by rename)")
    ap.add_argument("--prom", help="also write the check's metrics gauges to this file")
    ap.add_argument(
        "--stale-after",
        type=int,
        default=DEFAULT_STALE_AFTER_S,
        metavar="SECONDS",
        help="a snapshot older than this is not measurable: no difference gauge (default 7200)",
    )
    args = ap.parse_args(argv)
    now = clock()
    out = Path(args.out)
    rc, items, recounted, age, diff_ok = 0, None, None, None, False
    try:
        feed = export_feed(args.snapshot, now)
        items, age = feed["counts"]["total"], feed["snapshot"]["age_s"]
        _write_atomic(out, json.dumps(feed, indent=1, ensure_ascii=False) + "\n")
        # check what was written, against the snapshot as it is now; a recount that fails leaves
        # the good feed in place and the difference gauge unwritten
        written = load_feed(out, now, stale_after_s=args.stale_after)
        if written.ok:
            items = written.total
        else:
            print(
                f"hnx status rfi-feed: the feed just written is not usable: {written.reason}",
                file=sys.stderr,
            )
            rc, items = 1, None
        try:
            approved_n, tasks_n = recount(args.snapshot)
            recounted = approved_n + tasks_n
            diff_ok = written.ok and age <= args.stale_after
        except FeedError as exc:
            print(f"hnx status rfi-feed: recount failed: {exc}", file=sys.stderr)
            rc = 1
    except FeedError as exc:
        print(f"hnx status rfi-feed: {exc}", file=sys.stderr)
        rc = 1
        doc = {"format": FORMAT, "generated_at": _iso(now), "error": str(exc)[:300]}
        try:
            _write_atomic(out, json.dumps(doc, indent=1) + "\n")
        except OSError as werr:
            print(f"hnx status rfi-feed: cannot write {out.name}: {werr.strerror}", file=sys.stderr)
    except Exception as exc:  # anything else: say so in the file, never leave old numbers standing
        print(f"hnx status rfi-feed: unexpected {type(exc).__name__}: {exc}", file=sys.stderr)
        rc, items, recounted, age, diff_ok = 1, None, None, None, False
        with contextlib.suppress(OSError):
            _write_atomic(
                out,
                json.dumps(
                    {
                        "format": FORMAT,
                        "generated_at": _iso(now),
                        "error": f"unexpected {type(exc).__name__}",
                    }
                )
                + "\n",
            )
    if args.prom:
        try:
            _write_atomic(Path(args.prom), _prom(now, items, recounted, age, diff_ok))
        except OSError as exc:
            print(
                f"hnx status rfi-feed: cannot write {args.prom}: {exc.strerror or exc}",
                file=sys.stderr,
            )
            rc = 1
    return rc
