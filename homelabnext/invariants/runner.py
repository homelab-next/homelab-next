# SPDX-License-Identifier: Apache-2.0
"""Run criteria, merge results, and page on NEWLY red criteria only.

Exit semantics for an ``observable`` command:
    0        pass (and, if ``expect_regex`` is set, the output matches it)
    1..99    fail
    >=100    could not measure (``error``): the check itself is broken or its target unreachable.
             This is neither a pass nor a fail; collapsing it into either is how a control
             turns decorative.
    timeout  error
    signal   error (killed by a signal: a negative return code; the check did not finish)

Overall runner exit: 1 if anything failed, else 100 if anything could not be measured, else 0,
judged over the criteria this run executed (``--only`` carries the others' last results into
the document without letting them decide the exit code).

The command runs through ``Context.run`` (injectable, so tests never spawn real tools).

Evidence longer than ``EVIDENCE_MAX`` keeps its start and its end (a check that prints what failed
first and a status object after it keeps the failures; one that ends with the error keeps that).
A page says what broke in words: the criterion's statement, then the first plain lines of its
evidence (the failing lines), never a fixed-width slice of whatever was printed, and stays under
``PAGE_MAX_BYTES`` so a notify service with a small message limit does not refuse it.

An observable is a command line that is executed: the register file it comes from is trusted
input (SECURITY.md, "Trusted inputs").
"""

from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import time
from collections.abc import Callable, Collection, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .api import ERROR, FAIL, PASS, SKIP, Context, Registry

__all__ = [
    "EXIT_COULD_NOT_MEASURE",
    "EXIT_FAIL",
    "EXIT_PASS",
    "RESULTS_SCHEMA",
    "Ring",
    "diff_state",
    "load_state",
    "metrics_text",
    "overall_exit",
    "page_body",
    "page_changes",
    "run_criteria",
    "save_state",
    "standing_body",
    "standing_rows",
    "write_metrics",
]

EXIT_PASS, EXIT_FAIL, EXIT_COULD_NOT_MEASURE = 0, 1, 100
RESULTS_SCHEMA = "homelabnext.invariants.results/1"
#: the evidence of a criterion a host's unit names and does not run
NOT_ON_HOST = "not run on hosts: its check reads the source tree and runs from a checkout"
EVIDENCE_MAX = 4000
EVIDENCE_HEAD = 3200
DEFAULT_TIMEOUT = 120
RED = (FAIL, ERROR)
#: a page's body in bytes: well under the 4 KiB at which a notify service refuses a plain message
PAGE_MAX_BYTES = 3000
PAGE_STATEMENT_MAX = 240
PAGE_LINES = 4
PAGE_LINE_MAX = 220
_TAG = re.compile(r"^\[(?:exit \d+|killed by signal \d+)\] ")
_CUT = "\n[... {n} characters cut ...]\n"


def clip_evidence(text: str) -> str:
    """``text`` within ``EVIDENCE_MAX``: whole when it fits, else its start and its end."""
    if len(text) <= EVIDENCE_MAX:
        return text
    cut = _CUT.format(n=len(text) - EVIDENCE_MAX)
    return text[:EVIDENCE_HEAD] + cut + text[-(EVIDENCE_MAX - EVIDENCE_HEAD - len(cut)) :]


def _is_data(line: str) -> bool:
    """A line of a serialized object (or the cut marker), not a sentence a person reads."""
    line = _TAG.sub("", line).strip()
    return (
        not line
        or line[0] in '{["}]'
        or line[-1] in "{[,"
        or line.startswith("[... ")
        or len(re.findall(r'"\s*:\s', line)) >= 2  # the middle of an object, cut anywhere
        or bool(re.match(r'^[\w.-]*"\s*:', line))  # ... or cut mid-key
    )


def evidence_lines(evidence: str) -> list[str]:
    """The first lines of ``evidence`` worth paging: its plain lines, or, when it has none (a check
    that prints only an object), its start."""
    lines = [ln.strip() for ln in evidence.splitlines() if ln.strip()]
    plain = [ln for ln in lines if not _is_data(ln)]
    picked = plain[:PAGE_LINES] if plain else [evidence.strip()[:PAGE_LINE_MAX]]
    out = [
        ln if len(ln) <= PAGE_LINE_MAX else ln[: PAGE_LINE_MAX - 3] + "..." for ln in picked if ln
    ]
    if len(plain) > PAGE_LINES:
        out.append(f"(+{len(plain) - PAGE_LINES} more lines in the results)")
    return out


def page_body(
    ids: list[str], results: Mapping[str, dict], statements: Mapping[str, str] | None = None
) -> str:
    """The 'newly broken' page: for each criterion its id, status and statement, then its failing
    lines; within ``PAGE_MAX_BYTES``, every id named even when the detail no longer fits."""
    statements = statements or {}
    blocks, short = [], []
    for i in ids:
        said = " ".join(str(statements.get(i) or "").split())
        if len(said) > PAGE_STATEMENT_MAX:
            said = said[: PAGE_STATEMENT_MAX - 3] + "..."
        head = f"{i} {results[i]['status']}" + (f": {said}" if said else "")
        blocks.append(
            "\n".join([head, *("  " + ln for ln in evidence_lines(results[i]["evidence"]))])
        )
        short.append(head if len(head) <= 100 else head[:97] + "...")

    def fits(parts: list[str]) -> bool:
        return len("\n".join(parts).encode("utf-8")) <= PAGE_MAX_BYTES

    def more(rest: list[str]) -> list[str]:
        return [f"and {len(rest)} more: " + ", ".join(rest)] if rest else []

    parts: list[str] = []
    for n in range(len(ids)):
        # the richest form that still leaves room to name every criterion after this one
        form = next(
            (f for f in (blocks[n], short[n]) if fits([*parts, f, *more(ids[n + 1 :])])), None
        )
        if form is None:
            parts += more(ids[n:])
            break
        parts.append(form)
    body = "\n".join(parts).encode("utf-8")[:PAGE_MAX_BYTES]
    return body.decode("utf-8", "ignore")


def _own_hnx(observable: str) -> str:
    """An observable that starts with a bare ``hnx`` runs this very ``hnx``: a unit's PATH does
    not hold the runtime's directory.  ``-P`` keeps the working directory off the import path."""
    first, sep, rest = observable.lstrip().partition(" ")
    if first != "hnx" or not sep:
        return observable
    return f"{shlex.quote(sys.executable)} -P -m homelabnext.cli {rest}"


def _command_result(c: dict, ctx: Context):
    tmo = int(c.get("timeout") or DEFAULT_TIMEOUT)
    try:
        rc, out = ctx.run(["bash", "-o", "pipefail", "-c", _own_hnx(c["observable"])], tmo)
    except subprocess.TimeoutExpired:
        return ERROR, f"timeout after {tmo}s"
    except (OSError, UnicodeDecodeError) as ex:  # it did not run, or its answer cannot be read
        return ERROR, f"could not run: {type(ex).__name__}: {ex}"
    out = (out or "").strip()
    if rc < 0:
        return ERROR, f"[killed by signal {-rc}] " + (out or "check did not finish")
    if rc >= 100:
        return ERROR, f"[exit {rc}] " + (out or "check could not measure")
    if rc != 0:
        return FAIL, f"[exit {rc}] {out}".strip()
    rx = c.get("expect_regex")
    if rx and not re.search(rx, out):
        return FAIL, f"exit 0 but output does not match /{rx}/: {out}"
    return PASS, out


def _plugin_result(c: dict, ctx: Context, registry: Registry):
    chk = registry.get(c["plugin"])
    if chk is None:
        return ERROR, f"no plugin registered for {c['plugin']}"
    try:
        r = chk.fn(ctx)
        return r.status, r.evidence
    except Exception as ex:
        return ERROR, f"{type(ex).__name__}: {ex}"


def run_criteria(
    criteria: list[dict],
    ctx: Context,
    registry: Registry | None = None,
    *,
    only: set[str] | None = None,
    fast: bool = False,
    clock: Callable[[], dt.datetime] | None = None,
    timer: Callable[[], float] = time.monotonic,
    previous: dict | None = None,
    skip: set[str] | None = None,
    not_on_host: Collection[str] = (),
    jobs: int = 1,
) -> dict:
    """Execute runnable criteria and return a results document.

    ``previous`` (an earlier results doc) is merged for criteria not run (``only``) and supplies
    ``checked_at`` stability: a criterion's ``checked_at`` only advances when its status or
    evidence changes, so an unchanged re-run produces an identical document. A previous result
    whose criterion is no longer in ``criteria`` is dropped, never carried forward. ``skip``
    names criteria not to execute this run; ``not_on_host`` names criteria a host cannot run,
    which the results say by name (status ``skip``).

    With ``jobs`` above 1 that many commands run side by side (plugins still run here, one after
    another, beside them); the document is the one a serial run gives, but for the durations.
    """
    registry = registry or Registry()
    clock = clock or (lambda: dt.datetime.now(dt.UTC))
    now = clock().replace(microsecond=0).isoformat()
    current = {c["id"] for c in criteria}
    prev = {i: r for i, r in (previous or {}).get("results", {}).items() if i in current}
    results = dict(prev) if only else {}

    def runs(c: dict) -> bool:
        if (only and c["id"] not in only) or (skip and c["id"] in skip):
            return False
        ev = c.get("evidence")
        if ev not in ("auto", "plugin"):
            return False
        slow = c.get("slow") or (
            registry.get(c.get("plugin", "")) and registry.get(c["plugin"]).slow
        )
        return not (fast and slow)

    def measure(c: dict) -> tuple[str, str, float]:
        t0 = timer()
        if c["id"] in not_on_host:
            status, text = SKIP, NOT_ON_HOST
        elif c["evidence"] == "auto":
            status, text = _command_result(c, ctx)
        else:
            status, text = _plugin_result(c, ctx, registry)
        return status, clip_evidence(text), round(timer() - t0, 1)

    todo = [c for c in criteria if runs(c)]
    pool = ThreadPoolExecutor(max_workers=max(jobs, 1))
    try:
        ahead = {
            c["id"]: pool.submit(measure, c)
            for c in todo
            if jobs > 1 and c["evidence"] == "auto" and c["id"] not in not_on_host
        }
        # all the rest first: in register order, a command waited for would hold a later plugin back
        here = {c["id"]: measure(c) for c in todo if c["id"] not in ahead}
        for c in todo:
            status, text, took = ahead[c["id"]].result() if c["id"] in ahead else here[c["id"]]
            old = prev.get(c["id"], {})
            same = old.get("status") == status and old.get("evidence") == text
            results[c["id"]] = {
                "status": status,
                "evidence": text,
                "duration_s": took,
                "checked_at": old["checked_at"] if same else now,
            }
    finally:
        pool.shutdown(cancel_futures=True)  # an interrupt starts none of the commands still queued
    return {"schema": RESULTS_SCHEMA, "last_run": now[:10], "results": results}


def overall_exit(results_doc: dict, ids: set[str] | None = None) -> int:
    """The runner's exit code, over ``ids`` (the criteria this run executed) when given, else
    over every result in the document."""
    res = results_doc["results"]
    sts = [r["status"] for i, r in res.items() if ids is None or i in ids]
    if FAIL in sts:
        return EXIT_FAIL
    return EXIT_COULD_NOT_MEASURE if ERROR in sts else EXIT_PASS


def metrics_text(results_doc: dict, ended: dt.datetime) -> str:
    """The run as a metrics textfile, for a document whose every result is this run's (the caller
    sees to that).  Only the criterion's id is a label: no statement, evidence or owner leaves.

    ``pass`` has a line only for a criterion that was measured (PASS or FAIL); one that could not be
    measured (ERROR, or a plugin's SKIP) is ``measured 0`` and counts as neither good nor bad.  The
    timestamp is last, so a file cut short lacks it."""
    results = sorted(results_doc["results"].items())

    def family(name: str, text: str, samples: list[str]) -> list[str]:
        return [f"# HELP {name} {text}", f"# TYPE {name} gauge", *samples]

    lines = family(
        "hnx_lab_check_pass",
        "1 the check passed, 0 it failed; absent when it could not measure.",
        [
            f'hnx_lab_check_pass{{check="{i}"}} {int(r["status"] == PASS)}'
            for i, r in results
            if r["status"] in (PASS, FAIL)
        ],
    )
    lines += family(
        "hnx_lab_check_measured",
        "1 the check measured, 0 it could not.",
        [
            f'hnx_lab_check_measured{{check="{i}"}} {int(r["status"] in (PASS, FAIL))}'
            for i, r in results
        ],
    )
    lines += family(
        "hnx_lab_checks_run_timestamp_seconds",
        "End of the run that wrote this file.",
        [f"hnx_lab_checks_run_timestamp_seconds {int(ended.timestamp())}"],
    )
    return "\n".join(lines) + "\n"


def write_metrics(path, text: str) -> None:
    """``text`` as the whole of ``path``, mode 0644 (the exporter is another account).

    In place, not by rename: the unit may write this one file and not its directory, which others
    share.  So a symlink or a pipe put there is refused, never followed or waited on.  Written over
    the old text in one call and cut to its length after, so the file is never empty in between."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags, 0o644)
    try:
        if os.fstat(fd).st_mode & 0o777 != 0o644:
            os.fchmod(fd, 0o644)  # the unit's umask made it narrower
        data = text.encode()
        if os.write(fd, data) != len(data):
            raise OSError("short write")
        os.ftruncate(fd, len(data))
    finally:
        os.close(fd)


def diff_state(prev: dict[str, str], results_doc: dict) -> tuple[list[str], list[str]]:
    """(newly_red, recovered) comparing the last-seen status per id with the current one.

    Newly red = red now, and not red before (absent counts as not red, so a brand-new failing
    criterion pages once). Recovered = red before, passing now. fail<->error is neither: the
    criterion was already red, so the standing set is never re-paged.
    """
    cur = {i: r["status"] for i, r in results_doc["results"].items()}
    newly = sorted(i for i, s in cur.items() if s in RED and prev.get(i) not in RED)
    rec = sorted(i for i, s in cur.items() if s == PASS and prev.get(i) in RED)
    return newly, rec


def load_state(path) -> dict[str, str]:
    p = pathlib.Path(path)
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {}


def save_state(path, prev: dict[str, str], results_doc: dict) -> None:
    """Persist statuses (atomically). Skip results do not overwrite a known status."""
    merged = dict(prev)
    for i, r in results_doc["results"].items():
        if r["status"] != SKIP:
            merged[i] = r["status"]
    from homelabnext.state import atomic_write_text

    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(p, json.dumps(merged, indent=2, sort_keys=True) + "\n")


STANDING_TITLE = "Invariants still red"
_SINCE_KEY = "red_since"
_DIGEST_KEY = "digest_at"


def _since_path(state_path) -> pathlib.Path:
    return pathlib.Path(str(state_path) + ".standing")


def _load_since(state_path) -> dict:
    try:
        doc = json.loads(_since_path(state_path).read_text())
    except (OSError, ValueError):
        return {_SINCE_KEY: {}}
    if not isinstance(doc, dict) or not isinstance(doc.get(_SINCE_KEY), dict):
        return {_SINCE_KEY: {}}
    return doc


def _age_text(seconds: int) -> str:
    days, rest = divmod(max(seconds, 0), 86400)
    hours = rest // 3600
    return f"{days}d {hours}h" if days else f"{hours}h"


def standing_rows(
    results_doc: dict, since: Mapping[str, str], now: dt.datetime, min_age_s: int
) -> list[tuple[str, str, int]]:
    """``(id, status, age_s)`` of every criterion red for at least ``min_age_s``, oldest first.

    ``since`` is when each id was first seen red (an id with no entry is red from ``now``)."""
    rows = []
    for i, r in results_doc["results"].items():
        if r["status"] not in RED:
            continue
        try:
            first = dt.datetime.fromisoformat(since[i])
        except (KeyError, ValueError, TypeError):
            continue
        age = int((now - first).total_seconds())
        if age >= min_age_s:
            rows.append((i, r["status"], age))
    return sorted(rows, key=lambda x: (-x[2], x[0]))


def standing_body(
    rows: list[tuple[str, str, int]], statements: Mapping[str, str] | None = None
) -> str:
    """The standing-red digest: one line per criterion with its age, within ``PAGE_MAX_BYTES``."""
    statements = statements or {}
    lines = []
    for i, status, age in rows:
        said = " ".join(str(statements.get(i) or "").split())
        if len(said) > PAGE_STATEMENT_MAX:
            said = said[: PAGE_STATEMENT_MAX - 3] + "..."
        lines.append(f"{i} {status} for {_age_text(age)}" + (f": {said}" if said else ""))
    parts: list[str] = []
    for n, ln in enumerate(lines):
        rest = lines[n + 1 :]
        tail = [f"and {len(rest)} more: " + ", ".join(r[0] for r in rows[n + 1 :])] if rest else []
        if len("\n".join([*parts, ln, *tail]).encode("utf-8")) > PAGE_MAX_BYTES:
            parts.append(f"and {len(lines) - n} more: " + ", ".join(r[0] for r in rows[n:]))
            break
        parts.append(ln)
    return "\n".join(parts).encode("utf-8")[:PAGE_MAX_BYTES].decode("utf-8", "ignore")


@dataclass(frozen=True)
class Ring:
    """The criteria (``ids``) whose red goes to a second ``sender``, on the channel named ``channel``.

    What that channel has been told is kept beside the state file (``<state>.ring``) and counts
    for that channel only: under another name every listed criterion that is red is told again.
    So it is when the state file does not know that red: every doubt rings."""

    ids: Collection[str]
    sender: Callable[[str, str], None]
    channel: str


def _ring_path(state_path) -> pathlib.Path:
    return pathlib.Path(str(state_path) + ".ring")


def _load_told(state_path, ring: Ring) -> set[str]:
    """The listed ids whose present red the ring channel knows.  In doubt none: it is told again."""
    try:
        doc = json.loads(_ring_path(state_path).read_text())
        return set(doc["told"]) if doc["channel"] == ring.channel else set()
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def _save_told(state_path, ring: Ring, told: set[str]) -> None:
    from homelabnext.state import atomic_write_text

    path = _ring_path(state_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"channel": ring.channel, "told": sorted(told)}
    atomic_write_text(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")


def _ring_changes(
    results_doc: dict, prev: Mapping[str, str], state_path, ring: Ring, statements, baseline: bool
) -> tuple[set[str], Exception | None]:
    """Tell the ring channel its listed reds it does not know yet: ``(still owed, what failed)``."""
    res = results_doc["results"]
    # one that passes is forgotten at once, also when its recovery cannot be posted: its next red rings
    told = {
        i
        for i in _load_told(state_path, ring)
        if prev.get(i) in RED and res.get(i, {"status": SKIP})["status"] != PASS
    }
    owed = sorted(i for i in ring.ids if i in res and res[i]["status"] in RED and i not in told)
    failed = None
    if owed and not baseline:
        try:
            ring.sender("Invariant newly broken", page_body(owed, res, statements))
        except Exception as ex:
            # type only: a command's error repeats the whole page
            print(
                f"[invariants] not delivered to {ring.channel} ({type(ex).__name__}), "
                f"owed for the next run: {', '.join(owed)}",
                file=sys.stderr,
            )
            failed = ex
    if failed is None:
        told, owed = told | set(owed), []
    try:
        _save_told(state_path, ring, told)
    except OSError as ex:
        failed = failed or ex
    return set(owed), failed


def page_changes(
    results_doc: dict,
    state_path,
    sender: Callable[[str, str], None],
    *,
    baseline: bool = False,
    statements: Mapping[str, str] | None = None,
    standing_after_s: int | None = None,
    standing_every_s: int = 86400,
    now: dt.datetime | None = None,
    seat: Collection[str] = (),
    ring: Ring | None = None,
) -> tuple[list[str], list[str]]:
    """Send at most one 'newly broken' and one 'recovered' message, then persist state.

    ``statements`` (criterion id to its statement) goes into the 'newly broken' page, so the
    page says what is no longer true, not only an id (:func:`page_body`).

    ``sender(title, body)`` is injected (a fake in tests, an ntfy/webhook/mail adapter live).
    State is saved only AFTER a successful send, so a failed page is retried next run rather
    than lost. ``baseline=True`` records the current state without paging (first adoption).

    A criterion that stays red is never re-paged above, which is how a standing red gets ignored.
    ``standing_after_s`` (off when None) adds one more page, "Invariants still red", at most once
    per ``standing_every_s``: every criterion red for at least that long, with its age, oldest
    first.  The time each was first seen red is kept beside the state file (``<state>.standing``).

    ``seat`` holds the ids of the criteria with ``route: seat``: they are left out of all three
    messages.  Their status is still kept in the state and the standing file, and the return value
    still lists them.

    ``ring`` (off when None) gives some criteria a channel of their own: their 'newly broken' goes
    to ``ring.sender`` instead, one message, and everything else about them (recovered, still red)
    stays with ``sender``.  Each channel owes its own set: the ring post goes first, a failed one
    keeps back only its own criteria, and it is raised after the rest was sent and saved.  A listed
    criterion is told here even when it is also in ``seat``.
    """
    prev = load_state(state_path)
    newly, rec = diff_state(prev, results_doc)
    own: Collection[str] = ()
    unsaid: set[str] = set()
    ring_failed = None
    if ring is not None:
        own = ring.ids
        seat = set(seat) - set(own)
        unsaid, ring_failed = _ring_changes(
            results_doc, prev, state_path, ring, statements, baseline
        )
        known = {
            i: r
            for i, r in results_doc["results"].items()
            if i in own and i not in unsaid and r["status"] in RED
        }
        try:  # before the other channel is tried: a failure there would ring these again
            save_state(state_path, prev, {"results": known})
        except OSError as ex:
            ring_failed = ring_failed or ex
    clock = (now or dt.datetime.now(dt.UTC)).replace(microsecond=0)
    digest_due, standing = False, None
    if standing_after_s is not None:
        standing = _load_since(state_path)
        since = standing[_SINCE_KEY]
        for i, r in results_doc["results"].items():
            if r["status"] in RED:
                # first seen: the result's own checked_at (it moves only when status or evidence
                # change, so it never overstates how long the criterion has been red)
                since.setdefault(i, str(r.get("checked_at") or clock.isoformat()))
            elif r["status"] == PASS:
                since.pop(i, None)  # a skipped result says nothing: keep what is known
        for i in [i for i in since if i not in results_doc["results"]]:
            del since[i]  # its criterion left the register
        try:
            last = dt.datetime.fromisoformat(standing[_DIGEST_KEY])
        except (KeyError, ValueError, TypeError):
            last = None
        digest_due = last is None or (clock - last).total_seconds() >= standing_every_s
    if not baseline:
        res = results_doc["results"]
        said_new = [i for i in newly if i not in seat and i not in own]
        said_rec = [i for i in rec if i not in seat]
        if said_new:
            sender("Invariant newly broken", page_body(said_new, res, statements))
        if said_rec:
            sender("Invariant recovered", "\n".join(f"{i} recovered" for i in said_rec))
        if standing is not None and digest_due:
            rows = standing_rows(results_doc, standing[_SINCE_KEY], clock, standing_after_s)
            rows = [row for row in rows if row[0] not in seat]
            if rows:
                sender(STANDING_TITLE, standing_body(rows, statements))
                standing[_DIGEST_KEY] = clock.isoformat()
    # a listed red its channel was not told of is not remembered as told
    said = {i: r for i, r in results_doc["results"].items() if i not in unsaid}
    save_state(state_path, prev, {"results": said})
    if standing is not None:
        from homelabnext.state import atomic_write_text

        atomic_write_text(
            _since_path(state_path), json.dumps(standing, indent=2, sort_keys=True) + "\n"
        )
    if ring_failed is not None:
        raise ring_failed
    return newly, rec
