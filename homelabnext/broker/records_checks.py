# SPDX-License-Identifier: Apache-2.0
"""The checks of a served records tree (ADR-0044 decisions 4, 8 and 11; checklist G-14 to G-16;
ADR-0047 decision 12, checklist R-11).

``decisions``  every decision on a record came through a relay from an allowlisted person.
``findings``   every finished run of a ``per-run`` caller left a finding.
``capacity``   no records directory is at 80% of its lane's byte cap.
``acks``       every addressed agent has acked an active recall within ``--within-s``.

Exit 0 pass, 1 red, 100 could not measure: a source that is not there is never a pass.  A
``--fixture FILE`` (JSON: ``manifest``, ``files`` by path under the data root, ``jobs``, ``now``)
stands in for the live system, for a criterion's positive control."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext._http import check_plaintext, credential_opener
from homelabnext._yaml import safe_load
from homelabnext.conform.adapters._turn_source import fetch_json
from homelabnext.records import state
from homelabnext.records.notes import DECIDED_LANES

from . import approver_kind, gate
from . import lanes as _lanes

__all__ = ["main"]

PASS, RED, NOT_MEASURED = 0, 1, 100
DATA_ROOT = "/srv/agents"
MANIFEST = "/etc/hnx-broker/manifest.yml"
LEDGER = "/var/lib/hnx-broker/state/lanes-ledger"
STATE = "/var/lib/hnx-broker/state"
#: how long an addressed agent has to ack, from the recall or from the fleet start after it
ACK_WITHIN_S = 900
CONTROLLER = "/etc/hnx-modules/records-checks/controller.yml"
#: the runs judged: finished this long ago at least, and this long ago at most
SETTLE, WINDOW = timedelta(hours=1), timedelta(days=7)
#: how long before the window a run may have been created and finish in it
LONGEST_RUN = timedelta(days=7)
_PAGE, _PAGES, _MAX_REPLY = 500, 200, 16 << 20


class NotMeasured(Exception):
    """A source is missing or cannot be read."""


def _manifest(path: Path) -> dict[str, Any]:
    try:
        doc = safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise NotMeasured(f"the manifest {path} cannot be read ({type(exc).__name__})") from None
    if not isinstance(doc, dict):
        raise NotMeasured(f"the manifest {path} is not a mapping")
    return doc


def _records_lanes(manifest: Mapping[str, Any]) -> list[_lanes.Lane]:
    lanes = [_lanes.Lane.from_doc(d) for d in manifest.get("lanes", [])]
    if not any(a.kind == "records" for a in lanes):
        raise NotMeasured("the manifest has no lane of kind records: there is no records tree")
    return [a for a in lanes if a.record_dir]


def _tree(args: argparse.Namespace, manifest: Mapping[str, Any]) -> tuple[Path, state.Tree]:
    root = args.data_root / _records_lanes(manifest)[0].root
    if not root.is_dir():
        raise NotMeasured(f"there is no records tree {root}")
    if not (root / ".served").is_file():
        raise NotMeasured("no broker has served this records tree")
    try:
        os.listdir(root)
    except OSError as exc:
        raise NotMeasured(f"the records tree {root} cannot be read ({exc.strerror})") from None
    tree = state.read_tree(root)
    if tree.unreadable and any(u.blocks for u in tree.unreadable):
        raise NotMeasured(f"part of the records tree cannot be read: {tree.unreadable[0].path}")
    return root, tree


# ---------------------------------------------------------------- G-14
def _decided_by_a_person(manifest: Mapping[str, Any], path: Path) -> str:
    """Why the sidecar ``path`` is no allowlisted person's decision through a relay, else ""."""
    try:
        side = json.loads(path.read_text(encoding="utf-8"))
        channel, by = side.get("channel"), str(side["decided_by"])
    except FileNotFoundError:
        return "it has no decision record"
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        return "its decision record cannot be read"
    if channel != "relay":
        return f"it was decided on the command line by {by}" if channel == "cli" else (
            "its decision did not come through a relay"
        )  # fmt: skip
    issuer, _, subject = by.partition(":")
    if approver_kind(manifest, {"issuer": issuer, "subject": subject}) != "human":
        return f"{by} is not a person on the manifest's approver list"
    return ""


def _by_import(path: Path) -> bool:
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("channel") == "import"
    except (OSError, ValueError, AttributeError):
        return False


def _decisions(args: argparse.Namespace, manifest: Mapping[str, Any]) -> tuple[int, list[str]]:
    root, tree = _tree(args, manifest)
    bad, relayed, imported = [], 0, 0
    odd = [u.path for u in tree.unreadable if u.dir in DECIDED_LANES]
    if odd:
        raise NotMeasured(f"{odd[0]} cannot be read")
    for src in tree.notes:
        if src.dir not in DECIDED_LANES:
            continue
        front, _ = state._read_note(src)
        if src.text is None:
            raise NotMeasured(f"{src.dir}/{src.name} cannot be read")
        side = root / src.dir / f"{src.name}.decision.json"
        if "imported" in front and _by_import(side):  # decided since: judged like any other
            imported += 1
            continue
        why = _decided_by_a_person(manifest, side)
        if why:
            bad.append(f"RED {src.dir}/{src.name}: {why}")
        else:
            relayed += 1
    if not relayed and not bad:
        raise NotMeasured(f"there is no decision to judge ({imported} imported)")
    said = f"{relayed} decided through a relay, {imported} imported, {len(bad)} otherwise"
    return (RED if bad else PASS), [*bad, said]


# ---------------------------------------------------------------- G-15
def _when(value: Any) -> datetime | None:
    try:
        got = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return got if got.tzinfo else None


def _controller_jobs(config: Path, since: datetime) -> list[dict[str, Any]]:
    """The controller's job list back to ``since``, with the token of scope read in
    ``token_file``."""
    try:
        doc = safe_load(config.read_text(encoding="utf-8"))
        url = str(doc["url"]).rstrip("/")
        token = Path(doc["token_file"]).read_text(encoding="utf-8").strip()
        check_plaintext(url, credentials=True, allow_plaintext=doc.get("allow_plaintext") is True)
    except Exception as exc:
        raise NotMeasured(f"the controller settings {config}: {type(exc).__name__}") from None
    if not token:
        raise NotMeasured("the controller token file is empty")
    opener = credential_opener(doc.get("ca_file"))

    def get(path: str) -> Any:
        req = urllib.request.Request(f"{url}{path}")
        req.add_header("Authorization", f"Bearer {token}")
        return fetch_json(
            opener,
            req,
            timeout=15.0,
            max_bytes=_MAX_REPLY,
            error=NotMeasured,
            log="the controller",
            page="an answer of the controller",
            refused="the controller refused the credential",
        )

    # a token of scope jobs alone lists only its own jobs, and nothing in the list says so
    try:
        get("/admin/queue-summary")
    except NotMeasured as exc:
        raise NotMeasured(f"the token cannot read the whole queue (scope read): {exc}") from None
    out: list[dict[str, Any]] = []
    query: dict[str, Any] = {"limit": _PAGE}
    for _ in range(_PAGES):
        got = get(f"/jobs?{urllib.parse.urlencode(query)}")
        rows = got.get("jobs") if isinstance(got, dict) else None
        if not isinstance(rows, list):
            raise NotMeasured("the controller's /jobs is not a job list")
        out += rows
        oldest = min((_when(r.get("created_at")) or since for r in rows), default=since)
        if oldest < since or not got.get("next_before_seq"):
            return out
        query["before_seq"] = got["next_before_seq"]
    raise NotMeasured("more jobs than can be read in one pass")


def _covered(
    runs: Sequence[tuple[datetime, datetime, str]], points: Sequence[datetime]
) -> tuple[dict[str, int], dict[str, str]]:
    """Which run each finding that names no run is counted for, one finding to one run: ``(run
    -> its findings, run without one -> the run that has the finding made in its time)``.  By
    the runs' ends, each takes the earliest free finding made while it ran, which leaves the
    fewest runs without one."""
    free, taker = sorted(points), {}
    counts: dict[str, int] = {}
    ordered = sorted(runs, key=lambda r: (r[1], r[2]))
    for start, end, run in ordered:
        for at in free:
            if start.replace(microsecond=0) <= at <= end:  # a finding's time is to the second
                free.remove(at)
                taker[at], counts[run] = run, 1
                break
    for at in free:  # more than one each: the first run that was running has the rest
        for start, end, run in ordered:
            if counts.get(run) and start.replace(microsecond=0) <= at <= end:
                counts[run] += 1
                break
    other = {}
    for start, end, run in ordered:
        if not counts.get(run):
            near = [r for at, r in taker.items() if start.replace(microsecond=0) <= at <= end]
            if near:
                other[run] = near[0]
    return counts, other


def _findings(args: argparse.Namespace, manifest: Mapping[str, Any]) -> tuple[int, list[str]]:
    _root, tree = _tree(args, manifest)
    now = args.now()
    first, last = now - WINDOW, now - SETTLE
    per_run = {c["profile"] for c in manifest.get("callers", []) if c.get("findings") != "none"}
    if not per_run:
        raise NotMeasured("the manifest lists no caller that files one finding per run")
    if args.jobs is not None:
        try:
            rows = json.loads(args.jobs.read_text(encoding="utf-8"))["jobs"]
        except Exception as exc:
            raise NotMeasured(f"the job list {args.jobs}: {type(exc).__name__}") from None
    else:
        rows = _controller_jobs(args.controller, first - LONGEST_RUN)
    if not rows:
        raise NotMeasured("the job list is empty")
    if not any(f"profile:{r.get('agent_key')}" in per_run for r in rows):
        keys = ", ".join(sorted({str(r.get("agent_key")) for r in rows})[:6])
        raise NotMeasured(f"no job is of a caller of this manifest: the jobs name {keys}")
    listed = {str(r.get("run_id")) for r in rows}
    by_run: dict[tuple[str, str], int] = {}
    loose: dict[str, list[datetime]] = {}  # findings that name no run
    unnamed = 0
    for src in tree.notes:
        front, _ = state._read_note(src)
        who, made = str(front.get("requesting_agent")), _when(front.get("created"))
        if front.get("type") != "finding" or made is None or who not in per_run:
            continue
        if "run_id" not in front:
            loose.setdefault(who, []).append(made)
            unnamed += first <= made <= now
            continue
        run = str(front["run_id"])
        if first <= made <= last and run not in listed:
            raise NotMeasured(
                f"a finding of {who} names run {run}, which the job list has not: it is not the"
                " whole queue"
            )
        by_run[who, run] = by_run.get((who, run), 0) + 1
    red, warn, judged = [], [], 0
    for profile in sorted(per_run):
        ran = []
        for row in rows:
            start = _when(row.get("started_at"))
            if row.get("purpose"):  # a memory pass holds no tool: it files no finding
                continue
            if f"profile:{row.get('agent_key')}" == profile and start is not None:
                end = _when(row.get("finished_at"))
                ran.append((start, end, str(row.get("run_id"))))
        unsaid = [(s, e or now, run) for s, e, run in ran if (profile, run) not in by_run]
        counts, other = _covered(unsaid, loose.get(profile, []))
        for _start, end, run in ran:
            if end is None or not first <= end <= last:
                continue
            judged += 1
            count = by_run.get((profile, run), 0) or counts.get(run, 0)
            if not count and run in other:
                red.append(
                    f"RED {profile} run {run}: not proven, the finding made in its time is"
                    f" counted for run {other[run]}"
                )
            elif not count:
                when = f"{end:%Y-%m-%d %H:%M}"
                red.append(f"RED {profile} run {run}: it finished {when} with no finding")
            elif count > 1:
                warn.append(f"WARN {profile} run {run}: {count} findings")
    if not judged:
        raise NotMeasured("no run of a caller finished between an hour and seven days ago")
    said = (
        f"{judged} finished runs judged, {len(red)} without a finding, {len(warn)} with several;"
        f" {unnamed} name no run"
    )
    return (RED if red else PASS), [*red, *warn, said]


# ---------------------------------------------------------------- G-16
def _capacity(args: argparse.Namespace, manifest: Mapping[str, Any]) -> tuple[int, list[str]]:
    _tree(args, manifest)
    lines, code = [], PASS
    for lane in _records_lanes(manifest):
        where = args.data_root.joinpath(*lane.root.split("/"), lane.record_dir)
        try:
            if os.path.lexists(where):
                os.listdir(where)  # one that cannot be listed would give no row, and no red
        except OSError as exc:
            raise NotMeasured(f"{where} cannot be read ({exc.strerror})") from None
        try:
            rows = _lanes.usage(lane, args.data_root, ledger=args.ledger)
        except (OSError, ValueError, _lanes.LaneError) as exc:
            raise NotMeasured(f"lane {lane.name}: {type(exc).__name__}") from None
        for row in rows:
            used = row["bytes"] / lane.max_total_bytes
            full = used >= _lanes.USAGE_WARN
            code = RED if full else code
            said = f"{row['dir']} is {used:.0%} of the {lane.max_total_bytes} bytes of {lane.name}"
            lines.append(f"{'RED' if full else 'ok '} {said}")
    if not lines:
        raise NotMeasured("no records directory is there yet: nothing to measure")
    return code, lines


# ---------------------------------------------------------------- R-11
def _acks(args: argparse.Namespace, manifest: Mapping[str, Any]) -> tuple[int, list[str]]:
    _root, tree = _tree(args, manifest)
    now = args.now()
    addressed = sorted(c["profile"] for c in manifest.get("callers", []) if c.get("recall") is True)
    if not addressed:
        raise NotMeasured("the manifest lists no caller that a recall addresses (recall: true)")
    folded = state.fold(tree, now=now)
    if not folded.active_recalls:
        return PASS, ["no recall is active"]
    if not args.state.exists():
        raise NotMeasured(f"there is no broker state {args.state} to say when the fleet started")
    unread: list[str] = []
    try:
        audit = gate.read_audit(args.state, now - WINDOW, unread)
    except (OSError, ValueError) as exc:
        raise NotMeasured(f"the broker's audit cannot be read ({type(exc).__name__})") from None
    if unread:
        raise NotMeasured(f"{len(unread)} records of the broker's audit cannot be read")
    starts = [
        at
        for record in audit
        if record.get("operation") == "fleet-start" and record.get("outcome") == "started"
        if (at := _when(record["at"]))
    ]
    red, lines = [], []
    for name in folded.active_recalls:
        record = folded.records.get(name)
        raised = None if record is None else _when(record.frontmatter.get("created"))
        if raised is None:
            raise NotMeasured(f"the active recall {name} cannot be read")
        since = max([raised, *(s for s in starts if s > raised)])
        missing = [p for p in addressed if p not in record.acked_by]
        due = now - since >= timedelta(seconds=args.within_s)
        for profile in missing if due else ():
            red.append(f"RED {profile} has not acked {name}, counted from {since:%Y-%m-%d %H:%M}")
        lines.append(f"{name}: {len(addressed) - len(missing)} of {len(addressed)} have acked")
    return (RED if red else PASS), [*red, *lines]


CHECKS: dict[str, Callable] = {
    "acks": _acks,
    "decisions": _decisions,
    "findings": _findings,
    "capacity": _capacity,
}


def _from_fixture(args: argparse.Namespace, scratch: Path) -> None:
    """Point ``args`` at the recorded system of ``--fixture``, written under ``scratch``."""
    doc = json.loads(args.fixture.read_text(encoding="utf-8"))
    args.data_root = scratch / "data"
    for path, text in doc["files"].items():
        where = args.data_root / path
        where.parent.mkdir(parents=True, exist_ok=True)
        where.write_text(text, encoding="utf-8")
    args.manifest = scratch / "manifest.yml"
    args.manifest.write_text(json.dumps(doc["manifest"]), encoding="utf-8")
    args.jobs = scratch / "jobs.json"
    args.jobs.write_text(json.dumps({"jobs": doc.get("jobs", [])}), encoding="utf-8")
    args.ledger = scratch / "ledger"
    args.state = scratch / "audit.jsonl"
    args.state.write_bytes("".join(f"{json.dumps(r)}\n" for r in doc.get("audit", [])).encode())
    now = datetime.fromisoformat(doc["now"].replace("Z", "+00:00"))
    args.now = lambda: now


def main(
    check: str,
    argv: Sequence[str] | None = None,
    *,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> int:
    ap = argparse.ArgumentParser(prog=f"records-{check}", description=__doc__.split("\n")[0])
    ap.add_argument("--data-root", type=Path, default=Path(DATA_ROOT))
    ap.add_argument("--manifest", type=Path, default=Path(MANIFEST))
    ap.add_argument("--fixture", type=Path, help="a recorded system to judge instead of the lab")
    if check == "findings":
        ap.add_argument("--controller", type=Path, default=Path(CONTROLLER))
        ap.add_argument("--jobs", type=Path, help="a saved job list instead of the controller's")
    if check == "capacity":
        ap.add_argument("--ledger", type=Path, default=Path(LEDGER))
    if check == "acks":
        ap.add_argument("--state", type=Path, default=Path(STATE))
        ap.add_argument("--within-s", type=int, default=ACK_WITHIN_S)
    args = ap.parse_args(argv)
    args.now = clock
    try:
        with tempfile.TemporaryDirectory() as scratch:
            if args.fixture:
                _from_fixture(args, Path(scratch))
            code, lines = CHECKS[check](args, _manifest(args.manifest))
    except NotMeasured as exc:
        print(f"could not measure: {exc}", file=sys.stderr)
        return NOT_MEASURED
    except Exception as exc:  # a fault here is not a finding about the lab
        print(f"could not measure: {type(exc).__name__}", file=sys.stderr)
        return NOT_MEASURED
    print("\n".join(lines))
    return code
