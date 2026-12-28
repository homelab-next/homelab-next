#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: velociraptor-forensics
#   kind: job
#   purpose: Run the endpoint-forensics module's baseline hunt cycle (start one hunt over the allow-listed artifacts, read its results into one JSONL file, read again the hunts whose file is not known to be complete, record the fleet's state; accept what a hunt's file is missing), answer the endpoint-forensics contract's calls, check its allow-list and hunt principal, and export or import its server state.
#   owner: platform
#   trigger: [timer:velociraptor_server/cycle, role:velociraptor_server]
#   inputs: the module's config file, the allow-list catalog, the forensics server's API (as the module's own hunt principal, through the server container) and the status and state directories
#   outputs: the status file, the hunt state, one JSONL file and one mark per hunt under the results and state directories, and listed exports
#   installs_to: /usr/local/libexec/homelabnext/hnx-velociraptor
#   exit:
#     "0": done
#     "1": the server could not be reached or refused, a catalog or definition was refused, or a tree check failed (the reason on stderr and in the status file)
#     "2": usage error
"""The host side of the ``velociraptor`` module.

It only ever asks the forensics server for what the module's hunt principal may do: collect the
artifacts of the allow-list catalog and read their results. It never defines, uploads or runs
anything, and the catalog check refuses a list (or a server definition) that would need more.
The server is reached through ``docker compose exec`` into its own container, where the API
listens on loopback only.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import yaml

CATALOG_SCHEMA = "hnx-velociraptor-catalog/1"
STATUS_SCHEMA = "hnx-velociraptor-status/1"
#: the most the hunt principal may ever hold; a catalog that asks for more is refused
GRANTABLE = frozenset({"ANY_QUERY", "COLLECT_CLIENT", "READ_RESULTS", "START_HUNT"})
NAME = re.compile(r"[A-Za-z][A-Za-z0-9]*(\.[A-Za-z0-9_]+)+\Z")
SOURCE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
HUNT_ID = re.compile(r"H\.[A-Za-z0-9]{4,32}\Z")
CLIENT_ID = re.compile(r"C\.[0-9a-f]{16}\Z")
#: operations the gate allows; every other (upload, define, exec, write, admin) is refused
ALLOWED_OPS = frozenset({"collect", "hunt"})
MAX_STATE_HUNTS = 8
#: the cycles that try to read a hunt's results before what still fails is given up and named
COLLECT_TRIES = 12
#: hunts not known to be complete that one cycle reads again (setting ``repair_per_cycle``)
REPAIR_PER_CYCLE = 2
#: the unit's limit (TimeoutStartSec in templates/cycle.service.j2): no further old hunt is started
#: once a third of it is used
UNIT_LIMIT_S = 600
#: the most one command in the server's container may take
QUERY_TIMEOUT_S = 120
#: the description of the hunts the cycle starts
BASELINE = "hnx-baseline "
#: the bounds of the ``api`` calls (the endpoint-forensics contract states the same)
KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
MAX_CLIENTS = 1000
MAX_ROWS = 500
MAX_OFFSET = 100_000
MAX_PAGE_BYTES = 1024 * 1024
#: our own record of the keys a hunt was started under (in the state directory)
KEYS_SCHEMA = "hnx-velociraptor-hunt-keys/1"
KEY_KEEP_S = 90 * 86400
HUNTS_PER_DAY = 6
#: the descriptions of the hunts this module starts: the cycle's and the contract's
OWN_HUNTS = (BASELINE, "hnx-call ")
#: what the program reports of a query that went wrong, seen on the real 0.77.1 image (2026-12-28):
#: only with ``-v``, as ``[INFO] <time> <message>`` (the level says INFO for errors too), the
#: message starting with ``ERROR:``, ``VQL Error:``, the reading plugin's name or a refused
#: permission. Without ``-v`` it prints nothing and exits 0.
QUERY_ERROR = re.compile(
    r"\[ERROR\]|\[[A-Z]+\] \S+ (?:ERROR:|VQL Error:|\w+: PermissionDenied:"
    r"|(?:clients|hunts|hunt_flows|hunt_results|artifact_definitions): )"
)
HUNT_STATES = {"PAUSED": "paused", "RUNNING": "running", "STOPPED": "stopped",
               "ARCHIVED": "archived"}  # fmt: skip


class CatalogError(Exception):
    pass


class TreeError(Exception):
    pass


class ApiError(Exception):
    """An ``api`` call that is answered with an error: ``kind`` names it for the caller."""

    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind


# --- the catalog and the gate ----------------------------------------------------------------


def load_catalog(path) -> dict:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise CatalogError(f"{p}: the catalog is not a regular file")
    doc = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != CATALOG_SCHEMA:
        raise CatalogError(f"the catalog's schema is {CATALOG_SCHEMA}")
    perms = (doc.get("principal") or {}).get("permissions")
    if not isinstance(perms, list) or not perms:
        raise CatalogError("principal.permissions is a list of permissions")
    for perm in perms:
        if perm not in GRANTABLE:
            raise CatalogError(
                f"principal permission {perm}: the hunt principal holds only {sorted(GRANTABLE)}"
            )
    arts = doc.get("artifacts")
    if not isinstance(arts, list) or not arts:
        raise CatalogError("artifacts is a non-empty list")
    seen = set()
    for a in arts:
        name = str(a.get("name", "")) if isinstance(a, dict) else ""
        if not NAME.fullmatch(name):
            raise CatalogError(f"artifact name {name!r} is not a plain artifact name")
        if name in seen:
            raise CatalogError(f"artifact {name} is listed twice")
        seen.add(name)
        for src in a.get("sources") or []:
            if not SOURCE.fullmatch(str(src)):
                raise CatalogError(f"artifact {name}: source {src!r} is not a plain source name")
        for perm in a.get("required_permissions") or []:
            if perm not in GRANTABLE:
                raise CatalogError(
                    f"artifact {name} needs {perm}, which the hunt principal never holds"
                )
    return doc


def gate(catalog: dict, artifact: str, op: str) -> tuple[bool, str]:
    """May the hunt principal do ``op`` with ``artifact``? Collect and hunt, on a listed artifact."""
    if op not in ALLOWED_OPS:
        return False, f"{op} is never the hunt principal's: it only collects and reads"
    if artifact not in {a["name"] for a in catalog["artifacts"]}:
        return False, f"{artifact} is not on the allow-list"
    return True, ""


def live_problems(catalog: dict, definitions: list[dict]) -> list[str]:
    """What the running server's definitions of the listed artifacts need beyond the principal."""
    if not definitions:
        return ["no definitions came back: the server's artifact list could not be read"]
    held = set(catalog["principal"]["permissions"])
    by_name = {d.get("name"): d for d in definitions}
    out = []
    for a in catalog["artifacts"]:
        d = by_name.get(a["name"])
        if d is None:
            out.append(f"{a['name']} is not defined on the server")
            continue
        need = set(d.get("required_permissions") or []) | set(d.get("implied_permissions") or [])
        extra = sorted(need - held)
        if extra:
            out.append(
                f"{a['name']} needs {', '.join(extra)}, which the hunt principal does not hold"
            )
    return out


# --- the fleet ---------------------------------------------------------------------------------


def summarize_clients(rows: list[dict], now: float, stale_s: float) -> dict:
    seen = [float(r.get("last_seen_at") or 0) / 1e6 for r in rows]
    seen = [s for s in seen if s > 0]
    return {
        "clients_total": len(rows),
        "clients_fresh": sum(1 for s in seen if now - s <= stale_s),
        "newest_seen_age_s": round(now - max(seen)) if seen else None,
    }


def seen_problems(rows: list[dict], now: float, max_age_s: float, client_id: str) -> list[str]:
    """Problems unless the server lists ``client_id`` and saw it within ``max_age_s``: the
    server-side sighting a client's own identity file cannot give (a client writes its identity
    before it ever reaches a server)."""
    mine = [r for r in rows if r.get("client_id") == client_id]
    if not mine:
        return [f"the server lists no client {client_id}: it never enrolled here"]
    seen = float(mine[0].get("last_seen_at") or 0) / 1e6
    if seen <= 0 or now - seen > max_age_s:
        return [f"client {client_id} was not seen by the server in the last {int(max_age_s)} s"]
    return []


def fleet_problems(rows: list[dict], now: float, stale_s: float, min_clients: int) -> list[str]:
    """Problems unless at least ``min_clients`` clients are enrolled and fresh."""
    s = summarize_clients(rows, now, stale_s)
    if s["clients_fresh"] < min_clients:
        return [
            f"{s['clients_fresh']} fresh of {s['clients_total']} enrolled clients, fewer than {min_clients}"
        ]
    return []


# --- talking to the server -----------------------------------------------------------------------


def docker_runner(argv):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=QUERY_TIMEOUT_S, check=False)
    return p.returncode, p.stdout, p.stderr


def _quote(text: str) -> str:
    return "'" + str(text).replace("\\", "\\\\").replace("'", "\\'") + "'"


def _send(cfg: dict, run, query: str, *, api: bool = True, log: bool = False):
    argv = [
        cfg.get("docker_cli", "docker"), "compose", "-f", cfg["compose_file"], "exec", "-T",
        cfg["service"], "/bin/velociraptor",
    ]  # fmt: skip
    argv += ["-v"] if log else []
    argv += ["--api_config", cfg["api_config"]] if api else ["--config", cfg["server_config"]]
    argv += ["query", query, "--format", "jsonl"]
    return run(argv)


def _rows(out: str) -> list[dict]:
    # on the newline only: a row may hold U+0085, U+2028 and the like inside a string
    return [json.loads(x) for x in map(str.strip, out.split("\n")) if x.startswith("{")]


def vql(cfg: dict, run, query: str, *, api: bool = True, strict: bool = False) -> list[dict]:
    """The query's rows. A query error leaves the rows short or absent and the exit code 0:
    ``strict`` asks the program for its log (``-v``) and refuses it."""
    rc, out, err = _send(cfg, run, query, api=api, log=strict)
    bad = [x.strip() for x in err.splitlines() if strict and QUERY_ERROR.match(x.strip())]
    if rc != 0:
        last = bad[-1] if bad else (err or out or f"exit {rc}").strip().splitlines()[-1]
        raise RuntimeError(last[:300])
    if bad:
        raise RuntimeError(f"the server reported a query error: {bad[0][:250]}")
    return _rows(out)


# --- the contract's five calls -------------------------------------------------------------------
# What the endpoint-forensics contract asks (conformance/protocols/endpoint_forensics.py), as the
# hunt principal, answered as one JSON document. Nothing here runs, writes, defines or administers.


def _listed(catalog: dict, names: list[str], op: str) -> list[str]:
    """``names`` in the catalog's order, or refused: before anything is asked of the server."""
    if not names:
        raise ApiError("bad-request", "name at least one artifact")
    for n in names:
        ok, why = gate(catalog, n, op)
        if not ok:
            raise ApiError("not-allowed", why)
    return [a["name"] for a in catalog["artifacts"] if a["name"] in set(names)]


def _our_hunt(cfg, run, hunt_id: str) -> dict:
    """The server's row of a hunt this module started; any other hunt is not there."""
    if not HUNT_ID.fullmatch(hunt_id):
        raise ApiError("bad-request", "not a hunt id")
    rows = vql(cfg, run, f"SELECT * FROM hunts(hunt_id={_quote(hunt_id)})", strict=True)
    for r in rows:
        if r.get("hunt_id") == hunt_id and str(r.get("hunt_description") or "").startswith(
            OWN_HUNTS
        ):
            return r
    raise ApiError("unknown-hunt", f"the server has no hunt {hunt_id} of this module")


def api_clients(cfg, run, limit: int) -> dict:
    if not 1 <= limit <= MAX_CLIENTS:
        raise ApiError("bad-request", f"limit is 1 to {MAX_CLIENTS}")
    rows = vql(cfg, run, "SELECT client_id, last_seen_at FROM clients()", strict=True)
    out = sorted(
        (
            {
                "client_id": str(r.get("client_id") or ""),
                "last_seen": int(float(r.get("last_seen_at") or 0) / 1e6) or None,
            }
            for r in rows
        ),
        key=lambda c: c["client_id"],
    )
    return {"clients": out[:limit], "total": len(out), "cut": len(out) > limit}


def api_catalogue(catalog: dict) -> dict:
    return {
        "artifacts": [
            {"name": a["name"], "category": str(a.get("category", "")),
             "sources": [str(s) for s in a.get("sources") or []]}
            for a in catalog["artifacts"]
        ]
    }  # fmt: skip


def _load_keys(path: Path) -> list[dict]:
    """Our record of keys. A record that cannot be read is an error, never an empty one: an empty
    one would start a second hunt."""
    if path.is_symlink():
        raise ApiError("failed", "the hunt key record is a link")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    entries = doc.get("entries") if isinstance(doc, dict) else None
    if (
        not isinstance(entries, list)
        or doc.get("schema") != KEYS_SCHEMA
        or not all(
            isinstance(e, dict)
            and {"key", "set", "hunt_id", "starts"} <= set(e)
            and isinstance(e["starts"], list)
            and e["starts"]
            for e in entries
        )
    ):
        raise ApiError("failed", "the hunt key record is not readable")
    return entries


def _save_keys(path: Path, entries: list[dict], new: dict, listed: dict, now: float) -> None:
    """Put ``new`` in place of its key's entry. Another entry goes only when the server no longer
    lists its hunt AND its last start is older than 90 days. ``listed``: the server's hunts, id to
    description (a pending entry is known there only by its key's mark)."""

    def on_server(e):
        mark = f"hnx-call key={e['key']} "
        return e["hunt_id"] in listed or any(d.startswith(mark) for d in listed.values())

    kept = [
        e
        for e in entries
        if e["key"] != new["key"] and (on_server(e) or now - max(e["starts"]) <= KEY_KEEP_S)
    ]
    doc = {"schema": KEYS_SCHEMA, "entries": [*kept, new]}
    atomic_write(path, json.dumps(doc, sort_keys=True) + "\n", 0o600)


def api_hunt_start(cfg, run, catalog, names: list[str], key: str, now: float) -> dict:
    """One hunt per key, held in our own record and in the hunt's description on the server, which
    carry the key's and the artifact set's digests. The record is written **before** the server is
    told to start (the entry is pending until the reply), so a failed write or a lost reply never
    leaves a start uncounted."""
    names = _listed(catalog, names, "hunt")
    if not KEY.fullmatch(key):
        raise ApiError("bad-request", "a key is 1 to 128 letters, digits and . _ : -")
    digest = hashlib.sha256(key.encode()).hexdigest()[:32]
    artifacts = hashlib.sha256("\n".join(sorted(names)).encode()).hexdigest()[:16]
    mark = f"hnx-call key={digest} set="
    per_day = int(cfg.get("api_hunts_per_day", HUNTS_PER_DAY))
    state = Path(cfg["state_dir"])
    state.mkdir(parents=True, exist_ok=True)
    record = state / "hunt-keys.json"
    answer = {"artifacts": names, "started": False}
    fd = os.open(state / "hunt-start.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        entries = _load_keys(record)
        mine = next((e for e in entries if e["key"] == digest), None)
        if mine and mine["set"] != artifacts:
            raise ApiError("key-conflict", "the key was used for other artifacts")
        listed = {
            str(r.get("hunt_id")): str(r.get("hunt_description") or "")
            for r in vql(cfg, run, "SELECT * FROM hunts()", strict=True)
        }
        if mine and mine["hunt_id"]:
            if mine["hunt_id"] not in listed:
                raise ApiError(
                    "hunt-lost", f"the server no longer lists the key's hunt {mine['hunt_id']}"
                )
            return {**answer, "hunt_id": mine["hunt_id"]}
        entry = {"key": digest, "set": artifacts, "hunt_id": "",
                 "starts": list(mine["starts"]) if mine else []}  # fmt: skip
        # a hunt with our mark and no id in our record (pending, or no entry): adopt it. That
        # starts nothing, so the limit does not stand in its way.
        for hunt_id, had in listed.items():
            if had.startswith(mark):
                if had != mark + artifacts:
                    raise ApiError("key-conflict", "the key was used for other artifacts")
                entry["hunt_id"] = hunt_id
                entry["starts"] = entry["starts"] or [now]
                _save_keys(record, entries, entry, listed, now)
                return {**answer, "hunt_id": hunt_id}
        # every try counts, of any key; a time in the future too
        if sum(float(t) > now - 86400 for e in entries for t in e["starts"]) >= per_day:
            raise ApiError("too-many", f"at most {per_day} hunts in 24 hours through this call")
        defs = vql(cfg, run, "SELECT name, required_permissions, implied_permissions FROM "
                   "artifact_definitions(names=[" + ", ".join(_quote(n) for n in names) + "])",
                   strict=True)  # fmt: skip
        asked = {**catalog, "artifacts": [a for a in catalog["artifacts"] if a["name"] in names]}
        if problems := live_problems(asked, defs):
            raise ApiError("not-allowed", "; ".join(problems))
        entry["starts"].append(now)
        _save_keys(record, entries, entry, listed, now)  # if this fails, nothing is started
        entry["hunt_id"] = _new_hunt(cfg, run, names, mark + artifacts)
        _save_keys(record, entries, entry, listed, now)
    finally:
        os.close(fd)
    return {"hunt_id": entry["hunt_id"], "artifacts": names, "started": True}


def _count(row: dict, name: str) -> int | None:
    v = (row.get("stats") or {}).get(name, 0)
    return v if isinstance(v, int) else None


def api_hunt_state(cfg, run, hunt_id: str) -> dict:
    row = _our_hunt(cfg, run, hunt_id)
    return {
        "hunt_id": hunt_id,
        "state": HUNT_STATES.get(str(row.get("state")), "unknown"),
        "artifacts": [str(a) for a in row.get("artifacts") or []],
        "scheduled": _count(row, "total_clients_scheduled"),
        "with_results": _count(row, "total_clients_with_results"),
        "with_errors": _count(row, "total_clients_with_errors"),
    }


def api_hunt_results(
    cfg, run, catalog, hunt_id: str, artifact: str, source: str, offset: int, limit: int
) -> dict:
    """One page of one source of one artifact. A row too large for a page is left out and counted;
    a page that would be too large ends early. ``settled``: the hunt no longer runs, so no new
    client gets it (one that already has it may still add rows)."""
    _listed(catalog, [artifact], "collect")
    entry = next(a for a in catalog["artifacts"] if a["name"] == artifact)
    if source not in [str(s) for s in entry.get("sources") or [""]]:
        raise ApiError("not-allowed", f"name one of the catalogue's sources of {artifact}, "
                       "and none for an artifact without sources")  # fmt: skip
    if not (0 <= offset <= MAX_OFFSET and 1 <= limit <= MAX_ROWS):
        raise ApiError("bad-request", f"offset is 0 to {MAX_OFFSET} and limit 1 to {MAX_ROWS}")
    row = _our_hunt(cfg, run, hunt_id)  # before the rows: settled never speaks for later ones
    name = f"{artifact}/{source}" if source else artifact
    if name not in [n for _, _, n in _parts(catalog, row)]:
        raise ApiError("not-in-hunt", f"hunt {hunt_id} did not run {artifact} {source}".strip())
    settled = HUNT_STATES.get(str(row.get("state"))) in ("stopped", "archived")
    some: set[str] = set()  # the sources the server has no count of their own for
    said = _server_counts(cfg, run, hunt_id, some)[0].get(
        name, 0
    )  # before the rows: they only grow
    found = read_rows(cfg, run, hunt_id, name, offset + limit + 1)
    # the cycle's rule, when the read reached the end: no fewer rows than the server counts
    if len(found) <= offset + limit and len(found) < said:
        raise ApiError(
            "failed", f"the server counts {said} rows of {name} and {len(found)} were read"
        )
    page, rows, size, taken, too_large = found[offset : offset + limit], [], 0, 0, 0
    for data in page:
        client = str(data.get("ClientId") or data.get("client_id") or "")
        r = {"client_id": client, "source": source, "data": data}
        n = len(json.dumps(r))
        if n > MAX_PAGE_BYTES:
            too_large += 1
        elif size + n > MAX_PAGE_BYTES:
            break
        else:
            rows.append(r)
            size += n
        taken += 1
    end = offset + taken
    more = taken < len(page) or len(found) > offset + limit
    past = more and end > MAX_OFFSET  # no call may name that offset: say the rest is cut
    # what the end of the source was held against (nothing, where the server counts nothing)
    counted = None if more or not said else "some" if name in some else "source"
    return {"rows": rows, "offset": offset, "next_offset": end if more and not past else None,
            "settled": settled, "cut": past, "too_large": too_large, "counted": counted}  # fmt: skip


def api(cfg: dict, run, a: argparse.Namespace) -> int:
    """One contract call: its answer, or ``{"error": <kind>}``, as one JSON line."""
    try:
        catalog = load_catalog(cfg["catalog"])
        if a.call == "clients":
            out = api_clients(cfg, run, a.limit)
        elif a.call == "catalogue":
            out = api_catalogue(catalog)
        elif a.call == "hunt-start":
            out = api_hunt_start(cfg, run, catalog, a.artifact, a.key, time.time())
        elif a.call == "hunt-state":
            out = api_hunt_state(cfg, run, a.hunt_id)
        else:
            out = api_hunt_results(
                cfg, run, catalog, a.hunt_id, a.artifact, a.source, a.offset, a.limit
            )
    except ApiError as e:
        out = {"error": e.kind, "detail": str(e)}
    except (
        CatalogError, OSError, RuntimeError, ValueError, TypeError, AttributeError, KeyError,
        subprocess.SubprocessError, yaml.YAMLError,
    ) as e:  # fmt: skip
        out = {"error": "failed", "detail": f"{type(e).__name__}: {e}"[:300]}
    print(json.dumps(out, sort_keys=True))
    return 1 if "error" in out else 0


# --- files -------------------------------------------------------------------------------------


def atomic_write(path, text: str, mode: int | None = None) -> None:
    """Write ``text`` to ``path`` through a temp file created at its final mode.  With no ``mode`` the file is
    owner-only plus group-read exactly when its directory is group-readable (the role sets the directory's
    mode and group for the readers of results and status), so the directory, not this code, decides who
    else may read it."""
    p = Path(path)
    if p.is_symlink():
        raise OSError(f"{p}: refusing to write through a link")
    p.parent.mkdir(parents=True, exist_ok=True)
    if mode is None:
        mode = 0o600 | (p.parent.stat().st_mode & 0o040)
    tmp = p.parent / f".{p.name}.tmp"
    # created at its final mode (a stale temp from a crashed run is removed, never reused at its old
    # mode), so there is no moment of a wider file and no chmod after the fact
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_state(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"hunts": []}
    hunts = doc.get("hunts") if isinstance(doc, dict) else None
    return {"hunts": hunts if isinstance(hunts, list) else []}


# --- the cycle ---------------------------------------------------------------------------------


def start_hunt(cfg, run, catalog, now) -> str:
    names = [a["name"] for a in catalog["artifacts"]]
    for n in names:
        ok, why = gate(catalog, n, "hunt")
        if not ok:
            raise RuntimeError(why)
    return _new_hunt(cfg, run, names, BASELINE + _iso(now))


def _new_hunt(cfg, run, names: list[str], description: str) -> str:
    listing = ", ".join(_quote(n) for n in names)
    rows = vql(cfg, run, f"SELECT hunt(description={_quote(description)}, "
               f"artifacts=[{listing}]) AS r FROM scope()")  # fmt: skip
    hunt_id = str(((rows[0].get("r") or {}) if rows else {}).get("HuntId", ""))
    if not HUNT_ID.fullmatch(hunt_id):
        raise RuntimeError(
            "the server started no hunt (the principal may not, or the list is refused)"
        )
    return hunt_id


#: what a read can raise when the server, not this module, is the trouble
READ_ERRORS = (RuntimeError, ValueError, subprocess.SubprocessError)


def read_rows(cfg, run, hunt_id: str, name: str, limit: int | None = None) -> list[dict]:
    """The rows of one ``Artifact`` or ``Artifact/Source`` of a hunt, for the cycle and the
    contract's call alike. A failed read is an error, never an empty answer."""
    query = f"SELECT * FROM hunt_results(hunt_id={_quote(hunt_id)}, artifact={_quote(name)})"
    return vql(cfg, run, query if limit is None else f"{query} LIMIT {limit}", strict=True)


def _parts(catalog: dict, row: dict) -> list[tuple[str, str, str]]:
    """(artifact, source, name) of what the catalogue lists and this hunt ran. The server's name
    of a source is ``Artifact/Source``; ``hunt_results`` answers to that name only (with a
    ``source=`` argument it gives no row and no error)."""
    ran, have = row.get("artifacts") or [], row.get("artifact_sources") or []
    if not ran:
        raise RuntimeError("the server's row of the hunt names no artifacts")
    out = []
    for a in catalog["artifacts"]:
        for src in a.get("sources") or [""]:
            name = f"{a['name']}/{src}" if src else a["name"]
            if a["name"] in ran and not (src and have and name not in have):
                out.append((a["name"], str(src), name))
    return out


def _server_counts(
    cfg, run, hunt_id: str, only_some: set[str] | None = None
) -> tuple[dict[str, int], dict[str, int], dict]:
    """What the server's flows of a hunt say: rows per ``Artifact/Source``, rows per artifact over
    all its sources, and how its clients stand. A query that names one source counts for it; one
    that names several counts only for their artifact (the source then has "some": 1 a client).
    ``only_some`` collects those sources."""
    said: dict[str, int] = {}
    totals: dict[str, int] = {}
    clients: dict = {"finished": 0, "error": 0, "unfinished": 0, "error_ids": []}
    for flow in vql(cfg, run, "SELECT ClientId, Flow.state AS state, "
                    "Flow.artifacts_with_results AS names, Flow.query_stats AS stats "
                    f"FROM hunt_flows(hunt_id={_quote(hunt_id)})", strict=True):  # fmt: skip
        state = {"FINISHED": "finished", "ERROR": "error"}.get(str(flow.get("state")), "unfinished")
        clients[state] += 1
        if state == "error":
            clients["error_ids"].append(str(flow.get("ClientId") or ""))
        counted: dict[str, int] = {}
        for q in flow.get("stats") or []:
            names = [str(n) for n in q.get("names_with_response") or []]
            rows = int(q.get("result_rows") or 0)
            if len(names) > 1 and only_some is not None:
                only_some.update(names)
            if len(names) == 1:
                counted[names[0]] = counted.get(names[0], 0) + rows
            if len(artifacts := {n.split("/")[0] for n in names}) == 1:
                (artifact,) = artifacts
                totals[artifact] = totals.get(artifact, 0) + rows
        for name in {*(flow.get("names") or []), *counted}:
            n = counted.get(name, 0) or int(name in (flow.get("names") or []))
            if only_some is not None and n and not counted.get(name):
                only_some.add(name)
            said[name] = said.get(name, 0) + n
    return said, totals, clients


def _old_lines(path: Path) -> tuple[dict[tuple[str, str], list[dict]], int]:
    """The file's rows by (artifact, source), and how many lines are not a row."""
    old: dict[tuple[str, str], list[dict]] = {}
    bad = 0
    for line in path.read_bytes().split(b"\n") if path.exists() else []:
        if not line.strip():
            continue
        try:
            r = json.loads(line.decode("utf-8"))
            old.setdefault((str(r["artifact"]), str(r["source"])), []).append(r)
        except (ValueError, KeyError, TypeError):
            bad += 1
    return old, bad


def read_hunt(
    cfg, run, catalog, hunt_id: str, row: dict, now, before: list[str]
) -> tuple[list[str], int, dict, list[str]]:
    """One reading of a hunt into its file. An artifact's source is replaced only by more rows of
    it, so the file never holds fewer rows, and is not rewritten when nothing was gained. Every
    line holds ``hunt_started`` (the server's creation time of the hunt, the same on every
    reading; a line without it gets it). A line that is not a row is left out of the next file
    and counted. Returns what is missing (what could not be read, or reads fewer rows than the
    server counts, per source and per artifact over all its sources), the count of bad lines,
    how the hunt's clients stand, and the sources held with all the rows the server counts for
    them, also those with no row. Of the ones held so ``before``, one that is short now is off the
    list again; one that could not be asked stays."""
    path = Path(cfg["results_dir"]) / f"hunts-{hunt_id}.jsonl"
    if path.is_symlink():
        raise OSError(f"{path}: refusing to write through a link")
    made = float(row.get("create_time") or 0) / 1e6
    if made <= 0:
        raise RuntimeError("the server's row of the hunt has no creation time")
    started = _iso(made)
    old, bad = _old_lines(path)
    gained = bool(bad)
    for r in (r for rows in old.values() for r in rows):
        if r.get("hunt_started") != started:
            r["hunt_started"] = started
            gained = True
    said, totals, clients = _server_counts(cfg, run, hunt_id)  # before the rows: they only grow
    category = {a["name"]: a.get("category", "") for a in catalog["artifacts"]}
    missing: list[str] = []
    stuck = False
    got: dict[str, int] = {}
    unread: set[str] = set()
    looked = set(before)

    def ask(artifact: str, name: str) -> list[dict] | None:
        nonlocal stuck
        why = "not asked, an earlier query ran out of time"
        if not stuck:
            try:
                return read_rows(cfg, run, hunt_id, name)
            except READ_ERRORS as e:
                stuck = isinstance(e, subprocess.TimeoutExpired)
                why = str(e)
        unread.add(artifact)
        missing.append(f"{name}: {why}"[:300])
        return None

    parts = _parts(catalog, row)
    ran = {a["name"]: a for a in catalog["artifacts"] if a["name"] in row["artifacts"]}
    if have := [str(n) for n in row.get("artifact_sources") or []]:
        for artifact, a in ran.items():
            theirs = ", ".join(n for n in have if n.split("/")[0] == artifact) or "none of it"
            missing += [
                f"the catalogue lists {artifact}/{s}, the hunt has {theirs}"[:300]
                for s in a.get("sources") or []
                if f"{artifact}/{s}" not in have
            ]
    for artifact, src, name in parts:
        have = old.get((artifact, src), [])
        rows = ask(artifact, name)
        if rows is None:
            continue
        if len(rows) > len(have):
            gained = True
            old[artifact, src] = [
                {
                    "time": _iso(now), "hunt_started": started, "hunt_id": hunt_id,
                    "artifact": artifact, "source": src, "category": category[artifact],
                    "client_id": r.get("ClientId") or r.get("client_id") or "",
                    "hostname": r.get("Fqdn") or r.get("Hostname") or "",
                    "row": r,
                }
                for r in rows
            ]  # fmt: skip
        n = max(len(rows), len(have))
        got[artifact] = got.get(artifact, 0) + n
        if n < said.get(name, 0):
            missing.append(f"{name}: the server says {said[name]} rows and {n} were read")
            looked.discard(name)
        else:
            looked.add(name)
    # the server's count over an artifact's sources covers those the catalogue does not list: they
    # are read to be counted, and not written
    listed = {name for _, _, name in parts}
    for name in row.get("artifact_sources") or []:
        artifact = str(name).split("/")[0]
        if artifact in ran and name not in listed and totals.get(artifact):
            rows = ask(artifact, str(name))
            got[artifact] = got.get(artifact, 0) + len(rows or [])
    for artifact in ran:
        n = got.get(artifact, 0)
        if artifact not in unread and n < totals.get(artifact, 0):
            # which source is short cannot be told: none of them counts as read
            looked = {x for x in looked if x.split("/")[0] != artifact}
            missing.append(f"{artifact}: the server counts {totals[artifact]} rows over its "
                           f"sources and {n} were read")  # fmt: skip
    if gained or not (missing or path.exists()):
        atomic_write(path, "".join(json.dumps(r, sort_keys=True) + "\n"
                                   for rows in old.values() for r in rows))  # fmt: skip
    return missing, bad, clients, sorted(looked)


def _marks(cfg) -> dict[str, dict]:
    """What is known of each hunt's file, one small file per hunt: ``done`` (read whole, given up
    with ``missing`` named, or ``accepted``), ``tries`` that failed, ``started`` and how its
    ``clients`` stood, and the ``sources`` read (``Artifact/Source``). A file that is not such an
    object is no mark."""
    out = {}
    for p in sorted((Path(cfg["state_dir"]) / "marks").glob("H.*.json")):
        try:
            mark = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            continue  # read again, and written anew
        if isinstance(mark, dict) and isinstance(mark.get("tries"), int):
            out[p.stem] = mark
    return out


def _write_mark(cfg, hunt_id: str, mark: dict, marks: dict) -> None:
    # no mode: the marks' directory decides whether the results group (the lake sender) reads them
    atomic_write(Path(cfg["state_dir"]) / "marks" / f"{hunt_id}.json",
                 json.dumps(mark, sort_keys=True) + "\n")  # fmt: skip
    marks[hunt_id] = mark


def _try_hunt(cfg, run, catalog, hunt_id, started, marks, now, newest=False) -> dict:
    """One try at a hunt that is not marked done; its mark afterwards. The try is written before
    the server is asked, so one that is cut off (the unit's limit) counts too. A mark keeps that
    the hunt was tried as the ``newest`` due one: given up, then or later, it is marked ``alarm``.
    One read whole, with every artifact of the catalogue in it and at least one row, is marked
    ``proves``."""
    mark = marks.get(hunt_id, {})
    if mark.get("done"):
        return mark
    tries = mark.get("tries", 0)
    cut_off = ["the reading was cut off before it ended"]
    base = {**mark, "started": started, **({"newest": True} if newest else {})}
    base.setdefault("sources", [])
    alarm = {"alarm": True} if base.get("newest") else {}
    if tries >= COLLECT_TRIES:  # every try was cut off
        _write_mark(cfg, hunt_id, {**base, **alarm, "done": True, "missing": cut_off}, marks)
        return marks[hunt_id]
    _write_mark(
        cfg, hunt_id, {**base, "done": False, "tries": tries + 1, "missing": cut_off}, marks
    )
    try:
        found = vql(cfg, run, f"SELECT * FROM hunts(hunt_id={_quote(hunt_id)})", strict=True)
        row = next((r for r in found if r.get("hunt_id") == hunt_id), None)
        if row is None:
            missing = ["every part: the server does not list the hunt"]
        else:
            missing, bad, base["clients"], base["sources"] = read_hunt(
                cfg, run, catalog, hunt_id, row, now, base["sources"]
            )
            base["bad_lines"] = bad or base.get("bad_lines", 0)
            path = Path(cfg["results_dir"]) / f"hunts-{hunt_id}.jsonl"
            every = {a["name"] for a in catalog["artifacts"]} <= set(row["artifacts"])
            base["proves"] = not missing and every and path.stat().st_size > 0
    except (OSError, TypeError, KeyError, AttributeError, *READ_ERRORS) as e:
        missing = [f"the hunt could not be read: {e}"[:300]]
    tries += bool(missing)
    done = not missing or tries >= COLLECT_TRIES
    _write_mark(cfg, hunt_id, {**base, **(alarm if done and missing else {}), "done": done,
                               "tries": tries, "missing": missing}, marks)  # fmt: skip
    return marks[hunt_id]


def _alarm(marks: dict) -> str | None:
    """The problem line of the hunts given up that were once the newest: each stays one until a
    newer hunt proves something (``proves``) or the operator accepts it."""
    proven = [m.get("started", 0) for m in marks.values() if m.get("proves")]
    red = sorted(
        (
            (m.get("started", 0), i)
            for i, m in marks.items()
            if m.get("alarm")
            and not m.get("accepted")
            and m.get("started", 0) >= max(proven, default=0)
        ),
        reverse=True,
    )
    if not red:
        return None
    hunt_id, more = red[0][1], len(red) - 1
    line = f"hunt {hunt_id}: given up after {COLLECT_TRIES} tries"
    line += f" (and {more} more)" if more else ""
    return f"{line}, missing: " + "; ".join(marks[hunt_id].get("missing") or [])


def _lock(cfg) -> int | None:
    """The one lock of whoever reads or marks hunts; None when somebody holds it."""
    state = Path(cfg["state_dir"])
    state.mkdir(parents=True, exist_ok=True)
    fd = os.open(state / "cycle.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def accept(cfg: dict, hunt_id: str, reason: str) -> str:
    """The operator's word that what a hunt's file is missing stays missing: its mark says so,
    and it is read and reported no more."""
    if not HUNT_ID.fullmatch(hunt_id):
        raise ValueError(f"not a hunt id: {hunt_id[:40]!r}")
    if not reason.strip():
        raise ValueError("a reason is needed")
    fd = _lock(cfg)
    if fd is None:
        raise RuntimeError("a cycle is running: try again")
    try:
        marks = _marks(cfg)
        if hunt_id not in marks:
            raise ValueError(f"the cycle has not tried {hunt_id}: there is nothing to accept")
        mark = {**marks[hunt_id], "done": True, "accepted": reason.strip()[:300]}
        _write_mark(cfg, hunt_id, mark, marks)
    finally:
        os.close(fd)
    return f"accepted {hunt_id}; the next cycle reports it no more"


def cycle(cfg: dict, run, now: float) -> int:
    """One run, alone: the fleet's state, then (when due) a hunt, then the hunts to read."""
    fd = _lock(cfg)
    if fd is None:
        print("another cycle is running: nothing done", file=sys.stderr)
        return 0
    try:
        return _cycle(cfg, run, now)
    finally:
        os.close(fd)


def _cycle(cfg: dict, run, now: float) -> int:
    """A read that fails is a named problem and never stands for "nothing there"."""
    begun = time.monotonic()
    status = {"schema": STATUS_SCHEMA, "checked_at": now, "service_up": False,
              "clients_total": None, "clients_fresh": None, "newest_seen_age_s": None,
              "problems": [], "stale_after_s": int(cfg["stale_after_minutes"]) * 60,
              "min_clients": int(cfg["min_clients"]),
              "max_age_s": int(cfg.get("max_age_minutes", 30)) * 60}  # fmt: skip
    problems = status["problems"]
    unwritten: list[str] = []

    def write():
        try:
            atomic_write(cfg["status_file"], json.dumps(status, sort_keys=True) + "\n")
        except OSError as e:
            unwritten[:] = [f"status not written: {e}"]

    try:
        catalog = load_catalog(cfg["catalog"])
        try:
            rows = vql(cfg, run, "SELECT client_id, last_seen_at FROM clients()", strict=True)
            status["service_up"] = True
            status.update(summarize_clients(rows, now, status["stale_after_s"]))
        except READ_ERRORS as e:
            problems.append(f"the fleet could not be read: {e}")
        may_start = False
        try:
            defs = vql(cfg, run, "SELECT name, required_permissions, implied_permissions FROM "
                       "artifact_definitions(names=[" + ", ".join(
                           _quote(a["name"]) for a in catalog["artifacts"]) + "])", strict=True)  # fmt: skip
            refused = live_problems(catalog, defs)
            problems += refused
            may_start = not refused
        except READ_ERRORS as e:
            problems.append(f"the artifact definitions could not be read: {e}")
        _hunts(cfg, run, catalog, now, status, may_start, write, begun)
    except (CatalogError, OSError, TypeError, KeyError, *READ_ERRORS) as e:
        problems.append(str(e))
    write()
    for p in problems + unwritten:
        print(p, file=sys.stderr)
    return 1 if problems or unwritten else 0


def _hunts(cfg, run, catalog, now, status, may_start: bool, write, begun: float) -> None:
    """The newest hunt that is due to be read is this run's business: given up, it is a problem
    until a newer one is read whole or it is accepted. The older ones are repaired, a few a run,
    and only reported."""
    state_path = Path(cfg["state_dir"]) / "hunts.json"
    state = _load_state(state_path)
    hunts, problems = state["hunts"], status["problems"]
    wait = float(cfg["collect_after_minutes"]) * 60

    def save():
        state["hunts"] = hunts[-MAX_STATE_HUNTS:]
        atomic_write(state_path, json.dumps(state, sort_keys=True) + "\n", 0o600)

    due = not hunts or now - max(float(h.get("started", 0)) for h in hunts) >= \
        float(cfg["hunt_interval_hours"]) * 3600  # fmt: skip
    if due and may_start:
        try:
            hunt_id = start_hunt(cfg, run, catalog, now)
        except READ_ERRORS as e:
            problems.append(f"no hunt was started: {e}")
        else:
            hunts.append({"hunt_id": hunt_id, "started": now, "collected": False})
            save()  # before anything else can fail: a started hunt is never started again
    try:
        listed = vql(cfg, run, "SELECT hunt_id, hunt_description, create_time FROM hunts()",
                     strict=True)  # fmt: skip
    except READ_ERRORS as e:
        problems.append(f"the server's hunts could not be listed: {e}")
        return  # nothing is tried: a server that does not answer uses up no tries
    ours = {
        str(r.get("hunt_id")): float(r.get("create_time") or 0) / 1e6
        for r in listed
        if str(r.get("hunt_description") or "").startswith(BASELINE)
    }
    marks = _marks(cfg)
    if not ours and (marks or any(Path(cfg["results_dir"]).glob("hunts-*.jsonl"))):
        problems.append("the server lists no hunt of this module, though results of some are held")
        return
    in_state = {str(h["hunt_id"]): float(h["started"]) for h in hunts}
    # our own record of when a hunt was started goes before the server's
    every = {i: s for i, s in (ours | in_state).items()
             if HUNT_ID.fullmatch(i) and now - s >= wait}  # fmt: skip
    # to be read: what the server lists, and what we started and have not closed
    open_ = {str(h["hunt_id"]) for h in hunts if not h.get("collected")}
    ripe = {i: s for i, s in every.items() if i in ours or i in open_}
    newest = max(every, key=every.get, default=None)
    status["reading"] = None
    old = [i for i in ripe if i != newest]
    per_cycle = int(cfg.get("repair_per_cycle", REPAIR_PER_CYCLE))
    # with the repair off, the older hunts that are not done are not "to read": nothing will read them
    left = "to_read" if per_cycle else "unread"

    def report():
        status["repair"] = {
            **({} if per_cycle else {"off": True}),
            left: sum(1 for i in old if not marks.get(i, {}).get("done")),
            "given_up": {
                i: m["missing"]
                for i, m in marks.items()
                if i != newest and m.get("done") and m.get("missing") and not m.get("accepted")
            },
        }
        status["bad_lines"] = {i: m["bad_lines"] for i, m in marks.items() if m.get("bad_lines")}
        # the newest hunt's clients, and every hunt with one that did not finish
        status["hunt_clients"] = {
            i: c
            for i, m in marks.items()
            if (c := m.get("clients")) and (i == newest or c["error"] or c["unfinished"])
        }
        for h in hunts:
            h["collected"] = bool(marks.get(str(h["hunt_id"]), {}).get("done"))

    known = list(problems)

    def alarm():  # again after each reading: any of them may give a hunt up
        line = _alarm(marks)
        problems[:] = known + ([line] if line else [])

    def reading(mark, tries):
        return {"hunt_id": newest, "try": tries, "of": COLLECT_TRIES,
                "missing": mark.get("missing") or []}  # fmt: skip

    if newest:
        mark = marks.get(newest, {})
        if newest in ripe and not mark.get("done"):
            # written before the hunt is read, so a run cut off in it leaves a truthful status
            status["reading"] = reading(mark, min(mark.get("tries", 0) + 1, COLLECT_TRIES))
            report()
            alarm()
            write()
            mark = _try_hunt(cfg, run, catalog, newest, ripe[newest], marks, now, newest=True)
        status["reading"] = None
        if mark and not mark.get("done"):
            status["reading"] = reading(mark, mark["tries"])
    alarm()
    report()
    save()
    write()  # before the repair: it may be cut off
    todo = sorted(
        (i for i in old if not marks.get(i, {}).get("done")),
        key=lambda i: (marks.get(i, {}).get("tries", 0), -ripe[i]),
    )
    for hunt_id in todo[:per_cycle]:
        if time.monotonic() - begun > UNIT_LIMIT_S / 3:
            break
        _try_hunt(cfg, run, catalog, hunt_id, ripe[hunt_id], marks, now)
    alarm()
    report()
    save()
    if status["repair"][left] or status["repair"]["given_up"]:
        said = "still to read" if per_cycle else "unread (the repair is off)"
        print(f"repair: {status['repair'][left]} older hunt(s) {said}, given up: "
              f"{', '.join(sorted(status['repair']['given_up'])) or 'none'}", file=sys.stderr)  # fmt: skip
    if status["bad_lines"]:
        print(f"lines that were no row, left out: {status['bad_lines']}", file=sys.stderr)


# --- the probes the health hook runs -------------------------------------------------------------


def probe(cfg: dict, run) -> list[str]:
    """What is wrong with the server's two listeners, probed from inside its container against
    its own certificate authority: the clients' port serves its certificate, the GUI port asks
    for a sign-in."""
    out = []
    ca = "config.Client.ca_certificate"
    try:
        r = vql(cfg, run, f"SELECT Response, Content FROM http_client(url='https://localhost:"
                f"{int(cfg.get('frontend_port', 8000))}/server.pem', root_ca={ca})", api=False)  # fmt: skip
        if (
            not r
            or r[0].get("Response") != 200
            or "BEGIN CERTIFICATE" not in str(r[0].get("Content"))
        ):
            out.append("the clients' port does not serve the server's certificate")
        g = vql(cfg, run, f"SELECT Response FROM http_client(url='https://localhost:"
                f"{int(cfg.get('gui_port', 8889))}/', root_ca={ca})", api=False)  # fmt: skip
        if not g or g[0].get("Response") != 401:
            out.append("the GUI port does not ask for a sign-in")
    except RuntimeError as e:
        out.append(f"a listener could not be probed: {e}")
    return out


def refusal(cfg: dict, run, query: str, plugin: str, done) -> str:
    """Is the principal refused this? ``"refused"`` only when the server says ``PermissionDenied``
    for ``plugin``; ``"done"`` when a row satisfies ``done``; else why it could not be told."""
    rc, out, err = _send(cfg, run, query, log=True)
    if any(done(r) for r in _rows(out)):
        return "done"
    lines = [x.strip() for x in err.splitlines() if x.strip()]
    denied = re.compile(rf"\[[A-Z]+\] \S+ {plugin}: PermissionDenied")
    if rc == 0 and any(denied.match(x) for x in lines):
        return "refused"
    said = [x for x in lines if QUERY_ERROR.match(x)] or lines
    return said[-1][:250] if said else f"exit {rc} and no word of a refusal"


def principal_problems(cfg: dict, run, catalog: dict) -> list[str]:
    """The hunt principal holds exactly the catalog's permissions and is refused to run a command
    and to define an artifact; it still reads."""
    out = []
    try:
        vql(cfg, run, "SELECT client_id FROM clients() LIMIT 1", strict=True)
    except RuntimeError as e:
        return [f"the hunt principal cannot read the fleet: {e}"]
    users = vql(
        cfg,
        run,
        f"SELECT name, effective_policy FROM gui_users() WHERE name = {_quote(cfg['principal'])}",
    )
    want = {p.lower() for p in catalog["principal"]["permissions"]}
    got = {
        k
        for k, v in ((users[0].get("effective_policy") or {}) if users else {}).items()
        if v is True
    }
    if got != want:
        out.append(f"the principal's permissions are {sorted(got)}, not {sorted(want)}")
    define = ("SELECT artifact_set(definition='name: Custom.Hnx.Probe\\ntype: CLIENT\\n"
              "sources:\\n- query: SELECT 1 FROM scope()') AS r FROM scope()")  # fmt: skip
    for what, past, query, plugin, done in (
        ("a command", "ran a command", "SELECT * FROM execve(argv=['/bin/true'])", "execve",
         lambda r: True),
        ("an artifact definition", "defined an artifact", define, "artifact_set",
         lambda r: bool(r.get("r"))),
    ):  # fmt: skip
        answer = refusal(cfg, run, query, plugin, done)
        if answer == "done":
            out.append(f"the hunt principal {past}")
        elif answer != "refused":
            out.append(f"could not measure whether the principal is refused {what}: {answer}")
    return out


# --- export and import ---------------------------------------------------------------------------


def safe_path(path) -> Path:
    s = str(path)
    p = Path(s)
    if not p.is_absolute() or ".." in p.parts or "." in p.parts[1:] or len(p.parts) < 4:
        raise TreeError(f"{s}: not an absolute, canonical path of four or more components")
    if os.path.normpath(s) != s:
        raise TreeError(f"{s}: not canonical")
    return p


def _walk(root: Path):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise TreeError(f"{root}: not a directory (or a link)")
    for cur, dirs, files in os.walk(root, followlinks=False):
        for d in list(dirs):
            if (Path(cur) / d).is_symlink():
                raise TreeError(f"{Path(cur) / d}: a link in a tree")
        for f in sorted(files):
            p = Path(cur) / f
            st = p.lstat()
            if p.is_symlink() or not p.is_file() or st.st_nlink != 1:
                raise TreeError(f"{p}: not a single-link regular file")
            yield p.relative_to(root).as_posix(), p


def _sha(path: Path) -> tuple[str, int]:
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def _write_listing(root: Path, rows: list[dict]) -> None:
    text = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
    atomic_write(root / "listing.jsonl", text, 0o600)


def export_tree(sources: dict[str, Path], dest) -> list[dict]:
    """Copy each source tree to ``dest/<name>/`` and list every file (key, size, sha256). Built
    beside ``dest`` and renamed into place whole; an existing ``dest`` is never touched."""
    dest = Path(dest)
    if dest.exists() or dest.is_symlink():
        raise TreeError(f"{dest}: an export already exists there")
    part = dest.parent / f".{dest.name}.partial"
    if part.exists():
        raise TreeError(f"{part}: a partial export is in the way (remove it by hand)")
    rows = []
    part.mkdir(parents=True, mode=0o700)
    for name, src in sorted(sources.items()):
        (part / name).mkdir(mode=0o700)  # a source with no file is still a directory of the export
        for rel, p in _walk(src):
            out = part / name / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "rb") as a, open(out, "xb") as b:
                b.write(a.read())
            os.chmod(out, 0o600)
            digest, size = _sha(out)
            rows.append({"key": f"{name}/{rel}", "size": size, "sha256": digest})
    if not rows:
        raise TreeError("the sources hold no file: an export of nothing is refused")
    _write_listing(part, rows)
    os.rename(part, dest)
    return rows


def check_export(src, names) -> list[dict]:
    src = Path(src)
    if src.is_symlink() or not src.is_dir():
        raise TreeError(f"{src}: not a directory")
    lst = src / "listing.jsonl"
    if lst.is_symlink() or not lst.is_file():
        raise TreeError("the export has no listing.jsonl")
    rows = [json.loads(x) for x in lst.read_text(encoding="utf-8").splitlines() if x.strip()]
    if not rows:
        raise TreeError("the listing names no file")
    listed = {}
    for r in rows:
        key = r.get("key", "")
        if key in listed or key.split("/", 1)[0] not in names or ".." in key.split("/"):
            raise TreeError(f"the listing names an unknown or repeated key: {key!r}")
        listed[key] = r
    found = {}
    for name in names:
        if (src / name).exists():
            for rel, p in _walk(src / name):
                found[f"{name}/{rel}"] = p
    if set(found) != set(listed):
        raise TreeError("the export holds files the listing does not name, or misses one it does")
    for key, p in found.items():
        digest, size = _sha(p)
        if (digest, size) != (listed[key]["sha256"], listed[key]["size"]):
            raise TreeError(f"{key}: differs from the listing")
    return rows


def import_tree(src, targets: dict[str, Path], uid: int, gid: int, stamp: str) -> None:
    """Install a checked export. Each target is built as a sibling and renamed into place; a
    populated target is renamed aside (``<target>.replaced-<stamp>``), never deleted."""
    src = Path(src)
    check_export(src, tuple(targets))
    resolved = {n: safe_path(t) for n, t in targets.items()}
    if not re.fullmatch(r"[A-Za-z0-9]{1,32}", stamp):
        raise TreeError("the stamp is letters and digits")
    for t in resolved.values():
        if t.is_symlink() or Path(f"{t}.restore").exists():
            raise TreeError(f"{t}: a link, or a restore is already staged beside it")
    for name, t in resolved.items():
        stage = Path(f"{t}.restore")
        stage.mkdir(mode=0o700, parents=True)
        for rel, p in _walk(src / name):
            out = stage / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "rb") as a, open(out, "xb") as b:
                b.write(a.read())
            os.chmod(out, 0o600)
        for cur, dirs, files in os.walk(stage):
            for x in dirs + files:
                os.chown(Path(cur) / x, uid, gid)
        os.chown(stage, uid, gid)
        os.chmod(stage, 0o700)
    for t in resolved.values():
        if t.exists() and any(t.iterdir()):
            os.rename(t, Path(f"{t}.replaced-{stamp}"))
        elif t.exists():
            t.rmdir()
        os.rename(Path(f"{t}.restore"), t)


# --- command line --------------------------------------------------------------------------------


def _cfg(path) -> dict:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise SystemExit(f"{p}: the config is not a regular file")
    return json.loads(p.read_text(encoding="utf-8"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="/etc/homelabnext/velociraptor.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("cycle")
    ac = sub.add_parser("accept")
    ac.add_argument("hunt_id")
    ac.add_argument("--reason", required=True)
    sub.add_parser("probe")
    sub.add_parser("catalog-check")
    sub.add_parser("principal-check")
    cs = sub.add_parser("client-seen")
    cs.add_argument("--client-id", required=True)
    cs.add_argument("--max-age-s", type=int, default=300)
    fc = sub.add_parser("fleet-check")
    fc.add_argument("--min-clients", type=int, required=True)
    calls = sub.add_parser("api").add_subparsers(dest="call", required=True)
    calls.add_parser("clients").add_argument("--limit", type=int, required=True)
    calls.add_parser("catalogue")
    hs = calls.add_parser("hunt-start")
    hs.add_argument("--key", required=True)
    hs.add_argument("--artifact", action="append", default=[])
    calls.add_parser("hunt-state").add_argument("--hunt-id", required=True)
    hr = calls.add_parser("hunt-results")
    hr.add_argument("--hunt-id", required=True)
    hr.add_argument("--artifact", required=True)
    hr.add_argument("--source", default="")
    hr.add_argument("--offset", type=int, default=0)
    hr.add_argument("--limit", type=int, required=True)
    g = sub.add_parser("gate")
    g.add_argument("artifact")
    g.add_argument("op")
    e = sub.add_parser("export")
    e.add_argument("--etc", required=True)
    e.add_argument("--datastore", required=True)
    e.add_argument("--dest", required=True)
    c = sub.add_parser("check-export")
    c.add_argument("--src", required=True)
    i = sub.add_parser("import")
    i.add_argument("--src", required=True)
    i.add_argument("--etc", required=True)
    i.add_argument("--datastore", required=True)
    i.add_argument("--uid", type=int, required=True)
    i.add_argument("--gid", type=int, required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd in ("export", "check-export", "import"):
            if a.cmd == "export":
                rows = export_tree(
                    {"etc": safe_path(a.etc), "datastore": safe_path(a.datastore)},
                    safe_path(a.dest),
                )
                print(json.dumps(rows))
            elif a.cmd == "check-export":
                print(json.dumps(check_export(safe_path(a.src), ("etc", "datastore"))))
            else:
                import_tree(safe_path(a.src), {"etc": safe_path(a.etc), "datastore": safe_path(a.datastore)},
                            a.uid, a.gid, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))  # fmt: skip
            return 0
        cfg = _cfg(a.config)
        if a.cmd == "cycle":
            return cycle(cfg, docker_runner, time.time())
        if a.cmd == "accept":
            print(accept(cfg, a.hunt_id, a.reason))
            return 0
        if a.cmd == "api":
            return api(cfg, docker_runner, a)
        if a.cmd == "client-seen":
            if not CLIENT_ID.fullmatch(a.client_id):
                raise ValueError(f"not a client id: {a.client_id[:40]!r}")
            rows = vql(cfg, docker_runner, "SELECT client_id, last_seen_at FROM clients(client_id="
                       + _quote(a.client_id) + ")")  # fmt: skip
            problems = seen_problems(rows, time.time(), a.max_age_s, a.client_id)
            for p in problems:
                print(p, file=sys.stderr)
            return 1 if problems else 0
        if a.cmd == "fleet-check":
            rows = vql(cfg, docker_runner, "SELECT client_id, last_seen_at FROM clients()")
            stale = int(cfg["stale_after_minutes"]) * 60
            problems = fleet_problems(rows, time.time(), stale, a.min_clients)
            for p in problems:
                print(p, file=sys.stderr)
            return 1 if problems else 0
        catalog = load_catalog(cfg["catalog"])
        if a.cmd == "gate":
            ok, why = gate(catalog, a.artifact, a.op)
            print("allowed" if ok else f"refused: {why}")
            return 0 if ok else 1
        if a.cmd == "catalog-check":
            names = ", ".join(_quote(x["name"]) for x in catalog["artifacts"])
            problems = live_problems(catalog, vql(cfg, docker_runner, "SELECT name, required_permissions, "
                                                  f"implied_permissions FROM artifact_definitions(names=[{names}])"))  # fmt: skip
        elif a.cmd == "probe":
            problems = probe(cfg, docker_runner)
        else:
            problems = principal_problems(cfg, docker_runner, catalog)
        for p in problems:
            print(p, file=sys.stderr)
        return 1 if problems else 0
    except (
        CatalogError, TreeError, RuntimeError, OSError, ValueError, subprocess.SubprocessError,
    ) as ex:  # fmt: skip
        print(f"refused: {ex}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
