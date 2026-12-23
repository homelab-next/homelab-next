# SPDX-License-Identifier: Apache-2.0
"""``hnx lake relay-watch``: a device that is not ours, using an overlay network's relays.

A client of an overlay network gets its relays' addresses from the control server and connects to
them without a DNS lookup, so a rule that waits for a relay's name never fires.  This job reads the
lake for flows to the addresses of the vendor's public relay map (TCP 443 or UDP 3478) from inside
sources that are not on the site's list of known devices.  A lookup of a control server's name is a
second, weaker sign.  STUN to any other address is no sign at all: calls and games use it.

A finding is one JSON line in ``findings_file``; the site's log agent carries it on.  At most two
per source address and UTC day: one for a lookup alone, and one more if a relay flow shows up
later (never the other way).  The job pages nobody and publishes nothing.

A run looks from the last day it examined (kept in ``examined``), at least from yesterday and at
most ``LOOK_BACK`` days back; days further back are said to be unexamined.

"Could not measure" is its own outcome (exit 100, one line on standard error) and never reads as
"nothing found": no usable relay map, a refused new map, the lake not answering or cutting its
answer, a segment that normally has rows of the flow sensor's connection log having none, no DNS
row at all, days left unexamined, an unreadable list of known devices,
or more sources than ``max_per_day``.  Standard output holds counts only.

The settings (YAML or JSON, ``--config``):

* ``lake_url``: the read-only lake MCP server, its HTTP form;
* ``map_url`` (https) and ``control_names``: the vendor's relay map and control server names;
* ``known_file``: ``devices: [{name, address, reason}]``;
* ``resolvers``: addresses that ask onward for others: no lookup sign from them;
* ``inside``: the site's own networks, as CIDRs;
* ``segments``: IPv4 /8, /16 or /24 networks that always have flow rows;
* ``state_dir``, ``findings_file``, ``max_per_day`` (20).

The relay map is outside data: it is bounded in size, checked for shape, and only values that
parse as addresses outside the site reach a query, as literals written from the parsed address.
It is fetched at most once a day; the last good copy is kept and used when a fetch fails, and a
new map that is empty or less than half the size of the kept one is refused.  After a real
shrinking, delete ``relay-map.json`` in ``state_dir``.

Exit: 0 measured, 2 bad settings, 100 could not measure (findings that were measurable are still
written).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from .._http import no_redirect_urlopen, read_bounded
from .._yaml import safe_load

MAP_MAX_BYTES = 1 << 20
MAP_MAX_ADDRESSES = 2000
MAP_REFRESH = timedelta(hours=24)
#: a kept copy older than this is still used, and the run says it could not measure
MAP_MAX_AGE = timedelta(days=7)
ANSWER_MAX_BYTES = 4 << 20
MAX_ROWS = 500
KEEP_DAYS = 40
LOOK_BACK = 7


class CouldNotMeasure(Exception):
    """This run cannot say whether the sign was there."""


class BadSettings(Exception):
    pass


@dataclass(frozen=True)
class Settings:
    lake_url: str
    map_url: str
    control_names: tuple[str, ...]
    known_file: Path
    resolvers: frozenset[Any]
    inside: tuple[Any, ...]
    segments: tuple[str, ...]  # textual prefixes: the fixed octets and a dot
    state_dir: Path
    findings_file: Path
    max_per_day: int = 20


def _prefix(cidr: str) -> str:
    net = ipaddress.ip_network(cidr)
    if net.version != 4 or net.prefixlen not in (8, 16, 24):
        raise BadSettings(f"segments: an IPv4 /8, /16 or /24, not {cidr}")
    return ".".join(str(net.network_address).split(".")[: net.prefixlen // 8]) + "."


def settings_from(doc: Any) -> Settings:
    if not isinstance(doc, Mapping):
        raise BadSettings("the settings are not a mapping")
    keys = set(Settings.__dataclass_fields__)
    missing = sorted(keys - {"max_per_day", "resolvers"} - set(doc))
    unknown = sorted(set(map(str, doc)) - keys)
    if missing or unknown:
        raise BadSettings(f"settings: missing {missing}, unknown {unknown}")
    try:
        names = tuple(str(n).lower().rstrip(".") for n in doc["control_names"])
        if not names or not all(re.fullmatch(r"[a-z0-9.-]+", n) for n in names):
            raise BadSettings("control_names: one or more host names")
        limit = doc.get("max_per_day", 20)
        if type(limit) is not int or not 1 <= limit <= 200:
            raise BadSettings("max_per_day: an integer from 1 to 200")
        out = Settings(
            lake_url=str(doc["lake_url"]),
            map_url=str(doc["map_url"]),
            control_names=names,
            known_file=Path(doc["known_file"]),
            resolvers=frozenset(ipaddress.ip_address(a) for a in doc.get("resolvers") or []),
            inside=tuple(ipaddress.ip_network(n) for n in doc["inside"]),
            segments=tuple(_prefix(str(n)) for n in doc["segments"]),
            state_dir=Path(doc["state_dir"]),
            findings_file=Path(doc["findings_file"]),
            max_per_day=limit,
        )
    except (TypeError, ValueError) as exc:
        raise BadSettings(str(exc)) from None
    if not out.inside or not out.segments:
        raise BadSettings("inside and segments must not be empty")
    if not out.map_url.startswith("https://"):
        raise BadSettings("map_url must be https")
    return out


def known_addresses(path: Path) -> set[Any]:
    """The addresses of the known devices.  A list that cannot be read, or is empty, is not an
    empty list: every device would be reported."""
    try:
        doc = safe_load(path.read_text(encoding="utf-8"))
        out = set()
        for d in doc["devices"]:
            if not d["name"] or not d["reason"]:
                raise ValueError("an entry without a name or a reason")
            out.add(ipaddress.ip_address(d["address"]))
    except Exception as exc:  # any unreadable list stops the run
        raise CouldNotMeasure(f"the list of known devices: {type(exc).__name__}") from None
    if not out:
        raise CouldNotMeasure("the list of known devices is empty")
    return out


def map_addresses(doc: Any, inside: Sequence[Any]) -> list[Any]:
    """``{Regions: {id: {Nodes: [{IPv4, IPv6}]}}}`` to sorted addresses; anything that does not
    parse, or could be one of the site's own, is left out."""
    found = set()
    try:
        for region in doc["Regions"].values():
            for node in region["Nodes"]:
                for key in ("IPv4", "IPv6"):
                    raw = node.get(key)
                    if not isinstance(raw, str) or "%" in raw:
                        continue
                    try:
                        a = ipaddress.ip_address(raw)
                    except ValueError:
                        continue
                    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
                        continue
                    if any(a.version == n.version and a in n for n in inside):
                        continue
                    found.add(a)
    except (KeyError, TypeError, AttributeError):
        raise CouldNotMeasure("the relay map does not have the expected shape") from None
    if not found:
        raise CouldNotMeasure("the relay map holds no address")
    if len(found) > MAP_MAX_ADDRESSES:
        raise CouldNotMeasure("the relay map holds too many addresses")
    return sorted(found, key=lambda a: (a.version, int(a)))


def fetch_map(url: str) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "relay-watch"})
    with no_redirect_urlopen(req, timeout=20) as resp:
        return json.loads(read_bounded(resp, MAP_MAX_BYTES))


def _write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def relay_map(
    s: Settings, fetch: Callable[[str], Any], now: datetime
) -> tuple[list[Any], timedelta, str | None]:
    """(addresses, age of the copy used, why the run is not a full measurement or None)."""
    cache = s.state_dir / "relay-map.json"
    old: list[Any] = []
    age = timedelta(0)
    if cache.exists():
        try:
            doc = json.loads(cache.read_text(encoding="utf-8"))
            old = [ipaddress.ip_address(a) for a in doc["addresses"]]
            age = now - datetime.fromisoformat(doc["fetched"])
        except (OSError, ValueError, KeyError, TypeError):
            raise CouldNotMeasure("the kept relay map cannot be read") from None
    if old and timedelta(0) <= age < MAP_REFRESH:
        return old, age, None
    ahead = age < timedelta(0)  # written while the clock was ahead: its age says nothing
    problem = None
    try:
        new = map_addresses(fetch(s.map_url), s.inside)
        if len(new) * 2 < len(old):
            problem = f"the new relay map is refused: {len(new)} addresses, {len(old)} before"
        else:
            _write(
                cache, json.dumps({"fetched": now.isoformat(), "addresses": [str(a) for a in new]})
            )
            return new, timedelta(0), None
    except CouldNotMeasure as exc:
        problem = f"the new relay map is refused: {exc}"
    except Exception as exc:  # no answer, not JSON, too large: the kept copy serves
        if not old:
            raise CouldNotMeasure(f"no relay map: {type(exc).__name__}") from None
        if ahead:
            problem = (
                "the relay map could not be fetched and the kept copy is dated ahead of the clock"
            )
        elif age > MAP_MAX_AGE:
            problem = f"the relay map could not be fetched and the kept copy is {age.days} days old"
        return old, age, problem
    if not old:
        raise CouldNotMeasure(problem)
    return old, age, problem


def _ts(t: datetime) -> str:
    return f"TIMESTAMP '{t.astimezone(UTC):%Y-%m-%d %H:%M:%S} UTC'"


def _window(start: datetime, end: datetime) -> str:
    return f"time >= {_ts(start)} AND time < {_ts(end)}"


_DAY = "CAST(date(time AT TIME ZONE 'UTC') AS varchar)"


def relay_sql(addresses: Iterable[Any], start: datetime, end: datetime) -> str:
    # both written forms of an IPv6 address: the sensor's one is not ours to choose
    texts = sorted({t for a in addresses for t in (a.compressed, a.exploded)})
    into = ", ".join(f"'{t}'" for t in texts)
    return (
        f"SELECT src_endpoint.ip AS src, {_DAY} AS day, dst_endpoint.port AS port, count(*) AS flows, "
        "count(DISTINCT dst_endpoint.ip) AS relays FROM soc.network_activity "
        f"WHERE {_window(start, end)} AND lower(dst_endpoint.ip) IN ({into}) "
        "AND ((dst_endpoint.port = 443 AND lower(protocol_name) = 'tcp') "
        "OR (dst_endpoint.port = 3478 AND lower(protocol_name) = 'udp')) "
        "GROUP BY 1, 2, 3 ORDER BY 1, 2, 3"
    )


def lookup_sql(names: Sequence[str], start: datetime, end: datetime) -> str:
    into = ", ".join(f"'{n}', '{n}.'" for n in names)  # names are checked by settings_from
    return (
        f"SELECT src_endpoint.ip AS src, {_DAY} AS day, count(*) AS lookups FROM soc.dns_activity "
        f"WHERE {_window(start, end)} AND lower(query_hostname) IN ({into}) "
        "GROUP BY 1, 2 ORDER BY 1, 2"
    )


def segment_sql(prefixes: Sequence[str], start: datetime, end: datetime) -> str:
    cols = ", ".join(
        f"count_if(strpos(src_endpoint.ip, '{p}') = 1) AS s{i}" for i, p in enumerate(prefixes)
    )
    # connection_uid: only the flow sensor's connection log sets it.  A router's log lines carry a
    # source address too, and would hide a dead sensor
    return (
        f"SELECT {cols} FROM soc.network_activity "
        f"WHERE {_window(start, end)} AND connection_uid IS NOT NULL"
    )


def dns_rows_sql(start: datetime, end: datetime) -> str:
    return f"SELECT count(*) AS n FROM soc.dns_activity WHERE {_window(start, end)}"


def mcp_query(url: str) -> Callable[[str], list[dict[str, Any]]]:
    def query(sql: str) -> list[dict[str, Any]]:
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "query", "arguments": {"sql": sql, "max_rows": MAX_ROWS}},
        }
        req = urllib.request.Request(
            url,
            json.dumps(body).encode(),
            {"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with no_redirect_urlopen(req, timeout=90) as resp:
                result = json.loads(read_bounded(resp, ANSWER_MAX_BYTES))["result"]
            text = result["content"][0]["text"]
            if result.get("isError"):
                raise CouldNotMeasure(f"the lake refused: {text[:200]}")
            answer = json.loads(text)
            if answer["truncated"]:
                raise CouldNotMeasure("the lake cut its answer")
            return [dict(zip(answer["columns"], r, strict=True)) for r in answer["rows"]]
        except CouldNotMeasure:
            raise
        except Exception as exc:  # refused, timed out, not an answer
            raise CouldNotMeasure(f"the lake did not answer: {type(exc).__name__}") from None

    return query


def _source(s: Settings, known: set[Any], raw: Any) -> str | None:
    """The source address to report, or None (outside the site, known, not an address)."""
    try:
        a = ipaddress.ip_address(str(raw))
    except ValueError:
        return None
    if a in known or not any(a.version == n.version and a in n for n in s.inside):
        return None
    return a.compressed


def signs(
    s: Settings,
    known: set[Any],
    flows: Iterable[Mapping[str, Any]],
    lookups: Iterable[Mapping[str, Any]],
) -> dict[tuple[str, str], dict[str, Any]]:
    """(source, day) to what was seen."""
    out: dict[tuple[str, str], dict[str, Any]] = {}

    def entry(src: str, day: str) -> dict[str, Any]:
        return out.setdefault((src, day), {"https_flows": 0, "stun_flows": 0, "lookups": 0})

    for r in flows:
        if src := _source(s, known, r["src"]):
            entry(src, str(r["day"]))["https_flows" if r["port"] == 443 else "stun_flows"] += r[
                "flows"
            ]
    for r in lookups:
        src = _source(s, known, r["src"])
        if src and ipaddress.ip_address(src) not in s.resolvers:
            entry(src, str(r["day"]))["lookups"] += r["lookups"]
    return out


def _key(line: str) -> str | None:
    """``day|source|lookup`` or ``day|source|relay``: what a written line reported."""
    try:
        doc = json.loads(line)
        strength = "lookup" if doc["sign"] == "lookup" else "relay"
        return f"{doc['day']}|{doc['srcip']}|{strength}"
    except (ValueError, KeyError, TypeError):
        return None


def reported(s: Settings) -> set[str]:
    """What was already reported: the kept state AND the findings file, so a run that stopped
    between writing a line and saving the state does not write it again."""
    keys: set[str] = set()
    try:
        state = s.state_dir / "reported.json"
        if state.exists():
            keys.update(json.loads(state.read_text(encoding="utf-8")))
        if s.findings_file.exists():
            with s.findings_file.open(encoding="utf-8", errors="replace") as fh:
                keys.update(k for line in fh if (k := _key(line)))
    except (OSError, ValueError, TypeError) as exc:
        raise CouldNotMeasure(f"what was already reported: {type(exc).__name__}") from None
    return keys


def append(path: Path, lines: Sequence[str]) -> None:
    """Whole lines only; a line cut by an earlier crash is closed first."""
    with path.open("a+b") as fh:
        if fh.tell():
            fh.seek(-1, os.SEEK_END)
            if fh.read(1) != b"\n":
                fh.write(b"\n")
        for line in lines:
            fh.write(line.encode() + b"\n")
            fh.flush()


def first_day(s: Settings, today: date) -> tuple[date, str | None]:
    """(the first day this run looks at, what stays unexamined or None)."""
    yesterday, oldest = today - timedelta(days=1), today - timedelta(days=LOOK_BACK)
    path = s.state_dir / "examined"
    if not path.exists():
        return yesterday, None
    try:
        last = date.fromisoformat(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        raise CouldNotMeasure("the record of the last examined day cannot be read") from None
    if last > today:
        return oldest, "the record of the last examined day is ahead of the clock"
    if last < oldest:
        return oldest, f"not examined: {last} to {oldest - timedelta(days=1)}"
    return min(last, yesterday), None


def run(
    s: Settings,
    query: Callable[[str], list[dict[str, Any]]],
    fetch: Callable[[str], Any],
    now: datetime,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """One run.  Raises CouldNotMeasure when nothing could be measured; ``problems`` in the
    answer says what could not, when the rest could."""
    end = now.astimezone(UTC).replace(microsecond=0)
    day_start = end.replace(hour=0, minute=0, second=0)
    known = known_addresses(s.known_file)
    first, gap = first_day(s, end.date())
    start = day_start - timedelta(days=(end.date() - first).days)
    addresses, age, map_problem = relay_map(s, fetch, end)
    problems = [map_problem] if map_problem else []

    day_ago = end - timedelta(hours=24)
    seen = query(segment_sql(s.segments, day_ago, end))
    empty = [p for i, p in enumerate(s.segments) if not (seen and seen[0].get(f"s{i}"))]
    if len(empty) == len(s.segments):
        raise CouldNotMeasure("no flow row from any segment in the last 24 hours")
    if empty:
        problems.append(f"no flow row in the last 24 hours from {len(empty)} segment(s): {empty}")
    dns = query(dns_rows_sql(day_ago, end))
    if not (dns and dns[0].get("n")):
        problems.append("no DNS row in the last 24 hours")

    found = signs(
        s,
        known,
        query(relay_sql(addresses, start, end)),
        query(lookup_sql(s.control_names, start, end)),
    )
    done = reported(s)
    per_day: dict[str, set[str]] = {}
    for key in done:
        day, src, _ = key.split("|")
        per_day.setdefault(day, set()).add(src)
    lines, held = [], 0
    for (src, day), what in sorted(found.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        relay = what["https_flows"] + what["stun_flows"]
        strength = "relay" if relay else "lookup"
        # a relay line says all a lookup line would; a lookup line does not say there was a flow
        if f"{day}|{src}|relay" in done or f"{day}|{src}|{strength}" in done:
            continue
        sources = per_day.setdefault(day, set())
        if src not in sources and len(sources) >= s.max_per_day:
            held += 1
            continue
        sources.add(src)
        done.add(f"{day}|{src}|{strength}")
        sign = "relay+lookup" if relay and what["lookups"] else strength
        doc = {"hnx_relay_finding": True, "srcip": src, "day": day, "sign": sign, **what}
        lines.append(json.dumps(doc, separators=(",", ":")))
    if held:
        problems.append(f"{held} source(s) over max_per_day={s.max_per_day} were not reported")
    if not dry_run:
        append(s.findings_file, lines)
        cutoff = (end - timedelta(days=KEEP_DAYS)).date().isoformat()
        _write(s.state_dir / "reported.json", json.dumps(sorted(k for k in done if k >= cutoff)))
        # a day counts as examined only when nothing else stood in the way; a gap is said once
        if not problems:
            _write(s.state_dir / "examined", end.date().isoformat() + "\n")
    if gap:
        problems.append(gap)
    notes = []
    if age < timedelta(0):
        notes.append("the kept relay map is dated ahead of the clock")
    return {
        "sources": len({src for src, _ in found}),
        "new": len(lines),
        "map_addresses": len(addresses),
        "map_age_hours": int(age.total_seconds() // 3600),
        "problems": problems,
        "notes": notes,
    }


def command(
    ns: argparse.Namespace,
    *,
    query: Any = None,
    fetch: Any = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> int:
    try:
        s = settings_from(safe_load(Path(ns.config).read_text(encoding="utf-8")))
    except Exception as exc:  # an unreadable or wrong settings file
        print(f"relay-watch: settings: {exc}", file=sys.stderr)
        return 2
    now = ns.now or clock()
    try:
        s.state_dir.mkdir(parents=True, exist_ok=True)
        r = run(s, query or mcp_query(s.lake_url), fetch or fetch_map, now, dry_run=ns.dry_run)
    except Exception as exc:  # anything that stops the check is "could not measure", said out loud
        why = str(exc) if isinstance(exc, CouldNotMeasure) else type(exc).__name__
        print(f"relay-watch: COULD NOT MEASURE: {why}", file=sys.stderr)
        return 100
    print(
        f"relay-watch: {r['sources']} unlisted source(s), {r['new']} new finding(s); relay map "
        f"{r['map_addresses']} addresses, {r['map_age_hours']} h old"
    )
    for note in r["notes"]:
        print(f"relay-watch: note: {note}", file=sys.stderr)
    for problem in r["problems"]:
        print(f"relay-watch: COULD NOT MEASURE: {problem}", file=sys.stderr)
    if r["problems"]:
        return 100
    if not ns.dry_run:
        (s.state_dir / "checked").write_text(now.isoformat() + "\n", encoding="utf-8")
    return 0
