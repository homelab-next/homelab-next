# SPDX-License-Identifier: Apache-2.0
"""In-memory authoritative zone (``dns`` fake) and a case-sensitive defect."""

from __future__ import annotations

import json
import re
import string
from dataclasses import replace

from conformance.fakes.portable_defects import (
    IgnoresTheSlot,
    ImportsBeforeRefusing,
    ImportsFromMemory,
    KeepsHeldRecords,
)
from conformance.fakes.portable_tree import (
    ChangesIds,
    DoublesHeldRecords,
    DropsDetail,
    LosesARecord,
    TreePortable,
    canonical_json,
)
from conformance.protocols.dns import (
    ConflictingRecord,
    Record,
    check_record,
    follow,
    norm,
)


class FakeDnsZone:
    features = frozenset()

    def __init__(self) -> None:
        self._r: dict[str, set[Record]] = {}

    def _norm(self, name: str) -> str:
        return norm(name)

    def add(self, name: str, rtype: str, value: str, ttl: int = 300) -> Record:
        rtype = check_record(rtype, value, ttl)
        key = self._norm(name)
        have = self._r.setdefault(key, set())
        types = {r.rtype for r in have}
        if (rtype == "CNAME" and types - {"CNAME"}) or (rtype != "CNAME" and "CNAME" in types):
            raise ConflictingRecord(f"{key}: a CNAME cannot coexist with other records")
        if rtype == "CNAME":
            have.clear()
        rec = Record(key, rtype, value if rtype == "TXT" else self._norm(value), ttl)
        have.discard(next((r for r in have if (r.rtype, r.value) == (rec.rtype, rec.value)), None))
        have.add(rec)
        return rec

    def lookup(self, name: str, rtype: str) -> list[Record]:
        return follow(lambda key: self._r.get(key, ()), name, rtype)

    def remove(self, name: str, rtype: str, value: str | None = None) -> int:
        have = self._r.get(self._norm(name), set())
        doomed = [r for r in have if r.rtype == rtype.upper() and value in (None, r.value)]
        for r in doomed:
            have.discard(r)
        if not have:
            self._r.pop(self._norm(name), None)
        return len(doomed)


class CaseSensitiveDnsZone(FakeDnsZone):
    """Defect: names are compared exactly, so ``Host`` and ``host`` are different names."""

    def _norm(self, name: str) -> str:
        return name.rstrip(".")


_PLAIN = frozenset(string.ascii_letters + string.digits + "-_.*")
_LINE = re.compile(r"(\S+) ([0-9]+) IN (A|AAAA|CNAME|TXT) (.+)")
_QUOTED = re.compile(r'"((?:[^"\\]|\\[0-9]{3}|\\[^0-9])*)"')
_ESCAPE = re.compile(rb"\\([0-9]{3}|[^0-9])")


def _name_text(name: str) -> str:
    """A name with its closing dot, every other byte written as ``\\DDD`` (RFC 1035 5.1)."""
    plain = (c if c in _PLAIN else "".join(f"\\{b:03d}" for b in c.encode()) for c in name)
    return "".join(plain) + "."


def _txt_text(value: str) -> str:
    """Quoted strings of at most 255 bytes each, which a reader joins."""
    raw = value.encode("utf-8")
    chunks = [raw[i : i + 255] for i in range(0, len(raw), 255)]
    return " ".join(
        '"'
        + "".join(chr(b) if 32 <= b < 127 and b not in b'"\\' else f"\\{b:03d}" for b in chunk)
        + '"'
        for chunk in chunks
    )


def _unescape(text: str) -> str:
    def one(m: re.Match[bytes]) -> bytes:
        return bytes([int(m[1])]) if len(m[1]) == 3 else m[1]

    return _ESCAPE.sub(one, text.encode("utf-8")).decode("utf-8")


def _absolute(text: str) -> str:
    if not text.endswith("."):
        raise ValueError("a name in this file is absolute")
    return _unescape(text[:-1])


def _zone_line(line: str) -> tuple[str, str, str, int]:
    m = _LINE.fullmatch(line)
    if m is None:
        raise ValueError("not a record line")
    owner, ttl, rtype, data = m.groups()
    if rtype == "TXT":
        parts = _QUOTED.findall(data)
        if " ".join(f'"{p}"' for p in parts) != data:
            raise ValueError("not quoted strings")
        raw = "".join(parts)
        value = _unescape(raw)
    else:
        value = _absolute(data) if rtype == "CNAME" else data
    return _absolute(owner), rtype, value, int(ttl)


class PortableDnsZone(TreePortable, FakeDnsZone):
    """The zone fake with ``zone-file`` export/import: one master file, ``zone.db``.  It reads
    back the form it writes (absolute names, one record to a line, no directives)."""

    features = frozenset({"portable"})
    slot = "dns"
    export_formats = ("zone-file",)

    def records(self) -> tuple[Record, ...]:
        held = (r for have in self._r.values() for r in have)
        return tuple(sorted(held, key=lambda r: (r.name, r.rtype, r.value)))

    def _write(self, dest):
        lines = []
        for r in self.records():
            data = r.value
            if r.rtype == "TXT":
                data = _txt_text(r.value)
            elif r.rtype == "CNAME":
                data = _name_text(r.value)
            lines.append(f"{_name_text(r.name)} {r.ttl} IN {r.rtype} {data}\n")
        (dest / "zone.db").write_bytes("".join(lines).encode("utf-8"))
        (dest / "index.json").write_bytes(canonical_json({"records": len(lines)}))

    def _load(self, staged):
        if set(staged) != {"index.json", "zone.db"}:
            raise ValueError("a zone export is zone.db and index.json")
        zone = FakeDnsZone()
        body = staged["zone.db"].decode("utf-8")
        if body and not body.endswith("\n"):
            raise ValueError("zone.db ends in the middle of a line")
        lines = [x for x in body.split("\n") if x]
        for line in lines:
            zone.add(*_zone_line(line))  # the contract's own checks, CNAME rules included
        if len(lines) != json.loads(staged["index.json"])["records"]:
            raise ValueError("zone.db does not hold as many records as the index says")
        if sum(len(have) for have in zone._r.values()) != len(lines):
            raise ValueError("a record is in the file twice")
        return zone._r

    def _apply(self, loaded):
        self._r = loaded

    # -- what the defects work on --------------------------------------------------------------

    def _state(self):
        return {name: set(have) for name, have in self._r.items()}

    def _set(self, state):
        self._r = {name: set(have) for name, have in state.items()}

    def _each(self, state, change):
        return {name: {change(r) for r in have} for name, have in state.items()}

    def _keep(self, held, new):
        def old(r):
            same = (x for x in held.get(r.name, ()) if (x.rtype, x.value) == (r.rtype, r.value))
            return next(same, r)

        return self._each(new, old)

    def _lose(self, state):
        state.pop(max(state), None)
        return state

    def _rekey(self, state):
        return {
            f"moved.{name}": {replace(r, name=f"moved.{name}") for r in have}
            for name, have in state.items()
        }

    def _strip(self, state):
        return self._each(state, lambda r: replace(r, ttl=300))

    def _double(self, held, new):
        for name in held:
            if name in new:
                new[f"again.{name}"] = {replace(r, name=f"again.{name}") for r in new[name]}
        return new


class LostDnsZone(LosesARecord, PortableDnsZone):
    pass


class RenamingDnsZone(ChangesIds, PortableDnsZone):
    pass


class TtlResettingDnsZone(DropsDetail, PortableDnsZone):
    pass


class DoublingDnsZone(DoublesHeldRecords, PortableDnsZone):
    pass


class MemoryDnsZone(ImportsFromMemory, PortableDnsZone):
    pass


class KeepingDnsZone(KeepsHeldRecords, PortableDnsZone):
    pass


class HalfDnsZone(ImportsBeforeRefusing, PortableDnsZone):
    pass


class SlotlessDnsZone(IgnoresTheSlot, PortableDnsZone):
    pass
