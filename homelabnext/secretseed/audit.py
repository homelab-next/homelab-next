# SPDX-License-Identifier: Apache-2.0
"""``hnx secrets audit`` (ADR-0045 decisions 4, 10 and 11).

``--metadata`` lists the store and reads metadata only: a token with no read capability on the
values is enough.  ``--values`` reads every value and compares their HMAC-SHA256 under a key
drawn for that run, which is never written anywhere.  Both report names, never a value.  What
could not be read is reported apart and is never a pass.
"""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from . import NAME, SeedError, Spec, ValueStore, _deleted_by, _when, drill
from .rotate import Stored, value_date

if TYPE_CHECKING:
    from .owners import Owners


@dataclass
class Report:
    names: int = 0  # stored names looked at
    findings: list[str] = field(default_factory=list)
    unmeasured: list[str] = field(default_factory=list)

    @property
    def code(self) -> int:
        """0 clean, 1 something found, 100 nothing found but not everything could be read."""
        return 1 if self.findings else (100 if self.unmeasured else 0)


def _shown(name: str) -> str:
    # a name in the store is anyone's text: one a file could not name is shown quoted
    return f"secret:{name}" if NAME.match(name) else repr(name)


def _version(meta: dict | None) -> dict | None:
    """The current version's entry of ``meta``."""
    current = (meta or {}).get("current_version")
    if not isinstance(current, int):
        return None
    entry = (meta.get("versions") or {}).get(str(current))
    return entry if isinstance(entry, dict) else None


def _older(meta: dict) -> list[int]:
    """Every version before the current one that is not destroyed."""
    return Stored("", meta["current_version"], meta.get("versions") or {}, {}).older


#: how far ahead a store's clock may run before a version's time is taken for wrong
_SKEW = datetime.timedelta(minutes=5)


def _listed(bao: ValueStore, report: Report) -> list[str] | None:
    """Every stored name, or None when they cannot be listed.  A mount that lists none is not
    measured either: it is likelier the wrong one than an empty lab."""
    try:
        names = bao.names()
    except SeedError as exc:
        report.unmeasured.append(str(exc))
        return None
    if not names:
        report.unmeasured.append(f"the mount {bao.mount!r} lists no name: the wrong mount?")
    return names


def _drills(
    out: Report, spec: Spec, bao: ValueStore, now: datetime.datetime, record: Path | None
) -> None:
    """F-06's drill rule, for a spec that lists drills (or a caller that names a record)."""
    if record is None:
        if spec.drill:
            out.unmeasured.append("the spec lists drills: pass --drills with their record")
        return
    findings, unmeasured = drill.check_record(record, spec.drill, drill.store_of(bao), now)
    out.findings += findings
    out.unmeasured += unmeasured
    if not spec.drill and not findings:
        out.unmeasured.append("--drills: the spec lists no drill, so there is nothing to judge")


def metadata(
    spec: Spec,
    bao: ValueStore,
    named: dict[str, list[str]],
    owners: Owners,
    now: datetime.datetime,
    drills: Path | None = None,
) -> Report:
    """Every name past its rotate-by date, unfinished rotation, stale or unowned name, deleted
    current version and expired standing exception.  ``named`` is what the files name."""
    out = Report()
    out.findings += [
        f"the transitional exception {e.match!r} expired on {e.expires}"
        for e in spec.expired(now.date())
    ]
    _drills(out, spec, bao, now, drills)
    names = _listed(bao, out)
    if names is None:
        return out
    if names:
        out.findings += [
            f"{_shown(n)} is named by the files and not in the store"
            for n in sorted(set(named) - set(names))
        ]
    out.findings += [
        f"{_shown(n)} is under a permanent exception and its rule sets no max_age of at most 90d"
        for n in spec.unrotated_permanent(sorted(set(names) | set(named)))
    ]
    permanent = [e.match for e in spec.exceptions if e.permanent]
    for name in names:
        out.names += 1
        shown = _shown(name)
        # a gateway's admin key is the deploy's, whether or not a scanned file names it
        if name not in named and not owners.is_admin(name):
            out.findings.append(f"{shown} is stale: in the store, and no file names it")
        elif not owners.of(name):
            out.findings.append(f"{shown} is unowned: no principal declares it")
        meta, failed = None, ""
        try:
            meta = bao.metadata(name)
        except SeedError as exc:
            failed = str(exc)
        entry = _version(meta)
        if entry is None:
            out.unmeasured.append(failed or f"{shown}: listed, but it has no current version")
            continue
        if (meta.get("custom_metadata") or {}).get("drill_made") and name not in spec.drill:
            out.findings.append(f"{shown} was made by a drill and is no longer listed in drill:")
        if older := _older(meta):
            listed = ", ".join(map(str, older))
            out.findings.append(
                f"{shown} has an unfinished rotation: old version(s) {listed} still readable"
            )
        if entry.get("destroyed") or _deleted_by(entry.get("deletion_time"), now):
            out.findings.append(f"{shown}: its current version is deleted")
            continue
        written = value_date(meta.get("custom_metadata") or {}, meta["current_version"])
        created = _when(entry.get("created_time"))
        if written is not None:  # written back from an older version: the value is that old
            since = _when(written)
            created = min(created, since) if created and since else None
        if created is None:
            out.unmeasured.append(f"{shown}: the store gives no time for its current value")
            continue
        if created > now + _SKEW:
            out.findings.append(
                f"{shown}: the store dates its value {created.date()}, in the future: its age "
                "is not known"
            )
            continue
        rule = spec.rule(name)
        if now - created > rule.age:
            under = [m for m in permanent if fnmatch.fnmatchcase(name, m)]
            also = f", under the permanent exception {under[0]!r}" if under else ""
            out.findings.append(
                f"{shown} is past its rotate-by date: its value is from {created.date()}, and "
                f"may be {rule.age.days} days old{also}"
            )
    return out


def values(bao: ValueStore, now: datetime.datetime) -> Report:
    """Every group of names that hold one value."""
    out = Report()
    names = _listed(bao, out)
    if names is None:
        return out
    key = secrets.token_bytes(32)  # this run's, in memory only
    seen: dict[bytes, list[str]] = {}
    for name in names:
        value, failed = None, ""
        try:
            entry = _version(bao.metadata(name))
            if entry and (entry.get("destroyed") or _deleted_by(entry.get("deletion_time"), now)):
                continue  # nothing reads it
            value = bao.fields(name).get(bao.field)
        except SeedError as exc:
            failed = str(exc)
        if failed:
            out.unmeasured.append(failed)
            continue
        if not isinstance(value, str) or not value.strip():
            out.unmeasured.append(f"{_shown(name)}: no {bao.field!r} to compare")
            continue
        out.names += 1
        digest = hmac.new(key, value.strip().encode("utf-8", "surrogatepass"), hashlib.sha256)
        seen.setdefault(digest.digest(), []).append(name)
    out.findings = [
        f"one value under {len(group)} names: {', '.join(map(_shown, group))}"
        for group in seen.values()
        if len(group) > 1
    ]
    return out
