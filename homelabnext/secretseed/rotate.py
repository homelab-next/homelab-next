# SPDX-License-Identifier: Apache-2.0
"""``hnx secrets rotate`` (ADR-0045 decision 10): a new KV v2 version with check-and-set on the
current one, the old version kept until ``--finish``.

The store itself says where a rotation stands: it is unfinished while any version before the
current one is not destroyed.  So a run that stops between two of its steps leaves nothing to
repair by hand: a second ``rotate`` refuses while an old version is kept, and ``--finish`` takes
it from there.  The custom metadata is a record of the rotation: what it says about one version
is believed only for that version.

No value is printed, logged, put into an argument or kept in an exception.
"""

from __future__ import annotations

import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from homelabnext._http import credential_opener

from . import (
    UNCLASSIFIED,
    Copies,
    Probe,
    SeedConfigError,
    SeedError,
    Spec,
    ValueStore,
    _deleted_by,
    _refuse_shadowed_marks,
)

#: the store allows 512 bytes in a custom metadata value
MAX_REASON = 400
_MAX_META = 512
#: the most one probe may take altogether, however slowly an answer comes
PROBE_DEADLINE = 30.0
#: what a rotation records about its own version; dropped when the record moves to another
_OF_ONE_VERSION = ("rotated_at", "rotated_by", "reason", "rule", "probe", "forced_reason")
#: what the way back records; a rotation ends it
_OF_THE_WAY_BACK = ("back", "left")


@dataclass(frozen=True)
class Stored:
    """A name as the store's metadata has it."""

    name: str
    current: int
    versions: dict
    custom: dict
    max_versions: int = 0  # 0: the mount's

    @property
    def older(self) -> list[int]:
        """Every version before the current one that is not destroyed: each still holds a value
        that someone who reads the store gets (a soft-deleted one can be undeleted)."""
        return sorted(
            int(n)
            for n, entry in self.versions.items()
            if n.isdecimal() and int(n) < self.current and not entry.get("destroyed")
        )

    @property
    def record(self) -> dict:
        """The custom metadata when it is about the current version, else nothing."""
        return dict(self.custom) if self.custom.get("version") == str(self.current) else {}


def stored(bao: ValueStore, name: str, now: datetime) -> Stored:
    meta = bao.metadata(name)
    if meta is None:
        raise SeedError(f"secret:{name} is not in the store: create it first (hnx secrets seed)")
    current, versions = meta.get("current_version"), meta.get("versions") or {}
    entry = versions.get(str(current))
    if not isinstance(current, int) or not isinstance(entry, dict):
        raise SeedError(f"secret:{name}: its metadata names no current version")
    if entry.get("destroyed") or _deleted_by(entry.get("deletion_time"), now):
        raise SeedError(f"secret:{name}: its current version is deleted: restore it first")
    custom = meta.get("custom_metadata") or {}
    return Stored(name, current, versions, custom, meta.get("max_versions") or 0)


def refuse(name: str, spec: Spec, supplied: bool) -> None:
    """What the spec alone says against rotating ``name`` this way."""
    _refuse_shadowed_marks([name], spec)
    rule = spec.rule(name)
    if rule.kind == UNCLASSIFIED:
        raise SeedConfigError(f"secret:{name}: no rule in the spec matches it: add one first")
    if rule.kind == "external" and not supplied:
        raise SeedConfigError(
            f"secret:{name} is external ({rule.how}): give the new value with --ask or --from-file"
        )
    if rule.kind != "external" and supplied and rule.takes_no_supplied_value:
        raise SeedConfigError(
            f"secret:{name}: its rule is marked broad or fresh, so the value is drawn here: "
            "leave out --ask and --from-file"
        )


def _listed(versions: list[int]) -> str:
    return f"version{'s' if len(versions) > 1 else ''} {', '.join(map(str, versions))}"


def check_finished(found: Stored) -> None:
    if found.older:
        raise SeedError(
            f"secret:{found.name} has an unfinished rotation: {_listed(found.older)} still "
            f"readable beside version {found.current}. Deploy its consumers, then: "
            f"hnx secrets rotate {found.name} --finish --run"
        )


def check_room(found: Stored, bao: ValueStore, copied: int | None = None) -> None:
    """Refuse when the store would drop, at the next write, a version that is still needed
    (``copied`` is the one whose fields the write carries over)."""
    kept = found.max_versions or bao.mount_max_versions()
    if kept < 2:
        raise SeedError(
            f"secret:{found.name}: the store keeps {kept} version of it (max_versions), so a "
            "write would drop the value in use at once: set it to 2 or more"
        )
    pushed = [
        v for v in (*found.older, found.current) if v <= found.current + 1 - kept and v != copied
    ]
    if pushed:
        raise SeedError(
            f"secret:{found.name}: the store keeps {kept} versions of it (max_versions), so a "
            f"write would drop {_listed(pushed)}, still needed: raise max_versions or finish"
        )


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def check_reason(reason: str, versions: Iterable[Mapping], field: str) -> None:
    """A reason is recorded in the clear: one printable line that holds nothing of ``versions``
    (the value whatever its length, any other text of eight characters or more, line by line)."""
    if reason and not reason.isprintable():
        raise SeedConfigError("--reason is one line of printable characters")
    for data in versions:
        for key, held in data.items():
            for text in _strings(held):
                text = text.strip()
                pieces = [p.strip() for p in (text, *text.splitlines())]
                pieces = [p for p in pieces if len(p) >= 8]
                if key == field and text:
                    pieces.append(text)
                if any(p in reason for p in pieces):
                    raise SeedConfigError("--reason holds the value: it is recorded in the clear")


def _note(bao: ValueStore, name: str) -> str:
    return (
        f"Copy of the secret store's {bao.mount}/{name} (the source of truth); hnx secrets rotate."
    )


def _names(*listed: str | None) -> set[str]:
    return {w for text in listed for w in (text or "").split(",") if w and w != "none"}


def _joined(verifiers: Iterable[str]) -> str:
    text = ",".join(sorted(verifiers)) or "none"
    return text if len(text.encode()) <= _MAX_META else "?"  # never a cut list


def _record(found: Stored) -> dict:
    """The custom metadata to carry on: what others wrote (an owner, a ticket) and the history
    are kept; what was about another version is not taken for the current one."""
    out = dict(found.custom)
    if out.get("version") != str(found.current):
        earlier = _names(out.pop("verifiers", None), out.get("earlier_verifiers"))
        if earlier:
            out["earlier_verifiers"] = _joined(earlier)
        for key in _OF_ONE_VERSION:
            out.pop(key, None)
    return out


def _new_record(
    found: Stored,
    version: int,
    by: str,
    reason: str,
    rule: str,
    verifiers: list[str] | None,
    earlier: set[str],
    now: datetime,
) -> dict:
    record = dict(found.custom)
    for key in (*_OF_ONE_VERSION, *_OF_THE_WAY_BACK, "verifiers", "earlier_verifiers"):
        record.pop(key, None)
    if record.get("value_dates") is not None:  # only versions that are still there
        live = {*found.older, found.current}
        dates = {v: d for v, d in _dates(record).items() if v in live}
        record["value_dates"] = _joined_dates(dates)
    record.update(
        version=str(version),
        rotated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        rotated_by=by[:MAX_REASON],
        reason=reason,
        rule=rule[:MAX_REASON],
        finished="no",
    )
    if verifiers is not None:
        record["verifiers"] = _joined(verifiers)
    if earlier:
        record["earlier_verifiers"] = _joined(earlier)
    return record


def _write(bao: ValueStore, name: str, write: Callable[[], int | None]) -> int:
    failed = ""
    try:
        version = write()
    except SeedError as exc:
        failed = str(exc)
    if failed:
        raise SeedError(
            f"{failed}; whether a new version was written is not known: look with "
            f"`hnx secrets rotate {name}` (without --run)"
        )
    if version is None:
        raise SeedError(
            f"secret:{name}: another write came first (check-and-set): nothing was written"
        )
    return version


def _after_write(
    name: str, spec: Spec, bao: ValueStore, vault: Copies | None, value: object, record: dict
) -> list[str]:
    problems = []
    try:
        bao.annotate(name, record)
    except SeedError as exc:
        problems.append(f"its record was not written ({exc})")
    if vault is not None and spec.copied(name) and isinstance(value, str):
        try:
            vault.update(name, value, _note(bao, name))
        except SeedError as exc:
            problems.append(
                f"the password vault's copy was not updated ({exc}): --finish --copy does it"
            )
    return problems


def rotate(
    name: str,
    spec: Spec,
    bao: ValueStore,
    vault: Copies | None = None,
    *,
    supply: Callable[[], str] | None = None,
    reason: str = "",
    verifiers: list[str] | None = None,
    now: datetime | None = None,
) -> tuple[int, list[str]]:
    """Write the next version of ``name``: ``(its number, what failed after the write)``.
    ``supply`` gives a new value from outside; without it one is drawn.  ``verifiers`` is None
    when nothing says who verifies the name."""
    now = now or datetime.now(UTC)
    refuse(name, spec, supply is not None)
    rule = spec.rule(name)
    found = stored(bao, name, now)
    check_finished(found)
    check_room(found, bao)
    data = bao.version_fields(name, found.current)  # every field: the write carries them all
    old = data.get(bao.field)
    if not isinstance(old, str) or not old:
        raise SeedError(f"secret:{name}: the current version holds no {bao.field!r}")
    new = supply() if supply is not None else rule.generate()
    if not new.strip():
        raise SeedError(f"secret:{name}: the new value is empty: nothing was written")
    if new.strip() == old.strip():
        raise SeedError(f"secret:{name}: the new value is the current one: nothing was written")
    check_reason(reason, (data, {bao.field: new}), bao.field)
    by = bao.token_name()
    fields = {**data, bao.field: new}
    version = _write(bao, name, lambda: bao.write_fields(name, fields, found.current))
    record = _new_record(
        found, version, by, reason or "rotation", rule.match, verifiers, set(), now
    )
    return version, _after_write(name, spec, bao, vault, new, record)


def _numbers(text: str | None) -> set[int]:
    return {int(n) for n in (text or "").split(",") if n.isdecimal()}


def _dates(custom: Mapping[str, str]) -> dict[int, str]:
    pairs = (p.partition("=") for p in (custom.get("value_dates") or "").split(";"))
    return {int(n): when for n, _, when in pairs if n.isdecimal() and when}


def value_date(custom: Mapping[str, str], version: int) -> str | None:
    """The time the value of ``version`` is from, when it was written back from an older one;
    ``?`` when the record could not hold the dates."""
    if custom.get("value_dates") == "?":
        return "?"
    return _dates(custom).get(version)


def _joined_dates(dates: Mapping[int, str]) -> str:
    text = ";".join(f"{n}={when}" for n, when in sorted(dates.items()))
    return text if len(text.encode()) <= _MAX_META else "?"  # never a cut list: not known


def _source_date(found: Stored, version: int) -> str:
    since = value_date(found.custom, version) or found.versions[str(version)].get("created_time")
    return since if isinstance(since, str) and since else "?"


def way_back(found: Stored, bao: ValueStore, version: int | None) -> tuple[int, bool]:
    """``(the version to go back to, whether the current one is already it)``.  Without
    ``version``: the newest older version that no way back has left, and nothing when the current
    one was itself written back (its record says so, or it holds what an older version holds)."""
    name = found.name
    if version is not None:
        if version not in found.older:
            raise SeedError(
                f"secret:{name}: no older version {version} to go back to (there: "
                f"{_listed(found.older) if found.older else 'none'})"
            )
        return version, False
    number, _, source = (found.custom.get("back") or "").partition(" ")
    if number == str(found.current) and source.isdecimal():
        return int(source), True
    current = bao.version_fields(name, found.current)
    for older in reversed(found.older):
        try:
            if bao.version_fields(name, older) == current:
                return older, True
        except SeedError:
            continue  # soft-deleted: the way back cannot have read it either
    rest = [v for v in found.older if v not in _numbers(found.custom.get("left"))]
    if not rest:
        raise SeedError(
            f"secret:{name}: no older version to go back to that a way back has not left "
            "(name one with --version N)"
        )
    return rest[-1], False


def _back_record(
    found: Stored,
    new: int,
    source: int,
    left: set[int],
    by: str,
    reason: str,
    rule: str,
    verifiers: list[str] | None,
    now: datetime,
) -> dict:
    record = _new_record(
        found, new, by, reason or f"back to version {source}", rule, verifiers,
        _names(found.custom.get("verifiers"), found.custom.get("earlier_verifiers")), now,
    )  # fmt: skip
    live = {*found.older, found.current}
    left = (left | _numbers(found.custom.get("left"))) & live
    dates = {v: d for v, d in _dates(found.custom).items() if v in live}
    dates[new] = _source_date(found, source)
    record["back"] = f"{new} {source}"
    if left:
        record["left"] = ",".join(map(str, sorted(left)))
    lost = found.custom.get("value_dates") == "?" or dates[new] == "?"
    record["value_dates"] = "?" if lost else _joined_dates(dates)
    return record


def back(
    name: str,
    spec: Spec,
    bao: ValueStore,
    vault: Copies | None = None,
    *,
    version: int | None = None,
    reason: str = "",
    verifiers: list[str] | None = None,
    now: datetime | None = None,
) -> tuple[int, int, list[str], bool]:
    """The way back from an unfinished rotation: write an older version's fields as the next
    version, and record the date its value is from.  ``(the version that is current now, the one
    gone back to, what failed after the write, whether it already was back)``; when it was,
    nothing is written but a record that was missing."""
    now = now or datetime.now(UTC)
    found = stored(bao, name, now)
    source, already = way_back(found, bao, version)
    rule = spec.rule(name).match
    if already:
        if found.custom.get("back") == f"{found.current} {source}":
            return found.current, source, [], True
        left = {v for v in found.older if v > source}
        record = _back_record(
            found, found.current, source, left, bao.token_name(), reason, rule, verifiers, now
        )
        value = bao.version_fields(name, found.current).get(bao.field)
        return found.current, source, _after_write(name, spec, bao, vault, value, record), True
    check_room(found, bao, copied=source)
    data = bao.version_fields(name, source)
    current = bao.version_fields(name, found.current)
    if data == current:
        raise SeedError(f"secret:{name}: version {source} is what is current: nothing was written")
    check_reason(reason, (data, current), bao.field)
    by = bao.token_name()
    new = _write(bao, name, lambda: bao.write_fields(name, data, found.current))
    record = _back_record(found, new, source, {found.current}, by, reason, rule, verifiers, now)
    return new, source, _after_write(name, spec, bao, vault, data.get(bao.field), record), False


# ------------------------------------------------------------------------------- the probe
def _ask_url(probe: Probe, value: str) -> int | None:
    try:
        opener = credential_opener(probe.ca_file)
        request = urllib.request.Request(probe.url, headers={"Authorization": f"Bearer {value}"})
        with opener.open(request, timeout=15) as answer:  # the body is never read
            return answer.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception:  # anything else is no answer; its text may quote the header
        return None


def _status(probe: Probe, value: str) -> int | None:
    """The status ``probe``'s address answers to ``value``, or None when it could not be asked
    within :data:`PROBE_DEADLINE` seconds."""
    value = value.strip()
    if not value or any(c < " " or c > "~" for c in value):
        return None  # no header can carry it
    got: list[int | None] = []
    asking = threading.Thread(target=lambda: got.append(_ask_url(probe, value)), daemon=True)
    asking.start()
    asking.join(PROBE_DEADLINE)
    return got[0] if got else None


def try_values(probe: Probe, new: str, old: str) -> tuple[str, str]:
    """``("passed"|"failed"|"unmeasured", why)``: the new value accepted and the old refused."""
    got_new, got_old = _status(probe, new), _status(probe, old)
    seen = f"{probe.url} answered {got_new or 'nothing'} to the new value and "
    seen += f"{got_old or 'nothing'} to the old"
    if got_new in (401, 403):
        return "failed", f"the new value is refused: {seen}"
    if got_old is not None and 200 <= got_old < 300:
        return "failed", f"the old value is still accepted: {seen}"
    if got_new is not None and 200 <= got_new < 300 and got_old in (401, 403):
        return "passed", seen
    return "unmeasured", seen


def _judge(
    found: Stored,
    version: int,
    current: dict,
    spec: Spec,
    bao: ValueStore,
    verifiers: list[str] | None,
) -> tuple[str, str]:
    """Whether an older version may go: ``same`` (it holds what is current), ``passed`` (every
    verifier accepts the current value and refuses this one), ``unverified`` (the spec says no
    service verifies the name, and none is recorded), ``failed`` or ``unmeasured``."""
    name = found.name
    failed = ""
    try:
        data = bao.version_fields(name, version)
    except SeedError as exc:
        failed = str(exc)
    if failed:
        return "unmeasured", failed
    if data == current:
        return "same", "it holds what is current"
    recorded = found.record.get("verifiers")
    who = _names(found.custom.get("verifiers"), found.custom.get("earlier_verifiers"))
    who |= set(verifiers or ())
    probes = spec.probes_for(name)
    who |= {p.verifier for p in probes}
    new, old = current.get(bao.field), data.get(bao.field)
    if probes and not (isinstance(new, str) and isinstance(old, str)):
        return "unmeasured", f"a version holds no {bao.field!r} to try"
    results = [(p, *try_values(p, new, old)) for p in probes]
    for probe, outcome, why in results:
        if outcome == "failed":
            return "failed", f"{probe.verifier}: {why}"
    if "?" in who or (verifiers is None and recorded is None):
        return "unmeasured", "who verifies it is not known: pass --registry and the files"
    missing = sorted(who - {p.verifier for p in probes})
    if missing:
        return "unmeasured", f"verified by {', '.join(missing)}, and the spec declares no probe"
    for probe, outcome, why in results:
        if outcome != "passed":
            return "unmeasured", f"{probe.verifier}: {why}"
    if results:
        return "passed", "; ".join(f"{p.verifier}: {why}" for p, _, why in results)
    if spec.declared_unverified(name):
        return "unverified", "the spec says no service verifies it"
    return "unmeasured", (
        "no service is recorded as verifying it, which is not the same as none: declare its "
        "probes, or name it under unverified: with a why"
    )


def _history(record: dict, entry: str) -> str:
    """``entry`` before the earlier forced finishes, the oldest dropped to fit."""
    parts = [entry, *filter(None, (record.get("forced_history") or "").split(" | "))]
    while len(parts) > 1 and len(" | ".join(parts).encode()) > _MAX_META:
        parts.pop()
    return " | ".join(parts)


def finish(
    name: str,
    spec: Spec,
    bao: ValueStore,
    vault: Copies | None = None,
    *,
    verifiers: list[str] | None = None,
    force: str = "",
    versions: Iterable[int] = (),
    now: datetime | None = None,
) -> tuple[int, str]:
    """Destroy the older versions of ``name`` that may go: ``(exit code, what happened)``.  0 no
    older version is left, 1 a probe failed, 100 something could not be checked.  An older
    version goes when it holds what is current or every verifier's probe refused it; one of a
    name nothing verifies when ``versions`` names it; any other only with ``force``, the reason
    to destroy anyway (and ``versions`` when there is more than one)."""
    now = now or datetime.now(UTC)
    found = stored(bao, name, now)
    older, wanted = found.older, set(versions)
    if wanted - set(older):
        raise SeedError(
            f"secret:{name}: {_listed(sorted(wanted - set(older)))} is not an older version "
            f"that can still be read (there: {_listed(older) if older else 'none'})"
        )
    if force and len(older) > 1 and not wanted:
        raise SeedConfigError(
            f"--force: name what to destroy with --version N: secret:{name} has {_listed(older)}"
        )
    if vault is not None and spec.copied(name):
        vault.update(name, bao.read(name, found.current), _note(bao, name))
    if not older:
        if found.record.get("finished") == "no":
            bao.annotate(name, {**found.custom, "finished": "yes"})
        return 0, f"secret:{name}: no unfinished rotation"
    current = bao.version_fields(name, found.current)
    gone: list[tuple[int, str, str]] = []
    kept: list[tuple[int, str, str]] = []
    for version in older:
        if wanted and version not in wanted:
            kept.append((version, "unmeasured", "not named with --version"))
            continue
        outcome, why = _judge(found, version, current, spec, bao, verifiers)
        if outcome in ("same", "passed") or (outcome == "unverified" and version in wanted):
            gone.append((version, outcome, why))
        elif force:
            gone.append((version, "forced", why))
        elif outcome == "unverified":
            kept.append((version, outcome, f"{why}: destroy it with --version {version}"))
        else:
            kept.append((version, outcome, why))
    lines = []
    if gone:
        record = _record(found)
        record.update(version=str(found.current), finished="no")
        record["probe"] = ",".join(sorted({o for _, o, _ in gone}))
        if force:  # recorded even where the version would have gone without it
            data = [bao.version_fields(name, v) for v in older]
            check_reason(force, (current, *data), bao.field)
            record["forced_reason"] = force
            entry = f"{now:%Y-%m-%d} {_listed([v for v, _, _ in gone])}: {force}"
            record["forced_history"] = _history(record, entry)
        bao.annotate(name, record)  # before the destroy: a forced one is never unrecorded
        for version, outcome, why in gone:
            bao.destroy(name, version)
            how = f"forced: {why}" if outcome == "forced" else why
            lines.append(f"secret:{name}: version {version} is destroyed ({how})")
        after = stored(bao, name, now)
        if set(after.older) & {v for v, _, _ in gone}:
            raise SeedError(f"secret:{name}: a version is still there: run --finish again")
        if after.current != found.current:
            raise SeedError(
                f"secret:{name}: another version was written meanwhile: run --finish again"
            )
        if not after.older:
            bao.annotate(name, {**record, "finished": "yes"})
    for version, _, why in kept:
        lines.append(f"secret:{name}: version {version} is kept: {why}")
    if not kept:
        return 0, "\n".join(lines)
    lines.append("To destroy what is kept anyway: --force --reason TEXT")
    return (1 if any(o == "failed" for _, o, _ in kept) else 100), "\n".join(lines)
