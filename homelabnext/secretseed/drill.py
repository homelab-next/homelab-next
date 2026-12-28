# SPDX-License-Identifier: Apache-2.0
"""``hnx secrets drill`` (ADR-0045 decision 10): prove on secrets made for it that a rotation and
its way back work, and record what was proved.

A drill secret is named ``drill/...`` (or ``llm-gateway/key-svc-<row>``, the gateway key of a
drill's own row).  A registry row is the drill's own only when the spec's ``drill_rows:`` lists it;
no other row may hold the name (a ``credentials.verifies`` entry is allowed), no file of the site
may name it, and a name that exists is taken only when a drill created it.  Deploys are dispatched
by hand, so a drill is four steps and the store says where it stands (custom metadata
``drill_stage``, ``drill_version``):

* ``run``: with every verifier accepting the current value, destroy what an earlier drill left and
  rotate;
* ``verify`` (after a deploy): every verifier accepts the new and refuses the old, then write the
  way back;
* ``verify`` (after another): every verifier accepts the value written back and refuses the other;
  finish, and rotate again;
* ``verify`` (after a third): the new value accepted and the old refused; finish, and the drill is
  recorded as passed.

The record holds names, times and outcomes, never a value.  A drill that began is written down
before the store changes; what was not measured is written as ``not measured`` and is never a pass.
"""

from __future__ import annotations

import fcntl
import json
import os
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

from homelabnext import __version__
from homelabnext._yaml import safe_load

from . import (
    _BARE,
    NAME,
    REF,
    SKIPPED_DIRS,
    SeedConfigError,
    SeedError,
    Spec,
    ValueStore,
    _when,
    is_drill_name,
    rotate,
)

#: how old the newest passing drill of a name may be (decision 10)
MAX_AGE = timedelta(days=90)
PASSED, FAILED, NOT_MEASURED, BEGUN = "passed", "failed", "not measured", "begun"
#: how long a drill may take from its first rotation to its end before F-06 asks after it
_OPEN = timedelta(days=1)
#: the field of a value a drill created: every later version of the name carries it
MADE = "hnx_drill"
_GATEWAY_KEY = "llm-gateway/key-svc-"
CHECKS = (
    "old value accepted before",
    "rotation",
    "way back",
    "second rotation",
    "old versions destroyed",
)
#: the stage a drill is at -> the check its ``verify`` makes
_PROVES = {"rotated": "rotation", "back": "way back", "again": "second rotation"}
_KEPT = 20  # entries of a name kept in the record
_STAGE = ("drill_stage", "drill_version")
_SKEW = timedelta(minutes=5)


def check_names(names: Iterable[str], spec: Spec) -> None:
    for name in names:
        if not (NAME.match(name) and is_drill_name(name)):
            raise SeedConfigError(
                f"{name!r}: only a name under drill/, or the gateway key of a drill's own row "
                "(llm-gateway/key-svc-drill...), can be drilled"
            )
        if name not in spec.drill:
            raise SeedConfigError(f"secret:{name} is not in the spec's drill: list")
        row = name.removeprefix(_GATEWAY_KEY)
        if row != name and row not in spec.drill_rows:
            raise SeedConfigError(
                f"secret:{name}: a gateway key is drilled only for a row the spec's drill_rows: "
                f"lists ({row} is not there)"
            )


def _strings(value: object) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def verifiers_of(names: Iterable[str], spec: Spec, services: Mapping) -> dict[str, list[str]]:
    """Who checks each name, after refusing every one the lab itself uses or that could not be
    measured: all of it before anything is written."""
    out: dict[str, list[str]] = {}
    for name in names:
        ref, who = f"secret:{name}", set()
        for row, service in services.items():
            credentials = dict(service.get("credentials") or {})
            if ref in credentials.pop("verifies", ()):
                who.add(f"service:{row}")
            if row in spec.drill_rows:
                continue
            rest = {**service, "credentials": credentials}
            if ref in _strings(rest):
                raise SeedConfigError(
                    f"{ref} is used by the registry row {row}, which is not the drill's own (the "
                    "spec's drill_rows: does not list it): a drill rotates only a secret made for "
                    "it"
                )
        probed = {p.verifier for p in spec.probes_for(name)}
        if not probed or who - probed:
            missing = ", ".join(sorted(who - probed)) or "anyone"
            raise SeedConfigError(f"{ref}: a drill needs a probe for every verifier ({missing})")
        out[name] = sorted(who | probed)
    return out


def _without_own_keys(path: Path, name: str, rows: Iterable[str]) -> bool:
    """True when ``path`` is a gateway spec whose only references to ``name`` are the ``keys:``
    entries of the drill's own rows."""
    try:
        doc = safe_load(path.read_text(encoding="utf-8"))
        keys = [
            k
            for k in doc["keys"]
            if not (k.get("owner") in rows and k.get("key") == f"secret:{name}")
        ]
        rest = {**doc, "keys": keys}
        return "roles" in doc and name not in {
            m.group(1) for text in _strings(rest) for m in REF.finditer(text)
        }
    except Exception:  # not a gateway spec
        return False


def _site_files(root: Path) -> Iterator[Path]:
    """Every file under ``root`` whatever its ending, linked folders and files too.  What cannot
    be read is refused: a scan that passed over it would say less than it claims."""

    def unreadable(path: object) -> SeedConfigError:
        return SeedConfigError(f"--site: {path} cannot be read, so it is not known what it names")

    def failed(exc: OSError) -> None:
        raise unreadable(exc.filename)

    if not root.is_dir():
        if not root.is_file():
            raise unreadable(root)
        yield root
        return
    seen: set[str] = set()
    for folder, below, files in os.walk(root, onerror=failed, followlinks=True):
        real = os.path.realpath(folder)
        if real in seen:  # a link back up
            below.clear()
            continue
        seen.add(real)
        below[:] = sorted(d for d in below if d not in SKIPPED_DIRS)
        for name in sorted(files):
            path = Path(folder, name)
            if not path.is_file():  # a dangling link, a pipe, a socket
                raise unreadable(path)
            yield path


def _refs_in(path: Path) -> Iterator[tuple[str, int]]:
    """``(name, line)`` of every reference in the file, a comment's too: what looks like one may
    be a ``#`` line inside a block of text."""
    failed = False
    try:
        raw = path.read_bytes()
    except OSError:
        failed = True
    if failed:
        raise SeedConfigError(f"--site: {path} cannot be read, so it is not known what it names")
    wide = raw.startswith((b"\xff\xfe", b"\xfe\xff"))
    text = raw.decode("utf-16" if wide else "latin-1", errors="replace")
    for n, line in enumerate(text.splitlines(), 1):
        for m in (*REF.finditer(line), *_BARE.finditer(line)):
            yield m.group(1), n


def check_site(
    names: Iterable[str], site: Iterable[str], spec: Spec, own: Iterable[Path], say
) -> None:
    """Refuse a name a file of the site refers to.  ``own`` are the files judged otherwise (the
    registry, the record)."""
    site, names = list(site), list(names)
    skipped = {p.resolve() for p in own}
    skipped |= {p.with_name(p.name + end) for p in skipped for end in (".lock", ".part")}
    hits: dict[str, list[tuple[Path, int]]] = {name: [] for name in names}
    count = 0
    for root in site:
        for file in _site_files(Path(root)):
            count += 1
            if file.resolve() in skipped:
                continue
            for name, line in _refs_in(file):
                if name in hits:
                    hits[name].append((file, line))
    for name, found in hits.items():
        found = [(f, n) for f, n in found if not _without_own_keys(f, name, spec.drill_rows)]
        if found:
            shown = ", ".join(f"{f}:{n}" for f, n in found[:5])
            if len(found) > 5:
                shown += f" and {len(found) - 5} more"
            raise SeedConfigError(
                f"secret:{name} is named by the site's own files ({shown}): a drill rotates only "
                "a secret nothing else uses"
            )
    say(
        f"scanned {count} file(s) under {', '.join(site)}: none names a drill's secret "
        f"(not read: folders named {', '.join(sorted(SKIPPED_DIRS))})"
    )


def check_made(names: Iterable[str], bao: ValueStore, now: datetime) -> None:
    """Refuse a name that exists and that no drill created."""
    for name in names:
        if bao.state(name) == "missing":
            continue
        fields = bao.version_fields(name, rotate.stored(bao, name, now).current)
        if MADE not in fields:
            raise SeedConfigError(
                f"secret:{name} exists and no drill created it: nothing was touched. Name another "
                "in drill:, or delete this one with all its versions in the store if nothing needs "
                "it"
            )


# ------------------------------------------------------------------------------- the record
def load_record(path: Path) -> list[dict] | None:
    """The entries of the drill record, None when there is none yet."""
    failed, doc = "", None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        failed = exc.__class__.__name__
    entries = doc.get("entries") if isinstance(doc, dict) else None
    good = isinstance(entries, list) and all(
        isinstance(e, dict) and isinstance(e.get("name"), str) for e in entries
    )
    if failed or not good or doc.get("drills_version") != 1:
        raise SeedError(f"the drill record {path} cannot be read ({failed or 'not a record'})")
    return entries


def save_record(path: Path, entries: list[dict]) -> None:
    """Whole or not at all: a run that dies leaves the record it found (and one ``.part`` file,
    which the next write replaces)."""
    kept: list[dict] = []
    for entry in reversed(entries):
        if sum(e["name"] == entry["name"] for e in kept) < _KEPT:
            kept.append(entry)
    text = json.dumps({"drills_version": 1, "entries": kept[::-1]}, indent=1) + "\n"
    part = path.with_name(path.name + ".part")
    failed = ""
    try:
        part.write_text(text, encoding="utf-8")
        os.replace(part, path)
    except OSError as exc:
        failed = exc.strerror or exc.__class__.__name__
    if failed:
        raise SeedError(f"the drill record {path} cannot be written: {failed}")


@contextmanager
def _locked(path: Path) -> Iterator[None]:
    """One writer of the record at a time (``<record>.lock``, which stays)."""
    handle, failed = None, ""
    try:
        handle = path.with_name(path.name + ".lock").open("a")
        fcntl.flock(handle, fcntl.LOCK_EX)
    except OSError as exc:
        failed = exc.strerror or exc.__class__.__name__
    if failed:
        if handle:
            handle.close()
        raise SeedError(f"the drill record {path} cannot be written: {failed}")
    with handle:
        yield


def append_entry(path: Path, entry: dict | None = None) -> None:
    """Read the record again and write it with ``entry`` added, under its lock."""
    with _locked(path):
        entries = load_record(path) or []
        save_record(path, [*entries, entry] if entry else entries)


def store_of(bao: ValueStore) -> str:
    return f"{bao.base} mount {bao.mount}"


def _entry(
    name: str,
    bao: ValueStore,
    who: list[str],
    now: datetime,
    result: str,
    why: str,
    checks: Mapping[str, str] | None = None,
) -> dict:
    done = {c: (checks or {}).get(c, NOT_MEASURED) for c in CHECKS}
    return {
        "name": name,
        "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "result": result,
        "checks": done,
        "why": why,
        "code": __version__,
        "store": store_of(bao),
        "verifiers": who,
    }


def check_record(
    path: Path,
    names: Iterable[str],
    store: str,
    now: datetime,
    max_age: timedelta = MAX_AGE,
) -> tuple[list[str], list[str]]:
    """``(findings, unmeasured)`` of the record: what F-06 asks of the drills."""
    failed = ""
    try:
        entries = load_record(path)
    except SeedError as exc:
        failed = str(exc)
    if failed:
        return [], [failed]
    if entries is None:
        return [], [f"there is no drill record at {path}: no drill has been recorded"]
    names = list(names)
    findings = [
        f"secret:{name} has entries in the drill record and is no longer listed in drill: (list "
        "it again, or remove its entries)"
        for name in sorted({e["name"] for e in entries} - set(names))
    ]
    for name in names:
        of_name = [e for e in entries if e["name"] == name]
        here = [(_when(e.get("at")), e) for e in of_name if e.get("store") == store]
        if any(at is None or at > now + _SKEW for at, _ in here):
            findings.append(f"secret:{name}: the drill record has a time that cannot be believed")
            continue
        passes = [
            i
            for i, (_, e) in enumerate(here)
            if e.get("result") == PASSED and e.get("checks") == dict.fromkeys(CHECKS, PASSED)
        ]
        # "after the last pass" is the order of the record, whatever a clock said
        later = here[passes[-1] + 1 :] if passes else here
        if not passes:
            elsewhere = " (there are entries of another store)" if of_name and not here else ""
            findings.append(f"secret:{name}: no passing drill is recorded{elsewhere}")
        elif now - (last := here[passes[-1]][0]) > max_age:
            findings.append(
                f"secret:{name}: the last passing drill was on {last.date()}, more than "
                f"{max_age.days} days ago"
            )
        if passes and (bad := [at for at, e in later if e.get("result") == FAILED]):
            findings.append(
                f"secret:{name}: the drill failed on {bad[-1].date()}, after its last pass"
            )
        begun = None
        for at, e in later:
            if e.get("result") == BEGUN:
                begun = at
            elif e.get("result") in (PASSED, FAILED):
                begun = None
        if begun and now - begun > _OPEN:
            findings.append(
                f"secret:{name}: a drill that began on {begun.date()} did not end (`hnx secrets "
                "drill verify`, or `run` to start again)"
            )
    return findings, []


# ------------------------------------------------------------------------------- the steps
def _unmark(bao: ValueStore, name: str, now: datetime) -> None:
    custom = rotate.stored(bao, name, now).custom
    bao.annotate(name, {k: v for k, v in custom.items() if k not in _STAGE})


def _mark(bao: ValueStore, name: str, stage: str, version: int, now: datetime) -> None:
    custom = rotate.stored(bao, name, now).custom
    marks = {"drill_made": "yes", "drill_stage": stage, "drill_version": str(version)}
    bao.annotate(name, {**custom, **marks})


def run_one(
    name: str, spec: Spec, bao: ValueStore, who: list[str], now: datetime, say, note
) -> dict | None:
    """With the current value accepted, clean what an earlier drill left and rotate: an entry only
    when it could not."""
    if bao.state(name) == "missing":
        fields = {bao.field: spec.rule(name).generate(), MADE: "made"}
        if bao.write_fields(name, fields, 0) is None:
            raise SeedError(f"secret:{name}: written by another meanwhile")
        bao.annotate(name, {"drill_made": "yes"})
        say(f"secret:{name}: created; deploy its verifiers, then `drill run` again")
        return _entry(name, bao, who, now, NOT_MEASURED, "it was only created now")
    found = rotate.stored(bao, name, now)
    stage = found.custom.get("drill_stage")
    unfinished = bool(found.older or stage)
    if unfinished:
        at = f" at stage {stage}" if stage else ""
        say(f"secret:{name}: found an unfinished drill{at}")
    current = bao.read(name, found.current)
    for probe in spec.probes_for(name):
        answer = rotate._status(probe, current)
        if answer is None or not 200 <= answer < 300:
            why = f"{probe.verifier} answered {answer or 'nothing'} to the current value"
            say(
                f"secret:{name}: not rotated and nothing destroyed: {why}: deploy it, then "
                "`drill run` again"
            )
            return _entry(name, bao, who, now, NOT_MEASURED, why)
    if unfinished:
        for version in found.older:
            bao.destroy(name, version)
        _unmark(bao, name, now)
        if found.older:
            say(f"secret:{name}: version(s) {', '.join(map(str, found.older))} destroyed")
    note(_entry(name, bao, who, now, BEGUN, ""))  # before the store changes
    version, problems = rotate.rotate(name, spec, bao, reason="drill", verifiers=who, now=now)
    if problems:
        raise SeedError(f"secret:{name} is rotated, but {'; '.join(problems)}")
    _mark(bao, name, "rotated", version, now)
    say(f"secret:{name}: version {version} written; deploy its verifiers, then `drill verify`")
    return None


def verify_one(
    name: str, spec: Spec, bao: ValueStore, who: list[str], now: datetime, say
) -> tuple[dict | None, int]:
    """The next proof of the drill in progress: ``(an entry to record, exit code)``."""
    found = rotate.stored(bao, name, now)
    stage = found.custom.get("drill_stage")
    ours = found.custom.get("drill_version") == str(found.current)
    if stage not in _PROVES or not ours or found.current - 1 not in found.older:
        say(f"secret:{name}: no drill in progress (or another write came in): `drill run`")
        return None, 100
    current = bao.read(name, found.current)
    other = bao.read(name, found.current - 1)
    results = [(p, *rotate.try_values(p, current, other)) for p in spec.probes_for(name)]
    outcomes = {o for _, o, _ in results}
    outcome = FAILED if "failed" in outcomes else PASSED
    if outcome == PASSED and outcomes != {"passed"}:
        outcome = NOT_MEASURED
    why = "; ".join(f"{p.verifier}: {w}" for p, o, w in results if o != "passed")
    check = _PROVES[stage]
    order = CHECKS[: CHECKS.index(check)]
    proved = dict.fromkeys(order, PASSED) | {check: outcome}
    if outcome != PASSED:
        say(f"secret:{name}: {check} {outcome}: {why}")
        say(f"secret:{name}: if its verifiers are not deployed yet, deploy and `drill verify`")
        code = 1 if outcome == FAILED else 100
        return _entry(name, bao, who, now, outcome, why, proved), code
    if stage == "rotated":
        version, _, problems, _ = rotate.back(
            name, spec, bao, version=found.current - 1, reason="drill: way back",
            verifiers=who, now=now,
        )  # fmt: skip
        if problems:
            raise SeedError(f"secret:{name} is written back, but {'; '.join(problems)}")
        _mark(bao, name, "back", version, now)
        say(
            f"secret:{name}: rotation proved; the way back is written as version {version}: "
            "deploy the verifiers again, then `drill verify`"
        )
        return None, 100
    code, line = rotate.finish(name, spec, bao, verifiers=who, now=now)
    say(line)
    if code != 0:
        _unmark(bao, name, now)
        return _entry(name, bao, who, now, FAILED, line, proved), 1
    if stage == "back":
        version, problems = rotate.rotate(
            name, spec, bao, reason="drill: again", verifiers=who, now=now
        )
        if problems:
            raise SeedError(f"secret:{name} is rotated, but {'; '.join(problems)}")
        _mark(bao, name, "again", version, now)
        say(
            f"secret:{name}: way back proved; rotated again to version {version}: deploy the "
            "verifiers, then `drill verify`"
        )
        return None, 100
    proved["old versions destroyed"] = PASSED
    _unmark(bao, name, now)
    return _entry(name, bao, who, now, PASSED, "", proved), 0


def drill(
    step: str,
    names: Iterable[str],
    spec: Spec,
    bao: ValueStore,
    services: Mapping,
    record: Path,
    *,
    site: Iterable[str],
    registry: Path,
    now: datetime,
    say,
) -> int:
    """``run`` or ``verify`` over ``names``: 0 done, 1 something failed, 100 not all proved."""
    names = list(names)
    check_names(names, spec)
    who = verifiers_of(names, spec, services)
    say(
        "the registry rows treated as the drill's own (the spec's drill_rows:): "
        f"{', '.join(spec.drill_rows) or 'none'}"
    )
    check_site(names, site, spec, (registry, record), say)
    append_entry(record)  # an unwritable record stops it before the store is touched
    unread: dict[str, str] = {}  # a store that fails before anything is a failed drill too
    for name in names:
        try:
            check_made([name], bao, now)
        except SeedConfigError:
            raise
        except SeedError as exc:
            unread[name] = str(exc)

    def note(entry: dict) -> None:
        append_entry(record, entry)

    codes = []
    for name in names:
        failed = unread.get(name, "")
        try:
            if failed:
                pass
            elif step == "run":
                entry = run_one(name, spec, bao, who[name], now, say, note)
                code = 0 if entry is None else 100
            else:
                entry, code = verify_one(name, spec, bao, who[name], now, say)
        except SeedError as exc:
            failed = str(exc)
        if failed:
            say(f"secret:{name}: {failed}")
            entry, code = _entry(name, bao, who[name], now, FAILED, failed), 1
        if entry is not None:
            note(entry)
        codes.append(code)
    return 1 if 1 in codes else (100 if any(codes) else 0)
