# SPDX-License-Identifier: Apache-2.0
"""Recorded-event fixtures: Windows event-log files (``.evtx``) through the compiled rules.

A rule's ``fixtures/`` are invented events in the generic shape; its ``engine_fixtures/`` are single
raw lines for the deployed engine's rule tester. Neither shows that a rule catches what a real
technique leaves in an event log. Recorded-event fixtures do: a small corpus of event-log files
captured while a technique ran, and a map saying which ``det:`` ids must fire on each file::

    evtx_fixtures/
      evtx-fixture-map.yml          the map (``homelabnext.detections.evtx_fixture_map/v1``)
      <corpus>/<tactic>/<name>.evtx the recorded files, wherever the map's ``path`` says

    schema: homelabnext.detections.evtx_fixture_map/v1
    source: {repo: ..., commit: ..., licence: ...}     # prose, where the corpus came from
    samples:
      - path: <corpus>/<tactic>/<name>.evtx            # relative to the map
        sha256: <the file's digest>                    # a changed file is not the reviewed one
        records: <how many records it holds>           # a shorter read is not the whole file
        must_fire: [det:<slug>, ...]
        event_ids: [4624]                              # optional: only these records count
        upstream: ..., technique: ..., note: ...       # optional prose

Nothing here talks to an engine. Each record is reshaped the way the engine's Windows event
decoder names and stores it (``win.system.*`` and ``win.eventdata.*``, first letter lowered, the
stored escapes of :func:`~.runner.stored_form`), the rule is compiled with the tree's own logsource
bindings (``mappings/<backend>.yml``) exactly as ``compile`` ships it, and the backend's own
``evaluate`` reads the compiled rule against the record. A record counts for a rule only when the
rule's Sigma logsource admits it (:func:`logsource_admits`: the channel of a ``service``, the
event id of a ``category``). What this cannot show is what only the engine knows: the conditions
of the base rule a binding chains from, and which sibling takes the event first. The on-engine
proof stays the judge of that; this run is the hermetic one that needs no host.

Verdicts per (sample, det id): ``caught``, ``missed``, or ``unscorable`` with the reason (the file
is not the reviewed one, a record could not be read, the rule is not expressible, the logsource is
not modelled). A missed det id fails the run; an unscorable one says the run could not measure,
which is a different answer from a miss and has its own exit code.

The reader is the ``python-evtx`` package (the ``evtx`` extra), imported only when a file is
opened; :func:`run_evtx` takes any ``reader`` so tests and other corpora can supply records.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import safe_load as _yaml_safe_load

from .adapters import (
    Artifact,
    BindingError,
    Target,
    UnsupportedConstruct,
    get_backend,
    load_bindings,
)
from .runner import stored_form
from .sigma import Rule

DIR = "evtx_fixtures"
MAP_NAME = "evtx-fixture-map.yml"
MAP_SCHEMA = "homelabnext.detections.evtx_fixture_map/v1"
REPORT_SCHEMA = "homelabnext.detections.evtx_fixture_report/v1"

CAUGHT, MISSED, UNSCORABLE = "caught", "missed", "unscorable"

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_SHA_RE = re.compile(r"^[0-9a-f]{64}\Z")
_DET_RE = re.compile(r"^det:[a-z0-9][a-z0-9-]*\Z")
_SAMPLE_KEYS = {
    "path",
    "sha256",
    "records",
    "must_fire",
    "event_ids",
    "upstream",
    "technique",
    "note",
}
_MAP_KEYS = {"schema", "source", "samples"}

#: Sigma's Windows logsource taxonomy, as far as a record's own header can answer it: the event
#: channel a ``service`` names, and the event ids of a ``category`` on the system-monitor channel
SYSTEM_MONITOR_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SERVICE_CHANNELS = {
    "security": "Security",
    "system": "System",
    "application": "Application",
    "sysmon": SYSTEM_MONITOR_CHANNEL,
}
CATEGORY_EVENT_IDS: dict[str, frozenset[int]] = {
    "process_creation": frozenset({1}),
    "file_change": frozenset({2}),
    "network_connection": frozenset({3}),
    "process_termination": frozenset({5}),
    "driver_load": frozenset({6}),
    "image_load": frozenset({7}),
    "create_remote_thread": frozenset({8}),
    "raw_access_thread": frozenset({9}),
    "process_access": frozenset({10}),
    "file_event": frozenset({11}),
    "registry_add": frozenset({12}),
    "registry_delete": frozenset({12}),
    "registry_set": frozenset({13}),
    "registry_event": frozenset({12, 13, 14}),
    "create_stream_hash": frozenset({15}),
    "pipe_created": frozenset({17, 18}),
    "wmi_event": frozenset({19, 20, 21}),
    "dns_query": frozenset({22}),
    "file_delete": frozenset({23, 26}),
}


#: header values the event keeps in attributes, and the decoder's names for them
_HEADER_ATTRIBUTES = {
    "Provider": {"Name": "providerName", "Guid": "providerGuid"},
    "TimeCreated": {"SystemTime": "systemTime"},
    "Execution": {"ProcessID": "processID", "ThreadID": "threadID"},
    "Security": {"UserID": "securityUserID"},
}


class EvtxFixtureError(ValueError):
    """The fixture map is malformed."""


class EvtxReaderMissing(RuntimeError):
    """The event-log reader is not installed: nothing can be measured."""


@dataclass(frozen=True)
class Sample:
    rel: str  # the map's own spelling of the path
    path: Path
    sha256: str
    records: int  # how many records the reviewed file holds: a shorter read is not the file
    must_fire: tuple[str, ...]
    event_ids: frozenset[int] = frozenset()


@dataclass(frozen=True)
class FixtureMap:
    path: Path
    source: dict[str, str]
    samples: tuple[Sample, ...]


@dataclass(frozen=True)
class Verdict:
    det_id: str
    sample: str
    outcome: str  # caught | missed | unscorable
    detail: str


@dataclass
class EvtxReport:
    backend: str
    verdicts: list[Verdict] = field(default_factory=list)

    def by_det(self) -> dict[str, str]:
        """One outcome per det id: missed if any of its samples missed, else unscorable if any
        could not be scored, else caught."""
        out: dict[str, str] = {}
        rank = {CAUGHT: 0, UNSCORABLE: 1, MISSED: 2}
        for v in self.verdicts:
            if rank[v.outcome] >= rank.get(out.get(v.det_id, CAUGHT), 0):
                out[v.det_id] = v.outcome
        return dict(sorted(out.items()))

    @property
    def exit_code(self) -> int:
        """0 every det id caught; 1 a miss; 100 no miss, but something could not be measured (or
        nothing was measured at all)."""
        outcomes = {v.outcome for v in self.verdicts}
        if MISSED in outcomes:
            return 1
        if UNSCORABLE in outcomes or not outcomes:
            return 100
        return 0

    def render(self) -> str:
        lines = []
        dets = self.by_det()
        for det_id, outcome in dets.items():
            lines.append(f"{outcome} {det_id}")
            lines += [f"    [{v.outcome}] {v.sample}: {v.detail}" for v in self.of(det_id)]
        n = {o: sum(1 for x in dets.values() if x == o) for o in (CAUGHT, MISSED, UNSCORABLE)}
        result = {0: "ok", 1: "MISSED", 100: "COULD NOT MEASURE"}[self.exit_code]
        lines.append(
            f"RESULT: {result} ({self.backend}, compiled): {n[CAUGHT]} caught, "
            f"{n[MISSED]} missed, {n[UNSCORABLE]} unscorable of {len(dets)} det id(s)"
        )
        return "\n".join(lines)

    def of(self, det_id: str) -> list[Verdict]:
        return [v for v in self.verdicts if v.det_id == det_id]

    def as_doc(self) -> dict[str, Any]:
        return {
            "schema": REPORT_SCHEMA,
            "backend": self.backend,
            "exit_code": self.exit_code,
            "detections": self.by_det(),
            "verdicts": [
                {"det_id": v.det_id, "sample": v.sample, "outcome": v.outcome, "detail": v.detail}
                for v in self.verdicts
            ],
        }


def _sample(doc: object, base: Path, where: str) -> Sample:
    if not isinstance(doc, dict) or set(doc) - _SAMPLE_KEYS:
        raise EvtxFixtureError(f"{where}: a mapping of {', '.join(sorted(_SAMPLE_KEYS))}")
    rel = doc.get("path")
    if not isinstance(rel, str) or not rel.endswith(".evtx"):
        raise EvtxFixtureError(f"{where}: 'path' names an .evtx file, relative to the map")
    where = f"{where} ({rel})"
    path = (base / rel).resolve()
    if Path(rel).is_absolute() or not path.is_relative_to(base.resolve()):
        raise EvtxFixtureError(f"{where}: 'path' must stay under the map's directory")
    sha = doc.get("sha256")
    if not isinstance(sha, str) or not _SHA_RE.match(sha):
        raise EvtxFixtureError(f"{where}: 'sha256' is the file's digest, 64 lower-case hex digits")
    records = doc.get("records")
    if type(records) is not int or records < 1:
        raise EvtxFixtureError(f"{where}: 'records' is how many records the file holds")
    dets = doc.get("must_fire")
    if (
        not isinstance(dets, list)
        or not dets
        or not all(isinstance(d, str) and _DET_RE.match(d) for d in dets)
        or len(set(dets)) != len(dets)
    ):
        raise EvtxFixtureError(f"{where}: 'must_fire' is a non-empty list of distinct det: ids")
    ids = doc.get("event_ids", [])
    if not isinstance(ids, list) or not all(type(i) is int and i > 0 for i in ids):
        raise EvtxFixtureError(f"{where}: 'event_ids' is a list of event numbers")
    for k in ("upstream", "technique", "note"):
        if k in doc and not (isinstance(doc[k], str) and doc[k].strip()):
            raise EvtxFixtureError(f"{where}: {k!r} must be a non-empty string when given")
    return Sample(rel, path, sha, records, tuple(dets), frozenset(ids))


def load_map(path: Path) -> FixtureMap:
    """The fixture map at ``path``; sample paths resolve against its directory."""
    path = Path(path)
    try:
        doc = _yaml_safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise EvtxFixtureError(f"{path}: cannot be read ({exc})") from exc
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise EvtxFixtureError(f"{path}: not YAML ({exc})") from exc
    if not isinstance(doc, dict) or set(doc) - _MAP_KEYS:
        raise EvtxFixtureError(f"{path}: a mapping of {', '.join(sorted(_MAP_KEYS))}")
    if doc.get("schema") != MAP_SCHEMA:
        raise EvtxFixtureError(f"{path}: schema must be {MAP_SCHEMA!r}")
    source = doc.get("source", {})
    if not isinstance(source, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in source.items()
    ):
        raise EvtxFixtureError(f"{path}: 'source' is a mapping of strings")
    raw = doc.get("samples")
    if not isinstance(raw, list) or not raw:
        raise EvtxFixtureError(f"{path}: 'samples' is a non-empty list")
    samples = tuple(_sample(s, path.parent, f"{path}: samples[{i}]") for i, s in enumerate(raw))
    seen: set[str] = set()
    for s in samples:
        if str(s.path) in seen:
            raise EvtxFixtureError(f"{path}: {s.rel} is listed twice")
        seen.add(str(s.path))
    return FixtureMap(path, dict(source), samples)


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_evtx(path: Path) -> Iterator[str]:
    """Each record of an event-log file as its event XML, read with ``python-evtx``."""
    try:
        from Evtx import Evtx as _evtx
    except ImportError as exc:
        raise EvtxReaderMissing(
            f"reading .evtx files needs the python-evtx package (the 'evtx' extra): {exc}"
        ) from exc
    with _evtx.Evtx(str(path)) as log:
        for record in log.records():
            yield record.xml()


def _lower_first(name: str) -> str:
    return name[:1].lower() + name[1:]


class Event(dict):
    """One reshaped record. ``partial`` says the record carried payload this module does not
    reshape (``UserData``, an unnamed or nested ``Data``, a repeated name): a rule that stays
    silent on it was not shown everything the engine would show it."""

    partial: bool = False


def event_from_xml(xml: str) -> Event:
    """One event's XML as the engine's Windows event decoder hands it to a rule: a flat map of
    ``win.system.<name>`` (the header: ``providerName``, ``eventID``, ``channel``, ``computer``,
    ``systemTime`` ...) and ``win.eventdata.<name>`` (each named ``Data``), names with the first letter lowered
    and event data in the stored form (backslashes doubled, quotes and XML characters escaped).
    Raises ``ValueError`` for XML that is not an event; see :class:`Event` for ``partial``."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"not event XML ({exc})") from exc
    system = root.find(_NS + "System")
    if root.tag != _NS + "Event" or system is None:
        raise ValueError("not event XML (no Event/System element)")
    out = Event()
    for child in system:
        tag = child.tag.removeprefix(_NS)
        for attr, name in _HEADER_ATTRIBUTES.get(tag, {}).items():
            if child.get(attr):
                out["win.system." + name] = child.get(attr, "")
        if tag in _HEADER_ATTRIBUTES:
            continue
        elif child.text is not None and child.text.strip():
            out["win.system." + _lower_first(tag)] = child.text.strip()
    out.partial = root.find(_NS + "UserData") is not None
    data = root.find(_NS + "EventData")
    for child in data if data is not None else ():
        name = child.get("Name")
        key = "win.eventdata." + _lower_first(name or "")
        if len(child) or key in out or (not name and (child.text or "").strip()):
            out.partial = True
        elif name and child.text is not None:
            out[key] = stored_form(child.text)
    return out


def logsource_admits(logsource: dict[str, Any], event: dict[str, str]) -> bool | None:
    """Whether a Windows rule's Sigma ``logsource`` admits ``event`` (its channel and event id),
    or ``None`` when the logsource is not one this module can answer from a record's header.

    A ``service`` decides by channel alone when :data:`SERVICE_CHANNELS` knows it (the event id is
    then the engine base's business, or the map's ``event_ids``) and is not answerable otherwise;
    the system-monitor service beside a known ``category`` needs that category's event ids too;
    with no ``service``, a ``category`` in :data:`CATEGORY_EVENT_IDS` needs the system-monitor
    channel and one of its event ids."""
    have = {k: str(v).lower() for k, v in logsource.items()}
    if have.get("product") != "windows":
        return None
    channel = event.get("win.system.channel", "")
    ids = CATEGORY_EVENT_IDS.get(have.get("category", ""))
    if "service" in have:
        known = SERVICE_CHANNELS.get(have["service"])
        if known is None:
            return None
        if known == SYSTEM_MONITOR_CHANNEL and ids is not None:
            return channel == known and _event_id(event) in ids
        return channel == known
    if ids is None:
        return None
    return channel == SYSTEM_MONITOR_CHANNEL and _event_id(event) in ids


def _event_id(event: dict[str, str]) -> int | None:
    raw = event.get("win.system.eventID", "")
    return int(raw) if raw.isdigit() else None


def _where(event: dict[str, str]) -> str:
    return (
        f"record {event.get('win.system.eventRecordID', '?')} "
        f"({event.get('win.system.channel', '?')} event {event.get('win.system.eventID', '?')})"
    )


class _Compiler:
    """Each mapped rule compiled once with the tree's bindings, as ``compile`` ships it."""

    def __init__(self, root: Path, backend_name: str, rules: Iterable[Rule]):
        self.backend = get_backend(backend_name)
        own = Path(root) / "mappings" / f"{backend_name}.yml"
        self.bindings_file = own
        try:
            doc = _yaml_safe_load(own.read_text(encoding="utf-8")) if own.exists() else None
            if doc is not None and not isinstance(doc, dict):
                raise BindingError("the document is a mapping")
            self.bindings = load_bindings(doc)
        except (OSError, UnicodeDecodeError, yaml.YAMLError, BindingError) as exc:
            raise EvtxFixtureError(f"{own}: {exc}") from exc
        self.rules = {r.det_id: r for r in rules}
        self._done: dict[str, tuple[Rule, Artifact] | str] = {}

    def get(self, det_id: str) -> tuple[Rule, Artifact] | str:
        """The rule and its compiled form, or why it cannot be scored."""
        if det_id not in self._done:
            self._done[det_id] = self._compile(det_id)
        return self._done[det_id]

    def _compile(self, det_id: str) -> tuple[Rule, Artifact] | str:
        rule = self.rules.get(det_id)
        if rule is None:
            return "no rule with this id in the tree"
        if not rule.deployable and not rule.awaiting_source:
            return f"not shipped to any engine (status {rule.status})"
        if not self.bindings:
            return f"no logsource bindings ({self.bindings_file} has none)"
        target = Target(self.backend.name, {}, {det_id: 0}, logsources=self.bindings)
        try:
            return rule, self.backend.compile(rule, target)
        except UnsupportedConstruct as exc:
            return f"not expressible for {self.backend.name} ({exc})"


def _score(
    det_id: str, compiled: tuple[Rule, Artifact] | str, sample: Sample, events, unreadable, backend
) -> Verdict:
    if isinstance(compiled, str):
        return Verdict(det_id, sample.rel, UNSCORABLE, compiled)
    rule, artifact = compiled
    admitted, partial, fired = 0, 0, []
    for event in events:
        if sample.event_ids and _event_id(event) not in sample.event_ids:
            continue
        admits = logsource_admits(rule.logsource, event)
        if admits is None:
            return Verdict(
                det_id,
                sample.rel,
                UNSCORABLE,
                f"logsource {dict(sorted(rule.logsource.items()))} is not modelled for records",
            )
        if not admits:
            continue
        admitted += 1
        partial += event.partial
        try:
            if backend.evaluate(artifact, event):
                fired.append(event)
        except (UnsupportedConstruct, re.error) as exc:
            return Verdict(
                det_id, sample.rel, UNSCORABLE, f"the compiled rule cannot be read here: {exc}"
            )
    if fired:
        more = f" and {len(fired) - 1} more" if len(fired) > 1 else ""
        return Verdict(det_id, sample.rel, CAUGHT, f"fired on {_where(fired[0])}{more}")
    if unreadable:
        return Verdict(
            det_id,
            sample.rel,
            UNSCORABLE,
            f"did not fire on {admitted} admitted record(s), and {len(unreadable)} record(s) "
            f"could not be read (first: {unreadable[0]})",
        )
    if partial:
        return Verdict(
            det_id,
            sample.rel,
            UNSCORABLE,
            f"did not fire on {admitted} admitted record(s), and {partial} of them carry "
            "payload this module does not reshape (UserData, unnamed or nested Data)",
        )
    if not admitted:
        narrowed = " (after the map's event_ids)" if sample.event_ids else ""
        return Verdict(
            det_id,
            sample.rel,
            UNSCORABLE,
            f"none of the {len(events)} record(s) in the file is one its logsource "
            f"admits{narrowed}: the rule was never asked",
        )
    return Verdict(
        det_id,
        sample.rel,
        MISSED,
        f"did not fire on any of {admitted} record(s) its logsource admits "
        f"({len(events)} in the file)",
    )


def run_evtx(
    root: Path,
    fixture_map: FixtureMap,
    rules: Iterable[Rule],
    backend_name: str,
    reader: Callable[[Path], Iterable[str]] | None = None,
) -> EvtxReport:
    """Every sample of ``fixture_map`` through the compiled form of each det id it names.

    ``reader`` yields a file's records as event XML (default: :func:`read_evtx`). :class:`EvtxReaderMissing` from it is raised
    (nothing at all can be measured); a file that is missing, is not the reviewed one (digest), or
    cannot be read makes that sample's det ids ``unscorable``, never ``missed``."""
    compiler = _Compiler(Path(root), backend_name, rules)
    reader = reader or read_evtx
    report = EvtxReport(backend_name)
    for sample in fixture_map.samples:

        def all_unscorable(why: str, sample: Sample = sample) -> None:
            report.verdicts += [Verdict(d, sample.rel, UNSCORABLE, why) for d in sample.must_fire]

        if not sample.path.is_file():
            all_unscorable("the file is missing")
            continue
        try:
            digest = _digest(sample.path)
        except OSError as exc:
            all_unscorable(f"the file cannot be read ({exc})")
            continue
        if digest != sample.sha256:
            all_unscorable("the file's sha256 is not the map's: not the reviewed file")
            continue
        try:
            xmls = list(reader(sample.path))
        except EvtxReaderMissing:
            raise
        except Exception as exc:  # the reader's own errors on a damaged file: named, not hidden
            all_unscorable(f"the file cannot be read ({type(exc).__name__}: {exc})")
            continue
        if len(xmls) != sample.records:
            all_unscorable(
                f"read {len(xmls)} record(s), the reviewed file holds {sample.records}: "
                "a short read, or not the reviewed file"
            )
            continue
        events, unreadable = [], []
        for n, xml in enumerate(xmls, 1):
            try:
                events.append(event_from_xml(xml))
            except ValueError as exc:
                unreadable.append(f"record #{n}: {exc}")
        if not events:
            all_unscorable(f"no readable record in the file (first: {unreadable[0]})")
            continue
        for det_id in sample.must_fire:
            report.verdicts.append(
                _score(det_id, compiler.get(det_id), sample, events, unreadable, compiler.backend)
            )
    return report


def lint_evtx_fixtures(root: Path, rules: Iterable[Rule]) -> list[str]:
    """What is wrong with ``evtx_fixtures/`` without reading a record: a missing or malformed map,
    a listed file that is missing or is not the reviewed one, a det id with no rule or on a rule
    that is not a Windows one, and an ``.evtx`` file the map does not list."""
    base = Path(root) / DIR
    if not base.is_dir():
        present = base.exists() or base.is_symlink()
        return [f"{DIR}: not a directory"] if present else []
    try:
        fixture_map = load_map(base / MAP_NAME)
    except EvtxFixtureError as exc:
        return [f"{DIR}: {exc}"]
    by_id = {r.det_id: r for r in rules}
    problems = []
    for s in fixture_map.samples:
        label = f"{DIR}/{s.rel}"
        if not s.path.is_file():
            problems.append(f"{label}: listed in {MAP_NAME} and missing")
        else:
            try:
                same = _digest(s.path) == s.sha256
            except OSError as exc:
                problems.append(f"{label}: cannot be read ({exc})")
            else:
                if not same:
                    problems.append(f"{label}: sha256 is not the one in {MAP_NAME}")
        for det_id in s.must_fire:
            rule = by_id.get(det_id)
            if rule is None:
                problems.append(f"{label}: must_fire {det_id} has no rule")
            elif str(rule.logsource.get("product", "")).lower() != "windows":
                problems.append(f"{label}: must_fire {det_id} is not a Windows rule")
            elif not rule.deployable and not rule.awaiting_source:
                problems.append(
                    f"{label}: must_fire {det_id} is never shipped (status {rule.status})"
                )
    listed = {s.path for s in fixture_map.samples}
    for f in sorted(base.rglob("*")):
        if f.suffix.lower() == ".evtx" and f.resolve() not in listed:
            problems.append(f"{DIR}/{f.relative_to(base)}: not listed in {MAP_NAME}")
    return problems
