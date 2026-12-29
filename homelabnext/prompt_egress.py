# SPDX-License-Identifier: Apache-2.0
"""Prompt check: look at the text of a prompt before it leaves for a cloud model.

TLP admission (``tlp_egress``) judges the *label* of a request; this looks at the *text*. The
whole prompt is scanned and any hit refuses it. Nothing is cleaned or cut, and neither the
verdict nor its record ever holds the prompt, a matched value or a deny-list term: only class
names, counts, line numbers, the prompt's SHA-256 and its size.

Classes: ``private-key``, ``jwt``, ``token``, ``secret`` and ``denylist`` (from
:meth:`homelabnext.agent.screen.Screener.find`, reused as it is), ``private-address`` (RFC 1918,
CGNAT, link-local, loopback and ULA addresses; public and documentation addresses pass),
``raw-log`` (plain counting of log-shaped lines), ``unscannable`` (not UTF-8, or larger than the
bound), ``call-shape`` (the guarded client was called with an argument shape the guard does not
allow, see :func:`parse_client_call`) and ``error`` (a fault inside the check, a settings file that cannot be read).

It fails closed: any error is a refusal. ``mode: observe`` reports what would be refused and
lets the call through (verdict ``observed``); it exists for the first days on real prompts. In
observe mode a prompt the check could not read (``unscannable``) or a fault inside it (``error``)
is recorded the same way, with ``checked: false``: "could not check" is never "clean", and never
a block while observing. Every record carries ``checked``.

:func:`observe` is the report-only door for a caller that starts its cloud client itself (its
arguments are not the guard's allowed shape): it records and never refuses, whatever the settings.

With ``hold_dir``, ``release_dir`` and ``operator_uids`` set, :func:`guard` holds a refused prompt
and lets an operator release exactly those bytes once (:mod:`homelabnext.prompt_release`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext import prompt_release as pr
from homelabnext.agent.screen import Screener

#: bump when a class or a detector changes meaning; it is written on every record
RULE_VERSION = "1"

ALLOWED, REFUSED, OBSERVED = "allowed", "refused", "observed"
MODES = ("enforce", "observe")
CLASSES = (
    "private-key",
    "jwt",
    "token",
    "secret",
    "denylist",
    "private-address",
    "raw-log",
    "unscannable",
    "call-shape",
    "error",
)
#: what an operator can release: never a call the check did not see whole, never its own fault
RELEASABLE = frozenset(CLASSES) - {"call-shape", "error"}
#: the classes the screener names itself
_SCREEN_CLASSES = ("private-key", "jwt", "token", "secret", "denylist")
#: line numbers kept per class in a record (the count is always whole)
MAX_LINES_LISTED = 20


class SettingsError(ValueError):
    """The settings file or a value in it cannot be used (the check then refuses)."""


@dataclass(frozen=True)
class Settings:
    """The site's settings for the check. The numbers are settings, not constants of the rule."""

    mode: str = "enforce"
    #: a prompt larger than this many bytes is refused as unscannable
    max_bytes: int = 1_000_000
    #: a prompt with this many log-shaped lines or more is refused as a raw log
    raw_log_max_lines: int = 20
    #: ... or with this share of its non-empty lines log-shaped, once it has the lines below
    raw_log_max_share: float = 0.5
    raw_log_share_min_lines: int = 5
    #: deny-list lines (a literal term, or ``re:<regex>``), as the leak scanner reads them
    denylist: tuple[str, ...] = ()
    #: exact values known to be public (a vendor's example key); each lets that value through
    allow: tuple[str, ...] = field(default=(), repr=False)
    #: where a refused prompt is held for an operator (``""``: nothing is held or released)
    hold_dir: str = ""
    hold_max_items: int = 50
    #: where the operator's releases are (``""``: nothing is released)
    release_dir: str = ""
    #: the user ids whose release files count (none: nothing is released)
    operator_uids: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise SettingsError(f"mode must be one of {list(MODES)}")
        for name in ("max_bytes", "raw_log_max_lines", "raw_log_share_min_lines", "hold_max_items"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise SettingsError(f"{name} must be a positive integer")
        share = self.raw_log_max_share
        if isinstance(share, bool) or not isinstance(share, (int, float)) or not 0 < share <= 1:
            raise SettingsError("raw_log_max_share must be a number above 0 and at most 1")
        for name in ("denylist", "allow"):
            v = getattr(self, name)
            if not isinstance(v, tuple) or not all(isinstance(x, str) and x for x in v):
                raise SettingsError(f"{name} must be a list of non-empty strings")
        for name in ("hold_dir", "release_dir"):
            v = getattr(self, name)
            if not isinstance(v, str) or (v and not os.path.isabs(v)):
                raise SettingsError(f"{name} must be an absolute path")
        uids = self.operator_uids
        if not isinstance(uids, tuple) or not all(type(u) is int and u >= 0 for u in uids):
            raise SettingsError("operator_uids must be a list of user ids")

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> Settings:
        known = {
            "mode",
            "max_bytes",
            "raw_log_max_lines",
            "raw_log_max_share",
            "raw_log_share_min_lines",
            "denylist",
            "denylist_file",
            "allow",
            "hold_dir",
            "hold_max_items",
            "release_dir",
            "operator_uids",
        }
        unknown = set(raw) - known
        if unknown:
            raise SettingsError(f"unknown settings {sorted(unknown)}")
        kw: dict[str, Any] = {k: v for k, v in raw.items() if k not in ("denylist_file",)}
        terms: list[str] = []
        for key in ("denylist", "allow"):
            if key in kw:
                v = kw[key]
                if not isinstance(v, list):
                    raise SettingsError(f"{key} must be a list of non-empty strings")
                kw[key] = tuple(v)
        if "operator_uids" in kw:
            if not isinstance(kw["operator_uids"], list):
                raise SettingsError("operator_uids must be a list of user ids")
            kw["operator_uids"] = tuple(kw["operator_uids"])
        if "denylist" in kw:
            terms.extend(kw["denylist"])
        if "denylist_file" in raw:
            path = raw["denylist_file"]
            if not isinstance(path, str) or not path:
                raise SettingsError("denylist_file must be a path")
            try:
                lines = Path(path).read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError) as exc:
                raise SettingsError(f"denylist_file cannot be read ({type(exc).__name__})") from exc
            terms.extend(s.strip() for s in lines if s.strip() and not s.lstrip().startswith("#"))
        if terms:
            kw["denylist"] = tuple(terms)
        return cls(**kw)

    @classmethod
    def load(cls, path: str | Path) -> Settings:
        """Read a JSON settings file; anything unreadable raises :class:`SettingsError`."""
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError) as exc:
            raise SettingsError(f"settings cannot be read ({type(exc).__name__})") from exc
        if not isinstance(raw, dict):
            raise SettingsError("settings must be a JSON object")
        return cls.from_mapping(raw)


@dataclass(frozen=True)
class Verdict:
    """The outcome of one check. Holds no prompt text and no matched value."""

    verdict: str  # allowed | refused | observed
    classes: dict[str, dict[str, Any]]  # class -> {"count": n, "lines": [...]}
    sha256: str
    size: int
    mode: str = "enforce"
    rule_version: str = RULE_VERSION
    #: False when the check could not read or finish the prompt (``unscannable``, ``error``)
    checked: bool = True

    @property
    def refused(self) -> bool:
        return self.verdict == REFUSED

    def record(
        self,
        *,
        caller: str = "",
        provider: str = "",
        model: str = "",
        release_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """The one JSON-serialisable line written per decision."""
        stamp = (now or datetime.now(UTC)).astimezone(UTC).isoformat(timespec="seconds")
        return {
            "time": stamp,
            "caller": caller,
            "destination": {"provider": provider, "model": model},
            "sha256": self.sha256,
            "size": self.size,
            "verdict": self.verdict,
            "mode": self.mode,
            "classes": self.classes,
            "checked": self.checked,
            "rule_version": self.rule_version,
            "release_id": release_id,
        }


# ------------------------------------------------------------------ detectors
Hits = dict[str, list[int]]  # class -> line numbers (1-based), one entry per hit

_TS_RE = re.compile(r"^\s*\[?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
_SYSLOG_RE = re.compile(
    r"^\s*(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+"
)
_JSON_TIME_RE = re.compile(r'"(?:@?timestamp|time|ts|datetime)"\s*:')
_KV_RE = re.compile(r"(?<![\w.-])[A-Za-z_][\w.-]{0,40}=(?:\"[^\"]*\"|\S+)")
_KV_DENSE = 4


def _log_shaped(line: str) -> bool:
    if _TS_RE.match(line) or _SYSLOG_RE.match(line):
        return True
    s = line.strip()
    if s.startswith("{") and s.endswith("}") and _JSON_TIME_RE.search(s):
        return True
    return len(_KV_RE.findall(line)) >= _KV_DENSE


def _line_of(starts: list[int], pos: int) -> int:
    lo, hi = 0, len(starts)
    while lo < hi:
        mid = (lo + hi) // 2
        if starts[mid] <= pos:
            lo = mid + 1
        else:
            hi = mid
    return lo


def _line_starts(text: str) -> list[int]:
    starts = [0]
    starts.extend(m.end() for m in re.finditer("\n", text))
    return starts


def _detect_screen(text: str, settings: Settings, starts: list[int]) -> Hits:
    out: Hits = {}
    screener = Screener(types=_SCREEN_CLASSES, denylist=list(settings.denylist), code_values=True)
    allow = set(settings.allow)
    for s, e, typ, value in screener.find(text):
        if text[s:e] in allow or value in allow:
            continue
        out.setdefault(typ, []).append(_line_of(starts, s))
    return out


def _detect_private_address(text: str, settings: Settings, starts: list[int]) -> Hits:
    # private addresses only, before spans are merged: the folded view of "<superscript 2>::1" is
    # a public address, and must not cancel the private one in the text as given
    found = Screener(types=["ip"], private_ips_only=True).find(text)
    allow = set(settings.allow)
    lines = [
        _line_of(starts, s) for s, e, _t, v in found if text[s:e] not in allow and v not in allow
    ]
    return {"private-address": lines} if lines else {}


def _detect_raw_log(text: str, settings: Settings, starts: list[int]) -> Hits:
    shaped: list[int] = []
    non_empty = 0
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        non_empty += 1
        if _log_shaped(line):
            shaped.append(n)
    too_many = len(shaped) >= settings.raw_log_max_lines
    too_dense = (
        non_empty >= settings.raw_log_share_min_lines
        and len(shaped) / non_empty >= settings.raw_log_max_share
    )
    return {"raw-log": shaped} if shaped and (too_many or too_dense) else {}


#: the detectors, run in order; each returns class -> line numbers. A fault in one refuses.
DETECTORS: tuple[Callable[[str, Settings, list[int]], Hits], ...] = (
    _detect_screen,
    _detect_private_address,
    _detect_raw_log,
)


def _summarise(hits: Hits) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for cls in CLASSES:
        lines = hits.get(cls)
        if lines:
            out[cls] = {"count": len(lines), "lines": sorted(set(lines))[:MAX_LINES_LISTED]}
    return out


def _verdict(hits: Hits, sha: str, size: int, settings: Settings) -> Verdict:
    classes = _summarise(hits)
    if not classes:
        return Verdict(ALLOWED, {}, sha, size, settings.mode)
    verdict = OBSERVED if settings.mode == "observe" else REFUSED
    return Verdict(verdict, classes, sha, size, settings.mode)


def _unchecked(cls: str, sha: str, size: int, mode: str) -> Verdict:
    """The check could not read or finish the prompt: refused when enforcing, ``observed`` (and
    ``checked: false``) when observing. Never ``allowed``."""
    verdict = OBSERVED if mode == "observe" else REFUSED
    return Verdict(verdict, _summarise({cls: [0]}), sha, size, mode, checked=False)


def check(prompt: str | bytes, settings: Settings | None = None) -> Verdict:
    """Check one whole prompt (system text plus user text). Never raises: a fault refuses
    (``observed``, with ``checked: false``, in observe mode)."""
    sha, size = "", 0
    try:
        settings = settings if settings is not None else Settings()
        raw = prompt.encode("utf-8", "surrogatepass") if isinstance(prompt, str) else bytes(prompt)
        sha, size = hashlib.sha256(raw).hexdigest(), len(raw)
        if size > settings.max_bytes:
            return _unchecked("unscannable", sha, size, settings.mode)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return _unchecked("unscannable", sha, size, settings.mode)
        starts = _line_starts(text)
        hits: Hits = {}
        for detector in DETECTORS:
            for cls, lines in detector(text, settings, starts).items():
                hits.setdefault(cls, []).extend(lines)
        return _verdict(hits, sha, size, settings)
    except Exception:  # fail closed: the cause is not echoed, it could carry the prompt
        mode = settings.mode if isinstance(settings, Settings) else "enforce"
        return _unchecked("error", sha, size, mode)


def failed(reason_class: str = "error") -> Verdict:
    """The verdict for a refusal before any prompt was read (for instance, unreadable settings)."""
    if reason_class not in CLASSES:
        reason_class = "error"
    return Verdict(REFUSED, _summarise({reason_class: [0]}), "", 0, "enforce", checked=False)


# ------------------------------------------------------------------ the CLI guard (door A)
#: exit code of a refused call: the client was not started
EXIT_REFUSED = 3
#: exit code when the client could not be started after an allowed check
EXIT_NO_CLIENT = 127

_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\[\]-]{0,63}$")


@dataclass(frozen=True)
class ClientShape:
    """The one argument shape a guarded client may be called with: the prompt is on stdin.

    ``bare`` flags take no value, ``valued`` flags take one short plain token, ``emptied`` flags
    are allowed only as ``--flag=`` with nothing behind it, and ``required`` names flags of which at
    least one must be present. Anything else (a positional word, an unknown flag, a value that is
    not a short plain token, a repeated flag) is outside the shape, because a prompt given as an
    argument would never be seen by the check.
    """

    bare: tuple[str, ...]
    valued: tuple[str, ...]
    required: tuple[str, ...]
    emptied: tuple[str, ...] = ()
    model_flag: str = "--model"


#: by the client's file name
CLIENT_SHAPES: dict[str, ClientShape] = {
    "claude": ClientShape(
        bare=("-p", "--print", "--strict-mcp-config"),
        valued=("--model", "--output-format", "--max-turns"),
        required=("-p", "--print"),
        emptied=("--tools",),  # "--tools=" leaves the model no tool; a list of tools is not allowed
    ),
}


class ShapeError(ValueError):
    """The client call is outside the allowed shape (the message never holds an argument)."""


def parse_client_call(client: str, args: Sequence[str]) -> str:
    """Check ``args`` against the client's shape; return the model name (``""`` when not given)."""
    shape = CLIENT_SHAPES.get(os.path.basename(client))
    if shape is None:
        raise ShapeError("no allowed argument shape for this client")
    seen: set[str] = set()
    model = ""
    items = list(args)
    i = 0
    while i < len(items):
        tok = items[i]
        i += 1
        name, eq, inline = tok.partition("=")
        if (name in shape.bare and not eq) or (name in shape.emptied and eq and not inline):
            flag, value = name, None
        elif name in shape.valued:
            flag = name
            if eq:
                value = inline
            elif i < len(items):
                value = items[i]
                i += 1
            else:
                raise ShapeError("a flag has no value")
        else:
            raise ShapeError("an argument is outside the allowed shape")
        if flag in seen:
            raise ShapeError("a flag is repeated")
        seen.add(flag)
        if value is not None:
            if not _VALUE_RE.match(value):
                raise ShapeError("a flag value is not a short plain token")
            if flag == shape.model_flag:
                model = value
    if not seen.intersection(shape.required):
        raise ShapeError("the prompt must be read from stdin (print mode)")
    return model


@dataclass(frozen=True)
class GuardResult:
    """What one guarded call did: the verdict, its record, and the exit code to return."""

    verdict: Verdict
    record: dict[str, Any]
    exit_code: int
    started: bool


def _stderr_line(line: str) -> None:
    try:
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
    except OSError:  # a sink that is gone must not change the verdict
        pass


def append_record(path: str, line: str) -> bool:
    """Append one record line (``O_APPEND``, so lines from two calls never interleave)."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        return False
    return True


_DIGEST_RE = re.compile(r"\A(?:[0-9a-f]{64})?\Z")


class RecordFileError(Exception):
    """The record file cannot be read (the message never holds a line of it)."""


@dataclass
class Refused:
    """The refusals of one digest that no release has followed. No prompt text."""

    sha256: str
    first: str
    last: str
    times: int = 0
    callers: list[str] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)


def refused_records(path: str, hours: int, now: datetime) -> tuple[list[Refused], list[int], bool]:
    """Read a ``--record-file``: the digests refused within ``hours`` before ``now`` that no later
    line let through with a release (``allowed`` with a ``release_id``).

    Returns them in the order of their first refusal, the numbers of the lines that are not
    records, and whether the file is there (no file in a folder that is: no call recorded yet).
    Raises :class:`RecordFileError` when the file or its folder cannot be read.
    """
    since = now - timedelta(hours=hours)
    found: dict[str, Refused] = {}
    bad: list[int] = []
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if os.path.isdir(os.path.dirname(os.path.abspath(path))):
            return [], [], False
        raise RecordFileError("the record file's folder does not exist") from None
    except OSError as exc:
        raise RecordFileError(f"the record file cannot be read ({type(exc).__name__})") from None
    try:
        with os.fdopen(fd, "rb") as lines:
            if not stat.S_ISREG(os.fstat(lines.fileno()).st_mode):
                raise RecordFileError("the record file is not a regular file")
            for number, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                try:
                    _count(json.loads(line), since, found)
                except (ValueError, TypeError, KeyError, RecursionError):
                    bad.append(number)
    except OSError as exc:
        raise RecordFileError(f"the record file cannot be read ({type(exc).__name__})") from None
    return list(found.values()), bad, True


def _count(record: Any, since: datetime, found: dict[str, Refused]) -> None:
    """Take one record line into ``found``; raises when it is not a record."""
    if not isinstance(record, dict):
        raise TypeError("not a record")
    verdict, sha = record["verdict"], record["sha256"]
    stamp = datetime.fromisoformat(record["time"])
    caller, classes = record["caller"], record["classes"]
    if (
        verdict not in (ALLOWED, REFUSED, OBSERVED)
        or not isinstance(sha, str)
        or not _DIGEST_RE.match(sha)
        or stamp.tzinfo is None
        or not isinstance(caller, str)
        or not isinstance(classes, dict)
    ):
        raise ValueError("not a record")
    if verdict == ALLOWED and record.get("release_id"):
        found.pop(sha, None)
    if verdict != REFUSED or stamp < since:
        return
    at = stamp.astimezone(UTC).isoformat(timespec="seconds")
    entry = found.setdefault(sha, Refused(sha, at, at))
    entry.times += 1
    entry.first, entry.last = min(entry.first, at), max(entry.last, at)
    if caller not in entry.callers:
        entry.callers.append(caller)
    # only the names this rule knows: nothing else of the line is repeated
    entry.classes = [c for c in CLASSES if c in entry.classes or c in classes]


def guard(
    client: str,
    args: Sequence[str],
    prompt: bytes,
    settings: Settings | None,
    *,
    caller: str = "",
    provider: str = "",
    record_file: str | None = None,
    release_id: str | None = None,
    now: datetime | None = None,
    run: Callable[..., Any] = subprocess.run,
    emit: Callable[[str], None] = _stderr_line,
) -> GuardResult:
    """Check ``prompt``, write one record, and only then start ``client`` with the same bytes.

    ``settings`` of ``None`` (a settings file that could not be read) refuses in either mode. A
    shape outside :data:`CLIENT_SHAPES` refuses in ``enforce`` mode (the check cannot see a prompt
    given as an argument). In ``observe`` mode a shape or content refusal is recorded as
    ``observed`` and the client runs: observe is the first days on real calls, and a call shape
    the table does not know yet must be found there, not stop the job.

    A refusal for classes in :data:`RELEASABLE` is held, or let through once when an operator
    released exactly these bytes (:func:`_release_or_hold`).
    """
    model = ""
    shape_ok = True
    try:
        model = parse_client_call(client, args)
    except ShapeError:
        shape_ok = False
    if settings is None:
        verdict = failed("error")
    elif not shape_ok:
        sha = hashlib.sha256(prompt).hexdigest()
        if settings.mode == "observe":
            # the shape is outside the table, but the prompt is still on stdin: record what the
            # content check finds too, so the first days measure both
            seen = check(prompt, settings)
            classes = _summarise({"call-shape": [0]})
            classes.update(seen.classes)
            verdict = Verdict(
                # checked is False: the prompt may also have travelled as an argument the
                # check never saw, so "stdin was clean" is not "the call was checked"
                OBSERVED,
                classes,
                sha,
                len(prompt),
                settings.mode,
                checked=False,
            )
        else:
            verdict = Verdict(
                REFUSED, _summarise({"call-shape": [0]}), sha, len(prompt), settings.mode
            )
    else:
        verdict = check(prompt, settings)
    extra: dict[str, Any] = {}
    if verdict.refused and settings is not None:
        verdict, extra = _release_or_hold(verdict, prompt, settings)
    record = verdict.record(
        caller=caller, provider=provider, model=model, release_id=release_id, now=now
    )
    record.update(extra)
    line = json.dumps(record, sort_keys=True)
    if not (record_file and append_record(record_file, line)):
        emit(line)
    if verdict.refused:
        return GuardResult(verdict, record, EXIT_REFUSED, False)
    try:
        done = run([client, *args], input=prompt, check=False)
    except OSError:
        return GuardResult(verdict, record, EXIT_NO_CLIENT, False)
    code = done.returncode
    return GuardResult(verdict, record, code if code >= 0 else 128 - code, True)


def _release_or_hold(
    verdict: Verdict, prompt: bytes, settings: Settings
) -> tuple[Verdict, dict[str, Any]]:
    """For one refusal: the verdict to act on, and what to add to its record.

    With an operator's release of exactly these bytes, marked used before anything starts, the
    verdict is ``allowed``; the classes stay. Otherwise the prompt is held. With none of the
    settings, nothing changes and nothing is added.
    """
    extra: dict[str, Any] = {}
    if not set(verdict.classes) <= RELEASABLE:
        return verdict, extra
    try:
        if settings.release_dir and settings.operator_uids and settings.hold_dir:
            found = pr.find_release(verdict.sha256, settings.release_dir, settings.operator_uids)
            ignored = found.ignored
            if found.release is not None:
                spent_dir = Path(settings.hold_dir) / pr.SPENT_DIR
                if pr.spend(found.release, spent_dir):
                    return replace(verdict, verdict=ALLOWED), {
                        "release_id": found.release.release_id,
                        "released_by": found.release.by,
                    }
                used = (spent_dir / found.release.release_id).is_file()
                ignored = "spent" if used else "no-marker"
            if ignored:
                extra["release_ignored"] = ignored
    except Exception:  # fail closed: the refusal stands
        extra["release_ignored"] = "error"
    if settings.hold_dir:
        extra["held"] = pr.hold(
            prompt, list(verdict.classes), settings.hold_dir, settings.hold_max_items
        )
    return verdict, extra


# ------------------------------------------------------------------ report-only door (observe)
def observe(
    prompt: bytes,
    settings: Settings | None,
    *,
    caller: str = "",
    provider: str = "",
    model: str = "",
    release_id: str | None = None,
    record_file: str | None = None,
    now: datetime | None = None,
    emit: Callable[[str], None] = _stderr_line,
) -> tuple[Verdict, bool]:
    """Check ``prompt`` in observe mode whatever the settings say, and write one record line.

    For a caller that starts its own cloud client and cannot go through :func:`guard`. It never
    refuses: ``settings`` of ``None`` (unreadable) and a fault are recorded as ``observed`` with
    ``checked: false``. Returns the verdict and whether the line reached ``record_file`` (with no
    ``record_file`` the line goes to standard error, and that counts as written).
    """
    model_name = model
    if settings is None:
        raw = bytes(prompt)
        verdict = Verdict(
            OBSERVED,
            _summarise({"error": [0]}),
            hashlib.sha256(raw).hexdigest(),
            len(raw),
            "observe",
            checked=False,
        )
    else:
        verdict = check(prompt, replace(settings, mode="observe"))
    record = verdict.record(
        caller=caller, provider=provider, model=model_name, release_id=release_id, now=now
    )
    line = json.dumps(record, sort_keys=True)
    if record_file:
        if append_record(record_file, line):
            return verdict, True
        emit(line)
        return verdict, False
    emit(line)
    return verdict, True
