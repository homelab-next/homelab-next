# SPDX-License-Identifier: Apache-2.0
"""Grounding check: is every indicator an answer cites also in the evidence it was given?

``check(answer, evidence, known=...)`` finds the indicators the answer cites (IPv4, IPv6, MD5,
SHA-1 and SHA-256 hashes, URLs, host names and domains, mail addresses, ``DOMAIN\\user``
accounts, CVE ids, ATT&CK ids, and any name in ``known``), looks for each in the evidence and
returns one of four outcomes:

* ``grounded``  - every cited indicator is in the evidence;
* ``review``    - at least one is not (or the score is under the floor): nothing may act on it;
* ``no-claims`` - the answer cites nothing checkable; this is not a pass;
* ``error``     - there was no evidence, or the check itself failed: treated as ``review``.

Both texts are made plain first (``homelabnext.parley.indicators``: look-alike letters folded,
invisible characters removed, a token split at a line end joined), then defanged forms are read
back (``[.]``, ``hxxp``, ``[://]``, ``[@]``) and case is folded. Matching is exact per kind, with
two written rules: a parent technique is grounded by a sub-technique in the evidence (not the
reverse), and a domain is grounded by a name under it in the evidence (not the reverse). The host
of a URL or mail address in the evidence counts as a host in the evidence. An ATT&CK id that is
not in the pinned table (``homelabnext/risk/attack_tactics.json``) is ``unknown-technique`` and
never grounded, even if the evidence repeats it.

The check never edits or deletes an answer, and the text it returns is stripped of control
characters. The same input always gives the same output. File names (``payload.exe``) and version
strings with four numbers look like host names and addresses; they are reported like any other
indicator and a person overrules.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from homelabnext.parley import indicators
from homelabnext.risk import tactics

__all__ = [
    "EXIT_CODES",
    "KINDS",
    "OUTCOMES",
    "Indicator",
    "Result",
    "check",
    "find_indicators",
    "main",
]

OUTCOMES = ("grounded", "review", "no-claims", "error")
#: exit code of ``hnx grounding check`` per outcome (2 is left to usage errors)
EXIT_CODES = {"grounded": 0, "review": 10, "no-claims": 11, "error": 12}
KINDS = (
    "ipv4",
    "ipv6",
    "md5",
    "sha1",
    "sha256",
    "url",
    "host",
    "email",
    "account",
    "cve",
    "attack",
    "name",
)
_FROM_FIND = {"ipv4", "ipv6", "md5", "sha1", "sha256", "url", "host", "email"}
_MAX_SHOWN = 256

_UNDEFANG = [
    (re.compile(r"(?i)\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}"), "."),
    (re.compile(r"(?i)\[\s*(?:@|at)\s*\]|\(\s*at\s*\)"), "@"),
    (re.compile(r"\[\s*://\s*\]|\[\s*:\s*/\s*/\s*\]"), "://"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"(?i)\bhxxp(s?)\b"), r"http\1"),
    (re.compile(r"(?i)\bfxp(s?)\b"), r"ftp\1"),
]
_CVE = re.compile(r"(?i)(?<![\w-])cve-\d{4}-\d{4,19}(?![\w-])")
_ATTACK = re.compile(r"(?i)(?<![\w.])t\d{4}(?:\.\d{3})?(?![\w.]*\w)")
_ACCOUNT = re.compile(r"(?<![\w:\\/.@-])[a-z][a-z0-9_-]{1,14}\\[a-z0-9._$-]+(?![\w\\])")
_URL_TAIL = ".,;:!?)]}>'\""


@dataclass(frozen=True, order=True)
class Indicator:
    kind: str
    value: str
    status: str = "not-in-evidence"  # grounded | not-in-evidence | unknown-technique


@dataclass(frozen=True)
class Result:
    outcome: str
    score: float | None = None
    cited: int = 0
    grounded: int = 0
    indicators: tuple[Indicator, ...] = ()
    reason: str = ""
    floor: float | None = None
    problems: tuple[str, ...] = field(default=())

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.outcome]

    def not_found(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for i in self.indicators:
            if i.status != "grounded":
                out.setdefault(i.kind, []).append(i.value)
        return out

    def to_dict(self) -> dict:
        return {
            "outcome": self.outcome,
            "score": self.score,
            "floor": self.floor,
            "cited": self.cited,
            "grounded": self.grounded,
            "reason": self.reason,
            "not_found": self.not_found(),
            "indicators": [
                {"kind": i.kind, "value": i.value, "status": i.status} for i in self.indicators
            ],
        }


def _clean(text: str, limit: int = _MAX_SHOWN) -> str:
    """``text`` without control or format characters, cut to ``limit`` characters."""
    out = "".join(
        ch
        for ch in str(text)
        if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")
    )
    return out if len(out) <= limit else out[:limit] + "..."


def _prepare(text: str) -> str:
    plain = indicators.heal(indicators.plain_text(text))
    for pat, repl in _UNDEFANG:
        plain = pat.sub(repl, plain)
    return plain.lower()


def _ipv4(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 4 or not all(p.isdigit() and len(p) <= 3 for p in parts):
        return None
    try:
        return str(ipaddress.IPv4Address(".".join(str(int(p)) for p in parts)))
    except ValueError:
        return None


def _ipv6(token: str) -> str | None:
    try:
        return str(ipaddress.IPv6Address(token))
    except ValueError:
        return None


def _host_value(token: str) -> str:
    return token.strip(".").lower()


def _url_value(token: str) -> str:
    token = token.rstrip(_URL_TAIL)
    try:
        parts = urlsplit(token if "://" in token else "//" + token)
        host = (parts.hostname or "").lower()
    except ValueError:
        return token
    scheme = parts.scheme + "://" if "://" in token else ""
    port = f":{parts.port}" if _port(parts) else ""
    path = parts.path if parts.path != "/" else ""
    query = "?" + parts.query if parts.query else ""
    shown_host = f"[{host}]" if ":" in host else host
    return f"{scheme}{shown_host}{port}{path}{query}"


def _port(parts) -> int | None:
    try:
        return parts.port
    except ValueError:
        return None


def _host_of(value: str) -> str:
    """The host of a normalised URL or mail address, without brackets."""
    if "@" in value and "://" not in value:
        return value.rsplit("@", 1)[1]
    try:
        parts = urlsplit(value if "://" in value else "//" + value)
        return parts.hostname or ""
    except ValueError:
        return ""


def _host_kind(host: str) -> tuple[str, str] | None:
    if not host:
        return None
    if ":" in host:
        v6 = _ipv6(host)
        return ("ipv6", v6) if v6 else None
    v4 = _ipv4(host)
    if v4:
        return ("ipv4", v4)
    return ("host", host) if "." in host else None


def _known_pattern(names: Iterable[str]) -> list[tuple[str, re.Pattern[str]]]:
    out = []
    for raw in names:
        name = _prepare(str(raw)).strip()
        if name:
            pat = re.compile(r"(?<![\w@.\\/-])" + re.escape(name) + r"(?![\w@-]|\.\w|\\)")
            out.append((name, pat))
    return sorted(set(out), key=lambda p: (-len(p[0]), p[0]))


def find_indicators(text: str, known: Iterable[str] = ()) -> set[tuple[str, str]]:
    """The ``(kind, value)`` pairs ``text`` cites, normalised."""
    plain = _prepare(text)
    found: set[tuple[str, str]] = set()
    chars = list(plain)

    def mask(m: re.Match[str]) -> None:
        for i in range(m.start(), m.end()):
            chars[i] = " "

    for kind, pat in (("cve", _CVE), ("attack", _ATTACK), ("account", _ACCOUNT)):
        for m in pat.finditer(plain):
            found.add((kind, m.group().upper() if kind in ("cve", "attack") else m.group()))
            mask(m)
    masked = "".join(chars)
    chars = list(masked)
    for name, pat in _known_pattern(known):
        for m in pat.finditer(masked):
            found.add(("name", name))
            mask(m)
    for span in indicators.find("".join(chars)):
        token = "".join(chars)[span.start : span.end]
        if span.kind not in _FROM_FIND:
            continue
        if span.kind == "ipv4":
            value = _ipv4(token)
            if value:
                found.add(("ipv4", value))
        elif span.kind == "ipv6":
            value = _ipv6(token)
            if value:
                found.add(("ipv6", value))
        elif span.kind == "url":
            found.add(("url", _url_value(token)))
        elif span.kind == "email":
            found.add(("email", token.lower()))
        elif span.kind == "host":
            found.add(("host", _host_value(token)))
        else:
            found.add((span.kind, token.lower()))
    return found


def _evidence_set(evidence: Sequence[str], known: Sequence[str]) -> set[tuple[str, str]]:
    have: set[tuple[str, str]] = set()
    for text in evidence:
        have |= find_indicators(text, known)
    for kind, value in list(have):  # the host of a URL or mail address is in the evidence
        if kind in ("url", "email"):
            hk = _host_kind(_host_of(value))
            if hk:
                have.add(hk)
    return have


def _status(kind: str, value: str, have: set[tuple[str, str]]) -> str:
    if kind == "attack":
        if value not in tactics._load()[0]:
            return "unknown-technique"
        if (kind, value) in have:
            return "grounded"
        if "." not in value and any(k == "attack" and v.startswith(value + ".") for k, v in have):
            return "grounded"
        return "not-in-evidence"
    if kind == "host":
        suffix = "." + value
        if any(k == "host" and (v == value or v.endswith(suffix)) for k, v in have):
            return "grounded"
        return "not-in-evidence"
    return "grounded" if (kind, value) in have else "not-in-evidence"


def _as_list(evidence: str | Sequence[str]) -> list[str]:
    return [evidence] if isinstance(evidence, str) else [str(e) for e in evidence]


def check(
    answer: str,
    evidence: str | Sequence[str],
    known: Iterable[str] = (),
    floor: float | None = None,
) -> Result:
    """Check ``answer`` against ``evidence`` (one text or several); see the module docstring.

    ``floor`` (0 to 1): a score under it is ``review`` even when nothing else is. A failure of the
    check itself, or evidence with no text in it, is ``error``; this function does not raise.
    """
    try:
        return _check(answer, evidence, tuple(known), floor)
    except Exception as exc:  # the check failing must never read as a pass
        return Result("error", reason=_clean(f"check failed: {type(exc).__name__}: {exc}"))


def _check(answer: str, evidence: str | Sequence[str], known: tuple[str, ...], floor) -> Result:
    if floor is not None and not (isinstance(floor, (int, float)) and 0 <= floor <= 1):
        return Result("error", reason="floor must be a number from 0 to 1")
    if not isinstance(answer, str):
        return Result("error", reason="the answer is not text")
    texts = [t for t in _as_list(evidence) if t.strip()]
    if not texts:
        return Result("error", reason="there is no evidence to check the answer against")
    cited = sorted(find_indicators(answer, known))
    if not cited:
        return Result("no-claims", reason="the answer cites nothing checkable", floor=floor)
    have = _evidence_set(texts, known)
    rows = tuple(Indicator(k, _clean(v), _status(k, v, have)) for k, v in cited)
    ok = sum(1 for r in rows if r.status == "grounded")
    score = round(ok / len(rows), 4)
    bad = [r for r in rows if r.status != "grounded"]
    low = floor is not None and score < floor
    if not bad and not low:
        return Result(
            "grounded",
            score,
            len(rows),
            ok,
            rows,
            "every cited indicator is in the evidence",
            floor,
        )
    kinds = ", ".join(sorted({r.kind for r in bad}))
    reason = (
        f"{len(bad)} of {len(rows)} not in evidence: {kinds}"
        if bad
        else (f"score {score} is under the floor {floor}")
    )
    return Result("review", score, len(rows), ok, rows, reason, floor)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def main(argv: Sequence[str]) -> int:
    """``hnx grounding check --answer FILE --evidence FILE... [--known FILE] [--floor N]``: print
    the result as JSON; exit 0 for ``grounded``, 10 ``review``, 11 ``no-claims``, 12 ``error``."""
    ap = argparse.ArgumentParser(prog="hnx grounding", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    ck = sub.add_parser("check", help="check an answer's indicators against its evidence")
    ck.add_argument("--answer", type=Path, required=True, help="file holding the answer")
    ck.add_argument("--evidence", type=Path, nargs="+", required=True, help="evidence file(s)")
    ck.add_argument("--known", type=Path, help="file of host and account names, one per line")
    ck.add_argument("--floor", type=float, help="a score under this (0 to 1) is review")
    args = ap.parse_args(list(argv))
    try:
        answer = _read(args.answer)
        evidence = [_read(p) for p in args.evidence]
        known = []
        if args.known:
            known = [
                ln.strip()
                for ln in _read(args.known).splitlines()
                if ln.strip() and not ln.lstrip().startswith("#")
            ]
        result = check(answer, evidence, known, args.floor)
    except OSError as exc:
        result = Result("error", reason=_clean(f"cannot read an input file: {exc.strerror}"))
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return result.exit_code
