# SPDX-License-Identifier: Apache-2.0
"""What must not be spoken, found one way for both the reducers and the gate (ADR-0059 decision
10): hexadecimal runs of 8 or more, IPv4 and IPv6 addresses, MACs, UUIDs, URLs, dotted host names,
mail addresses, file paths, base64-like runs of 16 or more, digit runs of 7 or more and spelled-out
runs (6 or more single letters or digit words in a row).

Text is first made plain (:func:`plain_text`): compatibility forms folded (full-width digits and
dots), invisible and format characters removed, exotic spaces made spaces and the look-alike
letters of other alphabets folded to their Latin twin, so a hostile value cannot hide in a
different spelling of itself. A token split at a line end is joined back when, and only when, the
joined text is an indicator (:func:`heal`). Matching is linear in the text and bounded by callers
(every value is cut before it is scanned).

:func:`defang` is the notification form of an address or host name: ``198[.]51[.]100[.]7``,
``example[.]com``, ``hxxp[://]...``.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass

__all__ = [
    "Placeholders",
    "Span",
    "defang",
    "find",
    "heal",
    "plain_text",
    "scrub",
]

#: look-alike letters of other alphabets and dot-like marks, folded to their Latin or ASCII twin
_FOLD = str.maketrans(
    {
        # Cyrillic
        "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u0451": "e", "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u043e": "o",
        "\u0440": "p", "\u0441": "c", "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
        "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
        "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S",
        # Greek
        "\u03b1": "a", "\u03bf": "o", "\u03bd": "v", "\u03c1": "p", "\u03c4": "t", "\u03b9": "i", "\u03ba": "k", "\u03c5": "u",
        "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
        "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
        # dot-like and slash-like marks
        "\u3002": ".", "\uff61": ".", "\u2024": ".", "\u2027": ".", "\ufe52": ".", "\u00b7": ".", "\u2022": ".", "\u2219": ".",
        "\u2044": "/", "\u2215": "/", "\uff0f": "/", "\uff3c": "\\", "\u2236": ":", "\ua789": ":",
        "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
    }
)  # fmt: skip
_KEEP_CONTROL = {"\n", "\t"}
_MAX_JOIN = 200
_WORDS = "zero|oh|one|two|three|four|five|six|seven|eight|nine"


def plain_text(text: str) -> str:
    """The text with its disguises removed (see the module docstring)."""
    out: list[str] = []
    for ch in unicodedata.normalize("NFKC", text):
        cat = unicodedata.category(ch)
        if cat == "Cf" or (cat in ("Cc", "Cs", "Co") and ch not in _KEEP_CONTROL):
            if ch in ("\r", "\x0b", "\x0c", "\x85"):  # line ends stay line ends
                out.append("\n")
            continue
        if ch in ("\u2028", "\u2029"):
            out.append("\n")
        elif cat in ("Zs", "Zl", "Zp"):
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out).translate(_FOLD)


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    kind: str


_RAW = [  # (kind, pattern): earlier wins a tie of length
    ("url", re.compile(r"(?i)(?:\b[a-z][a-z0-9+.\-]{1,15}://|\bwww\.)[^\s<>\"']+")),
    ("email", re.compile(r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")),
    ("uuid", re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")),
    ("mac", re.compile(r"(?<![0-9A-Fa-f:\-])(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")),
    ("mac", re.compile(r"(?<![0-9A-Fa-f.])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Fa-f])")),
    ("ipv4", re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")),
    ("hex", re.compile(r"(?:0[xX])?[0-9A-Fa-f]{8,}")),
    ("path", re.compile(r"(?<![\w.:/<>])/[\w.~%+@=,\-]+(?:/[\w.~%+@=,\-]*)*")),
    ("path", re.compile(r"(?<![\w])[A-Za-z]:\\[^\s]+")),
    ("host", re.compile(
        r"(?<![\w.@/\-])(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w\-])"
    )),
    ("base64", re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")),
    ("digits", re.compile(r"\d{7,}")),
    ("spelled", re.compile(
        rf"(?i)(?<![A-Za-z0-9])(?:(?:[a-z]|{_WORDS})(?![A-Za-z0-9])[\s,.\-]*){{6,}}"
    )),
]  # fmt: skip
_V6 = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?![0-9A-Za-z:])")
_HEX_KIND = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


def _hex_kind(token: str) -> str:
    bare = token[2:] if token[:2] in ("0x", "0X") else token
    if len(bare) in _HEX_KIND and token == bare:
        return _HEX_KIND[len(bare)]
    return "digits" if bare.isdigit() else "hex"


def _base64_ok(token: str) -> bool:
    if not (len(token.rstrip("=")) >= 16):
        return False
    body = token.rstrip("=")
    return (
        any(c.isdigit() for c in body)
        or "=" in token
        or any(c in "+/" for c in body)
        or any(c.isupper() for c in body[1:])
    )


def find(text: str) -> list[Span]:
    """Non-overlapping spans of ``text`` (already :func:`plain_text`), in order; where two overlap
    the longer wins, and of equal length the earlier pattern."""
    found: list[tuple[int, int, int, str]] = []  # (start, -length, rank, kind)
    for rank, (kind, pat) in enumerate(_RAW):
        for m in pat.finditer(text):
            token = m.group()
            if kind == "hex":
                kind_here = _hex_kind(token)
            elif kind == "base64" and not _base64_ok(token):
                continue
            else:
                kind_here = kind
            if kind == "spelled":
                token = token.rstrip(" \t\n,.-")
            if token:
                found.append((m.start(), -len(token), rank, kind_here))
    for m in _V6.finditer(text):
        token = m.group().rstrip(".")
        if len(token) >= 3 and token.count(":") >= 2:
            try:
                ipaddress.IPv6Address(token)
            except ValueError:
                continue
            found.append((m.start(), -len(token), 5, "ipv6"))
    spans: list[Span] = []
    found.sort()
    for start, neg, _rank, kind in found:
        end = start - neg
        if spans and start < spans[-1].end:  # overlapping spans are one (the union)
            if end > spans[-1].end:
                spans[-1] = Span(spans[-1].start, end, spans[-1].kind)
            continue
        spans.append(Span(start, end, kind))
    return spans


def heal(text: str) -> str:
    """Join a token that a line end splits when the joined text is an indicator spanning the
    join; every other line end stays."""
    if "\n" not in text:
        return text
    lines = text.split("\n")
    out = [lines[0]]
    for nxt in lines[1:]:
        left = out[-1].rstrip(" \t")
        right = nxt.lstrip(" \t")
        lt = left.rsplit(None, 1)[-1][-_MAX_JOIN:] if left else ""
        rt = right.split(None, 1)[0][:_MAX_JOIN] if right else ""
        if lt and rt:
            joined = lt + rt
            if any(s.start < len(lt) < s.end for s in find(joined)):
                out[-1] = left + right
                continue
        out.append(nxt)
    return "\n".join(out)


class Placeholders:
    """Typed placeholders (``[ipv4 3]``): the n-th distinct value of a kind, never the value."""

    def __init__(self) -> None:
        self._seen: dict[tuple[str, str], int] = {}
        self._count: dict[str, int] = {}

    def of(self, kind: str, value: str) -> str:
        key = (kind, value.lower())
        if key not in self._seen:
            self._count[kind] = self._count.get(kind, 0) + 1
            self._seen[key] = self._count[kind]
        return f"[{kind} {self._seen[key]}]"


def scrub(text: str, names: Placeholders | None = None, *, remove: bool = False) -> tuple[str, int]:
    """``text`` made plain with every indicator replaced by its typed placeholder (or removed,
    with ``remove``), and how many were replaced."""
    clean = heal(plain_text(text))
    spans = find(clean)
    if not spans:
        return clean, 0
    names = names or Placeholders()
    out: list[str] = []
    at = 0
    for s in spans:
        out.append(clean[at : s.start])
        out.append("" if remove else names.of(s.kind, clean[s.start : s.end]))
        at = s.end
    out.append(clean[at:])
    return "".join(out), len(spans)


_DEFANG_KINDS = {"url", "email", "ipv4", "ipv6", "host", "path"}


def defang(text: str) -> str:
    """``text`` made plain, with every address, host name, URL, mail address and path defanged."""
    clean = heal(plain_text(text))
    out: list[str] = []
    at = 0
    for s in find(clean):
        if s.kind not in _DEFANG_KINDS:
            continue
        token = clean[s.start : s.end]
        if s.kind == "ipv6":
            token = token.replace(":", "[:]")
        else:
            token = re.sub(r"(?i)^([a-z][a-z0-9+.\-]*)://", _scheme, token)
            token = token.replace(".", "[.]").replace("@", "[@]")
        out.append(clean[at : s.start])
        out.append(token)
        at = s.end
    out.append(clean[at:])
    return "".join(out)


def _scheme(m: re.Match[str]) -> str:
    scheme = re.sub(r"(?i)^http", "hxxp", m.group(1))
    return f"{scheme}[://]"
