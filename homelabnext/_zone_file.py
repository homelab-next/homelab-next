# SPDX-License-Identifier: Apache-2.0
"""The ``zone-file`` form the ``dns`` exports are written in (RFC 1035): one record to a line,
absolute names, no directives.  Read back only as written."""

from __future__ import annotations

import re
import string

__all__ = ["parse_line", "record_line"]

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


def record_line(name: str, rtype: str, value: str, ttl: int) -> str:
    data = value
    if rtype == "TXT":
        data = _txt_text(value)
    elif rtype == "CNAME":
        data = _name_text(value)
    return f"{_name_text(name)} {ttl} IN {rtype} {data}\n"


def parse_line(line: str) -> tuple[str, str, str, int]:
    """``(name, rtype, value, ttl)``; ValueError for anything ``record_line`` does not write."""
    m = _LINE.fullmatch(line)
    if m is None:
        raise ValueError("not a record line")
    owner, ttl, rtype, data = m.groups()
    if rtype == "TXT":
        parts = _QUOTED.findall(data)
        if " ".join(f'"{p}"' for p in parts) != data:
            raise ValueError("not quoted strings")
        value = _unescape("".join(parts))
    else:
        value = _absolute(data) if rtype == "CNAME" else data
    return _absolute(owner), rtype, value, int(ttl)
