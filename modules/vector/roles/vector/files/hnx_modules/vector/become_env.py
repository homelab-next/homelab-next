# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: vector-become-env
#   kind: tool
#   purpose: Take the values of a rollout task's environment out of an event before anything is made of it.
#   owner: platform
#   trigger: [role:vector]
#   inputs: a decoded event and the sudo processes already seen
#   outputs: the event without the values
#   exit:
#     "0": imported
"""A task's ``environment:`` that reached sudo's command line, hidden (standard library only).

Ansible's built-in sudo plugin puts ``environment:`` in front of the command, so sudo's log line
and the audit watch hold each value.  :func:`clean` goes through every string of an event:

* after ``BECOME-SUCCESS-<letters>`` each leading assignment keeps its name: ``NAME=[hidden]``;
* a hex run that holds that marker (auditd) is replaced by its decoded text, marked
  ``[from hex]`` and cleaned the same way; one that does not decode is replaced whole;
* an argument auditd split (``a2[0]``, ``a2[1]``, ...) is judged joined;
* sudo splits a long command into ``(command continued)`` lines.  Those of a process whose command
  held the marker lose their text; those of another process keep it, less the values of
  assignments whose name looks secret.

A value whose quote stays open takes the rest of the string with it.
"""

from __future__ import annotations

import re
from typing import Any

HIDDEN = "[hidden]"
HIDDEN_HEX = "[hidden: a rollout command]"
FROM_HEX = "[from hex]"
_MARKER = "BECOME-SUCCESS-"
_CONTINUED = "(command continued)"
_HEX_MARKER = _MARKER.encode().hex()  # lower case
_TRIGGERS = (_MARKER, _CONTINUED, _HEX_MARKER, _HEX_MARKER.upper())

# A value is a shell word.  Ansible writes each with shlex.quote.  In the log it may stand inside
# the quotes of ``sh -c '...'``, where a quote reads '"'"' (Ansible) or \' (sudo), and any of it
# may be JSON escaped once or more.  The runs of backslashes are bounded so that no line can stall
# the match.
_Q = r"""(?:'\\{0,16}"'\\{0,16}"'|\\{1,16}')"""  # a quote inside the outer quotes
_DQ = r'\\{0,16}"'
_BARE = r"""(?:(?!#0\d\d)[^\s'"\\;&|<>()]|\\{1,16}[^\\'"nrt\s])"""
# a double-quoted word (a command's own assignment, never Ansible's) only right after the ``=``
_DOUBLE = r"""(?:"(?:[^"\\\n]|\\.)*"|\\{1,16}"(?:[^"\\\n]|\\{1,16}[^\\"\n])*\\{1,16}")?"""
_NESTED = re.compile(rf"(?:{_Q}(?:(?!{_Q})[^'])*{_Q}|{_DQ}{_Q}{_DQ}|{_BARE})*")
_PLAIN = re.compile(rf"{_DOUBLE}(?:'[^']*'|{_DQ}'{_DQ}|{_BARE})*")
_NESTED_START = re.compile(_Q)
_QUOTE = re.compile(r"""\\{0,16}['"]""")
_WHITESPACE = re.compile(r"\s")
#: what may follow a whole value; anything else is a quote that was not read to its end
_END = re.compile(
    rf"""\Z|\s|\\{{1,16}}(?:[nrt]|(?=\s|\Z))|#0\d\d|[;&|<>()]|{_DQ}(?=[\s,}}\]]|\Z)"""
    rf"""|(?<!=)'(?=\s|\Z|"[,}}\]])"""
)
_GAP = r"(?:\s|\\{1,16}[nrt]|#01[125])*"
_AFTER_MARKER = re.compile(rf"{_MARKER}[A-Za-z]+{_GAP};?{_GAP}")
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*=")
_CHDIR = re.compile(rf"cd [^\n]{{0,4096}}? && (?={_ASSIGNMENT.pattern})")
_SPACE = re.compile(_GAP)
# the name is taken whole and then judged: one pattern for both would be slow on a long word
_NAMED = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z0-9_]+)=")
# PASS only as a name part or a known word: not BYPASS or compass
_SECRET_NAME = re.compile(
    r"(?i)(?:\A|_)PASS|PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY"
    r"|(?:_PWD|_PW|APIPW|_KEY|SPEC|LOGINS)\Z"
)
_HEX_RUN = re.compile(rf"[0-9A-Fa-f]{{{len(_HEX_MARKER)},}}")
_SUDO = re.compile(r"(?:(?<![^\s:])([^\s:]+) +)?\bsudo(?:\[(\d+)\])?: +(\S+) : ")
_NEWLINE = re.compile(r"(\n|\\{1,16}n)")
#: one chunk of an argument auditd split, as a key of the decoded record and as a field of its line
_CHUNK_KEY = re.compile(r"a(\d{1,4})\[(\d{1,4})\]")
_CHUNK_FIELD = re.compile(
    r"""(?<![A-Za-z0-9_])a(\d{1,4})\[(\d{1,4})\]="""
    r"""(?:\\{0,16}"(?P<quoted>[^"\n]*?)\\{0,16}"|(?P<bare>[^\s"\\]*))"""
)


class Marked:
    """The sudo processes whose command held the marker, for a short time, in a bounded table.
    A line without a process id is known by host and user, which hides more, never less."""

    def __init__(self, seconds: float = 600.0, size: int = 4096):
        self.seconds, self.size = seconds, size
        self._until: dict[tuple[str, ...], float] = {}

    def add(self, key: tuple[str, ...], now: float) -> None:
        self._until.pop(key, None)
        self._until[key] = now + self.seconds
        while len(self._until) > self.size:
            del self._until[next(iter(self._until))]

    def has(self, key: tuple[str, ...], now: float) -> bool:
        return self._until.get(key, 0.0) > now


def _key(line: str) -> tuple[str, ...] | None:
    m = _SUDO.search(line)
    return tuple(g or "" for g in m.groups()) if m else None


def _lines(text: str) -> list[str]:
    """``text`` cut into log lines, which join back to it: at each newline, and at an escaped one
    (a JSON text) only where a sudo line follows, so that no value is cut from its own line."""
    parts = _NEWLINE.split(text)
    lines = [[parts[0]]]
    for i in range(1, len(parts), 2):  # the separators stand between the pieces
        newline, part = parts[i], parts[i + 1]
        if newline == "\n" or _SUDO.search(part):
            lines.append([newline, part])
        else:
            lines[-1] += (newline, part)
    return ["".join(line) for line in lines]


def _hide_value(text: str, at: int, named: bool = False) -> tuple[str, int]:
    """(what stands for the value that begins at ``at``, where the text goes on).  A ``named``
    value was found by its name alone, so an unquoted one costs no more than its own word."""
    word = _NESTED if _NESTED_START.match(text, at) else _PLAIN
    end = word.match(text, at).end()
    if not _END.match(text, end):
        space = _WHITESPACE.search(text, at) if named and not _QUOTE.match(text, at) else None
        end = space.start() if space else len(text)
    return HIDDEN, end


def _hide_environment(text: str) -> str:
    out, done = [], 0
    for marker in _AFTER_MARKER.finditer(text):
        at = marker.end()
        if at < done:
            continue
        chdir = _CHDIR.match(text, at)
        at = chdir.end() if chdir else at
        while name := _ASSIGNMENT.match(text, at):
            hidden, after = _hide_value(text, name.end())
            out += [text[done : name.end()], hidden]
            done = after
            at = _SPACE.match(text, after).end()
    return "".join([*out, text[done:]])


def _hide_named(text: str) -> str:
    out, done = [], 0
    for name in _NAMED.finditer(text):
        if name.start() < done or not _SECRET_NAME.search(name[1]):
            continue
        hidden, after = _hide_value(text, name.end(), named=True)
        out += [text[done : name.end()], hidden]
        done = after
    return "".join([*out, text[done:]])


def _from_hex(run: re.Match[str]) -> str:
    """A hex run without the marker as it is; with it, its text with the values hidden.  Anyone can
    put the marker in a command of their own, and a hunter must still read that command."""
    if _HEX_MARKER not in run[0].lower():
        return run[0]
    try:
        text = bytes.fromhex(run[0]).decode("utf-8")
    except ValueError:
        return HIDDEN_HEX
    if _MARKER not in text:
        return HIDDEN_HEX
    return f"{FROM_HEX} {_hide_environment(text.replace(chr(0), ' '))}"


def _hide_commands(text: str) -> str:
    if _MARKER in text:
        text = _hide_environment(text)
    if _HEX_MARKER in text or _HEX_MARKER.upper() in text:
        text = _HEX_RUN.sub(_from_hex, text)
    return text


def _join_fields(text: str) -> str:
    """The ``a<N>[<i>]=`` chunks of each argument judged as one: where the joined text needs
    hiding, the first chunk holds all of it and the others are emptied."""
    groups: list[dict[int, re.Match[str]]] = []
    current: dict[str, dict[int, re.Match[str]]] = {}
    for field in _CHUNK_FIELD.finditer(text):
        number, index = field[1], int(field[2])
        if number not in current or index in current[number]:  # another record's argument
            current[number] = {}
            groups.append(current[number])
        current[number][index] = field
    edits: list[tuple[int, int, str]] = []
    for group in groups:
        fields = [group[i] for i in sorted(group)]
        spans = [f.span("quoted" if f["quoted"] is not None else "bare") for f in fields]
        joined = "".join(text[a:b] for a, b in spans)
        if len(fields) > 1 and (clean_text := _hide_commands(joined)) != joined:
            edits += [(*span, clean_text if n == 0 else "") for n, span in enumerate(spans)]
    out, done = [], 0
    for start, end, new in sorted(edits):
        out += [text[done:start], new]
        done = end
    return "".join([*out, text[done:]])


def _text(text: str, marked: Marked, now: float) -> str:
    if "]=" in text:
        text = _join_fields(text)
    if _CONTINUED in text:
        lines = _lines(text)
        for i, line in enumerate(lines):
            head, phrase, tail = line.partition(_CONTINUED)
            if not phrase:
                continue
            key = _key(line)
            tail = f" {HIDDEN}" if key and marked.has(key, now) else _hide_named(tail)
            lines[i] = head + phrase + tail
        text = "".join(lines)
    return _hide_commands(text)


def _gather(value: Any, into: list[str]) -> None:
    if isinstance(value, str):
        into.append(value)
    elif isinstance(value, (dict, list)):
        for v in value.values() if isinstance(value, dict) else value:
            _gather(v, into)


def _join_keys(record: dict, marked: Marked, now: float) -> dict[str, str]:
    """:func:`_join_fields` for a decoded record: the new values of the chunk keys."""
    groups: dict[int, list[tuple[int, str]]] = {}
    for key, value in record.items():
        if (m := _CHUNK_KEY.fullmatch(key)) and isinstance(value, str):
            groups.setdefault(int(m[1]), []).append((int(m[2]), key))
    out: dict[str, str] = {}
    for chunks in groups.values():
        keys = [key for _, key in sorted(chunks)]
        joined = "".join(record[key] for key in keys)
        if len(keys) > 1 and (clean_text := _text(joined, marked, now)) != joined:
            out.update(dict.fromkeys(keys, ""))
            out[keys[0]] = clean_text
    return out


def _walk(value: Any, marked: Marked, now: float) -> Any:
    if isinstance(value, str):
        return _text(value, marked, now)
    if isinstance(value, dict):
        joined = _join_keys(value, marked, now)
        return {k: joined[k] if k in joined else _walk(v, marked, now) for k, v in value.items()}
    if isinstance(value, list):
        return [_walk(v, marked, now) for v in value]
    return value


def hidden_marks(event: Any) -> int:
    """How often a hidden value's mark stands in ``event``."""
    strings: list[str] = []
    _gather(event, strings)
    return sum(s.count("[hidden") for s in strings)


def clean(event: Any, marked: Marked, now: float) -> Any:
    """``event`` without the values.  An event with none of the phrases is returned as it is."""
    strings: list[str] = []
    _gather(event, strings)
    # one search of them all: nearly every event has none of the phrases
    everything = "\0".join(strings)
    if not any(t in everything for t in _TRIGGERS):
        return event
    # the processes first: an event may hold a continued line before the line that marks it
    for s in strings:
        for line in _lines(s):
            if _MARKER in line and (key := _key(line)):
                marked.add(key, now)
    return _walk(event, marked, now)
