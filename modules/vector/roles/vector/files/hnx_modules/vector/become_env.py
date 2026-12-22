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
* a hex run that holds that marker (auditd) is replaced whole;
* sudo splits a long command into ``(command continued)`` lines.  Those of a process whose command
  held the marker lose their text; those of another process keep it, less the values of
  assignments whose name looks secret.

A value that cannot be read to its end takes the rest of the string with it.
"""

from __future__ import annotations

import re
from typing import Any

HIDDEN = "[hidden]"
HIDDEN_HEX = "[hidden: a rollout command]"
_MARKER = "BECOME-SUCCESS-"
_CONTINUED = "(command continued)"
_HEX_MARKER = _MARKER.encode().hex()  # lower case
_TRIGGERS = (_MARKER, _CONTINUED, _HEX_MARKER, _HEX_MARKER.upper())

# A value is a word as shlex.quote writes it.  In the log it may stand inside the quotes of
# ``sh -c '...'``, where a quote reads '"'"' (Ansible) or \' (sudo), and any of it may be JSON
# escaped once or more.  The runs of backslashes are bounded so that no line can stall the match.
_SAFE = r"(?:[A-Za-z0-9_@%+=:,./-]|\[hidden\])"
_Q = r"""(?:'\\{0,16}"'\\{0,16}"'|\\{1,16}')"""  # a quote inside the outer quotes
_DQ = r'\\{0,16}"'
_NESTED = re.compile(rf"(?:{_Q}(?:(?!{_Q})[^'])*{_Q}|{_DQ}{_Q}{_DQ}|{_SAFE})*")
_PLAIN = re.compile(rf"(?:'[^']*'|{_DQ}'{_DQ}|{_SAFE})*")
_NESTED_START = re.compile(_Q)
#: what may follow a whole value; anything else means it was not read to its end
_END = re.compile(
    rf"""\Z|\s|\\{{1,16}}[nrt]|#0\d\d|[;&|<>)]|{_DQ}(?=[\s,}}\]]|\Z)|(?<!=)'(?=\s|\Z|"[,}}\]])"""
)
_GAP = r"(?:\s|\\{1,16}[nrt]|#01[125])*"
_AFTER_MARKER = re.compile(rf"{_MARKER}[A-Za-z]+{_GAP};?{_GAP}")
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*=")
_CHDIR = re.compile(rf"cd [^\n]{{0,4096}}? && (?={_ASSIGNMENT.pattern})")
_SPACE = re.compile(_GAP)
# the name is taken whole and then judged: one pattern for both would be slow on a long word
_NAMED = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z0-9_]+)=")
_SECRET_NAME = re.compile(
    r"(?i)PASS|SECRET|TOKEN|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY"
    r"|(?:_PWD|_PW|APIPW|_KEY|SPEC|LOGINS)\Z"
)
_HEX_RUN = re.compile(rf"[0-9A-Fa-f]{{{len(_HEX_MARKER)},}}")
_SUDO = re.compile(r"(?:(?<![^\s:])([^\s:]+) +)?\bsudo(?:\[(\d+)\])?: +(\S+) : ")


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


def _hide_value(text: str, at: int) -> tuple[str, int]:
    """(what stands for the value that begins at ``at``, where the text goes on)."""
    word = _NESTED if _NESTED_START.match(text, at) else _PLAIN
    end = word.match(text, at).end()
    return HIDDEN, end if _END.match(text, end) else len(text)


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
        hidden, after = _hide_value(text, name.end())
        out += [text[done : name.end()], hidden]
        done = after
    return "".join([*out, text[done:]])


def _text(text: str, marked: Marked, now: float) -> str:
    if _CONTINUED in text:
        lines = text.split("\n")
        for i, line in enumerate(lines):
            head, phrase, tail = line.partition(_CONTINUED)
            if not phrase:
                continue
            key = _key(line)
            tail = f" {HIDDEN}" if key and marked.has(key, now) else _hide_named(tail)
            lines[i] = head + phrase + tail
        text = "\n".join(lines)
    if _MARKER in text:
        text = _hide_environment(text)
    if _HEX_MARKER in text or _HEX_MARKER.upper() in text:
        text = _HEX_RUN.sub(lambda m: HIDDEN_HEX if _HEX_MARKER in m[0].lower() else m[0], text)
    return text


def _gather(value: Any, into: list[str]) -> None:
    if isinstance(value, str):
        into.append(value)
    elif isinstance(value, (dict, list)):
        for v in value.values() if isinstance(value, dict) else value:
            _gather(v, into)


def _walk(value: Any, marked: Marked, now: float) -> Any:
    if isinstance(value, str):
        return _text(value, marked, now)
    if isinstance(value, dict):
        return {k: _walk(v, marked, now) for k, v in value.items()}
    if isinstance(value, list):
        return [_walk(v, marked, now) for v in value]
    return value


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
        for line in s.split("\n"):
            if _MARKER in line and (key := _key(line)):
                marked.add(key, now)
    return _walk(event, marked, now)
