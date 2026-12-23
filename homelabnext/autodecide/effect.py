# SPDX-License-Identifier: Apache-2.0
"""What a proposed detection rule would *do*, read from the proposal's code blocks only.

The owner lets a detection rule's text be anything, but not its effect: an active response, a
change to an existing rule, a rule that raises nothing.  Prose that only mentions these words does
not count.  Code is a fenced block (an unclosed fence runs to the end), an indented block, or a
run of lines that starts with a markup tag (rule XML pasted without a fence).  Deterministic; no
file, clock or network is read."""

from __future__ import annotations

import re

__all__ = ["MAX_CHECKED", "code_blocks", "detection_effects"]

#: the most characters looked through: a larger note is held for a person, which bounds the time
#: and memory one judgement takes
MAX_CHECKED = 200_000

_FENCE = re.compile(r"^[ \t]*(?:>[ \t]*)*(`{3,}|~{3,})(.*)$")
_INDENTED = re.compile(r"^(?: {4}|\t)")
_LIST_ITEM = re.compile(r"^[ \t]*(?:[-*+]|\d+[.)])[ \t]")
_MARKUP = re.compile(r"^[ \t]*<[A-Za-z!]")

_ATTRIBUTES = r"""(?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s<>"']+))*?"""
_EFFECTS = (
    (
        "an active response",
        re.compile(
            r"<\s*active[-_]response\b"
            r"|[\"']active[-_]response[\"']\s*:"
            r"|^[ \t-]*active[-_]response[ \t]*(?::|$)"
            r"|[{,][ \t]*[\"']?active[-_]response[\"']?[ \t]*:",  # a one-line flow mapping
            re.I | re.M,
        ),
    ),
    (
        "a command block",
        re.compile(r"<command\b[^<>]*>(?:[^<]++|<(?!/?command\b))*+</command\s*>", re.I),
    ),
    ('overwrite="yes"', re.compile(r"\boverwrite\s*=\s*[\"']?yes\b", re.I)),
    (
        "a rule of level 0",
        re.compile(
            # quoted attribute values may hold ">", so they are stepped over whole
            rf"<rule\b(?:{_ATTRIBUTES}\s+|[^<>]*?\b)level\s*=\s*[\"']?0+(?![0-9])",
            re.I,
        ),
    ),
    ("noalert", re.compile(r"\bnoalert\b", re.I)),
    (
        "no_log",
        re.compile(
            # each try ends at the next "options", so a long line of them stays quick
            r"<options>[^<]*\bno_log\b"
            r"|\boptions[\"']?[ \t]*[:=](?:(?!\boptions\b)[^\n])*?\bno_log\b",
            re.I,
        ),
    ),
    (
        "a pass, drop, reject or suppress line",
        re.compile(r"^[ \t]*(?:pass|drop|reject(?:src|dst|both)?|suppress)[ \t]+\S", re.I | re.M),
    ),
)
#: a YAML ``active_response:`` block under a list item: Markdown reads it as the item's text, not
#: as code, so it is looked for in the whole note.  The key is indented or is itself a list item,
#: and must open a block: a flow value, a deeper key or item, or (without a dash) a list at its
#: own column.  A comment, an anchor, quotes and blank lines may sit between.
_NESTED_YAML = re.compile(
    r"^(?=[ \t]{2}|[ \t]*-[ \t])"
    r"(?P<lead>[ \t]*+)(?P<dash>-[ \t]++)?[\"']?active[-_]response[\"']?[ \t]*+:[ \t]*+"
    r"(?:&[\w-]++[ \t]*+)?"
    r"(?:[{\[]|(?:#[^\n]*+)?\r?\n(?:[ \t]*+(?:#[^\n]*+)?\r?\n)*+"
    r"(?:(?P=lead)[ \t]++(?:-[ \t]++\S|<<|[\"']?[\w.-]++[\"']?[ \t]*+:(?!\S))"
    r"|(?(dash)(?!)|(?P=lead)-[ \t]++\S)))",
    re.I | re.M,
)


def code_blocks(text: str) -> list[str]:
    """The code blocks of a Markdown note."""
    blocks: list[str] = []
    current: list[str] = []
    fence = ""
    kind = ""  # fence | indented | markup
    blank, listed = True, False

    def close() -> None:
        nonlocal kind
        if current:
            blocks.append("\n".join(current))
        current.clear()
        kind = ""

    for line in text.split("\n"):
        line = line.rstrip("\r")
        m = _FENCE.match(line)
        if kind == "fence":
            if m and m.group(1).startswith(fence) and not m.group(2).strip():
                close()
            else:
                current.append(line)
            continue
        if m:
            close()
            kind, fence = "fence", m.group(1)
            if m.group(2).strip():
                current.append(m.group(2).strip())  # the info string: ```active-response
            continue
        empty = not line.strip()
        more = kind == "indented" and (empty or bool(_INDENTED.match(line)))
        if more or (kind == "markup" and not empty):
            current.append(line)
        else:
            close()
            if _MARKUP.match(line):
                kind = "markup"
                current.append(line)
            elif _INDENTED.match(line) and blank and not listed and not empty:
                kind = "indented"
                current.append(line)
            elif not empty and not _INDENTED.match(line):
                listed = bool(_LIST_ITEM.match(line))
        blank = empty
    close()
    return blocks


def detection_effects(text: str) -> list[str]:
    """What the code blocks of ``text`` would do beyond raising an alert (empty: nothing seen)."""
    if len(text) > MAX_CHECKED:
        return ["a text too large to check"]
    blocks = code_blocks(text)
    found = [name for name, pattern in _EFFECTS if any(pattern.search(b) for b in blocks)]
    if "an active response" not in found and _NESTED_YAML.search(text):
        found.insert(0, "an active response")
    return found
