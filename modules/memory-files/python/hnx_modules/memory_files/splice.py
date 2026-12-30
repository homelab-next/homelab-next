# SPDX-License-Identifier: Apache-2.0
# Changed copy of src/brain_surgery/memory/quarantine.py from AMNESIA, commit 35622c2; see NOTICE.
# hnx-script:
#   id: memory-files-splice
#   kind: tool
#   purpose: Cut blocks out of a file's text and put them back where they were.
#   owner: platform
#   trigger: [manual]
#   inputs: a file's text and the blocks
#   outputs: the new text, and what is needed to undo it
#   exit:
#     "0": imported
"""Text in, text out; nothing is read or written here.

A **span** is a run of neighbouring blocks. It is cut with the blank lines that follow it when a
blank line (or the file's start) stands before it, and alone otherwise, so that what stays is
spaced as before. The cut string and its position are kept: putting it back at that position in an
unchanged file gives the old bytes. In a changed file it goes next to its old neighbours, else to
the end of its section, else to the end of the file."""

from __future__ import annotations

import re
from typing import Any

from .blocks import Block, split_blocks

_LEVEL = re.compile(r"^(#{1,6})\s")


def _offset(lines: list[str], n: int, size: int) -> int:
    """Where line ``n`` (from 0) starts."""
    return min(sum(len(line) + 1 for line in lines[:n]), size)


def signature(blocks: list[Block]) -> list[list[str]]:
    return [[b.kind, b.hash] for b in blocks]


def cut(text: str, ords: set[int]) -> tuple[str, list[dict[str, Any]]] | None:
    """``text`` without the blocks of these positions, and a record of each span; None when the
    blocks that stay would then read differently (two of them would join)."""
    blocks, lines = split_blocks(text), text.split("\n")
    runs: list[list[int]] = []
    for n in sorted(ords):
        if runs and runs[-1][-1] == n - 1:
            runs[-1].append(n)
        else:
            runs.append([n])
    stays = [b for b in blocks if b.ord not in ords]
    out, at, records = [], 0, []
    for run in runs:
        start, end = blocks[run[0]].start - 1, blocks[run[-1]].end
        blank_before = start == 0 or not lines[start - 1].strip()
        if blank_before:
            while end < len(lines) - 1 and not lines[end].strip():
                end += 1
        a, b = _offset(lines, start, len(text)), _offset(lines, end, len(text))
        out.append(text[at:a])
        at = b
        records.append(
            {
                "offset": a,
                "removed": text[a:b],
                "attach": "next" if blank_before else "prev",
                "ords": run,
                "sig": signature([blocks[n] for n in run]),
            }
        )
    out.append(text[at:])
    new = "".join(out)
    after = split_blocks(new)
    if signature(after) != signature(stays):
        return None
    where = {b.ord: n for n, b in enumerate(stays)}

    def anchor(candidates: list[Block]) -> list[Any] | None:
        if not candidates:
            return None
        found = after[where[candidates[0].ord]]
        return [found.hash, found.occ]

    for record in records:
        run = record.pop("ords")
        before = [b for b in reversed(stays) if b.ord < run[0]]
        record["prev"] = anchor(before)
        record["next"] = anchor([b for b in stays if b.ord > run[-1]])
        record["section"] = anchor([b for b in before if b.kind == "heading"])
    return new, records


def restore_exact(text: str, records: list[dict[str, Any]]) -> str:
    """Every span at its old position; right only for the very text :func:`cut` returned."""
    for record in sorted(records, key=lambda r: r["offset"]):
        text = text[: record["offset"]] + record["removed"] + text[record["offset"] :]
    return text


def _section_end(blocks: list[Block], heading: int) -> int:
    """The position of the first heading after ``heading`` that is not below it."""
    level = len(_LEVEL.match(blocks[heading].text).group(1))  # type: ignore[union-attr]
    for n in range(heading + 1, len(blocks)):
        found = _LEVEL.match(blocks[n].text) if blocks[n].kind == "heading" else None
        if found and len(found.group(1)) <= level:
            return n
    return len(blocks)


def insert(text: str, record: dict[str, Any]) -> str | None:
    """``text`` with the span of ``record`` back in it; None when it cannot be placed without
    joining it to another entry."""
    blocks, lines = split_blocks(text), text.split("\n")
    found = {(b.hash, b.occ): n for n, b in enumerate(blocks)}

    def at(name: str) -> int | None:
        value = record[name]
        return None if value is None else found.get((value[0], value[1]))

    prev, nxt, section = at("prev"), at("next"), at("section")
    end = len(blocks)
    # (position among the blocks, offset in the text, beside an old neighbour)
    places: list[tuple[int, int, bool]] = []

    def after(n: int) -> tuple[int, int, bool]:
        return n + 1, _offset(lines, blocks[n].end, len(text)), True

    def before(n: int) -> tuple[int, int, bool]:
        return n, _offset(lines, blocks[n].start - 1, len(text)), True

    if record["sig"][0][0] == "frontmatter":
        places.append((0, 0, True))
    else:
        if record["attach"] == "prev" and prev is not None:
            places.append(after(prev))
        elif nxt is not None:
            places.append(before(nxt))
        elif prev is not None:
            places.append(after(prev))
        elif section is not None:
            n = _section_end(blocks, section)
            offset = _offset(lines, blocks[n].start - 1, len(text)) if n < end else len(text)
            places.append((n, offset, False))
        places.append((end, len(text), False))
    eol = "\r\n" if "\r\n" in text else "\n"
    core = record["removed"].rstrip("\r\n")
    old = signature(blocks)
    for n, offset, beside in places:
        head, tail = text[:offset], text[offset:]
        plain = record["removed"]
        if tail and not plain.endswith("\n"):
            plain += eol
        lead = "" if not head else eol if head.endswith("\n") else eol + eol
        wanted = [*old[:n], *record["sig"], *old[n:]]
        spaced = head + lead + core + eol + (eol if tail else "") + tail
        if head.endswith(("\n\n", "\n\r\n")):
            spaced = head + core + eol + (eol if tail else "") + tail
        tries = [head + plain + tail] if head.endswith("\n") or not head else []
        # away from its neighbours an entry is set off by a blank line
        tries = [*tries, spaced] if beside else [spaced]
        for candidate in tries:
            if signature(split_blocks(candidate)) == wanted:
                return candidate
    return None
