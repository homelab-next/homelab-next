# SPDX-License-Identifier: Apache-2.0
# Changed copy of src/brain_surgery/memory/blocks.py from AMNESIA, commit 35622c2; see NOTICE.
# hnx-script:
#   id: memory-files-blocks
#   kind: tool
#   purpose: Split a markdown memory file into blocks and hash each.
#   owner: platform
#   trigger: [manual]
#   inputs: a file's text
#   outputs: the blocks with their line ranges and hashes
#   exit:
#     "0": imported
"""Split a markdown file into blocks, the unit that is counted and compared.

Block kinds: ``frontmatter`` (leading ``---`` YAML), ``heading``, ``item`` (one list item with its
continuation lines), ``row`` (one table row), ``code`` (a whole fenced block), ``paragraph``. Blank
lines separate blocks and belong to none.

A block's identity is its **content hash** plus its occurrence number among identical blocks of
the same file, not its line number: agents keep writing to these files, so line numbers drift.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

_HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
_ITEM = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+")
_FENCE = re.compile(r"^\s*(```|~~~)")


@dataclass(frozen=True)
class Block:
    ord: int  # position among the file's blocks
    kind: str
    start: int  # 1-based first line
    end: int  # 1-based last line (inclusive)
    text: str = field(repr=False)  # never in a message or a traceback's repr
    hash: str = field(repr=False)  # plain: stays inside the index
    occ: int  # 0 for the first block with this hash in the file, 1 for the next

    @property
    def chars(self) -> int:
        return len(self.text)


def block_hash(text: str) -> str:
    norm = "\n".join(line.rstrip() for line in text.strip("\n").split("\n"))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def split_blocks(text: str) -> list[Block]:
    lines = text.split("\n")
    spans: list[tuple[str, int, int]] = []  # kind, start, end (inclusive), 0-based
    i, n = 0, len(lines)

    if n and lines[0].strip() == "---":
        for j in range(1, n):
            if lines[j].strip() in ("---", "..."):
                spans.append(("frontmatter", 0, j))
                i = j + 1
                break

    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        opened = _FENCE.match(line)
        if opened:
            fence = opened.group(1)
            j = i + 1
            while j < n and not lines[j].lstrip().startswith(fence):
                j += 1
            spans.append(("code", i, min(j, n - 1)))
            i = j + 1
            continue
        if _HEADING.match(line):
            spans.append(("heading", i, i))
            i += 1
            continue
        if line.lstrip().startswith("|"):
            spans.append(("row", i, i))
            i += 1
            continue
        # a list item takes its continuation lines; a nested list marker starts its own item
        kind = "item" if _ITEM.match(line) else "paragraph"
        j = i + 1
        while j < n and lines[j].strip() and not _starts_block(lines[j]):
            j += 1
        spans.append((kind, i, j - 1))
        i = j

    blocks: list[Block] = []
    seen: dict[str, int] = {}
    for ord_, (kind, s, e) in enumerate(spans):
        body = "\n".join(lines[s : e + 1])
        h = block_hash(body)
        occ = seen.get(h, 0)
        seen[h] = occ + 1
        blocks.append(
            Block(ord=ord_, kind=kind, start=s + 1, end=e + 1, text=body, hash=h, occ=occ)
        )
    return blocks


def _starts_block(line: str) -> bool:
    return bool(
        _HEADING.match(line)
        or _ITEM.match(line)
        or _FENCE.match(line)
        or line.lstrip().startswith("|")
    )
