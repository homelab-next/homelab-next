# SPDX-License-Identifier: Apache-2.0
"""Front matter of a vault note: every ``---`` block at the top, read as YAML.

Some proposals carry two blocks that differ; the evaluator treats that as unreadable and leaves
the proposal to a person, so this reader returns all of them, never just the first."""

from __future__ import annotations

import re
from typing import Any

import yaml

from homelabnext._yaml import UniqueKeyLoader

__all__ = ["FrontMatterError", "parse_blocks", "split"]

_BLOCK = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)
MAX_BLOCKS = 4


class FrontMatterError(ValueError):
    """A block is not a YAML mapping, or is not YAML at all."""


def split(text: str) -> tuple[list[str], str]:
    """``(raw blocks, body)``: the consecutive ``---`` blocks at the top and the rest."""
    blocks: list[str] = []
    rest = text
    while len(blocks) < MAX_BLOCKS:
        if blocks:
            rest = rest.lstrip("\n")
        m = _BLOCK.match(rest)
        if not m:
            break
        blocks.append(m.group(1))
        rest = rest[m.end() :]
    return blocks, rest


def parse_blocks(text: str) -> tuple[list[dict[str, Any]], str]:
    """``(mappings, body)``; raises :class:`FrontMatterError` for a block that is not a mapping,
    or that gives a key twice."""
    raw, body = split(text)
    out: list[dict[str, Any]] = []
    for block in raw:
        try:
            doc = yaml.load(block, Loader=UniqueKeyLoader)  # a key given twice is unreadable
        except (yaml.YAMLError, ValueError) as exc:  # ValueError: an impossible date
            raise FrontMatterError(f"front matter is not YAML ({type(exc).__name__})") from exc
        if doc is None:
            doc = {}
        if not isinstance(doc, dict):
            raise FrontMatterError("front matter is not a mapping")
        out.append({str(k): v for k, v in doc.items()})
    return out, body
