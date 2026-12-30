# SPDX-License-Identifier: Apache-2.0
# Changed copy of tests/test_memory_blocks.py from AMNESIA, commit 35622c2; see NOTICE.
"""memory-files: splitting a markdown file into blocks, and their hashes."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "modules/memory-files/python"))

from hnx_modules.memory_files.blocks import block_hash, split_blocks

DOC = """---
name: backup schedule
type: project
---

# Backups

Nightly jobs run at 02:00
and keep 14 days.

- Job A copies the photo library.
- Job B copies the documents share.
  It skips temp folders.
  - nested: weekly verify

| job | time |
|-----|------|

```bash
echo "restore test"
```

## Retention

Monthly snapshots are kept for a year.
- Job A copies the photo library."""


def test_split_kinds_and_lines():
    bs = split_blocks(DOC)
    assert [b.kind for b in bs] == [
        "frontmatter", "heading", "paragraph", "item", "item", "item",
        "row", "row", "code", "heading", "paragraph", "item",
    ]  # fmt: skip
    assert (bs[2].start, bs[2].end) == (8, 9)
    assert bs[4].text == "- Job B copies the documents share.\n  It skips temp folders."
    assert bs[5].text.strip() == "- nested: weekly verify"
    assert bs[8].text.endswith("```")


def test_identical_blocks_get_occurrence_numbers():
    a = [b for b in split_blocks(DOC) if b.text == "- Job A copies the photo library."]
    assert [b.occ for b in a] == [0, 1]
    assert a[0].hash == a[1].hash


def test_hash_ignores_trailing_whitespace():
    assert block_hash("abc  \ndef") == block_hash("abc\ndef\n")


def test_a_block_does_not_show_its_text_when_printed():
    block = split_blocks("a private sentence")[0]
    assert "private" not in repr(block)
    assert block.hash not in repr(block)
