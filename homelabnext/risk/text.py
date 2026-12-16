# SPDX-License-Identifier: Apache-2.0
"""Text that comes from data and is printed for a person."""

from __future__ import annotations

import unicodedata

__all__ = ["plain"]


def plain(text: object) -> str:
    """``text`` with every control, format and other invisible-class character removed, so a log
    line cannot move the cursor, recolour the terminal or hide words."""
    return "".join(ch for ch in str(text) if not unicodedata.category(ch).startswith("C"))
