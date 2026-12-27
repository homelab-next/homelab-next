# SPDX-License-Identifier: Apache-2.0
"""The wrap-up tool names a run may carry (ADR-0047 decisions 6 and 7): one rule for the compiler
(``homelabnext.agent.compiler``) and the run token (``homelabnext.orchestration.trace``), so the
tool list of a profile the compiler accepts always fits its token.
"""

from __future__ import annotations

import re
from typing import Any

MAX_NAMES = 64
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
#: the characters of all names together. A token is at most 4096 characters: "hnxrun1." (8), the
#: claims in base64url, "." (1) and the MAC (43), which leaves 4044 characters, or 3033 bytes of
#: claims. With every other claim at its longest (aud, profile and run_id 128, key_alias and kid
#: 64, trace_id 32, iat, exp and the integer budgets 16 digits, max_cost_usd 16) the claims are
#: 897 bytes without the tool list. The list of 64 names adds 193 (brackets 2, quotes 128, commas
#: 63) to their characters: 3033 - 897 - 193 = 1943.
MAX_CHARS = 1943


def tools_ok(tools: Any) -> bool:
    """A list of at most :data:`MAX_NAMES` distinct names, :data:`MAX_CHARS` characters in all."""
    return (
        isinstance(tools, list)
        and len(tools) <= MAX_NAMES
        and all(isinstance(t, str) and NAME.fullmatch(t) for t in tools)
        and len(set(tools)) == len(tools)
        and sum(map(len, tools)) <= MAX_CHARS
    )
