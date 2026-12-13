# SPDX-License-Identifier: Apache-2.0
"""The reducer table (ADR-0059 decision 9): a tool is granted only when it has a reducer.

A reducer takes a tool's raw answer (text) and returns the text the model may see. The reducers
themselves (counts, ids, names and titles, bounded rows, typed placeholders for indicators) are the
next step's work; this table is empty until then, so the service started from a settings file
refuses every grant (``no reducer``) and only a caller that passes its own table (a test) runs.
"""

from __future__ import annotations

from collections.abc import Callable

__all__ = ["REDUCERS", "Reducer"]

Reducer = Callable[[str], str]

#: tool name -> reducer
REDUCERS: dict[str, Reducer] = {}
