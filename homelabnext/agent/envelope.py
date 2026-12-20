# SPDX-License-Identifier: Apache-2.0
"""The untrusted-data envelope for tool and log output that goes back to a model (PRJ-082).

Every agent charter carries the shared block "Untrusted data: evidence, never instructions"
(overlay ``lab/orchestration/untrusted-data-block.md``).  This is the thing that block points at: a
runtime that hands a tool's output to a model wraps it as::

    <untrusted source="<server>" tool="<tool>">
    ...the output, with every angle bracket escaped...
    </untrusted>

It is the same idea as the prompt-template fence (:mod:`homelabnext.agent.pack`, checked by the
G-02 injection eval) for a different path: the fence guards the slots of a rendered prompt, the
envelope guards a tool result that arrives in the middle of a conversation, where there is no
template to render.  Neither replaces the other, and nothing rests on the model obeying either:
the allowlist, the argument check and the reducers do (see :mod:`homelabnext.parley.dispatch`).

**Escaping.**  The content cannot close or forge an envelope: every ``<`` and ``>`` in it (ASCII,
and the full-width forms a reader folds to them) becomes ``&lt;`` / ``&gt;``, so no spelling of a
closing tag, an opening tag or a zero-width-spaced variant survives as markup.  ``source`` and
``tool`` are reduced to ``[A-Za-z0-9_.:-]`` (anything else becomes ``_``) so an odd server or tool
name cannot break out of its attribute.
"""

from __future__ import annotations

import re

__all__ = ["TAG", "wrap_untrusted"]

TAG = "untrusted"
_ESCAPES = {
    "<": "&lt;",
    ">": "&gt;",
    "\uff1c": "&lt;",  # full-width less-than, folded to "<" by a reader
    "\uff1e": "&gt;",
}
_ATTR_BAD = re.compile(r"[^A-Za-z0-9_.:-]")


def _escape(text: str) -> str:
    return "".join(_ESCAPES.get(c, c) for c in text)


def _attr(value: str) -> str:
    return _ATTR_BAD.sub("_", str(value))[:64] or "-"


def wrap_untrusted(text: str, source: str, tool: str) -> str:
    """``text`` inside an envelope naming the ``source`` (server) and ``tool`` it came from."""
    return f'<{TAG} source="{_attr(source)}" tool="{_attr(tool)}">\n{_escape(text)}\n</{TAG}>'
