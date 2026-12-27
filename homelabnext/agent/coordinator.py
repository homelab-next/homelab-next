# SPDX-License-Identifier: Apache-2.0
"""What holds the coordinator's two profiles apart (ADR-0035, decision 1).

The **reader** holds the fleet ledger and opens other profiles' reports, whose text an outsider
may have steered; it holds no acting grant. The **actor** acts and never reads that text: it gets
the output of the G-04 handoff (:mod:`~homelabnext.agent.handoff`) and nothing else. The handoff
applies these checks when the reader holds the ledger's scope or its pack carries a ``ledger``
block, so they hang on what the profile holds and was given, not on its name or on a caller
remembering to ask.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .digest import digest_of
from .pack import LEDGER_SCOPE, LEDGER_SECTION, pack_profile

__all__ = [
    "KEY_PREFIXES",
    "citation_problems",
    "named_patterns",
    "owns_ledger",
    "split_problems",
]

#: how a ledger key begins (:func:`~homelabnext.agent.ledger_values.tier_of`)
KEY_PREFIXES = ("task-", "run-", "runx-", "warm-", "exc-", "rollup-")
#: all the actor may be granted: the way to the broker
_ACTOR_CAPABILITIES = frozenset({"cap:broker"})
_ACTOR_MCP = frozenset({"hnx-broker"})


def owns_ledger(profile: Any) -> bool:
    """Whether ``profile`` holds the fleet ledger, which makes it the coordinator's reader."""
    return isinstance(profile, Mapping) and LEDGER_SCOPE in (profile.get("memory_scopes") or ())


def split_problems(
    actor: Mapping[str, Any],
    broker_manifest: Mapping[str, Any],
    reader_id: str,
    actions: Iterable[str],
) -> list[str]:
    """Why ``actor`` could read what the reader reads or do more than the handoff's ``actions``,
    or why the reader could act.  A report is
    read through a grant (a context or lake read), a memory scope or linked knowledge, so the
    actor holds none; a context manifest's input sections are refused to an actor already
    (:func:`~homelabnext.agent.access.session_problems`)."""
    who = str(actor.get("id", "actor"))
    grants = actor.get("grants") if isinstance(actor.get("grants"), Mapping) else actor
    parts = actor.get("parts") if isinstance(actor.get("parts"), Mapping) else {}
    caps = set(grants.get("capabilities") or ()) | set(parts.get("capabilities") or ())
    out = []
    for what, extra in (
        ("memory scope", set(actor.get("memory_scopes") or ())),
        ("capability", caps - _ACTOR_CAPABILITIES),
        ("MCP server", set(grants.get("mcp") or ()) - _ACTOR_MCP),
        ("include rule", {"include"} if actor.get("include") else set()),
    ):
        out += [
            f"actor {who} holds the {what} {x!r}: the coordinator's actor reads nothing but the "
            "handoff's output (ADR-0035 decision 1)"
            for x in sorted(map(str, extra))
        ]
    granted = {
        str(a)
        for g in broker_manifest.get("grants") or ()
        if g.get("profile") == actor.get("id")
        for a in g.get("actions") or ()
    }
    out += [
        f"actor {who} is granted {a}, which the handoff does not declare"
        for a in sorted(granted - set(actions))
    ]
    out += [
        f"reader {reader_id} holds a broker grant: the coordinator's reader acts on nothing"
        for g in broker_manifest.get("grants") or ()
        if g.get("profile") == reader_id
    ]
    return out


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [s for k, v in value.items() for s in (str(k), *_strings(v))]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def citation_problems(
    output: Any, pack: Mapping[str, Any], pack_hash: str, reader: str
) -> list[str]:
    """Why ``output`` cites what ``reader``'s pack of this cycle did not render.  A string that
    begins like a ledger key or a report digest is a citation, wherever it stands: a key must be
    one of the pack's ``ledger`` block, a digest one of that block or of an input item.  A key
    evicted since an earlier cycle is in no such list.  The values are never quoted."""
    block = pack.get("ledger")
    if not isinstance(block, Mapping) or digest_of(dict(pack)) != pack_hash:
        return ["the pack is not one with a ledger block that hashes to pack_hash"]
    if (pack_profile(pack) or ("",))[0] != reader:
        return ["the pack was not assembled for the reader"]
    keys = set(block.get("keys") or ())
    digests = set(block.get("digests") or ()) | {
        i.get("digest")
        for i in (pack.get("provenance") or {}).get("inputs") or ()
        if i.get("section") != LEDGER_SECTION
    }
    out = []
    for text in _strings(output):
        if text.startswith("sha256:") and text not in digests:
            out.append("output cites a report digest that the pack did not render")
        elif text.startswith(KEY_PREFIXES) and text not in keys:
            out.append("output cites a ledger key that the pack did not render")
    named = output.get("patterns") if isinstance(output, Mapping) else None
    if len(named_patterns(output, block)) < len({_pattern_id(p) for p in named or ()}):
        out.append("output names a pattern that the code did not find")
    return sorted(set(out))


def _pattern_id(pattern: Mapping[str, Any]) -> tuple[str, ...]:
    keys = pattern.get("keys", pattern.get("ledger_keys"))
    return (str(pattern.get("kind")), *sorted(set(keys or ())))


def named_patterns(output: Any, block: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The pack's patterns that ``output`` names, by kind and exactly its keys, each once, as
    **the pack** holds them."""
    named = output.get("patterns") if isinstance(output, Mapping) else None
    wanted = {_pattern_id(p) for p in named or ()}
    return [dict(p) for p in block.get("patterns") or () if _pattern_id(p) in wanted]
