# SPDX-License-Identifier: Apache-2.0
"""Patterns, lesson proposals and the cycle's journal note (ADR-0035, decisions 9 and 11).

Pure functions: no model, no clock, no I/O. **Code** finds a pattern in the ledger's closed
entries and code writes both texts, from identifiers, enums, counts and times only. The reader
only names a pattern its pack showed; its words stand in no request, only the digest of its report.

A pattern is one kind of kept exception of one profile, :data:`PATTERN_THRESHOLD` times or more.
It is **due** in the cycle whose new entries take it to the threshold: the entries learned before
the last cycle were fewer. So the next cycle does not show it again, and nothing is stored for it.
It can be due twice when the clock went back, or when a rollup took entries away and new ones came.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from homelabnext.context.levels import check_summary

from .digest import digest_of

__all__ = [
    "BUILT",
    "PATTERN_KINDS",
    "PATTERN_MAX",
    "PATTERN_THRESHOLD",
    "UNSHOWN_MAX",
    "due_patterns",
    "journal",
    "lessons",
]

#: entries of one kind and profile that make a pattern, when the caller names no other number
PATTERN_THRESHOLD = 3
#: the most patterns a cycle shows, and the most keys one of them names
PATTERN_MAX = 5
#: the most patterns past those that the journal note names; the rest it counts
UNSHOWN_MAX = 20
_BY_STATUS = {
    "failed": "repeated-failure",
    "timeout": "repeated-timeout",
    "cancelled": "repeated-cancel",
}
PATTERN_KINDS = (*_BY_STATUS.values(), "repeated-reopen")
#: action -> the params code builds for it (a handoff binds one as ``$built.<name>``)
BUILT = {"proposal.file": ("note", "body", "slug"), "finding.write": ("name", "content")}


def due_patterns(
    docs: Mapping[str, Mapping[str, Any]], *, last: str, threshold: int = PATTERN_THRESHOLD
) -> list[dict[str, Any]]:
    """The patterns that reached ``threshold`` since ``last`` (the last cycle's time, "" for the
    first) among the ledger's ``warm-`` keys of class ``keep`` and its ``exc-`` keys. ``docs`` are
    valid values by key. An exception line has no ``folded_at``: its ``closed_at`` stands in."""
    groups: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    for key, value in docs.items():
        if not (key.startswith("exc-") or (key.startswith("warm-") and value["class"] == "keep")):
            continue
        kind = _BY_STATUS.get(value["status"])
        if kind is None and value.get("reopened"):
            kind = "repeated-reopen"
        if kind is None:
            continue
        learned = value.get("folded_at") or value["closed_at"]
        found = groups.setdefault((kind, value["profile"] or "-"), [])
        found.append((value["closed_at"], key, learned))
    out = []
    for (kind, profile), found in sorted(groups.items()):
        before = sum(bool(last) and learned <= last for _, _, learned in found)
        if len(found) >= threshold > before:
            newest = sorted(found, reverse=True)[:PATTERN_MAX]
            keys = sorted(key for _, key, _ in newest)
            out.append({"kind": kind, "profile": profile, "count": len(found), "keys": keys})
    return out


def lessons(
    cited: Mapping[str, Any], report_digest: str, actor: str
) -> list[tuple[str, dict[str, Any]]]:
    """``(slug, params)`` of ``proposal.file`` for each pattern the reader named. The same
    pattern gives the same slug, so the records inbox refuses it a second time the same day."""
    out = []
    for p in cited["patterns"]:
        slug = f"{p['kind']}-{digest_of(p['keys']).split(':', 1)[1][:12]}"
        who = "work with no profile" if p["profile"] == "-" else p["profile"]
        inputs = [*p["keys"], *cited["report_digests"], report_digest]
        note = {
            "type": "proposal",
            "title": f"Lesson proposal: {p['kind']}, {who}, {p['count']} ledger entries"[:200],
            "risk": "low",
            "rollback": "Deny the proposal. Nothing changes until a person approves it.",
            "provenance": {"source": actor, "inputs": list(dict.fromkeys(inputs))},
        }
        body = [
            "Code found this pattern in the fleet ledger. A person decides whether it is a lesson.",
            "",
            f"- pattern: {p['kind']}",
            f"- profile: {p['profile']}",
            f"- entries: {p['count']}",
            f"- reader's report: {report_digest}",
            *(f"- ledger key: {k}" for k in p["keys"]),
            f"- report digests: {len(cited['report_digests'])}, in provenance.inputs",
        ]
        out.append((slug, {"note": note, "body": "\n".join(body) + "\n", "slug": slug}))
    return out


def journal(
    cited: Mapping[str, Any],
    report_digest: str,
    label: str,
    requests: Sequence[Mapping[str, Any]],
) -> dict[str, str]:
    """The ``finding.write`` params of the cycle's one note; ``requests`` are the cycle's others.
    The name comes from the report, so a replay names the same file, which the lane refuses.

    It names every pattern that was due and whether the reader asked for its proposal: a due one is
    shown once only, so a report that made the reader pass over it must not make it vanish."""
    at = cited["at"]
    due = [(p, p in cited["patterns"]) for p in cited["due"]]
    unshown = cited["unshown"]
    missed = sum(not named for _, named in due) + len(unshown)
    asked = [
        f"dispatch {r['params']['agent_key']}" if r["action"] == "agent.job.submit" else ""
        for r in requests
    ]
    proposals = sum(r["action"] == "proposal.file" for r in requests)
    if proposals:
        asked.append(f"lesson proposals: {proposals}")
    what = ", ".join(a for a in asked if a) or "nothing"
    passed = f" Patterns due and not proposed: {missed}." if missed else ""
    summary = f"Coordinator cycle {at} asked for {what}.{passed}"
    if check_summary(summary):  # a long or odd name: the counts alone always pass
        summary = f"Coordinator cycle {at} made {len(requests)} requests.{passed}"
    keys = sorted({*cited["ledger_keys"], *(k for p in cited["patterns"] for k in p["keys"])})
    lines = [
        "---",
        f"summary: {json.dumps(summary)}",
        "---",
        f"# Coordinator cycle {at}",
        "",
        f"TLP:{label.upper()}",
        f"Reader's report: {report_digest}",
        "",
        "## Ledger keys acted on",
        *([f"- {k}" for k in keys] or ["none"]),
        "",
        "## Patterns due",
        *(
            f"- {p['kind']}, {p['profile']}, {p['count']} entries: "
            + ("proposed" if named else "NOT proposed: " + " ".join(p["keys"]))
            for p, named in due
        ),
        *(
            f"- {p['kind']}, {p['profile']}, {p['count']} entries: NOT shown to the reader"
            for p in unshown[:UNSHOWN_MAX]
        ),
        *([f"- {len(unshown) - UNSHOWN_MAX} more"] if len(unshown) > UNSHOWN_MAX else []),
        *([] if due or unshown else ["none"]),
        "",
        "## Requests",
        *([f"- {r['action']} {r['request_id']}" for r in requests] or ["none"]),
    ]
    name = f"{at[:10]}-coordinator-{report_digest.split(':', 1)[1][:16]}.md"
    return {"name": name, "content": "\n".join(lines) + "\n"}
