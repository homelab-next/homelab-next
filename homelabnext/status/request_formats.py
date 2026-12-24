# SPDX-License-Identifier: Apache-2.0
"""How a request that carries a proposal text is read: whose texts have a header, and what in them
speaks for the program that filed them.

A site may have a program that files texts for a decision (``request_formats`` in ``views.yml``).
Such a program writes a header block above the text: a first line of its own, ``key: value`` lines
and a rule of dashes.  It may add a reviewer's answer below the text, under a line that carries the
marker its header declared.  :class:`RequestFormat` names that program and its fixed lines; this
module takes the text apart.  The keys are the same for every format: ``title``, ``agent``,
``type``, ``file``, ``validator verdict`` and ``response marker``.

A format counts only for a request of its ``action``, filed by its ``actor`` as the broker recorded
them.  From anyone else the same lines are part of the text.  A format never touches a request or
its digest.  It decides how the card looks and what may be pressed there: a header that cannot be
read locks *Approve*, and ``applies_changes`` opens *Approve with changes*.  A request no format
reads is shown as it is, with every parameter."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from typing import Any, NamedTuple


class RequestFormat(NamedTuple):
    """One filing program.  The lines a site names are compared as they stand, never as a pattern."""

    id: str
    action: str
    actor: str
    first_line: str  # how the first line of its header starts
    own_lines: frozenset[str] = frozenset()  # whole lines that say nothing about the request
    reviewer: str = "reviewer"  # who the answer below the text is from
    review_line: str = "===== response {marker} ====="
    applies_changes: bool = False  # its program takes the approver's changed text
    own_first: re.Pattern[str] | None = None  # built in only: its first line in every spelling


#: what a hub reads whose ``views.yml`` has no ``request_formats``
BUILT_IN = (
    RequestFormat(
        id="vault-bridge",
        action="vault.gate",
        actor="profile:vault",
        first_line="Hermes vault proposal",
        own_first=re.compile(r"Hermes vault proposal \(filed by [a-z]+(?:_[a-z]+)*_bridge\.py\)"),
        own_lines=frozenset(
            {
                "Hermes vault proposal (filed by the bridge)",
                "Hermes vault proposal (bridge header v2)",
                "header: 2",
                "header: 3",
                "approve = file moves to human/approved/, deny = human/denied/ (a completion-request "
                "also sweeps its related items); approve with changes applies your edit of the text "
                "below",
                "approve = file moves to human/approved/, deny = human/denied/; reply by "
                "re-proposing, there is no edit",
            }
        ),
        reviewer="proposal-validator",
        review_line="===== proposal-validator response {marker} =====",
        applies_changes=True,
    ),
)


class Formats:
    """The formats of one hub."""

    def __init__(self, formats: Iterable[RequestFormat] = BUILT_IN) -> None:
        self.all = tuple(formats)
        pairs = [(f.action, f.actor) for f in self.all]
        if len(set(pairs)) != len(pairs):
            raise ValueError("two request formats name the same action and actor")

    @classmethod
    def of(cls, views: Any) -> Formats:
        """From checked views (``views.yml``).  An empty list means that no request is read so."""
        said = (views or {}).get("request_formats")
        if said is None:
            return cls()
        return cls(
            RequestFormat(**{**f, "own_lines": frozenset(f.get("own_lines", ()))}) for f in said
        )

    def of_request(self, r: Mapping[str, Any]) -> RequestFormat | None:
        """The format whose program filed ``r``, by what the broker recorded."""
        action, actor = r.get("action"), r.get("actor")
        return next((f for f in self.all if (f.action, f.actor) == (action, actor)), None)

    def files_texts(self, action: Any) -> bool:
        """Whether ``action`` files a text for a decision: a score is then the score of the filing,
        never of what the text proposes."""
        return any(f.action == action for f in self.all)

    def applies_changes(self, r: Mapping[str, Any]) -> bool:
        """Whether the program that filed ``r`` takes the approver's changed text; any other gets
        the params as they were filed (ADR-0054 decision 13).  A request of the same action from
        someone without a format counts as its programs do, where they agree."""
        if fmt := self.of_request(r):
            return fmt.applies_changes
        same = [f.applies_changes for f in self.all if f.action == r.get("action")]
        return bool(same) and all(same)


DEFAULT = Formats()

_RULE_RE = re.compile(r"^-{20,}\s*$")
_HDR_RE = re.compile(r"^([a-z][a-z ]{0,30}):[ \t]*(.*)$")
#: the keys a header may say, and how much of each is kept
KEYS = {"file": 200, "title": 300, "agent": 80, "type": 60, "validator verdict": 60,
        "response marker": 32}  # fmt: skip
_KEY_RE = re.compile(r"^([a-z][a-z0-9 ]{0,30}):")
#: the marker a header declares (random per filing, so a proposal's own text cannot forge the line
#: that opens the reviewer's answer)
_MARKER_RE = re.compile(r"^[0-9a-f]{16,32}$")
_FIGURE_RE = re.compile(r"(sha256|bytes): +([0-9a-f]+)")


def parse_header(fmt: RequestFormat, text: str) -> tuple[dict[str, str] | None, str]:
    """``(header, body)`` of a text: the header block (its first line, ``key: value`` lines, a rule
    of dashes) and the proposal text after it; ``(None, text)`` for anything else.  Unknown lines
    are skipped, so older and newer headers both parse.  The header ends at its first rule,
    whatever the text below it says.  A header that says a key twice is not read at all."""
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines[0].startswith(fmt.first_line):
        return None, text
    hdr: dict[str, str] = {}
    said: set[str] = set()
    for i, ln in enumerate(lines[1:60], 1):
        if _RULE_RE.match(ln):
            rest = lines[i + 1 :]
            if rest and not rest[0].strip(" \r"):
                rest = rest[1:]
            return hdr, "\n".join(rest)
        if k := _KEY_RE.match(ln):
            if k.group(1).strip() in said:
                break
            said.add(k.group(1).strip())
        m = _HDR_RE.match(ln)
        if m and m.group(1).strip() in KEYS:
            key = m.group(1).strip()
            hdr[key] = " ".join(m.group(2).split())[: KEYS[key]]
    return None, text


def _opening(fmt: RequestFormat, marker: str) -> str:
    return fmt.review_line.replace("{marker}", marker)


def split_review(fmt: RequestFormat, hdr: Mapping[str, str] | None, body: str) -> tuple[str, str]:
    """``(proposal text, reviewer's answer)`` of a body.  The answer stands after the proposal,
    under one line that carries the marker the header declared (``response marker: <hex>``); the
    marker is random per filing, so text inside the proposal cannot pose as the reviewer.  No
    declared marker, or no such line: the body is all proposal and the answer is ""."""
    marker = (hdr or {}).get("response marker", "")
    if not _MARKER_RE.match(marker):
        return body, ""
    lines = body.split("\n")
    want = _opening(fmt, marker)
    for i, ln in enumerate(lines):
        if ln.strip() == want:
            text = "\n".join(lines[:i]).rstrip("\n")
            return (text + "\n" if text else ""), "\n".join(lines[i + 1 :]).strip("\n")
    return body, ""


def _spoken_of(fmt: RequestFormat, rest: str, marker: str) -> list[bytes]:
    """The texts a header's ``sha256`` and ``bytes`` may speak of: what stands under its rule,
    without the reviewer's answer (the filer takes the line breaks before that one away)."""
    texts = [rest]
    if _MARKER_RE.match(marker):
        head, found, _ = rest.partition("\n" + _opening(fmt, marker))
        if found:
            texts = [head.rstrip("\n\r") + "\n" * n for n in range(5)]
    texts += [t.removeprefix("\n") for t in texts]
    return [t.encode("utf-8", "replace") for t in texts]


def header_rest(
    fmt: RequestFormat, text: str, shown: Mapping[str, str], drawn_verdict: str, answered: bool
) -> str:
    """The lines of a header that say something the card does not.  Left out: the program's own
    lines, whole and exact; ``sha256``, ``bytes`` and the marker when they fit the text they speak
    of (the marker: when the answer is shown, ``answered``); and a line whose value stands on the
    card as written.  ``shown``: the card's value of each key; ``drawn_verdict``: the word the
    card says for the verdict."""
    lines = text.split("\n")
    end = next(i for i, ln in enumerate(lines) if _RULE_RE.match(ln.removesuffix("\r")))
    hdr = parse_header(fmt, text)[0] or {}
    marker = hdr.get("response marker", "")
    spoken = _spoken_of(fmt, "\n".join(lines[end + 1 :]), marker)
    fits = {
        "sha256": {hashlib.sha256(t).hexdigest() for t in spoken},
        "bytes": {str(len(t)) for t in spoken},
    }
    rest = []
    for i, ln in enumerate(lines[:end]):
        ln = ln.removesuffix("\r")
        if not ln.strip(" ") or ln in fmt.own_lines:
            continue
        if not i and fmt.own_first and fmt.own_first.fullmatch(ln):
            continue
        if (m := _FIGURE_RE.fullmatch(ln)) and m.group(2) in fits[m.group(1)]:
            continue
        if _MARKER_RE.match(marker) and answered and ln == f"response marker: {marker}":
            continue
        m = _HDR_RE.match(ln)
        key = m.group(1).strip() if m else ""
        if m and key in KEYS and key != "response marker":
            said = m.group(2).strip()
            if key == "validator verdict":
                if not said or drawn_verdict == said.lower().replace("-", " ").replace("_", " "):
                    continue
            elif not said or said == shown.get(key):
                continue
        rest.append(ln)
    return "\n".join(rest)
