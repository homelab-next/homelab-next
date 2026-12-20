# SPDX-License-Identifier: Apache-2.0
"""The revocation ledger (ADR-0043 decision 8): every old credential is revoked or reissued.

One record per old credential NAME (``schemas/registers/cutover_revocation.schema.json``); the
state (``held``, ``revoked`` or ``reissued``, ``verified``) is folded from ``transition`` events
like a ledger row's.  ``check_revocations`` fails on a name that looks like a value, a duplicate
name, a consumer that is no ledger row, an action that does not fit the state, and a ``verified``
record whose proof is not the issuer's own, not dated, about the new credential, or (for
``expire``) earlier than ``expires_on``.  ``--old-names`` diffs the names-only credential export
against the records.  A module swap's ``credentials_revoked`` may move a record to ``revoked`` and
never to ``verified``, so no check here accepts that as the proof.
"""

from __future__ import annotations

import datetime as dt
import pathlib
import re

from .model import Ledger, _date, load_records

STATES = ("held", "revoked", "reissued", "verified")
ALLOWED = {
    ("held", "revoked"),
    ("held", "reissued"),
    ("held", "verified"),  # an expire record needs no revoking
    ("revoked", "verified"),
    ("reissued", "verified"),
}
#: the state each action may rest in before it is verified
_ACTION_STATE = {"revoke": "revoked", "reissue": "reissued"}
#: proof that comes from the issuer itself (decision 8); a new side refusing the key is not
_ISSUER_SOURCES = ("issuer-listing", "issuer-api", "issuer-refusal")
#: an external issuer needs a dated capture of its own listing or API
_EXTERNAL_SOURCES = ("issuer-listing", "issuer-api")
_VALUE_SHAPES = (
    re.compile(r"^[A-Za-z0-9+/=]{32,}$"),
    re.compile(r"^[0-9a-fA-F]{32,}$"),
    re.compile(r"^(sk|pk|ghp|gho|ghs|xox[abp]|AKIA|AIza)[-_A-Za-z0-9]{16,}$"),
    re.compile(r"^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def load_revocations(root) -> Ledger:
    return load_records(root, "cutover_revocation.schema.json", "held", STATES, ALLOWED)


def looks_like_value(name: str) -> bool:
    """A name shaped like a key, token or password rather than a name."""
    bare = name.removeprefix("secret:")
    return any(p.match(bare) for p in _VALUE_SHAPES)


def read_names(path) -> set[str]:
    """A names-only export: one name per line, blank lines and ``#`` comments skipped."""
    names: set[str] = set()
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.add(line)
    return names


def _verified_problems(rec, today: dt.date) -> list[str]:
    who = f"{rec.uid} {rec.get('name')}"
    action, by = rec.get("action"), rec.get("verified_by") or {}
    if action == "expire":
        end = rec.get("expires_on")
        if end and _date(end) > today:
            return [f"{who}: verified before expires_on {end}"]
        return []
    out: list[str] = []
    source = by.get("source")
    if not by:
        return [f"{who}: verified without verified_by"]
    if source == "new-side-refusal" or source not in _ISSUER_SOURCES:
        out.append(f"{who}: {source!r} is not the issuer's own evidence")
    if by.get("subject") != "old":
        out.append(f"{who}: verified on the {by.get('subject')} credential, not the old one")
    if rec.get("issuer") != "lab" and (
        source not in _EXTERNAL_SOURCES or not by.get("captured_on")
    ):
        out.append(f"{who}: an external issuer needs a dated capture of its listing or API")
    return out


def check_revocations(
    revs: Ledger,
    ledger: Ledger | None = None,
    today: dt.date | None = None,
    old_names: set[str] | None = None,
) -> list[str]:
    """Every problem with the revocation ledger (an empty list is a clean one)."""
    today = today or dt.date.today()
    out = list(revs.problems)
    claimed: dict[str, str] = {}
    for rec in revs.rows.values():
        out += rec.problems
        name = str(rec.get("name"))
        if looks_like_value(name):
            out.append(f"{rec.uid}: name looks like a credential value, not a name")
        if name in claimed and claimed[name] != rec.uid:
            out.append(f"credential {name!r} has two records: {claimed[name]}, {rec.uid}")
        claimed[name] = rec.uid
        if ledger is not None:
            for u in rec.get("consumers", []) or []:
                if u not in ledger.rows:
                    out.append(f"{rec.uid} {name}: consumer {u} is not a ledger row")
        action = rec.get("action")
        if rec.state in ("revoked", "reissued") and _ACTION_STATE.get(action) != rec.state:
            out.append(f"{rec.uid} {name}: state {rec.state} does not fit action {action}")
        if rec.state == "verified":
            out += _verified_problems(rec, today)
    if old_names is not None:
        out += [
            f"credential {n!r} has no revocation record" for n in sorted(old_names - set(claimed))
        ]
    return sorted(dict.fromkeys(out))
