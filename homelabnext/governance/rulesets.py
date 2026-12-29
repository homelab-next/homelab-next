# SPDX-License-Identifier: Apache-2.0
"""Compare the live repository rulesets with ``.github/rulesets/*.json`` (read-only).

The files are in the GitHub REST API's own ruleset format, cut to the fields that define a
ruleset (``FIELDS``).  ``compare`` returns one line per difference; any bypass actor on a live
ruleset is a difference whatever git says (ADR-0046 decision 2: no bypass).  ``MeasureError`` means
the live state could not be read: the caller exits 2, never green.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

FIELDS = ("name", "target", "enforcement", "conditions", "rules", "bypass_actors")
# files in .github/rulesets/ that are not repository rulesets of this repository
NOT_REPOSITORY = ("org-",)


class MeasureError(Exception):
    """The live rulesets could not be read."""


def normalise(ruleset: dict[str, Any]) -> dict[str, Any]:
    """The defining fields only, with the order-free lists sorted."""
    out = {k: ruleset.get(k) for k in FIELDS}
    out["bypass_actors"] = sorted(out["bypass_actors"] or [], key=_key)
    out["rules"] = sorted(out["rules"] or [], key=lambda r: r.get("type", ""))
    return out


def _key(value: Any) -> str:
    return json.dumps(value, sort_keys=True)


def _checks(rule: dict[str, Any]) -> set[tuple[str, Any]]:
    params = rule.get("parameters") or {}
    return {
        (c["context"], c.get("integration_id")) for c in params.get("required_status_checks", [])
    }


def _check_name(check: tuple[str, Any]) -> str:
    return check[0] if check[1] is None else f"{check[0]} (integration {check[1]})"


def _actor(actor: dict[str, Any]) -> str:
    return f"{actor.get('actor_type')} {actor.get('actor_id')} ({actor.get('bypass_mode')})"


def compare(desired: dict[str, Any], live: dict[str, Any]) -> list[str]:
    """One line per difference between the git ruleset and the live one."""
    want, have = normalise(desired), normalise(live)
    name = want["name"]
    lines: list[str] = []
    for field in ("name", "target", "enforcement"):
        if want[field] != have[field]:
            lines.append(f"{name}: {field} changed: git {want[field]!r}, live {have[field]!r}")
    if want["conditions"] != have["conditions"]:
        lines.append(
            f"{name}: conditions changed: git {_key(want['conditions'])}, live {_key(have['conditions'])}"
        )
    want_rules = {r["type"]: r for r in want["rules"]}
    have_rules = {r["type"]: r for r in have["rules"]}
    for rtype in sorted(have_rules.keys() - want_rules.keys()):
        lines.append(f"{name}: rule added live, not in git: {rtype}")
    for rtype in sorted(want_rules.keys() - have_rules.keys()):
        lines.append(f"{name}: rule removed live, in git: {rtype}")
    for rtype in sorted(want_rules.keys() & have_rules.keys()):
        w, h = want_rules[rtype], have_rules[rtype]
        if rtype == "required_status_checks":
            wc, hc = _checks(w), _checks(h)
            for c in sorted(wc - hc):
                lines.append(f"{name}: required check missing live: {_check_name(c)}")
            for c in sorted(hc - wc):
                lines.append(f"{name}: required check extra live: {_check_name(c)}")
            wp = {
                k: v
                for k, v in (w.get("parameters") or {}).items()
                if k != "required_status_checks"
            }
            hp = {
                k: v
                for k, v in (h.get("parameters") or {}).items()
                if k != "required_status_checks"
            }
            w, h = {"parameters": wp}, {"parameters": hp}
        if _key(w.get("parameters")) != _key(h.get("parameters")):
            lines.append(
                f"{name}: rule {rtype} parameters changed: "
                f"git {_key(w.get('parameters'))}, live {_key(h.get('parameters'))}"
            )
    for actor in have["bypass_actors"]:
        lines.append(f"{name}: bypass actor present live: {_actor(actor)}")
    for actor in want["bypass_actors"]:
        lines.append(f"{name}: git itself names a bypass actor: {_actor(actor)}")
    return lines


def load_git(directory: Path) -> dict[str, dict[str, Any]]:
    """The desired rulesets of this repository, by name."""
    found: dict[str, dict[str, Any]] = {}
    files = sorted(p for p in directory.glob("*.json") if not p.name.startswith(NOT_REPOSITORY))
    if not files:
        raise MeasureError(f"no ruleset files in {directory}")
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise MeasureError(f"cannot read {path}: {exc}") from exc
        found[data["name"]] = data
    return found


def gh_fetch(repo: str) -> list[dict[str, Any]]:
    """Every live repository ruleset in full, through the gh CLI (GET only)."""

    def get(path: str) -> Any:
        try:
            proc = subprocess.run(
                ["gh", "api", path], capture_output=True, text=True, timeout=60, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise MeasureError(f"gh api {path}: {exc}") from exc
        if proc.returncode != 0:
            raise MeasureError(f"gh api {path}: {proc.stderr.strip() or proc.returncode}")
        try:
            return json.loads(proc.stdout)
        except ValueError as exc:
            raise MeasureError(f"gh api {path}: not JSON: {exc}") from exc

    listing = get(f"repos/{repo}/rulesets")
    if not isinstance(listing, list):
        raise MeasureError(f"gh api repos/{repo}/rulesets: unexpected answer")
    out = []
    for item in listing:
        if item.get("source_type", "Repository") != "Repository":
            continue  # an inherited organisation ruleset: not this file set's business
        out.append(get(f"repos/{repo}/rulesets/{item['id']}"))
    return out


def check(
    repo: str, directory: Path, fetch: Callable[[str], list[dict[str, Any]]] = gh_fetch
) -> list[str]:
    desired = load_git(directory)
    live = {r["name"]: r for r in fetch(repo)}
    # GitHub leaves the key out for a caller who may not see it: not the same as "no bypass actor"
    hidden = sorted(name for name, r in live.items() if r.get("bypass_actors") is None)
    if hidden:
        raise MeasureError(
            f"{repo}: {', '.join(hidden)}: this login may not see who may bypass it (no bypass_actors in the answer)"
        )
    lines: list[str] = []
    for name in sorted(desired.keys() - live.keys()):
        lines.append(f"{name}: ruleset in git, not live")
    for name in sorted(live.keys() - desired.keys()):
        lines.append(f"{name}: ruleset live, not in git")
        lines.extend(
            f"{name}: bypass actor present live: {_actor(a)}" for a in live[name]["bypass_actors"]
        )
    for name in sorted(desired.keys() & live.keys()):
        lines.extend(compare(desired[name], live[name]))
    return lines
