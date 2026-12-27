# SPDX-License-Identifier: Apache-2.0
"""Which pinned data engines are past, or near, their end of support (ADR-0042 decision 10).

``pins`` reads the image references of the roles' defaults and vars; ``judge`` holds them
against the end-of-life table (``schemas/platform/end_of_life.schema.json``).  A state is:

* **fail**: the support ended, a pinned image is neither a row's version line nor named under
  ``not_engines``, or a row's ``accepted`` cites no decision;
* **unknown**: nobody looked, or a ``none-published`` answer is older than :data:`LOOK_AGAIN_DAYS`
  (never a pass);
* **warn**: the support ends within :data:`WARN_DAYS`, a ``rolling`` line ended no more than
  :data:`ROLLING_DAYS` ago, or an ended line is ``accepted`` until a later day;
* **ok** otherwise.

The date is the caller's: nothing here reads a clock.
"""

from __future__ import annotations

import datetime
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from .. import paths

WARN_DAYS = 90
ROLLING_DAYS = 180
LOOK_AGAIN_DAYS = 180
NONE_PUBLISHED = "none-published"
_ROLE_DIRS = ("modules/*/roles/*", "ansible/roles/*")
#: a reference pinned by digest, anywhere on a line
_PINNED = re.compile(
    r"(?<![\w./-])((?:[a-z0-9][a-z0-9.-]*(?::\d+)?/)*[a-z0-9][a-z0-9._-]*)"
    r":([A-Za-z0-9_][A-Za-z0-9._-]*)@sha256:[0-9a-f]{64}"
)
#: an ``*image*`` variable that holds a tag and no digest
_TAGGED = re.compile(
    r"^\s*\w*image\w*:\s*[\"']?((?:[a-z0-9.-]+/)+[a-z0-9._-]+):([A-Za-z0-9._-]+)[\"']?\s*(?:#.*)?$"
)


def pins(root: Path) -> dict[str, set[str]]:
    """``{image repository: tags}`` of every reference in the roles under ``root``."""
    out: dict[str, set[str]] = {}
    for roles in _ROLE_DIRS:
        for sub in ("defaults", "vars"):
            for path in sorted(root.glob(f"{roles}/{sub}/**/*.yml")):
                for line in path.read_text(encoding="utf-8").splitlines():
                    if line.lstrip().startswith("#"):
                        continue
                    found = [*_PINNED.finditer(line)]
                    tagged = _TAGGED.match(line)
                    for m in [*found, *([tagged] if tagged else [])]:
                        out.setdefault(m.group(1), set()).add(m.group(2))
    return out


def load(path: Path) -> dict[str, Any]:
    """The table, refused (``ValueError``) when it does not fit the schema or repeats a row."""
    import json

    import jsonschema

    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    schema = json.loads(
        paths.schema_file("platform", "end_of_life.schema.json").read_text(encoding="utf-8")
    )
    errors = sorted(jsonschema.Draft202012Validator(schema).iter_errors(doc), key=str)
    if errors:
        where = "/".join(map(str, errors[0].path)) or "<root>"
        raise ValueError(f"{path}: {where}: {errors[0].message}")
    seen: set[tuple[str, str]] = set()
    for row in doc["engines"]:
        for image in row["images"]:
            if (image, row["line"]) in seen or image in doc["not_engines"]:
                raise ValueError(f"{path}: {image} {row['line']} is listed twice")
            seen.add((image, row["line"]))
        until = row.get("accepted", {}).get("until")
        for day in (row["end_of_support"], row["looked_up"], until):
            if day not in (None, NONE_PUBLISHED):
                datetime.date.fromisoformat(day)
    return doc


def _in_line(tag: str, line: str) -> bool:
    version = tag[1:] if re.match(r"v\d", tag) else tag
    return version == line or version.startswith((line + ".", line + "-"))


def _state(row: Mapping[str, Any], today: datetime.date) -> tuple[str, str]:
    end, read = row["end_of_support"], row["looked_up"]
    if end is None or (end == NONE_PUBLISHED and read is None):
        return "unknown", f"not looked up (see {row['source']})"
    if end == NONE_PUBLISHED:
        age = (today - datetime.date.fromisoformat(read)).days
        if age > LOOK_AGAIN_DAYS:
            return "unknown", f"look again: no end date was published on {read} ({row['source']})"
        return "ok", f"no end date published (read {read})"
    left = (datetime.date.fromisoformat(end) - today).days
    rolling = row.get("rolling", False)
    if left < (-ROLLING_DAYS if rolling else 0):
        return "fail", f"support ended {end}"
    soon = f"; ends in {left} d" if 0 <= left <= WARN_DAYS else ""
    if read is None:
        return "unknown", f"not looked up: {end} was never read at {row['source']}{soon}"
    if left < 0:
        return (
            "warn",
            f"a newer line replaced it: support ended {end}; fails {-ROLLING_DAYS - left} d from now",
        )
    if soon:
        return "warn", f"support ends {end}, in {left} d"
    return "ok", f"supported until {end}"


def _undecided(row: Mapping[str, Any], root: Path) -> str | None:
    """Why the row's ``accepted`` cites no decision, or None."""
    cited = row["accepted"]["decided_in"]
    path = (root / cited).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        return f"accepted: {cited} is no file of the tree"
    if row["product"].lower() not in path.read_text(encoding="utf-8", errors="replace").lower():
        return f"accepted: {cited} does not name {row['product']}"
    return None


def _judged(row: Mapping[str, Any], today: datetime.date, root: Path) -> tuple[str, str]:
    state, why = _state(row, today)
    accepted = row.get("accepted")
    if not accepted:
        return state, why
    refused = _undecided(row, root)
    if refused:
        return "fail", f"{refused}; {why}"
    if state != "fail":
        return state, why
    if today > datetime.date.fromisoformat(accepted["until"]):
        return "fail", f"{why}; the acceptance ran out {accepted['until']}"
    return "warn", (
        f"{why}; accepted until {accepted['until']}: {accepted['reason']} "
        f"({accepted['decided_in']})"
    )


def judge(
    table: Mapping[str, Any],
    pinned: Mapping[str, set[str]],
    today: datetime.date,
    root: Path,
) -> list[tuple[str, str, str]]:
    """``[(item, state, why)]``: one per pinned engine line and per image nobody classified.

    ``root`` is the tree an ``accepted`` row's decision file is read from."""
    used: dict[tuple[str, str], tuple[str, str]] = {}
    out: list[tuple[str, str, str]] = []
    for image, tags in sorted(pinned.items()):
        if image in table["not_engines"]:
            continue
        for tag in sorted(tags):
            rows = [
                r for r in table["engines"] if image in r["images"] and _in_line(tag, r["line"])
            ]
            if not rows:
                out.append((f"{image}:{tag}", "fail", "pinned, and no row or not_engines names it"))
            for row in rows:
                used[row["product"], row["line"]] = _judged(row, today, root)
    out += [(f"{p} {line}", state, why) for (p, line), (state, why) in sorted(used.items())]
    return out
