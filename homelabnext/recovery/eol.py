# SPDX-License-Identifier: Apache-2.0
"""Which pinned data engines are past, or near, their end of support (ADR-0042 decision 10).

``pins`` reads the image references of the roles' defaults and vars; ``judge`` holds them
against the end-of-life table (``schemas/platform/end_of_life.schema.json``).  A state is:

* **fail**: the support ended, or a pinned image is neither a row's version line nor named
  under ``not_engines``;
* **unknown**: no date, or a date nobody looked up (never a pass);
* **warn**: the support ends within :data:`WARN_DAYS`;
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
        for key in ("end_of_support", "looked_up"):
            if row[key] is not None:
                datetime.date.fromisoformat(row[key])
    return doc


def _in_line(tag: str, line: str) -> bool:
    version = tag[1:] if re.match(r"v\d", tag) else tag
    return version == line or version.startswith((line + ".", line + "-"))


def _state(row: Mapping[str, Any], today: datetime.date) -> tuple[str, str]:
    end = row["end_of_support"]
    if end is None:
        return "unknown", f"not looked up (see {row['source']})"
    left = (datetime.date.fromisoformat(end) - today).days
    if left < 0:
        return "fail", f"support ended {end}"
    soon = f"; ends in {left} d" if left <= WARN_DAYS else ""
    if row["looked_up"] is None:
        return "unknown", f"not looked up: {end} was never read at {row['source']}{soon}"
    if soon:
        return "warn", f"support ends {end}, in {left} d"
    return "ok", f"supported until {end}"


def judge(
    table: Mapping[str, Any], pinned: Mapping[str, set[str]], today: datetime.date
) -> list[tuple[str, str, str]]:
    """``[(item, state, why)]``: one per pinned engine line and per image nobody classified."""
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
                used[row["product"], row["line"]] = _state(row, today)
    out += [(f"{p} {line}", state, why) for (p, line), (state, why) in sorted(used.items())]
    return out
