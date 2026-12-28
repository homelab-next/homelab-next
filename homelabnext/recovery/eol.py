# SPDX-License-Identifier: Apache-2.0
"""Which pinned data engines are past, or near, their end of support (ADR-0042 decision 10).

``pins`` reads the image references of the roles' defaults and vars, the compose files and the
Dockerfiles (the files and the reference form of ``tools/image_pin_liveness.py``), also ones split
over ``_repository``, ``_tag`` and ``_digests`` variables.  It also reads the releases a role
downloads (``_release_repository`` and ``_version``); software installed any other way is not read.
``judge`` holds the images, and the releases a row names,
against the end-of-life table (``schemas/platform/end_of_life.schema.json``).  A state is:

* **fail**: the support ended, a pinned image is neither a row's version line nor named under
  ``not_engines``, or a row's ``accepted`` cites no decision;
* **unknown**: an image that cannot be put together, nobody looked, or a ``none-published`` answer is older than :data:`LOOK_AGAIN_DAYS`
  (never a pass);
* **warn**: the support ends within :data:`WARN_DAYS`, a ``rolling`` line ended no more than
  :data:`ROLLING_DAYS` ago, or an ended line is ``accepted`` until a later day;
* **ok** otherwise.

A host has no tree: :func:`host_files` reads the pins at deploy time (``hnx invariants units``)
into the files installed beside the check, and :func:`load_site_data` reads them there.

The date is the caller's: nothing here reads a clock.
"""

from __future__ import annotations

import datetime
import importlib.util
import json
import re
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from .. import paths
from .._yaml import BudgetedLoader, load_unique

WARN_DAYS = 90
ROLLING_DAYS = 180
LOOK_AGAIN_DAYS = 180
NONE_PUBLISHED = "none-published"
_ROLE_DIRS = ("modules/*/roles/*", "ansible/roles/*")
#: an ``*image*`` variable that holds a tag and no digest
_TAGGED = re.compile(
    r"^\s*\w*image\w*:\s*[\"']?((?:[a-z0-9.-]+/)+[a-z0-9._-]+):([A-Za-z0-9._-]+)[\"']?\s*(?:#.*)?$"
)
#: a compose ``image:`` with a tag and no digest
_COMPOSE_TAGGED = re.compile(
    r"^\s*image:\s*[\"']?([^\s\"'@$]+):([A-Za-z0-9._-]+)[\"']?\s*(?:#.*)?$"
)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_IMAGE_KEY = re.compile(r"(^|_)images?$")
_REPOSITORY_KEY = re.compile(r"^(\w+?)_(?:repository|repo)$")
_RELEASE_KEY = re.compile(r"^(\w+?)_release_repository$")
_DOWNLOADS = re.compile(r"https://(.+?)/releases/download/?")
_JINJA = re.compile(r"\{\{(.*?)\}\}", re.S)
_NAME = re.compile(r"\b[a-z_][a-z0-9_]*\b")


@dataclass
class Pins:
    """``images``: ``{repository: tags}``.  ``unread``: ``(where, why)`` of every image that is
    there and could not be put together.  ``releases``: ``{repository address: versions}`` of the
    release archives a role downloads."""

    images: dict[str, set[str]] = field(default_factory=dict)
    releases: dict[str, set[str]] = field(default_factory=dict)
    unread: list[tuple[str, str]] = field(default_factory=list)

    def add(self, name: str, tag: str) -> None:
        reader = _reader()
        registry, repo = reader.split_ref(name)
        if registry != "localhost" and not registry.startswith("localhost:"):
            self.images.setdefault(f"{registry}/{repo}", set()).add(tag)


@cache
def _reader():
    """``tools/image_pin_liveness.py``: which files pin images, and how a reference reads."""
    path = paths.checkout_tool("image_pin_liveness.py", feature="the end-of-life check")
    spec = importlib.util.spec_from_file_location("hnx_image_pin_liveness", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # its dataclasses look themselves up
    spec.loader.exec_module(module)
    return module


class _Loader(BudgetedLoader):
    """Role variables: ``!unsafe`` and ``!vault`` read as their text."""


for _tag in ("!unsafe", "!vault"):
    _Loader.add_constructor(_tag, lambda loader, node: loader.construct_scalar(node))


def _leaves(value: Any, keys: tuple[str, ...]):
    if isinstance(value, Mapping):
        for k, v in value.items():
            yield from _leaves(v, (*keys, str(k)))
    elif isinstance(value, list):
        for v in value:
            yield from _leaves(v, keys)
    else:
        yield keys, value


def _names_in(text: str) -> set[str]:
    return {n for expr in _JINJA.findall(text) for n in _NAME.findall(expr)}


def _pinned_through(text: str, values: Mapping[str, Any], seen: set[str]) -> bool:
    """Does the template take its image from a variable that holds a reference already read?"""
    for name in _names_in(text) - seen:
        seen.add(name)
        for _, v in _leaves(values.get(name), (name,)):
            if isinstance(v, str) and (
                _reader().PIN_RE.search(v)
                or _TAGGED.match(f"image: {v}")
                or _pinned_through(v, values, seen)
            ):
                return True
    return False


def _expanded(text: str, values: Mapping[str, Any], depth: int = 0) -> str:
    """``text`` with each ``{{ name }}`` that is a plain variable filled in."""

    def fill(m: re.Match[str]) -> str:
        v = values.get(m.group(1))
        return str(v) if isinstance(v, str) else m.group(0)

    out = re.sub(r"\{\{\s*([a-z_][a-z0-9_]*)\s*\}\}", fill, text)
    return out if out == text or depth > 5 else _expanded(out, values, depth + 1)


def _groups(where: str, values: Mapping[str, Any], out: Pins) -> None:
    """Images split over ``<p>_repository``, ``<p>_tag`` and ``<p>_digest`` or ``<p>_digests``."""
    used: set[str] = set()
    for key, repo in values.items():
        m = _REPOSITORY_KEY.match(key)
        if not (m and isinstance(repo, str) and repo):
            continue
        if "://" in repo or repo.endswith(".git"):
            continue  # a download or source address
        prefix = m.group(1)
        if prefix.endswith("_model"):
            continue  # model files, not an image
        tag = values.get(f"{prefix}_tag")
        one, many = values.get(f"{prefix}_digest"), values.get(f"{prefix}_digests")
        if tag is None and one is None and many is None:
            continue  # a repository alone pins nothing (a model, or the source of a site's image)
        digests = [str(d) for d in (one, *(many.values() if isinstance(many, Mapping) else ()))]
        if ("/" not in repo or "{{" in repo) and not any(map(_DIGEST.fullmatch, digests)):
            continue  # a package repository's name, or derived from a whole reference
        if "{{" in repo:
            out.unread.append((f"{where}: {key}", f"cannot put {repo!r} together"))
            used.add(f"{prefix}_digests")
            continue
        if not (isinstance(tag, str) and tag and "{{" not in tag):
            out.unread.append((f"{where}: {key}", f"no {prefix}_tag to read beside {repo}"))
        elif isinstance(many, Mapping) and many:
            used.add(f"{prefix}_digests")
            for name, digest in many.items():
                if _DIGEST.fullmatch(str(digest)):
                    out.add(f"{repo}/{name}", tag)
                else:
                    out.unread.append((f"{where}: {prefix}_digests.{name}", "no digest to read"))
        elif many is None and (one is None or _DIGEST.fullmatch(str(one))):
            out.add(repo, tag)
        else:
            out.unread.append((f"{where}: {key}", f"no digest to read beside {repo}"))
    for key, value in values.items():
        if not (key.endswith("_digests") and key not in used and isinstance(value, Mapping)):
            continue
        if any(_DIGEST.fullmatch(str(v)) for v in value.values()):
            out.unread.append((f"{where}: {key}", "digests with no repository to put them on"))


def _releases(values: Mapping[str, Any], out: Pins) -> None:
    """``<p>_release_repository`` (an ``https://.../releases/download`` address) with ``<p>_version``."""
    for key, repo in values.items():
        m = _RELEASE_KEY.match(key)
        address = m and isinstance(repo, str) and _DOWNLOADS.fullmatch(repo)
        version = m and values.get(f"{m.group(1)}_version")
        if address and isinstance(version, str) and version:
            out.releases.setdefault(address.group(1), set()).add(version)


def _variables(where: str, values: Mapping[str, Any], out: Pins) -> None:
    """Every image variable is a reference, derived from one, a local build or a file path."""
    for key, value in values.items():
        for keys, leaf in _leaves(value, (key,)):
            own = _IMAGE_KEY.search(keys[-1])
            listed = any(k.endswith("_images") for k in keys)
            if not (isinstance(leaf, str) and leaf):
                continue
            if not (own or (listed and "{{" in leaf)):
                continue
            if _reader().PIN_RE.search(leaf) or _TAGGED.match(f"image: {leaf}"):
                continue
            if _pinned_through(leaf, values, set()):
                continue
            text = _expanded(leaf, values)
            if not text or text.startswith(("/", "localhost/")):
                continue  # a variable of the site's that is empty here, a file, a local build
            out.unread.append((f"{where}: {'.'.join(keys)}", f"cannot put {leaf!r} together"))


def _text(path: Path, out: Pins, compose: bool) -> None:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#"):
            continue
        for m in _reader().PIN_RE.finditer(line):
            out.add(m["name"], m["tag"] or "")
        tagged = _TAGGED.match(line)
        if tagged is None and compose:
            tagged = _COMPOSE_TAGGED.match(line)
            if tagged and tagged.group(2) == "local":
                continue  # built by the stack itself
        if tagged:
            out.add(tagged.group(1), tagged.group(2))


def pins(root: Path, modules: set[str] | None = None) -> Pins:
    """The image pins under ``root``: role variables, compose files and Dockerfiles.

    ``modules`` names a site's modules: then only their roles and Dockerfiles and the core's
    ``ansible/roles`` are read, and no compose stack (the lab-in-a-box is no part of a site)."""
    out = Pins()

    def chosen(path: Path) -> bool:
        parts = path.relative_to(root).parts
        if modules is None:
            return True
        return parts[0] == "ansible" or (parts[0] == "modules" and parts[1] in modules)

    for roles in _ROLE_DIRS:
        for role in sorted(root.glob(roles)):
            if not chosen(role):
                continue
            values: dict[str, Any] = {}
            for sub in ("defaults", "vars"):
                for path in sorted(role.glob(f"{sub}/**/*.yml")):
                    _text(path, out, compose=False)
                    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)
                    values.update(doc if isinstance(doc, Mapping) else {})
            where = role.relative_to(root).as_posix()
            _groups(where, values, out)
            _releases(values, out)
            _variables(where, values, out)
    for path in _reader().sources(root):
        rel = path.relative_to(root).parts
        if rel[0] != "ansible" and "roles" not in rel and chosen(path):
            _text(path, out, compose=path.name.startswith("docker-compose"))
    return out


def load(path: Path) -> dict[str, Any]:
    """The table, refused (``ValueError``) when it does not fit the schema or repeats a row."""
    import jsonschema

    doc = load_unique(path, ValueError)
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


#: the report is made weekly: older than two runs is too old
REPORT_MAX_AGE_DAYS = 14
_REPORT_CAP = 4 << 20


def load_freshness(path: Path, today: datetime.date) -> list[dict[str, Any]]:
    """The pins of the pin-freshness report at ``path``; ``ValueError`` or ``OSError`` when it is
    missing, does not fit ``platform/pin_freshness``, is older than :data:`REPORT_MAX_AGE_DAYS`,
    is dated after ``today`` or compared no pin."""
    import jsonschema

    with path.open("rb") as fh:
        raw = fh.read(_REPORT_CAP + 1)
    if len(raw) > _REPORT_CAP:
        raise ValueError(f"larger than {_REPORT_CAP} bytes")
    schema = json.loads(
        paths.schema_file("platform", "pin_freshness.schema.json").read_text(encoding="utf-8")
    )
    try:
        doc = json.loads(raw.decode("utf-8"))
        error = next(iter(jsonschema.Draft202012Validator(schema).iter_errors(doc)), None)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    if error:
        where = "/".join(map(str, error.absolute_path)) or "<root>"
        raise ValueError(f"{where}: does not fit the schema ({error.validator})")
    age = (today - datetime.date.fromisoformat(doc["made"][:10])).days
    if age < 0:
        raise ValueError(f"made {doc['made']}, a day still to come")
    if age > REPORT_MAX_AGE_DAYS:
        raise ValueError(f"made {doc['made']}, {age} d ago (limit {REPORT_MAX_AGE_DAYS} d)")
    # an upstream outage gives a report of today that says nothing
    if not any(p["status"] == "current" or p["status"].startswith("behind") for p in doc["pins"]):
        raise ValueError("no pin in it was compared with its upstream")
    return doc["pins"]


def newer(rows: list[Mapping[str, Any]]) -> list[str]:
    """One line per pin the report shows behind its upstream: information, never a verdict."""
    out = []
    for r in rows:
        if r["status"].startswith("behind"):
            pinned = r["pinned"].split("@", 1)[0]
            out.append(f"{r['id']}: pinned {pinned}, newest {r['newest']} ({r['status']})")
    return out


def _in_line(tag: str, line: str) -> bool:
    version = tag[1:] if re.match(r"v\d", tag) else tag
    return version == line or version.startswith((line + ".", line + "-"))


def _state(row: Mapping[str, Any], today: datetime.date) -> tuple[str, str]:
    end, read = row["end_of_support"], row["looked_up"]
    ahead = read is not None and datetime.date.fromisoformat(read) > today
    if ahead:
        read = None  # nobody has read a page on a day still to come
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
        fails = datetime.date.fromisoformat(end) + datetime.timedelta(days=ROLLING_DAYS + 1)
        return "warn", f"a newer line replaced it: support ended {end}; fails from {fails}"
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


def _key(row: Mapping[str, Any]) -> str:
    return f"{row['product']} {row['line']}"


def _judged(
    row: Mapping[str, Any],
    today: datetime.date,
    root: Path | None,
    decided: Mapping[str, str | None] | None,
) -> tuple[str, str]:
    state, why = _state(row, today)
    accepted = row.get("accepted")
    if not accepted:
        return state, why
    if decided is None:
        refused = _undecided(row, root)
    else:
        refused = decided.get(_key(row), "accepted: not checked when the pins were read")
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
    pinned: Pins,
    today: datetime.date,
    root: Path | None,
    decided: Mapping[str, str | None] | None = None,
) -> list[tuple[str, str, str]]:
    """``[(item, state, why)]``: one per pinned engine line, per image nobody classified and per
    image that could not be put together.  A release archive is judged only when a row names it.

    ``root`` is the tree an ``accepted`` row's decision file is read from; without a tree,
    ``decided`` is what :func:`host_files` found when it read them."""
    used: dict[tuple[str, str], tuple[str, str]] = {}
    out: list[tuple[str, str, str]] = [(where, "unknown", why) for where, why in pinned.unread]
    named = {image for r in table["engines"] for image in r["images"]}
    releases = {name: tags for name, tags in pinned.releases.items() if name in named}
    for image, tags in sorted({**pinned.images, **releases}.items()):
        if image in table["not_engines"]:
            continue
        for tag in sorted(tags):
            rows = [
                r for r in table["engines"] if image in r["images"] and _in_line(tag, r["line"])
            ]
            if not rows:
                out.append((f"{image}:{tag}", "fail", "pinned, and no row or not_engines names it"))
            for row in rows:
                used[row["product"], row["line"]] = _judged(row, today, root, decided)
    out += [(f"{p} {line}", state, why) for (p, line), (state, why) in sorted(used.items())]
    return out


def selected(root: Path, path: Path) -> tuple[set[str], list[tuple[str, str]]]:
    """The modules of the selection ``path`` (as ``hnx modules`` reads it) and every core module of
    the tree; with them, each selected module the tree does not hold."""
    from ..modules import loader as ld

    site = ld.load_yaml(path)
    errors = ld._errors(ld._schema("platform", "module_selection.schema.json"), site)
    if errors:
        raise ValueError(f"site selection {path}: schema: {errors[0]}")
    names = {c["provider"] for v in site["slots"].values() if isinstance(v, list) for c in v}
    names |= set(site.get("features", {})) | set(site.get("core", {}))
    for manifest in root.glob("modules/*/module.yml"):
        if ld.load_yaml(manifest).get("kind") == "core":
            names.add(manifest.parent.name)
    missing = sorted(n for n in names if not (root / "modules" / n).is_dir())
    return names, [
        (f"module {n}", "selected, not in this tree: its pins are unread") for n in missing
    ]


#: the files :func:`host_files` makes, beside the check's table
SITE_DATA = "data/pins.json"
SITE_FRESHNESS = "data/pin-freshness.json"
_SITE_SCHEMA = "hnx.end-of-life-pins/1"
#: the pins a host holds are those of the last deploy that rendered its units
DATA_MAX_AGE_DAYS = 35


def _commit(root: Path) -> dict[str, str] | None:
    """``{id, date}`` of the commit the tree ``root`` is checked out at, None when it is no git
    checkout or git cannot say."""
    if not (root / ".git").exists():
        return None
    try:
        done = subprocess.run(
            ["git", "-C", str(root), "log", "-1", "--no-show-signature", "--format=%H %cs"],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    name, day = done.stdout.split()
    return {"id": name, "date": day}


def host_files(
    root: Path,
    table: Path,
    today: datetime.date,
    *,
    site: Path | None = None,
    freshness: Path | None = None,
) -> dict[str, bytes]:
    """``{module-relative path: content}`` of what a host needs in place of the tree ``root``: the
    pins (``site``'s modules only, when given) with the day they were read, and the pin-freshness
    report if there is one (``freshness``, default ``<root>/build/pin-freshness.json``)."""
    modules, absent = selected(root, site) if site else (None, [])
    pinned = pins(root, modules)
    accepted = [r for r in load(table)["engines"] if r.get("accepted")]
    doc = {
        "schema": _SITE_SCHEMA,
        "made": today.isoformat(),
        "commit": _commit(root),
        "selection": site is not None,
        "images": {name: sorted(tags) for name, tags in sorted(pinned.images.items())},
        "releases": {name: sorted(tags) for name, tags in sorted(pinned.releases.items())},
        "unread": sorted([*pinned.unread, *absent]),
        "accepted": {_key(r): _undecided(r, root) for r in accepted},
    }
    out = {SITE_DATA: (json.dumps(doc, indent=1) + "\n").encode()}
    report = freshness or root / "build" / "pin-freshness.json"
    if freshness or report.is_file():
        out[SITE_FRESHNESS] = report.read_bytes()
    return out


def load_site_data(path: Path, today: datetime.date) -> tuple[Pins, dict[str, str | None], str]:
    """``(pins, accepted rows as judged, what they are)`` of a :func:`host_files` pins file;
    ``ValueError`` or ``OSError`` when it is missing, unreadable, dated after ``today`` or older
    than :data:`DATA_MAX_AGE_DAYS`."""
    doc = json.loads(path.read_bytes())
    if not isinstance(doc, dict) or doc.get("schema") != _SITE_SCHEMA:
        raise ValueError(f"{path}: not {_SITE_SCHEMA}")
    made = datetime.date.fromisoformat(doc["made"])
    age = (today - made).days
    if not 0 <= age <= DATA_MAX_AGE_DAYS:
        raise ValueError(
            f"{path}: the pins were read {made}, {age} d ago (limit {DATA_MAX_AGE_DAYS} d): "
            "render and install the criterion units again"
        )
    pinned = Pins(
        images={name: set(tags) for name, tags in doc["images"].items()},
        releases={name: set(tags) for name, tags in doc["releases"].items()},
        unread=[(where, why) for where, why in doc["unread"]],
    )
    scope = "the site's modules" if doc["selection"] else "the whole tree"
    source = f"the pins of {scope} as read {made}"
    if commit := doc.get("commit"):
        source += f" from commit {commit['id'][:12]} of {commit['date']}"
    return pinned, doc["accepted"], source
