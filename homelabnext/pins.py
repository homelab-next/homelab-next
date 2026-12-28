# SPDX-License-Identifier: Apache-2.0
"""``hnx pins check --root DIR``: no ``:latest`` and no missing digest in a site's own compose specs
(ADR-0042 decision 10).

Every YAML file under ``DIR``, and every JSON file named like a compose file, is read, but not dot folders nor a git checkout inside it (the
homelab-next checkout of a CI job is judged by its own lints).  A compose spec is any ``services``
mapping whose entries have an ``image``: a ``compose_app_spec`` (``image``, ``tag``, ``digest``) or
a compose file (``image: repo:tag@sha256:...``).  Templates (``*.j2``) are not read, and an image
that is itself a template cannot be judged, which is a finding; so is a spec or a service written as
a template, and a linked folder that leads out of what is read.  A ``build`` service is not
judged when its image is under ``localhost/`` or its ``pull_policy`` is ``build`` or ``never``.

``--allow FILE`` (default ``DIR/pin-check.allow.yml``) is a list ``allow:`` of ``{path, reason,
expires}``, with ``service`` to narrow an entry to one.  ``path`` is a glob from ``DIR``.  An entry
past its day excuses nothing, and one that excuses nothing is a finding.

Exit 0 when nothing is found, 1 on a finding, 2 when the folder, a file in it or the allow list
could not be read, 100 when no image was judged.  No value of a file other than an image reference is printed.
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import json
import os
import re
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import allowlist
from ._yaml import BudgetedLoader

ALLOW_NAME = "pin-check.allow.yml"
_DIGEST = re.compile(r"sha256:([0-9a-f]{64})\Z")
_MAX_BYTES = 4 << 20
#: what is left of a path glob that names no folder and no file, its wildcards and dots aside
_WIDE = frozenset({"", "yml", "yaml", "json"})
#: nothing was judged, which is not a pass
COULD_NOT_MEASURE = 100


class AllowError(Exception):
    pass


class _Loader(BudgetedLoader):
    """``!vault``, ``!unsafe`` and the compose merge tags read as nothing that matters."""


def _any_tag(loader: yaml.Loader, _suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_scalar(node)


_Loader.add_multi_constructor("!", _any_tag)


@dataclass(frozen=True)
class Finding:
    path: str
    service: str
    why: str


def _templated(value: Any) -> bool:
    """A Jinja expression, or a ``$`` compose fills in (``$$`` is a plain ``$``)."""
    text = str(value)
    return "{{" in text or "{%" in text or "$" in text.replace("$$", "")


def _built(service: Mapping[str, Any]) -> bool:
    """A compose service that is only ever built here.  Compose tries to pull a built service's
    image first, and a name without a slash is Docker Hub's, so the name alone says nothing."""
    image = service["image"]
    if not service.get("build") or not isinstance(image, str) or _templated(image):
        return False
    return image.startswith("localhost/") or service.get("pull_policy") in ("build", "never")


def _problem(service: Mapping[str, Any], typed: bool) -> str | None:
    """Why the service's image is not pinned by tag and digest, or None."""
    image = service["image"]
    if not isinstance(image, str) or not image:
        return "image is not a text"
    typed = typed or "tag" in service or "digest" in service
    name, _, digest = image.partition("@")
    tag = name.rsplit("/", 1)[-1].partition(":")[2]
    if typed:
        tag, digest = service.get("tag"), service.get("digest")
    if any(_templated(v) for v in (image, tag, digest)):
        return "a template: the pin cannot be read"
    shown = name[:200]
    if not isinstance(tag, str) or not tag:
        return f"{shown}: no tag"
    if tag == "latest":
        return f"{shown}: the tag is latest"
    found = _DIGEST.match(digest) if isinstance(digest, str) else None
    if not found:
        return f"{shown}: no sha256 digest"
    if set(found.group(1)) == {"0"}:
        return f"{shown}: the digest is the placeholder of zeros"
    return None


def _specs(
    node: Any, typed: bool, composed: bool, seen: set[int]
) -> Iterator[tuple[str, Mapping | None, bool]]:
    """``(service name, service, is a compose_app spec)`` of every service with an image; a
    service of None is a spec, or a service, written as a template: it cannot be judged."""
    if isinstance(node, Mapping | list):
        if (id(node), typed) in seen:  # an alias: judged once, and a loop ends
            return
        seen.add((id(node), typed))
    if isinstance(node, list):
        for item in node:
            yield from _specs(item, typed, composed, seen)
        return
    if not isinstance(node, Mapping):
        return
    services = node.get("services")
    if isinstance(services, Mapping):
        pulled = any(isinstance(s, Mapping) and "image" in s for s in services.values())
        for name, service in services.items():
            if isinstance(service, Mapping):
                if "image" in service and not (not typed and _built(service)):
                    yield str(name), service, typed
            elif (typed or composed or pulled) and _templated(service):
                yield str(name), None, typed
    elif typed and isinstance(services, str) and _templated(services):
        yield "services", None, typed
    for key, value in node.items():
        spec = str(key).endswith("compose_app_spec")
        if spec and isinstance(value, str):
            yield str(key), None, True
        yield from _specs(value, typed or spec, composed, seen)


def _compose_name(path: Path) -> bool:
    return "compose" in path.name.lower()


def _walk(root: Path) -> Iterator[tuple[Path, bool]]:
    """``(path, is a linked folder that leads out of what is read)``."""

    def fail(error: OSError) -> None:
        raise error

    real = root.resolve()

    def read_anyway(target: Path) -> bool:
        if not target.is_relative_to(real):
            return False
        parts = target.relative_to(real).parts
        return not any(
            p.startswith(".") or (real.joinpath(*parts[: i + 1]) / ".git").exists()
            for i, p in enumerate(parts)
        )

    for folder, dirs, names in os.walk(root, onerror=fail):
        here = Path(folder)
        dirs[:] = sorted(
            d for d in dirs if not d.startswith(".") and not (here / d / ".git").exists()
        )
        for name in dirs:  # os.walk does not follow them
            if (here / name).is_symlink() and not read_anyway((here / name).resolve()):
                yield here / name, True
        for name in sorted(names):
            suffix = Path(name).suffix.lower()
            if suffix in (".yml", ".yaml") or (suffix == ".json" and _compose_name(Path(name))):
                yield here / name, False


def scan(root: Path) -> tuple[list[Finding], int, list[str]]:
    """``(findings, images judged, files that could not be read)`` under ``root``."""
    findings: list[Finding] = []
    unread: list[str] = []
    images = 0
    for path, linked in _walk(root):
        rel = path.relative_to(root).as_posix()
        if rel == ALLOW_NAME:
            continue
        if linked:
            findings.append(Finding(rel, "*", "a linked folder: what it holds is not read"))
            continue
        try:
            if not path.is_file() or path.stat().st_size > _MAX_BYTES:
                raise ValueError
            text = path.read_text(encoding="utf-8")
            if path.suffix.lower() == ".json":
                docs = [json.loads(text)]
            else:
                docs = list(yaml.load_all(text, Loader=_Loader))
            for name, service, typed in _specs(docs, False, _compose_name(path), set()):
                if service is None:
                    why = "written as a template: it cannot be judged"
                else:
                    images += 1
                    why = _problem(service, typed)
                if why:
                    findings.append(Finding(rel, name, why))
        except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError) as exc:
            # the class only: a parse error quotes the line, which may hold a secret
            unread.append(f"{rel}: {type(exc).__name__}")
    return findings, images, unread


def load_allow(path: Path) -> list[dict[str, Any]]:
    out = allowlist.entries(path, AllowError)
    for entry in out:
        for key in ("path", "reason"):
            if not isinstance(entry[key], str):
                raise AllowError(f"{path}: entry {entry['path']!r}: {key!r} is a text")
        literal = re.sub(r"\[[^\]]*\]|[*?/.]", "", entry["path"])
        if literal.lower() in _WIDE:
            raise AllowError(f"{path}: {entry['path']!r} would excuse every file")
        day = entry.get("expires")
        try:
            entry["expires"] = (
                day if type(day) is datetime.date else datetime.date.fromisoformat(day)
            )
        except (TypeError, ValueError):
            raise AllowError(f"{path}: {entry['path']}: 'expires' is YYYY-MM-DD") from None
    return out


def apply(
    findings: list[Finding], allow: list[dict[str, Any]], today: datetime.date
) -> tuple[list[Finding], list[str]]:
    """``(findings no entry excuses, one line per excused finding)``."""
    left, excused, used = [], [], set()
    for f in findings:
        hits = [
            i
            for i, e in enumerate(allow)
            if fnmatch.fnmatchcase(f.path, str(e["path"]))
            and e.get("service", f.service) == f.service
        ]
        used.update(hits)
        live = [allow[i] for i in hits if today <= allow[i]["expires"]]
        if live:
            e = live[0]
            excused.append(f"{f.path}: {f.service}: {f.why} (until {e['expires']}: {e['reason']})")
        elif hits:
            day = allow[hits[0]]["expires"]
            left.append(Finding(f.path, f.service, f"{f.why}; the allow entry ran out {day}"))
        else:
            left.append(f)
    for i, e in enumerate(allow):
        if i not in used:
            why = "the allow entry excuses nothing: remove it"
            left.append(Finding(str(e["path"]), str(e.get("service", "*")), why))
    return left, excused


def main(argv: list[str] | None = None, today: datetime.date | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hnx pins", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="refuse :latest and a missing digest in compose specs")
    c.add_argument("--root", required=True, type=Path)
    c.add_argument("--allow", type=Path, help=f"default: <root>/{ALLOW_NAME}")
    args = ap.parse_args(argv)
    today = today or datetime.datetime.now(datetime.timezone.utc).date()  # noqa: UP017
    try:
        if not args.root.is_dir():
            raise OSError(f"{args.root}: not a folder")
        # a list that was named and is not there must not read as an empty one
        if args.allow and not args.allow.is_file():
            raise OSError(f"{args.allow}: no such file")
        allow = load_allow(args.allow or args.root / ALLOW_NAME)
        findings, images, unread = scan(args.root)
    except (OSError, UnicodeDecodeError, AllowError, yaml.YAMLError) as exc:
        what = type(exc).__name__ if isinstance(exc, yaml.YAMLError) else exc
        print(f"hnx pins: {what}", file=sys.stderr)
        return 2
    left, excused = apply(findings, allow, today)
    for line in excused:
        print(f"ALLOWED  {line}")
    for f in left:
        print(f"FAIL     {f.path}: {f.service}: {f.why}")
    for line in unread:
        print(f"UNREAD   {line}", file=sys.stderr)
    print(
        f"pins: {len(left)} finding(s), {len(excused)} allowed, {images} image(s) judged, "
        f"{len(unread)} unreadable"
    )
    if unread:
        return 2
    if left:
        return 1
    return 0 if images else COULD_NOT_MEASURE
