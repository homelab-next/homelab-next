# SPDX-License-Identifier: Apache-2.0
"""Which module each secret entry belongs to, as the metadata the secret store keeps beside it
(ADR-0040 decision 3, the ``secrets`` carrier in :data:`homelabnext.modules.labels.CARRIERS`).

``hnx modules render`` writes ``secrets/metadata.json``: names and owners, **never a value**, and
nothing is sent to a secret store.  Listed are the names of a selected module's own namespace
(``secret:<id>/...``) that its manifest or its site configuration names, and the client secret of
each of its ``auth: idp`` rows.  An entry the core or the site owns is not listed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

from homelabnext.generators.builtin import client_secret_ref
from homelabnext.modules import labels
from homelabnext.modules.rules import selected

__all__ = ["FILE", "render", "write"]

FILE = "secrets/metadata.json"

Doc = Mapping[str, Any]

_NAME = re.compile(r"secret:[a-z][a-z0-9_-]*(?:/[a-z][a-z0-9_-]*)+\Z")


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, Mapping):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, str):
        yield value


def render(
    site: Doc, mods: Mapping[str, Doc], rows: Callable[[str], Mapping[str, Doc]]
) -> dict[str, str]:
    """``{relative path: content}``: one file, its entries sorted by name."""
    key = labels.CARRIERS["secrets"].key
    owner: dict[str, str] = {}
    for mid, manifest in selected(site, mods).items():
        for text in _strings([manifest, (site.get("config") or {}).get(mid)]):
            if _NAME.match(text) and text.startswith(f"secret:{mid}/"):
                owner[text] = mid
        for name, row in (rows(mid) or {}).items():
            if row.get("auth") == "idp":
                owner[client_secret_ref(name)] = mid
    doc = {
        "secrets": [{"name": name, "custom_metadata": {key: owner[name]}} for name in sorted(owner)]
    }
    return {FILE: json.dumps(doc, indent=2) + "\n"}


def write(files: Mapping[str, str], out: Path) -> None:
    for rel, content in files.items():
        path = Path(out) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
