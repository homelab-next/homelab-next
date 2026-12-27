# SPDX-License-Identifier: Apache-2.0
"""Every target file the repository ships names only keywords that its adapter factory takes, for
the factories of this package: a renamed keyword would otherwise show first against a real service."""

from __future__ import annotations

import inspect

import pytest

from homelabnext.conform.adapters import lake
from homelabnext.conform.registry import find_root
from homelabnext.conform.target import _import_attr, load_target

ROOT = find_root(None)
FILES = sorted(
    p.relative_to(ROOT)
    for pattern in (
        "conformance/targets/*.yml",
        "compose/*/targets/*.yml",
        "modules/*/conformance/target*.yml",
        "examples/modules/*/conformance/target*.yml",
    )
    for p in ROOT.glob(pattern)
)
#: a factory that hands its other keywords on, and to what (one that is not here, and takes any
#: keyword, cannot be judged from outside)
PASSES_ON = {lake.make_lake: lake.make_clients}


def unknown(fn, config) -> list[str]:
    """The keywords of ``config`` that ``fn`` refuses."""
    params = inspect.signature(fn).parameters
    rest = [k for k in config if k not in params]
    if not any(p.kind is p.VAR_KEYWORD for p in params.values()):
        return rest
    return unknown(PASSES_ON[fn], dict.fromkeys(rest)) if fn in PASSES_ON else []


@pytest.mark.parametrize("path", FILES, ids=str)
def test_a_target_file_names_only_keywords_its_factory_takes(path):
    bad = {
        cap: found
        for cap, b in load_target(str(ROOT / path)).bindings.items()
        if (b.adapter or "").startswith("homelabnext.")
        and (found := unknown(_import_attr(b.adapter), b.config))
    }
    assert bad == {}


def test_the_target_files_are_found_and_a_wrong_keyword_is_seen():
    assert len(FILES) > 30
    assert unknown(lake.make_lake, {"domain": "d", "engine_catalog": "c", "catalogue": 1}) == [
        "catalogue"
    ]
