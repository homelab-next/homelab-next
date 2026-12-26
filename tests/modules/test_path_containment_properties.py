# SPDX-License-Identifier: Apache-2.0
"""Property of the one containment function (ADR-0048 decisions 1 and 3): ``escape`` refuses
exactly the candidates that the filesystem puts outside the root, and under ``none`` every
candidate that goes through a link."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from homelabnext import _paths
from tests.hypothesis_profiles import PROFILE
from tests.modules.test_path_containment import plant


@pytest.fixture(scope="module")
def root(tmp_path_factory) -> Path:
    tmp = tmp_path_factory.mktemp("containment")
    tree = plant(tmp)
    (tmp / "tree-link").symlink_to("tree")  # a root that is itself a link
    return tree


def under(root: str, path: str) -> bool:
    return os.path.commonpath([root, path]) == root


def string_prefix(root: str, path: str) -> bool:
    """A wrong reference: it compares text, so a sibling ``treex`` passes."""
    return path.startswith(root)


def check(reference, root: Path, candidate: str, links: str) -> None:
    why = _paths.escape(root, candidate, links=links)
    if candidate.startswith("/"):
        assert why == _paths.ABSOLUTE
        return
    hops = [
        root.joinpath(*Path(candidate).parts[: i + 1]) for i in range(len(Path(candidate).parts))
    ]
    linked = (links == _paths.NO_LINKS and any(map(os.path.islink, hops))) or (
        links == _paths.NOT_LAST and os.path.islink(root / candidate)
    )
    if linked:
        assert why == _paths.LINK, (candidate, links)
        return
    inside = reference(os.path.realpath(root), os.path.realpath(root / candidate))
    assert why == (None if inside else _paths.OUTSIDE), (candidate, links)


_PARTS = [
    "",
    ".",
    "..",
    "sub",
    "file",
    "new",
    "tree",
    "treex",
    "outside",
    "to-sub",
    "to-file",
    "to-outside",
    "up",
]
_PATHS = st.lists(st.sampled_from(_PARTS), max_size=6).map("/".join)
_LAST_IS_A_LINK = st.builds(
    "{}{}".format,
    st.sampled_from(["", "sub/", "sub/up/", "to-sub/../"]),
    st.sampled_from(["to-file", "to-sub", "to-outside", "sub/up"]),
)
CANDIDATES = _PATHS | _LAST_IS_A_LINK
ROOTS = st.sampled_from(["tree", "tree-link"])
LINKS = st.sampled_from([_paths.FOLLOW, _paths.NOT_LAST, _paths.NO_LINKS])


@PROFILE
@given(name=ROOTS, candidate=CANDIDATES, links=LINKS)
@example(name="tree", candidate="../treex/file", links=_paths.FOLLOW)
@example(name="tree", candidate="to-file", links=_paths.NOT_LAST)
@example(name="tree-link", candidate="sub/file", links=_paths.FOLLOW)
def test_escape_agrees_with_the_filesystem(root, name, candidate, links):
    check(under, root.parent / name, candidate, links)


def test_the_property_can_fail(root):
    with pytest.raises(AssertionError):
        check(string_prefix, root, "../treex/file", _paths.FOLLOW)


def test_the_property_fails_without_the_last_link_check(root, monkeypatch):
    real = _paths.escape

    def follows(at, rel, *, links):
        return real(at, rel, links=_paths.FOLLOW if links == _paths.NOT_LAST else links)

    monkeypatch.setattr(_paths, "escape", follows)
    with pytest.raises(AssertionError):
        test_escape_agrees_with_the_filesystem(root=root)


def test_the_property_fails_when_the_root_is_not_resolved(root, monkeypatch):
    linked = root.parent / "tree-link"

    class Unresolved(type(Path())):
        def resolve(self, strict=False):
            return self.absolute() if self == linked else super().resolve(strict)

    monkeypatch.setattr(_paths, "Path", Unresolved)
    with pytest.raises(AssertionError):
        test_escape_agrees_with_the_filesystem(root=root)
