# SPDX-License-Identifier: Apache-2.0
"""The checks every slot's optional export and import share (ADR-0040 decision 6).

Each suite gives ``empty`` (the subject holds nothing), ``seed`` (put something worth keeping
into it; returns handles), ``snapshot`` (all it holds, as comparable values), ``change`` (add,
and modify what is held) and optionally ``probe`` (behaviour a snapshot cannot show).  Assertion
messages never show a snapshot: a secrets snapshot holds values.

**``import_`` replaces everything a store holds, so these checks need a throwaway store of their
own.**  Each one writes only into a store whose adapter says it may be wiped (``disposable`` is
True, which an adapter sets from its target's settings, never by itself) and that shows nothing
through the contract.  The second look alone is not enough: a contract does not list all a product
can hold (a case without an alert, a hidden path).
"""

from __future__ import annotations

import contextlib
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from homelabnext.conform.core import Suite, another_subject
from homelabnext.modules.importcheck import ImportRefused

from ._util import raises

FEATURE = ("portable",)
SINCE = "1.1"

NOT_DISPOSABLE = (
    "not proved: the store does not say it may be wiped (`disposable`), and an import would "
    "replace all it holds; nothing was written.  Give these checks a throwaway store of their own"
)
NOT_EMPTY = (
    "not proved: the store already holds records this check did not write, and an import would "
    "replace them; nothing was written.  Give these checks a throwaway store of their own"
)


@contextlib.contextmanager
def tmp() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="hnx-port-") as d:
        yield Path(d)


def disposable(s: Any) -> bool:
    return getattr(s, "disposable", False) is True


@contextlib.contextmanager
def second(s: Any, empty: Callable[[Any], bool]) -> Iterator[Any]:
    """A second, empty store from the factory that built ``s``."""
    with another_subject(s) as other:
        assert other is not None and other is not s, "not proved: there is no second store"
        assert disposable(other), NOT_DISPOSABLE
        assert empty(other), (
            "not proved: the second store from the target's factory is not empty, so it is not "
            "a store of its own; nothing was imported into it"
        )
        yield other


def export(s: Any, dest: Path, to: Any = None) -> dict[str, Any]:
    """An export ``to`` can import, ``s`` itself when None (a secret store seals for a name)."""
    extra = {}
    if hasattr(s, "export_recipient"):
        extra["recipient"] = (s if to is None else to).export_recipient()
    return s.export(dest, s.export_formats[0], **extra)


def register(
    suite: Suite,
    seed: Callable[[Any], Any],
    snapshot: Callable[[Any], Any],
    change: Callable[[Any, Any], Any],
    empty: Callable[[Any], bool],
    probe: Callable[[Any, Any], Any] = lambda s, made: None,
) -> Callable[[Any], Any]:
    """Adds the shared checks and returns the guarded ``seed`` for the suite's own ones."""

    def fill(s: Any) -> Any:
        assert disposable(s), NOT_DISPOSABLE
        assert empty(s), NOT_EMPTY
        return seed(s)

    def check(id: str, summary: str) -> Callable[..., Any]:
        return suite.check(id, summary, requires=FEATURE, since=SINCE)

    def refused_unchanged(s: Any, made: Any, *exports: tuple[Path, Any, str]) -> None:
        change(s, made)  # the store must differ from the export, or a half import would not show
        before = snapshot(s)
        for d, manifest, what in exports:
            raises(lambda d=d, m=manifest: s.import_(d, m), what, ImportRefused)
            assert snapshot(s) == before, f"a refused import ({what}) changed the data"

    @check(
        "import-restores-every-record",
        "after an export, changes and an import the store holds what it exported: nothing lost or "
        "added, ids and links unchanged",
    )
    def _(s):
        made = fill(s)
        before = snapshot(s)
        with tmp() as d:
            manifest = export(s, d)
            change(s, made)
            assert snapshot(s) != before, "the suite's own change did not show"
            assert s.import_(d, manifest) == len(manifest["files"]), "wrong file count"
        assert snapshot(s) == before, "the imported data is not the exported data"
        probe(s, made)

    @check(
        "import-restores-into-a-second-store",
        "an export imported into another, empty store of the same kind arrives whole",
    )
    def _(s):
        made = fill(s)
        before = snapshot(s)
        with second(s, empty) as other, tmp() as d:
            manifest = export(s, d, to=other)
            other.import_(d, manifest)
            assert snapshot(other) == before, "the second store does not hold what was exported"
            probe(other, made)

    @check("import-twice-adds-nothing", "importing one export a second time changes nothing")
    def _(s):
        fill(s)
        before = snapshot(s)
        with tmp() as d:
            manifest = export(s, d)
            s.import_(d, manifest)
            s.import_(d, manifest)
        assert snapshot(s) == before, "a second import changed the data"

    @check(
        "import-refuses-a-changed-export",
        "an export with a changed or an added file is refused and nothing changes",
    )
    def _(s):
        made = fill(s)
        with tmp() as changed, tmp() as added:
            one, two = export(s, changed), export(s, added)
            path = changed / one["files"][0]["path"]
            body = path.read_bytes()
            path.write_bytes(body[:-1] + bytes([body[-1] ^ 1]))
            (added / "stray.txt").write_bytes(b"stray\n")
            refused_unchanged(
                s,
                made,
                (changed, one, "a changed export"),
                (added, two, "an export with an added file"),
            )

    @check(
        "import-refuses-another-slots-manifest",
        "an export whose manifest names another slot is refused and nothing changes",
    )
    def _(s):
        made = fill(s)
        with tmp() as d:
            manifest = export(s, d)
            other = {**manifest, "slot": manifest["slot"] + "-other"}
            refused_unchanged(s, made, (d, other, "another slot's manifest"))

    return fill
