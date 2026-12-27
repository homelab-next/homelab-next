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

import base64
import contextlib
import tempfile
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

from conformance.fakes.toy_sealer import ToySealer
from homelabnext.conform.core import Suite, another_subject
from homelabnext.modules.importcheck import ImportRefused, build_manifest
from homelabnext.modules.sealed import AgeSealer, recipient_problem

from ._util import exc_text, raises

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
    since: str = SINCE,
    restored: Callable[[Any, Any], Any] = lambda before, now: before,
) -> Callable[[Any], Any]:
    """Adds the shared checks and returns the guarded ``seed`` for the suite's own ones.
    ``restored(before, now)`` is what importing an export of ``before`` into a store that holds
    ``now`` leaves: ``before``, unless the slot keeps a safety measure taken since."""

    def fill(s: Any) -> Any:
        assert disposable(s), NOT_DISPOSABLE
        assert empty(s), NOT_EMPTY
        return seed(s)

    def check(id: str, summary: str) -> Callable[..., Any]:
        return suite.check(id, summary, requires=FEATURE, since=since)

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
            now = snapshot(s)
            assert now != before, "the suite's own change did not show"
            assert s.import_(d, manifest) == len(manifest["files"]), "wrong file count"
        assert snapshot(s) == restored(before, now), "the imported data is not the exported data"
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


def written_in_clear(s: Any, values: Iterable[str]) -> bool:
    """Whether a byte of an export or its manifest shows one of ``values``, as it is, in base64 or
    in hex."""
    with tmp() as d:
        manifest = export(s, d)
        written = [p.read_bytes() for p in d.rglob("*") if p.is_file()]
    written.append(repr(manifest).encode())
    forms = [
        form
        for raw in (v.encode() for v in values)
        for form in (raw, base64.b64encode(raw).rstrip(b"="), raw.hex().encode())
    ]
    return any(form in blob for form in forms for blob in written)


def sealed(
    suite: Suite,
    fill: Callable[[Any], Any],
    snapshot: Callable[[Any], Any],
    change: Callable[[Any, Any], Any],
    empty: Callable[[Any], bool],
    seeded: Iterable[str] = (),
) -> None:
    """The checks of an export that is encrypted for a named recipient (a ``privileged`` or
    ``authority`` slot).  ``seeded`` are values the seed writes, which no error may quote."""

    def check(id: str, summary: str) -> Callable[..., Any]:
        return suite.check(id, summary, requires=FEATURE, since=SINCE)

    @check(
        "export-needs-a-named-recipient",
        "with no recipient, or something that is not one, the export is refused, nothing is "
        "written and the error does not quote what was given",
    )
    def _(s):
        fill(s)
        fmt = s.export_formats[0]
        private = "AGE-SECRET-KEY-1" + "Q" * 58  # the shape of a private key, belonging to nobody
        for given in ({}, {"recipient": ""}, {"recipient": private}, {"recipient": "nobody"}):
            with tmp() as d:
                text = ""
                try:
                    s.export(d, fmt, **given)
                except Exception as exc:
                    text = exc_text(exc)
                assert text, "an export without a proper recipient was not refused"
                assert not list(d.iterdir()), "a refused export wrote something"
                quoted = private in text or any(v in text for v in seeded)
                assert not quoted, "the error quotes a key or a value"

    @check(
        "export-opens-only-for-its-recipient",
        "an export for another store cannot be imported by the one that wrote it",
    )
    def _(s):
        made = fill(s)
        with second(s, empty) as other, tmp() as d:
            same = other.export_recipient() == s.export_recipient()
            assert not same, "not proved: both stores have one recipient"
            manifest = export(s, d, to=other)
            change(s, made)
            before = snapshot(s)
            raises(lambda: s.import_(d, manifest), "an export sealed for another", ImportRefused)
            assert snapshot(s) == before, "a refused import changed the data"
        fmt = s.export_formats[0]
        held = "held-in-clear-" + "x" * 8  # what a refusal must not repeat
        seal = AgeSealer() if not recipient_problem(s.export_recipient()) else ToySealer()
        broken = (f'{{"a": "{held}', f'{{"schema": "{held}"}}', f'["{held}"]')
        for body in (*(b.encode() for b in broken), b"\xff" + held.encode()):
            with tmp() as d:
                manifest = export(s, d)
                sealed_file = d / manifest["files"][0]["path"]
                sealed_file.write_bytes(seal.seal(body, s.export_recipient()))
                manifest = build_manifest(d, manifest["slot"], fmt)
                text = ""
                try:
                    s.import_(d, manifest)
                except ImportRefused as exc:
                    text = exc_text(exc)
                assert text, "an export that opens to something broken was not refused"
                assert held not in text, "a refusal carries what the export held"
            assert snapshot(s) == before, "a refused import changed the data"
