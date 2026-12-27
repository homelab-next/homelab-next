# SPDX-License-Identifier: Apache-2.0
"""The checks every slot's optional export and import share (ADR-0040 decision 6).

Each suite gives ``seed`` (put something worth keeping into the subject), ``snapshot`` (all it
holds, as comparable values) and ``change`` (make it differ).  Assertion messages never show a
snapshot: a secrets snapshot holds values.
"""

from __future__ import annotations

import contextlib
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from homelabnext.conform.core import Suite
from homelabnext.modules.importcheck import ImportRefused

from ._util import raises

FEATURE = ("portable",)
SINCE = "1.1"


@contextlib.contextmanager
def tmp() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="hnx-port-") as d:
        yield Path(d)


def export(s: Any, dest: Path) -> dict[str, Any]:
    """An export ``s`` itself can import (for a secret store: sealed for its own name)."""
    extra = {}
    if hasattr(s, "export_recipient"):
        extra["recipient"] = s.export_recipient()
    return s.export(dest, s.export_formats[0], **extra)


def register(
    suite: Suite,
    seed: Callable[[Any], Any],
    snapshot: Callable[[Any], Any],
    change: Callable[[Any], Any],
) -> None:
    @suite.check(
        "import-restores-every-record",
        "after an export, changes and an import the store holds what it exported: nothing lost or "
        "added, ids and links unchanged",
        requires=FEATURE,
        since=SINCE,
    )
    def _(s):
        seed(s)
        before = snapshot(s)
        with tmp() as d:
            manifest = export(s, d)
            change(s)
            assert snapshot(s) != before, "the suite's own change did not show"
            assert s.import_(d, manifest) == len(manifest["files"]), "wrong file count"
        assert snapshot(s) == before, "the imported data is not the exported data"

    @suite.check(
        "import-twice-adds-nothing",
        "importing one export a second time changes nothing",
        requires=FEATURE,
        since=SINCE,
    )
    def _(s):
        seed(s)
        before = snapshot(s)
        with tmp() as d:
            manifest = export(s, d)
            s.import_(d, manifest)
            s.import_(d, manifest)
        assert snapshot(s) == before, "a second import changed the data"

    @suite.check(
        "import-refuses-a-changed-export",
        "an export with a changed or an added file is refused and nothing changes",
        requires=FEATURE,
        since=SINCE,
    )
    def _(s):
        seed(s)
        for plant in ("changed", "added"):
            with tmp() as d:
                manifest = export(s, d)
                if plant == "changed":
                    path = d / manifest["files"][0]["path"]
                    body = path.read_bytes()
                    path.write_bytes(body[:-1] + bytes([body[-1] ^ 1]))
                else:
                    (d / "stray.txt").write_bytes(b"stray\n")
                before = snapshot(s)
                raises(lambda d=d, m=manifest: s.import_(d, m), f"a {plant} export", ImportRefused)
                assert snapshot(s) == before, f"a refused ({plant}) import changed the data"
