# SPDX-License-Identifier: Apache-2.0
"""Defects every slot's portable store can have (the suites' shared mutants).

A store mixes one of these in and gives ``_state()`` and ``_set(state)`` (all it holds);
``_keep(held, new)`` is what a merging import would leave.  Kept apart from the fakes so that one
slot's fake does not reach another's code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from conformance.protocols.migration import ImportRefused
from homelabnext.modules.sealed import SealError


class _Remembers:
    _mem: Any = None

    def export(self, dest, fmt, **kw):
        self._mem = self._state()
        return super().export(dest, fmt, **kw)


class ImportsFromMemory(_Remembers):
    """Defect: the export is written but never read back; the import restores this instance."""

    def import_(self, src, manifest, limits=None):
        held = self._state()
        n = super().import_(src, manifest, limits)
        self._set(self._mem if self._mem is not None else held)
        return n


class KeepsHeldRecords:
    """Defect: an import keeps the records the store already holds in place of the export's."""

    def import_(self, src, manifest, limits=None):
        held = self._state()
        n = super().import_(src, manifest, limits)
        self._set(self._keep(held, self._state()))
        return n


class ImportsBeforeRefusing(_Remembers):
    """Defect: what was exported is written before the export is found to be refused."""

    def import_(self, src, manifest, limits=None):
        try:
            return super().import_(src, manifest, limits)
        except ImportRefused:
            self._set(self._mem)
            raise


class IgnoresTheSlot:
    """Defect: the manifest's slot is not looked at."""

    def import_(self, src, manifest, limits=None):
        return super().import_(src, {**manifest, "slot": self.slot}, limits)


class SealsWithoutARecipient:
    """Defect: with no recipient named the store seals for itself."""

    def export(self, dest, fmt, *, recipient=""):
        return super().export(dest, fmt, recipient=recipient or self.export_recipient())


class SealsForItself:
    """Defect: a recipient must be named, but the store seals for itself whoever is named."""

    def export(self, dest, fmt, *, recipient=""):
        if recipient:
            self._sealer.seal(b"", recipient)  # refuses what is no recipient
            recipient = self.export_recipient()
        return super().export(dest, fmt, recipient=recipient)


class ChainsTheClearExport:
    """Defect: a refusal keeps the parser's error, and with it the document that was opened."""

    def import_(self, src, manifest, limits=None):
        try:
            return super().import_(src, manifest, limits)
        except ImportRefused as refusal:
            sealed = (Path(src) / manifest["files"][0]["path"]).read_bytes()
            try:
                clear = self._sealer.open(sealed).decode("utf-8", "replace")
            except SealError:
                raise refusal from None
            refusal.__context__ = json.JSONDecodeError("broken", clear, 0)
            raise refusal
