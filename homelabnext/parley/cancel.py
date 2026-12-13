# SPDX-License-Identifier: Apache-2.0
"""A turn's cancel switch (ADR-0059 decision 3, barge-in): set once, it stops what the turn does
next, and calls the functions that were registered to abort what it is doing now (an open request)."""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable

__all__ = ["Cancel"]


class Cancel:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._set = False
        self._watchers: list[Callable[[], None]] = []

    def is_set(self) -> bool:
        return self._set

    def set(self) -> None:
        with self._lock:
            self._set = True
            watchers, self._watchers = self._watchers, []
        for fn in watchers:
            with contextlib.suppress(Exception):  # an abort that fails must not stop the others
                fn()

    def watch(self, fn: Callable[[], None]) -> Callable[[], None]:
        """Call ``fn`` when set (at once when already set); the returned function unregisters it."""
        with self._lock:
            if not self._set:
                self._watchers.append(fn)
                return lambda: self._forget(fn)
        fn()
        return lambda: None

    def _forget(self, fn: Callable[[], None]) -> None:
        with self._lock:
            if fn in self._watchers:
                self._watchers.remove(fn)
