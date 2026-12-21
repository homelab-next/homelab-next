# SPDX-License-Identifier: Apache-2.0
"""Where a turn's time goes: one :class:`TurnTimings` per turn, written as one JSON line.

The turn's code adds up what it spent (speech to text, model rounds, tool calls, synthesis) with
``time.monotonic`` and the line is written when the answer is ready (:meth:`.record.RecordWriter.write_timing`).
It holds numbers only: no word of the question or the answer. The timings of the turn in progress
travel in a context variable, so the thread that runs a turn (a transcript, a typed question) hands
its speech-to-text time on without a parameter through every layer, and the speaker that makes the
sentences finds it there.
"""

from __future__ import annotations

import contextlib
import contextvars
import time
from collections.abc import Callable, Iterator

__all__ = ["TurnTimings", "current", "running"]

_CURRENT: contextvars.ContextVar[TurnTimings | None] = contextvars.ContextVar(
    "parley_turn_timings", default=None
)


def _ms(seconds: float) -> int:
    return max(0, int(seconds * 1000))


class TurnTimings:
    """``started`` is when the question was in hand (the end of the operator's speech, or its
    receipt when typed); ``stt_s`` the transcription's time, absent for a typed turn."""

    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        started: float | None = None,
        stt_s: float | None = None,
    ) -> None:
        self._clock = clock
        self._started = clock() if started is None else started
        self._stt_s = stt_s
        self._model_s = self._tools_s = self._synth_s = 0.0
        self._tool_calls = 0
        self._first_audio_s: float | None = None

    def clock(self) -> float:
        return self._clock()

    def add_model(self, seconds: float) -> None:
        self._model_s += seconds

    def add_tool(self, seconds: float) -> None:
        self._tools_s += seconds
        self._tool_calls += 1

    def add_synth(self, seconds: float) -> None:
        """One sentence's synthesis; the first one made is the first audio."""
        self._synth_s += seconds
        if self._first_audio_s is None:
            self._first_audio_s = self._clock() - self._started

    def as_dict(self) -> dict[str, int]:
        """The line's numbers; ``stt_ms`` and ``first_audio_ms`` are absent when there were none."""
        out = {
            "model_ms": _ms(self._model_s),
            "tools_ms": _ms(self._tools_s),
            "tool_calls": self._tool_calls,
            "synth_ms": _ms(self._synth_s),
            "total_ms": _ms(self._clock() - self._started),
        }
        if self._stt_s is not None:
            out["stt_ms"] = _ms(self._stt_s)
        if self._first_audio_s is not None:
            out["first_audio_ms"] = _ms(self._first_audio_s)
        return out


def current() -> TurnTimings | None:
    """The timings of the turn this thread is running, if any."""
    return _CURRENT.get()


@contextlib.contextmanager
def running(timings: TurnTimings) -> Iterator[TurnTimings]:
    """Make ``timings`` the current turn's for the block."""
    token = _CURRENT.set(timings)
    try:
        yield timings
    finally:
        _CURRENT.reset(token)
