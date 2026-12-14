# SPDX-License-Identifier: Apache-2.0
"""The talk window and the turn around it (ADR-0059 decision 3), as plain code behind small
interfaces: a transport (the page's WebSocket, or a pipeline framework's) calls
:meth:`Conversation.talk_start`, :meth:`audio`, :meth:`talk_stop`, :meth:`typed` and
:meth:`poll`, and receives events through ``emit``.

* Audio enters only through an open window: a frame outside one is dropped, whatever is sent.
* ``talk_stop`` closes the window and makes one transcript of what was heard. A window that held no
  sound (an empty press), or a transcript with no words, calls neither the model nor a tool.
* A window closes by itself after ``max_talk_s`` and says so; a connection idle for
  ``idle_close_s`` is told so and closed (:meth:`poll` answers False).
* ``talk_start`` while a turn runs or speech plays is a barge-in: the turn's cancel switch is set
  (the model round and the tool calls stop), speech stops, and the new window opens.
* The whole thing lives as long as the connection: nothing is kept after :meth:`close`.
"""

from __future__ import annotations

import contextlib
import threading
import time
from array import array
from collections.abc import Callable
from typing import Any, Protocol

from homelabnext.parley import timing
from homelabnext.parley.agent import Answer
from homelabnext.parley.audio import has_speech, pcm16
from homelabnext.parley.cancel import Cancel
from homelabnext.parley.settings import Talk
from homelabnext.parley.stt import Transcriber

__all__ = ["RATE", "Conversation", "Voice"]

RATE = 16000  # the microphone audio the page sends: 16 kHz, mono, 16-bit little-endian
NOT_HEARD = "I heard nothing."
NOT_UNDERSTOOD = "Not understood. Press again, or type."
WINDOW_MAX = "The talk window closed after {s:g} seconds."
IDLE = "The connection was idle and is closed."


class Voice(Protocol):
    """What the conversation needs of speech: stop it, and say whether it is still playing."""

    def cancel(self) -> None: ...

    def busy(self) -> bool: ...


class Conversation:
    def __init__(
        self,
        ask: Callable[[str, Cancel], Answer],
        transcriber: Transcriber | None,
        emit: Callable[[dict[str, Any]], None],
        voice: Voice | None,
        talk: Talk,
        *,
        stt_timeout_s: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
        detector: Callable[[array, int], bool] = has_speech,
    ) -> None:
        self._ask, self._transcriber, self._emit, self._voice = ask, transcriber, emit, voice
        self._talk, self._stt_timeout = talk, stt_timeout_s
        self._clock, self._detector = clock, detector
        self._lock = threading.Lock()
        self._opened: float | None = None  # when the open window opened
        self._pcm = bytearray()
        self._cap = int(talk.max_talk_s * RATE) * 2
        self._last = clock()
        self._turn: tuple[Cancel, threading.Thread] | None = None
        self.dropped_frames = 0
        self.closed = False

    # ------------------------------------------------------------------ the window
    @property
    def window_open(self) -> bool:
        return self._opened is not None

    def talk_start(self) -> None:
        self._last = self._clock()
        if self.closed:
            return
        self._interrupt()
        with self._lock:
            if self._opened is not None:
                return  # a second press while the window is open changes nothing
            self._opened, self._pcm = self._clock(), bytearray()
        self._emit({"type": "window_open"})

    def audio(self, frame: bytes) -> bool:
        """Take one frame of microphone audio; False when it was dropped (no open window)."""
        self._last = self._clock()
        self.poll()
        with self._lock:
            if self._opened is None:
                self.dropped_frames += 1
                return False
            room = self._cap - len(self._pcm)
            self._pcm += frame[: max(0, room)]
        return True

    def talk_stop(self) -> None:
        self._last = self._clock()
        self._close_window("released")

    def poll(self) -> bool:
        """Close a window that ran past ``max_talk_s``; False when the connection is idle for
        ``idle_close_s`` (the event is sent, the caller closes the connection)."""
        now = self._clock()
        if self._opened is not None and now - self._opened >= self._talk.max_talk_s:
            self._close_window("max_talk_s")
        busy = self._busy()
        if not busy and self._opened is None and now - self._last >= self._talk.idle_close_s:
            self._emit({"type": "idle_close", "message": IDLE})
            self.close()
            return False
        return not self.closed

    def _close_window(self, reason: str) -> None:
        with self._lock:
            if self._opened is None:
                return
            self._opened = None
            pcm, self._pcm = bytes(self._pcm), bytearray()
        event: dict[str, Any] = {"type": "window_closed", "reason": reason}
        if reason == "max_talk_s":
            event["message"] = WINDOW_MAX.format(s=self._talk.max_talk_s)
        self._emit(event)
        self._transcribe(pcm)

    def _transcribe(self, pcm: bytes) -> None:
        samples = pcm16(pcm)
        if not samples or not self._detector(samples, RATE):  # an empty press calls nothing
            self._emit({"type": "empty", "message": NOT_HEARD})
            return
        began = self._clock()  # the end of the operator's speech: the turn's first moment
        text = self._words(pcm)
        stt_s = self._clock() - began
        if not text:
            self._emit({"type": "not_understood", "message": NOT_UNDERSTOOD})
            return
        self._emit({"type": "transcript", "text": text})
        self._start_turn(text, timing.TurnTimings(self._clock, started=began, stt_s=stt_s))

    def _words(self, pcm: bytes) -> str:
        if self._transcriber is None:
            return ""
        box: list[str] = []

        def run() -> None:
            with contextlib.suppress(Exception):  # a failing engine is "not understood"
                box.append(self._transcriber.transcribe(pcm, RATE))  # type: ignore[union-attr]

        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(self._stt_timeout)
        return " ".join(box[0].split()) if box else ""

    # ------------------------------------------------------------------ the turn
    def typed(self, text: str) -> None:
        """A typed question enters where a transcript does (the fallback when speech is down)."""
        self._last = self._clock()
        if self.closed or not text.strip():
            return
        self._interrupt()
        self._start_turn(text)

    def _busy(self) -> bool:
        turn = self._turn
        return bool(
            (turn is not None and turn[1].is_alive()) or (self._voice and self._voice.busy())
        )

    def _interrupt(self) -> None:
        """Barge-in: whatever the last turn is doing stops."""
        if not self._busy():
            return
        turn = self._turn
        if turn is not None:
            turn[0].set()
        if self._voice is not None:
            self._voice.cancel()
        self._emit({"type": "interrupted"})

    def _start_turn(self, text: str, timings: timing.TurnTimings | None = None) -> None:
        cancel = Cancel()
        self._emit({"type": "thinking"})

        def run() -> None:
            try:
                if timings is None:
                    answer = self._ask(text, cancel)
                else:  # the turn's thread carries the clock that began at the end of speech
                    with timing.running(timings):
                        answer = self._ask(text, cancel)
            except Exception:  # the turn's own failures are fixed sentences inside ask
                answer = Answer("I could not answer that.", (), "")
            self._last = self._clock()
            if cancel.is_set() or answer.cancelled:
                return
            self._emit(
                {
                    "type": "answer",
                    "text": answer.text,
                    "notes": list(answer.notes),
                    "details": answer.details,
                }
            )

        t = threading.Thread(target=run, daemon=True)
        self._turn = (cancel, t)
        t.start()

    def join_turn(self, timeout: float = 5.0) -> None:
        """For tests and shutdown: wait for the current turn's thread."""
        turn = self._turn
        if turn is not None:
            turn[1].join(timeout)

    def close(self) -> None:
        """The connection ended: the turn, the speech and the window are dropped."""
        self.closed = True
        turn = self._turn
        if turn is not None:
            turn[0].set()
        if self._voice is not None:
            self._voice.cancel()
        with self._lock:
            self._opened, self._pcm = None, bytearray()
