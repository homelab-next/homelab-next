# SPDX-License-Identifier: Apache-2.0
"""Speech out (ADR-0059 decisions 3, 10 and 15; the operator's answers of 2026-12-13).

The voice is the lab's own speech service (the ``tts`` module, installed for PARLEY alone) named by
its registry row, ``tts.service``, and spoken through its ``POST /synthesize`` contract. There is
no other voice: when the service is down, busy or fails, :class:`SpeechUnavailable` is raised, the
turn shows the answer as text and says so once, and nothing is ever said in another voice.

:class:`PacedSpeaker` is the gate's :class:`~homelabnext.parley.gate.Speaker`: it is handed one
sentence at a time, has each made by the service (optionally stretched to ``tts.speed``) and plays
them in order on a worker, so the first sentence is heard while the next is being made, with a short
pause between two sentences. ``cancel`` (barge-in) drops what is queued, interrupts the wait and
stops the sink; a sentence made after it is dropped.
"""

from __future__ import annotations

import http.client
import json
import ssl
import threading
import urllib.parse
from collections import deque
from collections.abc import Callable
from typing import Protocol

from homelabnext.parley import timing
from homelabnext.parley.audio import MAX_WAV_BYTES, AudioError, duration_s, stretch_wav
from homelabnext.parley.llm import ModelUnavailable, resolve_model_url
from homelabnext.registry import Resolver

__all__ = [
    "AudioSink",
    "HttpSynthesizer",
    "PacedSpeaker",
    "SpeechUnavailable",
    "Synthesizer",
    "service_url",
]


class SpeechUnavailable(Exception):
    """The speech service is down, busy, slow or answered something unusable. Fixed text only."""


class Synthesizer(Protocol):
    """One sentence in, one WAV (mono, 16-bit) out; :class:`SpeechUnavailable` when it cannot."""

    def synthesize(self, sentence: str) -> bytes: ...


class AudioSink(Protocol):
    """Where audio goes (the page's socket): one WAV to play, or stop what is playing."""

    def play(self, wav: bytes) -> None: ...

    def stop(self) -> None: ...


def service_url(service: str, resolver: Resolver) -> str:
    """The registry row's address (a model-less twin of :func:`resolve_model_url`)."""
    try:
        return resolve_model_url(service, resolver)
    except ModelUnavailable:
        raise SpeechUnavailable("the speech service does not resolve") from None


class HttpSynthesizer:
    """The speech service's ``POST /synthesize`` ``{"text": ...}`` answered by a WAV. The address
    is asked for on every call (``base_url``), so the registry stays the one source."""

    def __init__(
        self,
        base_url: Callable[[], str],
        *,
        timeout_s: float = 10.0,
        max_bytes: int = MAX_WAV_BYTES,
    ) -> None:
        self._base_url = base_url
        self._timeout = timeout_s
        self._max = max_bytes

    def __repr__(self) -> str:
        return "HttpSynthesizer(<speech service>)"

    def synthesize(self, sentence: str) -> bytes:
        parts = urllib.parse.urlsplit(self._base_url())
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
            raise SpeechUnavailable("the speech service is not an http(s) address")
        cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
        kwargs = {"context": ssl.create_default_context()} if parts.scheme == "https" else {}
        body = json.dumps({"text": sentence}).encode()
        try:
            conn = cls(parts.hostname, parts.port, timeout=self._timeout, **kwargs)
            try:
                path = parts.path.rstrip("/") + "/synthesize"
                conn.request("POST", path, body, {"Content-Type": "application/json"})
                resp = conn.getresponse()
                if resp.status != 200:
                    raise SpeechUnavailable(f"the speech service answered HTTP {resp.status}")
                wav = resp.read(self._max + 1)
            finally:
                conn.close()
        except (OSError, http.client.HTTPException):  # TimeoutError is an OSError
            raise SpeechUnavailable("the speech service could not be reached in time") from None
        if len(wav) > self._max:
            raise SpeechUnavailable("the speech service's audio is too large")
        try:
            duration_s(wav)  # a WAV this code can play
        except AudioError:
            raise SpeechUnavailable("the speech service's audio is not usable") from None
        return wav


class PacedSpeaker:
    """Sentence by sentence, in order, with a pause. ``sleep(seconds) -> bool`` waits and returns
    True when interrupted (the default waits on the speaker's own switch, which ``cancel`` sets)."""

    def __init__(
        self,
        synth: Synthesizer,
        sink: AudioSink,
        *,
        speed: float = 1.0,
        pause_s: float = 0.3,
        sleep: Callable[[float], bool] | None = None,
    ) -> None:
        self._synth, self._sink = synth, sink
        self._speed, self._pause = speed, pause_s
        self._wake = threading.Event()
        self._sleep = sleep or self._wake.wait
        self._lock = threading.Lock()
        self._queue: deque[tuple[int, bytes]] = deque()
        self._have = threading.Semaphore(0)
        self._epoch = 0
        self._pending = 0
        self._worker: threading.Thread | None = None

    def speak(self, sentence: str) -> None:
        """Make ``sentence`` and queue it. Raises :class:`SpeechUnavailable`; a sentence whose
        turn was cancelled meanwhile is dropped without a word."""
        with self._lock:
            epoch = self._epoch
        timings = timing.current()
        began = timings.clock() if timings else 0.0
        wav = self._synth.synthesize(sentence)
        if self._speed != 1.0:
            try:
                wav = stretch_wav(wav, self._speed)
            except AudioError:
                raise SpeechUnavailable("the speech service's audio is not usable") from None
        if timings:
            timings.add_synth(timings.clock() - began)
        with self._lock:
            if epoch != self._epoch:
                return
            self._queue.append((epoch, wav))
            self._pending += 1
            if self._worker is None:
                self._worker = threading.Thread(target=self._run, daemon=True)
                self._worker.start()
        self._have.release()

    def busy(self) -> bool:
        with self._lock:
            return self._pending > 0

    def cancel(self) -> None:
        with self._lock:
            self._epoch += 1
            self._pending -= len(self._queue)
            self._queue.clear()
        self._wake.set()
        self._sink.stop()

    def wait_idle(self, timeout: float = 5.0) -> bool:
        """For tests and shutdown: whether everything queued has been played."""
        end = threading.Event()
        for _ in range(int(timeout * 100)):
            if not self.busy():
                return True
            end.wait(0.01)
        return not self.busy()

    def _run(self) -> None:
        first_of = -1  # the epoch whose first sentence has been played
        while True:
            self._have.acquire()
            with self._lock:
                if not self._queue:
                    continue
                epoch, wav = self._queue.popleft()
                if epoch != self._epoch:
                    self._pending -= 1
                    continue
                self._wake.clear()
            try:
                if first_of == epoch and self._pause > 0 and self._sleep(self._pause):
                    continue
                first_of = epoch
                self._sink.play(wav)
                self._sleep(duration_s(wav))
            except Exception:  # a sink that fails must not kill the worker
                pass
            finally:
                with self._lock:
                    self._pending -= 1
