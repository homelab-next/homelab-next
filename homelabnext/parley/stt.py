# SPDX-License-Identifier: Apache-2.0
"""Speech to text behind one interface. The engine is faster-whisper, loaded from the model store's
directory (``stt.model_dir``, a pinned revision, ADR-0023): nothing is fetched at run time, so the
library is told to use local files only. The package is imported when the first window is
transcribed, so a host without it still runs the typed page (the window then answers "not understood").
The model-store entry itself belongs to the deployment step."""

from __future__ import annotations

import http.client
import json
import ssl
import threading
import urllib.parse
from array import array
from collections.abc import Callable
from typing import Any, Protocol

from homelabnext.parley.audio import pcm16, write_wav
from homelabnext.parley.settings import Stt

__all__ = [
    "FasterWhisperTranscriber",
    "HttpTranscriber",
    "LocalTranscriber",
    "Transcriber",
    "TranscriberUnavailable",
]


class TranscriberUnavailable(Exception):
    """The engine or its weights are not there. Fixed text only."""


class Transcriber(Protocol):
    """One talk window's 16 kHz mono 16-bit PCM in, the words out (empty when none)."""

    def transcribe(self, pcm: bytes, rate: int) -> str: ...


class FasterWhisperTranscriber:
    def __init__(self, cfg: Stt, language: str = "en") -> None:
        self._cfg = cfg
        self._language = language
        self._model: Any = None
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "FasterWhisperTranscriber(<model store>)"

    def _load(self) -> Any:
        with self._lock:
            if self._model is None:
                try:
                    from faster_whisper import WhisperModel  # type: ignore[import-not-found]

                    self._model = WhisperModel(
                        self._cfg.model_dir,
                        device=self._cfg.device,
                        compute_type=self._cfg.compute_type,
                        local_files_only=True,
                    )
                except Exception:
                    raise TranscriberUnavailable(
                        "the speech-to-text engine is not available"
                    ) from None
            return self._model

    def load(self) -> None:
        """Load the model now (the speech-to-text service does this once at start)."""
        self._load()

    def transcribe(self, pcm: bytes, rate: int) -> str:
        samples: array = pcm16(pcm)
        floats = [s / 32768.0 for s in samples]
        try:
            import numpy  # type: ignore[import-not-found]

            audio = numpy.asarray(floats, dtype="float32")
        except ImportError:
            raise TranscriberUnavailable("the speech-to-text engine is not available") from None
        segments, _info = self._load().transcribe(audio, language=self._language)
        return " ".join(seg.text.strip() for seg in segments).strip()


#: the most text the service may answer with (a 30 s window is a few hundred characters)
MAX_ANSWER_BYTES = 64 << 10


#: the in-process engine under a name that names the slot (the speech-to-text service uses it)
LocalTranscriber = FasterWhisperTranscriber


class HttpTranscriber:
    """The speech-to-text service's ``POST /transcribe`` (the turn's WAV in, ``{"text": ...}`` out).
    The address is asked for on every call (``base_url``), so the registry stays the one source; no
    key is carried. Any failure is :class:`TranscriberUnavailable` with fixed text."""

    def __init__(self, base_url: Callable[[], str], *, timeout_s: float = 5.0) -> None:
        self._base_url = base_url
        self._timeout = timeout_s

    def __repr__(self) -> str:
        return "HttpTranscriber(<speech-to-text service>)"

    def _request(self, method: str, path: str, body: bytes | None, ctype: str | None) -> bytes:
        parts = urllib.parse.urlsplit(self._base_url())
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
            raise TranscriberUnavailable("the speech-to-text service is not an http(s) address")
        cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
        kwargs = {"context": ssl.create_default_context()} if parts.scheme == "https" else {}
        try:
            conn = cls(parts.hostname, parts.port, timeout=self._timeout, **kwargs)
            try:
                headers = {"Content-Type": ctype} if ctype else {}
                conn.request(method, parts.path.rstrip("/") + path, body, headers)
                resp = conn.getresponse()
                if resp.status != 200:
                    raise TranscriberUnavailable(
                        f"the speech-to-text service answered HTTP {resp.status}"
                    )
                data = resp.read(MAX_ANSWER_BYTES + 1)
            finally:
                conn.close()
        except (OSError, http.client.HTTPException):  # TimeoutError is an OSError
            raise TranscriberUnavailable(
                "the speech-to-text service could not be reached in time"
            ) from None
        if len(data) > MAX_ANSWER_BYTES:
            raise TranscriberUnavailable("the speech-to-text service's answer is too large")
        return data

    def transcribe(self, pcm: bytes, rate: int) -> str:
        wav = write_wav(rate, pcm16(pcm))
        data = self._request("POST", "/transcribe", wav, "audio/wav")
        try:
            doc = json.loads(data)
            text = doc["text"]
        except (ValueError, KeyError, TypeError):
            raise TranscriberUnavailable(
                "the speech-to-text service's answer is not usable"
            ) from None
        if not isinstance(text, str):
            raise TranscriberUnavailable("the speech-to-text service's answer is not usable")
        return text.strip()

    def check(self) -> None:
        """``GET /health``: raises :class:`TranscriberUnavailable` unless the service answers ok
        (``--check`` of the command; no audio is sent)."""
        data = self._request("GET", "/health", None, None)
        try:
            ok = json.loads(data).get("status") == "ok"
        except (ValueError, AttributeError):
            ok = False
        if not ok:
            raise TranscriberUnavailable("the speech-to-text service is not healthy")
