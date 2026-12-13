# SPDX-License-Identifier: Apache-2.0
"""Speech to text behind one interface. The engine is faster-whisper, loaded from the model store's
directory (``stt.model_dir``, a pinned revision, ADR-0023): nothing is fetched at run time, so the
library is told to use local files only. The package is imported when the first window is
transcribed, so a host without it still runs the typed page (the window then answers "not understood").
The model-store entry itself belongs to the deployment step."""

from __future__ import annotations

import threading
from array import array
from typing import Any, Protocol

from homelabnext.parley.audio import pcm16
from homelabnext.parley.settings import Stt

__all__ = ["FasterWhisperTranscriber", "Transcriber", "TranscriberUnavailable"]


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
