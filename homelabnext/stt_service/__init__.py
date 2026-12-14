# SPDX-License-Identifier: Apache-2.0
"""The speech-to-text service PARLEY may use instead of its in-process engine (``docs/stt-service.md``).

``python -m homelabnext.stt_service`` loads faster-whisper once and answers ``POST /transcribe``
(a mono 16-bit 16 kHz WAV in, ``{"text", "duration_ms"}`` out) and ``GET /health``. The engine is
imported only when the model is loaded, so the contract is tested without it. Neither audio nor a
transcript is logged or written: the log holds sizes and timings.
"""
