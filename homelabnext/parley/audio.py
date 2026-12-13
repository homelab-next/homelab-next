# SPDX-License-Identifier: Apache-2.0
"""Audio as plain code (standard library only): WAV in and out, an energy check, and the speed
setting (``tts.speed``): the speech service's WAV time-stretched without changing its pitch.

The stretch is WSOLA (waveform-similarity overlap-add): Hann-windowed frames of 40 ms are taken
from the input at ``speed`` times the output's pace, each shifted within 10 ms to the place whose
waveform best continues the previous frame, and added at a fixed hop. No dependency; a sentence of
a few seconds takes well under a second. Speed 1.0 returns the audio untouched.
"""

from __future__ import annotations

import io
import math
import wave
from array import array
from operator import mul

__all__ = [
    "MAX_WAV_BYTES",
    "AudioError",
    "duration_s",
    "has_speech",
    "pcm16",
    "read_wav",
    "stretch_wav",
    "write_wav",
]

MAX_WAV_BYTES = 16 << 20
_FRAME_S = 0.04
_SEARCH_S = 0.01
_DECIMATE = 8
_STEP = 4


class AudioError(ValueError):
    """The bytes are not a WAV this code can use (mono, 16-bit PCM)."""


def pcm16(data: bytes) -> array:
    """Signed 16-bit little-endian samples."""
    if len(data) % 2:
        data = data[:-1]
    out = array("h")
    out.frombytes(data)
    if out.itemsize != 2:  # pragma: no cover - every supported platform
        raise AudioError("a 16-bit sample is not 2 bytes here")
    if _big_endian():  # pragma: no cover
        out.byteswap()
    return out


def _big_endian() -> bool:
    return array("h", [1]).tobytes()[0] == 0


def read_wav(data: bytes) -> tuple[int, array]:
    """``(sample rate, samples)`` of a mono 16-bit PCM WAV; :class:`AudioError` otherwise."""
    if len(data) > MAX_WAV_BYTES:
        raise AudioError("the audio is too large")
    try:
        with wave.open(io.BytesIO(data), "rb") as w:
            if w.getnchannels() != 1 or w.getsampwidth() != 2 or w.getcomptype() != "NONE":
                raise AudioError("the audio is not mono 16-bit PCM")
            rate = w.getframerate()
            frames = w.readframes(w.getnframes())
    except (wave.Error, EOFError):
        raise AudioError("the audio is not a WAV file") from None
    if not 8000 <= rate <= 96000 or not frames:
        raise AudioError("the audio has no usable rate or no samples")
    return rate, pcm16(frames)


def write_wav(rate: int, samples: array) -> bytes:
    buf = io.BytesIO()
    out = array("h", samples)
    if _big_endian():  # pragma: no cover
        out.byteswap()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(out.tobytes())
    return buf.getvalue()


def duration_s(data: bytes) -> float:
    rate, samples = read_wav(data)
    return len(samples) / rate


def has_speech(samples: array, rate: int, *, threshold: int = 500, min_ms: int = 120) -> bool:
    """Whether the window held sound: at least ``min_ms`` of 10 ms blocks whose RMS exceeds
    ``threshold`` (of 32768). The stand-in for a trained detector (ADR-0059 decision 3 names one):
    it answers "was anything said", which is all an empty press needs."""
    block = max(1, rate // 100)
    loud = 0
    for i in range(0, len(samples) - block + 1, block):
        seg = samples[i : i + block]
        if math.sqrt(sum(map(mul, seg, seg)) / block) > threshold:
            loud += 1
    return loud * 10 >= min_ms


def stretch(samples: array, rate: int, speed: float) -> array:
    """``samples`` played ``speed`` times as fast (2.0 is half as long), the pitch kept."""
    n = len(samples)
    frame = int(rate * _FRAME_S) // 2 * 2
    hop = frame // 2
    if speed == 1.0 or n < 3 * frame:
        return array("h", samples)
    tol = int(rate * _SEARCH_S)
    window = [0.5 - 0.5 * math.cos(2 * math.pi * i / frame) for i in range(frame)]
    total = int(n / speed)
    out = [0.0] * (total + frame)
    weight = [0.0] * (total + frame)
    prev = 0
    k = 0
    while True:
        out_pos = k * hop
        nominal = int(out_pos * speed)
        if out_pos >= total or nominal > n - frame:
            break
        if k == 0:
            pos = 0
        else:
            target = samples[prev + hop : prev + hop + frame : _DECIMATE]
            lo, hi = max(0, nominal - tol), min(n - frame, nominal + tol)
            pos, best = nominal if lo <= nominal <= hi else lo, -math.inf
            for c in range(lo, hi + 1, _STEP):
                cand = samples[c : c + frame : _DECIMATE]
                energy = sum(map(mul, cand, cand))
                score = sum(map(mul, cand, target)) / math.sqrt(energy + 1.0)
                if score > best:
                    best, pos = score, c
        for i in range(frame):
            out[out_pos + i] += samples[pos + i] * window[i]
            weight[out_pos + i] += window[i]
        prev = pos
        k += 1
    return array(
        "h",
        (
            max(-32768, min(32767, round(v / max(w, 1e-3))))
            for v, w in zip(out[:total], weight, strict=False)
        ),
    )


def stretch_wav(data: bytes, speed: float) -> bytes:
    """A WAV at ``speed`` times the pace, same rate and pitch; ``speed`` 1.0 returns ``data``."""
    if speed == 1.0:
        return data
    rate, samples = read_wav(data)
    return write_wav(rate, stretch(samples, rate, speed))
