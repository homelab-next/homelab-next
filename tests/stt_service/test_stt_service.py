# SPDX-License-Identifier: Apache-2.0
"""The speech-to-text service over a real loopback socket with a fake model: health, a transcription,
the refusals (size, type, shape), a busy service, and that no audio or words reach the log."""

from __future__ import annotations

import http.client
import io
import ipaddress
import json
import threading
import wave
from http.server import ThreadingHTTPServer

import pytest

from homelabnext.stt_service import server

LOOP = str(ipaddress.IPv4Address(0x7F000001))
WORDS = "zebra quartz"  # what the fake model "hears": must never reach a log


def wav(seconds: float = 0.5, rate: int = server.RATE, width: int = 2, channels: int = 1) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(width)
        w.setframerate(rate)
        w.writeframes(b"\x01\x02" * int(seconds * rate) * channels * (width // 2))
    return buf.getvalue()


class FakeModel:
    def __init__(self):
        self.calls: list[tuple[int, int]] = []
        self.gate: threading.Event | None = None
        self.entered = threading.Event()
        self.fail = False

    def transcribe(self, pcm: bytes, rate: int) -> str:
        self.calls.append((len(pcm), rate))
        self.entered.set()
        if self.gate:
            self.gate.wait(5)
        if self.fail:
            raise RuntimeError(WORDS)  # a message that holds the words
        return WORDS


class Rig:
    def __init__(self, model, max_pending=2, ready=True):
        self.log: list[str] = []
        ticks = iter(x * 0.25 for x in range(1000))
        self.service = server.Service(
            model, max_pending, clock=lambda: next(ticks), log=self.log.append
        )
        if ready:
            self.service.ready.set()
        self.httpd = ThreadingHTTPServer((LOOP, 0), server.make_handler(self.service, 2.0))
        self.httpd.daemon_threads = True
        self.httpd.handle_error = lambda *_a: None
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()

    def call(self, method, path, body=None, ctype="audio/wav", length=None):
        conn = http.client.HTTPConnection(LOOP, self.httpd.server_address[1], timeout=5)
        headers = {"Content-Type": ctype} if ctype else {}
        if length is not None:
            headers["Content-Length"] = str(length)
        try:
            conn.request(method, path, body, headers)
            r = conn.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            conn.close()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)


@pytest.fixture
def rig():
    model = FakeModel()
    r = Rig(model)
    r.model = model
    yield r
    r.stop()


def test_health_never_calls_the_model_and_says_when_it_is_ready():
    model = FakeModel()
    r = Rig(model, ready=False)
    try:
        status, _h, body = r.call("GET", "/health")
        assert (status, json.loads(body)) == (200, {"status": "ok", "ready": False})
        r.service.ready.set()
        assert json.loads(r.call("GET", "/health")[2]) == {"status": "ok", "ready": True}
        assert model.calls == []
    finally:
        r.stop()


def test_a_wav_is_answered_with_the_text_and_the_time(rig):
    status, headers, body = rig.call("POST", "/transcribe", wav(0.5))
    assert status == 200 and headers["Content-Type"] == "application/json"
    assert json.loads(body) == {"text": WORDS, "duration_ms": 250}
    assert rig.model.calls == [(16000, 16000)]  # 0.5 s of 16-bit samples
    assert rig.call("POST", "/transcribe", wav(), ctype="audio/wav; charset=x")[0] == 200


def test_refusals(rig):
    # refused on the declared length, before the body is read (so none is sent)
    assert rig.call("POST", "/transcribe", b"x", length=server.MAX_BODY_BYTES + 1)[0] == 413
    assert rig.call("POST", "/transcribe", wav(), ctype="application/json")[0] == 415
    assert rig.call("POST", "/transcribe", wav(), ctype=None)[0] == 415
    assert rig.call("POST", "/transcribe", b"not a wav")[0] == 400
    assert rig.call("POST", "/transcribe", wav(rate=8000))[0] == 400
    assert rig.call("POST", "/transcribe", wav(channels=2))[0] == 400
    assert rig.call("POST", "/transcribe", wav(width=4))[0] == 400
    assert rig.call("GET", "/transcribe")[0] == 405
    assert rig.call("POST", "/health", b"x")[0] == 405
    assert rig.call("GET", "/other")[0] == 404
    assert rig.model.calls == []


def test_thirty_seconds_fit_under_the_cap(rig):
    assert len(wav(30.0)) <= server.MAX_BODY_BYTES
    assert rig.call("POST", "/transcribe", wav(30.0))[0] == 200


def test_not_ready_is_503_with_retry_after():
    r = Rig(FakeModel(), ready=False)
    try:
        status, headers, _b = r.call("POST", "/transcribe", wav())
        assert status == 503 and headers["Retry-After"]
    finally:
        r.stop()


def test_a_full_queue_answers_503_busy_and_the_running_job_finishes():
    model = FakeModel()
    model.gate = threading.Event()
    r = Rig(model, max_pending=1)
    try:
        first: list[int] = []
        t = threading.Thread(target=lambda: first.append(r.call("POST", "/transcribe", wav())[0]))
        t.start()
        assert model.entered.wait(5)
        status, headers, body = r.call("POST", "/transcribe", wav())
        assert status == 503 and headers["Retry-After"] and json.loads(body) == {"detail": "busy"}
        model.gate.set()
        t.join(5)
        assert first == [200]
        assert r.call("POST", "/transcribe", wav())[0] == 200  # the slot is free again
    finally:
        model.gate.set()
        r.stop()


def test_an_engine_failure_is_500_with_fixed_text(rig):
    rig.model.fail = True
    status, _h, body = rig.call("POST", "/transcribe", wav())
    assert status == 500 and json.loads(body) == {"detail": "the engine failed"}
    assert WORDS not in body.decode()


def test_the_log_holds_sizes_and_timings_and_never_the_audio_or_the_words(rig, capsys):
    audio = wav(0.5)
    rig.call("POST", "/transcribe", audio)
    rig.model.fail = True
    rig.call("POST", "/transcribe", audio)
    lines = rig.log + capsys.readouterr().err.splitlines()
    assert f"stt: transcribed bytes={len(audio)} audio_ms=500 took_ms=250" in lines
    assert "stt: engine failed (RuntimeError)" in lines
    blob = "\n".join(lines)
    assert WORDS not in blob and "zebra" not in blob


def test_nothing_is_written_to_disk(rig, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    rig.call("POST", "/transcribe", wav())
    assert list(tmp_path.iterdir()) == []


def test_config_from_the_environment():
    c = server.Config.from_env({"STT_MODEL_DIR": "/srv/models/stt"})
    assert (c.device, c.compute_type, c.language, c.port) == ("cuda", "float16", "en", 8092)
    c = server.Config.from_env(
        {"STT_MODEL_DIR": "/m", "STT_DEVICE": "cpu", "STT_PORT": "9000", "STT_MAX_PENDING": "3"}
    )
    assert (c.compute_type, c.port, c.max_pending) == ("int8", 9000, 3)
    for bad in (
        {},
        {"STT_MODEL_DIR": "rel"},
        {"STT_MODEL_DIR": "/a/../b"},
        {"STT_MODEL_DIR": "/m", "STT_DEVICE": "tpu"},
        {"STT_MODEL_DIR": "/m", "STT_COMPUTE_TYPE": "a b"},
        {"STT_MODEL_DIR": "/m", "STT_LANGUAGE": "english"},
        {"STT_MODEL_DIR": "/m", "STT_PORT": "0"},
        {"STT_MODEL_DIR": "/m", "STT_MAX_PENDING": "0"},
    ):
        with pytest.raises(ValueError):
            server.Config.from_env(bad)


def test_main_refuses_a_bad_environment_and_arguments(capsys):
    assert server.main([], {}) == 2
    assert server.main(["check"], {"STT_MODEL_DIR": "/m"}) == 2
