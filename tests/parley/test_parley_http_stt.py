# SPDX-License-Identifier: Apache-2.0
"""PARLEY's speech-to-text service client: the turn's WAV posted, the text returned, every failure
:class:`TranscriberUnavailable`; the ``stt.service`` setting and the wiring that selects it."""

from __future__ import annotations

import dataclasses
import io
import json
import threading
import wave
from http.server import BaseHTTPRequestHandler
from typing import ClassVar

import pytest
from parley_fakes import LOOP, Serving, resolver, settings

from homelabnext.parley import cli
from homelabnext.parley.service import build_speech
from homelabnext.parley.settings import SettingsError, Stt, load_settings
from homelabnext.parley.stt import HttpTranscriber, LocalTranscriber, TranscriberUnavailable

PCM = b"\x01\x00\xff\xff" * 8000  # 0.5 s at 16 kHz


class FakeStt(BaseHTTPRequestHandler):
    mode: ClassVar[str] = "ok"
    seen: ClassVar[list[tuple[str, str, bytes, dict[str, str]]]] = []

    def log_message(self, *_a):
        pass

    def _answer(self, status, body=b"", ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.seen.append(("GET", self.path, b"", dict(self.headers)))
        if self.mode == "unhealthy":
            self._answer(200, b'{"status": "loading"}')
        elif self.mode == "down":
            self._answer(500)
        else:
            self._answer(200, b'{"status": "ok", "ready": true}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.seen.append(("POST", self.path, body, dict(self.headers)))
        if self.mode == "down":
            self._answer(500)
        elif self.mode == "busy":
            self._answer(503, b'{"detail": "busy"}')
        elif self.mode == "garbage":
            self._answer(200, b"<html>")
        elif self.mode == "notext":
            self._answer(200, b'{"text": 5}')
        elif self.mode == "huge":
            self._answer(200, b'{"text": "' + b"a" * 100_000 + b'"}')
        elif self.mode == "stall":
            threading.Event().wait(2)
        else:
            self._answer(
                200, json.dumps({"text": "  two jobs queued ", "duration_ms": 80}).encode()
            )


@pytest.fixture
def stt_service():
    cls = type("Fake", (FakeStt,), {"mode": "ok", "seen": []})
    srv = Serving(cls)
    yield srv, cls
    srv.stop()


def test_the_window_is_posted_as_a_wav_and_the_text_comes_back(stt_service):
    srv, cls = stt_service
    assert HttpTranscriber(lambda: srv.url).transcribe(PCM, 16000) == "two jobs queued"
    ((method, path, body, headers),) = cls.seen
    assert (method, path, headers["Content-Type"]) == ("POST", "/transcribe", "audio/wav")
    with wave.open(io.BytesIO(body)) as w:
        assert (w.getnchannels(), w.getsampwidth(), w.getframerate()) == (1, 2, 16000)
        assert w.readframes(w.getnframes()) == PCM
    assert "Authorization" not in headers and "Cookie" not in headers


@pytest.mark.parametrize("mode", ["down", "busy", "garbage", "notext", "huge", "stall"])
def test_a_service_that_fails_is_transcriber_unavailable(stt_service, mode):
    srv, cls = stt_service
    cls.mode = mode
    with pytest.raises(TranscriberUnavailable):
        HttpTranscriber(lambda: srv.url, timeout_s=0.3).transcribe(PCM, 16000)


def test_a_closed_port_and_a_bad_address_are_transcriber_unavailable():
    for url in (f"http://{LOOP}:9", "ftp://example.test", "not a url", f"http://u:p@{LOOP}:9"):
        with pytest.raises(TranscriberUnavailable):
            HttpTranscriber(lambda url=url: url, timeout_s=0.3).transcribe(PCM, 16000)


def test_the_health_check_asks_health_and_sends_no_audio(stt_service):
    srv, cls = stt_service
    HttpTranscriber(lambda: srv.url).check()
    assert [(m, p, b) for m, p, b, _h in cls.seen] == [("GET", "/health", b"")]
    cls.mode = "unhealthy"
    with pytest.raises(TranscriberUnavailable):
        HttpTranscriber(lambda: srv.url).check()
    cls.mode = "down"
    with pytest.raises(TranscriberUnavailable):
        HttpTranscriber(lambda: srv.url).check()


# ---------------------------------------------------------------------------- the setting and wiring
def doc(tmp_path, stt):
    return {
        "listen_host": LOOP, "listen_port": 8765, "user": "operator",
        "llm": {"service": "engine-a", "model": "m", "api_key_file": str(tmp_path / "k")},
        "servers": {"cases": {"url": f"http://{LOOP}:9/mcp", "tools": ["list_cases"]}},
        "stt": stt,
    }  # fmt: skip


def write(tmp_path, d):
    import yaml

    p = tmp_path / "parley.yml"
    p.write_text(yaml.safe_dump(d))
    return p


def test_stt_service_is_a_registry_row_with_no_local_keys(tmp_path):
    s = load_settings(write(tmp_path, doc(tmp_path, {"service": "parley-stt", "timeout_s": 8})))
    assert s.stt == Stt(service="parley-stt", timeout_s=8.0) and s.stt.model_dir == ""
    for bad in (
        {"service": "a b"}, {"service": 5}, {"service": "parley-stt", "model_dir": "/m"},
        {"service": "parley-stt", "revision": "a" * 40}, {"service": "parley-stt", "device": "cpu"},
        {"service": "parley-stt", "timeout_s": 0},
    ):  # fmt: skip
        with pytest.raises(SettingsError):
            load_settings(write(tmp_path, doc(tmp_path, bad)))
    local = {"model_dir": "/srv/models/stt", "revision": "a" * 40}
    assert load_settings(write(tmp_path, doc(tmp_path, local))).stt.service is None


def test_the_service_is_chosen_only_when_named(tmp_path, stt_service):
    srv, _cls = stt_service
    base = settings(tmp_path, {})
    assert build_speech(base, resolver())[1] is None
    local = dataclasses.replace(base, stt=Stt("/srv/models/stt", "a" * 40))
    assert isinstance(build_speech(local, resolver())[1], LocalTranscriber)
    named = dataclasses.replace(base, stt=Stt(service="parley-stt", timeout_s=2.0))
    stt = build_speech(named, resolver(**{"parley-stt": srv.url}))[1]
    assert isinstance(stt, HttpTranscriber)  # the address came from the registry's override
    assert stt.transcribe(PCM, 16000) == "two jobs queued"
    unresolved = build_speech(named, resolver())[1]
    with pytest.raises(TranscriberUnavailable):
        unresolved.transcribe(PCM, 16000)


def test_check_asks_the_service_health_and_fails_when_it_is_down(
    tmp_path, stt_service, monkeypatch
):
    srv, cls = stt_service
    d = doc(tmp_path, {"service": "parley-stt"})
    (tmp_path / "k").write_text("sk-" + "p" * 30)
    (tmp_path / "k").chmod(0o600)
    cfg = write(tmp_path, d)
    monkeypatch.setenv("HNX_ENDPOINT_PARLEY_STT", srv.url)
    # the grants and the model are other checks' business: a started PARLEY is stubbed
    stub = type("P", (), {"tool_names": ("a",), "delivery_state": lambda self: "off"})()
    monkeypatch.setattr(cli, "build", lambda *_a, **_k: stub)
    assert cli.main(["--config", str(cfg), "--check"]) == 0
    assert any(p == "/health" for _m, p, _b, _h in cls.seen)
    cls.mode = "down"
    assert cli.main(["--config", str(cfg), "--check"]) == 100
