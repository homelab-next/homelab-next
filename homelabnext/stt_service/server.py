# SPDX-License-Identifier: Apache-2.0
"""The HTTP service (standard library): one transcription at a time on the one loaded model.

* ``POST /transcribe``, ``Content-Type: audio/wav``, a mono 16-bit PCM WAV at 16 kHz of at most
  :data:`MAX_BODY_BYTES` (30 s and a header). 200 ``{"text": str, "duration_ms": int}`` (the
  duration is the transcription's own time). 400 for a body that is not such a WAV, 411 with no
  ``Content-Length``, 413 over the cap, 415 for another content type, 503 while the model is still
  loading or when :attr:`Config.max_pending` requests are already in (one running, the rest
  waiting; ``Retry-After`` is set), 500 when the engine fails (fixed text).
* ``GET /health``: 200 ``{"status": "ok", "ready": bool}``; it never calls the model.

The log holds the sizes and timings of a request and nothing the person said.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from homelabnext._http_body import checked_length
from homelabnext.parley.audio import AudioError, read_wav
from homelabnext.parley.settings import Stt
from homelabnext.parley.stt import LocalTranscriber, Transcriber

#: the default listen address: loopback (the site opens it with STT_HOST)
_LOOPBACK = str(ipaddress.IPv4Address(0x7F000001))

__all__ = ["MAX_BODY_BYTES", "RATE", "ApiError", "Config", "Service", "main", "make_handler"]

RATE = 16000
#: 30 s of 16 kHz 16-bit mono is 960000 bytes; the header and a little slack
MAX_BODY_BYTES = 1 << 20
DEFAULT_MAX_PENDING = 2
HANDLER_TIMEOUT_S = 30.0
_LOG_ESCAPES = {i: f"\\x{i:02x}" for i in [*range(32), *range(127, 160)]}
_LOG_ESCAPES[ord("\\")] = "\\\\"


class ApiError(Exception):
    def __init__(self, status: int, message: str, headers: Mapping[str, str] | None = None) -> None:
        super().__init__(f"{status} {message}")
        self.status, self.message, self.headers = status, message, dict(headers or {})


@dataclass(frozen=True)
class Config:
    model_dir: str
    device: str = "cuda"
    compute_type: str = "float16"
    language: str = "en"
    host: str = (
        _LOOPBACK  # loopback unless the site opens it (STT_HOST), behind the host's firewall
    )
    port: int = 8092
    max_pending: int = DEFAULT_MAX_PENDING

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Config:
        model_dir = env.get("STT_MODEL_DIR", "")
        if not model_dir.startswith("/") or ".." in model_dir.split("/"):
            raise ValueError("STT_MODEL_DIR is not set to an absolute path")
        device = env.get("STT_DEVICE", "cuda")
        if device not in ("cpu", "cuda"):
            raise ValueError("STT_DEVICE must be cpu or cuda")
        compute = env.get("STT_COMPUTE_TYPE", "float16" if device == "cuda" else "int8")
        language = env.get("STT_LANGUAGE", "en")
        if not re.fullmatch(r"[A-Za-z0-9_]{1,32}", compute):
            raise ValueError("STT_COMPUTE_TYPE must be a plain name")
        if not (language.isalpha() and 2 <= len(language) <= 3):
            raise ValueError("STT_LANGUAGE must be a language code such as en")
        port = int(env.get("STT_PORT", "8092"))
        pending = int(env.get("STT_MAX_PENDING", str(DEFAULT_MAX_PENDING)))
        if not 1 <= port <= 65535 or pending < 1:
            raise ValueError("STT_PORT must be 1..65535 and STT_MAX_PENDING 1 or more")
        return cls(
            model_dir, device, compute, language, env.get("STT_HOST", _LOOPBACK), port, pending
        )


class Service:
    """The routes, independent of the socket (the tests call these)."""

    def __init__(
        self,
        model: Transcriber,
        max_pending: int = DEFAULT_MAX_PENDING,
        clock: Callable[[], float] = time.monotonic,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self._model = model
        self._clock = clock
        self._log = log or (lambda line: sys.stderr.write(line + "\n"))
        self._slots = threading.BoundedSemaphore(max_pending)
        self._run = threading.Lock()  # one transcription at a time
        self.ready = threading.Event()

    def health(self) -> dict[str, Any]:
        return {"status": "ok", "ready": self.ready.is_set()}

    def transcribe(self, body: bytes, content_type: str) -> dict[str, Any]:
        if content_type.split(";")[0].strip().lower() != "audio/wav":
            raise ApiError(415, "Content-Type must be audio/wav")
        try:
            rate, samples = read_wav(body)
        except AudioError:
            raise ApiError(400, "the body is not a mono 16-bit PCM WAV") from None
        if rate != RATE:
            raise ApiError(400, f"the sample rate must be {RATE} Hz")
        if not self.ready.is_set():
            raise ApiError(503, "the model is still loading", {"Retry-After": "5"})
        if not self._slots.acquire(blocking=False):
            raise ApiError(503, "busy", {"Retry-After": "1"})
        try:
            with self._run:
                began = self._clock()
                try:
                    text = self._model.transcribe(samples.tobytes(), rate)
                except Exception as exc:  # fixed text out; the class name only, never a message
                    self._log(f"stt: engine failed ({type(exc).__name__})")
                    raise ApiError(500, "the engine failed") from None
                took_ms = round((self._clock() - began) * 1000)
        finally:
            self._slots.release()
        self._log(
            f"stt: transcribed bytes={len(body)} audio_ms={round(len(samples) / rate * 1000)} "
            f"took_ms={took_ms}"
        )
        return {"text": text, "duration_ms": took_ms}


def make_handler(
    service: Service, timeout_s: float = HANDLER_TIMEOUT_S
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "stt"
        timeout = timeout_s  # a client that stalls frees its thread

        def log_message(self, fmt: str, *args: Any) -> None:
            # the request line holds a method and a path, never the body; control characters escaped
            sys.stderr.write(f"{self.address_string()} - {(fmt % args).translate(_LOG_ESCAPES)}\n")

        def _json(self, status: int, doc: Any, headers: Mapping[str, str] | None = None) -> None:
            body = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _path(self) -> str:
            return self.path.split("?", 1)[0]

        def do_GET(self) -> None:
            if self._path() == "/health":
                self._json(200, service.health())
            elif self._path() == "/transcribe":
                self._json(405, {"detail": "Method Not Allowed"})
            else:
                self._json(404, {"detail": "Not Found"})

        def do_POST(self) -> None:
            if self._path() == "/health":
                self._json(405, {"detail": "Method Not Allowed"})
                return
            if self._path() != "/transcribe":
                self._json(404, {"detail": "Not Found"})
                return
            length = checked_length(self, MAX_BODY_BYTES)
            if length is None:
                return
            ctype = self.headers.get("Content-Type", "")
            if ctype.split(";")[0].strip().lower() != "audio/wav":
                self._json(415, {"detail": "Content-Type must be audio/wav"})
                self.close_connection = True
                return
            try:
                body = self.rfile.read(length)
            except OSError:
                self.close_connection = True
                return
            try:
                self._json(200, service.transcribe(body, ctype))
            except ApiError as exc:
                self._json(exc.status, {"detail": exc.message}, exc.headers)

    return Handler


def serve(env: Mapping[str, str]) -> None:
    config = Config.from_env(env)
    model = LocalTranscriber(
        Stt(config.model_dir, "", config.device, config.compute_type), config.language
    )
    service = Service(model, config.max_pending)

    def load() -> None:
        try:
            model.load()
        except Exception as exc:  # the weights or the engine are not there
            sys.stderr.write(f"stt: the model did not load ({type(exc).__name__})\n")
            return
        service.ready.set()
        sys.stderr.write("stt: model loaded\n")

    threading.Thread(target=load, daemon=True).start()
    httpd = ThreadingHTTPServer((config.host, config.port), make_handler(service))
    httpd.daemon_threads = True
    sys.stderr.write(f"stt: serving on :{config.port} ({config.device}, {config.compute_type})\n")
    httpd.serve_forever()


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args != ["serve"]:
        sys.stderr.write("usage: python -m homelabnext.stt_service [serve]\n")
        return 2
    try:
        serve(os.environ if env is None else env)
    except ValueError as exc:
        sys.stderr.write(f"stt: {exc}\n")
        return 2
    return 0
