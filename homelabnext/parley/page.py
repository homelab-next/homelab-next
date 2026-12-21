# SPDX-License-Identifier: Apache-2.0
"""The loopback page: a typed question in, a plain answer out (ADR-0059 decision 3, the typed
fallback), and push-to-talk over one WebSocket (``/ws``, decisions 2 to 4).

* It binds one loopback address, or, with ``public_url`` in the settings, the one guest address
  the edge reaches (a firewall admits the edge only): the sign-on is the edge's, not its own.
* ``GET /`` serves a fixed page, ``/page.js`` and ``/page.css`` its two assets; ``POST /ask`` takes
  ``{"question": "..."}`` (``Content-Type: application/json``, at most 4 KiB, a question of at most
  ``question_chars`` printable characters) and answers ``{"answer": "...", "notes": [...]}``.
* A request whose ``Host`` is not this listener's own address (behind the edge: the public
  name) is refused (a name that resolves to loopback from another site must not reach it), and so
  is one whose ``Origin`` is not the page's own origin (``http://`` plus the ``Host``; behind the
  edge: ``public_url``, scheme included, so ``http://`` there and any other name are refused); every answer carries ``Cache-Control: no-store``, ``nosniff`` and a content security
  policy that allows scripts and styles from the page's own origin only (no inline code, no
  image, no frame, no outbound connection).
* ``GET /health`` answers ``{"status": "ok"}`` to any ``Host`` (the monitor reaches the guest by
  address; it holds no data and opens no socket).
* Every string the page shows, the model's included, is set as a text node, never as markup. The
  answer is what was said (the speech gate's text, the case read-back first); the detail panel is
  the turn's tool results rendered by code (ADR-0059 decision 11), only when the gate said they are
  on the screen.
* ``GET /ws`` upgrades to a WebSocket only when the sign-on identity header the edge sets
  (:data:`homelabnext.edge_identity.IDENTITY_HEADERS`) is present and plain, and ``Origin`` is the
  page's own origin (above); otherwise it is refused before anything is read. That username is the ``user``
  of every record of the connection. Text frames carry ``talk_start``, ``talk_stop`` and ``ask``
  (JSON) in and events out; binary frames carry 16 kHz mono 16-bit microphone audio in (only
  heard inside a talk window, see :mod:`.talk`) and one WAV per sentence out (:mod:`.speech`).
* An error answers a fixed phrase and never echoes the request or any server's words. One question
  runs at a time.
"""

from __future__ import annotations

import contextlib
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from homelabnext.edge_identity import IDENTITY_HEADERS
from homelabnext.parley.agent import Answer, Parley, plain
from homelabnext.parley.cancel import Cancel
from homelabnext.parley.gate import GatedSpeech
from homelabnext.parley.settings import Settings
from homelabnext.parley.speech import PacedSpeaker, Synthesizer
from homelabnext.parley.stt import Transcriber
from homelabnext.parley.talk import Conversation
from homelabnext.parley.ws import WebSocket, WebSocketError, check_upgrade

__all__ = ["MAX_BODY", "make_server"]

MAX_BODY = 4096
_USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
IDLE_POLL_S = 1.0
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_HTML = b"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>PARLEY</title>
<link rel="stylesheet" href="/page.css"></head>
<body><h1>PARLEY</h1>
<p id="notes"></p>
<p><button id="talk" type="button" disabled>Hold to talk</button>
<span id="talkstate" role="status"></span></p>
<form id="ask"><label for="q">Ask about the lab (read only)</label>
<input id="q" type="text" autocomplete="off" maxlength="1000">
<button id="go" type="submit">Ask</button></form>
<p id="status" role="status"></p>
<pre id="answer"></pre>
<h2 id="dh" hidden>Details</h2>
<pre id="details"></pre>
<script src="/page.js"></script><script src="/talk.js"></script></body></html>
"""
_JS = b"""'use strict';
var form = document.getElementById('ask'), box = document.getElementById('q');
var out = document.getElementById('answer'), status = document.getElementById('status');
var notes = document.getElementById('notes');
var details = document.getElementById('details'), dh = document.getElementById('dh');
function show(el, text) { el.textContent = String(text); }
form.addEventListener('submit', function (ev) {
  ev.preventDefault();
  var q = box.value;
  if (!q.trim()) { return; }
  show(status, 'Thinking...'); show(out, ''); show(details, ''); dh.hidden = true;
  fetch('/ask', {method: 'POST', headers: {'Content-Type': 'application/json'},
                 body: JSON.stringify({question: q}), credentials: 'same-origin'})
    .then(function (r) { return r.json(); })
    .then(function (d) {
      show(out, d.answer || d.error || ''); show(status, '');
      show(notes, (d.notes || []).join(' '));
      show(details, d.details || ''); dh.hidden = !d.details;
    })
    .catch(function () { show(status, 'The page could not be reached.'); });
});
"""
_TALK_JS = b"""'use strict';
(function () {
var talkBtn = document.getElementById('talk'), talkState = document.getElementById('talkstate');
var out = document.getElementById('answer'), notes = document.getElementById('notes');
var details = document.getElementById('details'), dh = document.getElementById('dh');
var box = document.getElementById('q');
var cfg = {key: 'Space'}, sock = null, mic = null, talking = false, listening = false;
var player = null, playAt = 0, playing = [];
function say(el, text) { el.textContent = String(text); }
function send(obj) { if (sock && sock.readyState === 1) { sock.send(JSON.stringify(obj)); } }
function stopPlaying() {
  playing.forEach(function (n) { try { n.stop(); } catch (e) { /* already ended */ } });
  playing = []; playAt = 0;
}
function play(buf) {
  player = player || new AudioContext();
  player.decodeAudioData(buf).then(function (audio) {
    var node = player.createBufferSource();
    node.buffer = audio; node.connect(player.destination);
    playAt = Math.max(playAt, player.currentTime);
    node.start(playAt); playAt += audio.duration; playing.push(node);
  });
}
function setTrack(on) {
  if (mic) { mic.stream.getAudioTracks().forEach(function (t) { t.enabled = on; }); }
}
function micStart() {
  if (mic) { return Promise.resolve(); }
  return navigator.mediaDevices.getUserMedia({audio: {channelCount: 1}}).then(function (stream) {
    var ctx = new AudioContext({sampleRate: 16000});
    var src = ctx.createMediaStreamSource(stream);
    var proc = ctx.createScriptProcessor(4096, 1, 1);
    proc.onaudioprocess = function (ev) {
      if (!listening || !sock || sock.readyState !== 1) { return; }
      var f = ev.inputBuffer.getChannelData(0), pcm = new Int16Array(f.length);
      for (var i = 0; i < f.length; i++) { pcm[i] = Math.max(-1, Math.min(1, f[i])) * 32767; }
      sock.send(pcm.buffer);
    };
    src.connect(proc); proc.connect(ctx.destination);
    mic = {stream: stream, ctx: ctx};
    setTrack(false);
  });
}
function pressStart() {
  if (talking || !sock) { return; }
  talking = true;
  micStart().then(function () {
    if (!talking) { return; }
    setTrack(true); listening = true; send({type: 'talk_start'});
  }).catch(function () { talking = false; say(talkState, 'The microphone is not available.'); });
}
function pressEnd() {
  if (!talking) { return; }
  talking = false; listening = false; setTrack(false); send({type: 'talk_stop'});
}
function onEvent(d) {
  if (d.type === 'hello') { cfg = d; talkBtn.disabled = false;
    say(talkState, 'Hold the button or the ' + d.key + ' key.'); }
  else if (d.type === 'window_open') { say(talkState, 'Listening...'); }
  else if (d.type === 'window_closed') {
    if (d.message) { say(talkState, d.message); }
    if (d.reason === 'max_talk_s') { talking = false; listening = false; setTrack(false); } }
  else if (d.type === 'transcript') { say(out, 'You: ' + d.text); say(talkState, 'Thinking...'); }
  else if (d.type === 'answer') { say(out, d.text); say(notes, (d.notes || []).join(' '));
    say(details, d.details || ''); dh.hidden = !d.details; say(talkState, ''); }
  else if (d.type === 'stop_audio' || d.type === 'interrupted') { stopPlaying(); }
  else if (d.message) { say(talkState, d.message); }
}
function connect() {
  var scheme = location.protocol === 'https:' ? 'wss://' : 'ws://';
  sock = new WebSocket(scheme + location.host + '/ws');
  sock.binaryType = 'arraybuffer';
  sock.onmessage = function (ev) {
    if (typeof ev.data === 'string') { onEvent(JSON.parse(ev.data)); } else { play(ev.data); }
  };
  sock.onclose = function () { talkBtn.disabled = true; sock = null;
    say(talkState, 'The connection is closed. Reload the page.'); };
}
talkBtn.addEventListener('mousedown', pressStart);
talkBtn.addEventListener('mouseup', pressEnd);
talkBtn.addEventListener('mouseleave', pressEnd);
talkBtn.addEventListener('touchstart', function (ev) { ev.preventDefault(); pressStart(); });
talkBtn.addEventListener('touchend', function (ev) { ev.preventDefault(); pressEnd(); });
document.addEventListener('keydown', function (ev) {
  if (ev.code === cfg.key && !ev.repeat && ev.target !== box) { ev.preventDefault(); pressStart(); }
});
document.addEventListener('keyup', function (ev) {
  if (ev.code === cfg.key && ev.target !== box) { ev.preventDefault(); pressEnd(); }
});
connect();
})();
"""
_CSS = b"body{font-family:sans-serif;max-width:40em;margin:2em auto;padding:0 1em}#q{width:70%}pre{white-space:pre-wrap}"
_ASSETS = {
    "/": (_HTML, "text/html; charset=utf-8"),
    "/page.js": (_JS, "text/javascript; charset=utf-8"),
    "/talk.js": (_TALK_JS, "text/javascript; charset=utf-8"),
    "/page.css": (_CSS, "text/css; charset=utf-8"),
}


class _WsSink:
    """The page's socket as the speaker's sink: one WAV per sentence, and "stop"."""

    def __init__(self, ws: WebSocket) -> None:
        self._ws = ws

    def play(self, wav: bytes) -> None:
        self._ws.send_binary(wav)

    def stop(self) -> None:
        with contextlib.suppress(WebSocketError):
            self._ws.send_text(json.dumps({"type": "stop_audio"}))


def make_server(
    settings: Settings,
    parley: Parley,
    *,
    synthesizer: Synthesizer | None = None,
    transcriber: Transcriber | None = None,
) -> ThreadingHTTPServer:
    """The page's listener (not started). ``listen_port`` 0 picks a free port (a test).
    ``synthesizer`` is the speech service (none: answers are text only); ``transcriber`` the
    speech-to-text engine (none: a talk window is "not understood")."""
    lock = threading.Lock()
    limit = settings.limits.question_chars
    holder: dict[str, Any] = {}
    public_origin = settings.public_url
    public_host = public_origin.removeprefix("https://") if public_origin else None

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "parley"

        def log_message(self, fmt: str, *args: Any) -> None:  # the request line only, no body
            pass

        def _own_host(self) -> str | None:
            host = self.headers.get("Host", "")
            if public_host:
                return host if host == public_host else None
            ip = (
                f"[{settings.listen_host}]" if ":" in settings.listen_host else settings.listen_host
            )
            port = holder["port"]
            return host if host in (f"{ip}:{port}", f"localhost:{port}") else None

        def _origin(self, host: str) -> str:
            """The one ``Origin`` a browser on this page sends."""
            return public_origin or f"http://{host}"

        def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _refuse(self, status: int, error: str) -> None:
            self._send(status, json.dumps({"error": error}).encode())

        def _socket(self, host: str) -> None:
            """``GET /ws``: the checks, then the 101 answer and the connection's own loop."""
            user = self.headers.get(IDENTITY_HEADERS.username, "")
            if self.headers.get("Origin") != self._origin(host):
                return self._refuse(403, "refused")
            if not _USER.fullmatch(user):
                return self._refuse(401, "sign in")
            accept = check_upgrade(self.headers)  # type: ignore[arg-type]
            if accept is None:
                return self._refuse(400, "not a WebSocket upgrade")
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            self._talk(WebSocket(self.connection), user)

        def _talk(self, ws: WebSocket, user: str) -> None:
            speaker = speech = None
            if synthesizer is not None:
                tts = settings.tts
                speaker = PacedSpeaker(
                    synthesizer, _WsSink(ws), speed=tts.speed, pause_s=tts.pause_ms / 1000
                )
                speech = GatedSpeech(speaker)

            def emit(event: dict[str, Any]) -> None:
                with contextlib.suppress(WebSocketError):
                    ws.send_text(json.dumps(event))

            def ask(text: str, cancel: Cancel) -> Answer:
                with lock:
                    return parley.ask(text, user=user, cancel=cancel, speech=speech)

            stt_s = settings.stt.timeout_s if settings.stt else 5.0
            conv = Conversation(ask, transcriber, emit, speaker, settings.talk, stt_timeout_s=stt_s)
            hello = {
                "type": "hello", "user": user, "key": settings.talk.key,
                "max_talk_s": settings.talk.max_talk_s,
                "speech": synthesizer is not None, "listening": transcriber is not None,
            }  # fmt: skip
            emit(hello)
            try:
                while not conv.closed:
                    if not ws.readable(IDLE_POLL_S):
                        if not conv.poll():
                            break
                        continue
                    _kind, payload = ws.receive()
                    if isinstance(payload, bytes):
                        conv.audio(payload)
                    else:
                        self._command(conv, payload)
            except (WebSocketError, ValueError):
                pass
            finally:
                conv.close()
                ws.close()

        @staticmethod
        def _command(conv: Conversation, text: str) -> None:
            doc = json.loads(text)
            kind = doc.get("type") if isinstance(doc, dict) else None
            if kind == "talk_start":
                conv.talk_start()
            elif kind == "talk_stop":
                conv.talk_stop()
            elif kind == "ask" and isinstance(doc.get("question"), str):
                question = plain(doc["question"], limit + 1)
                if 0 < len(question) <= limit:
                    conv.typed(question)
            else:
                raise ValueError("unknown command")

        def do_GET(self) -> None:
            if self.path == "/health":  # the monitor's probe, by address: it carries nothing
                return self._send(200, b'{"status": "ok"}')
            host = self._own_host()
            if not host:
                return self._refuse(403, "refused")
            if self.path == "/ws":
                return self._socket(host)
            asset = _ASSETS.get(self.path)
            if asset is None:
                return self._refuse(404, "not found")
            self._send(200, asset[0], asset[1])

        def do_POST(self) -> None:
            host = self._own_host()
            origin = self.headers.get("Origin")
            if not host or (origin is not None and origin != self._origin(host)):
                return self._refuse(403, "refused")
            if self.path != "/ask":
                return self._refuse(404, "not found")
            if (
                self.headers.get("Content-Type", "").split(";")[0].strip().lower()
                != "application/json"
            ):
                return self._refuse(415, "send JSON")
            try:
                n = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._refuse(411, "send a length")
            if not 0 < n <= MAX_BODY:
                return self._refuse(413, "too large")
            try:
                doc = json.loads(self.rfile.read(n))
            except (ValueError, RecursionError):
                return self._refuse(400, "not understood")
            question = (
                doc.get("question") if isinstance(doc, dict) and set(doc) == {"question"} else None
            )
            if not isinstance(question, str) or not question.strip():
                return self._refuse(400, "not understood")
            question = plain(question, limit + 1)
            if len(question) > limit:
                return self._refuse(400, f"a question is at most {limit} characters")
            with lock:
                answer = parley.ask(question)
            doc = {"answer": answer.text, "notes": list(answer.notes)}
            if answer.details:  # what the gate said is on the screen: text only, set as a text node
                doc["details"] = answer.details
            body = json.dumps(doc).encode()
            self._send(200, body)

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = lambda self: self._refuse(
            405, "refused"
        )

    server = ThreadingHTTPServer((settings.listen_host, settings.listen_port), Handler)
    server.daemon_threads = True
    holder["port"] = server.server_address[1]
    return server
