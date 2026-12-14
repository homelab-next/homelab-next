# SPDX-License-Identifier: Apache-2.0
"""Push-to-talk (ADR-0059 decision 3, step 4): the talk window, barge-in and an empty press as plain
code with fakes, then the real socket on loopback: the upgrade refused without the sign-on identity
or from another origin, and a spoken question answered. All audio is generated (tones and silence)."""

from __future__ import annotations

import json
import sys
import threading

import pytest
from parley_fakes import (
    Events,
    FakeClock,
    FakeSink,
    FakeSynth,
    FakeTranscriber,
    Rig,
    WsClient,
    pcm_tone,
    text_round,
    tool_round,
)

from homelabnext.edge_identity import IDENTITY_HEADERS
from homelabnext.parley import page
from homelabnext.parley.agent import Answer
from homelabnext.parley.settings import Talk
from homelabnext.parley.speech import PacedSpeaker
from homelabnext.parley.talk import Conversation

WHO = {IDENTITY_HEADERS.username: "alice"}


class Recorder:
    """The turn's end of the conversation: the questions it was asked."""

    def __init__(self, text: str = "Three jobs are queued.") -> None:
        self.asked: list[str] = []
        self.text = text

    def __call__(self, question: str, cancel) -> Answer:
        self.asked.append(question)
        return Answer(self.text, (), "")


def conversation(ask=None, *, transcriber=None, voice=None, talk=None, clock=None):
    events, ask = Events(), ask or Recorder()
    tr = FakeTranscriber() if transcriber is None else transcriber
    conv = Conversation(ask, tr, events, voice, talk or Talk(), clock=clock or FakeClock())
    return conv, events, ask, tr


def drain(client):
    while True:
        client.receive()


def say_something(conv, seconds=0.5):
    conv.talk_start()
    conv.audio(pcm_tone(seconds))
    conv.talk_stop()
    conv.join_turn()


# ============================================================================ the window
def test_audio_outside_a_window_is_dropped_whatever_the_browser_sends():
    conv, _, _, tr = conversation()
    assert conv.audio(pcm_tone(0.5)) is False  # before any press
    conv.talk_start()
    conv.audio(pcm_tone(0.25))
    conv.talk_stop()
    conv.join_turn()
    assert conv.audio(pcm_tone(0.5)) is False  # after the release
    assert conv.dropped_frames == 2
    assert tr.windows == [(8000, 16000)]  # only the quarter second inside the window was heard


def test_talk_stop_produces_one_transcript_and_one_turn():
    conv, events, ask, tr = conversation(transcriber=FakeTranscriber("what is in the queue"))
    say_something(conv)
    conv.talk_stop()  # a second release changes nothing
    assert events.types == ["window_open", "window_closed", "transcript", "thinking", "answer"]
    assert [e["text"] for e in events.items if e["type"] == "transcript"] == [
        "what is in the queue"
    ]
    assert ask.asked == ["what is in the queue"] and len(tr.windows) == 1
    assert events.items[-1]["text"] == "Three jobs are queued."


def test_a_window_closes_at_max_talk_s_and_says_so():
    clock = FakeClock()
    conv, events, ask, tr = conversation(talk=Talk(max_talk_s=30.0), clock=clock)
    conv.talk_start()
    conv.audio(pcm_tone(0.5))
    clock.t += 29.0
    assert conv.poll() and conv.window_open
    clock.t += 1.5
    assert conv.poll() and not conv.window_open
    closed = [e for e in events.items if e["type"] == "window_closed"]
    assert closed[0]["reason"] == "max_talk_s" and "30 seconds" in closed[0]["message"]
    assert conv.audio(pcm_tone(0.5)) is False  # the browser kept sending: dropped
    conv.talk_stop()  # and its button-up changes nothing
    conv.join_turn()
    assert len(tr.windows) == 1 and ask.asked == ["what is in the queue"]


def test_the_window_buffer_never_holds_more_than_max_talk_s_of_audio():
    conv, _, _, tr = conversation(talk=Talk(max_talk_s=1.0))
    conv.talk_start()
    for _ in range(5):
        conv.audio(pcm_tone(1.0))
    conv.talk_stop()
    conv.join_turn()
    assert tr.windows == [(32000, 16000)]


def test_an_empty_press_calls_nothing():
    conv, events, ask, tr = conversation()
    conv.talk_start()  # pressed and released with no audio at all
    conv.talk_stop()
    conv.talk_start()  # pressed and released over a second of silence
    conv.audio(pcm_tone(1.0, amp=0))
    conv.talk_stop()
    conv.join_turn()
    assert events.types.count("empty") == 2 and "transcript" not in events.types
    assert tr.windows == [] and ask.asked == []


def test_words_that_are_not_understood_start_no_turn():
    for tr in (FakeTranscriber(""), FakeTranscriber(fail=True), None):
        events, ask = Events(), Recorder()
        conv = Conversation(ask, tr, events, None, Talk(), clock=FakeClock())
        say_something(conv)
        assert events.types[-1] == "not_understood" and ask.asked == []


def test_a_connection_idle_for_idle_close_s_is_told_so_and_closed():
    clock = FakeClock()
    conv, events, *_ = conversation(talk=Talk(idle_close_s=900.0), clock=clock)
    clock.t += 899
    assert conv.poll() is True
    clock.t += 2
    assert conv.poll() is False and conv.closed
    assert events.types[-1] == "idle_close"
    conv.talk_start()  # nothing opens on a closed connection
    assert not conv.window_open


# ============================================================================ barge-in
def barge_rig(tmp_path, script, speaker=None):
    rig = Rig(tmp_path, script, speaker)
    events = Events()
    sink_voice = speaker

    def ask(question, cancel):
        return rig.parley.ask(question, user="alice", cancel=cancel)

    conv = Conversation(ask, FakeTranscriber(), events, sink_voice, Talk(), clock=FakeClock())
    return rig, conv, events


def test_talk_start_while_the_model_is_thinking_cancels_the_turn(tmp_path):
    rig, conv, events = barge_rig(tmp_path, ["stall"])
    try:
        conv.typed("what is in the queue")
        assert rig.model_cls.arrived.wait(2)  # the model call is open and getting no answer
        conv.talk_start()
        conv.join_turn(2)  # ends at once: the open request was shut down, not waited out
        assert not conv._turn[1].is_alive()
        assert "interrupted" in events.types and "answer" not in events.types
        assert len(rig.model_cls.requests) == 1 and rig.mcp_cls.calls == []
        assert conv.window_open  # and the new window is open
    finally:
        rig.stop()


def test_talk_start_while_a_tool_runs_cancels_the_rest_of_the_turn(tmp_path):
    rig, conv, events = barge_rig(
        tmp_path, [tool_round("orch_queue_now", {}), text_round("Three jobs are queued.")]
    )
    rig.mcp_cls.mode = "slow"
    try:
        conv.typed("what is in the queue")
        assert rig.mcp_cls.entered.wait(2)
        conv.talk_start()
        conv.join_turn(4)
        assert not conv._turn[1].is_alive()
        assert len(rig.model_cls.requests) == 1  # no second round after the tool
        assert [c[0] for c in rig.mcp_cls.calls] == ["orch_queue_now"]  # and no further call
        assert "answer" not in events.types and "interrupted" in events.types
    finally:
        rig.stop()


def test_talk_start_while_speaking_stops_the_speech_and_drops_the_rest(tmp_path):
    sink = FakeSink()
    gate = threading.Event()
    speaker = PacedSpeaker(FakeSynth(), sink, sleep=lambda s: gate.wait(3), pause_s=0.0)
    rig, conv, events = barge_rig(
        tmp_path, [text_round("Jobs are queued. Nothing has failed. All good.")], speaker
    )
    try:
        conv.typed("status")
        conv.join_turn(3)  # the answer is made; the speaker's thread plays the first sentence
        assert sink.played.wait(3)  # join_turn can return before that thread reaches play()
        assert speaker.busy() and [k for k, _ in sink.events] == ["play"]
        conv.talk_start()
        gate.set()
        assert speaker.wait_idle()
        assert [k for k, _ in sink.events] == ["play", "stop"]  # the other sentences never played
        assert events.types.count("interrupted") == 1 and conv.window_open
    finally:
        rig.stop()


# ============================================================================ the socket
@pytest.fixture
def served(tmp_path):
    made: list = []

    def start(script, *, synth=None, transcriber=None, **kw):
        rig = Rig(tmp_path, script)
        synth = synth or FakeSynth()
        transcriber = transcriber or FakeTranscriber()
        srv = page.make_server(rig.settings, rig.parley, synthesizer=synth, transcriber=transcriber)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        t.start()
        made.append((rig, srv, t))
        return rig, srv.server_address[1], synth, transcriber

    yield start
    for rig, srv, t in made:
        srv.shutdown()
        srv.server_close()
        t.join(5)
        rig.stop()


def test_the_upgrade_is_refused_without_the_identity_header_and_from_another_origin(served):
    rig, port, *_ = served([])
    other = f"http://attacker.example.internal:{port}"
    cases = {
        "no identity": ({}, 401),
        "empty identity": ({IDENTITY_HEADERS.username: ""}, 401),
        "a name that is not plain": ({IDENTITY_HEADERS.username: "a b<x>"}, 401),
        "a foreign origin": ({**WHO, "Origin": other}, 403),
        "no origin at all": ({**WHO, "Origin": None}, 403),
        "a foreign host": ({**WHO, "Host": f"attacker.example.internal:{port}"}, 403),
        "not an upgrade": ({**WHO, "Upgrade": "h2c"}, 400),
        "a wrong version": ({**WHO, "Sec-WebSocket-Version": "8"}, 400),
    }
    for name, (headers, status) in cases.items():
        client = WsClient(port, headers)
        assert client.status == status, name
        client.close()
    assert rig.model_cls.requests == [] and rig.records == []  # nothing ran for any of them
    ok = WsClient(port, WHO)
    assert ok.status == 101 and ok.receive()[1]["user"] == "alice"
    ok.close()


def test_a_spoken_question_through_the_socket_is_answered_in_text_and_in_sentences(served):
    rig, port, synth, tr = served(
        [
            tool_round("orch_queue_now", {}),
            text_round("Three jobs are queued. Nothing has failed."),
        ],
        transcriber=FakeTranscriber("what is in the queue"),
    )
    c = WsClient(port, WHO)
    assert c.status == 101
    hello = c.receive()[1]
    assert hello["key"] == "Space" and hello["speech"] and hello["listening"]
    c.send(pcm_tone(0.4))  # sent with no window: dropped
    c.send(json.dumps({"type": "talk_start"}))
    c.until("window_open")
    for _ in range(4):
        c.send(pcm_tone(0.125))
    c.send(json.dumps({"type": "talk_stop"}))
    events, audio = c.until("answer")
    while len(audio) < 2:  # the two sentences arrive as two WAVs, in order
        kind, data = c.receive()
        assert kind == "audio"
        audio.append(data)
    types = [e["type"] for e in events]
    assert types == ["window_closed", "transcript", "thinking", "answer"]
    assert events[-1]["text"] == "Three jobs are queued. Nothing has failed."
    assert synth.texts == ["Three jobs are queued.", "Nothing has failed."]
    assert all(a[:4] == b"RIFF" for a in audio)
    assert tr.windows == [(16000, 16000)]  # the half second inside the window, nothing else
    users = {json.loads(r)["user"] for r in rig.records}
    assert users == {"alice"}  # the sign-on name, not the settings' default
    c.close()


def test_a_socket_that_breaks_the_rules_is_closed_and_a_typed_question_enters_the_pipeline(served):
    _, port, *_ = served([text_round("Fine.")])
    c = WsClient(port, WHO)
    c.receive()
    c.send(json.dumps({"type": "ask", "question": "how are things"}))
    events, _ = c.until("answer")
    assert [e["type"] for e in events] == ["thinking", "answer"]
    c.sock.sendall(b"\x81\x02hi")  # an unmasked client frame: not allowed
    with pytest.raises((EOFError, OSError)):
        drain(c)
    c.close()


def test_the_page_script_sets_text_nodes_only_and_the_engine_is_loaded_from_local_files():
    for asset in ("/page.js", "/talk.js"):
        code = page._ASSETS[asset][0]
        assert (
            b"innerHTML" not in code and b"insertAdjacentHTML" not in code and b"eval(" not in code
        )
    assert b"/talk.js" in page._ASSETS["/"][0] and b'id="talk"' in page._ASSETS["/"][0]


def test_without_the_speech_to_text_package_the_engine_says_so_and_a_window_is_not_understood(
    monkeypatch,
):
    # the package is made unimportable, so the test holds whether the `speech` extra is installed or not
    monkeypatch.setitem(sys.modules, "faster_whisper", None)
    from homelabnext.parley.settings import Stt
    from homelabnext.parley.stt import FasterWhisperTranscriber, TranscriberUnavailable

    engine = FasterWhisperTranscriber(Stt("/srv/models/stt", "a" * 40))
    with pytest.raises(TranscriberUnavailable):
        engine.transcribe(pcm_tone(0.5), 16000)
    events = Events()
    conv = Conversation(Recorder(), engine, events, None, Talk(), clock=FakeClock())
    say_something(conv)
    assert events.types[-1] == "not_understood"
