# SPDX-License-Identifier: Apache-2.0
"""Speech out (ADR-0059 step 4): the audio helpers, the speed setting, the speech service's contract,
sentence-by-sentence order and pauses, and a service that fails (text on the page, one line, never
another voice). Every sound here is generated: tones and silence, no voice."""

from __future__ import annotations

import itertools
import json
import threading
from array import array
from http.server import BaseHTTPRequestHandler
from typing import ClassVar

import pytest
from parley_fakes import (
    HOST,
    LOOP,
    FakeSink,
    FakeSynth,
    Rig,
    Serving,
    resolver,
    settings,
    text_round,
    tone,
)

from homelabnext.parley.agent import SPEECH_DOWN
from homelabnext.parley.audio import AudioError, duration_s, read_wav, stretch_wav, write_wav
from homelabnext.parley.gate import GatedSpeech, lead_piece
from homelabnext.parley.service import build_speech
from homelabnext.parley.settings import Tts
from homelabnext.parley.speech import HttpSynthesizer, PacedSpeaker, SpeechUnavailable


def crossings(samples: array) -> int:
    return sum(1 for a, b in itertools.pairwise(samples) if (a < 0) != (b < 0))


def rms(samples: array) -> float:
    return (sum(s * s for s in samples) / len(samples)) ** 0.5


# ============================================================================ the speed setting
@pytest.mark.parametrize("speed", [0.75, 1.5, 2.0])
def test_the_speed_setting_changes_the_length_and_keeps_the_pitch_and_the_level(speed):
    src = tone(440.0, 1.2)
    out = stretch_wav(src, speed)
    (rate, before), (rate2, after) = read_wav(src), read_wav(out)
    assert rate == rate2 == 24000
    assert len(after) == pytest.approx(len(before) / speed, rel=0.05)
    # the tone's frequency: zero crossings per second of the result (two per cycle)
    assert crossings(after) / (len(after) / rate) / 2 == pytest.approx(440.0, rel=0.03)
    assert rms(after[2000:-2000]) == pytest.approx(rms(before), rel=0.15)


def test_speed_one_is_the_service_audio_untouched_and_a_tiny_clip_is_left_alone():
    src = tone(300.0, 0.5)
    assert stretch_wav(src, 1.0) is src
    tiny = tone(300.0, 0.02)
    assert read_wav(stretch_wav(tiny, 2.0))[1] == read_wav(tiny)[1]


def test_audio_that_is_not_usable_is_refused():
    with pytest.raises(AudioError):
        read_wav(b"not a wav")
    stereo = write_wav(24000, array("h", [0] * 100))
    assert duration_s(stereo) == pytest.approx(100 / 24000)
    with pytest.raises(AudioError):
        stretch_wav(b"RIFF", 1.5)


# ============================================================================ the speech service
class FakeTtsService(BaseHTTPRequestHandler):
    """The lab speech service's contract: POST /synthesize {"text"} -> a 24 kHz mono WAV."""

    seen: ClassVar[list] = []
    mode: ClassVar[str] = "ok"

    def log_message(self, *_a):
        pass

    def do_POST(self):
        cls = type(self)
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        cls.seen.append((self.path, body, dict(self.headers)))
        if cls.mode == "stall":
            threading.Event().wait(2)
            return
        status, raw = (503, b"{}") if cls.mode == "down" else (200, tone(200.0, 0.2))
        if cls.mode == "garbage":
            raw = b"<html>"
        self.send_response(status)
        self.send_header("Content-Type", "audio/wav")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def tts_service():
    cls = type("Svc", (FakeTtsService,), {"seen": [], "mode": "ok"})
    srv = Serving(cls)
    yield srv, cls
    srv.stop()


def test_the_synthesizer_speaks_the_services_contract_and_nothing_else(tts_service):
    srv, cls = tts_service
    wav = HttpSynthesizer(lambda: srv.url).synthesize("Two jobs are queued.")
    assert duration_s(wav) == pytest.approx(0.2)
    ((path, body, headers),) = cls.seen
    assert path == "/synthesize" and body == {"text": "Two jobs are queued."}
    assert "Authorization" not in headers and "Cookie" not in headers


@pytest.mark.parametrize("mode", ["down", "garbage", "stall"])
def test_a_service_that_is_down_busy_or_wrong_is_speech_unavailable(tts_service, mode):
    srv, cls = tts_service
    cls.mode = mode
    with pytest.raises(SpeechUnavailable):
        HttpSynthesizer(lambda: srv.url, timeout_s=0.3).synthesize("Hello there.")


def test_a_closed_port_and_an_unresolved_row_are_speech_unavailable(tmp_path):
    with pytest.raises(SpeechUnavailable):
        HttpSynthesizer(lambda: f"http://{LOOP}:9", timeout_s=0.3).synthesize("Hello.")
    st = settings(tmp_path, {"x": (f"http://{LOOP}:9/mcp", ("a",))})
    import dataclasses

    st = dataclasses.replace(st, tts=Tts(service="parley-tts"))
    synth, stt = build_speech(st, resolver())  # the row has no address: nothing is called here
    assert synth is not None and stt is None
    with pytest.raises(SpeechUnavailable):
        synth.synthesize("Hello.")
    assert (
        build_speech(settings(tmp_path, {"x": (f"http://{LOOP}:9/mcp", ("a",))}), resolver())[0]
        is None
    )


# ============================================================================ sentence by sentence
def paced(synth, sink, **kw):
    waits: list[float] = []

    def sleep(seconds: float) -> bool:
        waits.append(round(seconds, 3))
        return False

    return PacedSpeaker(synth, sink, sleep=sleep, **kw), waits


def test_sentences_are_played_in_order_with_the_pause_between_them_and_none_after_the_last():
    sink = FakeSink()
    speaker, waits = paced(FakeSynth(), sink, pause_s=0.3)
    speech = GatedSpeech(speaker)
    assert speech.say("Jobs are queued. Nothing has failed. All good.") == 3
    assert speaker.wait_idle()
    played = [duration_s(w) for kind, w in sink.events if kind == "play"]
    assert played == pytest.approx([0.3, 0.3, 0.2])  # 0.1 s a word: the order of the sentences
    # play 1, wait its length; the pause, play 2, wait; the pause, play 3, wait: no pause after
    assert waits == pytest.approx([0.3, 0.3, 0.3, 0.3, 0.2])


def test_the_next_sentence_is_made_while_the_first_one_plays():
    made_second = threading.Event()
    sink = FakeSink()
    overlapped: list[bool] = []

    def sleep(seconds: float) -> bool:
        if not overlapped:  # the first sentence is "playing": has the second been asked for?
            overlapped.append(made_second.wait(2))
        return False

    synth = FakeSynth(on_call=lambda n: made_second.set() if n == 2 else None)
    speaker = PacedSpeaker(synth, sink, sleep=sleep, pause_s=0.0)
    GatedSpeech(speaker).say("One two. Three four.")
    assert speaker.wait_idle() and overlapped == [True]


def test_the_speed_setting_shortens_what_the_sink_receives_and_one_is_untouched():
    for speed, expect in ((1.0, 0.4), (2.0, 0.2)):
        sink = FakeSink()
        speaker, _ = paced(FakeSynth(), sink, speed=speed, pause_s=0.0)
        speaker.speak("One two three four.")
        assert speaker.wait_idle()
        ((_, wav),) = sink.events
        assert duration_s(wav) == pytest.approx(expect, rel=0.06)


def test_a_cancel_drops_what_is_queued_stops_the_sink_and_a_late_sentence_is_dropped():
    sink = FakeSink()
    gate = threading.Event()
    synth = FakeSynth(on_call=lambda n: gate.wait(2) if n == 2 else None)
    speaker = PacedSpeaker(synth, sink, sleep=lambda s: False, pause_s=0.0)
    speaker.speak("One.")
    late = threading.Thread(target=speaker.speak, args=("Two.",))
    late.start()  # blocked inside the synthesis of sentence 2
    speaker.cancel()
    gate.set()
    late.join(2)
    assert speaker.wait_idle()
    assert [k for k, _ in sink.events].count("play") <= 1 and sink.events[-1][0] == "stop"
    assert not speaker.busy()


# ============================================================================ the whole answer
def test_everything_spoken_passed_the_gate_even_what_the_model_made_up(tmp_path):
    synth = FakeSynth()
    speaker, _ = paced(synth, FakeSink(), pause_s=0.0)
    said = f"Two jobs ran. The host is {HOST} and 7f3a9c1e5b2d4f60aa11 checked in. Done."
    rig = Rig(tmp_path, [text_round(said)], speaker)
    try:
        answer = rig.parley.ask("what ran")
        assert speaker.wait_idle()
    finally:
        rig.stop()
    heard = " ".join(synth.texts)
    assert HOST not in heard and "7f3a9c1e5b2d4f60aa11" not in heard
    assert (
        synth.texts[0] == "Two jobs ran." and synth.texts[-1] == "The details are on your screen."
    )
    assert answer.text.endswith("The details are on your screen.")


@pytest.mark.parametrize("fail_at", [1, 2])
def test_a_speech_service_that_fails_gives_the_text_and_one_line_and_no_other_voice(
    tmp_path, fail_at
):
    synth = FakeSynth(fail_at=fail_at)
    sink = FakeSink()
    speaker, _ = paced(synth, sink, pause_s=0.0)
    rig = Rig(tmp_path, [text_round("First thing. Second thing. Third thing.")], speaker)
    try:
        answer = rig.parley.ask("anything")
        assert speaker.wait_idle()
    finally:
        rig.stop()
    assert answer.text == "First thing. Second thing. Third thing."  # the text is whole
    assert answer.notes.count(SPEECH_DOWN) == 1 and len(answer.notes) == 1
    assert len(synth.texts) == fail_at  # nothing asked of the service again after it failed
    assert [k for k, _ in sink.events].count("play") == fail_at - 1  # only its own audio, no other


class RecordingSpeaker:
    def __init__(self) -> None:
        self.pieces: list[str] = []

    def speak(self, sentence: str) -> None:
        self.pieces.append(sentence)


def test_a_long_first_sentence_is_voiced_in_two_at_its_first_clause_break_and_only_the_first():
    # the first sound waits for the first piece's synthesis (2-4.5 s live for a whole first sentence)
    speaker = RecordingSpeaker()
    n = GatedSpeech(speaker).say(
        "The queue is empty right now: nothing is queued, admitted or running. "
        "Two jobs failed earlier today, one at noon, one at three in the afternoon."
    )
    assert speaker.pieces == [
        "The queue is empty right now:",
        "nothing is queued, admitted or running.",
        "Two jobs failed earlier today, one at noon, one at three in the afternoon.",
    ]
    assert n == 3


def test_a_first_sentence_is_never_cut_mid_phrase():
    # short, no clause break, a lead too short or too long: said whole
    for s in (
        "Case 1 is open.",
        "Nothing is queued and nothing has failed in the last day or the last week either.",
        "Yes, the queue is empty and nothing has failed in the last day at all.",
        "One two three four five six seven eight nine ten eleven twelve thirteen, and then the rest of it.",
    ):
        assert lead_piece(s) == [s], s
    assert lead_piece(
        "Right now the queue is empty - nothing queued, nothing admitted, nothing waiting."
    ) == [
        "Right now the queue is empty",
        "nothing queued, nothing admitted, nothing waiting.",
    ]


def test_a_cancel_between_the_two_pieces_stops_before_the_second():
    from homelabnext.parley.cancel import Cancel

    cancel = Cancel()

    class Stopping(RecordingSpeaker):
        def speak(self, sentence: str) -> None:
            super().speak(sentence)
            cancel.set()

    speaker = Stopping()
    n = GatedSpeech(speaker).say(
        "The queue is empty right now: nothing is queued, admitted or running.", cancel
    )
    assert speaker.pieces == ["The queue is empty right now:"] and n == 1
