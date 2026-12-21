# SPDX-License-Identifier: Apache-2.0
"""One timing line per turn: numbers and identifiers only, never a word of the question or the answer."""

from __future__ import annotations

import json

import pytest
from parley_fakes import FakeSink, FakeSynth, Rig, pcm_tone, text_round, tool_round

from homelabnext.parley.agent import Answer
from homelabnext.parley.settings import Talk
from homelabnext.parley.speech import PacedSpeaker
from homelabnext.parley.talk import Conversation
from homelabnext.parley.timing import TurnTimings

NUMBERS = {"model_ms", "tools_ms", "tool_calls", "synth_ms", "total_ms"}
QUESTION = "what is in the queue right now"
ANSWER = "Three jobs are queued."


def lines(timing: list[str]) -> list[dict]:
    return [json.loads(x) for x in timing]


@pytest.fixture
def rig(tmp_path):
    made = []

    def make(speaker=None):
        timing: list[str] = []
        r = Rig(tmp_path, [tool_round("orch_queue_now", {}), text_round(ANSWER)], speaker, timing)
        made.append(r)
        return r, timing

    yield make
    for r in made:
        r.stop()


def test_a_typed_turn_writes_one_line_without_stt_and_without_text(rig):
    speaker = PacedSpeaker(FakeSynth(), FakeSink(), pause_s=0.0)
    r, timing = rig(speaker)
    r.parley.ask(QUESTION)
    speaker.wait_idle()
    (line,) = lines(timing)
    assert line["record"] == "turn_timing" and "stt_ms" not in line
    assert set(line) >= NUMBERS and "first_audio_ms" in line
    assert line["tool_calls"] == 1 and line["model_ms"] > 0
    assert line["first_audio_ms"] <= line["total_ms"] and line["synth_ms"] >= 0
    raw = "".join(timing)
    assert "queue" not in raw and "Three" not in raw and "jobs" not in raw  # no text of either side


def test_a_turn_with_no_speech_has_no_first_audio(rig):
    r, timing = rig(None)
    r.parley.ask(QUESTION)
    (line,) = lines(timing)
    assert "first_audio_ms" not in line and line["synth_ms"] == 0


def test_a_spoken_turn_counts_the_transcription_and_starts_at_the_end_of_speech(rig):
    speaker = PacedSpeaker(FakeSynth(), FakeSink(), pause_s=0.0)
    r, timing = rig(speaker)

    class Transcriber:
        def transcribe(self, pcm: bytes, rate: int) -> str:
            return QUESTION

    events: list[dict] = []
    conv = Conversation(
        lambda q, c: r.parley.ask(q, cancel=c), Transcriber(), events.append, speaker, Talk()
    )
    conv.talk_start()
    conv.audio(pcm_tone(0.5))
    conv.talk_stop()
    conv.join_turn(10)
    speaker.wait_idle()
    (line,) = lines(timing)
    assert "stt_ms" in line and "first_audio_ms" in line
    assert line["total_ms"] >= line["stt_ms"] and line["first_audio_ms"] >= line["stt_ms"]
    assert QUESTION not in "".join(timing)


def test_the_numbers_add_up_from_a_clock():
    t = [100.0]
    tt = TurnTimings(lambda: t[0], started=100.0, stt_s=0.25)
    tt.add_model(1.0)
    tt.add_model(0.5)
    tt.add_tool(0.2)
    t[0] = 102.0
    tt.add_synth(0.3)
    assert tt.as_dict() == {
        "model_ms": 1500, "tools_ms": 200, "tool_calls": 1, "synth_ms": 300,
        "total_ms": 2000, "stt_ms": 250, "first_audio_ms": 2000,
    }  # fmt: skip


def test_a_cancelled_turn_writes_no_line(rig):
    from homelabnext.parley.cancel import Cancel

    r, timing = rig(None)
    c = Cancel()
    c.set()
    assert r.parley.ask(QUESTION, cancel=c) == Answer("", r.parley.notes, "", cancelled=True)
    assert timing == []
