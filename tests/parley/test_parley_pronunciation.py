# SPDX-License-Identifier: Apache-2.0
"""The site pronunciation list: each rule kind, their order, token boundaries, a file that is
refused, and that only the text sent to the voice changes. Every token here is invented."""

from __future__ import annotations

import ipaddress

import pytest
import yaml
from parley_fakes import FakeSink, FakeSynth, Rig, text_round
from test_parley_settings import good, write

from homelabnext.parley.gate import GatedSpeech
from homelabnext.parley.pronunciation import (
    IDENTITY,
    PronunciationError,
    RespellingSynthesizer,
    load_pronunciation,
    parse_pronunciation,
)
from homelabnext.parley.service import build_speech
from homelabnext.parley.settings import SettingsError, load_settings
from homelabnext.parley.speech import PacedSpeaker

DOC_ADDR = str(ipaddress.IPv4Address(0xC0000207))  # a documentation-range address, built
LETTERS = {"A": "Ay", "B": "Bee", "C": "See", "Q": "Cue", "Z": "Zed", "E": "Ee"}
RULES = {
    "letters": LETTERS,
    "lead": {"A": "Ay"},
    "spell": ["ABC", "XYZQ", "B"],
    "designators": [{"prefix": "ZZ", "digits": "number"}, {"prefix": "QQ", "digits": "each"}],
    "words": {"Foo&Bar": "Foo and Bar", "Re-Do": "Redo", "Pair": "{spell:AB} pair"},
    "replace": [
        {"kind": "cve", "say": "digits"},
        {"kind": "ipv4", "say": "a remote server"},
    ],
}


def rules(**over):
    return parse_pronunciation({**RULES, **over})


def test_an_empty_file_or_mapping_changes_nothing():
    for doc in (None, {}):
        r = parse_pronunciation(doc)
        assert r.empty and r.apply("ABC ZZ123 CVE-2024-1234") == "ABC ZZ123 CVE-2024-1234"
    assert IDENTITY.apply("anything") == "anything"


def test_a_spelled_initialism_uses_lead_for_leading_letters_and_letters_for_the_last():
    r = rules()
    assert r.apply("The ABC rule.") == "The Ay B See rule."  # B stays bare, C by name
    assert r.apply("XYZQ.") == "X Y Z Cue."  # no lead entry: bare capitals
    assert r.apply("B") == "Bee"  # a single letter is its name


def test_a_missing_last_letter_falls_back_to_the_bare_capital():
    r = parse_pronunciation({"spell": ["XYK"]})
    assert r.apply("XYK") == "X Y K"


def test_designators_number_keeps_the_digits_and_each_says_them_one_by_one():
    r = rules()
    assert r.apply("See ZZ123 and QQ405.") == "See Z Zed 123 and Q Cue four zero five."
    assert r.apply("ZZ and ZZ12x and AZZ12") == "ZZ and ZZ12x and AZZ12"  # needs digits, a boundary


def test_replace_kinds_cve_and_ipv4():
    r = rules()
    assert r.apply("Fixed CVE-2024-1234.") == "Fixed C V Ee 2024 one two three four."
    assert r.apply(f"Host {DOC_ADDR} is up.") == "Host a remote server is up."
    assert r.apply(f"Version 1.2.3 and {DOC_ADDR}.5") == f"Version 1.2.3 and {DOC_ADDR}.5"
    plain = rules(replace=[{"kind": "cve", "say": "a documented vulnerability"}])
    assert plain.apply("CVE-2024-1234, CVE-2023-99999.") == (
        "a documented vulnerability, a documented vulnerability."
    )


def test_words_with_ampersand_and_hyphen_match_whole_tokens_only():
    r = rules()
    assert r.apply("Foo&Bar wins.") == "Foo and Bar wins."
    assert r.apply("(Foo&Bar), Re-Do!") == "(Foo and Bar), Redo!"
    for text in (
        "XFoo&Bar",
        "Foo&Barn",
        "Foo&Bar&Baz",
        "X-Foo&Bar",
        "Foo&Bar-based",
        "Re-Dos",
        "Re-Do-it",
    ):
        assert r.apply(text) == text, text


def test_a_spell_reference_in_a_word_expands_to_the_spelled_form():
    assert rules().apply("A Pair here") == "A Ay Bee pair here"


def test_order_is_designators_then_replace_then_spell_then_words():
    r = parse_pronunciation(
        {
            "letters": {"Z": "Zed"},
            "spell": ["ZZ"],
            "designators": [{"prefix": "ZZ", "digits": "number"}],
            "words": {"Zed": "Zee"},
        }
    )
    # the designator takes ZZ7 before the spell rule could; the words rule sees the spelled output
    assert r.apply("ZZ7 ZZ") == "Z Zee 7 Z Zee"


@pytest.mark.parametrize(
    "doc",
    [
        [],
        {"surprise": 1},
        {"letters": []},
        {"letters": {"AB": "x"}},
        {"letters": {"a": "x"}},
        {"letters": {"A": 1}},
        {"letters": {"A": "x" * 81}},
        {"letters": {"A": "line\nbreak"}},
        {"letters": {"A": ""}},
        {"lead": {"1": "x"}},
        {"spell": "ABC"},
        {"spell": ["abc"]},
        {"spell": ["ABCDEFGHI"]},
        {"spell": [5]},
        {"designators": [{"prefix": "ZZ"}]},
        {"designators": [{"prefix": "ZZ", "digits": "some"}]},
        {"designators": [{"prefix": "zz", "digits": "each"}]},
        {"designators": [{"prefix": "ZZ", "digits": "each", "regex": "x"}]},
        {"designators": [{"prefix": "ZZ", "digits": "each"}, {"prefix": "ZZ", "digits": "number"}]},
        {"words": {"two words": "x"}},
        {"words": {"": "x"}},
        {"words": {"k": "{spell:ab}"}},
        {"words": {"k": "{other}"}},
        {"words": {"k": "x\ty"}},
        {"replace": [{"kind": "regex", "say": "x"}]},
        {"replace": [{"kind": "cve", "say": "x"}, {"kind": "cve", "say": "y"}]},
        {"replace": [{"kind": "cve"}]},
        {"replace": {"kind": "cve"}},
        {"spell": ["AB"] * 501},
        {"words": {f"k{i}": "x" for i in range(501)}},
    ],
)
def test_a_bad_file_is_refused(doc):
    with pytest.raises(PronunciationError, match="pronunciation"):
        parse_pronunciation(doc)


def test_the_file_loader_reads_yaml_and_an_empty_file_is_identity(tmp_path):
    f = tmp_path / "p.yml"
    f.write_text("")
    assert load_pronunciation(f).empty
    f.write_text(yaml.safe_dump(RULES))
    assert load_pronunciation(f).apply("ABC") == "Ay B See"
    f.write_text("a: [unclosed")
    with pytest.raises(PronunciationError, match="cannot be read"):
        load_pronunciation(f)
    with pytest.raises(PronunciationError):
        load_pronunciation(tmp_path / "missing.yml")


def test_the_settings_load_the_file_and_refuse_a_bad_one(tmp_path):
    f = tmp_path / "p.yml"
    f.write_text(yaml.safe_dump(RULES))
    doc = good(tmp_path) | {"pronunciation_file": str(f)}
    s = load_settings(write(tmp_path, doc))
    assert s.pronunciation_file == str(f) and s.pronunciation.apply("ABC") == "Ay B See"
    assert load_settings(write(tmp_path, good(tmp_path))).pronunciation.empty
    f.write_text(yaml.safe_dump({"words": {"k": 5}}))
    with pytest.raises(SettingsError, match="pronunciation"):
        load_settings(write(tmp_path, doc))
    for bad in ("relative.yml", "/a/../b.yml", 5):
        with pytest.raises(SettingsError, match="pronunciation_file"):
            load_settings(write(tmp_path, good(tmp_path) | {"pronunciation_file": bad}))


def test_the_voice_is_wrapped_only_when_the_list_has_rules(tmp_path):
    from parley_fakes import resolver

    f = tmp_path / "p.yml"
    f.write_text(yaml.safe_dump(RULES))
    base = good(tmp_path)
    plain, _ = build_speech(load_settings(write(tmp_path, base)), resolver())
    wrapped, _ = build_speech(
        load_settings(write(tmp_path, base | {"pronunciation_file": str(f)}, "b.yml")), resolver()
    )
    assert not isinstance(plain, RespellingSynthesizer)
    assert isinstance(wrapped, RespellingSynthesizer)


def test_the_screen_keeps_the_text_and_the_voice_gets_the_respelling(tmp_path):
    synth = FakeSynth()
    speaker = PacedSpeaker(RespellingSynthesizer(synth, rules()), FakeSink(), pause_s=0.0)
    said = "The ABC group used Foo&Bar on ZZ123. CVE-2024-1234 is open."
    rig = Rig(tmp_path, [text_round(said)], speaker)
    try:
        answer = rig.parley.ask("what ran")
        assert speaker.wait_idle()
    finally:
        rig.stop()
    assert answer.text == said  # the screen: as written
    assert synth.texts == [
        "The Ay B See group used Foo and Bar on Z Zed 123.",
        "C V Ee 2024 one two three four is open.",
    ]


def test_a_fixed_sentence_is_respelled_too(tmp_path):
    synth = FakeSynth()
    r = parse_pronunciation({"words": {"screen": "display"}})
    speaker = PacedSpeaker(RespellingSynthesizer(synth, r), FakeSink(), pause_s=0.0)
    GatedSpeech(speaker).say("The details are on your screen.")
    assert synth.texts == ["The details are on your display."]
