# SPDX-License-Identifier: Apache-2.0
"""Credential masking: the shared vectors, the JSON walk, and that the Python and Go copies of the
pattern list are one file. Every value is synthetic; shapes are built from fragments."""

import itertools
import json
import time
from pathlib import Path

import pytest

from homelabnext import credential_mask as cm

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads(
    (ROOT / "conformance/fixtures/credential_mask_vectors.json").read_text("utf-8")
)
CASES = VECTORS["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_vector(case):
    got, count = cm.mask_text("".join(case["input"]))
    assert (got, count) == ("".join(case["want"]), case["count"])


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if c["name"].endswith(("-in-json", "-tool-argument"))],
    ids=lambda c: c["name"],
)
def test_masked_json_still_parses(case):
    text = "".join(case["input"])
    json.loads(text)
    json.loads(cm.mask_text(text)[0])


def test_vectors_cover_both_kinds():
    assert sum(1 for c in CASES if c["count"]) >= 15
    assert sum(1 for c in CASES if not c["count"]) >= 8


def test_replacement_is_the_documented_text():
    assert cm.default().replacement == VECTORS["replacement"] == "[redacted credential]"


def test_masking_twice_changes_nothing_more():
    once, n = cm.mask_text('password: "fake-value-123" and Bearer ' + "fakefakefakefake0123")
    assert n == 2
    assert cm.mask_text(once) == (once, 0)


def test_json_value_masks_strings_keeps_structure():
    doc = {
        "model": "role",
        "messages": [
            {"role": "system", "content": "be brief"},
            {"role": "tool", "content": 'result: {"password": "fake-pw-0001"}'},
        ],
        "api_key": "fake-key-0001",
        "max_tokens": 10,
        "extra": {"token": ["not a string"], "client_secret": "fake-secret-1"},
    }
    got, n = cm.mask_value(doc)
    assert n == 3
    assert got["messages"][1]["content"] == 'result: {"password": "[redacted credential]"}'
    assert got["api_key"] == got["extra"]["client_secret"] == "[redacted credential]"
    assert got["extra"]["token"] == ["not a string"]
    assert got["max_tokens"] == 10 and got["messages"][0] == doc["messages"][0]
    assert doc["api_key"] == "fake-key-0001"  # the input is not changed


def test_key_named_empty_or_placeholder_value_is_left():
    assert cm.mask_value({"password": "", "token": "required"}) == (
        {"password": "", "token": "required"},
        0,
    )


def test_the_go_copy_is_byte_identical():
    py = (ROOT / "homelabnext/credential_patterns.json").read_bytes()
    go = (ROOT / "orchestrator/internal/credmask/credentials.json").read_bytes()
    assert py == go


def test_bad_file_is_refused():
    with pytest.raises(ValueError):
        cm.Masker('{"version": 2}')


def test_large_innocent_text_is_quick():
    text = "word " * 200_000 + "a.b-c_" * 20_000
    t = time.monotonic()
    assert cm.mask_text(text)[1] == 0
    assert time.monotonic() - t < 20


def test_json_value_keeps_the_command_of_a_sudo_rule():
    rule = "a ALL=(root) NOPASSWD: /usr/bin/true\npassword="
    got, n = cm.mask_value({"content": rule + "fake-pw-0001"})
    assert (got, n) == ({"content": rule + "[redacted credential]"}, 1)


#: per pattern, text that makes it start over and over, or run on without its end
HOSTILE = {
    "become-environment-quoted": "'echo BECOME-SUCCESS-abc ; A=cd (",
    "become-environment": "echo BECOME-SUCCESS-abc ; cd 0(",
    "become-hex": "password=[)",
    "private-key-block": "-----BEGIN " + "PRIVATE KEY-----\n",
    "jwt": "eyJ-",
    "aws-access-key-id": "AKIA-",
    "github-token": "ghp_-",
    "slack-token": "xox" + "b-.",
    "provider-api-key": "sk-",
    "authorization-header": "authorization: basic ",
    "bearer-token": "bearer ",
    "url-password": "a.",
    "named-value-double-quoted": 'password="\\',
    "named-value-single-quoted": "password='",
    "named-value-bare": "token=",
    "shell-assignment": "A_KEY='",
}


def _seconds(pattern, text):
    # processor time: on a busy machine the wall clock also counts the waiting
    t = time.thread_time()
    for _ in pattern.matches(text):
        pass
    return time.thread_time() - t


def test_every_pattern_has_a_hostile_text():
    assert set(HOSTILE) == {p.id for p in cm.default()._patterns}


@pytest.mark.parametrize("pattern", cm.default()._patterns, ids=lambda p: p.id)
def test_time_grows_with_the_length_not_its_square(pattern):
    unit, size = HOSTILE[pattern.id], 50_000

    def text(n):
        return (unit * (n // len(unit) + 1))[:n]

    # a length this pattern needs some milliseconds for, so that the clock measures the pattern
    while True:
        short = min(_seconds(pattern, text(size)) for _ in range(3))
        if short >= 0.005 or size >= 6_400_000:
            break
        size *= 2
    # four times the text: about 4 times the time when linear, 16 when quadratic
    long = text(4 * size)
    assert any(_seconds(pattern, long) < 9 * max(short, 0.005) for _ in range(3))


def test_a_key_block_is_matched_as_by_its_whole_pattern():
    pattern = next(p for p in cm.default()._patterns if p.id == "private-key-block")
    begin, end = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"
    parts = [begin, end, "-----END CERTIFICATE-----", "QUJD\n", " text. ", "-----"]
    for case in itertools.product(parts, repeat=5):
        text = "".join(case)
        assert [m.span() for m in pattern.matches(text)] == [
            m.span() for m in pattern.regex.finditer(text)
        ], case


def test_reading_a_text_as_go_does_only_adds_to_what_is_masked():
    # behind "\u00e9" only Go sees a key id; masking it alone would leave the rest of the value
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    name = "pass" + "word="
    assert cm.mask_text(f'{name}"\u00e9{key} rest-of-it"') == (
        f'{name}"{cm.default().replacement}"',
        1,
    )


def test_a_non_ascii_text_keeps_two_masks_side_by_side():
    value = "fake-value-"
    text = "\u00e9 pass" + f"word={value}1,tok" + f"en={value}2"
    mask = cm.default().replacement
    assert cm.mask_text(text) == ("\u00e9 pass" + f"word={mask},tok" + f"en={mask}", 2)
