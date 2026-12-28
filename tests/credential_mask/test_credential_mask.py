# SPDX-License-Identifier: Apache-2.0
"""Credential masking: the shared vectors, the JSON walk, and that the Python and Go copies of the
pattern list are one file. Every value is synthetic; shapes are built from fragments."""

import json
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
    import time

    text = "word " * 200_000 + "a.b-c_" * 20_000
    t = time.monotonic()
    assert cm.mask_text(text)[1] == 0
    assert time.monotonic() - t < 20


def test_json_value_keeps_the_command_of_a_sudo_rule():
    rule = "a ALL=(root) NOPASSWD: /usr/bin/true\npassword="
    got, n = cm.mask_value({"content": rule + "fake-pw-0001"})
    assert (got, n) == ({"content": rule + "[redacted credential]"}, 1)
