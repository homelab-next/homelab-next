# SPDX-License-Identifier: Apache-2.0
"""Properties of ``derive_event_id`` (ADR-0048 decision 1): the shared vectors, determinism, and
the id a second implementation of the derivation gives (the one written here, as Go writes its own).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from hypothesis import assume, example, given
from hypothesis import strategies as st

from homelabnext.events.envelope import derive_event_id
from tests.hypothesis_profiles import PROFILE

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "conformance/fixtures/event_id_vectors.json").read_text(
        encoding="utf-8"
    )
)
_SHORT = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escaped(char: str) -> str:
    if char in _SHORT:
        return _SHORT[char]
    if " " <= char <= "~":
        return char
    units = char.encode("utf-16-be")
    return "".join(f"\\u{units[i : i + 2].hex()}" for i in range(0, len(units), 2))


def _raw(char: str) -> str:
    """A wrong escaper: it writes text above ASCII as it is."""
    return char if char > "~" else _escaped(char)


def reference(typ: str, source: str, key: str, subject: str | None, escape=_escaped) -> str:
    fields = [typ, source, subject or "", key]
    material = ",".join('"' + "".join(map(escape, f)) + '"' for f in fields)
    return "evt-" + hashlib.sha256(f"[{material}]".encode()).hexdigest()[:32]


def check(escape, typ: str, source: str, key: str, subject: str | None) -> None:
    got = derive_event_id(typ, source, key, subject=subject)
    assert got == derive_event_id(typ, source, key, subject=subject)
    assert got == reference(typ, source, key, subject, escape)


_VECTOR_ARGS = [(v["type"], v["source"], v["dedupe_key"], v["subject"]) for v in VECTORS["vectors"]]
TEXT = st.text()  # no surrogates: the derivation refuses them, below
KEY = st.text(min_size=1)


@pytest.mark.parametrize("v", VECTORS["vectors"], ids=lambda v: v["name"])
def test_both_derivations_give_every_vector(v):
    args = (v["type"], v["source"], v["dedupe_key"], v["subject"])
    assert derive_event_id(args[0], args[1], args[2], subject=args[3]) == v["id"]
    assert reference(*args) == v["id"]


@PROFILE
@given(typ=TEXT, source=TEXT, key=KEY, subject=st.none() | TEXT)
@example(typ="t.x", source="svc:a", key="k\u2028\U0001f600\x7f", subject=None)
def test_the_id_is_deterministic_and_the_reference_gives_it(typ, source, key, subject):
    check(_escaped, typ, source, key, subject)


@PROFILE
@given(a=st.tuples(TEXT, TEXT, KEY, TEXT), b=st.tuples(TEXT, TEXT, KEY, TEXT))
def test_different_identities_give_different_ids(a, b):
    assume(a != b)
    ids = [derive_event_id(t, s, k, subject=sub) for t, s, k, sub in (a, b)]
    assert ids[0] != ids[1]


@PROFILE
@given(
    text=TEXT,
    surrogate=st.characters(min_codepoint=0xD800, max_codepoint=0xDFFF, categories=["Cs"]),
    at=st.integers(0, 3),
)
def test_a_lone_surrogate_in_any_field_is_refused(text, surrogate, at):
    fields = ["t.x", "svc:a", "k", "s"]
    fields[at] = text + surrogate
    with pytest.raises(ValueError):
        derive_event_id(fields[0], fields[1], fields[2], subject=fields[3])


def check_all(escape) -> None:
    for args in _VECTOR_ARGS:
        check(escape, *args)


def test_the_property_can_fail():
    with pytest.raises(AssertionError):
        check_all(_raw)
