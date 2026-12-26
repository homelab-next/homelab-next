# SPDX-License-Identifier: Apache-2.0
"""Properties of ``tlp.read`` (ADR-0048 decision 1): every input reads as an accepted label or as
``red``, and a canonical spelling round-trips."""

from __future__ import annotations

import re

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from homelabnext import tlp
from tests.hypothesis_profiles import PROFILE

#: the accepted spellings, written here a second time on purpose
_ACCEPTED = re.compile(
    r"[ \t\r\n]*(?:tlp:)?(clear|white|green|amber\+strict|amber|red)[ \t\r\n]*",
    re.ASCII | re.IGNORECASE,
)


def reference(value: object) -> tlp.Label:
    if type(value) is tlp.Label:
        return value
    m = _ACCEPTED.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        return tlp.Label.RED
    word = m.group(1).lower()
    return tlp.Label("clear" if word == "white" else word)


def lenient(value: object) -> tlp.Label:
    """A wrong reference: it strips and folds as Unicode does, so it accepts more."""
    return reference(value.strip().casefold() if isinstance(value, str) else value)


def check(ref, value: object) -> None:
    assert tlp.read(value) is ref(value), repr(value)


_SPELLED = st.builds(
    "".join,
    st.tuples(
        st.sampled_from(["", " ", "\t", "\r\n", "\xa0", "\u2003", "\x0b"]),
        st.sampled_from(["", "tlp:", "TLP:", "tlp: ", "tlp:tlp:"]),
        st.sampled_from(
            [*tlp.LABELS, "white", "WHITE", "Amber+Strict", "amber strict", "r\u0435d"]
        ),
        st.sampled_from(["", " ", "\n", "\x00", "\xa0", "x"]),
    ),
)
VALUES = st.one_of(
    _SPELLED,
    st.text(),
    st.binary(),
    st.integers(),
    st.none(),
    st.lists(st.sampled_from(tlp.LABELS)),
    st.sampled_from(list(tlp.Label)),
)
SEEDS = ["clear", " TLP:Green\n", "white", "\xa0green", "purple", "", None, b"clear", 0]


@pytest.mark.parametrize("value", SEEDS, ids=repr)
def test_the_seeds_hold(value):
    check(reference, value)


@PROFILE
@given(value=VALUES)
@example(value="\xa0green")
def test_every_input_reads_as_an_accepted_label_or_red(value):
    check(reference, value)


@PROFILE
@given(label=st.sampled_from(list(tlp.Label)))
def test_a_canonical_spelling_round_trips(label):
    assert tlp.read(str(label)) is label
    assert str(tlp.read(str(label))) == label.value
    assert tlp.read(label) is label


def check_all(ref) -> None:
    for value in SEEDS:
        check(ref, value)


def test_the_property_can_fail():
    with pytest.raises(AssertionError):
        check_all(lenient)
