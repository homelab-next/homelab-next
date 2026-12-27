# SPDX-License-Identifier: Apache-2.0
"""Properties of the trace context and the run token (ADR-0047 decision 5, ADR-0048 decision 1):
what ``trace.FuzzTraceparent`` and ``trace.FuzzRunToken`` will hold the Go parsers to (step 3).
"""

from __future__ import annotations

import json
import re
import string
from pathlib import Path

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from homelabnext.orchestration import trace
from tests.hypothesis_profiles import PROFILE
from tests.orchestration.test_trace_vectors import compose

FIXTURES = Path(__file__).resolve().parents[2] / "conformance/fixtures"
CONTEXT = json.loads((FIXTURES / "trace_context_vectors.json").read_text(encoding="utf-8"))
TOKENS = json.loads((FIXTURES / "run_token_vectors.json").read_text(encoding="utf-8"))
KEYS = {kid: text.encode("ascii") for kid, text in TOKENS["test_keys"].items()}
PARTS = ("prefix", "claims", "mac_sha256", "suffix")
ACCEPTED = [c for c in TOKENS["verify"] if c["expect"]["ok"]]


def reference(value: str) -> bool:
    """The vectors' grammar."""
    m = re.fullmatch(CONTEXT["grammar"], value)
    return bool(m) and not set(value.split("-")[1:3]) & set(CONTEXT["refused_ids"])


def accepts(value: str) -> bool:
    try:
        parsed = trace.parse_traceparent(value)
    except trace.TraceError:
        return False
    assert trace.make_traceparent(*parsed) == value
    return True


def check_traceparent(value: str, ref=reference) -> None:
    assert accepts(value) == ref(value)


#: traceparent-shaped text, so the search reaches past the length check
PIECE = st.sampled_from(["0", "00", "01", "a", "F", "g", "-", "\n", " ", "0" * 16, "1" * 16])
NEAR = st.builds(
    lambda good, at, cut, put: good[:at] + put + good[at + cut :],
    st.from_regex(CONTEXT["grammar"], fullmatch=True),
    st.integers(0, 55),
    st.integers(0, 3),
    st.text(alphabet=string.hexdigits + "g-\n _", max_size=3),
)


@PROFILE
@given(value=st.one_of(st.text(), st.lists(PIECE).map("".join), NEAR))
@example(value="00-" + "0" * 32 + "-" + "1" * 16 + "-01")
def test_traceparent_accepted_exactly_when_the_grammar_accepts(value):
    check_traceparent(value)


@pytest.mark.parametrize("v", CONTEXT["vectors"], ids=lambda v: v["name"])
def test_the_grammar_gives_every_context_vector(v):
    assert reference(v["value"]) == v["ok"]


def test_the_traceparent_property_can_fail():
    lenient = lambda value: bool(re.match(CONTEXT["grammar"], value.lower()))  # noqa: E731
    with pytest.raises(AssertionError):
        check_all_traceparents(lenient)


def check_all_traceparents(ref) -> None:
    for v in CONTEXT["vectors"]:
        check_traceparent(v["value"], ref)


def verify(token: str, case: dict) -> trace.RunTokenClaims:
    args = {k: v for k, v in case.items() if k not in (*PARTS, "name", "expect")}
    return trace.verify_run_token(token, keys=KEYS, **args)


def check_tamper(case: dict, token: str) -> None:
    """``token`` verifies only if it is the case's own."""
    if token == compose(case):
        verify(token, case)
        return
    with pytest.raises(trace.TraceError):
        verify(token, case)


CHAR = st.sampled_from(string.ascii_letters + string.digits + "-_.=\n ")


@PROFILE
@given(
    case=st.sampled_from(ACCEPTED),
    at=st.integers(0, 2000),
    cut=st.integers(0, 2),
    put=st.text(CHAR, max_size=2),
)
def test_no_tampered_byte_verifies(case, at, cut, put):
    token = compose(case)
    at %= len(token) + 1
    check_tamper(case, token[:at] + put + token[at + cut :])


@pytest.mark.parametrize("case", ACCEPTED, ids=lambda c: c["name"])
def test_every_single_character_change_is_refused(case):
    token = compose(case)
    for i, was in enumerate(token):
        check_tamper(case, token[:i] + ("A" if was != "A" else "B") + token[i + 1 :])
        check_tamper(case, token[:i] + token[i + 1 :])


BUDGETS = st.fixed_dictionaries(
    {
        "max_input_tokens": st.integers(1, 2**53 - 1),
        "max_output_tokens": st.integers(1, 10**9),
        "max_runtime_s": st.integers(1, 10**6),
        "max_tool_calls": st.integers(0, 10**6),
    },
    optional={
        "max_cost_usd": st.integers(0, 10**12).map(lambda micro: micro / 1_000_000),
        "wrap_up_tools": st.lists(
            st.from_regex(r"[a-z][a-z._:/-]{0,20}", fullmatch=True), max_size=4, unique=True
        ),
        "wrap_up_calls": st.integers(0, 100),
    },
)


@PROFILE
@given(
    run_id=st.from_regex(r"[A-Za-z0-9._:-]{1,128}", fullmatch=True),
    budgets=BUDGETS,
    now=st.floats(0, 2**40),
    length=st.floats(1, 10**6),
)
def test_an_accepted_token_re_encodes_to_the_same_bytes(run_id, budgets, now, length):
    spec = dict(TOKENS["mint"][0]["inputs"]) | {"run_id": run_id, "budgets": budgets}
    key = KEYS[spec["kid"]]
    token = trace.mint_run_token(key=key, now=now, deadline=now + length, **spec)
    got = trace.verify_run_token(
        token, keys=KEYS, audience=spec["aud"], now=now, trace_id=spec["trace_id"],
        key_alias=spec["key_alias"],
    )  # fmt: skip
    claims = {k: v for k, v in vars(got).items() if v is not None}
    body = token.split(".")[1]
    assert trace._b64(trace.canonical_claims(claims)) == body
