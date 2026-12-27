# SPDX-License-Identifier: Apache-2.0
"""The shared trace-context and run-token vectors (ADR-0047 decision 5) are what ``trace.py`` says.

Another implementation (the gateway's Go package) is held to
``conformance/fixtures/run_token_vectors.json`` and ``trace_context_vectors.json``, so both are
generated here from :mod:`homelabnext.orchestration.trace` and must match byte for byte.  To
regenerate after a deliberate change to the format: ``HNX_REGEN_TRACE_VECTORS=1 pytest`` on this
file.  The keys in them are test keys, published here and worth nothing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

import pytest

from homelabnext.orchestration import trace

FIXTURES = Path(__file__).resolve().parents[2] / "conformance/fixtures"
REGEN = "HNX_REGEN_TRACE_VECTORS"

TRACE_ID = "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb"  # plainly made up
SPAN_ID = "00f067aa0ba902b7"
OTHER_TRACE = "ccccccccccccccccdddddddddddddddd"
GOOD = f"00-{TRACE_ID}-{SPAN_ID}-01"
TRACEPARENTS = {
    "sampled": GOOD,
    "not-sampled": f"00-{TRACE_ID}-{SPAN_ID}-00",
    "all-flags": f"00-{TRACE_ID}-{SPAN_ID}-ff",
    "zero-trace-id": f"00-{'0' * 32}-{SPAN_ID}-01",
    "zero-span-id": f"00-{TRACE_ID}-{'0' * 16}-01",
    "upper-case-trace-id": f"00-{TRACE_ID.upper()}-{SPAN_ID}-01",
    "upper-case-span-id": f"00-{TRACE_ID}-{SPAN_ID.upper()}-01",
    "upper-case-flags": f"00-{TRACE_ID}-{SPAN_ID}-0A",
    "version-01": "01" + GOOD[2:],
    "version-ff": "ff" + GOOD[2:],
    "short-trace-id": f"00-{TRACE_ID[1:]}-{SPAN_ID}-01",
    "long-trace-id": f"00-{TRACE_ID}0-{SPAN_ID}-01",
    "lengths-shifted": f"00-{TRACE_ID[1:]}-{SPAN_ID}0-01",
    "not-hex": f"00-{'g' + TRACE_ID[1:]}-{SPAN_ID}-01",
    "extra-field": GOOD + "-00",
    "missing-flags": f"00-{TRACE_ID}-{SPAN_ID}",
    "trailing-newline": GOOD + "\n",
    "newline-for-a-flag": GOOD[:-1] + "\n",
    "leading-space": " " + GOOD[:-1],
    "underscores": GOOD.replace("-", "_"),
    "empty": "",
}

KEYS = {
    "test-1": "TEST ONLY run token vector key number one",
    "test-2": "TEST ONLY run token vector key number two",
}
GATEWAY, BROKER = "svc:llm-gateway", "svc:broker"
NOW = 1_767_323_045  # 2026-01-02T03:04:05Z
BUDGETS = {
    "max_input_tokens": 32000,
    "max_output_tokens": 2000,
    "max_runtime_s": 600,
    "max_tool_calls": 20,
}
ALL_BUDGETS = BUDGETS | {
    "max_cost_usd": 0.000025,
    "wrap_up_tools": ["finding.file", "recall.ack"],
    "wrap_up_calls": 2,
}
BASE = {"trace_id": TRACE_ID, "run_id": "run-0001", "profile": "profile:example-analyst"}
MINTS = {
    "gateway": BASE
    | {"aud": GATEWAY, "kid": "test-1", "key_alias": "agent-example-analyst", "budgets": BUDGETS},
    "broker": BASE | {"aud": BROKER, "kid": "test-2", "budgets": ALL_BUDGETS},
    "whole-dollar-cost": BASE
    | {"aud": BROKER, "kid": "test-1", "budgets": BUDGETS | {"max_cost_usd": 2.0}},
}
ALIAS = {"key_alias": "agent-example-analyst"}
PROFILE = {"profile": "profile:example-analyst"}


def keys() -> dict[str, bytes]:
    return {kid: text.encode("ascii") for kid, text in KEYS.items()}


def mint(name: str) -> str:
    spec = dict(MINTS[name])
    return trace.mint_run_token(key=keys()[spec["kid"]], deadline=NOW + 600, now=NOW, **spec)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def compose(case: dict) -> str:
    """The token a vector describes: ``prefix.b64url(claims).b64url(MAC)`` and then ``suffix``.
    The vectors hold the parts, readable, rather than the token a secret scanner would report."""
    body, mac = b64(case["claims"].encode("ascii")), b64(bytes.fromhex(case["mac_sha256"]))
    return f"{case.get('prefix', 'hnxrun1')}.{body}.{mac}{case.get('suffix', '')}"


def parts(token: str) -> dict:
    prefix, body, mac = token.split(".")
    return {"prefix": prefix, "claims": unb64(body).decode("ascii"), "mac_sha256": unb64(mac).hex()}


def sealed(claims: str, kid: str = "test-1") -> dict:
    """The parts of a token over any text with a true MAC: what only a key holder could send."""
    signed = f"hnxrun1.{b64(claims.encode('ascii'))}"
    digest = hmac.new(keys()[kid], signed.encode("ascii"), hashlib.sha256).hexdigest()
    return {"prefix": "hnxrun1", "claims": claims, "mac_sha256": digest}


def verify_cases() -> list[dict]:
    gw, br = parts(mint("gateway")), parts(mint("broker"))
    claims, mac = gw["claims"], gw["mac_sha256"]
    loose = json.loads(claims)
    tampered = claims.replace('"max_tool_calls":20', '"max_tool_calls":99')
    exp = NOW + 660
    gateway = {"audience": GATEWAY, "now": NOW + 5, "trace_id": TRACE_ID} | ALIAS
    broker = {"audience": BROKER, "now": NOW + 5, "trace_id": TRACE_ID} | PROFILE

    def case(name, token, base=gateway, **change):
        return {"name": name} | token | base | change

    def claim(**change):
        out = {k: v for k, v in (loose | change).items() if v is not None}
        return sealed(json.dumps(out, sort_keys=True, separators=(",", ":")))

    return [
        case("gateway-accepted", gw),
        case("broker-accepted", br, broker),
        case("whole-dollar-accepted", parts(mint("whole-dollar-cost")), broker),
        case("last-second", gw, now=exp - 1),
        case("clock-behind-within-skew", gw, now=NOW - 60),
        case("expired-at-exp", gw, now=exp),
        case("issued-in-the-future", gw, now=NOW - 61),
        case("wrong-audience", br, gateway),
        case("tampered-claim", gw | {"claims": tampered}),
        case("tampered-mac", gw | {"mac_sha256": ("1" if mac[0] == "0" else "0") + mac[1:]}),
        case("another-keys-mac", sealed(claims, "test-2")),
        case("unknown-kid", claim(kid="test-9")),
        case("padded-mac", gw, suffix="="),
        case("upper-case-prefix", gw, prefix="HNXRUN1"),
        case("another-version", gw, prefix="hnxrun2"),
        case("four-parts", gw, suffix=".x"),
        case("trailing-newline", gw, suffix="\n"),
        case("not-json", sealed("not json")),
        case("too-long", gw, suffix="A" * 4096),
        case("spaced-json", sealed(json.dumps(loose, sort_keys=True))),
        case("repeated-claim", sealed(f'{claims[:-1]},"trace_id":"{TRACE_ID}"}}')),
        case("extra-claim", claim(admin=True)),
        case("missing-budgets", claim(budgets=None)),
        case("extra-budget", claim(budgets=BUDGETS | {"max_other": 1})),
        case("boolean-budget", claim(budgets=BUDGETS | {"max_tool_calls": True})),
        case("zero-trace-id", claim(trace_id="0" * 32)),
        case("upper-case-trace-id", claim(trace_id=TRACE_ID.upper())),
        case("gateway-without-key-alias", claim(key_alias=None)),
        case("wrong-key-alias", gw, key_alias="agent-other"),
        case("wrong-profile", br, broker, profile="profile:other"),
        case("wrong-trace", gw, trace_id=OTHER_TRACE),
        case("no-trace", gw, trace_id=None),
    ]


PARTS = ("prefix", "claims", "mac_sha256", "suffix")


def answer(case: dict) -> dict:
    args = {k: v for k, v in case.items() if k not in (*PARTS, "name")}
    try:
        got = trace.verify_run_token(compose(case), keys=keys(), **args)
    except trace.TraceError as exc:
        return {"ok": False, "code": exc.code, "mismatch": exc.mismatch}
    return {"ok": True, "run_id": got.run_id}


def build_trace() -> dict:
    vectors = []
    for name, value in TRACEPARENTS.items():
        try:
            got = trace.parse_traceparent(value)._asdict()
            vectors.append({"name": name, "value": value, "ok": True} | got)
        except trace.TraceError as exc:
            vectors.append({"name": name, "value": value, "ok": False, "code": exc.code})
    return {
        "description": (
            "Test vectors for the W3C traceparent a run travels with (ADR-0047 decisions 1 and 2), "
            "generated by tests/orchestration/test_trace_vectors.py from "
            "homelabnext.orchestration.trace. A value is accepted exactly when the whole of it "
            "matches `grammar` and neither id is in `refused_ids`."
        ),
        "header": trace.TRACE_HEADER,
        "grammar": "00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}",
        "refused_ids": ["0" * 32, "0" * 16],
        "vectors": vectors,
    }


def build_tokens() -> dict:
    return {
        "description": (
            "Test vectors for the run token (ADR-0047 decision 5), generated by "
            "tests/orchestration/test_trace_vectors.py from homelabnext.orchestration.trace. "
            "The keys in test_keys are test keys, published here; a key is its text's ASCII "
            "bytes. A token is prefix.base64url(claims).base64url(HMAC-SHA256(key, "
            "'prefix.base64url(claims)')), no padding. A vector holds its parts: claims is the "
            "text to encode, mac_sha256 the MAC in hex, and suffix (when there) is appended. "
            "claims is canonical JSON (keys sorted, no "
            "spaces; a whole number of dollars has no fraction, others have no exponent). exp = "
            "deadline + deadline_grace_s; refused when now >= exp or iat > now + max_skew_s. A "
            "verify case passes key_alias (gateway) or profile (broker); trace_id is the "
            "request's. mismatch true is answered 403, false 401."
        ),
        "header": trace.RUN_TOKEN_HEADER,
        "prefix": trace.RUN_FORMAT,
        "deadline_grace_s": trace.DEADLINE_GRACE_S,
        "max_skew_s": trace.MAX_SKEW_S,
        "max_token_chars": trace.MAX_TOKEN_CHARS,
        "test_keys": KEYS,
        "mint": [
            {"name": name, "now": NOW, "deadline": NOW + 600, "inputs": spec} | parts(mint(name))
            for name, spec in MINTS.items()
        ],
        "verify": [c | {"expect": answer(c)} for c in verify_cases()],
    }


BUILDERS = {
    "trace_context_vectors.json": build_trace,
    "run_token_vectors.json": build_tokens,
}


@pytest.mark.static
@pytest.mark.parametrize("name", BUILDERS)
def test_the_vectors_file_is_what_the_implementation_says(name):
    text = json.dumps(BUILDERS[name](), indent=1) + "\n"
    if os.environ.get(REGEN) == "1":
        (FIXTURES / name).write_text(text, encoding="utf-8")
    assert (FIXTURES / name).read_text(encoding="utf-8") == text, (
        f"conformance/fixtures/{name} is stale: rerun this test with {REGEN}=1 after a "
        "deliberate change to the format"
    )


#: what each case must answer, written here so a change of behaviour is not just regenerated away
REFUSED = {
    "expired-at-exp": "expired",
    "issued-in-the-future": "not-yet-valid",
    "wrong-audience": "wrong-audience",
    "tampered-claim": "bad-mac",
    "tampered-mac": "bad-mac",
    "another-keys-mac": "bad-mac",
    "unknown-kid": "unknown-kid",
    "padded-mac": "malformed",
    "upper-case-prefix": "malformed",
    "another-version": "malformed",
    "four-parts": "malformed",
    "trailing-newline": "malformed",
    "not-json": "malformed",
    "too-long": "malformed",
    "spaced-json": "not-canonical",
    "repeated-claim": "not-canonical",
    "extra-claim": "bad-claims",
    "missing-budgets": "bad-claims",
    "extra-budget": "bad-claims",
    "boolean-budget": "bad-claims",
    "zero-trace-id": "bad-claims",
    "upper-case-trace-id": "bad-claims",
    "gateway-without-key-alias": "bad-claims",
    "wrong-key-alias": "wrong-key-alias",
    "wrong-profile": "wrong-profile",
    "wrong-trace": "wrong-trace",
    "no-trace": "wrong-trace",
}


@pytest.mark.parametrize("case", verify_cases(), ids=lambda c: c["name"])
def test_each_token_case_is_accepted_or_refused_with_its_code(case):
    got = answer(case)
    assert got.get("code") == REFUSED.get(case["name"]), got
    assert got["ok"] == (case["name"] not in REFUSED)
    if not got["ok"]:
        assert got["mismatch"] == case["name"].startswith(
            ("wrong-key", "wrong-pro", "wrong-tr", "no-tr")
        )


def test_only_the_three_good_traceparents_are_accepted():
    ok = {v["name"] for v in build_trace()["vectors"] if v["ok"]}
    assert ok == {"sampled", "not-sampled", "all-flags"}
    codes = {v["name"]: v.get("code") for v in build_trace()["vectors"]}
    assert codes["zero-trace-id"] == "zero-trace-id"
    assert codes["zero-span-id"] == "zero-span-id"
    assert codes["version-01"] == codes["version-ff"] == "unknown-version"


def test_a_minted_token_carries_the_deadline_and_its_grace():
    token = mint("broker")
    claims = json.loads(parts(token)["claims"])
    assert (claims["iat"], claims["exp"]) == (NOW, NOW + 600 + 60)
    assert "key_alias" not in claims and token.startswith("hnxrun1.")
    assert '"max_cost_usd":0.000025' in parts(token)["claims"]
    assert '"max_cost_usd":2,' in parts(mint("whole-dollar-cost"))["claims"]
    assert compose(parts(token)) == token


@pytest.mark.parametrize(
    "change",
    [
        {"budgets": BUDGETS | {"max_cost_usd": 0.0000001}},
        {"budgets": BUDGETS | {"max_cost_usd": float("nan")}},
        {"budgets": BUDGETS | {"wrap_up_tools": ["a tool"]}},
        {"budgets": {"max_tool_calls": 1}},
        {"aud": "gateway"},
        {"run_id": 'x"y'},
        {"trace_id": "0" * 32},
    ],
)
def test_claims_outside_the_closed_set_are_never_minted(change):
    spec = dict(MINTS["gateway"]) | change
    with pytest.raises(trace.TraceError, match="bad-claims"):
        trace.mint_run_token(key=keys()["test-1"], deadline=NOW + 1, now=NOW, **spec)


def refusal(case: dict) -> BaseException | None:
    args = {k: v for k, v in case.items() if k not in (*PARTS, "name")}
    try:
        trace.verify_run_token(compose(case), keys=keys(), **args)
    except trace.TraceError as exc:
        return exc
    return None


def test_no_key_and_no_token_is_in_an_error_or_its_context():
    refused = {c["name"]: refusal(c) for c in verify_cases() if c["name"] in REFUSED}
    for name, exc in refused.items():
        assert exc is not None, name
        assert str(exc) == exc.code and exc.args == (exc.code,), name
        assert exc.__context__ is None and exc.__cause__ is None, name
    secret = keys()["test-1"][:31]
    with pytest.raises(ValueError) as short:
        trace.mint_run_token(key=secret, deadline=NOW + 1, now=NOW, **MINTS["gateway"])
    assert secret.decode() not in str(short.value)


def test_a_verifier_names_exactly_one_binding():
    for extra in ({}, ALIAS | PROFILE):
        with pytest.raises(ValueError, match="exactly one"):
            trace.verify_run_token(
                mint("gateway"), keys=keys(), audience=GATEWAY, now=NOW, trace_id=TRACE_ID, **extra
            )


def test_ids_come_from_the_random_source_and_are_never_zero():
    assert trace.new_trace_id(lambda n: b"\x0a" * n) == "0a" * 16
    assert len(trace.new_span_id()) == 16
    assert trace.make_traceparent(TRACE_ID, SPAN_ID) == GOOD
    with pytest.raises(trace.TraceError, match="bad-random"):
        trace.new_trace_id(bytes)
    with pytest.raises(trace.TraceError):
        trace.make_traceparent(TRACE_ID.upper(), SPAN_ID)
