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
import re
import string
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
    "another-version-and-not-hex": "01" + GOOD[2:].upper(),
    "another-version-and-zero-ids": f"01-{'0' * 32}-{'0' * 16}-00",
    "another-version-with-a-fifth-field": f"01-{TRACE_ID[3:]}-{SPAN_ID}-01-00",
    # not ASCII: 55 bytes in 54 characters, then 55 characters in 56 bytes
    "not-ascii-55-bytes": "01-\u00e9" + GOOD[5:],
    "not-ascii-55-characters": "01-\u00e9" + GOOD[4:],
    "both-ids-zero": f"00-{'0' * 32}-{'0' * 16}-01",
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

LARGEST = 2**53 - 1
#: 64 names of 1943 characters in all
LONG_NAMES = [f"t{i:02d}" + "a" * 27 for i in range(63)] + ["t63" + "a" * 50]
LONG_AUD = "svc:" + "a" * 124
LONG_ALIAS = "a" * 64
LONG_KID = "test-" + "3" * 59


KEYS = {
    "test-1": "TEST ONLY run token vector key number one",
    "test-2": "TEST ONLY run token vector key number two",
    LONG_KID: "TEST ONLY run token vector key number three",
}
GATEWAY, BROKER = trace.AUDIENCE_GATEWAY, trace.AUDIENCE_BROKER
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


ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"


def last(text: str, case: dict, key: str) -> str:
    return text[:-1] + case[key] if key in case else text


def compose(case: dict) -> str:
    """The token a vector describes: ``prefix.b64url(claims).b64url(MAC)`` and then ``suffix``;
    ``body_last_char`` and ``mac_last_char`` replace the last character of their base64url part.
    The vectors hold the parts, readable, rather than the token a secret scanner would report."""
    body = last(b64(case["claims"].encode("utf-8")), case, "body_last_char")
    mac = last(b64(bytes.fromhex(case["mac_sha256"])), case, "mac_last_char")
    return f"{case.get('prefix', 'hnxrun1')}.{body}.{mac}{case.get('suffix', '')}"


def parts(token: str) -> dict:
    prefix, body, mac = token.split(".")
    return {"prefix": prefix, "claims": unb64(body).decode("ascii"), "mac_sha256": unb64(mac).hex()}


def sealed(claims: str, kid: str = "test-1", prefix: str = "hnxrun1", **tail: str) -> dict:
    """The parts of a token over any claim text with a true MAC over exactly what ``compose``
    writes before it: what only a key holder could send."""
    signed = f"{prefix}.{last(b64(claims.encode('utf-8')), tail, 'body_last_char')}"
    digest = hmac.new(keys()[kid], signed.encode("ascii"), hashlib.sha256).hexdigest()
    return {"prefix": prefix, "claims": claims, "mac_sha256": digest} | tail


def loose_bits(part: str) -> str:
    """The last character of ``part`` with an unused bit set: the same bytes to a lenient
    decoder, another text."""
    assert len(part) % 4 in (2, 3), "this length has no unused bits"
    at = ALPHABET.index(part[-1])
    assert at % 2 == 0
    return ALPHABET[at + 1]


def with_raw(claims: str, key: str, raw: str) -> str:
    """``claims`` with the budget ``key`` written as ``raw``, the keys still sorted."""
    loose = json.loads(claims)
    loose["budgets"][key] = "@raw@"
    return json.dumps(loose, sort_keys=True, separators=(",", ":")).replace('"@raw@"', raw)


def longest_case() -> dict:
    """Every claim at its longest: a token of exactly 4096 characters, and what verifies it."""
    token = trace.mint_run_token(
        key=keys()[LONG_KID],
        kid=LONG_KID,
        aud=LONG_AUD,
        key_alias=LONG_ALIAS,
        trace_id=TRACE_ID,
        run_id="r" * 128,
        profile="profile:" + "a" * 120,
        budgets=dict.fromkeys(BUDGETS, LARGEST)
        | {"max_cost_usd": 999_999_999.999999, "wrap_up_calls": LARGEST}
        | {"wrap_up_tools": LONG_NAMES},
        now=LARGEST - 100,
        deadline=LARGEST - 60,
    )
    assert len(token) == trace.MAX_TOKEN_CHARS
    return parts(token) | {"audience": LONG_AUD, "key_alias": LONG_ALIAS, "now": LARGEST - 100}


def mint_between_seconds() -> dict:
    """A clock and a deadline that are not whole seconds."""
    spec = MINTS["gateway"]
    times = {"now": NOW + 0.75, "deadline": NOW + 600.25}
    token = trace.mint_run_token(key=keys()[spec["kid"]], **spec, **times)
    return {"name": "between-seconds", **times, "inputs": spec} | parts(token)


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

    def with_alias(claims):
        """The broker's claims with a key alias, in its place among the sorted names."""
        alias = f'"key_alias":"{ALIAS["key_alias"]}",'
        return sealed(claims.replace('"kid":', alias + '"kid":'), "test-2")

    def raw(key, text):
        return sealed(with_raw(claims, key, text))

    def field(name, text):
        """``claims`` with the string claim ``name`` written as ``text``, unescaped."""
        return sealed(claims.replace(f'"{name}":"{loose[name]}"', f'"{name}":"{text}"'))

    # a claim text whose base64url has unused bits, so that there is another text for it
    odd = claims
    while len(odd) % 3 == 0:
        odd = odd.replace('"run_id":"', '"run_id":"r')
    mac_text = b64(bytes.fromhex(sealed(claims)["mac_sha256"]))
    longest = longest_case()
    binding = {k: longest.pop(k) for k in ("audience", "key_alias", "now")}
    over = longest["claims"] + " "
    twice = '"run_id":"run-0001"'
    calls = '"max_tool_calls":20'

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
        case("upper-case-prefix", sealed(claims, prefix="HNXRUN1")),
        case("another-version", sealed(claims, prefix="hnxrun2")),
        case("four-parts", gw, suffix=".x"),
        case("trailing-newline", gw, suffix="\n"),
        case("not-json", sealed("not json")),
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
        case(
            "body-with-unused-bits-set", sealed(odd, body_last_char=loose_bits(b64(odd.encode())))
        ),
        case("mac-with-unused-bits-set", gw, mac_last_char=loose_bits(mac_text)),
        case("cost-zero", raw("max_cost_usd", "0")),
        case("cost-one-millionth", raw("max_cost_usd", "0.000001")),
        case("cost-a-tenth", raw("max_cost_usd", "0.1")),
        case("cost-the-largest", raw("max_cost_usd", "1000000000")),
        case("cost-with-a-zero-fraction", raw("max_cost_usd", "5.0")),
        case("cost-with-an-exponent", raw("max_cost_usd", "1e-06")),
        case("cost-with-seven-decimals", raw("max_cost_usd", "0.0000001")),
        case("cost-above-the-largest", raw("max_cost_usd", "1000000001")),
        case("no-wrap-up-tools", raw("wrap_up_tools", "[]")),
        case("no-wrap-up-calls", raw("wrap_up_calls", "0")),
        case("wrap-up-tools-unsorted", raw("wrap_up_tools", '["recall.ack","finding.file"]')),
        case("integer-the-largest", raw("max_input_tokens", str(LARGEST))),
        case("integer-too-large", raw("max_input_tokens", str(LARGEST + 1))),
        case("non-ascii-claim", field("run_id", "run-\u00e9")),
        case("escaped-non-ascii-claim", field("run_id", "run-\\u00e9")),
        case("invisible-claim", field("run_id", "run-\u200b0001")),
        case("delete-character-claim", field("run_id", "run-\x7f0001")),
        case("repeated-claim-in-its-place", sealed(claims.replace(twice, f"{twice},{twice}"))),
        case("repeated-budget", sealed(claims.replace(calls, f"{calls},{calls}"))),
        case("profile-of-129-characters", claim(profile="profile:" + "a" * 121)),
        case(
            "tool-names-over-the-cap",
            raw(
                "wrap_up_tools",
                json.dumps([*LONG_NAMES[:-1], LONG_NAMES[-1] + "a"], separators=(",", ":")),
            ),
        ),
        case(
            "too-many-tool-names",
            raw("wrap_up_tools", json.dumps([f"t{i}" for i in range(65)], separators=(",", ":"))),
        ),
        case("zero-input-tokens", raw("max_input_tokens", "0")),
        case("no-tool-calls", raw("max_tool_calls", "0")),
        case("exp-not-after-iat", claim(exp=NOW)),
        case("broker-with-key-alias", with_alias(br["claims"]), broker),
        case("run-id-with-a-space", claim(run_id="run 0001")),
        case("cost-nan", raw("max_cost_usd", "NaN")),
        case("cost-infinity", raw("max_cost_usd", "Infinity")),
        case("cost-minus-infinity", raw("max_cost_usd", "-Infinity")),
        case("no-kid", claim(kid=None)),
        case("kid-a-number", claim(kid=1)),
        case("cost-a-double-reads-as-a-tenth", raw("max_cost_usd", "0.10000000000000000001")),
        case("expired-and-another-key-alias", gw, now=exp, key_alias="agent-other"),
        case("token-of-4096-characters", longest, **binding),
        case("token-of-4097-characters", longest, **binding, suffix="A"),
        case("over-4096-with-a-right-mac", sealed(over, LONG_KID), **binding),
    ]


PARTS = ("prefix", "claims", "mac_sha256", "suffix", "body_last_char", "mac_last_char")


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
            "matches `grammar` and neither id is in `refused_ids`. A refusal's code: a value "
            "that is not ASCII, or not 55 characters in four dash-separated fields of 2, 32, 16 and 2 is "
            "malformed; else a version other than 00 is unknown-version, whatever the other "
            "fields hold; else a character other than lower-case hex is malformed; else "
            "zero-trace-id, then zero-span-id."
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
            "text to encode (its UTF-8 bytes), mac_sha256 the MAC in hex, suffix (when there) is "
            "appended, and body_last_char or mac_last_char (when there) replaces the last "
            "character of that base64url part before the MAC is computed (body) or written "
            "(mac). Only the one base64url text of its bytes is accepted, for both parts. The "
            "claims are ASCII; a token is at most max_token_chars characters, checked before "
            "anything is decoded. The claims are aud, kid, trace_id, run_id, profile, budgets, "
            "iat, exp and, in the gateway's token, key_alias, and no other. Text claims match, "
            "whole: aud `svc:SLUG`, profile `profile:SLUG`, key_alias `SLUG`, each SLUG being "
            "`[a-z][a-z0-9]*(?:-[a-z0-9]+)*`; kid `[A-Za-z0-9][A-Za-z0-9._-]*`; run_id "
            "`[A-Za-z0-9._:-]+`; trace_id 32 lower-case hex, not all zero. aud, run_id and "
            "profile are at most 128 characters, kid and key_alias 64. budgets holds "
            "max_input_tokens, max_output_tokens and max_runtime_s (each at least 1) and "
            "max_tool_calls (at least 0), and may hold max_cost_usd, wrap_up_calls (at least "
            "0) and wrap_up_tools: at most 64 distinct names "
            "`[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}` of 1943 characters in all, whose order is "
            "kept as written (nothing sorts or compares it by order). Integers are written as "
            "integers and are at most 2^53-1; exp is greater than iat. max_cost_usd is 0 to "
            "1000000000 with at most six decimals, both judged on the value a double reads "
            "the text as. claims is canonical JSON (keys sorted, no spaces; a whole number "
            "of dollars has no fraction, others have no exponent). Minting: iat is now "
            "rounded down to a whole second, exp is deadline + deadline_grace_s rounded up; a "
            "token for svc:llm-gateway without key_alias, or for svc:broker with one, is not "
            "minted. "
            "A verify case passes key_alias (the gateway) or profile (the broker), exactly "
            "one; trace_id is the request's. Checks, the first that fails names the code: "
            "length, three parts, prefix, base64url, claims an ASCII JSON object "
            "(malformed; NaN and Infinity are not JSON); kid is a text among the verifier's keys (unknown-kid); the MAC "
            "(bad-mac); the claims' names and values (bad-claims; of a member that comes "
            "twice the last is read); the text is the canonical one (not-canonical); aud is "
            "the verifier's (wrong-audience); key_alias is there exactly when the verifier "
            "passes one (bad-claims); now >= exp (expired); iat > now + max_skew_s "
            "(not-yet-valid); wrong-key-alias, wrong-profile, then wrong-trace. mismatch "
            "true is answered 403, false 401."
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
        ]
        + [mint_between_seconds()],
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
    "body-with-unused-bits-set": "malformed",
    "mac-with-unused-bits-set": "bad-mac",
    "cost-with-a-zero-fraction": "not-canonical",
    "cost-with-an-exponent": "not-canonical",
    "cost-with-seven-decimals": "bad-claims",
    "cost-above-the-largest": "bad-claims",
    "integer-too-large": "bad-claims",
    "non-ascii-claim": "malformed",
    "escaped-non-ascii-claim": "bad-claims",
    "invisible-claim": "malformed",
    "delete-character-claim": "bad-claims",
    "repeated-claim-in-its-place": "not-canonical",
    "repeated-budget": "not-canonical",
    "profile-of-129-characters": "bad-claims",
    "tool-names-over-the-cap": "bad-claims",
    "too-many-tool-names": "bad-claims",
    "token-of-4097-characters": "malformed",
    "over-4096-with-a-right-mac": "malformed",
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
    "zero-input-tokens": "bad-claims",
    "exp-not-after-iat": "bad-claims",
    "broker-with-key-alias": "bad-claims",
    "run-id-with-a-space": "bad-claims",
    "cost-nan": "malformed",
    "cost-infinity": "malformed",
    "cost-minus-infinity": "malformed",
    "no-kid": "unknown-kid",
    "kid-a-number": "unknown-kid",
    "cost-a-double-reads-as-a-tenth": "not-canonical",
    "expired-and-another-key-alias": "expired",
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


@pytest.mark.parametrize(
    ("name", "alias"), [("gateway", None), ("broker", "agent-example-analyst")]
)
def test_an_audience_is_minted_only_with_its_own_binding(name, alias):
    spec = dict(MINTS[name]) | {"key_alias": alias}
    with pytest.raises(trace.TraceError, match="bad-claims"):
        trace.mint_run_token(key=keys()[spec["kid"]], deadline=NOW + 1, now=NOW, **spec)


@pytest.mark.parametrize(
    ("now", "code"),
    [(float("nan"), "expired"), (float("inf"), "expired"), (float("-inf"), "not-yet-valid")],
)
def test_a_clock_that_is_no_time_accepts_no_token(now, code):
    with pytest.raises(trace.TraceError) as refused:
        trace.verify_run_token(
            mint("gateway"), keys=keys(), audience=GATEWAY, now=now, trace_id=TRACE_ID, **ALIAS
        )
    assert refused.value.code == code


def test_every_case_that_is_not_about_the_mac_carries_a_right_one():
    about_the_mac = {
        "tampered-claim",
        "tampered-mac",
        "another-keys-mac",
        "mac-with-unused-bits-set",
    }
    for c in verify_cases():
        prefix, body, mac = compose(c).removesuffix(c.get("suffix", "")).split(".")
        signed = f"{prefix}.{body}".encode("ascii")
        named = re.search(r'"kid":"([^"]*)"', c["claims"])
        kid = named[1] if named and named[1] in KEYS else "test-1"
        right = b64(hmac.new(keys()[kid], signed, hashlib.sha256).digest())
        assert (mac == right) == (c["name"] not in about_the_mac), c["name"]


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


def test_a_key_set_with_an_empty_kid_is_refused():
    held = keys() | {"": keys()["test-1"]}
    with pytest.raises(ValueError, match="names every key"):
        trace.verify_run_token(
            mint("gateway"), keys=held, audience=GATEWAY, now=NOW, trace_id=TRACE_ID, **ALIAS
        )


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
