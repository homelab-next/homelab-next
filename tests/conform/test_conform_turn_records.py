# SPDX-License-Identifier: Apache-2.0
"""The ``turn-records`` checks and the turn record's name rule, whatever the adapter: each check
fails on the defect it exists for, and a URL, an address or text is no name."""

from __future__ import annotations

from pathlib import Path

import pytest

from conformance.fakes.inference_target import TURN_TAGS, TURN_WINDOW, FakeTurnSource, fake_turns
from conformance.protocols.inference import is_name, turn_problems
from conformance.suites.inference import SUITE
from homelabnext.conform.core import run_checks
from homelabnext.status.model import iso, parse_iso

TURN_CHECKS = [s.id for s in SUITE.specs if "turn-records" in s.requires]


class Subject:
    """An ``inference`` subject that only offers feature ``turn-records``: ``source`` on a window
    and tags."""

    features = ("turn-records",)

    def __init__(self, source, window, tags):
        self.source, self.window, self.tags = source, window, list(tags)

    def turn_records(self):
        return self.source, *map(parse_iso, self.window), self.tags


def _failed(source, **kw) -> list[str]:
    results = run_checks(SUITE, lambda: Subject(source, **kw), only=TURN_CHECKS)
    assert {r.check for r in results} == set(TURN_CHECKS)
    return sorted(r.check for r in results if not r.ok)


class Widened(FakeTurnSource):
    def turns(self, start, end, tags):
        return [
            t | {"api_base": "https://upstream.example.com/v1"}
            for t in super().turns(start, end, tags)
        ]


class SmuggledName(FakeTurnSource):
    """Widening inside allowed fields: a URL in model, an address in call_type."""

    def turns(self, start, end, tags):
        return [
            t
            | {
                "model": "https://gateway.example.com/v1",
                "call_type": "alice@example.com",
            }
            for t in super().turns(start, end, tags)
        ]


class EveryTag(FakeTurnSource):
    def turns(self, start, end, tags):
        return super().turns(start, end, {t["gateway_tag"] for t in self.log})


class Unwindowed(FakeTurnSource):
    def turns(self, start, end, tags):
        return super().turns(0, 4e9, tags)


class FreshIds(FakeTurnSource):
    calls = 0

    def turns(self, start, end, tags):
        FreshIds.calls += 1
        return [
            t | {"turn_id": f"{t['turn_id']}-{self.calls}"} for t in super().turns(start, end, tags)
        ]


@pytest.mark.parametrize(
    "source, fails",
    [
        (FakeTurnSource(fake_turns()), []),
        (Widened(fake_turns()), ["turn-records-are-neutral"]),
        (SmuggledName(fake_turns()), ["turn-records-are-neutral"]),
        (EveryTag(fake_turns()), ["turn-records-only-the-asked-tags"]),
        (Unwindowed(fake_turns()), ["turn-records-in-the-window"]),
        (FreshIds(fake_turns()), ["turn-records-stable-ids"]),
    ],
    ids=["conforming", "widened", "smuggled-name", "every-tag", "unwindowed", "fresh-ids"],
)
def test_each_turn_records_check_fails_on_its_defect(source, fails):
    window = tuple(iso(t) for t in TURN_WINDOW)
    tags = TURN_TAGS[:1] if isinstance(source, EveryTag) else TURN_TAGS
    failed = _failed(source, window=window, tags=tags)
    assert failed == fails if not fails else set(fails) <= set(failed), failed


REAL_MODELS = [
    "example-27b", "custom/example-agent", "llama3:8b", "ollama:llama3", "ollama/llama3.1:8b",
    "meta-llama/Llama-3.1-8B-Instruct", "openrouter/x/y", "openrouter/meta-llama/llama-3:free",
    "claude-3-5-sonnet-v2@20241022", "model@v1.2", "claude-sonnet@vertex.v2", "qwen2.5@q4.k_m",
    "vertex_ai/gemini-1.5-pro@002", "hosted_vllm//models/x", "/models/Qwen2.5-72B-Instruct",
    "/srv/models/example-27b", "hf.co/example/model-GGUF:Q4_K_M", "azure/gpt-4o",
    "bedrock/anthropic.claude-3-haiku-20240307-v1:0",
    "arn:aws:bedrock:us-east-1:123456789012:inference-profile/"
    "us.anthropic.claude-3-5-sonnet-20241022-v2:0",
    "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/" + "a" * 150,
    "./models/llama-3.2-3b-instruct-q4_k_m.gguf", "models/7B/ggml-model-q4_0.gguf",
    "qwen2.5-7b-instruct-v1.0.0.1", "C:/models/x.gguf", "ft:gpt-4o-mini:org:custom:id",
    "together_ai/meta-llama/Llama-3-8b", "m" * 512,
]  # fmt: skip
NOT_NAMES = [
    "https://gateway.example.com/v1", "https:/gateway.example/v1", "ftp://x",
    "s3://bucket/key", "alice@example.com", "ops@corp.example", "x@gateway.example.com/v1",
    "has spaces", "tab\there", "new\nline", "nul\x00", "bell\x07", "", "-leading-dash",
    "192.0.2.5", "192.0.2.5:8443", "gw.example:8443/v1", "a" * 513,  # no-raw-endpoint: allow refused names
    "x:192.0.2.5", "x/192.0.2.5/y", "x@192.0.2.5",  # no-raw-endpoint: allow refused names
    "../models/x", "..", "summarise+the+papers+and+mail+them", "email+alice@corp",
    "bob@example.com.", "bob@exa_mple.com", "bob@example.com-x", "C:/x/https://y",
]  # fmt: skip


@pytest.mark.parametrize("value", REAL_MODELS)
def test_a_real_model_name_is_a_name(value):
    assert is_name("model", value), value


@pytest.mark.parametrize("value", NOT_NAMES)
@pytest.mark.parametrize("key", ["model", "model_role", "call_type"])
def test_a_url_an_address_or_text_is_no_name(key, value):
    assert not is_name(key, value)
    assert f"{key} is not a name" in turn_problems(fake_turns()[0] | {key: value})


@pytest.mark.parametrize(
    "value, model, label",
    [
        ("sonnet@vertex", True, True),  # a deployment-qualified alias, not a mailbox (documented)
        ("alice@corp", True, True),  # the same shape: no dotted domain, so accepted
        ("hosted_vllm//models/x", True, False),  # a provider prefix and a path: model only
        ("/models/x", True, False),
        ("mdl:triage-large", True, True),
        ("acompletion", True, True),
        ("x" * 128, True, True),
        ("x" * 129, True, False),
    ],
)
def test_the_model_rule_and_the_label_rule_differ(value, model, label):
    assert (is_name("model", value), is_name("model_role", value)) == (model, label)
    assert is_name("call_type", value) == label


@pytest.mark.static
def test_the_residual_identifier_shaped_channel_is_documented():
    """No pattern refuses words joined by "_" or "." without refusing real names (together_ai,
    Q4_K_M, dotted versions); the rule says so instead of claiming more."""
    import conformance.protocols.inference as inference

    text = Path(inference.__file__).read_text(encoding="utf-8")
    assert "identifier-shaped" in text and "model: null" in text
