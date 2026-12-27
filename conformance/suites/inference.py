# SPDX-License-Identifier: Apache-2.0
"""``inference``: an OpenAI-compatible endpoint - models, chat, streaming, embeddings, errors."""

from __future__ import annotations

import contextlib
import json
import re
import secrets

from conformance.fakes.inference_target import (
    BudgetParallelKeptClient,
    BudgetRefusalIs429Client,
    BudgetStreamUncountedClient,
    BudgetToolsKeptClient,
    BudgetUnverifiedClient,
    BudgetViolationIgnoredClient,
    CeilingIgnoredClient,
    EmptyFieldUnlabelledClient,
    FakeInferenceClient,
    FleetAgentServedClient,
    FleetAgentThrottledClient,
    FleetOperatorRefusedClient,
    FleetOptionalServedClient,
    FleetScopeIgnoredClient,
    FleetStopKeyStartsClient,
    LabelOnlyClient,
    LenientLabelClient,
    NoXApiKeyClient,
    OpenAIErrorsClient,
    TlpSubstituteClient,
    TraceAnyTraceClient,
    TraceFirstTokenClient,
    TraceLeakingClient,
    TraceLenientOptionalClient,
    TraceNoToolCountClient,
    TraceTokenNotRequiredClient,
    TraceUnverifiedClient,
    WrongModelClient,
    WrongStopReasonClient,
)
from conformance.protocols.inference import TLP_REASONS, TURN_FIELDS, InferenceError, turn_problems
from homelabnext.conform.core import Mutant, Skip, Suite
from homelabnext.status.model import parse_iso

from ._util import raises

SUITE = Suite(
    "inference",
    "OpenAI-compatible /v1 chat, streaming and embeddings behind a role alias",
    "conformance.protocols.inference:InferenceClient",
    version="1.1.1",
)

#: the schemas the contract exchanges, by ``$id`` name and major (ADR-0041 decision 8)
SCHEMAS = {
    "agent/report_result": 1,
}

PROMPT = [{"role": "user", "content": "Say hello in one short sentence."}]


def _model(c):
    return getattr(c, "model", None) or c.models()[0]


def _embed_model(c):
    """The embedding role the embeddings checks call: the target's ``embed_model``, else the
    model the chat checks call (a backend that serves both from one model)."""
    return getattr(c, "embed_model", None) or _model(c)


@SUITE.check("models-lists-the-served-model", "/v1/models lists the model the target serves")
def _(c):
    ids = c.models()
    assert ids, "no models listed"
    assert _model(c) in ids, f"{_model(c)!r} not in {ids}"


@SUITE.check("chat-returns-text", "a chat completion has non-empty text and a finish reason")
def _(c):
    r = c.chat(_model(c), PROMPT)
    assert isinstance(r.content, str) and r.content.strip(), f"empty content {r.content!r}"
    assert r.finish_reason in ("stop", "length"), f"finish_reason {r.finish_reason!r}"


@SUITE.check("chat-echoes-requested-model", "the reply names the model that was asked for")
def _(c):
    m = _model(c)
    r = c.chat(m, PROMPT)
    assert r.model == m, f"asked for {m!r}, answered by {r.model!r}"


@SUITE.check("unknown-model-rejected", "an unserved model id is a client error (4xx), not a guess")
def _(c):
    exc = raises(lambda: c.chat("no-such-model-zz", PROMPT), "unknown model", InferenceError)
    assert exc.status in (400, 404), f"status {exc.status}"


@SUITE.check("usage-adds-up", "usage totals equal prompt plus completion tokens", severity="should")
def _(c):
    r = c.chat(_model(c), PROMPT)
    if r.total_tokens is None:
        return "no usage reported"
    assert r.total_tokens == (r.prompt_tokens or 0) + (r.completion_tokens or 0), f"usage {r}"


@SUITE.check("deterministic-at-temperature-zero", "the same request twice gives the same text")
def _(c):
    a = c.chat(_model(c), PROMPT, temperature=0.0).content
    b = c.chat(_model(c), PROMPT, temperature=0.0).content
    assert a == b, f"{a!r} != {b!r}"


@SUITE.check(
    "stream-matches-completion",
    "streamed pieces add up to the non-streamed text",
    severity="should",
    requires=["streaming"],
)
def _(c):
    whole = c.chat(_model(c), PROMPT).content
    streamed = "".join(c.chat_stream(_model(c), PROMPT))
    assert streamed.split() == whole.split(), f"{streamed!r} != {whole!r}"


@SUITE.check(
    "embeddings-fixed-dimension", "every embedding has the same length", requires=["embeddings"]
)
def _(c):
    vecs = c.embed(_embed_model(c), ["alpha", "beta", "a much longer third input text"])
    assert len(vecs) == 3, f"{len(vecs)} vectors for 3 inputs"
    assert len({len(v) for v in vecs}) == 1 and len(vecs[0]) > 0, "dimensions differ"


@SUITE.check(
    "embeddings-deterministic-and-distinct",
    "same text same vector; different text different vector",
    requires=["embeddings"],
)
def _(c):
    a1, a2, b = c.embed(_embed_model(c), ["alpha", "alpha", "beta"])
    assert a1 == a2, "same input gave different vectors"
    assert a1 != b, "different inputs gave the same vector"


# --- feature ``gateway``: what a model gateway in front of the backends is for -----------------
BAD_KEY = "sk-bf-fake-not-a-key-0000"  # sk-bf- so a gateway that wants that prefix still parses it
#: an auth failure must read as one: these are the words of a gateway whose key store is missing
#: (one gateway without its database answers a wrong key "No connected db." with HTTP 400)
NOT_AUTH = re.compile(r"no connected db|database|prisma|\bdb\b|internal server error", re.I)


CHAT = "/v1/chat/completions"


def _auth_rejection(client, model, label):
    """``client`` (another key, or none) asks for ``model`` - taken from the admin client, so the
    refused call is the chat itself, not a ``/v1/models`` lookup that a gateway may guard while
    serving chat to anyone."""
    exc = raises(lambda: client.chat(model, PROMPT), label, InferenceError)
    assert exc.status == 401, f"{label}: HTTP {exc.status} ({exc.detail[:120]!r}), expected 401"
    assert exc.path == CHAT, f"{label}: the 401 came from {exc.path or '?'}, not {CHAT}"
    assert not NOT_AUTH.search(exc.detail), f"{label}: 401 but the reason is {exc.detail[:120]!r}"


@SUITE.check(
    "gateway-rejects-bad-key",
    "a chat call with a wrong key and with no key is each a 401 that says so, never a 5xx or a "
    "store error",
    requires=["gateway"],
)
def _(c):
    model = _model(c)
    _auth_rejection(c.with_key(BAD_KEY), model, "wrong key")
    _auth_rejection(c.with_key(None), model, "no key")


@SUITE.check(
    "gateway-limit-throttles",
    "on a key limited to n requests, the first n chat calls are served and call n+1 is a 429",
    requires=["gateway"],
)
def _(c):
    # The limit is per window (60 s on the lab's key): a rerun inside the window starts on a key
    # that is already used up and fails on its first call.  Wait out the window before a rerun.
    client, model, n = c.throttled()
    statuses, other = [], []
    for _ in range(n + 1):
        try:
            client.chat(model, PROMPT)
            statuses.append(200)
        except InferenceError as exc:
            statuses.append(exc.status)
            if exc.status != 429:
                other.append(f"HTTP {exc.status} ({exc.detail[:120]!r})")
    assert not other, f"{other[0]} while throttling: {statuses}"
    assert statuses[:n] == [200] * n, (
        f"calls 1..{n} on a key limited to {n} were not all served: {statuses} "
        "(a rerun within the limit's window starts on a used-up key)"
    )
    assert statuses[n] == 429, f"call {n + 1} against a limit of {n} was served: {statuses}"


@SUITE.check(
    "gateway-models-match-roles",
    "/v1/models lists exactly the declared role aliases (no backend ids, no extras)",
    requires=["gateway"],
)
def _(c):
    served, declared = sorted(c.models()), sorted(c.declared_models())
    assert declared, "the target declares no models"
    assert served == declared, f"/v1/models {served} != declared {declared}"


@SUITE.check(
    "gateway-refuses-role-above-key-ceiling",
    "a key whose sending TLP ceiling is above a cloud role's ceiling is refused that role with a 401 "
    "or 403 on the chat, and is still served on a role it may call",
    requires=["gateway", "tlp-ceiling"],
)
def _(c):
    client, refused, served = c.over_ceiling()
    r = client.chat(served, PROMPT)
    assert r.content.strip(), f"the key was not served on {served!r}, a role it may call"
    exc = raises(lambda: client.chat(refused, PROMPT), f"a call to {refused!r}", InferenceError)
    assert exc.status in (401, 403), (
        f"{refused!r}: HTTP {exc.status} ({exc.detail[:120]!r}), expected a 401 or 403 refusal"
    )
    assert exc.path == CHAT, f"the refusal came from {exc.path or '?'}, not {CHAT}"
    assert not NOT_AUTH.search(exc.detail), f"refused, but the reason is {exc.detail[:120]!r}"


# --- feature ``tlp-admit``: the gateway admits each request by its X-HNX-TLP label --------------
TLP = "X-HNX-TLP"
_REASONS = "|".join(map(re.escape, TLP_REASONS))
_REASON = re.compile(rf"\b({_REASONS})\b")
_REASON_PAREN = re.compile(rf"\(({_REASONS})\)")


def _tlp_refusal(call, label):
    """The reason of the TLP refusal ``call`` must raise: a 403 from the chat itself whose error
    is a TLP refusal (code ``tlp_refused``, or a message that names TLP) and names a reason.  The
    reason in parentheses wins (``tlp refused (unlabelled): ...``), else the first one named."""
    exc = raises(call, label, InferenceError)
    assert exc.status == 403, f"{label}: HTTP {exc.status} ({exc.detail[:160]!r}), expected 403"
    assert exc.path == CHAT, f"{label}: the 403 came from {exc.path or '?'}, not {CHAT}"
    assert exc.code == "tlp_refused" or "tlp" in exc.detail.lower(), (
        f"{label}: 403 but not a TLP refusal: {exc.code or '-'} {exc.detail[:160]!r}"
    )
    found = _REASON_PAREN.search(exc.detail) or _REASON.search(exc.detail)
    assert found, f"{label}: the refusal names no reason ({exc.detail[:160]!r})"
    return found.group(1)


#: values that are not an accepted spelling of any label: each reads as red (``tlp.read``)
UNKNOWN_LABELS = ("bogus", "tlp:clearx", "\uff43lear", "tlp:tlp:clear")


def _labelled(client, model, *labels):
    return lambda: client.chat_fields(model, PROMPT, [(TLP, v) for v in labels])


@SUITE.check(
    "tlp-admit-unlabelled-refused",
    "a request with no X-HNX-TLP field to a role that leaves the lab is a 403 unlabelled, never "
    "served by a fallback; the same unlabelled request to a role that stays in the lab is served",
    requires=["gateway", "tlp-admit"],
)
def _(c):
    sender, _above, leaving, local = c.tlp_admit()
    r = sender.chat_fields(local, PROMPT, [])
    assert r.content.strip() and r.model == local, f"unlabelled to {local!r}: {r}"
    reason = _tlp_refusal(_labelled(sender, leaving), f"unlabelled to {leaving!r}")
    assert reason == "unlabelled", f"unlabelled to {leaving!r}: reason {reason!r}, not unlabelled"


@SUITE.check(
    "tlp-admit-within-ceiling-served",
    "a label within the ceiling of a role that leaves the lab, from a key whose sending ceiling "
    "is within it too, is served by that role; any accepted spelling of the label reads the same",
    requires=["gateway", "tlp-admit"],
)
def _(c):
    sender, _above, leaving, _local = c.tlp_admit()
    # the spaces of " TLP:CLEAR " are stripped by HTTP itself, so it tests case and prefix only
    for spelling in ("clear", " TLP:CLEAR ", "white"):
        r = sender.chat_fields(leaving, PROMPT, [(TLP, spelling)])
        assert r.content.strip(), f"{spelling!r} to {leaving!r}: empty reply"
        assert r.model == leaving, f"{spelling!r}: asked for {leaving!r}, answered by {r.model!r}"


@SUITE.check(
    "tlp-admit-above-ceiling-refused",
    "a label above the ceiling of a role that leaves the lab, or one that is not a label at all "
    "(unknown, a doubled prefix, a non-ASCII look-alike), is a 403 above-ceiling",
    requires=["gateway", "tlp-admit"],
)
def _(c):
    sender, _above, leaving, _local = c.tlp_admit()
    for label in ("amber", "red", *UNKNOWN_LABELS):
        reason = _tlp_refusal(_labelled(sender, leaving, label), f"{label} to {leaving!r}")
        assert reason == "above-ceiling", f"{label}: reason {reason!r}, not above-ceiling"


@SUITE.check(
    "tlp-admit-judged-at-key-ceiling",
    "for a role that leaves the lab, a label below the key's sending ceiling is judged at that "
    "ceiling: a key whose ceiling is above the role's is refused (above-ceiling) whatever label "
    "it sends",
    requires=["gateway", "tlp-admit"],
)
def _(c):
    _sender, above, leaving, local = c.tlp_admit()
    r = above.chat_fields(local, PROMPT, [(TLP, "clear")])
    assert r.content.strip(), f"the key was not served on {local!r}, a role that stays in the lab"
    reason = _tlp_refusal(_labelled(above, leaving, "clear"), f"clear to {leaving!r}")
    assert reason == "above-ceiling", f"reason {reason!r}, not above-ceiling"


@SUITE.check(
    "tlp-admit-empty-field-is-red",
    "an empty X-HNX-TLP field is a label that reads as red: refused as above-ceiling, not as "
    "unlabelled (one field differs from no field)",
    requires=["gateway", "tlp-admit"],
)
def _(c):
    sender, _above, leaving, _local = c.tlp_admit()
    reason = _tlp_refusal(_labelled(sender, leaving, ""), f"an empty field to {leaving!r}")
    assert reason == "above-ceiling", f"an empty field: reason {reason!r}, not above-ceiling"


@SUITE.check(
    "tlp-admit-two-fields-are-red",
    "two X-HNX-TLP fields read as red, even when each is within the ceiling: refused as "
    "above-ceiling",
    requires=["gateway", "tlp-admit"],
)
def _(c):
    sender, _above, leaving, _local = c.tlp_admit()
    reason = _tlp_refusal(_labelled(sender, leaving, "clear", "clear"), f"two fields to {leaving}")
    assert reason == "above-ceiling", f"two fields: reason {reason!r}, not above-ceiling"


#: a window that holds any call of this run (the tag, unique per call, does the selecting)
_ALL_TIME = (0.0, 4102444800.0)


@SUITE.check(
    "fallback-refused-at-admission-skipped",
    "when every deployment of a role fails, a fallback refused at admission (by its own limit: "
    "no rendered config can make one TLP-refused) is skipped, never called, and a later fallback "
    "serves the call under the requested alias; with the target's turn records, the call's turn "
    "names the deployment that must have served it",
    requires=["gateway", "tlp-admit"],
    skippable=True,
)
def _(c):
    got = c.refused_fallback()
    if got is None:
        raise Skip("the target names no role whose first fallback is refused")
    client, role, served_by = got
    tag = f"hnx-conform-fallback-{secrets.token_hex(4)}"
    try:
        r = client.chat_fields(role, PROMPT, [("X-HNX-Tag", tag)])
    except InferenceError as exc:
        raise AssertionError(
            f"{role!r}: HTTP {exc.status} ({exc.detail[:160]!r}): the refused fallback was "
            "called, or no later fallback was tried"
        ) from None
    assert r.content.strip(), f"{role!r}: empty reply"
    assert r.model == role, f"asked for {role!r}, answered by {r.model!r}"
    if served_by is None:
        return "served; the target reads back no turn to name what served it"
    source, *_ = c.turn_records()
    models = [t["model"] for t in source.turns(*_ALL_TIME, [tag])]
    assert models == [served_by], (
        f"{role!r}: the call's turn was served by {models}, not {served_by!r} (the refused "
        "fallback was called)"
    )


# --- features ``anthropic-messages`` and ``anthropic-tools``: POST /v1/messages (ADR-0058) ------
MESSAGES = "/v1/messages"
STOP_REASONS = ("end_turn", "max_tokens", "stop_sequence", "tool_use", "refusal", "pause_turn")
WEATHER_TOOL = {
    "name": "get_weather",
    "description": "The current weather in a city.",
    "input_schema": {
        "type": "object",
        "properties": {"city": {"type": "string"}},
        "required": ["city"],
    },
}


def _msg_body(model, text="Say hello in one short sentence.", **extra):
    return {
        "model": model,
        "max_tokens": 64,
        "messages": [{"role": "user", "content": text}],
        **extra,
    }


def _text_of(content):
    return "".join(b.get("text", "") for b in content if b.get("type") == "text")


def _message_problems(doc, model):
    """What is wrong with ``doc`` as a Messages reply to a request for ``model`` (empty: nothing)."""
    probs = []
    if doc.get("type") != "message" or doc.get("role") != "assistant":
        probs.append(f"type/role {doc.get('type')!r}/{doc.get('role')!r}, not message/assistant")
    if doc.get("model") != model:
        probs.append(f"model {doc.get('model')!r}, asked for {model!r}")
    if not (isinstance(doc.get("id"), str) and doc["id"]):
        probs.append("no id")
    content = doc.get("content")
    if not (isinstance(content, list) and all(isinstance(b, dict) for b in content)):
        probs.append("content is not a list of blocks")
    if doc.get("stop_reason") not in STOP_REASONS:
        probs.append(f"stop_reason {doc.get('stop_reason')!r}")
    usage = doc.get("usage")
    ints = isinstance(usage, dict) and all(
        isinstance(usage.get(k), int) and not isinstance(usage.get(k), bool) and usage[k] >= 0
        for k in ("input_tokens", "output_tokens")
    )
    if not ints:
        probs.append(f"usage {usage!r} has no input_tokens and output_tokens")
    return probs


def _error_problems(reply, status, etype):
    """What is wrong with ``reply`` as a Messages error of ``status`` and error type ``etype``."""
    if reply.status != status:
        return [f"HTTP {reply.status} ({reply.body[:160]!r}), expected {status}"]
    doc = reply.json()
    err = doc.get("error")
    probs = []
    if doc.get("type") != "error" or not isinstance(err, dict):
        return [f"not a Messages error envelope: {reply.body[:160]!r}"]
    if err.get("type") != etype:
        probs.append(f"error.type {err.get('type')!r}, expected {etype!r}")
    if not (isinstance(err.get("message"), str) and err["message"]):
        probs.append("error.message is empty")
    return probs


@SUITE.check(
    "messages-returns-message",
    "POST /v1/messages with a role alias as model answers a Messages message: type message, "
    "role assistant, the model asked for, text content, a stop_reason, and input and output tokens",
    requires=["anthropic-messages"],
)
def _(c):
    model = _model(c)
    reply = c.messages_client().post(_msg_body(model))
    assert reply.status == 200, f"HTTP {reply.status}: {reply.body[:200]!r}"
    doc = reply.json()
    probs = _message_problems(doc, model)
    assert not probs, f"{probs}: {reply.body[:300]!r}"
    assert _text_of(doc["content"]).strip(), f"no text in {doc['content']!r}"


@SUITE.check(
    "messages-accepts-both-key-headers",
    "the same per-caller key is accepted as x-api-key and as Authorization: Bearer",
    requires=["anthropic-messages"],
)
def _(c):
    model = _model(c)
    for auth in ("key", "bearer"):
        reply = c.messages_client().post(_msg_body(model), auth=auth)
        assert reply.status == 200, f"{auth}: HTTP {reply.status}: {reply.body[:200]!r}"


@SUITE.check(
    "messages-system-and-sampling-accepted",
    "a request with a system prompt (string or text blocks), stop_sequences, temperature and "
    "top_p is served, not refused for fields the protocol defines",
    requires=["anthropic-messages"],
)
def _(c):
    model = _model(c)
    for system in ("Answer briefly.", [{"type": "text", "text": "Answer briefly."}]):
        body = _msg_body(
            model, system=system, stop_sequences=["END"], temperature=0.0, top_p=1.0, top_k=5
        )
        reply = c.messages_client().post(body)
        assert reply.status == 200, f"system={system!r}: HTTP {reply.status}: {reply.body[:200]!r}"


@SUITE.check(
    "messages-stream-event-sequence",
    "stream: true answers the Messages event sequence: message_start, then each content block "
    "as start, deltas and stop, then message_delta with the stop_reason and the output tokens, "
    "then message_stop; every event named as its type",
    requires=["anthropic-messages"],
)
def _(c):
    model = _model(c)
    reply = c.messages_client().post(_msg_body(model, stream=True))
    assert reply.status == 200, f"HTTP {reply.status}: {reply.body[:200]!r}"
    ctype = reply.headers.get("content-type", "")
    assert ctype.startswith("text/event-stream"), f"content-type {ctype!r}"
    events = reply.events()
    names = [n for n, _ in events if n != "ping"]
    assert names[0] == "message_start" and names[-1] == "message_stop", f"events {names}"
    assert names[-2] == "message_delta", f"message_delta is not the last but one event: {names}"
    start = events[0][1]["message"]
    assert start.get("role") == "assistant" and start.get("model") == model, f"start {start}"
    open_block, expect, text = None, 0, ""
    for name, doc in events:
        if name == "content_block_start":
            assert open_block is None, f"block {doc['index']} started inside block {open_block}"
            assert doc["index"] == expect, f"block index {doc['index']}, expected {expect}"
            open_block, expect = doc["index"], expect + 1
        elif name == "content_block_delta":
            assert doc["index"] == open_block, f"delta for block {doc['index']}, open {open_block}"
            text += doc["delta"].get("text", "")
        elif name == "content_block_stop":
            assert doc["index"] == open_block, f"stop for block {doc['index']}, open {open_block}"
            open_block = None
    assert open_block is None, f"block {open_block} never stopped"
    assert text.strip(), "the stream carried no text"
    final = events[-2][1]
    assert final["delta"].get("stop_reason") in STOP_REASONS, f"message_delta {final}"
    out = final.get("usage", {}).get("output_tokens")
    assert isinstance(out, int) and out >= 0, f"message_delta usage {final.get('usage')}"


@SUITE.check(
    "messages-error-envelope",
    "refusals are Messages errors ({type: error, error: {type, message}}): an unknown model is a "
    "404 not_found_error, a request with no max_tokens a 400 invalid_request_error",
    requires=["anthropic-messages"],
)
def _(c):
    client, model = c.messages_client(), _model(c)
    probs = _error_problems(client.post(_msg_body("no-such-model-zz")), 404, "not_found_error")
    assert not probs, f"unknown model: {probs}"
    body = _msg_body(model)
    del body["max_tokens"]
    probs = _error_problems(client.post(body), 400, "invalid_request_error")
    assert not probs, f"no max_tokens: {probs}"
    probs = _error_problems(client.post(b"not json"), 400, "invalid_request_error")
    assert not probs, f"not JSON: {probs}"


@SUITE.check(
    "messages-rejects-bad-key",
    "a wrong key and no key are each a 401 authentication_error in the Messages envelope",
    requires=["anthropic-messages"],
)
def _(c):
    client, model = c.messages_client(), _model(c)
    for auth in ("bad", "none"):
        probs = _error_problems(
            client.post(_msg_body(model), auth=auth), 401, "authentication_error"
        )
        assert not probs, f"{auth}: {probs}"


@SUITE.check(
    "messages-tlp-refused-as-chat",
    "TLP admission holds on the Messages route as on chat: no X-HNX-TLP field to a role that "
    "leaves the lab is a 403 permission_error tlp_refused (unlabelled), a label above its "
    "ceiling too (above-ceiling), a label within it is served, and a role that stays in the lab "
    "is served unlabelled",
    requires=["anthropic-messages", "tlp-admit"],
)
def _(c):
    sender, leaving, local = c.messages_tlp()
    reply = sender.post(_msg_body(local))
    assert reply.status == 200, (
        f"unlabelled to {local!r}: HTTP {reply.status}: {reply.body[:200]!r}"
    )
    for fields, reason in (
        ([], "unlabelled"),
        ([(TLP, "amber")], "above-ceiling"),
        ([(TLP, "red")], "above-ceiling"),
    ):
        reply = sender.post(_msg_body(leaving), fields=fields)
        probs = _error_problems(reply, 403, "permission_error")
        assert not probs, f"{fields} to {leaving!r}: {probs}"
        err = reply.json()["error"]
        assert reason in err["message"], (
            f"{fields}: refused, but not as {reason}: {err['message'][:160]!r}"
        )
    reply = sender.post(_msg_body(leaving), fields=[(TLP, "clear")])
    assert reply.status == 200, f"clear to {leaving!r}: HTTP {reply.status}: {reply.body[:200]!r}"


@SUITE.check(
    "messages-tool-use-round-trip",
    "a request with a tool is answered with a tool_use block (id, name, input object) and "
    "stop_reason tool_use; the tool_result sent back is answered with text",
    requires=["anthropic-messages", "anthropic-tools"],
)
def _(c):
    client, model = c.messages_client(), _model(c)
    ask = "What is the weather in Paris? Use the tool."
    reply = client.post(_msg_body(model, ask, tools=[WEATHER_TOOL]))
    assert reply.status == 200, f"HTTP {reply.status}: {reply.body[:200]!r}"
    doc = reply.json()
    probs = _message_problems(doc, model)
    assert not probs, f"{probs}: {reply.body[:300]!r}"
    assert doc["stop_reason"] == "tool_use", f"stop_reason {doc['stop_reason']!r}"
    calls = [b for b in doc["content"] if b.get("type") == "tool_use"]
    assert calls, f"no tool_use block in {doc['content']!r}"
    call = calls[0]
    assert call.get("name") == "get_weather", f"tool {call.get('name')!r}"
    assert isinstance(call.get("id"), str) and call["id"], "the tool_use has no id"
    assert isinstance(call.get("input"), dict), f"input {call.get('input')!r} is not an object"
    follow = {
        "model": model,
        "max_tokens": 64,
        "tools": [WEATHER_TOOL],
        "messages": [
            {"role": "user", "content": ask},
            {"role": "assistant", "content": doc["content"]},
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": call["id"], "content": "12 C, rain"}
                ],
            },
        ],
    }
    reply = client.post(follow)
    assert reply.status == 200, f"tool_result: HTTP {reply.status}: {reply.body[:200]!r}"
    doc = reply.json()
    assert doc.get("stop_reason") == "end_turn", f"after the result: {doc.get('stop_reason')!r}"
    assert _text_of(doc["content"]).strip(), f"no text after the result: {doc['content']!r}"


@SUITE.check(
    "messages-tool-use-stream",
    "streamed, a tool call is a tool_use content block whose input arrives as input_json_delta "
    "pieces that join to a JSON object, and message_delta says stop_reason tool_use",
    requires=["anthropic-messages", "anthropic-tools"],
)
def _(c):
    model = _model(c)
    ask = "What is the weather in Paris? Use the tool."
    reply = c.messages_client().post(_msg_body(model, ask, tools=[WEATHER_TOOL], stream=True))
    assert reply.status == 200, f"HTTP {reply.status}: {reply.body[:200]!r}"
    events = reply.events()
    starts = [
        d
        for n, d in events
        if n == "content_block_start" and d["content_block"].get("type") == "tool_use"
    ]
    assert starts, f"no tool_use block started: {[n for n, _ in events]}"
    block = starts[0]
    assert block["content_block"].get("name") == "get_weather" and block["content_block"].get(
        "id"
    ), block
    pieces = "".join(
        d["delta"]["partial_json"]
        for n, d in events
        if n == "content_block_delta"
        and d["index"] == block["index"]
        and d["delta"].get("type") == "input_json_delta"
    )
    try:
        args = json.loads(pieces or "{}")
    except ValueError:
        raise AssertionError(
            f"the input_json_delta pieces do not join to JSON: {pieces!r}"
        ) from None
    assert isinstance(args, dict), f"the tool input {args!r} is not an object"
    final = [d for n, d in events if n == "message_delta"]
    assert final and final[-1]["delta"].get("stop_reason") == "tool_use", f"message_delta {final}"


# --- feature ``turn-records``: the gateway's per-call log as neutral turn records --------------
#: a tag no request carries
NO_SUCH_TAG = "conformance-no-such-tag-zz"


def _turns(c):
    source, start, end, tags = c.turn_records()
    assert tags, "turn_records() names no tags"
    return source, start, end, list(tags), list(source.turns(start, end, tags))


@SUITE.check(
    "turn-records-are-neutral",
    "every turn of a window known to hold some is exactly the neutral turn record "
    f"({len(TURN_FIELDS)} fields, each of its kind): nothing else of the gateway's log",
    requires=["turn-records"],
)
def _(c):
    *_, got = _turns(c)
    assert got, "no turns in the window turn_records() names"
    for t in got:
        probs = turn_problems(t)
        assert not probs, f"turn {t.get('turn_id') if isinstance(t, dict) else t!r}: {probs}"


@SUITE.check(
    "turn-records-only-the-asked-tags",
    "every turn carries one of the tags asked for; a tag no request used gives no turns, and each "
    "tag alone gives exactly that tag's turns",
    requires=["turn-records"],
)
def _(c):
    source, start, end, tags, got = _turns(c)
    other = sorted({t["gateway_tag"] for t in got} - set(tags))
    assert not other, f"turns of tags not asked for: {other}"
    assert list(source.turns(start, end, [NO_SUCH_TAG])) == [], "turns for a tag nobody used"
    for tag in tags:
        alone = {t["turn_id"] for t in source.turns(start, end, [tag])}
        want = {t["turn_id"] for t in got if t["gateway_tag"] == tag}
        assert alone == want, f"{tag}: alone {sorted(alone)} != {sorted(want)}"


@SUITE.check(
    "turn-records-in-the-window",
    "every turn started inside the window asked for (whole seconds), and a window before any "
    "gives none",
    requires=["turn-records"],
)
def _(c):
    source, start, end, tags, got = _turns(c)
    late = [t["turn_id"] for t in got if not start - 1 < parse_iso(t["started_at"]) < end + 1]
    assert not late, f"turns outside [{start}, {end}]: {late}"
    first = min(parse_iso(t["started_at"]) for t in got)
    assert list(source.turns(first - 7200, first - 3600, tags)) == [], "turns before the window"


@SUITE.check(
    "turn-records-stable-ids",
    "reading the same window twice gives the same turn ids, once each (a re-read rewrites, never "
    "adds)",
    requires=["turn-records"],
)
def _(c):
    source, start, end, tags, got = _turns(c)
    ids = [t["turn_id"] for t in got]
    assert len(ids) == len(set(ids)), f"a turn id twice in one read: {ids}"
    again = sorted(t["turn_id"] for t in source.turns(start, end, tags))
    assert again == sorted(ids), f"a second read gave {again}, the first {sorted(ids)}"


# --- feature ``trace-context``: run tokens and the trace of each call (ADR-0047) ---------------
RUN_TOKEN = "X-HNX-Run-Token"
TRACEPARENT = "traceparent"
_TRACED = ["gateway", "trace-context"]


def _trace():
    """A fresh ``(trace_id, the caller's span id, its traceparent)``."""
    trace_id, span = secrets.token_hex(16), secrets.token_hex(8)
    return trace_id, span, f"00-{trace_id}-{span}-01"


def _with_token(parent, *tokens):
    return [(TRACEPARENT, parent), *((RUN_TOKEN, t) for t in tokens)]


def _run_refusal(c, binding, fields, status, code, label):
    """The call must be refused by the chat route itself with ``status`` and ``code``."""
    exc = raises(lambda: c.trace_call(binding, fields), label, InferenceError)
    assert exc.status == status, f"{label}: HTTP {exc.status} ({exc.detail[:160]!r}), not {status}"
    assert exc.path == CHAT, f"{label}: refused at {exc.path or '?'}, not {CHAT}"
    assert exc.code == code or code in exc.detail, (
        f"{label}: {exc.code or '-'} {exc.detail[:160]!r}, not {code}"
    )


def _one_turn(call):
    assert len(call.turns) == 1, f"{len(call.turns)} turn records for one call"
    turn = call.turns[0]
    probs = turn_problems(turn)
    assert not probs, f"turn record: {probs}"
    return turn


@SUITE.check(
    "trace-context-verified-turn",
    "a call with its run token is served and its turn record names the verified trace, the "
    "caller's span as parent and a span of the gateway's own",
    requires=_TRACED,
    since="1.1",
)
def _(c):
    trace_id, span, parent = _trace()
    fields = _with_token(parent, c.mint_token("required", trace_id))
    turn = _one_turn(c.trace_call("required", fields))
    got = {k: turn.get(k) for k in ("trace_id", "parent_span_id", "trace_verified", "tool_calls")}
    want = {"trace_id": trace_id, "parent_span_id": span, "trace_verified": True, "tool_calls": 0}
    assert got == want, f"{got} != {want}"
    assert turn.get("span_id") not in (None, span), f"span_id {turn.get('span_id')!r}"


@SUITE.check(
    "trace-context-token-required",
    "a call with no run token on a key that requires one is a 401 run_token_required",
    requires=_TRACED,
    since="1.1",
)
def _(c):
    *_, parent = _trace()
    _run_refusal(c, "required", _with_token(parent), 401, "run_token_required", "no token")


@SUITE.check(
    "trace-context-invalid-token-refused",
    "a forged, expired, empty or twice-sent run token is a 401 run_token_invalid",
    requires=_TRACED,
    since="1.1",
)
def _(c):
    trace_id, _, parent = _trace()
    good = c.mint_token("required", trace_id)
    forged = good[:-8] + ("A" * 8 if not good.endswith("A" * 8) else "B" * 8)
    for label, tokens in (
        ("forged", [forged]),
        ("expired", [c.mint_token("required", trace_id, expired=True)]),
        ("empty", [""]),
        ("sent twice", [good, good]),
    ):
        fields = _with_token(parent, *tokens)
        _run_refusal(c, "required", fields, 401, "run_token_invalid", label)


@SUITE.check(
    "trace-context-mismatch-refused",
    "a genuine run token of another key, or of another trace than the traceparent's, is a 403 "
    "run_token_mismatch",
    requires=_TRACED,
    since="1.1",
)
def _(c):
    trace_id, _, parent = _trace()
    other_key = c.mint_token("optional", trace_id)
    other_trace = c.mint_token("required", _trace()[0])
    for label, token in (("another key", other_key), ("another trace", other_trace)):
        fields = _with_token(parent, token)
        _run_refusal(c, "required", fields, 403, "run_token_mismatch", label)


@SUITE.check(
    "trace-context-optional-unverified",
    "on a key whose binding is optional a call with no run token is served and recorded "
    "unverified, and one with a bad token is refused",
    requires=_TRACED,
    since="1.1",
)
def _(c):
    trace_id, _, parent = _trace()
    turn = _one_turn(c.trace_call("optional", _with_token(parent)))
    got = (turn.get("trace_id"), turn.get("trace_verified"))
    assert got == (trace_id, False), f"(trace_id, trace_verified) {got}"
    bad = _with_token(parent, "hnxrun1.not.a-token")
    _run_refusal(c, "optional", bad, 401, "run_token_invalid", "bad token")


@SUITE.check(
    "trace-context-traceparent-local-only",
    "the inference server receives a fresh traceparent, its parent the gateway's span, for a "
    "verified call to a role that stays in the lab, and none for one that leaves it",
    requires=_TRACED,
    since="1.1",
)
def _(c):
    trace_id, span, parent = _trace()
    fields = _with_token(parent, c.mint_token("required", trace_id))
    local = c.trace_call("required", fields)
    assert local.upstream, "the inference server saw no request for the call"
    turn = _one_turn(local)
    want = (f"00-{trace_id}-{turn.get('span_id')}-01",)
    assert local.upstream[-1] == want, f"upstream got {local.upstream[-1]}, not {want}"
    assert turn.get("span_id") != span, "the caller's own span was forwarded"
    away = c.trace_call("required", [*fields, (TLP, "clear")], leaving=True)
    assert away.upstream, "the inference server saw no request for the call that leaves"
    assert not any(away.upstream), f"a traceparent left the lab: {away.upstream}"


# --- feature ``run-budgets``: each verified run held to its budgets (ADR-0047 decisions 6, 7) --
_BUDGETED = ["gateway", "trace-context", "run-budgets"]
#: the most wrap-up turns a gateway may be set to serve, and one
_MOST_TURNS = 17


def _run_of(c, *, tool_calls=100, output_tokens=1_000_000):
    """The header fields of a fresh run's calls, its token carrying these budgets."""
    trace_id, _, parent = _trace()
    budgets = {
        "max_input_tokens": 1_000_000,
        "max_output_tokens": output_tokens,
        "max_runtime_s": 60,
        "max_tool_calls": tool_calls,
    }
    return _with_token(parent, c.mint_budget_token(trace_id, budgets))


def _served(call, label):
    assert call.status == 200, f"{label}: HTTP {call.status} {dict(call.error)}"
    assert call.upstream, f"{label}: the inference server saw no request"
    return call


def _spent(call, budget, label):
    """The call must be refused as a spent budget; the status is one check's own."""
    got = (call.error.get("code"), call.error.get("budget"))
    assert call.status >= 400 and got == ("run_budget_exhausted", budget), (
        f"{label}: HTTP {call.status} {got}, not run_budget_exhausted of {budget}"
    )


def _left(call, name):
    """``name``'s value in the call's ``X-HNX-Budget-Remaining``."""
    assert call.remaining, "no X-HNX-Budget-Remaining on a model call of a run"
    fields = dict(part.strip().partition("=")[::2] for part in call.remaining.split(","))
    assert name in fields, f"X-HNX-Budget-Remaining {call.remaining!r} names no {name}"
    return fields[name]


def _offered(call):
    return [t["function"]["name"] for t in call.upstream[-1].get("tools") or []]


@SUITE.check(
    "budget-exhausted-is-403",
    "a call of a run that has spent a budget is a 403 run_budget_exhausted naming the budget, its "
    "limit and what was used, never a 429; every model call says what is left",
    requires=_BUDGETED,
    since="1.1",
)
def _(c):
    run = _run_of(c, output_tokens=100_000)
    first = _served(c.budget_call(run, usage=(10, 200_000)), "within budget")
    # a gateway may or may not have taken this call's own reservation off already
    assert 0 < int(_left(first, "output_tokens")) <= 100_000, first.remaining
    over = c.budget_call(run)
    assert over.status == 403, f"a spent run: HTTP {over.status}, not 403"
    _spent(over, "output_tokens", "a spent run")
    got = (over.error.get("limit"), over.error.get("used"))
    assert got == (100_000, 200_000), f"(limit, used) {got}"
    assert _left(over, "output_tokens") == "0", over.remaining
    assert not over.upstream, "a refused call reached the inference server"


@SUITE.check(
    "budget-counts-tool-calls",
    "the tool calls a run's replies emit are counted, parallel and streamed ones included, and "
    "once they reach max_tool_calls the next call is served in wrap-up",
    requires=_BUDGETED,
    since="1.1",
)
def _(c):
    run = _run_of(c, tool_calls=8)
    four, offered = ["lake.query"] * 4, ["lake.query"]
    _served(c.budget_call(run, tools=offered, calls=four), "four calls at once")
    second = _served(c.budget_call(run, tools=offered, calls=four, stream=True), "four, streamed")
    assert _left(second, "tool_calls") == "4", second.remaining
    third = _served(c.budget_call(run), "after eight calls")
    assert _left(third, "tool_calls") == "0", third.remaining
    turn = _one_turn(third)
    assert turn.get("budget_phase") == "wrap-up", f"budget_phase {turn.get('budget_phase')!r}"


@SUITE.check(
    "budget-parallel-tool-calls-off",
    "with fewer than 4 tool calls left the inference server is sent parallel_tool_calls false, "
    "and not before",
    requires=_BUDGETED,
    since="1.1",
)
def _(c):
    for limit, want in ((100, True), (3, False)):
        run = _run_of(c, tool_calls=limit)
        call = _served(c.budget_call(run, tools=["lake.query"], parallel=True), f"{limit} left")
        got = call.upstream[-1].get("parallel_tool_calls")
        assert got is want, f"{limit} tool calls left: parallel_tool_calls {got!r}"


@SUITE.check(
    "budget-wrap-up-narrows-tools",
    "a run out of tool calls is still served to file its finding, offered only the wrap-up tools "
    "with tool_choice auto and recorded so; after the wrap-up turns the call is refused",
    requires=_BUDGETED,
    since="1.1",
)
def _(c):
    run = _run_of(c, tool_calls=0)
    # the finding's tool as a runtime offers the broker's: a prefix of its own and no dot
    finding = "mcp__broker__finding_write"
    call = _served(c.budget_call(run, tools=["lake.query", finding], calls=[finding]), "wrap-up")
    assert _offered(call) == [finding], f"offered {_offered(call)} in wrap-up"
    assert call.upstream[-1].get("tool_choice") == "auto", call.upstream[-1].get("tool_choice")
    turn = _one_turn(call)
    got = (turn.get("budget_phase"), turn.get("wrap_up_violation"))
    assert got == ("wrap-up", None), f"(budget_phase, wrap_up_violation) {got}"
    for _turn in range(_MOST_TURNS):
        call = c.budget_call(run)
        if call.status >= 300:
            return _spent(call, "tool_calls", "after wrap-up")
    raise AssertionError(f"still served after {_MOST_TURNS} wrap-up turns")


@SUITE.check(
    "budget-wrap-up-violation",
    "a wrap-up reply that calls another tool ends wrap-up: the turn is marked "
    "wrap_up_violation and the next call is refused",
    requires=_BUDGETED,
    since="1.1",
)
def _(c):
    run = _run_of(c, tool_calls=0)
    first = _served(c.budget_call(run, tools=["finding.file"], calls=["lake.query"]), "wrap-up")
    mark = _one_turn(first).get("wrap_up_violation")
    assert mark is True, f"wrap_up_violation {mark!r}"
    _spent(c.budget_call(run), "tool_calls", "after a violation")


@SUITE.check(
    "budget-unverified-untouched",
    "a call with no run token on an optional key has no budget: its tools and "
    "parallel_tool_calls reach the inference server as sent, and no reply names what is left",
    requires=_BUDGETED,
    since="1.1",
)
def _(c):
    *_, parent = _trace()
    tools = ["lake.query", "shell"]
    for _turn in range(2):
        call = c.budget_call(
            _with_token(parent), binding="optional", tools=tools, calls=tools * 3, parallel=True
        )
        _served(call, "no token")
        assert call.remaining is None, f"X-HNX-Budget-Remaining {call.remaining!r}"
        sent = call.upstream[-1]
        got = (_offered(call), sent.get("parallel_tool_calls"), sent.get("tool_choice"))
        assert got == (tools, True, None), f"(tools, parallel_tool_calls, tool_choice) {got}"
        assert "budget_phase" not in _one_turn(call), "an unverified turn has a budget_phase"


@SUITE.check(
    "trace-context-tool-calls",
    "the turn record of a verified call counts the two tool calls its reply emitted",
    requires=_TRACED,
    since="1.1",
)
def _(c):
    trace_id, _, parent = _trace()
    fields = _with_token(parent, c.mint_token("required", trace_id))
    turn = _one_turn(c.trace_call("required", fields, two_tool_calls=True))
    assert turn.get("tool_calls") == 2, f"tool_calls {turn.get('tool_calls')!r}, not 2"


# --- feature ``fleet-stop``: the gateway's part of the fleet stop (ADR-0047 decision 11) --------
_FLEET = ["gateway", "fleet-stop"]


@contextlib.contextmanager
def _stopped(c, scope):
    """The gateway stopped at ``scope``, and started again by the admin key afterwards."""
    state = c.fleet_health().get("fleet_stopped")
    assert state is False, (
        f"fleet_stopped is {state!r} before the check: it does not stop (and then start) a "
        "gateway that does not say it runs"
    )
    try:
        status = c.fleet_stop(scope)
        assert status == 200, f"the stop with the stop key: HTTP {status}"
        health = c.fleet_health()
        got = (health.get("fleet_stopped"), health.get("scope"), bool(health.get("held_by")))
        assert got == (True, scope, True), f"health after a stop at {scope!r}: {health}"
        yield
    finally:
        started = c.fleet_start("admin")
        health = c.fleet_health()
        assert started == 200 and health.get("fleet_stopped") is False, (
            f"the start with the admin key: HTTP {started}, then {health}"
        )


def _refused_as_stopped(c, who):
    reply = c.fleet_call(who)
    assert (reply.status, reply.code) == (403, "fleet_stopped"), (
        f"a call on the {who} key while stopped: HTTP {reply.status} {reply.code!r}, "
        "not 403 fleet_stopped"
    )


@SUITE.check(
    "fleet-stop-refuses-agent-keys",
    "a stopped gateway answers a call on an agent's key with 403 fleet_stopped, not with a "
    "run-token or a concurrency refusal",
    requires=_FLEET,
    since="1.1",
)
def _(c):
    with _stopped(c, "agents"):
        _refused_as_stopped(c, "agent")


@SUITE.check(
    "fleet-stop-refuses-optional-keys",
    "a stopped gateway refuses a key whose run_binding is optional, which carries agent traffic",
    requires=_FLEET,
    since="1.1",
)
def _(c):
    with _stopped(c, "agents"):
        _refused_as_stopped(c, "optional")


@SUITE.check(
    "fleet-stop-scope",
    "a service key is served while the agents are stopped and refused while everything is (scope "
    "all)",
    requires=_FLEET,
    since="1.1",
)
def _(c):
    with _stopped(c, "agents"):
        reply = c.fleet_call("service")
        assert reply.status == 200, f"scope agents, a service key: HTTP {reply.status}"
    with _stopped(c, "all"):
        _refused_as_stopped(c, "service")


@SUITE.check(
    "fleet-stop-serves-operator-reads",
    "the admin and telemetry keys still read while the fleet is stopped, at scope all",
    requires=_FLEET,
    since="1.1",
)
def _(c):
    with _stopped(c, "all"):
        for who in ("admin", "telemetry"):
            status = c.fleet_read(who)
            assert status == 200, f"a read with the {who} key while stopped: HTTP {status}"


@SUITE.check(
    "fleet-stop-key-cannot-start",
    "the stop key stops and does nothing else: it cannot start the fleet or call a model",
    requires=_FLEET,
    since="1.1",
)
def _(c):
    with _stopped(c, "agents"):
        status = c.fleet_start("stop-key")
        assert status in (401, 403), f"a start with the stop key: HTTP {status}"
        assert c.fleet_health().get("fleet_stopped") is True, "the stop key started the fleet"
        status = c.fleet_call("stop-key").status
        assert status in (401, 403), f"a model call with the stop key: HTTP {status}"


def make_fake():
    return FakeInferenceClient()


MUTANTS = {
    "alias-swap": Mutant(
        WrongModelClient, "chat-echoes-requested-model", "replies come from a different model"
    ),
    "ceiling-ignored": Mutant(
        CeilingIgnoredClient,
        "gateway-refuses-role-above-key-ceiling",
        "a key above a cloud role's TLP ceiling is scoped to it",
        features=frozenset({"gateway", "tlp-ceiling"}),
    ),
    "tlp-label-only": Mutant(
        LabelOnlyClient,
        "tlp-admit-judged-at-key-ceiling",
        "a role that leaves the lab judges a request at its label alone, below the key's ceiling",
        features=frozenset({"gateway", "tlp-admit"}),
    ),
    "tlp-unknown-label-clear": Mutant(
        LenientLabelClient,
        "tlp-admit-above-ceiling-refused",
        "an X-HNX-TLP value that is no label is read as clear, not red",
        features=frozenset({"gateway", "tlp-admit"}),
    ),
    "tlp-empty-field-unlabelled": Mutant(
        EmptyFieldUnlabelledClient,
        "tlp-admit-empty-field-is-red",
        "an empty X-HNX-TLP field is read as no field (unlabelled)",
        features=frozenset({"gateway", "tlp-admit"}),
    ),
    "tlp-refusal-substitutes": Mutant(
        TlpSubstituteClient,
        "tlp-admit-unlabelled-refused",
        "a TLP refusal of the requested role falls back to a role that stays in the lab",
        features=frozenset({"gateway", "tlp-admit"}),
    ),
    "messages-stop-reason-unmapped": Mutant(
        WrongStopReasonClient,
        "messages-returns-message",
        "the Messages route answers an OpenAI finish_reason as its stop_reason",
        features=frozenset({"anthropic-messages"}),
    ),
    "messages-openai-error-envelope": Mutant(
        OpenAIErrorsClient,
        "messages-error-envelope",
        "the Messages route refuses in the OpenAI error envelope",
        features=frozenset({"anthropic-messages"}),
    ),
    "messages-x-api-key-ignored": Mutant(
        NoXApiKeyClient,
        "messages-returns-message",
        "the Messages route reads only Authorization, never x-api-key",
        features=frozenset({"anthropic-messages"}),
    ),
    "trace-unrecorded": Mutant(
        TraceUnverifiedClient,
        "trace-context-verified-turn",
        "a verified call's turn record says the trace is unverified",
        features=frozenset(_TRACED),
    ),
    "trace-tool-calls-uncounted": Mutant(
        TraceNoToolCountClient,
        "trace-context-tool-calls",
        "a reply's tool calls are never counted",
        features=frozenset(_TRACED),
    ),
    "trace-token-not-required": Mutant(
        TraceTokenNotRequiredClient,
        "trace-context-token-required",
        "a key that requires a run token is served without one",
        features=frozenset(_TRACED),
    ),
    "trace-first-of-two": Mutant(
        TraceFirstTokenClient,
        "trace-context-invalid-token-refused",
        "a run token header sent twice is read as its first field",
        features=frozenset(_TRACED),
    ),
    "trace-id-unbound": Mutant(
        TraceAnyTraceClient,
        "trace-context-mismatch-refused",
        "a run token is not held to the traceparent's trace id",
        features=frozenset(_TRACED),
    ),
    "trace-optional-ignores-bad-token": Mutant(
        TraceLenientOptionalClient,
        "trace-context-optional-unverified",
        "a bad token on an optional key is served as if absent",
        features=frozenset(_TRACED),
    ),
    "trace-traceparent-leaves": Mutant(
        TraceLeakingClient,
        "trace-context-traceparent-local-only",
        "a role that leaves the lab is sent the traceparent too",
        features=frozenset(_TRACED),
    ),
    "budget-refusal-is-429": Mutant(
        BudgetRefusalIs429Client,
        "budget-exhausted-is-403",
        "a spent run budget is a 429, which a client retries",
        features=frozenset(_BUDGETED),
    ),
    "budget-streamed-calls-uncounted": Mutant(
        BudgetStreamUncountedClient,
        "budget-counts-tool-calls",
        "the tool calls of a streamed reply are not counted",
        features=frozenset(_BUDGETED),
    ),
    "budget-parallel-kept": Mutant(
        BudgetParallelKeptClient,
        "budget-parallel-tool-calls-off",
        "parallel tool calls stay on near the limit",
        features=frozenset(_BUDGETED),
    ),
    "budget-tools-kept": Mutant(
        BudgetToolsKeptClient,
        "budget-wrap-up-narrows-tools",
        "a wrap-up turn is offered every tool",
        features=frozenset(_BUDGETED),
    ),
    "budget-violation-ignored": Mutant(
        BudgetViolationIgnoredClient,
        "budget-wrap-up-violation",
        "another tool call in wrap-up neither ends it nor is recorded",
        features=frozenset(_BUDGETED),
    ),
    "budget-unverified-held": Mutant(
        BudgetUnverifiedClient,
        "budget-unverified-untouched",
        "a call with no run token is held to a budget",
        features=frozenset(_BUDGETED),
    ),
    "fleet-agent-served": Mutant(
        FleetAgentServedClient,
        "fleet-stop-refuses-agent-keys",
        "a stopped gateway serves an agent's key",
        features=frozenset(_FLEET),
    ),
    "fleet-agent-throttled": Mutant(
        FleetAgentThrottledClient,
        "fleet-stop-refuses-agent-keys",
        "a stopped agent's call is answered concurrency_limited",
        features=frozenset(_FLEET),
    ),
    "fleet-optional-served": Mutant(
        FleetOptionalServedClient,
        "fleet-stop-refuses-optional-keys",
        "a stopped gateway serves an optional key",
        features=frozenset(_FLEET),
    ),
    "fleet-scope-ignored": Mutant(
        FleetScopeIgnoredClient,
        "fleet-stop-scope",
        "scope all still serves service keys",
        features=frozenset(_FLEET),
    ),
    "fleet-operator-refused": Mutant(
        FleetOperatorRefusedClient,
        "fleet-stop-serves-operator-reads",
        "a stopped gateway refuses the operator's reads",
        features=frozenset(_FLEET),
    ),
    "fleet-stop-key-starts": Mutant(
        FleetStopKeyStartsClient,
        "fleet-stop-key-cannot-start",
        "the stop key starts the fleet",
        features=frozenset(_FLEET),
    ),
}
