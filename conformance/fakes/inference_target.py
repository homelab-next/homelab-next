# SPDX-License-Identifier: Apache-2.0
"""``inference`` / ``fast-classifier`` fakes built on the wave-2 fake OpenAI server."""

from __future__ import annotations

import base64
import json
import re
import secrets
import time
from collections.abc import Collection, Mapping
from dataclasses import replace
from typing import Any, ClassVar

from conformance.fakes.openai_server import FakeOpenAIServer, Rule, directions, label_rule
from conformance.protocols.inference import (
    TURN_FIELDS,
    TWO_TOOL_CALLS,
    BudgetedCall,
    FleetReply,
    TracedCall,
    budget_request,
)
from homelabnext import tlp
from homelabnext.conform.adapters.anthropic_messages import MessagesClient
from homelabnext.conform.adapters.llm_gateway import error_object
from homelabnext.conform.adapters.openai_classifier import OpenAIClassifier
from homelabnext.conform.adapters.openai_compat import ChatResult, OpenAICompat
from homelabnext.orchestration.trace import (
    AUDIENCE_GATEWAY,
    MISMATCH_CODES,
    RUN_TOKEN_HEADER,
    TraceError,
    mint_run_token,
    parse_traceparent,
    verify_run_token,
)
from homelabnext.status.model import iso, parse_iso

MODEL = "example-chat-4b"
#: a role whose prompts leave the lab, at the TLP ceiling clear (ADR-0033 decision 10)
CLOUD_ROLE = "example-remote-chat"
GATEWAY_KEY = "sk-fake-gateway-key-0000"
THROTTLE_KEY = "sk-fake-throttle-key-0000"
THROTTLE_N = 2
#: a key whose sending TLP ceiling (amber) is above CLOUD_ROLE's: scoped to MODEL only
OVER_KEY = "sk-fake-over-ceiling-key-0000"
#: a key whose sending TLP ceiling is clear: it may call CLOUD_ROLE with a label within it
SENDER_KEY = "sk-fake-clear-sender-key-0000"
#: an embedding role (the embeddings checks call it, ``embed_model``)
EMBED_MODEL = "example-embed"
#: a role whose deployments fail and whose first fallback is refused: a later fallback serves it
FAILOVER_ROLE = "example-failover"
#: the keys that carry run tokens (feature ``trace-context``): alias and binding
RUN_KEYS = {
    "required": ("sk-fake-run-required-key-0000", "run-required"),
    "optional": ("sk-fake-run-optional-key-0000", "run-optional"),
}
RUN_KID = "k1"
RUN_KEY = b"conformance-fake-run-token-key-0000000000"
#: each key's sending TLP ceiling (the admin key's is always red)
KEY_CEILINGS = {
    GATEWAY_KEY: tlp.Label.RED,
    THROTTLE_KEY: tlp.Label.RED,
    OVER_KEY: tlp.Label.AMBER,
    SENDER_KEY: tlp.Label.CLEAR,
    RUN_KEYS["required"][0]: tlp.Label.CLEAR,
}
#: the roles that leave the lab and their ceilings (every other role stays in it, ceiling red)
LEAVING = {CLOUD_ROLE: tlp.Label.CLEAR}
TLP_HEADER = "X-HNX-TLP"


def _listed(allowed, name: str) -> bool:
    """The lab gateway's matching of a wrap-up name (ADR-0047 decision 7): every character outside
    ``[A-Za-z0-9]`` read as ``_``, equal or ending in ``_`` and the name."""
    have = "_" + re.sub(r"[^A-Za-z0-9]", "_", name)
    return any(have.endswith("_" + re.sub(r"[^A-Za-z0-9]", "_", want)) for want in allowed if want)


class TlpGatewayServer(FakeOpenAIServer):
    """The fake in gateway mode with the per-request TLP admission of ADR-0038 decision 5: no
    ``X-HNX-TLP`` field is red (``unlabelled``), one field is ``tlp.read``, more than one is red; a
    role that leaves the lab judges at the higher of the label and the key's sending ceiling.
    ``leaving`` (role -> ceiling) and ``key_ceilings`` (key -> sending ceiling) default to this
    module's :data:`LEAVING` and :data:`KEY_CEILINGS`.

    A call on a key of :data:`RUN_KEYS` is first judged by its run token (ADR-0047 decision 5);
    a served one adds a turn record to ``turn_log`` and, to ``upstream_log``, the ``traceparent``
    an inference server behind the gateway would have received."""

    #: what the fleet stop mutants change (ADR-0047 decision 11)
    stops_agents = True
    stops_optional = True
    honours_scope = True
    serves_operator = True
    stop_key_starts = False
    agent_refusal: tuple[int, str] = (403, "fleet_stopped")
    #: what the mutants change
    records_verified = True
    requires_token = True
    refuses_twice = True
    binds_trace = True
    refuses_bad_optional = True
    local_only = True
    #: what the run budget mutants change (ADR-0047 decisions 6 and 7)
    refusal_status = 403
    counts_streamed = True
    stops_parallel = True
    narrows = True
    marks_violation = True
    budgets_unverified = False
    counts_tool_calls = True

    def __init__(
        self,
        *args,
        leaving: Mapping[str, tlp.Label] | None = None,
        key_ceilings: Mapping[str, tlp.Label] | None = None,
        **kw,
    ) -> None:
        super().__init__(*args, **kw)
        self.leaving = dict(LEAVING if leaving is None else leaving)
        self.key_ceilings = dict(KEY_CEILINGS if key_ceilings is None else key_ceilings)
        self.turn_log: list[dict] = []
        self.upstream_log: list[tuple[str, ...]] = []
        #: the scope of the fleet stop, "" while the fleet runs
        self.fleet = ""
        #: what each run has spent, by trace id
        self.runs: dict[str, dict[str, Any]] = {}

    def judge(self, fields: list[str], leaves: bool, sender: tlp.Label) -> tlp.Label:
        label = tlp.read(fields[0]) if len(fields) == 1 else tlp.Label.RED
        return max(label, sender) if leaves else label

    def unlabelled(self, fields: list[str]) -> bool:
        return not fields

    def gate(self, headers, path, model):
        fields = list(headers.get_all(TLP_HEADER) or [])
        token = (
            (headers.get("Authorization") or "Bearer " + (headers.get("x-api-key") or ""))
            .removeprefix("Bearer ")
            .strip()
        )
        run = next(((b, a) for b, (k, a) in RUN_KEYS.items() if k == token), None)
        refused = self.fleet_refusal(token, run[0] if run else "")
        if refused is not None:
            return refused
        trace = None
        if run is not None:
            trace = self.admit_run(headers, *run)
            if isinstance(trace, tuple):
                return trace
        ceiling = self.leaving.get(model, tlp.Label.RED)
        sender = self.key_ceilings.get(token, tlp.Label.RED)
        label = self.judge(fields, model in self.leaving, sender)
        if label <= ceiling:
            if trace is not None:
                self.record(trace, headers, model in self.leaving)
            return None
        reason = "unlabelled" if self.unlabelled(fields) else "above-ceiling"
        return 403, f"tlp refused ({reason}): judged at {label}, above the ceiling {ceiling}"

    def fleet_refusal(self, token: str, binding: str):
        """``(status, error)`` when the fleet stop holds the key of ``token``, else None.  A key
        that requires a run token is an agent's; the admin key is always served."""
        if not self.fleet or token == GATEWAY_KEY:
            return None
        status, code = 403, "fleet_stopped"
        if binding == "required":
            held, (status, code) = self.stops_agents, self.agent_refusal
        elif binding == "optional":
            held = self.stops_optional
        else:
            held = self.fleet == "all" and self.honours_scope
        if not held:
            return None
        return status, {"message": f"{code}: the fleet is stopped", "type": "permission_error",
                        "code": code}  # fmt: skip

    def admit_run(self, headers, binding: str, alias: str):
        """The trace of the call, or ``(status, message)``."""
        sent = headers.get_all(RUN_TOKEN_HEADER) or []
        try:
            parent = parse_traceparent(headers.get("traceparent") or "")
        except TraceError:
            parent = None
        asserted = {
            "trace_id": parent.trace_id if parent else None,
            "parent_span_id": parent.span_id if parent else None,
            "span_id": secrets.token_hex(8) if parent else None,
        }
        unverified = {**asserted, "trace_verified": False, "tool_calls": 0}
        if not sent:
            if binding == "required" and self.requires_token:
                return 401, "run_token_required: this key carries a run token"
            return unverified
        refused = 401, "run_token_invalid: the run token is refused"
        if len(sent) > 1 and self.refuses_twice:
            return refused
        try:
            trace_id = parent.trace_id if parent else None
            if not self.binds_trace:  # take the token's own word for it
                payload = sent[0].split(".")[1]
                trace_id = json.loads(base64.urlsafe_b64decode(payload + "=="))["trace_id"]
            verify_run_token(
                sent[0], keys={RUN_KID: RUN_KEY}, audience=AUDIENCE_GATEWAY, now=time.time(),
                trace_id=trace_id, key_alias=alias,
            )  # fmt: skip
        except TraceError as exc:
            if exc.code in MISMATCH_CODES:
                return 403, "run_token_mismatch: the run token is for another key or trace"
            if binding == "optional" and not self.refuses_bad_optional:
                return unverified
            return refused
        except (IndexError, KeyError, ValueError):
            return refused
        return {**unverified, "trace_verified": self.records_verified}

    def account(self, headers, path, req):
        """The run budgets of a chat call of a run key, as the lab's gateway holds them; the turn
        record is the one :meth:`gate` just added."""
        token = (headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        if path != "/v1/chat/completions" or token not in (k for k, _ in RUN_KEYS.values()):
            return None, {}
        row = self.turn_log[-1]
        if row["trace_verified"]:
            payload = headers.get(RUN_TOKEN_HEADER).split(".")[1]
            budgets = json.loads(base64.urlsafe_b64decode(payload + "=="))["budgets"]
        elif self.budgets_unverified:
            budgets = dict.fromkeys(("max_input_tokens", "max_output_tokens"), 1 << 30)
            budgets["max_tool_calls"] = 0
        else:
            return None, {}
        run = self.runs.setdefault(
            row["trace_id"], {"in": 0, "out": 0, "calls": 0, "turns": 0, "closed": False}
        )
        allowed = budgets.get("wrap_up_tools", ["finding.file", "finding.write", "recall.ack"])
        wrap = run["calls"] >= budgets["max_tool_calls"]
        over = next(
            (
                (name, budgets[f"max_{name}"], run[key])
                for name, key, asked in (
                    ("input_tokens", "in", 1),
                    ("output_tokens", "out", req.get("max_tokens") or 0),
                )
                if run[key] + asked > budgets[f"max_{name}"]
            ),
            None,
        )
        left = (
            f"input_tokens={max(budgets['max_input_tokens'] - run['in'], 0)}, "
            f"output_tokens={max(budgets['max_output_tokens'] - run['out'], 0)}, "
            f"tool_calls={max(budgets['max_tool_calls'] - run['calls'], 0)}"
        )
        fields = {"X-HNX-Budget-Remaining": left}
        if over or run["closed"] or (wrap and run["turns"] >= 2):
            name, limit, used = over or ("tool_calls", budgets["max_tool_calls"], run["calls"])
            row["status"] = "failure"
            return (self.refusal_status, {
                "message": f"run_budget_exhausted: budget {name}, limit {limit}, used {used}",
                "type": "permission_error", "code": "run_budget_exhausted",
                "budget": name, "limit": limit, "used": used,
            }), fields  # fmt: skip
        calls, used_tokens = directions(req)
        tools = req.get("tools")
        if wrap:
            run["turns"] += 1
            row["budget_phase"] = "wrap-up"
            if tools and self.narrows:
                req["tools"] = [t for t in tools if _listed(allowed, t["function"]["name"])]
                req["tool_choice"] = "auto"
            if self.marks_violation and not all(_listed(allowed, n) for n in calls):
                run["closed"] = row["wrap_up_violation"] = True
        elif tools and self.stops_parallel and budgets["max_tool_calls"] - run["calls"] < 4:
            req["parallel_tool_calls"] = False
        used_in, used_out = used_tokens or (1, 1)
        run["in"] += used_in
        run["out"] += used_out
        if self.counts_streamed or not req.get("stream"):
            run["calls"] += len(calls)
        return None, fields

    def record(self, trace: dict, headers, leaves: bool) -> None:
        sent: tuple[str, ...] = ()
        verified = trace["trace_verified"] or not self.records_verified
        if verified and trace["span_id"] and not (leaves and self.local_only):
            sent = (f"00-{trace['trace_id']}-{trace['span_id']}-01",)
        self.upstream_log.append(sent)
        row = dict.fromkeys(TURN_FIELDS) | trace
        asked = TWO_TOOL_CALLS in json.dumps(self.requests[-1]["body"])
        row["tool_calls"] = 2 if asked and self.counts_tool_calls else 0
        row |= {"turn_id": f"run-{len(self.turn_log)}", "status": "success",
                "gateway_tag": headers.get("X-HNX-Tag") or "run-untagged",
                "started_at": iso(time.time())}  # fmt: skip
        self.turn_log.append(row)


#: the fake gateway's per-call log: two jobs' tags, three calls, in one hour
TURN_TAGS = ["run-f001", "run-f002"]
TURN_WINDOW = (parse_iso("2026-01-01T00:00:00Z"), parse_iso("2026-01-01T01:00:00Z"))


def start_server(models: Collection[str] = (MODEL,), **kw) -> FakeOpenAIServer:
    return FakeOpenAIServer(
        models=list(models), default_reply="This is a canned reply.", **kw
    ).start()


class FakeInferenceClient(OpenAICompat):
    """An :class:`OpenAICompat` wired to a private fake server in gateway mode (keys, a
    throttled key and a key scoped away from a role above its TLP ceiling), so the ``gateway`` and
    ``tlp-ceiling`` checks run against it too; stopped by ``close``."""

    #: the scope the gateway gives each key (the generator scopes no key to a role whose TLP
    #: ceiling is below the key's sending ceiling)
    KEY_MODELS: ClassVar[Mapping[str, list[str]]] = {
        OVER_KEY: [MODEL],
        SENDER_KEY: [MODEL, CLOUD_ROLE],
    }
    SERVER: ClassVar[type[FakeOpenAIServer]] = TlpGatewayServer

    def __init__(self) -> None:
        self.server = self.SERVER(
            models=self.declared_models(),
            default_reply="This is a canned reply.",
            api_keys=[
                GATEWAY_KEY,
                THROTTLE_KEY,
                OVER_KEY,
                SENDER_KEY,
                *(key for key, _ in RUN_KEYS.values()),
            ],
            key_limits={THROTTLE_KEY: THROTTLE_N},
            key_models=dict(self.KEY_MODELS),
        ).start()
        super().__init__(
            self.server.url,
            auth=lambda: f"Bearer {GATEWAY_KEY}",
            features=(
                "embeddings", "streaming", "gateway", "tlp-ceiling", "tlp-admit", "turn-records",
                "anthropic-messages", "anthropic-tools", "trace-context", "run-budgets",
                "fleet-stop",
            ),
        )  # fmt: skip
        self.model = MODEL
        self.embed_model = EMBED_MODEL
        self.closers.append(self.server.stop)

    def declared_models(self) -> list[str]:
        return [MODEL, CLOUD_ROLE, EMBED_MODEL, FAILOVER_ROLE]

    def with_key(self, token: str | None) -> OpenAICompat:
        return OpenAICompat(self.server.url, auth=lambda: f"Bearer {token}" if token else None)

    def throttled(self) -> tuple[OpenAICompat, str, int]:
        return self.with_key(THROTTLE_KEY), MODEL, THROTTLE_N

    def over_ceiling(self) -> tuple[OpenAICompat, str, str]:
        return self.with_key(OVER_KEY), CLOUD_ROLE, MODEL

    def tlp_admit(self) -> tuple[OpenAICompat, OpenAICompat, str, str]:
        return self.with_key(SENDER_KEY), self.with_key(GATEWAY_KEY), CLOUD_ROLE, MODEL

    def refused_fallback(self) -> tuple[OpenAICompat, str, None]:
        # the fake has no deployments to fail: it serves the role as its later fallback would,
        # and its turn log is canned, so there is no call to read back
        return self, FAILOVER_ROLE, None

    def messages_client(self) -> MessagesClient:
        return MessagesClient(self.server.url, key=lambda: GATEWAY_KEY)

    def messages_tlp(self) -> tuple[MessagesClient, str, str]:
        return MessagesClient(self.server.url, key=lambda: SENDER_KEY), CLOUD_ROLE, MODEL

    def fleet_health(self) -> dict:
        scope = self.server.fleet
        held = [{"switch": "stop-flag", "reason": "set"}] if scope else []
        return {"fleet_stopped": bool(scope), "held_by": held} | ({"scope": scope} if scope else {})

    def fleet_stop(self, scope: str) -> int:
        self.server.fleet = "all" if "all" in (scope, self.server.fleet) else "agents"
        return 200

    def fleet_start(self, who: str) -> int:
        if who != "admin" and not self.server.stop_key_starts:
            return 403
        self.server.fleet = ""
        return 200

    def fleet_call(self, who: str) -> FleetReply:
        key = {
            "agent": RUN_KEYS["required"][0],
            "optional": RUN_KEYS["optional"][0],
            "service": SENDER_KEY,
            "stop-key": "sk-fake-fleet-stop-key-0000",
        }[who]
        body = {"model": MODEL, "messages": [{"role": "user", "content": "Say hello."}]}
        status, _, raw = self.with_key(key).post_fields("/v1/chat/completions", body, [])
        return FleetReply(status, str(error_object(status, raw).get("code", "")))

    def fleet_read(self, who: str) -> int:
        return 200 if self.server.serves_operator or not self.server.fleet else 403

    def trace_call(
        self, binding, fields, *, leaving: bool = False, two_tool_calls: bool = False
    ) -> TracedCall:
        client = self.with_key(RUN_KEYS[binding][0])
        turns, upstream = len(self.server.turn_log), len(self.server.upstream_log)
        model = CLOUD_ROLE if leaving else MODEL
        ask = f"Look up two things. {TWO_TOOL_CALLS}" if two_tool_calls else "Say hello."
        client.chat_fields(model, [{"role": "user", "content": ask}], fields)
        return TracedCall(
            tuple(self.server.upstream_log[upstream:]), tuple(self.server.turn_log[turns:])
        )

    def budget_call(self, fields, *, binding: str = "required", **request) -> BudgetedCall:
        client = self.with_key(RUN_KEYS[binding][0])
        tag = f"run-budget-{secrets.token_hex(8)}"
        turns = len(self.server.turn_log)
        status, headers, raw = client.post_fields(
            "/v1/chat/completions",
            budget_request(MODEL, tag, **request),
            [*fields, ("X-HNX-Tag", tag)],
        )
        upstream = [
            r["body"] for r in list(self.server.requests) if tag in json.dumps(r.get("body"))
        ]
        error = json.loads(raw)["error"] if status >= 300 else {}
        return BudgetedCall(
            status,
            error,
            headers.get("X-HNX-Budget-Remaining"),
            () if error else tuple(upstream),
            tuple(self.server.turn_log[turns:]),
        )

    def mint_budget_token(self, trace_id: str, budgets) -> str:
        return self._mint("required", trace_id, budgets, time.time())

    def mint_token(self, binding: str, trace_id: str, *, expired: bool = False) -> str:
        now = time.time() - (3600 if expired else 0)
        budgets = {
            "max_input_tokens": 100_000,
            "max_output_tokens": 100_000,
            "max_runtime_s": 60,
            "max_tool_calls": 50,
        }
        return self._mint(binding, trace_id, budgets, now)

    def _mint(self, binding: str, trace_id: str, budgets, now: float) -> str:
        return mint_run_token(
            key=RUN_KEY,
            kid=RUN_KID,
            aud=AUDIENCE_GATEWAY,
            trace_id=trace_id,
            run_id="run-conformance",
            profile="profile:conformance",
            budgets=dict(budgets),
            deadline=now + 60,
            now=now,
            key_alias=RUN_KEYS[binding][1],
        )

    def turn_records(self) -> tuple[FakeTurnSource, float, float, list[str]]:
        return FakeTurnSource(fake_turns()), *TURN_WINDOW, list(TURN_TAGS)


def fake_turns() -> list[dict]:
    """The fake gateway's log as neutral turn records (fictional)."""
    lo = TURN_WINDOW[0]
    rows = [
        ("call-f1", TURN_TAGS[0], 60),
        ("call-f2", TURN_TAGS[0], 120),
        ("call-f3", TURN_TAGS[1], 900),
    ]
    return [
        dict.fromkeys(TURN_FIELDS)
        | {"turn_id": tid, "gateway_tag": tag, "started_at": iso(lo + s), "model_role": MODEL,
           "status": "success", "input_tokens": 100, "output_tokens": 20, "cost_usd": 0.0}
        for tid, tag, s in rows
    ]  # fmt: skip


class FakeTurnSource:
    """A :class:`~conformance.protocols.inference.TurnSource` over a list of turn records."""

    def __init__(self, turns: list[dict]) -> None:
        self.log = turns

    def turns(self, start: float, end: float, tags: Collection[str]) -> list[dict]:
        wanted = set(tags)
        return [
            dict(t)
            for t in self.log
            if t["gateway_tag"] in wanted and start <= parse_iso(t["started_at"]) <= end
        ]


class CeilingIgnoredClient(FakeInferenceClient):
    """Defect: the gateway scopes the over-ceiling key to every role, so an amber-ceiling sender
    reaches a role whose prompts leave the lab at clear (a gateway with no admission of its own has
    only key scope to stop it)."""

    KEY_MODELS: ClassVar[Mapping[str, list[str]]] = {}
    SERVER = FakeOpenAIServer


class _LabelOnlyServer(TlpGatewayServer):
    def judge(self, fields, leaves, sender):
        return super().judge(fields, False, sender)


class LabelOnlyClient(FakeInferenceClient):
    """Defect: a role that leaves the lab judges a request at its label alone, so a key whose
    sending ceiling is above the role's reaches it by claiming a lower label."""

    SERVER = _LabelOnlyServer


class _LenientLabelServer(TlpGatewayServer):
    def judge(self, fields, leaves, sender):
        value = fields[0].strip() if len(fields) == 1 else ""
        unknown = value.lower().removeprefix("tlp:") != "red"
        if value and unknown and tlp.read(value) is tlp.Label.RED:
            fields = ["clear"]  # the defect: a value that is no label reads as clear
        return super().judge(fields, leaves, sender)


class LenientLabelClient(FakeInferenceClient):
    """Defect: an ``X-HNX-TLP`` value that is not a label (``bogus``, a look-alike) reads as
    ``clear`` instead of ``red``."""

    SERVER = _LenientLabelServer


class _EmptyFieldServer(TlpGatewayServer):
    def unlabelled(self, fields):
        return not [f for f in fields if f.strip()]


class EmptyFieldUnlabelledClient(FakeInferenceClient):
    """Defect: an empty ``X-HNX-TLP`` field is read as no field, so it is refused as
    ``unlabelled`` rather than as a label that reads red."""

    SERVER = _EmptyFieldServer


class TlpSubstituteClient(FakeInferenceClient):
    """Defect: a TLP refusal of the requested role falls back to another role, which answers
    under the requested alias: to the caller that is a served request (the server admits all)."""

    SERVER = FakeOpenAIServer


class _WrongStopReasonServer(TlpGatewayServer):
    messages_stop_reason = "stop"


class WrongStopReasonClient(FakeInferenceClient):
    """Defect: the Messages route answers an OpenAI finish_reason (``stop``) as its stop_reason."""

    SERVER = _WrongStopReasonServer


class _OpenAIErrorsServer(TlpGatewayServer):
    messages_error_envelope = False


class OpenAIErrorsClient(FakeInferenceClient):
    """Defect: the Messages route refuses in the OpenAI error envelope, which no Messages SDK parses."""

    SERVER = _OpenAIErrorsServer


class _NoXApiKeyServer(TlpGatewayServer):
    messages_x_api_key = False


class NoXApiKeyClient(FakeInferenceClient):
    """Defect: the Messages route reads only Authorization, so a caller that sends the key as
    x-api-key (every Anthropic SDK) is refused."""

    SERVER = _NoXApiKeyServer


class WrongModelClient(FakeInferenceClient):
    """Defect: the reply names a different model than the one asked for (a silent alias swap)."""

    def chat(self, model, messages, **kw) -> ChatResult:
        return replace(super().chat(model, messages, **kw), model="substituted-model")


def classifier_rules() -> list[Rule]:
    return [
        label_rule(r"wonderful|excellent|great|thank", "positive", 0.95),
        label_rule(r"terrible|awful|broken|failure", "negative", 0.93),
        Rule(r"^$", json.dumps({"label": "negative", "confidence": 0.4})),
    ]


class FakeServerClassifier(OpenAIClassifier):
    """The OpenAI-backed classifier over a fake server with rule-based answers."""

    def __init__(self) -> None:
        self.server = FakeOpenAIServer(
            models=[MODEL],
            rules=classifier_rules(),
            default_reply=json.dumps({"label": "positive", "confidence": 0.3}),
        ).start()
        client = OpenAICompat(self.server.url)
        client.closers.append(self.server.stop)
        super().__init__(client, MODEL)


def _trace_mutant(name: str, **change) -> type[FakeInferenceClient]:
    """A fake gateway with one rule of the run token admission changed."""
    server = type(f"_{name}Server", (TlpGatewayServer,), change)
    return type(name, (FakeInferenceClient,), {"SERVER": server})


TraceUnverifiedClient = _trace_mutant("TraceUnverified", records_verified=False)
TraceTokenNotRequiredClient = _trace_mutant("TraceTokenNotRequired", requires_token=False)
TraceFirstTokenClient = _trace_mutant("TraceFirstToken", refuses_twice=False)
TraceAnyTraceClient = _trace_mutant("TraceAnyTrace", binds_trace=False)
TraceLenientOptionalClient = _trace_mutant("TraceLenientOptional", refuses_bad_optional=False)
TraceLeakingClient = _trace_mutant("TraceLeaking", local_only=False)
BudgetRefusalIs429Client = _trace_mutant("BudgetRefusalIs429", refusal_status=429)
BudgetStreamUncountedClient = _trace_mutant("BudgetStreamUncounted", counts_streamed=False)
BudgetParallelKeptClient = _trace_mutant("BudgetParallelKept", stops_parallel=False)
BudgetToolsKeptClient = _trace_mutant("BudgetToolsKept", narrows=False)
BudgetViolationIgnoredClient = _trace_mutant("BudgetViolationIgnored", marks_violation=False)
BudgetUnverifiedClient = _trace_mutant("BudgetUnverified", budgets_unverified=True)
TraceNoToolCountClient = _trace_mutant("TraceNoToolCount", counts_tool_calls=False)
FleetAgentServedClient = _trace_mutant("FleetAgentServed", stops_agents=False)
FleetAgentThrottledClient = _trace_mutant(
    "FleetAgentThrottled", agent_refusal=(429, "concurrency_limited")
)
FleetOptionalServedClient = _trace_mutant("FleetOptionalServed", stops_optional=False)
FleetScopeIgnoredClient = _trace_mutant("FleetScopeIgnored", honours_scope=False)
FleetOperatorRefusedClient = _trace_mutant("FleetOperatorRefused", serves_operator=False)
FleetStopKeyStartsClient = _trace_mutant("FleetStopKeyStarts", stop_key_starts=True)
