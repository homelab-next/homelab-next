# SPDX-License-Identifier: Apache-2.0
"""Contract for ``inference``: an OpenAI-compatible chat/embeddings endpoint.

Subject = :class:`homelabnext.conform.adapters.openai_compat.OpenAICompat`-shaped client:

    models() -> list[str]
    chat(model, messages, *, max_tokens, temperature) -> ChatResult
    chat_stream(model, messages, *, max_tokens) -> Iterator[str]     feature ``streaming``
    embed(model, texts) -> list[list[float]]                         feature ``embeddings``

The embeddings checks call ``embed_model`` when the subject has one (an embedding role of the
target's own, set in its config), else the model the chat checks call.

A model *gateway* in front of the backends (docs/llm-gateway.md) declares the
feature ``gateway`` and adds :class:`GatewayClient`'s three methods, so the suite can prove what
the gateway is for: a bad key is a clean 401, a configured limit is a 429, and ``/v1/models`` is
exactly the declared role aliases.

A gateway whose keys are scoped by TLP ceiling (ADR-0033 decisions 10 and 11) declares the feature
``tlp-ceiling`` and adds :meth:`TlpCeilingGateway.over_ceiling`: a key whose sending profile's TLP
ceiling is above the ceiling of a role whose prompts leave the lab is refused that role (a 401 or
403 on the chat, never a reply) while it is still served on a role it may call.  The per-request
half of the rule (a request's own label) is the caller's (:func:`homelabnext.registry.model_tlp.admit`):
a gateway with no admission code of its own cannot read it.

A gateway that applies that rule itself to the label a request carries in the ``X-HNX-TLP`` header
(ADR-0038 decisions 5 and 7, the lab's own gateway) declares the feature ``tlp-admit`` and adds
:class:`TlpAdmitGateway`'s two methods: clients that can send header fields
(:class:`LabelledClient`), a role that leaves the lab, a role that stays in it, and a role whose
deployments fail and whose first fallback is refused at admission.  A refusal is a 403 whose error
names its reason (``unlabelled`` or ``above-ceiling``, :data:`TLP_REASONS`).

A gateway that keeps a per-call log declares the feature ``turn-records`` as well: it offers a
:class:`TurnSource`, ``turns(start, end, tags)``, that yields the calls (*turns*) started in a
window and tagged with one of ``tags``, each reduced to the neutral turn record
(:data:`TURN_FIELDS`, checked by :func:`turn_problems`).  How a product logs a call, and how it
receives the tag, is its adapter's business; orchestration telemetry
(``docs/orchestration-telemetry.md``) reads only this record.  The subject's
:meth:`TurnRecordsGateway.turn_records` names a window and tags known to hold turns, so the
suite can check them.

Errors are :class:`InferenceError` with ``.status`` set for HTTP errors (and ``.detail``, the
server's own message).  The target config says
which model to probe (``model``); by default the first model ``models()`` lists.
"""

from __future__ import annotations

import math
import re
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from homelabnext.conform.adapters.anthropic_messages import MessagesClient
from homelabnext.conform.adapters.openai_compat import ChatResult, InferenceError
from homelabnext.status.model import parse_iso

__all__ = [
    "TLP_REASONS",
    "TURN_FIELDS",
    "ChatResult",
    "GatewayClient",
    "InferenceClient",
    "InferenceError",
    "LabelledClient",
    "MessagesGateway",
    "TlpAdmitGateway",
    "TlpCeilingGateway",
    "TurnRecordsGateway",
    "TurnSource",
    "TurnSourceError",
    "is_name",
    "turn_problems",
]


@runtime_checkable
class InferenceClient(Protocol):
    def models(self) -> list[str]: ...

    def chat(
        self,
        model: str,
        messages: Sequence[dict[str, str]],
        *,
        max_tokens: int = 64,
        temperature: float = 0.0,
    ) -> ChatResult: ...

    def chat_stream(
        self, model: str, messages: Sequence[dict[str, str]], *, max_tokens: int = 64
    ) -> Iterator[str]: ...

    def embed(self, model: str, texts: Sequence[str]) -> list[list[float]]: ...


@runtime_checkable
class GatewayClient(InferenceClient, Protocol):
    """Feature ``gateway``: an inference endpoint that is a gateway with keys and limits."""

    def declared_models(self) -> list[str]:
        """The model names the gateway is configured to serve (the role aliases)."""
        ...

    def with_key(self, token: str | None) -> InferenceClient:
        """The same endpoint called with ``token`` as the bearer key (``None``: no key at all)."""
        ...

    def throttled(self) -> tuple[InferenceClient, str, int]:
        """``(client, model, n)``: calls by ``client`` to ``model`` are limited to ``n`` per window."""
        ...


@runtime_checkable
class TlpCeilingGateway(GatewayClient, Protocol):
    """Feature ``tlp-ceiling``: the gateway scopes no key to a role whose TLP ceiling is below
    the key's sending ceiling (ADR-0033 decision 11)."""

    def over_ceiling(self) -> tuple[InferenceClient, str, str]:
        """``(client, refused, served)``: ``client`` is a key whose sending TLP ceiling is above
        the ceiling of role ``refused`` (one whose prompts leave the lab), and that may call role
        ``served``."""
        ...


#: the refusal reasons of a TLP admission a gateway's 403 names (``model_tlp.admit``'s)
TLP_REASONS = ("unlabelled", "above-ceiling")


@runtime_checkable
class LabelledClient(InferenceClient, Protocol):
    """A client that can send a chat with extra request header fields."""

    def chat_fields(
        self,
        model: str,
        messages: Sequence[dict[str, str]],
        fields: Sequence[tuple[str, str]],
        *,
        max_tokens: int = 64,
    ) -> ChatResult:
        """A chat with ``fields`` (``(name, value)`` pairs) as request header fields, each sent
        as a field of its own: a repeated name is several fields, an empty value an empty field."""
        ...


@runtime_checkable
class TlpAdmitGateway(GatewayClient, Protocol):
    """Feature ``tlp-admit``: the gateway admits each request by the TLP label in its
    ``X-HNX-TLP`` header (ADR-0038 decision 5): no field is ``red`` (reason ``unlabelled`` when
    refused), one field is read with ``tlp.read`` (an empty or unknown value is ``red``), more
    than one field is ``red``; a role that leaves the lab judges the request at the higher of its
    label and the key's sending ceiling; a refusal of the requested role is a 403 at once, never a
    fallback."""

    def tlp_admit(self) -> tuple[LabelledClient, LabelledClient, str, str]:
        """``(sender, above, leaving, local)``: ``leaving`` is a role that leaves the lab, whose
        ceiling is ``clear`` or ``green``; ``local`` a role that stays in the lab; ``sender`` a
        key whose sending ceiling is ``clear`` and that may call both; ``above`` a key whose
        sending ceiling is above ``leaving``'s ceiling and that may still call it (the admin key,
        whose ceiling is always ``red``)."""
        ...

    def refused_fallback(self) -> tuple[LabelledClient, str, str | None] | None:
        """``(client, role, served_by)``: every deployment of ``role`` fails with an error that
        moves on, its first fallback is refused at admission (its own limit) and a later fallback
        serves, so the call is served; ``served_by`` is the turn record ``model`` (feature
        ``turn-records``) of that call, the later fallback's deployment, or None when the target
        reads back no turns.  None when the target has no such role.  A TLP-refused
        fallback cannot be built from a rendered config (a role's ceiling and ``leaves_lab``
        include its whole chain, so a fallback is never judged stricter than the role that was
        admitted): the gateway's own unit tests cover that one."""
        ...


@runtime_checkable
class MessagesGateway(GatewayClient, Protocol):
    """Feature ``anthropic-messages``: the gateway also answers the Anthropic Messages protocol
    on ``POST /v1/messages`` (ADR-0058), for a caller that speaks only that protocol.  The same
    per-caller keys (``x-api-key`` or ``Authorization: Bearer``), the same role aliases as
    ``model``, the same limits, TLP admission and fallbacks as the chat route; the reply is a
    Messages reply, an event stream when ``stream`` is true, and every refusal is a Messages error
    envelope (``{"type": "error", "error": {"type", "message"}}``).  Feature ``anthropic-tools``
    adds tool use: the chat role the checks call must be served by a backend that can call tools."""

    def messages_client(self) -> MessagesClient:
        """A client on the gateway's own (admin) key."""
        ...

    def messages_tlp(self) -> tuple[MessagesClient, str, str]:
        """``(sender, leaving, local)`` as :meth:`TlpAdmitGateway.tlp_admit` names them (feature
        ``tlp-admit`` too): ``sender`` is a Messages client on the key whose sending ceiling is
        ``clear``."""
        ...


@dataclass(frozen=True)
class BudgetedCall:
    """What one chat call of a run left behind, feature ``run-budgets``: the reply's status and
    error object (empty when served), its ``X-HNX-Budget-Remaining`` field, the request bodies the
    inference server behind the gateway received for it, and its turn records."""

    status: int
    error: Mapping[str, Any]
    remaining: str | None
    upstream: tuple[Mapping[str, Any], ...]
    turns: tuple[Mapping[str, Any], ...]


def budget_request(
    model: str,
    marker: str,
    *,
    tools: Sequence[str] = (),
    calls: Sequence[str] = (),
    usage: tuple[int, int] | None = None,
    stream: bool = False,
    max_tokens: int = 64,
    parallel: bool = False,
) -> dict[str, Any]:
    """The chat body of a budgeted call: ``tools`` offered by name, and in the prompt the
    directions the fake inference server follows - reply with the tool ``calls``, report
    ``usage`` (input, output) - and ``marker``, by which the call is found again there."""
    prompt = f"Say hello. {marker}"
    if calls:
        prompt += f" [fake-calls:{','.join(calls)}]"
    if usage:
        prompt += f" [fake-usage:{usage[0]},{usage[1]}]"
    body: dict[str, Any] = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
    }
    if tools:
        body["tools"] = [
            {"type": "function", "function": {"name": n, "parameters": {"type": "object"}}}
            for n in tools
        ]
    if parallel:
        body["parallel_tool_calls"] = True
    if stream:
        body["stream"] = True
    return body


@runtime_checkable
class RunBudgetGateway(Protocol):
    """Feature ``run-budgets``: a gateway that holds each verified run to the budgets its run
    token carries (ADR-0047 decisions 6 and 7)."""

    def mint_budget_token(self, trace_id: str, budgets: Mapping[str, Any]) -> str:
        """A run token of the ``required`` key for ``trace_id`` with these ``budgets``."""
        ...

    def budget_call(
        self,
        fields: Sequence[tuple[str, str]],
        *,
        binding: str = "required",
        tools: Sequence[str] = (),
        calls: Sequence[str] = (),
        usage: tuple[int, int] | None = None,
        stream: bool = False,
        max_tokens: int = 64,
        parallel: bool = False,
    ) -> BudgetedCall:
        """A chat call (:func:`budget_request`) on the key bound ``binding`` with the extra
        header ``fields``, to a role that stays in the lab.  A refusal is returned, not
        raised."""
        ...


# --- feature ``turn-records``: a gateway's per-call log as neutral turn records ----------------
#: the neutral turn record, every key always present (``None`` = not reported, never 0):
#:
#: * ``turn_id`` -- the gateway's id of the call (stable: reading a window twice gives the same id)
#: * ``gateway_tag`` -- which of the asked tags the call carried
#: * ``started_at`` -- when the call started, ISO 8601 UTC (``...Z``)
#: * ``duration_ms``, ``ttft_ms`` -- the call's duration and time to its first token
#: * ``model_role`` -- the role alias the caller asked for (ADR-0007), ``model`` -- what served it
#: * ``call_type`` -- the gateway's own name for the kind of call: opaque, per provider, for
#:   display and grouping only (no consumer may branch on its values)
#: * ``status`` -- ``success`` | ``failure``; ``error_code`` -- the HTTP status of a failure
#: * ``input_tokens``, ``output_tokens``, ``cache_read_tokens``, ``cache_hit``, ``cost_usd``
#:
#: Names and numbers only: never a prompt, an answer, a key, a user or a client address.
TURN_FIELDS = (
    "turn_id", "gateway_tag", "started_at", "duration_ms", "ttft_ms", "model_role", "model",
    "call_type", "status", "error_code", "input_tokens", "output_tokens", "cache_read_tokens",
    "cache_hit", "cost_usd",
)  # fmt: skip
#: the turn record's trace fields (ADR-0047 decision 3): a record holds all five or none, so a
#: source that predates them stays valid; the lab's gateway sends them on the calls of a key
#: with ``run_binding``.
#: ``trace_id`` 32 and ``span_id``, ``parent_span_id`` 16 lower-case hex digits, never all zero;
#: ``trace_verified`` a boolean; ``tool_calls`` how many tool calls the reply emitted
_TRACE_FIELDS = ("trace_id", "span_id", "parent_span_id", "trace_verified", "tool_calls")
_TRACE_IDS = {
    "trace_id": re.compile(r"(?!0{32})[0-9a-f]{32}"),
    "span_id": re.compile(r"(?!0{16})[0-9a-f]{16}"),
    "parent_span_id": re.compile(r"(?!0{16})[0-9a-f]{16}"),
}
#: a run budget's marks beside them (ADR-0047 decision 7), each only when it applies:
#: ``budget_phase`` ``wrap-up`` on a call served in wrap-up, ``wrap_up_violation`` true on one
#: whose reply broke wrap-up's bounds
_BUDGET_FIELDS = ("budget_phase", "wrap_up_violation")
#: used with ``fullmatch`` only (a ``$`` would let a trailing newline through)
TURN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
#: what no name holds although its characters allow it, as lookaheads (used in both patterns
#: below, and in ``agent.job.finished``'s ``model``): a URL (a scheme, ``:/`` after two or more
#: characters, as in ``https://`` or ``https:/x``; a drive letter, ``C:/models/x``, is a path),
#: an IPv4 address as a token of its own (a dotted quad alone, after ``x:`` or between ``/``;
#: never a four-part version such as ``v1.0.0.1``), a ``host:port/``, or a mail address (``@``
#: then a dotted domain whose last label is letters, a trailing dot or ``_`` in a label
#: included: ``alice@example.com``, ``bob@example.com.``).  An ``@`` before a version
#: (``model@v1.2``, ``claude-sonnet@vertex.v2``, ``...-v2@20241022``) is a name, and so is
#: ``alice@corp``: a single label after ``@`` is indistinguishable from a deployment-qualified
#: alias (``sonnet@vertex``), so it is accepted.  Whitespace, control characters and ``+`` (the
#: separator of ``+``-joined prose and ``user+tag@`` addresses; no model, alias or call type uses
#: it) are outside both character sets.
#:
#: The residual is an identifier-shaped channel: words joined by ``_``, ``.``, ``-`` or ``/``
#: (``the_prompt_was_...``) pass, as they do in ``run_id``, ``gateway_tag`` and ``tools[].name``,
#: since refusing them would refuse real names (``together_ai``, ``Q4_K_M``, dotted versions).
#: The rule stops a careless source (prose with spaces, URLs, addresses), not a hostile one; the
#: producers are the pinned controller and the operator's gateway.  A controller whose model
#: value fails :data:`MODEL_PATTERN` sends ``model: null`` (the record stays, the name is
#: unknown), as an adapter maps such a turn name to null
NOT_URL_OR_ADDRESS = (
    r"(?!.{2,}:/)"
    r"(?!(?:.*[:/@])?[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:[:/]|$))"
    r"(?!.*:[0-9]{2,5}/)"
    r"(?!.*@(?:[A-Za-z0-9_-]+\.)+[A-Za-z]{2,}\.?(?![A-Za-z0-9.]))"
)
#: the longest ``model``: a served model's path or a cloud ARN can be long
MODEL_MAX = 512
#: ``model``, what served the call: up to :data:`MODEL_MAX` characters; a leading ``/`` (a vLLM
#: model path), ``./`` (llama-server's ``-m ./models/x.gguf``, never ``..``) or a drive letter,
#: and ``//`` (a provider prefix before a path: ``hosted_vllm//models/x``) are allowed, ``@``
#: carries a version, ``:`` a tag (``ollama:llama3``) or an ARN's parts
MODEL_PATTERN = NOT_URL_OR_ADDRESS + rf"(?!\.\.)[A-Za-z0-9/.][A-Za-z0-9._:/@-]{{0,{MODEL_MAX - 1}}}"
#: ``model_role`` and ``call_type``, an alias or a kind of call: up to 128 characters, starting
#: with a letter or a digit, never ``//``
LABEL_PATTERN = NOT_URL_OR_ADDRESS + r"(?!.*//)[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}"
_NAME_RULES = {
    "model": re.compile(MODEL_PATTERN),
    "model_role": re.compile(LABEL_PATTERN),
    "call_type": re.compile(LABEL_PATTERN),
}


def is_name(key: str, value: Any) -> bool:
    """Whether ``value`` may stand in the turn record's name field ``key`` (``model``,
    ``model_role`` or ``call_type``): the one rule the record and every adapter use, so an
    adapter maps a value the record would refuse to null instead of emitting it."""
    rule = _NAME_RULES.get(key)
    return rule is not None and isinstance(value, str) and rule.fullmatch(value) is not None


ERROR_CODE = re.compile(r"[0-9]{3}")
#: a gateway tag: the pattern of ``agent.job.finished``'s ``gateway_tag`` (never a comma)
TAG = re.compile(r"[A-Za-z0-9._:/-]{0,64}[A-Za-z0-9._:-]{1,128}")
_COUNTS = ("duration_ms", "ttft_ms", "input_tokens", "output_tokens", "cache_read_tokens")
_NAMES = ("model_role", "model", "call_type")


class TurnSourceError(RuntimeError):
    """The turn source could not be read (configuration, transport, refusal, shape)."""


@runtime_checkable
class TurnSource(Protocol):
    def turns(self, start: float, end: float, tags: Collection[str]) -> Iterable[Mapping[str, Any]]:
        """The calls started in ``[start, end]`` (epoch seconds, whole seconds suffice) that carry
        one of ``tags``, as neutral turn records (:data:`TURN_FIELDS`); raises
        :class:`TurnSourceError` when the log cannot be read."""
        ...


@runtime_checkable
class TurnRecordsGateway(Protocol):
    """Feature ``turn-records``: the gateway's per-call log as a :class:`TurnSource`."""

    def turn_records(self) -> tuple[TurnSource, float, float, list[str]]:
        """``(source, start, end, tags)``: a window and tags known to hold at least one turn."""
        ...


#: a prompt that holds this is answered with two tool calls by the fake inference server
TWO_TOOL_CALLS = "hnx-two-tool-calls"


@dataclass(frozen=True)
class FleetReply:
    """One chat call's answer, feature ``fleet-stop``: the status and, of a refusal, its code."""

    status: int
    code: str


@runtime_checkable
class FleetStopGateway(Protocol):
    """Feature ``fleet-stop``: a gateway that can be stopped (ADR-0047 decision 11).  The checks
    **stop the gateway under test** and start it again with the admin key, so a target claims the
    feature only for a gateway nothing depends on."""

    def fleet_health(self) -> Mapping[str, Any]:
        """The health document: ``fleet_stopped``, and while stopped ``scope`` and ``held_by``."""
        ...

    def fleet_stop(self, scope: str) -> int:
        """Stop with the stop key at ``scope`` (``agents`` or ``all``); the HTTP status."""
        ...

    def fleet_start(self, who: str) -> int:
        """Start with the key of ``who`` (``admin`` or ``stop-key``); the HTTP status."""
        ...

    def fleet_call(self, who: str) -> FleetReply:
        """One chat call, carrying no run token, on a key of ``who``: ``agent`` (a profile's, or
        one that requires a run token), ``optional`` (``run_binding: optional``), ``service`` or
        ``stop-key``."""
        ...

    def fleet_read(self, who: str) -> int:
        """The status of an operator's read with the key of ``who`` (``admin`` or
        ``telemetry``)."""
        ...


@dataclass(frozen=True)
class TracedCall:
    """What one served chat call left behind, feature ``trace-context``: the ``traceparent``
    values of each request the inference server behind the gateway received for it, and the turn
    records of the call."""

    upstream: tuple[tuple[str, ...], ...]
    turns: tuple[Mapping[str, Any], ...]


@runtime_checkable
class TraceContextGateway(Protocol):
    """Feature ``trace-context``: a gateway that verifies run tokens (ADR-0047 decision 5), with a
    key whose ``run_binding`` is ``required`` and one whose is ``optional``."""

    def trace_call(
        self,
        binding: str,
        fields: Sequence[tuple[str, str]],
        *,
        leaving: bool = False,
        two_tool_calls: bool = False,
    ) -> TracedCall:
        """A chat call on the key bound ``binding`` with the extra header ``fields``, to a role
        that stays in the lab, or with ``leaving`` to one that leaves it; with ``two_tool_calls``
        the prompt holds :data:`TWO_TOOL_CALLS`.  A refusal raises
        :class:`InferenceError`."""
        ...

    def mint_token(self, binding: str, trace_id: str, *, expired: bool = False) -> str:
        """A run token of that key for ``trace_id``, signed with the gateway's run token key."""
        ...


def _count(v: Any) -> bool:
    return v is None or (isinstance(v, int) and not isinstance(v, bool) and v >= 0)


def turn_problems(turn: Any) -> list[str]:
    """Why ``turn`` is not a neutral turn record (empty when it is): exactly :data:`TURN_FIELDS`,
    or those and the five trace fields (and with them a run budget's marks), each value of its
    kind.  A consumer refuses a record with problems, so no source can widen
    what is stored."""
    if not isinstance(turn, Mapping):
        return [f"a turn is an object, not {type(turn).__name__}"]
    probs = []
    fields = TURN_FIELDS + (_TRACE_FIELDS if set(turn) & set(_TRACE_FIELDS) else ())
    if set(turn) & set(_TRACE_FIELDS):
        fields += tuple(k for k in _BUDGET_FIELDS if k in turn)
    extra, missing = sorted(set(turn) - set(fields)), sorted(set(fields) - set(turn))
    if extra:
        probs.append(f"fields outside the turn record: {', '.join(map(str, extra))[:200]}")
    if missing:
        probs.append(f"missing fields: {', '.join(missing)}")
    tid, tag, start = turn.get("turn_id"), turn.get("gateway_tag"), turn.get("started_at")
    if not (isinstance(tid, str) and TURN_ID.fullmatch(tid)):
        probs.append("turn_id is not an id")
    if not (isinstance(tag, str) and TAG.fullmatch(tag)):
        probs.append("gateway_tag is not a tag")
    try:
        ok = isinstance(start, str) and start.endswith("Z") and parse_iso(start) is not None
    except (ValueError, OverflowError):
        ok = False
    if not ok:
        probs.append("started_at is not an ISO 8601 UTC time")
    probs += [f"{k} is not a count" for k in _COUNTS if not _count(turn.get(k))]
    probs += [
        f"{k} is not a name" for k in _NAMES if turn.get(k) is not None and not is_name(k, turn[k])
    ]
    for k, rule in _TRACE_IDS.items():
        v = turn.get(k)
        if v is not None and not (isinstance(v, str) and rule.fullmatch(v)):
            probs.append(f"{k} is not a trace or span id")
    if not isinstance(turn.get("trace_verified"), bool | None):
        probs.append("trace_verified is not a boolean or null")
    if not _count(turn.get("tool_calls")):
        probs.append("tool_calls is not a count")
    if "budget_phase" in turn and turn["budget_phase"] != "wrap-up":
        probs.append("budget_phase is not wrap-up")
    if "wrap_up_violation" in turn and turn["wrap_up_violation"] is not True:
        probs.append("wrap_up_violation is not true")
    if turn.get("status") not in (None, "success", "failure"):
        probs.append("status is not success, failure or null")
    code = turn.get("error_code")
    if code is not None and not (isinstance(code, str) and ERROR_CODE.fullmatch(code)):
        probs.append("error_code is not a three-digit status")
    if turn.get("cache_hit") not in (None, True, False):
        probs.append("cache_hit is not a boolean or null")
    cost = turn.get("cost_usd")
    if cost is not None and not (
        isinstance(cost, int | float)
        and not isinstance(cost, bool)
        and math.isfinite(cost)
        and cost >= 0
    ):
        probs.append("cost_usd is not a non-negative number")
    return probs


#: members newer than 1.0 (ADR-0041 decision 1)
SINCE = {
    "TraceContextGateway.trace_call": "1.1",
    "TraceContextGateway.mint_token": "1.1",
    "RunBudgetGateway.mint_budget_token": "1.1",
    "RunBudgetGateway.budget_call": "1.1",
}
