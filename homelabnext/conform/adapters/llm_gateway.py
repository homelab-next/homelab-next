# SPDX-License-Identifier: Apache-2.0
"""The ``inference`` contract through an LLM gateway, stdlib HTTP.

``make(**config)`` returns a :class:`GatewayTarget`: the library's own
:class:`~homelabnext.conform.adapters.openai_compat.OpenAICompat` client on the gateway endpoint
(``HNX_ENDPOINT_<CAPABILITY>``, default ``HNX_ENDPOINT_LLM_GATEWAY``), calling with the gateway's
admin key, plus the three methods of feature ``gateway``
(:class:`conformance.protocols.inference.GatewayClient`):

* ``declared_models()`` - the role aliases of the role table the gateway config was generated from
  (``roles``, a path relative to the checkout), so ``/v1/models`` is compared with the source of
  truth rather than with itself;
* ``with_key(token)`` - the same endpoint with another bearer key, or none;
* ``throttled()`` - a client on the key that the generated config limits (``throttle_key``,
  ``throttle_model``, ``throttle_requests``: the lab's ``conformance-throttle`` key);
* ``over_ceiling()`` (feature ``tlp-ceiling``) - a client on a key whose sending TLP ceiling is
  above a cloud role's (``over_ceiling_key``), the role it must be refused
  (``over_ceiling_model``) and one it may call (``over_ceiling_served``);
* ``tlp_admit()`` and ``refused_fallback()`` (feature ``tlp-admit``, a gateway that reads the
  ``X-HNX-TLP`` header, ADR-0038) - a client on a key whose sending ceiling is ``clear``
  (``tlp_sender_key``), the admin key, a role that leaves the lab (``tlp_model``) and one that
  stays in it (``tlp_local_model``); and a role whose deployments fail and whose first fallback is
  refused at admission (``failover_model``, optional), with the deployment that must serve it
  (``failover_served``, read back from the turn records when ``telemetry_key`` is set);
* ``turn_records()`` (feature ``turn-records``, the lab's own gateway) - sends a few calls tagged
  ``X-HNX-Tag`` (two tags of this run, two calls refused by TLP when ``tlp_model`` is set) on
  ``turn_model`` (default ``model``), then reads them back through
  :mod:`homelabnext.conform.adapters.gateway_usage` with the telemetry reader's key
  (``telemetry_key``).

* ``messages_client()`` and ``messages_tlp()`` (features ``anthropic-messages`` and
  ``anthropic-tools``, ADR-0058) - a :class:`~.anthropic_messages.MessagesClient` on the gateway's
  own key, and on the ``tlp_sender_key`` key with the two roles of ``tlp_admit()``;

* ``trace_call()`` and ``mint_token()`` (feature ``trace-context``, ADR-0047) - a call on a key
  whose ``run_binding`` is ``required`` or ``optional`` (``run_required_key``,
  ``run_optional_key`` and their aliases) to ``turn_model``, or to ``tlp_model``, and what it
  left: its turn records (``telemetry_key``) and the ``traceparent`` of each request the fake
  inference server received for it, read from that server
  (``HNX_ENDPOINT_<UPSTREAM_CAPABILITY>``).  Tokens are signed with ``run_key``.

* ``fleet_*()`` (feature ``fleet-stop``, ADR-0047 decision 11) - **they stop the gateway under
  test** with ``fleet_stop_key`` and start it with the admin key: claim the feature only for a
  gateway nothing depends on.  The agent's key is ``run_required_key``, the service key
  ``tlp_sender_key``.

``embed_model`` names the embedding role the embeddings checks call (default: ``model``).

Keys are ``secret:`` references, read from ``HNX_SECRET_<NAME>`` at every call (never held).
Nothing here is product specific: the target file shape is the gateway contract, so a gateway
swap (ADR-0022 names the documented exit) is a target file plus this suite (docs/llm-gateway.md).
"""

from __future__ import annotations

import json
import math
import secrets
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from conformance.protocols.inference import (
    TWO_TOOL_CALLS,
    BudgetedCall,
    FleetReply,
    TracedCall,
    budget_request,
)
from homelabnext._http import safe_urlopen
from homelabnext.orchestration.trace import AUDIENCE_GATEWAY, mint_run_token
from homelabnext.registry.model import secret_env_name
from homelabnext.registry.models import RoleTable

from ._env import AdapterConfigError, env_secret, header_secret, resolve, run_token
from .anthropic_messages import MessagesClient
from .openai_compat import InferenceError, OpenAICompat

__all__ = ["GatewayTarget", "RunKeys", "make"]


@dataclass(frozen=True)
class RunKeys:
    """Feature ``trace-context``: the variables of the run token key and of the two bound callers'
    keys, their aliases, and the fake inference server's base URL."""

    signing_env: str
    kid: str
    callers: dict[str, tuple[str, str]]  # binding -> (key variable, alias)
    upstream_url: str


#: the budgets of the run tokens the trace-context checks mint: nothing they do reaches one
TRACE_BUDGETS = {
    "max_input_tokens": 100_000,
    "max_output_tokens": 100_000,
    "max_runtime_s": 60,
    "max_tool_calls": 50,
}


def error_object(status: int, raw: bytes) -> dict[str, Any]:
    """The error object of a refusal's body, empty for a served reply or one without."""
    if status < 300:
        return {}
    try:
        error = json.loads(raw)["error"]
    except (ValueError, KeyError, TypeError):
        return {}
    return error if isinstance(error, dict) else {}


class GatewayTarget(OpenAICompat):
    def __init__(
        self,
        base_url: str,
        *,
        key_env: str,
        declared: Sequence[str],
        throttle: tuple[str, str, int] | None = None,
        over_ceiling: tuple[str, str, str] | None = None,
        model: str | None = None,
        timeout: float = 30.0,
        features: Sequence[str] = ("embeddings", "streaming", "gateway"),
        allow_plaintext: bool = False,
        embed_model: str | None = None,
        tlp_admit: tuple[str, str, str] | None = None,
        failover_model: str | None = None,
        failover_served: str | None = None,
        telemetry_key: str | None = None,
        fleet_stop_key: str | None = None,
        turn_model: str | None = None,
        clock: Callable[[], float] = time.time,
        run_keys: RunKeys | None = None,
    ):
        read = header_secret(key_env)
        super().__init__(
            base_url,
            auth=lambda: f"Bearer {read()}",
            timeout=timeout,
            features=features,
            allow_plaintext=allow_plaintext,
        )
        self._url = base_url
        self._declared = list(declared)
        self._throttle = throttle
        self._over = over_ceiling
        self._timeout = timeout
        self._plaintext = allow_plaintext
        self._key_env = key_env
        self._tlp = tlp_admit
        self._failover = failover_model
        self._failover_served = failover_served
        self._telemetry = telemetry_key
        self._fleet_stop = fleet_stop_key
        self._turn_model = turn_model or model
        self._turns: tuple | None = None
        self._clock = clock
        self._run = run_keys
        if model:
            self.model = model
        if embed_model:
            self.embed_model = embed_model

    def __repr__(self) -> str:
        return "GatewayTarget(<endpoint>)"

    def declared_models(self) -> list[str]:
        return list(self._declared)

    def with_key(self, token: str | None) -> OpenAICompat:
        return OpenAICompat(
            self._url,
            auth=lambda: f"Bearer {token}" if token else None,
            timeout=self._timeout,
            allow_plaintext=self._plaintext,
        )

    def throttled(self) -> tuple[OpenAICompat, str, int]:
        if self._throttle is None:
            raise AdapterConfigError(
                "feature gateway needs throttle_key, throttle_model, throttle_requests"
            )
        env, model, n = self._throttle
        return self._keyed(env), model, n

    def over_ceiling(self) -> tuple[OpenAICompat, str, str]:
        if self._over is None:
            raise AdapterConfigError(
                "feature tlp-ceiling needs over_ceiling_key, over_ceiling_model, "
                "over_ceiling_served"
            )
        env, refused, served = self._over
        return self._keyed(env), refused, served

    def tlp_admit(self) -> tuple[OpenAICompat, OpenAICompat, str, str]:
        if self._tlp is None:
            raise AdapterConfigError(
                "feature tlp-admit needs tlp_sender_key, tlp_model and tlp_local_model"
            )
        env, leaving, local = self._tlp
        return self._keyed(env), self._keyed(self._key_env), leaving, local

    def refused_fallback(self) -> tuple[OpenAICompat, str, str | None] | None:
        if self._failover is None:
            return None
        served = self._failover_served if self._telemetry is not None else None
        return self._keyed(self._key_env), self._failover, served

    def messages_client(self) -> MessagesClient:
        return self._messages(self._key_env)

    def messages_tlp(self) -> tuple[MessagesClient, str, str]:
        if self._tlp is None:
            raise AdapterConfigError(
                "feature tlp-admit needs tlp_sender_key, tlp_model and tlp_local_model"
            )
        env, leaving, local = self._tlp
        return self._messages(env), leaving, local

    def _messages(self, env: str) -> MessagesClient:
        return MessagesClient(
            self._url,
            key=header_secret(env),
            timeout=self._timeout,
            allow_plaintext=self._plaintext,
        )

    def turn_records(self):
        """Tagged calls of this run, then the usage log's turn source over their window.  The
        calls are sent once per run and gateway (:data:`_SENT`): the suite builds a subject per
        check, and every turn-records check reads the same window."""
        from .gateway_usage import UsageReader, UsageTurnSource

        if self._telemetry is None or not self._turn_model:
            raise AdapterConfigError("feature turn-records needs telemetry_key and turn_model")
        sent = (self._url, run_token(), self._turn_model, self._telemetry)
        if self._turns is None and sent in _SENT:
            self._turns = _SENT[sent]
        if self._turns is None:
            source = UsageTurnSource(
                UsageReader(
                    self._url,
                    self._telemetry,
                    timeout=self._timeout,
                    allow_plaintext=self._plaintext,
                )
            )
            tags = [f"hnx-conform-{run_token()}-a", f"hnx-conform-{run_token()}-b"]
            admin = self._keyed(self._key_env)
            start = math.floor(self._clock())
            for tag in (tags[0], tags[0], tags[1]):
                admin.chat_fields(self._turn_model, _TURN_PROMPT, [("X-HNX-Tag", tag)])
            if self._tlp is not None:
                # two identical refusals: turns of status failure, error_code 403, which a
                # gateway that aggregates refusals (count) records once
                sender = self._keyed(self._tlp[0])
                for _ in range(2):
                    try:
                        sender.chat_fields(self._tlp[1], _TURN_PROMPT, [("X-HNX-Tag", tags[1])])
                    except InferenceError as exc:
                        if exc.status != 403:
                            raise
            end = math.ceil(self._clock()) + 1
            self._turns = _SENT[sent] = (source, float(start), float(end), tags)
        return self._turns

    def _runs(self) -> RunKeys:
        if self._run is None or self._telemetry is None or not self._turn_model:
            raise AdapterConfigError(
                "feature trace-context needs run_key and the run_* keys, telemetry_key and "
                "turn_model"
            )
        return self._run

    def mint_budget_token(self, trace_id: str, budgets: Mapping[str, Any]) -> str:
        return self._mint("required", trace_id, budgets, self._clock())

    def _mint(self, binding, trace_id, budgets, now: float) -> str:
        run = self._runs()
        return mint_run_token(
            key=env_secret(run.signing_env)().encode(),
            kid=run.kid,
            aud=AUDIENCE_GATEWAY,
            trace_id=trace_id,
            run_id=f"conform-{run_token()}-{secrets.token_hex(4)}",
            profile="profile:conformance",
            budgets=dict(budgets),
            deadline=now + 60,
            now=now,
            key_alias=run.callers[binding][1],
        )

    def mint_token(self, binding: str, trace_id: str, *, expired: bool = False) -> str:
        now = self._clock() - (3600 if expired else 0)
        return self._mint(binding, trace_id, TRACE_BUDGETS, now)

    def budget_call(self, fields, *, binding: str = "required", **request: Any) -> BudgetedCall:
        run = self._runs()
        tag = f"hnx-conform-{secrets.token_hex(8)}"
        source, start = self._usage_source(), math.floor(self._clock())
        status, headers, raw = self._keyed(run.callers[binding][0]).post_fields(
            "/v1/chat/completions",
            budget_request(self._turn_model, tag, **request),
            [*fields, ("X-HNX-Tag", tag)],
        )
        turns = source.turns(float(start), float(math.ceil(self._clock()) + 1), [tag])
        return BudgetedCall(
            status,
            error_object(status, raw),
            headers.get("X-HNX-Budget-Remaining"),
            tuple(self._upstream(tag, "requests")),
            tuple(turns),
        )

    def _usage_source(self):
        from .gateway_usage import UsageReader, UsageTurnSource

        return UsageTurnSource(
            UsageReader(
                self._url,
                self._telemetry,
                timeout=self._timeout,
                allow_plaintext=self._plaintext,
            )
        )

    def _upstream(self, marker: str, what: str) -> list:
        """What the fake inference server behind the gateway saw of the call with ``marker``."""
        query = urllib.parse.urlencode({"marker": marker})
        with safe_urlopen(
            urllib.request.Request(f"{self._runs().upstream_url}/_fake/{what}?{query}"),
            timeout=self._timeout,
        ) as resp:
            return json.loads(resp.read(1 << 20))["requests"]

    def trace_call(
        self, binding, fields, *, leaving: bool = False, two_tool_calls: bool = False
    ) -> TracedCall:
        run = self._runs()
        if leaving and self._tlp is None:
            raise AdapterConfigError("feature trace-context needs tlp_model")
        model = self._tlp[1] if leaving else self._turn_model
        source = self._usage_source()
        mark = secrets.token_hex(8)
        tag = f"hnx-conform-{mark}"
        ask = f"Look up two things. {TWO_TOOL_CALLS}" if two_tool_calls else "Say hello."
        prompt = [{"role": "user", "content": f"{ask} {tag}"}]
        start = math.floor(self._clock())
        self._keyed(run.callers[binding][0]).chat_fields(
            model, prompt, [*fields, ("X-HNX-Tag", tag)]
        )
        turns = source.turns(float(start), float(math.ceil(self._clock()) + 1), [tag])
        seen = self._upstream(tag, "traceparents")
        return TracedCall(tuple(tuple(v) for v in seen), tuple(turns))

    # -- feature fleet-stop (ADR-0047 decision 11): these stop the gateway under test --------

    def _fleet_env(self, who: str) -> str:
        run = self._runs()
        if self._fleet_stop is None or self._tlp is None:
            raise AdapterConfigError("feature fleet-stop needs fleet_stop_key and tlp_sender_key")
        return {
            "admin": self._key_env,
            "telemetry": secret_env_name(str(self._telemetry)),
            "stop-key": self._fleet_stop,
            "service": self._tlp[0],
            "agent": run.callers["required"][0],
            "optional": run.callers["optional"][0],
        }[who]

    def fleet_health(self) -> dict[str, Any]:
        with safe_urlopen(
            urllib.request.Request(self._url + "/healthz"), timeout=self._timeout
        ) as resp:
            return json.loads(resp.read(1 << 16))

    def fleet_stop(self, scope: str) -> int:
        # not post_fields: it sends the path without its query, and the scope is in it
        try:
            with self._keyed(self._fleet_env("stop-key"))._request(
                f"/admin/fleet/stop?scope={scope}", {}
            ) as resp:
                return resp.status
        except InferenceError as exc:
            return exc.status or 0

    def fleet_start(self, who: str) -> int:
        return self._keyed(self._fleet_env(who)).post_fields("/admin/fleet/start", {}, [])[0]

    def fleet_call(self, who: str) -> FleetReply:
        body = {"model": self._turn_model, "messages": _TURN_PROMPT}
        client = self._keyed(self._fleet_env(who))
        status, _, raw = client.post_fields("/v1/chat/completions", body, [])
        return FleetReply(status, str(error_object(status, raw).get("code", "")))

    def fleet_read(self, who: str) -> int:
        try:
            self._keyed(self._fleet_env(who))._json("/v1/usage?start=0&end=1")
        except InferenceError as exc:
            return exc.status or 0
        return 200

    def _keyed(self, env: str) -> OpenAICompat:
        """A client on the key held in ``env``, read at every call."""
        read = header_secret(env)
        return OpenAICompat(
            self._url,
            auth=lambda: f"Bearer {read()}",
            timeout=self._timeout,
            allow_plaintext=self._plaintext,
        )


_TURN_PROMPT = [{"role": "user", "content": "Say hello in one short sentence."}]
#: (gateway URL, run token, model, telemetry key) -> what turn_records() returned for them
_SENT: dict[tuple[str, str, str | None, str | None], tuple] = {}


def _together(names: Sequence[str], values: Sequence[object]) -> bool:
    """Whether the options ``names`` are all given (True) or none (False); else a config error."""
    if all(values):
        return True
    if any(values):
        raise AdapterConfigError(f"{', '.join(names)} go together")
    return False


def make(
    *,
    roles: str,
    key: str = "secret:llm-gateway/admin-key",
    throttle_key: str | None = None,
    throttle_model: str | None = None,
    throttle_requests: int | None = None,
    over_ceiling_key: str | None = None,
    over_ceiling_model: str | None = None,
    over_ceiling_served: str | None = None,
    model: str | None = None,
    capability: str = "llm-gateway",
    timeout: float = 30.0,
    allow_plaintext: bool = False,
    embed_model: str | None = None,
    tlp_sender_key: str | None = None,
    tlp_model: str | None = None,
    tlp_local_model: str | None = None,
    failover_model: str | None = None,
    failover_served: str | None = None,
    telemetry_key: str | None = None,
    turn_model: str | None = None,
    fleet_stop_key: str | None = None,
    run_key: str | None = None,
    run_kid: str | None = None,
    run_required_key: str | None = None,
    run_required_alias: str | None = None,
    run_optional_key: str | None = None,
    run_optional_alias: str | None = None,
    upstream_capability: str | None = None,
) -> GatewayTarget:
    """A gateway target.  ``roles`` is the role table the gateway config was generated from."""
    from homelabnext.conform.registry import find_root

    path = Path(roles)
    if not path.is_absolute():
        path = find_root(None) / path
    try:
        declared = sorted(RoleTable.load(path).roles)
    except (OSError, ValueError) as exc:
        raise AdapterConfigError(f"roles: cannot read the role table {roles}: {exc}") from exc
    throttle = None
    if throttle_key or throttle_model or throttle_requests:
        if not (throttle_key and throttle_model and throttle_requests):
            raise AdapterConfigError(
                "throttle_key, throttle_model and throttle_requests go together"
            )
        throttle = (secret_env_name(throttle_key), throttle_model, int(throttle_requests))
    over = None
    if over_ceiling_key or over_ceiling_model or over_ceiling_served:
        if not (over_ceiling_key and over_ceiling_model and over_ceiling_served):
            raise AdapterConfigError(
                "over_ceiling_key, over_ceiling_model and over_ceiling_served go together"
            )
        over = (secret_env_name(over_ceiling_key), over_ceiling_model, over_ceiling_served)
    tlp_admit = None
    names = ("tlp_sender_key", "tlp_model", "tlp_local_model")
    if _together(names, (tlp_sender_key, tlp_model, tlp_local_model)):
        tlp_admit = (secret_env_name(str(tlp_sender_key)), str(tlp_model), str(tlp_local_model))
    for opt, name in (
        ("model", model), ("embed_model", embed_model), ("tlp_model", tlp_model),
        ("tlp_local_model", tlp_local_model), ("failover_model", failover_model),
        ("turn_model", turn_model),
    ):  # fmt: skip
        if name and name not in declared:
            raise AdapterConfigError(f"{opt}: {name!r} is not a role of {roles}")
    ep = resolve(capability, env_only=True, schemes=("http", "https"))
    run_keys = None
    names = (
        "run_key", "run_kid", "run_required_key", "run_required_alias", "run_optional_key",
        "run_optional_alias", "upstream_capability",
    )  # fmt: skip
    values = (
        run_key, run_kid, run_required_key, run_required_alias, run_optional_key,
        run_optional_alias, upstream_capability,
    )  # fmt: skip
    if _together(names, values):
        upstream = resolve(str(upstream_capability), env_only=True, schemes=("http", "https"))
        run_keys = RunKeys(
            secret_env_name(str(run_key)),
            str(run_kid),
            {
                "required": (secret_env_name(str(run_required_key)), str(run_required_alias)),
                "optional": (secret_env_name(str(run_optional_key)), str(run_optional_alias)),
            },
            upstream.url.rstrip("/"),
        )
    return GatewayTarget(
        ep.url,
        key_env=secret_env_name(key),
        declared=declared,
        throttle=throttle,
        over_ceiling=over,
        model=model,
        timeout=timeout,
        allow_plaintext=allow_plaintext,
        embed_model=embed_model,
        tlp_admit=tlp_admit,
        failover_model=failover_model,
        failover_served=failover_served,
        telemetry_key=telemetry_key,
        turn_model=turn_model,
        run_keys=run_keys,
        fleet_stop_key=secret_env_name(fleet_stop_key) if fleet_stop_key else None,
    )
