# SPDX-License-Identifier: Apache-2.0
"""Model-role aliases: resolve ``mdl:<role>`` to a concrete endpoint and model id.

Consumers name only a role (``mdl:main-reasoner``).  The role table
(``schemas/platform/model_roles.json``) maps a role to ordered bindings, each a ``svc:`` backend
plus the model id that backend serves.  The backend's address comes from the service registry
and the capability resolver, so neither a model id nor an address ever appears in a consumer.

``probe`` asks the backend what it really serves (``GET /v1/models``): the model id and, when the
role declares ``max_context_tokens``, the loaded context length; it flags a mismatch between the
alias table and the backend (K-14; :mod:`homelabnext.registry.serving` turns results into
state-diffed alerts).  Every binding can carry a pin (``version`` + ``digest``, G-11; checked by
:mod:`homelabnext.golden.pins`) and every role a rate/cost budget (``limits``, G-10; enforced by
:mod:`homelabnext.registry.limits`).  :class:`ModelClient` is a small stdlib
OpenAI-compatible client used by the golden runner.

Two ways to reach a role (ADR-0007 decisions 2 and 3):

* **through the gateway** (:class:`GatewayResolver`, the default for anything that tests what a
  consumer calls): the endpoint is the ``llm-gateway`` capability, the model is the role name,
  and the client sends the consumer's own gateway key (``api_key``), so key scope, limits and
  the TLP key-scope backstop apply;
* **direct to one backend** (:class:`ModelResolver`): host-side verification of a binding only
  (the K-14 probe, the egress canary and pin reports, which test a binding the gateway would
  hide).  A keyed backend (vLLM with ``vllm_server_api_key_ref``) answers 401 without its key,
  so these callers pass the backend's key as ``api_key``.
"""

from __future__ import annotations

import json
import math
import re
import socket
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext._http import check_plaintext, credential_opener

from .model import Registry
from .resolver import Endpoint, ResolutionError, Resolver

ROLE_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
SVC_RE = re.compile(r"^svc:([a-z][a-z0-9]*(?:-[a-z0-9]+)*)\Z")
MDL_RE = re.compile(r"^mdl:([a-z][a-z0-9]*(?:-[a-z0-9]+)*)\Z")
KINDS = ("chat", "completion", "embedding", "decision")
#: a character no header value may hold (http.client would echo the value in its error)
_CONTROL = re.compile(r"[^\x20-\x7e]")  # a bearer token is printable ASCII (RFC 6750)
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
LIMIT_KEYS = ("window_s", "max_requests", "max_tokens", "max_cost", "cost_per_1k_tokens")
#: keys an OpenAI-compatible ``/v1/models`` entry uses for the loaded context length, by engine
CONTEXT_KEYS = ("loaded_context_length", "max_model_len", "context_length", "max_context_length")


class RoleTableError(ValueError):
    """The role table is malformed.  ``problems`` lists every defect found."""

    def __init__(self, message: str, problems: list[str] | None = None):
        self.problems = list(problems or [])
        super().__init__(message + "".join(f"\n  - {p}" for p in self.problems))


class UnknownRole(KeyError):
    pass


def schema_problems(doc: Any) -> list[str]:
    """Every defect of ``doc`` against ``schemas/platform/model_roles.json`` (empty = valid)."""
    try:
        from homelabnext.schema_registry import validator

        v = validator("platform", "model_roles.json")
    except ImportError as exc:  # pragma: no cover - only without the core extra
        raise RoleTableError(
            "validating a role table needs jsonschema: pip install 'homelabnext[core]'"
        ) from exc
    from homelabnext._schema_text import safe_message

    def where(e: Any) -> str:
        # a key that is no plain name is told as <key>: a file that is not a role table (one of
        # credentials, say) read as one must not have its keys or values echoed into a CI log
        parts = [
            str(p) if isinstance(p, int) or _PLAIN_KEY.match(str(p)) else "<key>"
            for p in e.absolute_path
        ]
        return "/".join(parts) or "$"

    def what(e: Any) -> str:
        if e.validator == "additionalProperties":
            return "has properties the schema does not allow"
        return safe_message(e)

    return [
        f"{where(e)}: {what(e)}"
        for e in sorted(v.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    ]


#: a key told as itself in a role-table problem: a role, backend or field name's shape
_PLAIN_KEY = re.compile(r"[a-z][a-z0-9_]*(?:-[a-z0-9]+)*\Z")


def normalize_role(name: str) -> str:
    """``mdl:fast-classifier`` or ``fast-classifier`` -> ``fast-classifier``."""
    m = MDL_RE.match(name)
    role = m.group(1) if m else name
    if not ROLE_RE.match(role):
        raise UnknownRole(f"{name!r} is not a model-role alias")
    return role


@dataclass(frozen=True)
class Binding:
    backend: str  # logical service name (without the svc: prefix)
    model_id: str
    # 0 (or absent in the table) = unset: the binding's rank is its position.  >= 1 = an explicit
    # tier (lower first); bindings of one role with the same value are balanced, not failover.
    priority: int = 0
    version: str | None = None  # G-11 pin: the release the backend must serve
    # G-11 pin: the model store's digest of the entry, sha256:<hex> of its sha256sum listing
    # (ADR-0023; `hnx models store list` prints it), not a hash of one weights file
    digest: str | None = None

    @property
    def pinned(self) -> bool:
        return bool(self.version) and bool(self.digest and DIGEST_RE.match(self.digest))


def priority_problems(role: str, bindings: Sequence[Binding]) -> list[str]:
    """The mixing rule: in one role either NO binding sets a priority (0 or absent: each ranks by
    its position, strict failover) or EVERY binding sets one (>= 1: lower first, equal = balanced).
    A half-set role has no unambiguous order, so it is refused rather than guessed at."""
    unset = [i for i, b in enumerate(bindings) if b.priority < 1]
    if unset and len(unset) != len(bindings):
        return [
            f"role {role}: bindings {unset} have no priority while others do; set priority >= 1 "
            "on every binding of a role or on none (equal priority = balanced, lower = tried first)"
        ]
    return []


@dataclass(frozen=True)
class Role:
    name: str
    tier: str
    bindings: tuple[Binding, ...]
    kind: str = "chat"
    fallback: str | None = None
    description: str = ""
    max_context_tokens: int | None = None
    params: Mapping[str, Any] = field(default_factory=dict)
    dimensions: int | None = None
    logprobs: bool = False
    require_model_served: bool = True
    limits: Mapping[str, float] = field(default_factory=dict)


class RoleTable:
    def __init__(self, roles: dict[str, Role], version: int = 1):
        self.roles = roles
        self.version = version

    @classmethod
    def from_dict(cls, doc: Any) -> RoleTable:
        problems: list[str] = []
        if not isinstance(doc, dict) or not isinstance(doc.get("roles"), dict):
            raise RoleTableError("role table must be a mapping with a 'roles' mapping")
        roles: dict[str, Role] = {}
        for name, r in doc["roles"].items():
            if not ROLE_RE.match(name):
                problems.append(f"role {name!r}: name must be a slug")
                continue
            if not isinstance(r, dict):
                problems.append(f"role {name}: must be a mapping")
                continue
            bindings: list[Binding] = []
            raw_bindings = r.get("bindings") or []
            if not isinstance(raw_bindings, list):
                problems.append(f"role {name}: bindings must be a list")
                raw_bindings = []
            for i, b in enumerate(raw_bindings):
                if not isinstance(b, dict):
                    problems.append(f"role {name}: bindings[{i}] must be a mapping")
                    continue
                prio = b.get("priority", 0)
                if isinstance(prio, bool) or not isinstance(prio, int):
                    problems.append(f"role {name}: bindings[{i}].priority must be an integer")
                    continue
                # a negative priority is the schema's to refuse (minimum 0), with its path
                m = SVC_RE.match(str(b.get("backend", "")))
                if not m:
                    problems.append(f"role {name}: bindings[{i}].backend must be a svc: id")
                    continue
                if not b.get("model_id"):
                    problems.append(f"role {name}: bindings[{i}].model_id missing")
                    continue
                digest = b.get("digest")
                if digest is not None and not DIGEST_RE.match(str(digest)):
                    problems.append(f"role {name}: bindings[{i}].digest must be sha256:<64 hex>")
                bindings.append(
                    Binding(
                        m.group(1),
                        str(b["model_id"]),
                        prio,
                        str(b["version"]) if b.get("version") is not None else None,
                        str(digest) if digest is not None else None,
                    )
                )
            if not bindings:
                problems.append(f"role {name}: needs at least one binding")
            problems += priority_problems(name, bindings)
            kind = r.get("kind", "chat")
            if kind not in KINDS:
                problems.append(f"role {name}: kind {kind!r} not in {KINDS}")
            fb = r.get("fallback")
            fbm = MDL_RE.match(fb) if isinstance(fb, str) and fb else None
            if fb is not None and not fbm:
                problems.append(f"role {name}: fallback {fb!r} must be an mdl: id")
            probe_cfg = r.get("probe") or {}
            if not isinstance(probe_cfg, dict):
                problems.append(f"role {name}: probe must be a mapping")
                probe_cfg = {}
            params = r.get("params") or {}
            if not isinstance(params, dict):
                problems.append(f"role {name}: params must be a mapping")
                params = {}
            mct = r.get("max_context_tokens")
            if mct is not None and (isinstance(mct, bool) or not isinstance(mct, int) or mct < 1):
                problems.append(f"role {name}: max_context_tokens must be a positive integer")
                mct = None
            limits = r.get("limits") or {}
            bad = sorted(set(limits) - set(LIMIT_KEYS)) if isinstance(limits, dict) else ["?"]
            numeric = isinstance(limits, dict) and all(
                isinstance(v, int | float) and not isinstance(v, bool) for v in limits.values()
            )
            if bad or not numeric or (limits and not limits.get("window_s")):
                problems.append(f"role {name}: limits needs window_s and only {LIMIT_KEYS}")
                limits = {}
            roles[name] = Role(
                name=name,
                tier=str(r.get("tier", "")),
                bindings=tuple(sorted(bindings, key=lambda b: b.priority)),
                kind=kind,
                fallback=fbm.group(1) if fbm else None,
                description=str(r.get("description", "")),
                max_context_tokens=mct,
                params=dict(params),
                dimensions=r.get("dimensions"),
                logprobs=bool(r.get("logprobs", False)),
                require_model_served=bool(probe_cfg.get("require_model_served", True)),
                limits={k: float(v) for k, v in limits.items()},
            )
        for name, role in roles.items():
            fb = roles.get(role.fallback) if role.fallback else None
            if fb is not None and fb.kind != role.kind:
                # a fallback answers the same call: an embedding request cannot be served by a
                # chat role (the LLM gateway refuses such a config at load, ADR-0038)
                problems.append(
                    f"role {name}: fallback mdl:{fb.name} is a {fb.kind} role, but {name} is "
                    f"{role.kind}: a fallback must be of its role's kind"
                )
            seen = {name}
            cur = role.fallback
            while cur is not None:
                if cur not in roles:
                    problems.append(f"role {name}: fallback chain names unknown role {cur!r}")
                    break
                if cur in seen:
                    problems.append(f"role {name}: fallback chain loops through {cur!r}")
                    break
                seen.add(cur)
                cur = roles[cur].fallback
        if problems:
            raise RoleTableError("invalid role table", problems)
        return cls(roles, int(doc.get("version", 1)))

    @classmethod
    def load(cls, path: str | Path) -> RoleTable:
        """Read a role table file (:meth:`loads`)."""
        return cls.loads(Path(path).read_bytes(), str(path))

    @classmethod
    def loads(cls, data: bytes | str, where: str = "<role table>") -> RoleTable:
        """A role table from its JSON text: it must satisfy ``schemas/platform/model_roles.json``
        (so a key the schema refuses is an error, not silently ignored), then :meth:`from_dict`.
        Every reader of a role table file goes through here, so their validation cannot drift."""
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        doc = json.loads(text)
        if problems := schema_problems(doc):
            raise RoleTableError(f"{where}: role table does not match model_roles.json", problems)
        return cls.from_dict(doc)

    def unpinned(self) -> list[str]:
        """Every binding without a version and a sha256 digest (G-11); empty = all pinned."""
        return [
            f"mdl:{name} -> svc:{b.backend} {b.model_id}: not pinned (needs version and digest)"
            for name, r in sorted(self.roles.items())
            for b in r.bindings
            if not b.pinned
        ]

    def pins(self) -> dict[str, list[dict]]:
        """The pinned identity of every binding, role by role (what an evaluation is a function of)."""
        return {
            name: [
                {
                    "backend": f"svc:{b.backend}",
                    "model_id": b.model_id,
                    "version": b.version,
                    "digest": b.digest,
                }
                for b in r.bindings
            ]
            for name, r in sorted(self.roles.items())
        }

    def get(self, role: str) -> Role:
        name = normalize_role(role)
        try:
            return self.roles[name]
        except KeyError:
            raise UnknownRole(f"no model role {name!r}; known: {sorted(self.roles)}") from None


@dataclass(frozen=True)
class ResolvedModel:
    role: str  # the role actually used (differs from ``asked`` after a fallback)
    asked: str
    kind: str
    model_id: str
    backend: str
    endpoint: Endpoint
    params: Mapping[str, Any]
    logprobs: bool = False
    require_model_served: bool = True
    dimensions: int | None = None
    trail: tuple[str, ...] = ()
    max_context_tokens: int | None = None
    version: str | None = None
    digest: str | None = None

    @property
    def base_url(self) -> str:
        return self.endpoint.url


class NonPrimaryBinding(ResolutionError):
    """A role binding names an ``eval``, ``retiring`` or ``legacy`` row (ADR-0039 decision 3): a
    consumer binds only to a primary, so this is raised, never skipped over to the next binding
    or the fallback, which would reroute the role silently."""


class ModelResolver:
    """Role alias -> backend endpoint through the registry and the capability resolver.

    A binding's ``svc:<name>`` names a primary row or a capability (meaning its primary).  One
    naming a non-primary row raises :class:`NonPrimaryBinding`; only the egress canary runner
    reaches an ``eval`` row, through :meth:`resolve_binding` with ``allow_eval=True``."""

    def __init__(self, registry: Registry, table: RoleTable, resolver: Resolver | None = None):
        self.registry = registry
        self.table = table
        self.resolver = resolver or Resolver(registry)

    def _capability_of(self, backend: str) -> str:
        svc = self.registry.services.get(backend) or self.registry.by_capability(backend)
        if svc is None:
            other = self.registry.row(backend, "eval", "retiring", "legacy")
            if other is not None:
                article = "an" if other.standing[:1] in "aeiou" else "a"
                raise NonPrimaryBinding(
                    f"svc:{backend}",
                    f"is {article} {other.standing} row; a role binding reaches only a primary "
                    "(ADR-0039 decision 3)",
                )
            raise ResolutionError(backend, "backend is not a service in the registry")
        return svc.capability

    def resolve(self, role: str) -> ResolvedModel:
        asked = normalize_role(role)
        trail: list[str] = []
        cur: str | None = asked
        while cur is not None:
            r = self.table.get(cur)
            for b in r.bindings:
                try:
                    ep = self.resolver.resolve(self._capability_of(b.backend))
                except NonPrimaryBinding:
                    raise  # never rerouted to the next binding or the fallback
                except ResolutionError as exc:
                    trail.append(f"{cur}: svc:{b.backend} unresolved ({str(exc)[:80]})")
                    continue
                return _resolved(r, asked, b, ep, tuple(trail))
            if r.fallback:
                trail.append(f"{cur}: no binding resolved, falling back to mdl:{r.fallback}")
            cur = r.fallback
        raise ResolutionError(f"mdl:{asked}", "no binding or fallback resolved", trail)

    def resolve_binding(
        self, role: str, binding: Binding, *, allow_eval: bool = False
    ) -> ResolvedModel:
        """One given binding of a role, with no fallback (the egress canary runs every binding
        of a role, not the first that resolves).

        ``allow_eval`` is passed by the egress canary runner alone
        (:func:`homelabnext.golden.cli._binding_completer`): it vets a candidate before its
        switch, so a binding naming an ``eval`` row then resolves that row by its row name
        (ADR-0039 decision 2), never through its capability.  Without it, and for a
        ``retiring`` or ``legacy`` row always, :class:`NonPrimaryBinding` is raised."""
        asked = normalize_role(role)
        r = self.table.get(asked)
        # only the literal True: a truthy stand-in (1, "yes") is no grant of the exception
        candidate = self.registry.row(binding.backend, "eval") if allow_eval is True else None
        if candidate is not None:
            return _resolved(r, asked, binding, self.resolver.resolve_row(candidate.name), ())
        return _resolved(
            r, asked, binding, self.resolver.resolve(self._capability_of(binding.backend)), ()
        )


#: the registry capability consumers reach the LLM gateway by (ADR-0007 decision 2)
GATEWAY_CAPABILITY = "llm-gateway"


class GatewayResolver:
    """Role alias -> the LLM gateway, the path every consumer takes (ADR-0007 decisions 2-3).

    The endpoint is the ``llm-gateway`` capability and the model is the role name, so the gateway
    applies the caller's key scope, its limits and fallbacks, and the TLP key-scope backstop; no
    backend address or model id is resolved here.  A role the table does not hold is refused
    before any request.  Use :class:`ModelResolver` only to check one binding host-side."""

    def __init__(
        self,
        registry: Registry,
        table: RoleTable,
        resolver: Resolver | None = None,
        *,
        capability: str = GATEWAY_CAPABILITY,
    ):
        self.registry = registry
        self.table = table
        self.resolver = resolver or Resolver(registry)
        self.capability = capability

    def resolve(self, role: str) -> ResolvedModel:
        r = self.table.get(role)
        ep = self.resolver.resolve(self.capability)
        return ResolvedModel(
            role=r.name,
            asked=r.name,
            kind=r.kind,
            model_id=r.name,  # the gateway's model name is the role
            backend=self.capability,
            endpoint=ep,
            params=dict(r.params),
            logprobs=r.logprobs,
            require_model_served=r.require_model_served,
            dimensions=r.dimensions,
            max_context_tokens=r.max_context_tokens,
        )

    def resolve_binding(self, role: str, binding: Binding) -> ResolvedModel:
        raise ResolutionError(
            f"mdl:{normalize_role(role)}",
            "the gateway hides bindings; check one binding with ModelResolver (direct mode)",
        )


def _resolved(
    r: Role, asked: str, b: Binding, ep: Endpoint, trail: tuple[str, ...]
) -> ResolvedModel:
    return ResolvedModel(
        role=r.name,
        asked=asked,
        kind=r.kind,
        model_id=b.model_id,
        backend=b.backend,
        endpoint=ep,
        params=dict(r.params),
        logprobs=r.logprobs,
        require_model_served=r.require_model_served,
        dimensions=r.dimensions,
        trail=trail,
        max_context_tokens=r.max_context_tokens,
        version=b.version,
        digest=b.digest,
    )


# ---------------------------------------------------------------- decision input size
# The longest state a caller sends to a decision role.  A decision model reads the whole state in one
# physical batch, so the server's -ub is a hard ceiling; the llamacpp module's unit posts a state of
# this many characters before it serves (llamacpp_decision_state_chars, held equal by a test).
DECISION_STATE_MAX_CHARS = 20000


def state_chars(state: Any) -> int:
    """The size of a ``state`` as the server reads it: a string's length, else its JSON's."""
    return len(state if isinstance(state, str) else json.dumps(state, ensure_ascii=False))


def state_too_long(state: Any) -> str:
    return (
        f"state of {state_chars(state)} characters is past {DECISION_STATE_MAX_CHARS}: "
        "shorten it (the decision server refuses what does not fit one batch)"
    )


# ---------------------------------------------------------------- HTTP plumbing
class ModelError(Exception):
    """A backend call failed.  ``kind``: unreachable | timeout | http | malformed | misconfigured
    (the call was refused before anything was sent)."""

    def __init__(self, kind: str, message: str, status: int | None = None):
        self.kind = kind
        self.status = status
        super().__init__(f"{kind}: {message}")


Transport = Callable[[str, str, "dict | None", float], "tuple[int, Any]"]


def urllib_transport(
    method: str,
    url: str,
    body: dict | None,
    timeout: float,
    *,
    headers: Mapping[str, str] | None = None,
):
    """One JSON request through :func:`homelabnext._http.credential_opener`: it may carry the
    key :func:`authorized` adds, so no redirect is followed (a 3xx is the answer: a cross-origin
    one would get the key, and urllib resends a POST answered 301/302/303 as a GET) and no proxy
    from the environment is used (it would get the key, in clear for http).  A 3xx is
    ``ModelError("http")`` whatever its body."""
    data = None if body is None else json.dumps(body).encode("utf-8")
    # the caller's headers go after Content-Type, so a caller may override it
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    try:
        with credential_opener().open(req, timeout=timeout) as resp:
            raw, status = resp.read(), resp.status
    except urllib.error.HTTPError as exc:
        raw, status = exc.read(), exc.code
    except TimeoutError as exc:
        raise ModelError("timeout", str(exc)) from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            raise ModelError("timeout", str(exc.reason)) from exc
        raise ModelError("unreachable", str(exc.reason)) from exc
    except OSError as exc:
        raise ModelError("unreachable", str(exc)) from exc
    if 300 <= status < 400:  # no redirect is followed; a 3xx's body (often HTML) is not the answer
        raise ModelError("http", f"HTTP {status} (redirect not followed)", status)
    try:
        return status, (json.loads(raw.decode("utf-8")) if raw else None)
    except ValueError as exc:
        raise ModelError("malformed", f"non-JSON body (HTTP {status})", status) from exc


def authorized(
    api_key: str | None, transport: Transport | None = None, *, allow_plaintext: bool = False
) -> Transport:
    """``transport`` (default :func:`urllib_transport`) sending ``Authorization: Bearer
    <api_key>``; ``transport`` itself when there is no key.  A transport given here must take a
    ``headers=`` keyword.  A key holding a control character (``\\x00``-``\\x1f``, ``\\x7f``) is
    refused at send time with ``ModelError("misconfigured")``, which does not quote it
    (``http.client`` would refuse the header with a ``ValueError`` that does).  The key goes over
    plain ``http`` only to a loopback host unless ``allow_plaintext=True``
    (:func:`homelabnext._http.check_plaintext`, the rule every other credentialed client
    follows); otherwise the send is refused the same way.  No error this module raises and no
    result quotes the key."""
    tr = transport or urllib_transport
    if not api_key:
        return tr
    bad_key = _CONTROL.search(api_key) is not None
    auth = {"Authorization": f"Bearer {api_key}"}

    def send(method: str, url: str, body: dict | None, timeout: float):
        if bad_key:
            raise ModelError("misconfigured", "the API key is not a valid header value")
        try:
            check_plaintext(url, credentials=True, allow_plaintext=allow_plaintext)
        except ValueError as exc:
            raise ModelError("misconfigured", str(exc)) from None
        return tr(method, url, body, timeout, headers=auth)  # type: ignore[call-arg]

    return send


@dataclass(frozen=True)
class ChatResult:
    text: str
    model: str
    finish_reason: str | None
    token_logprobs: tuple[float, ...] = ()
    usage: Mapping[str, int] = field(default_factory=dict)

    @property
    def mean_prob(self) -> float | None:
        """Geometric-mean token probability, or None when no logprobs came back."""
        if not self.token_logprobs:
            return None
        return math.exp(sum(self.token_logprobs) / len(self.token_logprobs))


@dataclass(frozen=True)
class DecisionResult:
    """What a decision model answered: ``probabilities`` maps each question id to its noul
    (a probability in [0, 1]); ``usage`` is the backend's token counts."""

    probabilities: Mapping[str, float]
    usage: Mapping[str, int] = field(default_factory=dict)


class ModelClient:
    """Minimal OpenAI-compatible client bound to a resolved role."""

    def __init__(
        self,
        model: ResolvedModel,
        *,
        timeout: float = 30.0,
        transport: Transport | None = None,
        api_key: str | None = None,
        allow_plaintext: bool = False,
    ):
        """``api_key``: the caller's gateway key (:class:`GatewayResolver`), or the backend's
        own key for a direct call to a keyed backend (:class:`ModelResolver`).
        ``allow_plaintext``: send the key over plain http to a non-loopback host."""
        self.model = model
        self.timeout = timeout
        self.transport = authorized(api_key, transport, allow_plaintext=allow_plaintext)

    def _call(self, path: str, body: dict) -> Any:
        status, doc = self.transport("POST", f"{self.model.base_url}{path}", body, self.timeout)
        if status != 200:
            msg = ""
            if isinstance(doc, dict):
                msg = str((doc.get("error") or {}).get("message", ""))
            raise ModelError("http", f"HTTP {status} {msg}".strip(), status)
        if not isinstance(doc, dict):
            raise ModelError("malformed", "response is not an object")
        return doc

    def _text_kind(self, what: str) -> None:
        """A decision role answers noul questions only: chat, completions and embeddings on one
        are refused here, before any request (the gateway refuses them too, ``wrong_model_kind``),
        so a direct caller cannot chat a backend the table declares a decision model."""
        if self.model.kind == "decision":
            raise ModelError(
                "misconfigured",
                f"mdl:{self.model.role} is a decision role: it answers {what} with no text; ask "
                "it with decide() (POST /v1/systemone)",
            )

    def chat_probe(self) -> tuple[int, Any]:
        """The decision canary's probe: one minimal ``POST /v1/chat/completions``, returned as
        ``(status, body)`` without judging it (a decision backend must refuse it; which refusal
        counts is :func:`homelabnext.golden.canary.chat_refusal`'s).  A transport failure raises
        :class:`ModelError`."""
        body = {
            "model": self.model.model_id,
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 1,
        }
        return self.transport(
            "POST", f"{self.model.base_url}/v1/chat/completions", body, self.timeout
        )

    def chat(self, messages: list[dict], *, logprobs: bool | None = None, **params: Any):
        self._text_kind("no chat")
        body: dict[str, Any] = {"model": self.model.model_id, "messages": messages}
        body.update(self.model.params)
        body.update(params)
        if logprobs if logprobs is not None else self.model.logprobs:
            body["logprobs"] = True
        doc = self._call("/v1/chat/completions", body)
        try:
            choice = doc["choices"][0]
            text = choice["message"]["content"]
            lps: tuple[float, ...] = ()
            lp = choice.get("logprobs")
            if lp and lp.get("content"):
                lps = tuple(float(t["logprob"]) for t in lp["content"])
            return ChatResult(
                text=text if text is not None else "",
                model=str(doc.get("model", "")),
                finish_reason=choice.get("finish_reason"),
                token_logprobs=lps,
                usage=dict(doc.get("usage") or {}),
            )
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise ModelError("malformed", f"unexpected chat response shape ({exc!r})") from exc

    def complete(self, prompt: str, **params: Any) -> str:
        self._text_kind("no completion")
        body: dict[str, Any] = {"model": self.model.model_id, "prompt": prompt}
        body.update(params)
        doc = self._call("/v1/completions", body)
        try:
            return doc["choices"][0]["text"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ModelError("malformed", "unexpected completion response shape") from exc

    def decide(self, questions: Mapping[str, str], *, state: Any = None) -> DecisionResult:
        """Ask a decision role (``kind: decision``) noul questions, ``{id: instructions}``:
        ``POST /v1/systemone``; each answer is a probability.  A state past
        :data:`DECISION_STATE_MAX_CHARS` is refused here, before any request."""
        if state is not None and state_chars(state) > DECISION_STATE_MAX_CHARS:
            raise ModelError("misconfigured", state_too_long(state))
        body: dict[str, Any] = {
            "model": self.model.model_id,
            "questions": {
                qid: {"type": "noul", "instructions": text} for qid, text in questions.items()
            },
        }
        if state is not None:
            body["state"] = state
        doc = self._call("/v1/systemone", body)
        try:
            probs: dict[str, float] = {}
            for qid in questions:
                ans = doc["answers"][qid]
                p = float(ans["noul"])
                if ans.get("type") != "noul" or not 0.0 <= p <= 1.0:
                    raise ValueError(qid)
                probs[qid] = p
            return DecisionResult(probs, dict(doc.get("usage") or {}))
        except (KeyError, TypeError, ValueError) as exc:
            raise ModelError("malformed", f"unexpected decision response shape ({exc!r})") from exc

    def embed(self, texts: list[str]) -> list[list[float]]:
        self._text_kind("no embedding")
        doc = self._call("/v1/embeddings", {"model": self.model.model_id, "input": texts})
        try:
            return [list(map(float, d["embedding"])) for d in doc["data"]]
        except (KeyError, TypeError, ValueError) as exc:
            raise ModelError("malformed", "unexpected embeddings response shape") from exc


# ---------------------------------------------------------------- /v1/models probe
@dataclass(frozen=True)
class ProbeResult:
    role: str
    model_id: str
    status: str  # ok | mismatch | unreachable | error
    served: tuple[str, ...] = ()
    detail: str = ""
    context_length: int | None = None  # what the backend says is loaded for this model
    expected_context: int | None = None  # the role's max_context_tokens

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def served_context(entry: Mapping[str, Any]) -> int | None:
    """The loaded context length a ``/v1/models`` entry reports, under any known engine key."""
    for src in (entry, entry.get("meta") if isinstance(entry.get("meta"), dict) else {}):
        for key in (*CONTEXT_KEYS, "n_ctx"):
            v = src.get(key)
            if isinstance(v, int) and not isinstance(v, bool) and v > 0:
                return v
    return None


def probe(
    model: ResolvedModel,
    *,
    timeout: float = 5.0,
    transport: Transport | None = None,
    api_key: str | None = None,
    allow_plaintext: bool = False,
) -> ProbeResult:
    """Compare the alias's bound model id (and declared context length) with what is served.

    A role that declares ``max_context_tokens`` is a mismatch when the backend reports a
    different loaded context length, or reports none at all (it cannot be verified, K-14).
    This is the host-side K-14 probe: it asks the backend itself (direct mode), so a keyed
    backend needs its own key as ``api_key`` (without it the answer is a 401, status ``error``).
    """
    tr = authorized(api_key, transport, allow_plaintext=allow_plaintext)
    want_ctx = model.max_context_tokens
    try:
        status, doc = tr("GET", f"{model.base_url}/v1/models", None, timeout)
    except ModelError as exc:
        st = "unreachable" if exc.kind in ("unreachable", "timeout") else "error"
        return ProbeResult(
            model.role, model.model_id, st, detail=str(exc), expected_context=want_ctx
        )
    # {"data": [{"id"}]} is OpenAI's shape; a decision server may answer {"models": [{"name"}]}
    listed, key = None, "id"
    if status == 200 and isinstance(doc, dict):
        listed, key = (doc["data"], "id") if "data" in doc else (doc.get("models"), "name")
    if not isinstance(listed, list):
        return ProbeResult(model.role, model.model_id, "error", detail=f"HTTP {status}, bad body",
                           expected_context=want_ctx)  # fmt: skip
    entries = {str(m.get(key)): m for m in listed if isinstance(m, dict)}
    served = tuple(sorted(entries))
    if model.model_id not in served:
        detail = f"alias binds {model.model_id!r} but backend serves {list(served)}"
        st = "mismatch" if model.require_model_served else "ok"
        return ProbeResult(model.role, model.model_id, st, served, detail, None, want_ctx)
    ctx = served_context(entries[model.model_id])
    if want_ctx is not None and ctx != want_ctx:
        detail = (
            f"{model.model_id!r} loaded with context {ctx} but the role declares {want_ctx}"
            if ctx is not None
            else f"{model.model_id!r}: backend does not report its loaded context length "
            f"(role declares {want_ctx})"
        )
        return ProbeResult(model.role, model.model_id, "mismatch", served, detail, ctx, want_ctx)
    return ProbeResult(model.role, model.model_id, "ok", served, "", ctx, want_ctx)


def probe_all(
    resolver: ModelResolver,
    *,
    timeout: float = 5.0,
    transport: Transport | None = None,
    api_key: str | None = None,
    allow_plaintext: bool = False,
) -> list[ProbeResult]:
    out: list[ProbeResult] = []
    for name in sorted(resolver.table.roles):
        try:
            rm = resolver.resolve(name)
        except ResolutionError as exc:
            out.append(ProbeResult(name, "", "unreachable", detail=str(exc).splitlines()[0]))
            continue
        out.append(
            probe(
                rm,
                timeout=timeout,
                transport=transport,
                api_key=api_key,
                allow_plaintext=allow_plaintext,
            )
        )
    return out
