# SPDX-License-Identifier: Apache-2.0
"""Render the config of this project's LLM gateway (ADR-0038) from the model-role table.

One source of truth (ADR-0007): the role table (``schemas/platform/model_roles.json``) names every
role, its bindings and limits; the agent profiles name which role each agent calls and whether its
data may leave the lab (``data_tier``).  A small *gateway spec* adds only what the gateway needs
and the role table does not say: where each ``svc:`` backend is and whether it is local or cloud,
which secret holds each key, and any extra non-agent keys.  From those three this module renders:

* ``gateway/gateway.json``    - the product-neutral gateway config (schema
  ``platform/gateway_config``): each role's deployments, fallbacks, limits and TLP ceiling, and
  each key, with secrets only as environment variable names;
* ``gateway/.hnx-generated``  - the marker beside it, holding its sha256.

A spec's ``database_url`` is accepted and not used (the gateway has no database).  A spec with a
key the generator does not know is refused.

**Run tokens** (ADR-0047 decision 5) are off unless the spec has a ``run_tokens:`` block:
``keys`` (kid -> ``secret:`` reference, two during a rotation), ``required_from`` (a date) and
``profile_keys`` (``required`` or ``optional``, the binding of every agent profile's key).  There
is no default: ``required`` refuses a profile's calls at once, so it is for a site whose
controller mints tokens.  A key under ``keys:`` may set ``run_binding`` (a backend-level key:
``optional``).  Without the block nothing about run tokens is rendered.

**The fleet stop key** (ADR-0047 decision 11): ``fleet_stop: {stop_key: secret:...}`` renders
``fleet_stop_key_env``, the key that may stop this gateway and read its stop, and nothing else.
A key under ``keys:`` may set ``agent: true``: the stop counts it as an agent's (as a profile's key
and a key with ``run_binding`` are).  ``render`` and ``--check`` list both kinds by alias.
Without the block nothing is rendered.

Rules enforced at render time (a violation raises :class:`GatewaySpecError`, nothing is written):

* **No cross-provider fallback on an agent role, and no cloud anywhere behind a local-only one.**
  A role is *local-only* when a ``data_tier: local-only`` profile or key uses it, or the spec lists
  it under ``local_only``: its bindings and every role in its fallback chain must be on ``local``
  backends.  A role any agent uses must not change locality along its chain at all: falling back
  per request would switch a running agent session between local and cloud models, which is the
  orchestrator's session-level decision, not the gateway's.
* Every secret is a ``secret:<name>`` reference, delivered in ``HNX_SECRET_<NAME>`` (the same
  mapping as the registry); a literal value is refused.  No two client credentials (keys, the
  master key, the telemetry reader's) share a reference or a resulting variable, and none is a
  backend's upstream key.
* Every backend a role binds is declared in the spec, and every declared value is one line.
  ``serving: <serving spec>`` declares the store-served ones from the serving plan
  (:mod:`homelabnext.models.serving`): each becomes ``{locality: local, port}`` and every binding
  on it must resolve to a store entry its engine may serve.
* A ``local`` backend is local because of where it is, not because the spec says so: it must be a
  registry service whose host sits in a non-cloud zone, or its host must be under the lab's
  internal service domain (``<svc_label>.<domain>``).  ``{locality: local, host: <a cloud API>}``
  is refused, and the audit counts such a host as cloud.

:func:`audit` re-checks the *rendered* files (``hnx gen gateway --check`` runs it on what is on
disk), so a hand edit that adds a cloud fallback to a local-only role fails the check even though
the generator would never write it.  With a
``controller:`` block (the orchestration controller's config and the ``HERMES_HOME`` of each of
its backends) ``--check`` also holds the controller's backend list to the spec and the role table
(:func:`homelabnext.generators.agent_homes.controller_problems`): every backend ``name`` is a
``svc:`` of the spec, its home's ``model.default`` is a role bound to it, and its ``max_context``
is that role's ``max_context_tokens``.  ``hnx gen gateway homes`` checks that a home names no IP
address and no engine model id (invariant A-14).

**The test-only render** (``render --conformance``, ADR-0038 decision 7): a spec's
``conformance:`` block (honoured only with the flag, refused without it) points every cloud
deployment at the fake inference server (``cloud_base_url``, a host under the lab's service
domain) instead of its provider's API, and ``--conformance-host`` (loopback only) moves every
deployment's host to the machine the suite runs on.  Its
``gateway.json`` carries ``"conformance_only": true`` (the gateway refuses to start on it outside
its conformance mode on loopback), and its audit requires exactly that, where a lab render's
audit refuses it.
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import glob
import hashlib
import ipaddress
import json
import re
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from homelabnext import tlp
from homelabnext._yaml import UniqueKeyLoader
from homelabnext.models.store import ProblemsError
from homelabnext.modules import rules as module_rules
from homelabnext.registry.model import RegistryError, held_secrets, secret_env_name
from homelabnext.registry.model_tlp import DATA_TIERS, send_ceiling, tier_disagreement
from homelabnext.registry.models import RoleTable, RoleTableError

from . import agent_homes
from .agent_homes import ControllerRef, controller_problems, parse_controller
from .core import MARKER, check_tree, write_tree

__all__ = [
    "GatewaySpecError",
    "Spec",
    "audit",
    "load_spec",
    "main",
    "render",
    "render_file",
    "render_neutral",
]

SECRET_RE = re.compile(r"^secret:[a-z0-9][a-z0-9/_.-]*\Z")
SVC_RE = re.compile(r"^svc:([a-z][a-z0-9]*(?:-[a-z0-9]+)*)\Z")
MDL_RE = re.compile(r"^mdl:([a-z][a-z0-9]*(?:-[a-z0-9]+)*)\Z")
SLUG_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
ROLE_LIMIT_KEYS = ("max_requests", "max_tokens", "max_cost", "cost_per_1k_tokens")
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\Z")
LOCALITIES = ("local", "cloud")
#: the telemetry reader's key name (docs/orchestration-telemetry.md): no other key may take it
READER_ALIAS = "telemetry-reader"
#: cloud providers a spec may name
CLOUD_PROVIDERS = ("anthropic", "openai", "gemini", "mistral")
#: API domains of hosted model providers: no service domain or local host may sit under one, so a
#: spec that names one as the lab's ``domain`` cannot make a cloud API look internal
CLOUD_API_DOMAINS = (
    "anthropic.com",
    "openai.com",
    "googleapis.com",
    "mistral.ai",
    "azure.com",
    "amazonaws.com",
    "cohere.ai",
    "cohere.com",
    "groq.com",
    "together.xyz",
    "together.ai",
    "deepseek.com",
    "x.ai",
    "openrouter.ai",
    "fireworks.ai",
    "perplexity.ai",
)
HEADER = f"# {MARKER} llm_gateway from {{spec}} - do not edit; sha256:{{digest}}\n"
#: the product-neutral gateway config (ADR-0038 decision 1; schema platform/gateway_config, a
#: draft) and the marker beside it: JSON carries no comment and the contract allows no extra key,
#: so the generated-by line, the render digest and the file's own sha256 live in the sibling
NEUTRAL = "gateway/gateway.json"
NEUTRAL_MARKER = "gateway/.hnx-generated"
NEUTRAL_VERSION = "1.0"
NEUTRAL_SCHEMA = ("platform", "gateway_config.schema.json")
#: the API base of each cloud provider the neutral config can express, and its wire protocol
NEUTRAL_CLOUD = {
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
}


class GatewaySpecError(ProblemsError):
    """The gateway spec, the role table or the profiles break a rule.  ``problems`` lists all."""


#: the hosts ``--conformance-host`` takes: the gateway's conformance mode serves loopback only,
#: and the fake it calls runs beside it
CONFORMANCE_HOSTS = ("127.0.0.1", "localhost")  # no-raw-endpoint: allow the loopback names


@dataclass(frozen=True)
class Conformance:
    """The test-only render (``--conformance``): ``cloud_base_url`` replaces every cloud
    deployment's provider API (the spec's ``conformance.cloud_base_url``, or None to keep the
    provider's), and ``host`` every deployment's host (``--conformance-host``, or None)."""

    cloud_base_url: str | None = None
    host: str | None = None

    def url(self, base_url: str) -> str:
        """``base_url`` with its host moved to :attr:`host` (its scheme and port kept)."""
        if self.host is None:
            return base_url
        parts = urlsplit(base_url)
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://{self.host}{port}"


@dataclass(frozen=True)
class Backend:
    name: str  # svc name without the prefix
    locality: str
    provider: str = ""  # cloud only: anthropic | openai | ...
    host: str = ""  # local only: the registry-style alias
    port: int = 0
    scheme: str = "http"
    api_key: str | None = None  # secret: reference
    context_tokens: int = 0  # the window it serves, 0: not declared
    #: its engine reads ``thinking_budget_tokens`` (llama-server does); local backends only
    thinking_budget: bool = False
    #: a reply must name the deployment's model (llama-server writes its ``--alias``); local
    #: backends of chat roles only
    check_reply_model: bool = False

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"


@dataclass(frozen=True)
class Key:
    name: str  # slug; the key alias
    secret: str  # secret: reference holding the key value
    roles: tuple[str, ...]
    data_tier: str
    owner: str = ""  # profile:<id> for agent keys
    window_s: int | None = None
    max_requests: int | None = None
    max_tokens: int | None = None
    #: the most reasoning tokens one chat answer to it may take on a backend with
    #: ``thinking_budget``, or None: requests go as sent
    thinking_budget_tokens: int | None = None
    #: the key's sending TLP ceiling (ADR-0033 decision 11): its profile's ``tlp_ceiling``, a
    #: spec key's own, or what its ``data_tier`` allows (``cloud-allowed``: clear, else red)
    tlp_ceiling: tlp.Label = tlp.Label.RED
    #: ``required``, ``optional`` or ``none`` (ADR-0047 decision 5), "" when not rendered
    run_binding: str = ""
    #: a spec key's ``agent: true``: the fleet stop counts it as an agent's (ADR-0047 decision 11)
    agent: bool = False
    #: a spec key's ``owner``: the registry service or ``profile:<id>`` that presents it, judged
    #: by :func:`key_owner_problems` only and rendered nowhere (ADR-0045 decision 6)
    declared_owner: str = ""


@dataclass
class Spec:
    source: str
    table: RoleTable
    backends: dict[str, Backend]
    keys: list[Key]
    admin_key: str
    local_only: dict[str, str] = field(default_factory=dict)  # role -> why
    agent_roles: dict[str, str] = field(default_factory=dict)  # role -> first profile using it
    #: the lab's internal service domain (``<svc_label>.<domain>``): a local host must be under it
    service_domain: str = "svc.example.internal"
    #: hosts that resolved through a registry service in a non-cloud zone
    registry_hosts: frozenset[str] = frozenset()
    #: this gateway's name, written to ``gateway.json``
    name: str = ""
    #: the orchestration controller whose backends sit behind this gateway (``--check`` holds its
    #: backend list and homes to the spec); None when the spec has no ``controller:`` block
    controller: ControllerRef | None = None
    #: the telemetry reader's key (``telemetry_reader.key``, a secret reference), or None
    telemetry_reader: str | None = None
    #: the fleet stop key (``fleet_stop.stop_key``, a secret reference), or None
    fleet_stop_key: str | None = None
    #: role -> its TLP ceiling as the gateway holds it (:func:`role_ceilings`); a role absent here
    #: is read as clear (:func:`ceiling_of`)
    ceilings: dict[str, tlp.Label] = field(default_factory=dict)
    #: the role table's roles as read (``leaves_lab`` of a role: :func:`leaves_lab_roles`)
    raw_roles: dict[str, Any] = field(default_factory=dict)
    #: the test-only render's options (``--conformance``), or None for a lab render
    conformance: Conformance | None = None
    #: ``run_tokens.keys``: kid -> the secret reference of a run token key; empty: off
    run_token_keys: dict[str, str] = field(default_factory=dict)
    #: ``run_tokens.required_from`` as YYYY-MM-DD, "" when off
    run_binding_required_from: str = ""
    #: the ``run_tokens`` block's wrap-up settings it sets, as ``gateway.json`` names them
    run_wrap_up: dict[str, int] = field(default_factory=dict)
    #: the ``honeytokens`` block (``digests_file``, ``digest_key``, ``canary_zone``); empty: off
    honeytokens: dict[str, str] = field(default_factory=dict)


def internal_host(spec: Spec, host: str) -> bool:
    """A host a ``local`` backend may use: a registry service's alias, or a name under the lab's
    internal service domain.  Anything else (a cloud API, a bare public name, an address) is not
    local, whatever the spec calls it."""
    host = host.lower().rstrip(".")
    if _under_cloud_api(host):
        return False
    return host in spec.registry_hosts or host.endswith("." + spec.service_domain)


def _under_cloud_api(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in CLOUD_API_DOMAINS)


def _cloud_zone(registry: Any, svc: Any) -> bool:
    """A registry zone is cloud when it is named so or its network is publicly routable."""
    zone = registry.zones.get(registry.hosts[svc.host].zone) if svc.host in registry.hosts else None
    if zone is None:
        return True
    try:
        net = ipaddress.ip_network(zone.cidr, strict=False)
    except ValueError:
        return True
    return zone.name == "cloud" or net.is_global


# ---------------------------------------------------------------------------- loading
def _secret(where: str, value: Any, problems: list[str]) -> str:
    if not isinstance(value, str) or not SECRET_RE.match(value):
        problems.append(f"{where}: must be a secret:<name> reference, never a literal value")
        return "secret:invalid"
    return value


#: what a key's ``run_binding`` may be (ADR-0047 decision 5)
RUN_BINDINGS = ("required", "optional", "none")
KID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


#: the block's optional settings of wrap-up (ADR-0047 decision 7) and the largest of each; in
#: ``gateway.json`` as ``run_<name>``, and only when the spec sets it
WRAP_UP_SETTINGS = {"wrap_up_turns": 16, "wrap_up_reserve_tokens": 1 << 20}


def _wrap_up(raw: Any, problems: list[str]) -> dict[str, int]:
    """The ``run_tokens`` block's wrap-up settings, as ``gateway.json`` names them."""
    out: dict[str, int] = {}
    for name, most in WRAP_UP_SETTINGS.items():
        if not isinstance(raw, Mapping) or name not in raw:
            continue
        v = raw[name]
        if type(v) is not int or not 0 <= v <= most:
            problems.append(f"run_tokens.{name} must be an integer from 0 to {most}")
            continue
        out[f"run_{name}"] = v
    return out


#: the earliest ``required_from`` taken (the gateway refuses an earlier one too)
MIN_REQUIRED_FROM = datetime.date(2020, 1, 1)


def _run_tokens(doc: Mapping[str, Any], problems: list[str]) -> tuple[dict[str, str], str, str]:
    """The ``run_tokens`` block as ``(kid -> secret reference, required_from, profile_keys)``;
    all empty without one.  A block that is there and empty is refused, never read as off."""
    off: tuple[dict[str, str], str, str] = ({}, "", "")
    if "run_tokens" not in doc:
        return off
    raw = doc["run_tokens"]
    wanted = {"keys", "required_from", "profile_keys"}
    if not isinstance(raw, Mapping) or not wanted <= set(raw) <= wanted | set(WRAP_UP_SETTINGS):
        problems.append(
            "run_tokens takes keys, required_from and profile_keys, all three, and may set "
            + " and ".join(WRAP_UP_SETTINGS)
        )
        return off
    keys: dict[str, str] = {}
    declared = raw["keys"]
    if not isinstance(declared, Mapping) or not 1 <= len(declared) <= 2:
        problems.append("run_tokens.keys: one kid, or two during a rotation")
        declared = {}
    for kid, ref in declared.items():
        if not isinstance(kid, str) or not KID_RE.match(kid):
            problems.append(f"run_tokens.keys: {kid!r} is not a kid")
            continue
        keys[kid] = _secret(f"run_tokens.keys.{kid}", ref, problems)
    day = raw["required_from"]
    day = day.isoformat() if type(day) is datetime.date else day
    try:
        if not isinstance(day, str) or datetime.date.fromisoformat(day).isoformat() != day:
            raise ValueError
    except ValueError:
        problems.append("run_tokens.required_from must be a date, YYYY-MM-DD")
        day = ""
    if day and datetime.date.fromisoformat(day) < MIN_REQUIRED_FROM:
        problems.append(f"run_tokens.required_from must be {MIN_REQUIRED_FROM} or later")
    profile = raw["profile_keys"]
    if profile not in ("required", "optional"):
        problems.append(
            "run_tokens.profile_keys must be required or optional (required refuses every "
            "profile's call without a token: only for a controller that mints them)"
        )
        profile = ""
    return keys, day, profile


#: the digest set's file name: installed beside ``gateway.json``, so never a path
DIGESTS_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.digests\.json\Z")
ZONE_RE = re.compile(
    r"^(?=.{3,190}\Z)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?!-)[a-z0-9-]{1,63}(?<!-)\Z"
)


def _honeytokens(doc: Mapping[str, Any], problems: list[str]) -> dict[str, str]:
    """The ``honeytokens`` block (ADR-0047 decision 10): all three settings, or no block."""
    if "honeytokens" not in doc:
        return {}
    raw = doc["honeytokens"]
    if not isinstance(raw, Mapping) or set(raw) != {"digests_file", "digest_key", "canary_zone"}:
        problems.append("honeytokens takes digests_file, digest_key and canary_zone, all three")
        return {}
    name, zone = str(raw["digests_file"]), str(raw["canary_zone"])
    if not DIGESTS_FILE_RE.match(name):
        problems.append(
            "honeytokens.digests_file is a file name ending .digests.json, beside the spec"
        )
    if not ZONE_RE.match(zone):
        problems.append("honeytokens.canary_zone is a lower-case DNS name of two labels or more")
    ref = _secret("honeytokens.digest_key", raw["digest_key"], problems)
    return {"digests_file": name, "digest_key": ref, "canary_zone": zone}


def _old_admin_name(ref: str) -> bool:
    """Whether ``ref``'s name ends in ``master-key``, in any spelling that reaches the same
    variable (``master_key``, ``master.key``, a one-part ``llm-gateway-master-key``)."""
    return secret_env_name(ref).rstrip("_").endswith("_MASTER_KEY")


def _new_admin_name(old: Any) -> str:
    """The name to seed in place of ``old``: the same namespace, ``admin-key``.  The default
    when ``old`` is not a reference (it may be a value, and is never repeated)."""
    if isinstance(old, str) and SECRET_RE.match(old) and "/" in old.rstrip("/._-"):
        return old.rstrip("/._-").rsplit("/", 1)[0] + "/admin-key"
    return "secret:llm-gateway/admin-key"


def _seed_first(new: str) -> str:
    return (
        f"first seed the new secret (give {new.removeprefix('secret:')} a generated token rule "
        "marked broad and fresh in lab/secrets.yml, list it under also:, run hnx secrets seed; "
        f"never copy the old value), then write admin_key: {new} in the gateway spec.  A running "
        "gateway keeps running until you have done both and deployed (modules/gateway/README.md, "
        '"Moving from master_key")'
    )


def _master_key_refusal(old: Any) -> str:
    head = "master_key is now admin_key and the old word is not read (ADR-0045 decision 5): "
    new = _new_admin_name(old)
    if new != old:
        return head + _seed_first(new)
    return (
        f"{head}master_key already names {old}, so the store holds the old value under this "
        "name and hnx secrets seed would keep it.  Either name another one, as in the steps "
        "that follow, or delete the stored value first (its metadata too) and use the same "
        "name: " + _seed_first(f"{old}-2")
    )


def _admin_key(value: Any, problems: list[str]) -> str:
    ref = _secret("admin_key", value, problems)
    if ref != "secret:invalid" and _old_admin_name(ref):
        problems.append(
            f"admin_key: {ref} is the old admin key's name, which is refused (ADR-0045 "
            "decision 5): " + _seed_first(_new_admin_name(ref))
        )
    return ref


def _one_line(where: str, value: Any, problems: list[str]) -> None:
    if isinstance(value, str) and any(ord(c) < 32 for c in value):
        problems.append(f"{where}: control characters are not allowed")
    elif isinstance(value, Mapping):
        for k, v in value.items():
            _one_line(f"{where}.{k}", v, problems)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _one_line(f"{where}[{i}]", v, problems)


def _role_name(where: str, value: Any, problems: list[str]) -> str | None:
    m = MDL_RE.match(str(value))
    if not m:
        problems.append(f"{where}: {value!r} is not an mdl: role id")
        return None
    return m.group(1)


def _whole(value: Any) -> int | None:
    """``value`` as a positive whole number, or ``None`` (a bool, a string, 0, 2.5 are not)."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if isinstance(value, float) and not value.is_integer():
        return None
    return int(value) if value >= 1 else None


def limit_problems(where: str, raw: Any, *, allowed: Iterable[str]) -> list[str]:
    """Problems with a ``limits`` mapping (a role's or a key's); empty when the gateway can
    enforce it as declared.  A zero or missing count never means unlimited."""
    allowed = tuple(allowed)
    if not isinstance(raw, Mapping) or set(raw) - set(allowed):
        return [f"{where}: limits takes {', '.join(allowed)}"]
    w = _whole(raw.get("window_s"))
    if w is None:
        return [f"{where}: limits.window_s must be a whole number of seconds, at least 1"]
    problems: list[str] = []
    counts = [k for k in ("max_requests", "max_tokens") if k in raw]
    for k in counts:
        n = _whole(raw[k])
        if n is None:
            problems.append(
                f"{where}: limits.{k} must be a whole number, at least 1 ({raw[k]!r} is not; "
                "0 would read as unlimited, so it is refused)"
            )
    if "max_cost" in raw and (
        isinstance(raw["max_cost"], bool)
        or not isinstance(raw["max_cost"], int | float)
        or raw["max_cost"] <= 0
    ):
        problems.append(f"{where}: limits.max_cost must be a positive number")
    if not counts and "max_cost" not in raw:
        problems.append(f"{where}: limits needs max_requests, max_tokens or max_cost")
    return problems


def _limits(where: str, raw: Any, problems: list[str]) -> dict[str, Any]:
    if raw is None:
        return {}
    found = limit_problems(where, raw, allowed=("window_s", "max_requests", "max_tokens"))
    if found:
        problems += found
        return {}
    return {k: int(v) for k, v in raw.items()}


def _profile_slug(pid: str) -> str:
    return pid.removeprefix("profile:")


def profile_key_ref(pid: str) -> str:
    """The secret reference of the gateway key derived from the profile ``pid``."""
    return "secret:llm-gateway/key-" + _profile_slug(pid)


#: how a service's key is told from a profile's (ADR-0045 decision 6)
SERVICE_SLUG = "svc-"


def service_key_ref(service: str) -> str:
    """The secret reference of the gateway key a calling ``service`` holds."""
    return "secret:llm-gateway/key-" + SERVICE_SLUG + service


def key_owner_problems(
    spec: Spec, registry: Any, exceptions: Iterable[Any] = (), today: datetime.date | None = None
) -> list[str]:
    """ADR-0045 decision 6 against ``registry`` (``render --check --registry``): every service
    whose ``upstreams`` include the gateway holds exactly one key, named for it and owned by it;
    every key's owner is a registered service or a profile of this spec; no two services hold one.
    A controller's backend-home key (``home-<backend>`` of ``controller.homes``, with the secret
    ``llm-gateway/key-home-<backend>``) may have no owner while a transitional standing exception
    of ``exceptions`` (``secrets.yml``) covers it and has not expired on ``today``."""
    today = today or datetime.datetime.now(datetime.UTC).date()
    services = registry.services
    callers = sorted(  # ``upstreams`` names capabilities
        n
        for n, s in services.items()
        if s.capability != "llm-gateway" and "llm-gateway" in s.upstreams
    )
    held = held_secrets(
        {
            n: {
                "credentials": s.credentials or {},
                "front_door": s.front_door,
                "status_sources": s.status_sources,
            }
            for n, s in services.items()
        }
    )
    live = [
        e.match for e in exceptions if e.expires is not None and e.expires >= today
    ]  # a permanent one is no way out: a home key ends with the controller's cutover
    homes = {f"home-{b}" for b in (spec.controller.homes if spec.controller else ())}
    profiles = {k.owner for k in spec.keys if k.owner}
    owned: dict[str, list[str]] = {}
    out = []
    for k in spec.keys:
        owner = k.owner or k.declared_owner
        holders = set(held.get(k.secret, ()))
        for service in services:
            if service != owner and k.secret == service_key_ref(service):
                out.append(f"key {k.name}: {k.secret} is the key of service {service} alone")
        if owner in services:
            holders.add(owner)
            owned.setdefault(owner, []).append(k.name)
            if k.secret != service_key_ref(owner):
                out.append(
                    f"key {k.name}: service {owner} owns it, so its secret is "
                    f"{service_key_ref(owner)}, not {k.secret}"
                )
        elif owner and owner not in profiles:
            out.append(
                f"key {k.name}: its owner {owner!r} is not a registry service or a profile of "
                "this spec"
            )
        elif not owner:
            name = k.secret.removeprefix("secret:")
            home = k.name in homes and name == f"llm-gateway/key-{k.name}"
            if not home or not any(fnmatch.fnmatchcase(name, m) for m in live):
                out.append(
                    f"key {k.name}: no owner (owner: <service>; a controller's backend-home key "
                    "needs a transitional standing exception that has not expired)"
                )
        if len(holders) > 1:
            out.append(
                f"key {k.name}: held by services {' and '.join(sorted(holders))}: "
                "a key has one holder"
            )
    for service in callers:
        keys = owned.get(service, [])
        if not keys:
            out.append(
                f"service {service} calls the gateway and has no key of its own (a keys: entry "
                f"with owner: {service} and key: {service_key_ref(service)})"
            )
        elif len(keys) > 1:
            out.append(f"service {service} owns {len(keys)} keys ({', '.join(keys)}): one each")
    return out


def _registry_host_problem(registry: Any, host: str, service_domain: str, port: Any) -> str | None:
    """Why a self-declared local ``host`` (with ``port``) in the registry's alias zone may not be
    a backend (ADR-0039 decision 3: a gateway backend binds only a primary):

    * a capability's primary alias is that registry service, judged by the registry checks
      (zone, port, scheme) before this is called: a candidate usually shares the primary's
      host, so the alias with another port would reach it;
    * any other host with a label that names a registry row or capability is refused: a row's
      record (an ``eval`` or ``retiring`` row answers by its row name) or a made-up name under it.

    Any other name in the alias zone answers nothing: the registry generates every record there
    and site validation refuses a static one (``hnx site validate``)."""
    from homelabnext.registry.model import STANDINGS

    prefix = host[: -len(service_domain) - 1]
    if registry.by_capability(prefix) is not None:
        return None  # a primary alias is the registry service (spec_from_dict's registry checks)
    rows = {r.name: r for r in registry.rows(*STANDINGS)}
    caps = {r.capability for r in rows.values()}
    for label in prefix.split("."):
        row = rows.get(label)
        if row is not None and not row.is_primary:
            article = "an" if row.standing == "eval" else "a"
            where = "is" if label == prefix else "is under"
            return (
                f"host {host} {where} {article} {row.standing} row's record ({row.name}); a "
                "gateway backend binds only a primary (ADR-0039 decision 3)"
            )
        if row is not None or label in caps:
            kind = "row" if row is not None else "capability"
            return (
                f"host {host} names registry {kind} {label} but is not a capability's primary "
                "alias; name the registry row as the backend, or use the capability alias"
            )
    return None


def _role_table(base: Path, rel: str, root: Path | None = None) -> tuple[RoleTable, Any]:
    """The spec's role table and its raw ``roles``, read inside ``root`` (the caller's: default
    the working directory ``hnx`` runs in, never one discovered from the spec's directory)
    without following a symbolic link (:func:`homelabnext.modules.loader.read_contained`, as
    ``hnx registry bindings`` reads it) and validated by :meth:`RoleTable.loads`."""
    from homelabnext.modules import loader as ld

    try:
        data = ld.read_contained(base, rel, root)
    except ld.Unreadable as exc:
        raise OSError(str(exc)) from None
    table = RoleTable.loads(data, rel)
    return table, json.loads(data.decode("utf-8"))["roles"]


def load_spec(
    path: str | Path,
    *,
    conformance: bool = False,
    conformance_host: str | None = None,
    registry: Any = None,
    root: Path | None = None,
) -> Spec:
    """Read and validate a gateway spec; relative paths in it resolve against its directory.
    ``conformance`` (and ``conformance_host``) select the test-only render (module docstring);
    ``registry`` replaces the spec's own ``registry:`` file."""
    path = Path(path)
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    return spec_from_dict(
        doc,
        base=path.parent,
        source=path.as_posix(),
        conformance=conformance,
        conformance_host=conformance_host,
        registry=registry,
        root=root,
    )


def spec_from_dict(
    doc: Any,
    *,
    base: Path,
    source: str = "<spec>",
    conformance: bool = False,
    conformance_host: str | None = None,
    registry: Any = None,
    root: Path | None = None,
) -> Spec:
    """``root`` bounds the role table's path (default: the working directory when the spec is
    in it, else the spec's directory).  ``registry`` (a loaded :class:`~homelabnext.registry.model.Registry`) is used instead of
    the spec's own ``registry:`` file when given (``hnx registry bindings --gateway``)."""
    problems: list[str] = []
    if not isinstance(doc, Mapping):
        raise GatewaySpecError(f"{source}: the gateway spec must be a mapping")
    _one_line("spec", dict(doc), problems)
    known = {
        "roles", "profiles", "registry", "domain", "svc_label", "admin_key", "database_url",
        "backends", "local_only", "keys", "serving", "name", "controller",
        "telemetry_reader", "conformance", "run_tokens",
        "fleet_stop", "honeytokens",
    }  # fmt: skip
    spec_name = doc.get("name", "")
    if spec_name != "" and not (isinstance(spec_name, str) and SLUG_RE.match(spec_name)):
        problems.append(f"name {spec_name!r} must be a lower-case slug (it names this gateway)")
        spec_name = ""
    if "master_key" in doc:  # ADR-0045 decision 5: no alias
        problems.append(_master_key_refusal(doc["master_key"]))
    for k in sorted(set(doc) - known - {"master_key"}):
        problems.append(f"unknown key {k!r}")

    roles_path = doc.get("roles")
    if not isinstance(roles_path, str):
        raise GatewaySpecError(f"{source}: 'roles' (the role table path) is required")
    try:
        table, raw_roles = _role_table(base, roles_path, root)
    except RoleTableError as exc:
        raise GatewaySpecError(f"{source}: role table invalid", exc.problems) from None
    except (OSError, ValueError) as exc:
        raise GatewaySpecError(f"{source}: cannot read role table {roles_path}: {exc}") from None
    problems += [f"{roles_path}: {p}" for p in module_rules.role_ceiling_problems(raw_roles)]

    if registry is None and doc.get("registry"):
        from homelabnext.registry import load as load_registry

        registry = load_registry(base / str(doc["registry"]))
    domain = str(doc.get("domain") or (registry.domain if registry else "example.internal"))
    svc_label = str(doc.get("svc_label") or (registry.svc_label if registry else "svc"))
    service_domain = f"{svc_label}.{domain}".lower()
    if registry is not None:
        for key, ours, theirs in (
            ("domain", domain, registry.domain),
            ("svc_label", svc_label, registry.svc_label),
        ):
            if str(ours).lower() != str(theirs).lower():
                problems.append(
                    f"{source}: {key} {ours!r} differs from the registry's {theirs!r}; "
                    "the service domain comes from the registry"
                )
    if _under_cloud_api(service_domain):
        problems.append(
            f"{source}: the service domain {service_domain} is under a model provider's API "
            "domain, so nothing under it is local"
        )
    registry_hosts: set[str] = set()

    backends: dict[str, Backend] = {}
    raw_backends = doc.get("backends")
    if doc.get("serving") is not None:
        raw_backends = _served_backends(
            base, roles_path, doc["serving"], raw_backends or {}, problems
        )
    if not isinstance(raw_backends, Mapping) or not raw_backends:
        problems.append("backends: declare every svc: backend the role table binds")
        raw_backends = {}
    for sid, b in raw_backends.items():
        m = SVC_RE.match(str(sid))
        where = f"backends.{sid}"
        if not m or not isinstance(b, Mapping):
            problems.append(f"{where}: key must be a svc: id and the value a mapping")
            continue
        name = m.group(1)
        loc = b.get("locality")
        if loc not in LOCALITIES:
            problems.append(f"{where}: locality must be one of {LOCALITIES}")
            continue
        key = _secret(f"{where}.api_key", b["api_key"], problems) if "api_key" in b else None
        window = b.get("context_tokens", 0)
        if "context_tokens" in b and (type(window) is not int or window < 1):
            problems.append(f"{where}: context_tokens must be a whole number of tokens, at least 1")
            continue
        budgeted = b.get("thinking_budget", False)
        if not isinstance(budgeted, bool):
            problems.append(f"{where}: thinking_budget must be true or false")
            continue
        if budgeted and loc == "cloud":
            problems.append(
                f"{where}: thinking_budget is for a local backend: a provider may refuse a "
                "field it does not know"
            )
            continue
        checked = b.get("check_reply_model", False)
        if not isinstance(checked, bool):
            problems.append(f"{where}: check_reply_model must be true or false")
            continue
        if checked and loc == "cloud":
            problems.append(
                f"{where}: check_reply_model is for a local backend: a provider may name a "
                "model other than the one asked for"
            )
            continue
        if loc == "cloud":
            prov = b.get("provider")
            if prov not in CLOUD_PROVIDERS:
                problems.append(f"{where}: a cloud backend needs provider in {CLOUD_PROVIDERS}")
                continue
            if key is None:
                problems.append(f"{where}: a cloud backend needs api_key (a secret: reference)")
            backends[name] = Backend(
                name, loc, provider=str(prov), api_key=key, context_tokens=window
            )
            continue
        svc = registry.services.get(name) if registry else None
        other = registry.row(name, "eval", "retiring", "legacy") if registry else None
        if svc is None and other is not None:
            # its row-name record would take the non-registry path below and reach the row
            problems.append(
                f"{where}: registry row {name} is {'an' if other.standing == 'eval' else 'a'} "
                f"{other.standing} row; a gateway backend binds only a primary (ADR-0039 "
                "decision 3)"
            )
            continue
        if svc is None and registry is not None:
            # a self-declared host that is a capability's primary alias is that registry
            # service: it meets the registry checks below (zone, port, scheme), never the
            # self-declared path's, which does not know where the service runs
            alias = str(b.get("host") or f"{name}.{svc_label}.{domain}").lower()
            if alias.endswith("." + service_domain):
                svc = registry.by_capability(alias[: -len(service_domain) - 1])
            via = f" (host {alias} is its capability alias)" if svc is not None else ""
        else:
            via = ""
        if svc is not None:
            if _cloud_zone(registry, svc):
                problems.append(
                    f"{where}: registry service {svc.name}{via} is not in a lab zone, so it is "
                    "not local"
                )
                continue
            host = f"{svc.capability}.{svc_label}.{domain}".lower()
            if "port" in b and b["port"] != svc.port:
                problems.append(
                    f"{where}: port {b['port']} (the spec or the serving plan) is not registry "
                    f"service {svc.name}'s port {svc.port}{via}; the gateway would call one and "
                    "the engine listen on the other (make them agree; a second API port is a "
                    "second registry row)"
                )
                continue
            if b.get("host") and str(b["host"]).lower() != host:
                problems.append(
                    f"{where}: host {b['host']} is not registry service {svc.name}'s {host}"
                )
                continue
            if "scheme" in b and str(b["scheme"]) != svc.scheme:
                problems.append(
                    f"{where}: scheme {b['scheme']} is not registry service {svc.name}'s "
                    f"{svc.scheme}{via}"
                )
                continue
            port, scheme = svc.port, svc.scheme
            registry_hosts.add(host)
        else:
            host = str(b.get("host") or f"{name}.{svc_label}.{domain}").lower()
            port, scheme = b.get("port"), str(b.get("scheme", "http"))
            if not host.endswith("." + service_domain):
                problems.append(
                    f"{where}: locality local is not self-declared: {host} is neither a registry "
                    f"service nor under the lab's service domain {service_domain}"
                )
                continue
            why = _registry_host_problem(registry, host, service_domain, port) if registry else None
            if why:
                problems.append(f"{where}: {why}")
                continue
        if not isinstance(port, int) or not 0 < port < 65536:
            problems.append(f"{where}: a local backend needs a port (or a registry service)")
            continue
        if not HOST_RE.match(host) or scheme not in ("http", "https"):
            problems.append(f"{where}: host must be a DNS name and scheme http or https")
            continue
        backends[name] = Backend(
            name,
            loc,
            host=host,
            port=port,
            scheme=scheme,
            api_key=key,
            context_tokens=window,
            thinking_budget=budgeted,
            check_reply_model=checked,
        )

    for rname, role in sorted(table.roles.items()):
        if role.limits:
            found = limit_problems(
                f"mdl:{rname}", role.limits, allowed=("window_s", *ROLE_LIMIT_KEYS)
            )
            problems += found
        for b in role.bindings:
            if b.backend not in backends:
                problems.append(
                    f"mdl:{rname}: binds svc:{b.backend}, which backends does not declare"
                )

    problems += leaves_lab_problems(raw_roles, backends, roles_path)

    run_keys, required_from, profile_binding = _run_tokens(doc, problems)
    wrap_up = _wrap_up(doc.get("run_tokens"), problems)

    local_only: dict[str, str] = {}
    agent_roles: dict[str, str] = {}
    keys: list[Key] = []
    for i, r in enumerate(doc.get("local_only") or []):
        rn = _role_name(f"local_only[{i}]", r, problems)
        if rn:
            local_only.setdefault(rn, "listed under local_only")

    for pattern in doc.get("profiles") or []:
        matches = sorted(glob.glob(str(base / str(pattern))))
        if not matches:
            problems.append(f"profiles: {pattern!r} matches no file")
        for p in matches:
            prof = json.loads(Path(p).read_text(encoding="utf-8"))
            pid, tier = str(prof.get("id", "")), prof.get("data_tier")
            rn = _role_name(f"{pid or p}.model_role", prof.get("model_role"), problems)
            if not pid.startswith("profile:") or tier not in DATA_TIERS or rn is None:
                problems.append(f"{p}: a profile needs id, model_role and data_tier")
                continue
            ceiling = _key_ceiling(p, prof, tier, problems)
            if ceiling is None:
                continue
            agent_roles.setdefault(rn, pid)
            if tier == "local-only":
                local_only.setdefault(rn, f"{pid} is data_tier local-only")
            slug = _profile_slug(pid)
            if slug.startswith(SERVICE_SLUG):
                problems.append(
                    f"{p}: {pid}: a profile's slug may not start with {SERVICE_SLUG!r}: "
                    "llm-gateway/key-svc-<service> is a service's key"
                )
                continue
            keys.append(
                Key(
                    name=f"agent-{slug}",
                    secret=profile_key_ref(pid),
                    roles=(rn,),
                    data_tier=str(tier),
                    owner=pid,
                    tlp_ceiling=ceiling,
                    run_binding=profile_binding,
                )
            )

    for i, k in enumerate(doc.get("keys") or []):
        where = f"keys[{i}]"
        if not isinstance(k, Mapping) or not SLUG_RE.match(str(k.get("name", ""))):
            problems.append(f"{where}: needs a slug name")
            continue
        tier = k.get("data_tier", "local-only")
        if tier not in DATA_TIERS:
            problems.append(f"{where}: data_tier must be one of {DATA_TIERS}")
            continue
        ceiling = _key_ceiling(where, k, tier, problems)
        if ceiling is None:
            continue
        rs = tuple(
            r
            for j, x in enumerate(k.get("roles") or [])
            if (r := _role_name(f"{where}.roles[{j}]", x, problems))
        )
        if not rs:
            problems.append(f"{where}: needs at least one role")
        lim = _limits(where, k.get("limits"), problems)
        binding = k.get("run_binding", "")
        if "run_binding" in k and binding not in RUN_BINDINGS:
            problems.append(f"{where}: run_binding must be one of {RUN_BINDINGS}")
            binding = ""
        if binding and "run_tokens" not in doc:
            problems.append(f"{where}: run_binding needs the run_tokens block")
        if "agent" in k and not isinstance(k["agent"], bool):
            problems.append(f"{where}: agent must be true or false")
        for rn in rs:
            if tier == "local-only":
                local_only.setdefault(rn, f"key {k['name']} is data_tier local-only")
        keys.append(
            Key(
                name=str(k["name"]),
                secret=_secret(f"{where}.key", k.get("key"), problems),
                roles=rs,
                data_tier=str(tier),
                window_s=lim.get("window_s"),
                max_requests=lim.get("max_requests"),
                max_tokens=lim.get("max_tokens"),
                thinking_budget_tokens=k.get("thinking_budget_tokens"),
                run_binding=binding,
                agent=k.get("agent") is True,
                tlp_ceiling=ceiling,
                declared_owner=str(k.get("owner") or ""),
            )
        )
    names = [k.name for k in keys]
    for dup in sorted({n for n in names if names.count(n) > 1}):
        problems.append(f"key name {dup!r} is used twice")
    for k in keys:
        for rn in k.roles:
            if rn not in table.roles:
                problems.append(f"key {k.name}: role mdl:{rn} is not in the role table")
    for rn in sorted(set(local_only) | set(agent_roles)):
        if rn not in table.roles:
            problems.append(f"mdl:{rn} is used but not in the role table")

    admin_key = "secret:invalid"
    if "admin_key" in doc or "master_key" not in doc:
        admin_key = _admin_key(doc.get("admin_key"), problems)
    if doc.get("database_url") is not None:  # not used; still never a literal value
        _secret("database_url", doc["database_url"], problems)
    reader = None
    raw_reader = doc.get("telemetry_reader")
    if raw_reader is not None:
        if not isinstance(raw_reader, Mapping) or set(raw_reader) != {"key"}:
            problems.append(
                "telemetry_reader takes key (a secret: reference for the telemetry reader's key)"
            )
        else:
            reader = _secret("telemetry_reader.key", raw_reader["key"], problems)
        if READER_ALIAS in {k.name for k in keys}:
            problems.append(f"key name {READER_ALIAS!r} is the telemetry reader's; rename the key")
    controller = None
    if doc.get("controller") is not None:
        controller = parse_controller(doc["controller"], base, problems)
    others: dict[str, str] = {}
    if reader is not None:
        others["telemetry_reader.key"] = reader
    others |= {f"run_tokens.keys.{kid}": ref for kid, ref in run_keys.items()}
    stop_key = None
    if "fleet_stop" in doc:
        raw_stop = doc["fleet_stop"]
        if not isinstance(raw_stop, Mapping) or set(raw_stop) != {"stop_key"}:
            problems.append(
                "fleet_stop takes stop_key (a secret: reference for the key that may only stop)"
            )
        else:
            stop_key = others["fleet_stop.stop_key"] = _secret(
                "fleet_stop.stop_key", raw_stop["stop_key"], problems
            )
    honeytokens = _honeytokens(doc, problems)
    if honeytokens:
        others["honeytokens.digest_key"] = honeytokens["digest_key"]
    problems += _secret_collisions(keys, admin_key, backends, others)
    test_only = _conformance(
        doc.get("conformance"), conformance, conformance_host, service_domain, problems
    )
    cloud = sorted(b.name for b in backends.values() if b.locality == "cloud")
    if test_only is not None and test_only.cloud_base_url is None and cloud:
        problems.append(
            f"--conformance: cloud backend(s) {', '.join(f'svc:{c}' for c in cloud)} would call "
            "their provider with the suite's prompts and a real key; give the spec "
            "conformance.cloud_base_url (the fake inference server)"
        )

    spec = Spec(
        name=spec_name,
        source=source,
        table=table,
        backends=backends,
        keys=keys,
        admin_key=admin_key,
        local_only=local_only,
        agent_roles=agent_roles,
        service_domain=service_domain,
        registry_hosts=frozenset(registry_hosts),
        controller=controller,
        telemetry_reader=reader,
        fleet_stop_key=stop_key,
        raw_roles=dict(raw_roles) if isinstance(raw_roles, Mapping) else {},
        conformance=test_only,
        run_token_keys=run_keys,
        run_binding_required_from=required_from,
        run_wrap_up=wrap_up,
        honeytokens=honeytokens,
    )
    if not problems:
        problems += thinking_budget_problems(spec, doc.get("keys") or [])
    if not problems:
        spec.ceilings = role_ceilings(spec, raw_roles)
        problems += locality_problems(spec)
        problems += tlp_problems(spec)
    if problems:
        raise GatewaySpecError(f"{source}: invalid gateway spec", problems)
    return spec


def _conformance(
    raw: Any, enabled: bool, host: str | None, service_domain: str, problems: list[str]
) -> Conformance | None:
    """The test-only render's options, or None for a lab render.  The spec's ``conformance:``
    block is refused without ``--conformance``, so no lab render can point a cloud deployment
    anywhere but its provider; ``cloud_base_url`` must be an http(s) origin under the lab's
    service domain (the fake inference server), and ``host`` a loopback name."""
    if not enabled:
        if raw is not None:
            problems.append(
                "conformance: is honoured only by the test-only render (render --conformance); "
                "a lab spec never carries it"
            )
        if host is not None:
            problems.append("--conformance-host needs --conformance")
        return None
    if host is not None and host not in CONFORMANCE_HOSTS:
        problems.append(
            f"--conformance-host {host!r}: the gateway's conformance mode serves loopback only, "
            f"so the host is one of {', '.join(CONFORMANCE_HOSTS)}"
        )
        host = None
    if raw is None:
        return Conformance(host=host)
    if not isinstance(raw, Mapping) or set(raw) - {"cloud_base_url"}:
        problems.append("conformance takes cloud_base_url (the fake inference server's origin)")
        return Conformance(host=host)
    url = raw.get("cloud_base_url")
    parts = urlsplit(url) if isinstance(url, str) else None
    try:
        port_ok = parts is not None and (parts.port is None or 0 < parts.port < 65536)
    except ValueError:
        port_ok = False
    if (
        parts is None
        or not port_ok
        or parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.path
        or parts.query
        or parts.fragment
        or url != f"{parts.scheme}://{parts.netloc}"
        or not parts.hostname.endswith("." + service_domain)
        or _under_cloud_api(parts.hostname)
    ):
        problems.append(
            f"conformance.cloud_base_url {url!r}: an http(s) origin (no path, no slash) under "
            f"the lab's service domain {service_domain} (the fake inference server)"
        )
        return Conformance(host=host)
    return Conformance(cloud_base_url=str(url), host=host)


def _served_backends(
    base: Path, roles_path: str, serving: Any, declared: Any, problems: list[str]
) -> Mapping[str, Any]:
    """``backends`` with every backend of the serving plan added as ``{locality: local, port}``.

    The serving plan (``homelabnext.models.serving``) says which engine serves which store entry
    on which port; the gateway needs only where each backend is.  A backend the spec also declares
    must agree (local, same port), and the plan must be built on this spec's role table, or the
    gateway and the engines would disagree about what a role is."""
    from homelabnext.models.serving import ServingSpecError, load_plan

    if not isinstance(declared, Mapping):
        return declared
    try:
        plan = load_plan(base / str(serving))
    except ServingSpecError as exc:
        problems += [f"serving: {p}" for p in exc.problems] or [f"serving: {exc}"]
        return declared
    except (OSError, yaml.YAMLError) as exc:
        problems.append(f"serving: cannot read {serving}: {exc}")
        return declared
    if plan.roles_path != (base / roles_path).resolve():
        problems.append(f"serving: {serving} is built on another role table than {roles_path}")
    if plan.exposure != "zone":
        problems.append(
            f"serving: {serving} has exposure {plan.exposure}: its engines listen on the host's "
            "loopback, and the gateway reaches a backend over the network as "
            "<name>.<svc_label>.<domain>; set exposure: zone (and the host's zone address as "
            "vllm_server_listen_address)"
        )
    merged = dict(declared)
    for name, b in sorted(plan.backends.items()):
        sid = f"svc:{name}"
        if sid not in merged:
            merged[sid] = {"locality": "local", "port": b.port}
            continue
        have = merged[sid]
        if isinstance(have, Mapping) and (
            have.get("locality") != "local" or have.get("port", b.port) != b.port
        ):
            problems.append(
                f"backends.{sid}: the serving plan runs it locally on port {b.port} "
                f"({b.engine}); drop the declaration or match it"
            )
    return merged


def _secret_collisions(
    keys: list[Key],
    admin_key: str,
    backends: Mapping[str, Backend],
    others: Mapping[str, str] | None = None,
) -> list[str]:
    """Every client credential is its own secret.  Two keys (or a key and the admin key)
    sharing a ``secret:`` reference, or two distinct references that map to the same
    ``HNX_SECRET_*`` variable (``key-private`` and ``key.private``), would make one value both a
    local-only key and a cloud-allowed one.  A client credential may not be a backend's upstream
    key either; backends may share an upstream key among themselves."""
    owners = [(f"key {k.name}", k.secret) for k in keys]
    owners.append(("admin_key", admin_key))
    owners += list((others or {}).items())
    owners = [(who, ref) for who, ref in owners if ref != "secret:invalid"]
    problems: list[str] = []
    by_ref: dict[str, list[str]] = {}
    by_env: dict[str, list[tuple[str, str]]] = {}
    for who, ref in owners:
        by_ref.setdefault(ref, []).append(who)
        by_env.setdefault(secret_env_name(ref), []).append((who, ref))
    for ref, whos in sorted(by_ref.items()):
        if len(whos) > 1:
            problems.append(f"{' and '.join(whos)} use the same secret {ref}")
    for env, uses in sorted(by_env.items()):
        if len({ref for _, ref in uses}) > 1:
            named = ", ".join(f"{who} ({ref})" for who, ref in uses)
            problems.append(f"{named} are all delivered in {env}: one value, several credentials")
    upstream = {
        secret_env_name(b.api_key): f"backend svc:{b.name}" for b in backends.values() if b.api_key
    }
    for who, ref in owners:
        env = secret_env_name(ref)
        if env in upstream:
            problems.append(
                f"{who} ({ref}) is delivered in {env}, the upstream key of {upstream[env]}"
            )
    return problems


# ---------------------------------------------------------------------------- the rule
def chain(table: RoleTable, role: str) -> list[str]:
    """The role and its fallback chain, in order (the role table already refuses loops)."""
    out = [role]
    cur = table.roles[role].fallback
    while cur is not None and cur not in out:
        out.append(cur)
        cur = table.roles[cur].fallback
    return out


def localities(spec: Spec, role: str) -> set[str]:
    return {spec.backends[b.backend].locality for b in spec.table.roles[role].bindings}


def thinking_budget_problems(spec: Spec, raw_keys: list[Any]) -> list[str]:
    """A key's ``thinking_budget_tokens`` is a positive whole number that some chat role of the key
    can apply (a binding on a backend with ``thinking_budget``), below the ``max_context_tokens``
    of each such role that declares one (the role table states no output limit)."""
    given = {str(k["name"]) for k in raw_keys if "thinking_budget_tokens" in k}
    problems: list[str] = []
    for key in spec.keys:
        if key.name not in given:
            continue
        budget = key.thinking_budget_tokens
        where = f"key {key.name}: thinking_budget_tokens"
        if type(budget) is not int or budget < 1:
            problems.append(f"{where} must be a whole number of tokens, at least 1 ({budget!r})")
            continue
        applied = False
        for rname in sorted(_allowed(spec, key)):
            role = spec.table.roles[rname]
            if role.kind != "chat" or not any(
                spec.backends[b.backend].thinking_budget for b in role.bindings
            ):
                continue
            applied = True
            if role.max_context_tokens and budget >= role.max_context_tokens:
                problems.append(
                    f"{where} {budget} must be below mdl:{rname}'s max_context_tokens "
                    f"{role.max_context_tokens}"
                )
        if not applied:
            problems.append(
                f"{where} would never be sent: no chat role of the key binds a backend with "
                "thinking_budget: true"
            )
    return problems


def locality_problems(spec: Spec) -> list[str]:
    """Every local-only role stays local along its whole chain; no agent role changes locality."""
    problems: list[str] = []
    for role, why in sorted(spec.local_only.items()):
        for step in chain(spec.table, role):
            for b in spec.table.roles[step].bindings:
                if spec.backends[b.backend].locality != "local":
                    via = "binds" if step == role else f"falls back to mdl:{step}, which binds"
                    problems.append(
                        f"mdl:{role} is local-only ({why}) but {via} cloud backend svc:{b.backend}"
                    )
    for role, pid in sorted(spec.agent_roles.items()):
        if role in spec.local_only:
            continue  # covered above, with the stronger rule
        own = localities(spec, role)
        if len(own) > 1:
            problems.append(f"mdl:{role} (used by {pid}) mixes local and cloud bindings")
            continue
        for step in chain(spec.table, role)[1:]:
            if localities(spec, step) != own:
                problems.append(
                    f"mdl:{role} (used by {pid}) falls back across providers to mdl:{step}: "
                    "a per-request fallback would switch an agent session between local and cloud"
                )
    return problems


def _key_ceiling(where: str, doc: Mapping[str, Any], tier: Any, problems: list[str]):
    """A key's sending TLP ceiling (ADR-0033 decisions 11 and 12): a declared ``tlp_ceiling`` (a
    canonical label that agrees with the key's ``data_tier``), else the one its ``data_tier``
    allows (:func:`~homelabnext.registry.model_tlp.send_ceiling`: ``cloud-allowed`` is clear,
    anything else red).  ``None`` (with a problem) when the declaration is refused."""
    if "tlp_ceiling" not in doc:
        return send_ceiling(data_tier=tier)
    raw = doc["tlp_ceiling"]
    try:
        label = tlp.parse(raw)
    except ValueError as exc:
        problems.append(f"{where}: tlp_ceiling: {exc}")
        return None
    if raw != str(label):
        problems.append(f"{where}: tlp_ceiling {raw!r} is not written as {str(label)!r}")
        return None
    bad = tier_disagreement(tier, label, f"tlp_ceiling {label}")
    if bad:
        problems.append(f"{where}: {bad}")
        return None
    return label


def leaves_lab_problems(
    raw_roles: Mapping[str, Any], backends: Mapping[str, Backend], roles_path: str
) -> list[str]:
    """Every binding the spec puts on a cloud backend is marked ``leaves_lab: true`` in the role
    table, and no binding on a local backend is (ADR-0033 decision 10).

    The role table is the one source of a role's ``leaves_lab`` and so of its TLP ceiling: the
    per-request rule (:func:`homelabnext.registry.model_tlp.admit`) and ``grants.cloud_models``
    read it and nothing else.  A cloud binding the table does not mark would let ``admit`` judge
    the role as staying in the lab (ceiling ``red``) while this gateway sends its prompts out, so
    the disagreement is refused here rather than reconciled."""
    problems: list[str] = []
    for rname, r in sorted(raw_roles.items()):
        if not isinstance(r, Mapping):
            continue
        for i, b in enumerate(r.get("bindings") or []):
            if not isinstance(b, Mapping):
                continue
            be = backends.get(str(b.get("backend", "")).removeprefix("svc:"))
            if be is None:
                continue  # reported as an undeclared backend
            marked = b.get("leaves_lab") is True
            where = f"{roles_path}: mdl:{rname} bindings[{i}] (svc:{be.name})"
            if be.locality == "cloud" and not marked:
                problems.append(
                    f"{where}: the gateway spec puts it on a cloud backend but the role table "
                    "does not mark it leaves_lab: true, so the role's TLP ceiling would read as "
                    "red (ADR-0033 decision 10); mark it, or bind a local backend"
                )
            elif be.locality != "cloud" and marked:
                problems.append(
                    f"{where}: marked leaves_lab: true but the gateway spec puts it on a local "
                    "backend; the role table and the gateway must agree where prompts go"
                )
    return problems


def role_ceilings(spec: Spec, raw_roles: Mapping[str, Any]) -> dict[str, tlp.Label]:
    """Role -> its TLP ceiling at this gateway (ADR-0033 decision 10): the role table's
    (:func:`homelabnext.modules.rules.role_ceiling`), exactly what
    :func:`homelabnext.registry.model_tlp.admit` reads.  :func:`leaves_lab_problems` has already
    refused a spec whose cloud bindings the table does not mark, so the two cannot disagree."""
    return {role: module_rules.role_ceiling(dict(raw_roles), role) for role in spec.table.roles}


def tlp_problems(spec: Spec) -> list[str]:
    """No key is scoped to a role whose TLP ceiling is below the key's sending ceiling (ADR-0033
    decision 11).  For a role that leaves the lab a request is judged at the higher of its claimed
    label and the sender's ceiling, so every request from such a key would be above the role's
    ceiling; the gateway itself cannot read a request's label (no admission code, ADR-0022), so
    the one part of the rule that needs no request is applied here, as key scope."""
    problems: list[str] = []
    for k in sorted(spec.keys, key=lambda k: k.name):
        for role in sorted(_allowed(spec, k)):
            ceiling = spec.ceilings.get(role, module_rules.CLOUD_CEILING)
            if k.tlp_ceiling > ceiling:
                via = "" if role in k.roles else " (down a fallback chain)"
                problems.append(
                    f"key {k.name} sends at TLP ceiling {k.tlp_ceiling} but may call "
                    f"mdl:{role}{via}, whose prompts can leave the lab at ceiling {ceiling}: every "
                    "request from it would be above the role's ceiling (ADR-0033 decision 11)"
                )
    return problems


def _fallback_targets(spec: Spec, role: str) -> list[str]:
    """The roles a request for ``role`` may fall back to.  The render-time rule already refused
    every forbidden chain, so this is the role table's chain as is."""
    return chain(spec.table, role)[1:]


def _allowed(spec: Spec, key: Key) -> set[str]:
    """The roles a key may call: its own and their fallback chains (a fallback the key could not
    call would fail mid-request)."""
    return {r for role in key.roles for r in chain(spec.table, role)}


def leaves_lab_roles(spec: Spec) -> set[str]:
    """The roles a prompt can leave the lab through (bare names): the role table's
    :func:`homelabnext.modules.rules.cloud_roles`, the same reading the TLP rules use."""
    return {r.removeprefix("mdl:") for r in module_rules.cloud_roles(dict(spec.raw_roles))}


def neutral_refusals(spec: Spec) -> list[str]:
    """What in ``spec`` the gateway config contract (ADR-0038) cannot express; empty when
    :func:`render_neutral` can render it."""
    problems: list[str] = []
    for rname, role in sorted(spec.table.roles.items()):
        for i, b in enumerate(role.bindings):
            be = spec.backends[b.backend]
            where = f"mdl:{rname} bindings[{i}] (svc:{be.name})"
            if be.locality == "cloud" and be.provider not in NEUTRAL_CLOUD:
                problems.append(
                    f"{where}: cloud provider {be.provider} has no protocol in the gateway "
                    f"config (only {', '.join(sorted(NEUTRAL_CLOUD))}; ADR-0038 decision 3)"
                )
            elif role.kind == "embedding" and _protocol(be) == "anthropic":
                problems.append(
                    f"{where}: an embedding role on an anthropic deployment (the Messages API "
                    "has no embeddings)"
                )
            elif role.kind == "decision" and _protocol(be) == "anthropic":
                problems.append(
                    f"{where}: a decision role on an anthropic deployment (the Messages API "
                    "has no decision endpoint)"
                )
            if be.check_reply_model and role.kind != "chat":
                problems.append(
                    f"{where}: check_reply_model is for chat roles only, not a {role.kind} role "
                    "(a decision reply names no model, an embedding reply repeats the request's)"
                )
        lim = role.limits
        if lim.get("max_cost") and lim.get("cost_per_1k_tokens") is None:
            problems.append(
                f"mdl:{rname}: limits.max_cost without limits.cost_per_1k_tokens: the gateway "
                "counts cost from tokens and would have nothing to count"
            )
    return problems


def _protocol(be: Backend) -> str:
    """A deployment's wire protocol: a local backend is OpenAI-compatible, a cloud one speaks its
    provider's (only the providers of :data:`NEUTRAL_CLOUD`)."""
    return be.provider if be.locality == "cloud" else "openai"


def _count(value: Any) -> int | None:
    return int(value) if value else None


def render_neutral(spec: Spec) -> str:
    """``gateway/gateway.json``: the product-neutral gateway config of ADR-0038 (schema
    ``platform/gateway_config``).

    Each role's TLP ceiling is :func:`role_ceilings`' and ``leaves_lab`` is
    :func:`leaves_lab_roles`' (what ``model_tlp.admit`` reads); deployments are the bindings in
    order (with ``priority`` when the role sets it: equal priority is one balanced tier);
    ``fallbacks`` is :func:`_fallback_targets` and a key's ``roles`` :func:`_allowed`; limits are
    the declared ones, whole (one budget per role); every credential is the environment name its
    ``secret:`` reference maps to.
    Raises :class:`GatewaySpecError` with :func:`neutral_refusals` when the contract cannot
    express the spec."""
    refused = neutral_refusals(spec)
    if refused:
        raise GatewaySpecError("the gateway config contract cannot express this spec", refused)
    return json.dumps(_neutral_doc(spec), indent=2, sort_keys=True) + "\n"


def _neutral_doc(spec: Spec) -> dict[str, Any]:
    """The document :func:`render_neutral` writes, for a spec :func:`neutral_refusals` passes
    (the audit compares an on-disk file with it).  Counts are JSON integers: the Go loader
    decodes ``window_s``, ``max_requests`` and ``max_tokens`` strictly, and the role table holds
    limits as floats."""
    leaving = leaves_lab_roles(spec)
    roles: dict[str, Any] = {}
    for rname, role in sorted(spec.table.roles.items()):
        deployments = []
        for i, b in enumerate(role.bindings):
            be = spec.backends[b.backend]
            dep: dict[str, Any] = {
                "id": f"{rname}-{i + 1}",
                "backend": be.name,
                "locality": be.locality,
                "protocol": _protocol(be),
                "base_url": _base_url(spec, be),
                "model": b.model_id,
                "api_key_env": secret_env_name(be.api_key) if be.api_key else None,
            }
            if b.priority >= 1:  # only a role that sets priorities (all or none): else unchanged
                dep["priority"] = b.priority
            if be.context_tokens:  # only a backend that declares it: else unchanged
                dep["max_context_tokens"] = be.context_tokens
            if be.thinking_budget:  # likewise
                dep["thinking_budget"] = True
            if be.check_reply_model:  # likewise
                dep["check_reply_model"] = True
            deployments.append(dep)
        lim = role.limits
        roles[rname] = {
            "kind": role.kind,
            "max_context_tokens": role.max_context_tokens or None,
            "tlp_ceiling": str(spec.ceilings.get(rname, module_rules.CLOUD_CEILING)),
            "leaves_lab": rname in leaving,
            "deployments": deployments,
            "fallbacks": _fallback_targets(spec, rname),
            "limits": {
                "window_s": int(lim["window_s"]),
                "max_requests": _count(lim.get("max_requests")),
                "max_tokens": _count(lim.get("max_tokens")),
                "max_cost": lim.get("max_cost") or None,
            }
            if lim
            else None,
            "cost_per_1k_tokens": lim.get("cost_per_1k_tokens"),
        }
    keys = [
        {
            "alias": k.name,
            "key_env": secret_env_name(k.secret),
            **(
                {"thinking_budget_tokens": k.thinking_budget_tokens}
                if k.thinking_budget_tokens is not None
                else {}
            ),
            **({"run_binding": k.run_binding} if k.run_binding else {}),
            **({"agent": True} if k.agent else {}),
            "owner": k.owner or k.name,
            "data_tier": k.data_tier,
            "tlp_ceiling": str(k.tlp_ceiling),
            "roles": sorted(_allowed(spec, k)),
            "limits": {
                "window_s": int(k.window_s),
                "max_requests": _count(k.max_requests),
                "max_tokens": _count(k.max_tokens),
            }
            if k.window_s
            else None,
        }
        for k in sorted(spec.keys, key=lambda k: k.name)
    ]
    doc = {
        "version": NEUTRAL_VERSION,
        "name": spec.name,
        "admin_key_env": secret_env_name(spec.admin_key),
        "roles": roles,
        "keys": keys,
        "telemetry_reader": {"key_env": secret_env_name(spec.telemetry_reader)}
        if spec.telemetry_reader is not None
        else None,
    }
    if spec.run_token_keys:  # only a spec with run_tokens: else unchanged
        doc["run_token_keys"] = {
            kid: secret_env_name(ref) for kid, ref in spec.run_token_keys.items()
        }
        doc["run_binding_required_from"] = spec.run_binding_required_from
        doc |= spec.run_wrap_up
    if spec.fleet_stop_key is not None:  # only a spec with fleet_stop: else unchanged
        doc["fleet_stop_key_env"] = secret_env_name(spec.fleet_stop_key)
    if spec.honeytokens:  # only a spec with honeytokens: else unchanged
        doc["honeytokens"] = {
            "digests_file": spec.honeytokens["digests_file"],
            "digest_key_env": secret_env_name(spec.honeytokens["digest_key"]),
            "canary_zone": spec.honeytokens["canary_zone"],
        }
    if spec.conformance is not None:  # contract R14
        doc["conformance_only"] = True
    return doc


def _base_url(spec: Spec, be: Backend) -> str:
    """A deployment's ``base_url``: its provider's API for a cloud backend, its own origin for a
    local one; in the test-only render, the fake's origin for a cloud backend when the spec names
    one, and every host moved to ``--conformance-host``."""
    test = spec.conformance
    if be.locality == "cloud":
        url = test.cloud_base_url if test and test.cloud_base_url else NEUTRAL_CLOUD[be.provider]
    else:
        url = be.base_url
    return test.url(url) if test else url


def _neutral_marker(spec: Spec, digest: str, neutral: str) -> str:
    """The generated-by marker beside ``gateway.json`` (which cannot carry one): the header line
    with the render's digest, then the file's own sha256."""
    file_digest = hashlib.sha256(neutral.encode()).hexdigest()
    test_only = (
        "# conformance_only: a test-only render (render --conformance) for a conformance run\n"
        "# against the fake inference server; no lab gateway serves it\n"
        if spec.conformance is not None
        else ""
    )
    return (
        HEADER.format(spec=Path(spec.source).name, digest=digest)
        + "# gateway.json is the ADR-0038 gateway config (schema platform/gateway_config); JSON\n"
        + "# carries no comment, so this file marks it generated and holds its sha256\n"
        + test_only
        + f"gateway.json sha256:{file_digest}\n"
    )


def render(spec: Spec) -> dict[str, str]:
    """``{relative path: text}`` for the gateway; deterministic for a given spec.

    Raises :class:`GatewaySpecError` when the gateway config contract cannot express the spec
    (:func:`neutral_refusals`)."""
    neutral = render_neutral(spec)
    digest = hashlib.sha256(json.dumps({NEUTRAL: neutral}).encode()).hexdigest()[:16]
    files = {NEUTRAL_MARKER: _neutral_marker(spec, digest, neutral), NEUTRAL: neutral}
    problems = audit(files, spec)
    if problems:  # the renderer itself must never produce what the audit refuses
        raise GatewaySpecError("rendered gateway config fails its own audit", problems)
    return files


def render_file(path: str | Path) -> dict[str, str]:
    return render(load_spec(path))


# ---------------------------------------------------------------------------- audit
def _local_hosts(spec: Spec) -> set[str]:
    """Hosts of local backends that really are internal (a self-declared one is not); in the
    test-only render, the ``--conformance-host`` they were all moved to."""
    hosts = {
        b.host.lower()
        for b in spec.backends.values()
        if b.locality == "local" and internal_host(spec, b.host)
    }
    if spec.conformance is not None and spec.conformance.host is not None and hosts:
        return {spec.conformance.host}
    return hosts


def audit(files: Mapping[str, str], spec: Spec) -> list[str]:
    """Check rendered (or on-disk) gateway files against the locality rule; empty = clean.

    Locality is read from the files themselves, not from the spec: a deployment is local only
    when :func:`_neutral_local` reads it so, on a declared local backend that is really internal
    (:func:`internal_host`).  Anything else - an unknown host, a backend that only calls itself
    local - counts as cloud.
    """
    problems: list[str] = [
        f"backend svc:{b.name} is declared local but {b.host} is neither a registry service nor "
        f"under {spec.service_domain}"
        for b in sorted(spec.backends.values(), key=lambda b: b.name)
        if b.locality == "local" and not internal_host(spec, b.host)
    ]
    hosts = _local_hosts(spec)
    strict = dict(spec.local_only)
    for role, pid in spec.agent_roles.items():
        strict.setdefault(role, f"used by {pid}")
    nj = files.get(NEUTRAL)
    if nj is not None:
        problems += [f"{NEUTRAL}: {p}" for p in _audit_neutral(nj, hosts, strict, spec)]
        marker = files.get(NEUTRAL_MARKER)
        if marker is not None:
            problems += [f"{NEUTRAL_MARKER}: {p}" for p in _audit_neutral_marker(marker, nj)]
    return problems


def _schema_problems(doc: Any) -> list[str]:
    """``doc`` against ``platform/gateway_config`` (fail closed: no validator is a problem)."""
    try:
        from homelabnext.schema_registry import validator
    except ImportError:  # pragma: no cover - the schema extra is part of every test install
        return ["cannot validate: jsonschema is not installed (the schema extra)"]
    try:
        v = validator(*NEUTRAL_SCHEMA)
    except (ImportError, OSError, ValueError) as exc:
        return [f"cannot validate against platform/gateway_config: {exc}"]
    return [
        f"schema: {'/'.join(map(str, e.absolute_path)) or '(top)'}: {e.message}"
        for e in sorted(v.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    ]


def _neutral_local(dep: Any, hosts: set[str]) -> bool:
    """A neutral deployment is local only when it says so, speaks OpenAI on a declared local
    host and carries no path: anything else counts as cloud, whatever its ``locality`` says."""
    if not isinstance(dep, Mapping) or dep.get("locality") != "local":
        return False
    return dep.get("protocol") == "openai" and _host(dep.get("base_url")) in hosts


def _audit_neutral(text: str, hosts: set[str], strict: Mapping[str, str], spec: Spec) -> list[str]:
    """Check a rendered (or on-disk) ``gateway/gateway.json``: schema-valid; no local-only or
    agent role (``strict``) has a cloud deployment or a fallback that has one (locality read from
    the file as :func:`_neutral_local` reads it); every role's ``tlp_ceiling`` and
    ``leaves_lab`` are the spec's (a role the file sends to the cloud is held to the cloud
    ceiling); every key is one the spec declares, with its data tier, sending ceiling and no
    role beyond :func:`_allowed`, and none reaches a role whose ceiling is below its own; key
    aliases sorted and unique; no ``conformance_only`` (R14: a test-only render is never a lab's);
    no ``local-only`` key may call a role with a cloud deployment or
    ``leaves_lab`` (amendment R13, which the gateway's loader also refuses); a cloud deployment's
    ``base_url`` is its provider's API; a missing or unknown ceiling reads as ``red`` (R1); no
    credential environment variable serves two purposes; every key's ``roles`` hold the
    ``fallbacks`` of each role it lists (the contract's invariant); and every field the spec
    decides is the spec's (:func:`_neutral_spec_problems`)."""
    try:
        doc = json.loads(text)
    except ValueError as exc:
        return [f"not JSON ({exc})"]
    problems = _schema_problems(doc)
    if not isinstance(doc, Mapping):
        return problems
    if spec.conformance is not None:  # the test-only render: marked, always
        if doc.get("conformance_only") is not True:
            problems.append("conformance_only must be true in a test-only render (--conformance)")
    elif doc.get("conformance_only", False) is not False:  # contract R14: never in a lab render
        problems.append(
            "conformance_only is set: a config for a conformance run against a fake is never a "
            "lab gateway's config"
        )
    roles = doc.get("roles") if isinstance(doc.get("roles"), Mapping) else {}
    keys = [k for k in doc.get("keys") or [] if isinstance(k, Mapping)]

    def deps(role: str) -> list[Any]:
        r = roles.get(role)
        return list(r.get("deployments") or []) if isinstance(r, Mapping) else []

    def falls(role: str) -> list[str]:
        r = roles.get(role)
        return [str(f) for f in r.get("fallbacks") or []] if isinstance(r, Mapping) else []

    def cloud(role: str) -> bool:
        return any(not _neutral_local(d, hosts) for d in deps(role))

    for role in sorted(roles):
        for f in falls(role):
            if f == role:
                problems.append(f"role {role} lists itself as a fallback")
            elif f not in roles:
                problems.append(f"role {role} falls back to {f}, which is not a role here")
    for k in keys:  # the contract's invariant (the Go loader refuses a key that breaks it)
        listed = {str(r) for r in k.get("roles") or []}
        for role in sorted(listed & set(roles)):
            for f in falls(role):
                if f not in listed:
                    problems.append(
                        f"key {k.get('alias')} may call {role} but not its fallback {f}: a key's "
                        "roles hold the fallbacks of every role it lists"
                    )
    for role in sorted(roles):  # a cloud deployment calls its provider's real API, nothing else
        for d in deps(role):
            if not isinstance(d, Mapping) or d.get("locality") != "cloud":
                continue
            want_url = NEUTRAL_CLOUD.get(str(d.get("protocol")))
            test = spec.conformance
            if test is not None and test.cloud_base_url and want_url:  # the fake, test-only
                want_url = test.url(test.cloud_base_url)
            if d.get("base_url") != want_url:
                problems.append(
                    f"role {role} deployment {d.get('id')}: a cloud {d.get('protocol')} "
                    f"deployment's base_url must be {want_url}"
                )
    for role, why in sorted(strict.items()):
        if role not in roles:
            continue
        if cloud(role):
            problems.append(f"local-only/agent role {role} ({why}) has a cloud deployment")
        for f in falls(role):
            if f in roles and cloud(f):
                problems.append(f"local-only/agent role {role} ({why}) falls back to non-local {f}")

    # each role's ceiling as the gateway must hold it: the spec's, never above the cloud
    # ceiling when the file sends the role (or its chain) out while the spec reads it as local
    held: dict[str, tlp.Label] = {}
    for role in sorted(roles):
        r = roles[role] if isinstance(roles[role], Mapping) else {}
        out = cloud(role) or any(cloud(f) for f in falls(role) if f in roles)
        want = spec.ceilings.get(role, module_rules.CLOUD_CEILING)
        if out and want is tlp.Label.RED:
            want = module_rules.CLOUD_CEILING
        have = tlp.read(r.get("tlp_ceiling"))
        if have != want:
            problems.append(
                f"role {role}: tlp_ceiling read as {have}, but the role's ceiling is {want}"
            )
        should_leave = out or role in leaves_lab_roles(spec)
        if r.get("leaves_lab") is not should_leave:
            problems.append(f"role {role}: leaves_lab must be {str(should_leave).lower()}")
        held[role] = min(have, want)

    declared = {k.name: k for k in spec.keys}
    aliases = [str(k.get("alias")) for k in keys]
    if aliases != sorted(aliases):
        problems.append("keys are not sorted by alias")
    for dup in sorted({a for a in aliases if aliases.count(a) > 1}):
        problems.append(f"key {dup} is declared twice")
    for k in keys:
        alias = str(k.get("alias"))
        mine = declared.get(alias)
        if mine is None:
            problems.append(f"key {alias} is not a key of the spec")
            continue
        sender = tlp.read(k.get("tlp_ceiling"))
        if sender != mine.tlp_ceiling:
            problems.append(
                f"key {alias}: tlp_ceiling read as {sender}, the spec's is {mine.tlp_ceiling}"
            )
        sender = max(sender, mine.tlp_ceiling)
        if k.get("data_tier") != mine.data_tier:
            problems.append(f"key {alias}: data_tier must be {mine.data_tier}")
        listed = [str(r) for r in k.get("roles") or []]
        if "local-only" in (k.get("data_tier"), mine.data_tier):  # R13: what the loader refuses
            for role in listed:
                r = roles.get(role)
                if isinstance(r, Mapping) and (cloud(role) or r.get("leaves_lab") is not False):
                    problems.append(
                        f"key {alias} is local-only but may call {role}, which has a cloud "
                        "deployment or leaves the lab"
                    )
        wider = sorted(set(listed) - _allowed(spec, mine))
        if wider:
            problems.append(
                f"key {alias}: may call {', '.join(wider)}, which the spec does not grant"
            )
        for role in listed:
            if role not in roles:
                problems.append(f"key {alias}: role {role} is not a role here")
                continue
            ceiling = held[role]
            if sender > ceiling:
                problems.append(
                    f"key {alias} (tlp_ceiling {sender}) may call {role}, whose TLP ceiling "
                    f"is {ceiling} (ADR-0033 decision 11)"
                )

    # one environment variable, one credential: no client key is the admin's, the reader's or
    # another key's, and none is a deployment's upstream key
    client: dict[str, list[str]] = {}
    for who, env in [
        ("admin_key_env", doc.get("admin_key_env")),
        *[(f"key {k.get('alias')}", k.get("key_env")) for k in keys],
        *(
            [("telemetry_reader", doc["telemetry_reader"].get("key_env"))]
            if isinstance(doc.get("telemetry_reader"), Mapping)
            else []
        ),
        *(
            [(f"run_token_keys.{kid}", env) for kid, env in doc["run_token_keys"].items()]
            if isinstance(doc.get("run_token_keys"), Mapping)
            else []
        ),
        *(
            [("fleet_stop_key_env", doc["fleet_stop_key_env"])]
            if "fleet_stop_key_env" in doc
            else []
        ),
        *(
            [("honeytokens.digest_key_env", doc["honeytokens"].get("digest_key_env"))]
            if isinstance(doc.get("honeytokens"), Mapping)
            else []
        ),
    ]:
        client.setdefault(str(env), []).append(who)
    for env, whos in sorted(client.items()):
        if len(whos) > 1:
            problems.append(f"{' and '.join(whos)} share {env}: one value, several credentials")
    upstream = {
        str(d.get("api_key_env")): f"{role} deployment {d.get('id')}"
        for role in sorted(roles)
        for d in deps(role)
        if isinstance(d, Mapping) and d.get("api_key_env")
    }
    for env, whos in sorted(client.items()):
        if env in upstream:
            problems.append(f"{', '.join(whos)} ({env}) is the upstream key of {upstream[env]}")
    return problems + _neutral_spec_problems(doc, spec)


#: the fields of a deployment the spec's binding decides, compared one by one by the audit
NEUTRAL_DEPLOYMENT = ("id", "backend", "locality", "protocol", "base_url", "model", "api_key_env")
#: role and key fields compared with the spec as written (TLP fields have their own checks)
NEUTRAL_ROLE = ("kind", "max_context_tokens", "fallbacks", "limits", "cost_per_1k_tokens")
NEUTRAL_KEY = ("key_env", "owner", "roles", "limits")


def _same(have: Any, want: Any) -> bool:
    """Equal as JSON (so ``60.0`` is not ``60``: the Go loader decodes counts strictly)."""
    return json.dumps(have, sort_keys=True) == json.dumps(want, sort_keys=True)


def _neutral_spec_problems(doc: Mapping[str, Any], spec: Spec) -> list[str]:
    """``gateway.json`` says what the spec renders, field by field: the role set, each role's
    deployments (what its bindings render), fallbacks (:func:`_fallback_targets`), limits and
    cost; each key's credential, owner, roles (:func:`_allowed`) and limits; the admin and
    telemetry credentials.  A file that is internally consistent but is not this spec's (an
    added fallback, swapped credentials, a deployment moved to another declared host) is refused
    here, whatever its marker records."""
    refused = neutral_refusals(spec)
    if refused:
        return [f"the spec has no gateway config, so this file is not its: {p}" for p in refused]
    want = _neutral_doc(spec)
    problems: list[str] = []
    for name in (
        "version", "name", "admin_key_env", "telemetry_reader", "run_token_keys",
        "run_binding_required_from", "run_wrap_up_turns", "run_wrap_up_reserve_tokens",
        "fleet_stop_key_env", "honeytokens",
    ):  # fmt: skip
        if not _same(doc.get(name), want.get(name)):
            problems.append(f"{name} must be {json.dumps(want.get(name))}, the spec's")
    have_roles = doc.get("roles") if isinstance(doc.get("roles"), Mapping) else {}
    want_roles: dict[str, Any] = want["roles"]
    for role in sorted(set(want_roles) - set(have_roles)):
        problems.append(f"role {role} of the spec is missing")
    for role in sorted(set(have_roles) - set(want_roles)):
        problems.append(f"role {role} is not a role of the spec")
    for role in sorted(set(have_roles) & set(want_roles)):
        have, w = have_roles[role], want_roles[role]
        if not isinstance(have, Mapping):
            continue  # the schema has said so
        for name in NEUTRAL_ROLE:
            if not _same(have.get(name), w[name]):
                problems.append(f"role {role}: {name} must be {json.dumps(w[name])}, the spec's")
        deps = have.get("deployments") if isinstance(have.get("deployments"), list) else []
        if len(deps) != len(w["deployments"]):
            problems.append(
                f"role {role}: {len(deps)} deployment(s), but the spec binds "
                f"{len(w['deployments'])}"
            )
        for i, (d, wd) in enumerate(zip(deps, w["deployments"], strict=False)):
            d = d if isinstance(d, Mapping) else {}
            optional = ("max_context_tokens", "thinking_budget", "check_reply_model")
            for name in (*NEUTRAL_DEPLOYMENT, *optional):
                if not _same(d.get(name), wd.get(name)):
                    problems.append(
                        f"role {role} deployments[{i}]: {name} must be {json.dumps(wd.get(name))}, "
                        "what the spec's binding renders"
                    )
    want_keys = {k["alias"]: k for k in want["keys"]}
    have_keys = {str(k.get("alias")): k for k in doc.get("keys") or [] if isinstance(k, Mapping)}
    for alias in sorted(set(want_keys) - set(have_keys)):
        problems.append(f"key {alias} of the spec is missing")
    for alias in sorted(set(have_keys) & set(want_keys)):
        for name in NEUTRAL_KEY:
            have, w = have_keys[alias].get(name), want_keys[alias][name]
            if not _same(have, w):
                problems.append(f"key {alias}: {name} must be {json.dumps(w)}, the spec's")
        for name in ("thinking_budget_tokens", "run_binding", "agent"):
            have, w = (k[alias].get(name) for k in (have_keys, want_keys))
            if not _same(have, w):
                problems.append(f"key {alias}: {name} must be {json.dumps(w)}, the spec's")
    return problems


def _audit_neutral_marker(marker: str, neutral: str) -> list[str]:
    """The marker beside ``gateway.json`` is the generator's and names that file's sha256."""
    if MARKER not in marker.split("\n", 1)[0]:
        return [f"first line is not the {MARKER!r} header"]
    want = f"gateway.json sha256:{hashlib.sha256(neutral.encode()).hexdigest()}"
    if want not in marker.splitlines():
        return ["gateway.json does not have the sha256 this marker records (edited by hand?)"]
    return []


def _host(url: Any) -> str:
    try:
        return (urlsplit(str(url)).hostname or "").lower()
    except ValueError:
        return ""


# ---------------------------------------------------------------------------- CLI
def fleet_report(spec: Spec) -> list[str]:
    """Who a fleet stop at scope ``agents`` refuses, by alias, as ``fleet.go`` judges a key; empty
    for a spec without ``fleet_stop``."""
    if spec.fleet_stop_key is None:
        return []
    agents = [
        k.name
        for k in spec.keys
        if k.owner.startswith("profile:") or k.agent or k.run_binding in ("required", "optional")
    ]
    services = [k.name for k in spec.keys if k.name not in agents]
    return [
        "gateway: fleet stop: agents' keys (refused at scope agents): "
        + (", ".join(sorted(agents)) or "none"),
        "gateway: fleet stop: services' keys (refused at scope all only): "
        + (", ".join(sorted(services)) or "none"),
    ]


def main(argv: Iterable[str] | None = None, *, today: datetime.date | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hnx gen gateway",
        description="Render the LLM gateway config from the model-role table",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    rd = sub.add_parser("render", help="render SPEC into OUT_DIR (or --check for drift + audit)")
    rd.add_argument("spec")
    rd.add_argument("out_dir")
    rd.add_argument("--check", action="store_true", help="fail on drift or an audit finding")
    rd.add_argument(
        "--registry",
        help="with --check: services.yml; refuse a calling service without a key of its own, an "
        "unregistered owner and a key two services hold",
    )
    rd.add_argument(
        "--secrets",
        help="with --registry: secrets.yml, whose transitional exceptions cover backend-home keys",
    )
    rd.add_argument(
        "--conformance",
        action="store_true",
        help="the test-only render: conformance_only, cloud deployments on the "
        "spec's conformance.cloud_base_url (ADR-0038 decision 7)",
    )
    rd.add_argument(
        "--conformance-host",
        metavar="HOST",
        help=f"with --conformance: move every deployment to HOST ({', '.join(CONFORMANCE_HOSTS)})",
    )
    rd.add_argument(
        "--root",
        help="the checkout the spec belongs to: its role table must stay inside it (default: the "
        "nearest checkout holding the spec, up to the working directory; then this package's "
        "own checkout; a spec in no checkout gets its own directory, so pass --root for a spec "
        "outside one)",
    )
    hm = sub.add_parser("homes", help=agent_homes.HOMES_HELP, description=agent_homes.HOMES_HELP)
    agent_homes.add_arguments(hm)
    args = ap.parse_args(list(argv) if argv is not None else None)
    if args.cmd == "homes":
        return agent_homes.run(args)
    try:
        spec = load_spec(
            args.spec,
            conformance=args.conformance,
            conformance_host=args.conformance_host,
            root=Path(args.root) if args.root else None,
        )
        files = render(spec)
    except GatewaySpecError as exc:
        print(f"gateway: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, yaml.YAMLError, RegistryError) as exc:
        # an unreadable spec, profile or registry (a profile that is not JSON is a ValueError)
        print(f"gateway: cannot read spec: {exc}", file=sys.stderr)
        return 2
    out = Path(args.out_dir)
    if (args.registry and not args.check) or (args.secrets and not args.registry):
        print(
            "gateway: --registry goes with --check, and --secrets with --registry", file=sys.stderr
        )
        return 2
    owners: list[str] = []
    if args.registry:
        from homelabnext.registry import load as load_registry
        from homelabnext.secretseed import SeedError, standing
        from homelabnext.secretseed import load_spec as load_secrets

        try:
            exceptions, late = load_secrets(args.secrets).exceptions if args.secrets else (), []
            if spec.controller and exceptions:
                day = today or datetime.datetime.now(datetime.UTC).date()
                judged = [(e, standing.date_problems(args.secrets, (e,), day)) for e in exceptions]
                late = [p for _, problems in judged for p in problems]
                exceptions = [e for e, problems in judged if not problems]
            registry = load_registry(args.registry)
            owners = late + key_owner_problems(spec, registry, exceptions, today)
        except (SeedError, standing.StandingError, RegistryError) as exc:
            print(f"gateway: {exc}", file=sys.stderr)
            return 2
    if args.check:
        problems = check_tree(out, files)
        on_disk = {
            rel: (out / rel).read_text(encoding="utf-8") for rel in files if (out / rel).is_file()
        }
        problems += audit(on_disk, spec)
        problems += controller_problems(spec)
        problems += owners
        for p in problems:
            print(f"gateway: {p}", file=sys.stderr)
        if problems:
            return 1
        also = " and the controller's backends agree with it" if spec.controller else ""
        print(f"gateway: {len(files)} files match {args.spec} and pass the locality audit{also}")
        for line in fleet_report(spec):
            print(line)
        return 0
    res = write_tree(out, files)
    pruned = f", pruned {len(res.pruned)}" if res.pruned else ""
    print(f"gateway: wrote {len(res.written)}, unchanged {len(res.unchanged)}{pruned} in {out}")
    for line in fleet_report(spec):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
