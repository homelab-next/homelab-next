# SPDX-License-Identifier: Apache-2.0
"""Client configurations rendered from the MCP catalog, never written by hand (ADR-0024).

``hnx mcp catalog render`` turns catalog records plus agent profiles into what a client reads:

* **instances.**  A record declares a server once; an *instance* is that server for one granted
  profile in one lane (``real``, ``shadow``, ...), with its ``parameters`` resolved (the grant's
  value from the render spec, overridden per home by an output's ``params``, else the default,
  templated over ``{id}``, ``{profile}``, ``{lane}`` and ``{home}``) and checked against their
  type.  Its name is the record's ``instance`` template
  (default ``{id}``).  An unparameterized server granted twice in one home renders once; two
  different definitions under one name are refused.
* **clients.**  ``claude-code`` (``.mcp.json``), ``claude-desktop`` (a fragment of stdio
  servers that need no secret: Desktop does not expand ``${VAR}``),
  ``generic`` (``mcpServers`` with an explicit transport), ``hermes`` (a ``mcp_servers:`` YAML
  block, Hermes Agent's ``config.yaml`` shape; no sse, which it has no field for) and ``orchestrator``
  (``llm-orchestrator`` is its old name, still accepted): the controller's catalog of kinds and
  each profile's ``grants:`` block, which ``orchestrator/internal/grants`` loads.  That loader is
  the one judge of what it accepts: the render does not re-check its rules, and a Go test loads
  the committed render of ``examples/mcp`` in place.  A server reached over the network becomes a
  kind only when the spec says where the site runs it, ``network: {server: {url, addresses}}``
  (orchestrator only; addresses are declared, never resolved, ADR-0051).  ``url`` defaults to the
  registry's, and a ``remote`` record's is its own; sse, headers and parameters cannot be written.
* **secrets** are never values: an ``env`` secret, a ``secret:`` argument or header becomes
  ``${HNX_SECRET_<NAME>}`` (:func:`homelabnext.registry.model.secret_env_name`), which Claude Code
  expands from the environment at start and Hermes and the orchestrator get from the deploy that
  installs the file.  **Endpoints** are built from the registry (scheme, capability alias, port, path),
  never written in a record.

A render *spec* (YAML, trusted input: review it like code) names the client, the catalog, the
registry, the ceiling policy, the launch anchors (``npm_prefix``, ``checkout_root``), the lanes,
the profiles with their grants' parameter values, and every output: one per runtime home (a primary and a fallback
Hermes home from one source), or for the orchestrator the catalog file and each profile's file
whose ``grants:`` block is spliced (``check_profiles``: every orchestrator profile that must
accept the rendered catalog, read here as strict YAML and judged by the controller's loader).  ``--check`` compares every output and fails on any drift, so a
hand edit or a home that lost an entry is caught, and on any file under the spec's ``owns``
globs that no output renders.
"""

from __future__ import annotations

import itertools
import json
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

import yaml

from homelabnext import _paths
from homelabnext._yaml import UniqueKeyLoader, safe_load
from homelabnext.registry.model import secret_env_name

from . import credentials, servers

_name = credentials.name

#: the clients a render writes for; ``CLIENT_ALIASES`` maps an old name to its client
CLIENTS = ("claude-code", "claude-desktop", "generic", "hermes", "orchestrator")
CLIENT_ALIASES = {"llm-orchestrator": "orchestrator"}
ORCHESTRATOR = "orchestrator"
#: an instance name, for every client: the orchestrator's grants loader reads server names so
INSTANCE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
ORCH_LANES = ("real", "shadow")
#: a lane or a runtime home: both are templated into names, arguments and settings ({lane},
#: {home}), so they are plain names, never a value a client would expand or resolve
NAME = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
#: the marker line a profile's spliced ``grants:`` block starts at (everything after it is ours)
GRANTS_MARKER = "# Per-job MCP grants (ADR-022)."
_SECRET_REF = re.compile(r"secret:[a-z][a-z0-9_-]*(?:/[a-z][a-z0-9_-]*)*")


def client_name(client: Any) -> Any:
    """``client`` with an old name (``CLIENT_ALIASES``) replaced by the client's own."""
    return CLIENT_ALIASES.get(client, client) if isinstance(client, str) else client


def refuse_unsound_records(
    cat: servers.ServerCatalog,
    sids: Iterable[str],
    *,
    registry: Any = None,
    review_policy: bool = True,
) -> None:
    """Refuse to render records that ``hnx mcp catalog check`` would refuse: the full record
    check (:func:`homelabnext.mcp.servers.record_problems`: schema, pin and launch, tools and
    egress, credentials, parameters, capabilities, lifecycle, and with a registry its
    cross-references; the registry beside the catalog when the render names none) and the
    reviews ``review-policy.yml`` beside the catalog asks for.  That policy must exist unless
    ``review_policy`` is False (``--no-review-policy``, for a local experiment): a catalog
    without one would render unreviewed records.  Render never writes what check would have
    stopped."""
    policy = servers.default_policy(cat)
    if policy is None and review_policy:
        raise RenderError(
            [
                f"no review-policy.yml beside the catalog {cat.root.name}/ (render writes only "
                "reviewed records; --no-review-policy renders without one, for a local "
                "experiment only)"
            ]
        )
    if registry is None:
        beside = cat.root.resolve().parent / "services.yml"
        if beside.is_file():
            from homelabnext.registry.model import load

            registry = load(beside)
    problems = servers.record_problems(cat, sids, policy=policy, registry=registry)
    if problems:
        raise RenderError(
            [*problems, "(the catalog fails hnx mcp catalog check for what this render writes)"]
        )


class RenderError(ValueError):
    """The spec, a profile or a grant cannot be rendered; ``problems`` lists every reason."""

    def __init__(self, problems: list[str]):
        self.problems = list(problems)
        super().__init__("cannot render: " + "; ".join(self.problems))


@dataclass
class Instance:
    """One server instance: a record for one profile in one lane, parameters resolved."""

    name: str
    server: str
    profile: str
    lane: str
    record: Mapping[str, Any]
    params: dict[str, str]
    #: the values of parameters delivered in the environment (``{ENV: value}``)
    param_env: dict[str, str] = field(default_factory=dict)
    profile_file: str = ""
    #: the render spec output (runtime home) this instance is rendered for (``{home}``)
    runtime_home: str = ""

    def vars(self) -> dict[str, str]:
        return {
            "id": self.server,
            "profile": self.profile,
            "lane": self.lane,
            "home": self.runtime_home,
            **self.params,
        }


def _fill(text: str, values: Mapping[str, str]) -> str:
    return servers.TEMPLATE.sub(lambda m: values.get(m.group(1), m.group(0)), text)


def _placeholder(ref: str) -> str:
    return "${" + secret_env_name(ref) + "}"


def _secret_text(text: str) -> str:
    """``secret:<name>`` inside a value -> ``${HNX_SECRET_<NAME>}`` (never a value)."""
    return _SECRET_REF.sub(lambda m: _placeholder(m.group(0)), text)


#: what a parameter value may never contain: a client would expand ``$VAR``/``${VAR}``/``$(...)``
#: from its own environment, and ``secret:`` would become a secret placeholder, so a value could
#: route any secret to any server; control characters split a line or an argument
_UNSAFE_VALUE = re.compile(r"\$|secret[:]|[\x00-\x1f\x7f]")


def unsafe_value(value: Any) -> str | None:
    """Why a parameter value from a grant may not be used, or None.  A value is a string (YAML
    ``true`` or ``0755`` would arrive as ``True`` and ``493``) and is passed through verbatim,
    so it may not carry a variable reference, a secret reference or a control character."""
    if not isinstance(value, str):
        return "is not a string (quote it: YAML reads true and 0755 as other types)"
    if _UNSAFE_VALUE.search(value):
        return (
            "carries $, secret: or a control character (a value is never expanded; "
            "secrets come only from the record's own env, headers and arguments)"
        )
    return None


def profile_name(pid: str) -> str:
    return pid.split(":", 1)[1] if ":" in pid else pid


def granted(profile: Mapping[str, Any]) -> list[str]:
    """The MCP server ids a compiled (``grants.mcp``) or lean (``mcp``) profile is granted."""
    g = profile.get("grants") if isinstance(profile.get("grants"), Mapping) else profile
    return sorted({str(x) for x in g.get("mcp") or ()})


def deprecation_notes(cat: servers.ServerCatalog, profile: Mapping[str, Any]) -> list[str]:
    """A note per granted server that is deprecated (still rendered), naming its replacement
    (never its free-text ``reason``: a value, and a note reaches logs)."""
    out = []
    for sid in granted(profile):
        rec = cat.get(sid) or {}
        if rec.get("status") == "deprecated":
            instead = rec.get("replaced_by")
            out.append(
                f"{profile.get('id')}: MCP server {sid!r} is deprecated (see the reason in "
                f"{cat.rel(sid)})" + (f"; grant {instead!r} instead" if instead else "")
            )
    return out


def instances(
    cat: servers.ServerCatalog,
    profile: Mapping[str, Any],
    *,
    lanes: Iterable[str] = ("real",),
    params: Mapping[str, Mapping[str, Any]] | None = None,
    profile_file: str = "",
    home: str = "",
) -> list[Instance]:
    """Every instance of every server ``profile`` is granted, per lane.  ``params``:
    ``{server: {parameter: value}}`` (the grant's values; ``server@lane`` overrides one lane; a
    list value expands into one instance per element).  Raises :class:`RenderError` listing
    every unknown, ungrantable or ill-typed grant."""
    pid = str(profile.get("id", "profile:?"))
    who = profile_name(pid)
    params = params or {}
    problems: list[str] = []
    out: list[Instance] = []
    names = granted(profile)
    lanes = list(lanes)
    bad_file = unsafe_value(profile_file)
    if bad_file:
        problems.append(f"{pid}: profile_file {bad_file}")
    elif any(_uses_profile_file(cat.get(sid)) for sid in names) and (
        why := servers.anchor_problem(profile_file, "profile_file")
    ):
        # the server reads its scope from this file: a relative path resolves in the client's
        # working directory, where the agent may drop a wider profile of its own
        problems.append(f"{pid}: {why}")
    for what, value in [*(("lane", lane) for lane in lanes), *([("home", home)] if home else [])]:
        if not isinstance(value, str) or not NAME.fullmatch(value):
            problems.append(f"{pid}: a {what} is not a plain name ({NAME.pattern})")
    for key in params:
        sid, at, lane = str(key).partition("@")
        if sid not in names:
            problems.append(f"{pid}: parameters for {_name(key)}, which the profile is not granted")
        elif at and lane not in lanes:
            problems.append(f"{pid}: parameters for {_name(key)}: not a rendered lane ({lanes})")
    for sid in names:
        rec = cat.get(sid)
        if rec is None:
            problems.append(f"{pid}: MCP server {_name(sid)} is not in the catalog {cat.root}")
            continue
        if rec.get("status") not in servers.GRANTABLE:
            problems.append(f"{pid}: MCP server {sid!r} is {rec.get('status')} (not grantable)")
            continue
        declared = rec.get("parameters") or {}
        for lane in lanes:
            given = {**(params.get(sid) or {}), **(params.get(f"{sid}@{lane}") or {})}
            unknown = sorted(set(given) - set(declared))
            if unknown:
                problems.append(
                    f"{pid}: {sid} has no parameter(s) [{', '.join(map(_name, unknown))}]"
                )
                continue
            base = {"id": sid, "profile": who, "lane": lane, "home": home}
            choices: list[list[tuple[str, str]]] = []
            for pname, p in declared.items():
                if pname in given:
                    raw = given[pname]
                    vals = list(raw) if isinstance(raw, list) else [raw]
                elif p.get("default") is not None:
                    vals = [_fill(str(p["default"]), base)]
                else:
                    problems.append(f"{pid}: {sid}: parameter {pname} needs a value ({lane})")
                    vals = []
                for v in vals:
                    bad = unsafe_value(v) or servers.value_problem(p, v)
                    if bad:
                        problems.append(f"{pid}: {sid}: parameter {pname}: {bad}")
                vals = [v for v in vals if isinstance(v, str)]
                choices.append([(pname, v) for v in vals])
            for combo in itertools.product(*choices) if declared else [()]:
                values = dict(combo)
                inst = Instance(
                    name="",
                    server=sid,
                    profile=who,
                    lane=lane,
                    record=rec,
                    params=values,
                    param_env={
                        declared[n]["env"]: v for n, v in values.items() if declared[n].get("env")
                    },
                    profile_file=profile_file,
                    runtime_home=home,
                )
                inst.name = _fill(str(rec.get("instance") or "{id}"), inst.vars())
                if not INSTANCE_NAME.fullmatch(inst.name):
                    problems.append(
                        f"{pid}: {sid}: an instance name is not a valid name (its template "
                        "and parameter values)"
                    )
                out.append(inst)
    if problems:
        raise RenderError(problems)
    return out


def _uses_profile_file(rec: Mapping[str, Any] | None) -> bool:
    """True when ``rec``'s arguments name ``{profile_file}`` (the server reads the profile)."""
    args = ((rec or {}).get("transport") or {}).get("args") or ()
    return any(servers.PROFILE_FILE in servers.TEMPLATE.findall(str(a)) for a in args)


# ------------------------------------------------------------------------------- one instance
def _args(inst: Instance) -> list[str]:
    """The record's arguments: its own literal ``secret:`` references become placeholders first,
    then templates are filled, so a substituted value is never read as a secret reference."""
    values = {**inst.vars(), servers.PROFILE_FILE: inst.profile_file}
    return [_fill(_secret_text(str(a)), values) for a in inst.record["transport"].get("args") or ()]


def _launch(
    record: Mapping[str, Any], sid: str, ctx: servers.LaunchContext | None = None
) -> tuple[str, list[str]]:
    """The generated launch (:func:`homelabnext.mcp.servers.launch`), anchored by ``ctx`` (the
    spec's ``npm_prefix`` and ``checkout_root``): never the record's."""
    try:
        got = servers.launch(record, ctx)
    except ValueError as exc:
        raise RenderError(
            [
                f"{sid}: {exc} (the render spec's npm_prefix/checkout_root, or --npm-prefix/"
                "--checkout-root)"
            ]
        ) from None
    if ctx is not None and ctx.checkout_root:
        # the absolute path the client runs: a file in the checkout, never through a symlink
        bad = servers.path_bin_problems(record, sid, Path(ctx.checkout_root))
        if bad:
            raise RenderError([f"{b} (under checkout_root)" for b in bad])
    return got


def _env(inst: Instance, *, fixed_only: bool = False) -> dict[str, str]:
    rec = inst.record
    env = {k: _fill(str(v), inst.vars()) for k, v in (rec.get("settings") or {}).items()}
    env.update({k: _placeholder(str(v)) for k, v in (rec.get("env") or {}).items()})
    if not fixed_only:
        env.update(inst.param_env)
    return dict(sorted(env.items()))


def _url(sid: str, record: Mapping[str, Any], registry: Any) -> str:
    t = record["transport"]
    if t["type"] == servers.REMOTE:  # a hosted server: its reviewed https URL
        if not str(t.get("url", "")).startswith("https://"):
            raise RenderError([f"{sid}: a remote server's URL is https (never plaintext)"])
        if not credentials.plain_url_path(urlsplit(str(t["url"])).path):
            raise RenderError([f"{sid}: a remote server's URL path may carry a credential (check)"])
        if credentials.secret_host_labels((urlsplit(str(t["url"])).hostname or "").lower()):
            raise RenderError([f"{sid}: a remote server's URL host may carry a credential (check)"])
        return str(t["url"])
    if registry is None:
        raise RenderError([f"{sid}: an HTTP server needs the registry for its URL"])
    svc = registry.services.get(str(t["endpoint"]).removeprefix("svc:"))
    if svc is None:
        raise RenderError([f"{sid}: endpoint {t['endpoint']} is not a registry service"])
    return f"{svc.scheme}://{registry.alias(svc.capability)}:{svc.port}{t.get('path', '/mcp')}"


def secret_refs(rec: Mapping[str, Any]) -> list[str]:
    """Every ``secret:`` reference a record delivers (env, headers, arguments)."""
    text = [str(v) for v in (rec.get("env") or {}).values()]
    text += [str(v) for v in (rec.get("headers") or {}).values()]
    text += [str(a) for a in (rec.get("transport") or {}).get("args") or ()]
    return sorted({m for t in text for m in _SECRET_REF.findall(t)})


def _headers(inst: Instance) -> dict[str, str]:
    return {k: _secret_text(str(v)) for k, v in sorted((inst.record.get("headers") or {}).items())}


def definition(
    inst: Instance, client: str, registry: Any = None, ctx: servers.LaunchContext | None = None
) -> dict[str, Any] | None:
    """One instance's entry in ``client``'s format (``None``: the client cannot take it)."""
    t = inst.record["transport"]
    stdio = t["type"] == "stdio"
    # the wire protocol: a lab server's transport type, a hosted one's protocol
    wire = t.get("protocol", "streamable-http") if t["type"] == servers.REMOTE else t["type"]
    if client == "claude-desktop" and not stdio:
        return None
    if client == "claude-desktop" and secret_refs(inst.record):
        raise RenderError(
            [
                f"{inst.name}: claude-desktop does not expand ${{VAR}} in "
                f"claude_desktop_config.json, and {inst.server} needs {secret_refs(inst.record)}: "
                "start it through a wrapper that reads them from the secret store, or use a "
                "client that expands them (claude-code)"
            ]
        )
    if client == "hermes" and wire == "sse":
        raise RenderError(
            [
                f"{inst.name}: {inst.server} speaks the legacy sse transport; a Hermes "
                "mcp_servers entry has no transport field, so it would be reached as "
                "streamable HTTP (serve it over streamable-http, or use another client)"
            ]
        )
    d: dict[str, Any] = {}
    if client in ("claude-code", "generic"):
        d["type" if client == "claude-code" else "transport"] = (
            "http" if wire == "streamable-http" and client == "claude-code" else wire
        )
    if stdio:
        command, launcher_args = _launch(inst.record, inst.server, ctx)
        d["command"] = command
        d["args"] = [*launcher_args, *_args(inst)]
        env = _env(inst)
        if env:
            d["env"] = env
    else:
        d["url"] = _url(inst.server, inst.record, registry)
        headers = _headers(inst)
        if headers:
            d["headers"] = headers
    if client in ("hermes", "generic") and inst.record.get("timeout"):
        d["timeout"] = int(inst.record["timeout"])
    return d


def home_servers(
    insts: Iterable[Instance],
    client: str,
    registry: Any = None,
    ctx: servers.LaunchContext | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """``{name: definition}`` for one home, and the names a client could not take.  The same
    name twice is fine when the definitions are equal (a shared server), refused otherwise."""
    out: dict[str, dict[str, Any]] = {}
    skipped: list[str] = []
    problems: list[str] = []
    for inst in insts:
        d = definition(inst, client, registry, ctx)
        if d is None:
            skipped.append(inst.name)
            continue
        if inst.name in out and out[inst.name] != d:
            problems.append(
                f"an instance name of {inst.server} renders two different servers (add {{profile}} "
                f"or {{lane}} to {inst.server}'s instance template)"
            )
        out[inst.name] = d
    if problems:
        raise RenderError(sorted(set(problems)))
    return dict(sorted(out.items())), sorted(set(skipped))


def generated_note(
    cat: servers.ServerCatalog, what: str, records: Mapping[str, Mapping[str, Any]] | None = None
) -> str:
    """The header of a rendered file, with the digest of the records it was built from (only
    those: editing a record a file does not hold never makes that file drift)."""
    from homelabnext.agent.digest import digest_of

    digest = cat.digest() if records is None else digest_of(dict(sorted(records.items())))
    return (
        f"generated by hnx mcp catalog render from the MCP catalog ({cat.root.name}/, "
        f"{digest[:19]}) for {what}; do not edit, render again"
    )


def home_mixing_problem(
    insts: Iterable[Instance],
    client: str,
    registry: Any = None,
    ctx: servers.LaunchContext | None = None,
) -> str | None:
    """Why one runtime home may not hold ``insts``, or None.  A client reads the whole of its home
    for every session that runs in it, so a home that combines profiles or lanes granted different
    servers hands each session the others' servers (a reader the broker, a shadow lane the real
    lane's writers): render one home per profile and lane (an output's ``profiles`` and ``lanes``)."""
    groups: dict[tuple[str, str], list[Instance]] = {}
    for inst in insts:
        groups.setdefault((inst.profile, inst.lane), []).append(inst)
    if len(groups) < 2:
        return None
    rendered = {k: home_servers(v, client, registry, ctx)[0] for k, v in groups.items()}
    first_key, first = next(iter(rendered.items()))
    for key, got in rendered.items():
        if got != first:
            names = sorted(set(got) ^ set(first)) or sorted(got)
            return (
                f"the home combines {first_key[0]}/{first_key[1]} and {key[0]}/{key[1]}, which are "
                f"granted different servers ({', '.join(names[:6])}): every session in it would get "
                "both sets; render one home per profile and lane (outputs[].profiles, "
                "outputs[].lanes)"
            )
    return None


def render_home(
    insts: list[Instance],
    client: str,
    cat: servers.ServerCatalog,
    registry: Any,
    what: str,
    ctx: servers.LaunchContext | None = None,
) -> tuple[str, list[str]]:
    """The text of one client file (and the instance names it could not hold)."""
    servers_, skipped = home_servers(insts, client, registry, ctx)
    held = {i.server: i.record for i in insts if i.name in servers_}
    note = generated_note(cat, what, held)
    if client == "hermes":
        text = f"# {note}\n" + yaml.safe_dump({"mcp_servers": servers_}, sort_keys=True, width=100)
    else:
        text = json.dumps({"_generated": note, "mcpServers": servers_}, indent=2, sort_keys=True)
        text += "\n"
    return text, skipped


# ------------------------------------------------------------------------- orchestrator
ORCH_CATALOG_HEAD = (
    "# MCP server catalog. GENERATED by hnx mcp catalog render --client orchestrator\n"
    "# from the homelab-next MCP catalog; edit the catalog, never this file. One entry per server "
    "KIND:\n"
    "# command/args/fixed env are the catalog's; a profile's grant may set only allowed_env keys,\n"
    "# each to one of its allowed_values (orchestrator/internal/grants also denies PATH, LD_*,\n"
    "# PYTHON*, HOME and friends).\n"
)
ORCH_GRANTS_HEAD = (
    "\n" + GRANTS_MARKER + " Generated by hnx mcp catalog render --client orchestrator\n"
    "# from the homelab-next MCP catalog and this profile's grants; edit those, never this "
    "block.\n"
)


#: the most tool names a kind lists (orchestrator/internal/grants MaxTools)
ORCH_MAX_TOOLS = 256
#: a tool's name (orchestrator/internal/grants ToolNamePattern, and the record's schema)
ORCH_TOOL_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")


def orch_values(insts: Iterable[Instance]) -> dict[str, dict[str, set[str]]]:
    """``{server: {ENV: values}}``: every value a rendered instance gives an env parameter."""
    out: dict[str, dict[str, set[str]]] = {}
    for inst in insts:
        for env, value in inst.param_env.items():
            out.setdefault(inst.server, {}).setdefault(env, set()).add(value)
    return out


def _network_blocker(rec: Mapping[str, Any]) -> str | None:
    """Why the controller cannot have this network server as a kind, wherever it runs."""
    t = rec.get("transport") or {}
    if "sse" in (t.get("type"), t.get("protocol")):
        return "the controller does not speak the legacy sse transport"
    needs = [f"header {_name(k)}" for k in sorted(rec.get("headers") or {})]
    needs += [f"env {_name(k)}" for k in sorted(rec.get("env") or {})]
    if needs:
        return f"it needs {', '.join(needs)}, which the controller cannot pass to a network server"
    if rec.get("parameters"):
        return "it has per-instance parameters, which a network kind cannot take"
    return None


def _undeclared(sid: str) -> str:
    return f"the render spec does not say where it runs (network: {{{sid}: {{addresses: [...]}}}})"


def _network_kind(
    sid: str, rec: Mapping[str, Any], site: Mapping[str, Any] | None, registry: Any
) -> tuple[dict[str, Any] | None, list[str]]:
    """A network server's kind (``url``, ``addresses``, ``timeout``) from its record and the
    spec's ``network`` entry ``site``, or None and why not."""
    transport = rec["transport"]["type"]
    why = _network_blocker(rec) or (_undeclared(sid) if site is None else None)
    if why is None and transport == servers.REMOTE and "url" in site:
        why = "a remote server's url is its record's: give its addresses alone"
    if why is None and transport != servers.REMOTE and "url" not in site and registry is None:
        why = "it has no url: give one under network:, or give the spec a registry:"
    if why:
        return None, [f"{sid}: {why}; {transport} is skipped"]
    entry: dict[str, Any] = {
        "url": site["url"] if "url" in site else _url(sid, rec, registry),
        "addresses": list(site["addresses"]),
    }
    if rec.get("timeout"):
        entry["timeout"] = int(rec["timeout"])
    return entry, []


def orch_kind(
    sid: str,
    rec: Mapping[str, Any],
    ctx: servers.LaunchContext | None = None,
    values: Mapping[str, Iterable[str]] | None = None,
    site: Mapping[str, Any] | None = None,
    registry: Any = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    """A record as an orchestrator catalog kind, or None and why not.  A server that is not
    stdio: :func:`_network_kind` (``site``: the spec's ``network`` entry for it).

    Every env parameter becomes an ``allowed_env`` key.  One that ``binds`` to the granting profile
    (its agent key, its lane, a prefix of its path scope under the ``root`` setting's tree) is
    bound in ``profile_scope``, so the controller checks each grant against its own profile and
    lane; a key that picks an identity or a scope and does not bind is refused (it would be
    pinned to every profile's values at once).  Any other is pinned in ``allowed_values``: an
    ``enum`` parameter to its values, else to the values the rendered instances and the spec's
    other profiles give it (``values``, :func:`orch_values`).  A non-enum parameter none of them
    sets has nothing to pin and is not grant-settable (a note says so).  Returns the kind and the
    problems, plus notes prefixed ``note:``."""
    t = rec.get("transport") or {}
    if t.get("type") != "stdio":
        return _network_kind(sid, rec, site, registry)
    problems: list[str] = []
    args = [str(a) for a in t.get("args") or ()]
    if any(servers.TEMPLATE.search(a) for a in args):
        problems.append(
            f"{sid}: an argument is per instance; orchestrator kinds take per-instance "
            "values only through allowed_env (make it a parameter with env)"
        )
    settings = rec.get("settings") or {}
    if any(servers.TEMPLATE.search(str(v)) for v in settings.values()):
        problems.append(f"{sid}: a setting is per instance; make it a parameter with env")
    command, launcher_args = _launch(rec, sid, ctx)
    entry: dict[str, Any] = {
        "command": command,
        "args": [*launcher_args, *(_secret_text(a) for a in args)],
    }
    if rec.get("timeout"):
        entry["timeout"] = int(rec["timeout"])
    env = {k: str(v) for k, v in settings.items()}
    env.update({k: _placeholder(str(v)) for k, v in (rec.get("env") or {}).items()})
    if env:
        entry["env"] = dict(sorted(env.items()))
    pinned: dict[str, list[str]] = {}
    scope: dict[str, Any] = {}
    allowed: list[str] = []
    unset: list[str] = []
    for name, p in (rec.get("parameters") or {}).items():
        key = p.get("env")
        if not key:
            continue
        binds = p.get("binds")
        if binds:
            # the profile's own value: bound in profile_scope, never pinned across profiles
            allowed.append(key)
            field_ = {"lane": "lane_value"}.get(binds, binds)
            scope.setdefault(field_, []).append(key)
            if binds in servers.ROOTED_BINDS:
                root = p.get("root")
                if scope.setdefault("root_key", root) != root:
                    problems.append(f"{sid}: parameters bind prefixes under two roots")
                scope["scope_roots"] = [str(settings.get(root, ""))]
            continue
        if servers.SCOPE_KEY.search(key):
            problems.append(
                f"{sid}: parameter {name}: {key} picks an identity or a scope and has no binds"
            )
            continue
        given = sorted({str(v) for v in (values or {}).get(key, ())})
        if p.get("enum"):
            pinned[key] = sorted(map(str, p["enum"]))
        elif given:
            pinned[key] = given
        else:
            unset.append(key)
    allowed += list(pinned)
    if allowed:
        entry["allowed_env"] = sorted(allowed)
    if pinned:
        entry["allowed_values"] = dict(sorted(pinned.items()))
    if scope:
        entry["profile_scope"] = {k: (sorted(v) if isinstance(v, list) and k != "scope_roots" else v)
                                  for k, v in sorted(scope.items())}  # fmt: skip
    notes = [
        f"note:{sid}: {env} has no enum, no binding and no rendered value, so no grant may "
        "set it (render a profile granted it)"
        for env in sorted(unset)
    ]
    return entry, problems + notes


def orch_catalog(
    cat: servers.ServerCatalog,
    granted_ids: Iterable[str] = (),
    ctx: servers.LaunchContext | None = None,
    values: Mapping[str, Mapping[str, Iterable[str]]] | None = None,
    tool_names: bool = False,
    network: Mapping[str, Mapping[str, Any]] | None = None,
    registry: Any = None,
) -> tuple[str, list[str]]:
    """The controller's catalog: every grantable stdio server, and every network server
    ``network`` declares, as a kind (:func:`orch_kind`;
    ``values``: :func:`orch_values` of the rendered instances).  A server that
    cannot be a kind is skipped with a note, or refused when a rendered profile is granted it.
    A server that acts other than through the broker (an acting tool, and not ``acts_via:
    broker``, ADR-0030) is a kind only when a rendered profile is granted it, which the broker
    rule allows only as a policy's ``direct_mcp`` exception: the orchestrator's controller then
    refuses any other profile's grant of it, a second barrier behind the profile checks.
    ``tool_names``: each kind lists its record's tool names, which a controller from before
    ADR-0047 step 8 refuses."""
    from homelabnext.agent.readers import table_broker_only

    granted_ids = set(granted_ids)
    acting = set(table_broker_only())
    kinds: dict[str, Any] = {}
    notes: list[str] = []
    problems: list[str] = []
    network = network or {}
    for sid in network:
        rec = cat.get(sid)
        if rec is None:
            problems.append(f"network: {_name(sid)} is not in the catalog")
        elif rec.get("status") not in servers.GRANTABLE:
            problems.append(f"network: {sid} is {rec.get('status')} (not grantable)")
        elif (rec.get("transport") or {}).get("type") == "stdio":
            problems.append(f"network: {sid} is a stdio server: it starts a command")
    if problems:
        raise RenderError(problems)
    for sid, rec in cat:
        if rec.get("status") not in servers.GRANTABLE:
            continue
        acts = any(set(t.get("classes") or ()) & acting for t in rec.get("tools") or ())
        if acts and rec.get("acts_via") != "broker" and sid not in granted_ids:
            notes.append(
                f"{sid}: acts other than through the broker and no rendered profile is granted "
                "it; no kind (agents act only through the broker)"
            )
            continue
        entry, said = orch_kind(sid, rec, ctx, (values or {}).get(sid), network.get(sid), registry)
        why = [w for w in said if not w.startswith("note:")]
        notes += [w.removeprefix("note:") for w in said if w.startswith("note:")]
        if entry is None and sid in network:
            problems += why  # a declared server is written or refused, never left out
            continue
        if entry is None or (why and sid not in granted_ids):
            notes += why
            continue
        problems += why
        if tool_names and rec.get("tools"):
            entry["tools"] = sorted({str(t["name"]) for t in rec["tools"]})
            problems += [
                f"{sid}: a tool's name must match {ORCH_TOOL_NAME.pattern}"
                for n in entry["tools"]
                if not ORCH_TOOL_NAME.fullmatch(n)
            ][:1]
            if len(entry["tools"]) > ORCH_MAX_TOOLS:
                problems.append(f"{sid}: more than {ORCH_MAX_TOOLS} tools")
        kinds[sid] = entry
    if problems:
        raise RenderError(problems)
    note = generated_note(cat, ORCHESTRATOR, {k: cat.servers[k] for k in kinds})
    head = ORCH_CATALOG_HEAD + f"# {note}\n"
    return head + yaml.safe_dump({"kinds": kinds}, sort_keys=True, width=100), notes


def orch_grants(insts: list[Instance], lanes: Iterable[str], network: Iterable[str] = ()) -> str:
    """One profile's ``grants:`` block (``real`` and ``shadow`` lists, by instance name).  A
    granted server the orchestrator cannot have (a network one that ``network`` does not declare
    or that no kind can hold, :func:`_network_blocker`) is refused, never dropped: the job would
    silently run without it."""
    out: dict[str, list[dict[str, Any]]] = {lane: [] for lane in ORCH_LANES}
    for lane in lanes:
        out.setdefault(lane, [])
    problems: list[str] = []
    for inst in sorted(insts, key=lambda i: (i.lane, i.name)):
        kind = (inst.record.get("transport") or {}).get("type")
        if kind != "stdio":
            why = _network_blocker(inst.record)
            if why is None and inst.server not in network:
                why = _undeclared(inst.server)
            if why:
                problems.append(
                    f"profile:{inst.profile}: granted {inst.server}, a {kind} server the "
                    f"orchestrator cannot have: {why}"
                )
                continue
        g: dict[str, Any] = {"name": inst.name, "kind": inst.server}
        if inst.param_env:
            g["env"] = dict(sorted(inst.param_env.items()))
        out[inst.lane].append(g)
    if problems:
        raise RenderError(sorted(set(problems)))
    return ORCH_GRANTS_HEAD + yaml.safe_dump({"grants": out}, sort_keys=False, width=100)


def _fold_values(
    cat: servers.ServerCatalog, others: Mapping[str, Any], values: dict[str, dict[str, set[str]]]
) -> list[str]:
    """Add the values other profiles' grants give a pinned (non-enum, unbound) parameter to
    ``values``, refusing one its parameter's pattern does not match."""
    problems: list[str] = []
    for who, lanes in others.items():
        for lane, gs in (lanes or {}).items() if isinstance(lanes, Mapping) else ():
            for g in gs or ():
                rec = cat.servers.get(g.get("kind")) if isinstance(g, Mapping) else None
                if rec is None:
                    continue  # orch_render_problems names it
                for p in (rec.get("parameters") or {}).values():
                    key = p.get("env")
                    if (
                        not key
                        or p.get("enum")
                        or p.get("binds")
                        or key not in (g.get("env") or {})
                    ):
                        continue
                    v = str(g["env"][key])
                    if p.get("pattern") and not re.fullmatch(p["pattern"], v):
                        problems.append(
                            f"{who}/{lane}: {_name(g.get('name'))}: {key}={_name(v)} does not match its parameter"
                        )
                    else:
                        values.setdefault(g["kind"], {}).setdefault(key, set()).add(v)
    return problems


def orch_render_problems(catalog: Any, grants_by_profile: Mapping[str, Any]) -> list[str]:
    """The render's own output read back: every grant names a kind of the catalog, sets only its
    ``allowed_env`` keys, a pinned key to one of its ``allowed_values``, one server name once per
    lane, and a profile grants both lanes or neither.  Not the controller's rules (its loader,
    orchestrator/internal/grants, is the judge and is stricter), only what the render itself
    must have got right, so a render checked by Python alone is not blind."""
    kinds = (catalog or {}).get("kinds") or {}
    out: list[str] = []
    for who, lanes in grants_by_profile.items():
        lanes = lanes if isinstance(lanes, Mapping) else {}
        if set(lanes) - set(ORCH_LANES):
            out.append(f"{who}: unknown lane(s) {sorted(set(lanes) - set(ORCH_LANES))}")
        if bool(lanes.get("real")) != bool(lanes.get("shadow")):
            out.append(f"{who}: grants one lane and not the other (the controller refuses it)")
        for lane, gs in lanes.items():
            seen: set[str] = set()
            for g in gs or ():
                name, k = str(g.get("name")), kinds.get(g.get("kind"))
                if name in seen:
                    out.append(f"{who}/{lane}: server {_name(name)} granted twice")
                seen.add(name)
                if k is None:
                    out.append(f"{who}/{lane}: {_name(name)}: unknown kind {_name(g.get('kind'))}")
                    continue
                bound = {
                    x
                    for v in (k.get("profile_scope") or {}).values()
                    if isinstance(v, list)
                    for x in v
                }
                for key, v in (g.get("env") or {}).items():
                    pins = (k.get("allowed_values") or {}).get(key)
                    if key not in (k.get("allowed_env") or ()):
                        out.append(
                            f"{who}/{lane}: {_name(name)} sets {_name(key)}, not an allowed_env key"
                        )
                    elif key not in bound and (pins is None or str(v) not in pins):
                        out.append(
                            f"{who}/{lane}: {_name(name)}: {key}={_name(v)} is not one of its allowed_values"
                        )
    return out


def load_strict(text: str, what: str) -> Any:
    """``text`` as YAML, refusing a duplicate key as the orchestrator's YAML library does (PyYAML
    keeps the last one silently); a :class:`RenderError` names ``what``."""
    try:
        return yaml.load(text, Loader=UniqueKeyLoader)  # a SafeLoader subclass
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        at = f" (line {mark.line + 1})" if mark is not None else ""
        why = getattr(exc, "problem", None) or exc
        raise RenderError([f"{what}: not YAML the orchestrator can read{at}: {why}"]) from None


def splice_grants(existing: str, block: str, what: str = "profile") -> str:
    """``existing`` (a profile file) with its generated grants block replaced by ``block``
    (appended when it has none).  Refused: a ``grants:`` key outside the generated block (the
    result would have two, which yaml.v3 rejects), and keys after the block's marker (the splice
    would delete them)."""
    at = existing.find(GRANTS_MARKER)
    if at > 0 and existing[at - 1] != "\n":
        at = existing.find("\n" + GRANTS_MARKER) + 1 or -1
    head = existing if at < 0 else existing[:at]
    tail = "" if at < 0 else existing[at:]
    head_doc = load_strict(head, what) if head.strip() else {}
    if isinstance(head_doc, Mapping) and "grants" in head_doc:
        raise RenderError(
            [
                f"{what}: has a grants: key outside the generated block (remove it; the block "
                f"is rendered after the line {GRANTS_MARKER!r})"
            ]
        )
    tail_doc = load_strict(tail, what) if tail.strip() else {}
    extra = sorted(set(tail_doc) - {"grants"}) if isinstance(tail_doc, Mapping) else []
    if extra:
        raise RenderError(
            [
                f"{what}: key(s) {extra} follow the generated grants block and would be "
                "deleted (move them above it)"
            ]
        )
    text = head.rstrip("\n") + "\n" + block if head.strip() else block.lstrip("\n")
    load_strict(text, what)
    return text


def budget_differences(controller: Any, compiled: Mapping[str, Any]) -> list[str]:
    """The budget keys on which a controller profile's ``budgets`` differ from its compiled
    profile's (ADR-0047 decision 6): a key only one of the two sets, or another value. A null
    is a key not set, ``true`` is not 1, and ``wrap_up_tools`` is a set of names."""
    if not isinstance(controller, Mapping):
        return ["budgets"]

    def norm(key: str, value: Any) -> Any:
        if key == "wrap_up_tools" and isinstance(value, list):
            return set(map(str, value))
        return (isinstance(value, bool), value)

    missing = None
    return sorted(
        str(k)
        for k in {*controller, *compiled}
        if norm(k, controller.get(k, missing)) != norm(k, compiled.get(k, missing))
    )


def check_budgets_written(text: str, prof: Mapping[str, Any], what: str) -> list[str]:
    """The problems when the ``budgets`` of a controller profile (``text``) differ from the
    compiled profile's. The render never writes them: the profile file is the site's. One
    without budgets has none to differ (:func:`budget_notes`)."""
    doc = load_strict(text, what)
    have = doc.get("budgets") if isinstance(doc, Mapping) else None
    if have is None or not prof.get("budgets"):
        return []
    keys = budget_differences(have, prof["budgets"])
    if not keys:
        return []
    return [
        f"{what}: budgets differ from {prof['id']}'s ({', '.join(map(_name, keys))}): copy them "
        "from the compiled profile, or change the profile and compile it again"
    ]


def budget_notes(controller: Mapping[str, Any], prof: Mapping[str, Any], what: str) -> list[str]:
    """What a person should know about a controller profile's budgets that is no problem."""
    if not prof.get("budgets"):
        return []
    if not controller.get("budgets"):
        return [f"{what}: no budgets, so the controller holds no run of it to {prof['id']}'s"]
    if prof.get("budget_mode") == "warn":
        return [f"{what}: the controller enforces budgets; {prof['id']}'s budget_mode is warn"]
    return []


# --------------------------------------------------------------------------------- the spec
@dataclass
class Output:
    path: Path
    text: str
    #: ``splice``: the text is a grants block spliced into the file at ``path``
    splice: bool = False

    def expected(self) -> str:
        if not self.splice:
            return self.text
        if not self.path.is_file():
            raise RenderError(
                [
                    f"{self.path}: no such profile file (the grants block is spliced into the "
                    "orchestrator's own profile; create it there first)"
                ]
            )
        return splice_grants(self.path.read_text(encoding="utf-8"), self.text, str(self.path))


@dataclass
class Rendered:
    outputs: list[Output] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: files the spec owns (``owns:`` globs) that no output renders: stale or hand-written
    unlisted: list[Path] = field(default_factory=list)


def load_policy(path: str | Path) -> Any:
    """A ceiling policy file (``hnx agent verify --policy``'s shape: ``ceilings:``)."""
    from homelabnext.agent.compiler import CeilingPolicy
    from homelabnext.agent.errors import AgentError

    try:
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return CeilingPolicy.from_mapping(doc or {}, source=str(path))
    except (OSError, yaml.YAMLError, AgentError) as exc:
        why = str(exc) if isinstance(exc, AgentError) else credentials.reason(exc)
        raise RenderError([f"{path}: not a ceiling policy: {why}"]) from None


def load_lock(path: str | Path) -> dict[str, str]:
    """Reviewed digests (``hnx agent verify --lock``'s shape: ``profiles: {id: digest}``)."""
    try:
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise RenderError([f"{path}: cannot read the lock: {credentials.reason(exc)}"]) from None
    lock = doc.get("profiles") if isinstance(doc, Mapping) else None
    if not isinstance(lock, Mapping):
        raise RenderError([f"{path}: expected a 'profiles' mapping of profile id -> digest"])
    return {str(k): str(v) for k, v in lock.items()}


def profile_refusals(
    doc: Mapping[str, Any],
    cat: servers.ServerCatalog,
    policy: Any = None,
    lock: Mapping[str, str] | None = None,
) -> list[str]:
    """Why a profile may not be rendered.  A compiled profile: everything ``hnx agent verify
    --policy [--lock]`` refuses (schema, the reader rule and catalog grants judged against *this*
    catalog, the policy's ceiling (the stored one may not be wider), budgets, a digest that is
    present and matches, and with ``lock`` the reviewed digest); it is refused without a
    ``policy``, since its stored ceiling and digest are whatever edited it.  A lean one
    (``platform/agent_profile``): its schema, the same grant rules, ``mcp`` within
    ``mcp_ceiling``, ``mcp`` and ``capabilities`` within the policy's ceiling, and the reader rule
    whenever the policy marks the id a reader (``reads_untrusted: false`` in the file does not turn
    it off); it is refused without a ``policy`` too (its own ``mcp_ceiling`` is whatever edited the file).  Both
    shapes obey the broker rule (an acting grant only through the broker; a direct server only
    with the policy's ``direct_mcp``, ADR-0030).  Rendering never trusts a profile the compiler
    would not have produced."""
    from homelabnext.agent.compiler import verify_profile
    from homelabnext.agent.errors import AgentError, CeilingViolation
    from homelabnext.agent.readers import ToolClasses, profile_problems

    try:
        classes = ToolClasses.from_catalog(cat)
    except AgentError as exc:
        return [str(exc)]
    if "grants" in doc:
        if not doc.get("digest"):
            return ["a compiled profile carries its digest (hnx agent compile)"]
        safe = credentials.safe_schema_errors("agent", "profile", json.loads(json.dumps(doc)))
        if safe:  # verify_profile's own schema messages quote the values
            return safe
        if policy is None:
            return [
                "a compiled profile is rendered against the ceiling policy (spec policy:, "
                "--policy): its stored ceiling and digest are whatever last edited the file"
            ]
        return verify_profile(doc, policy=policy, lock=lock, classes=classes)
    problems = credentials.safe_schema_errors(
        "platform", "agent_profile", json.loads(json.dumps(doc))
    )
    if problems:
        return [f"not a compiled or lean agent profile: {p}" for p in problems]
    # with the policy: its reader pin, attestations and the broker rule's direct_mcp too
    problems = profile_problems(doc, classes, policy)
    over = sorted(set(doc.get("mcp") or ()) - set(doc.get("mcp_ceiling") or ()))
    if over:
        problems.append(f"mcp outside mcp_ceiling: {over}")
    if policy is None:
        return [
            *problems,
            "a lean profile is rendered against the ceiling policy too (spec policy:, --policy): "
            "its own mcp_ceiling is whatever last edited the file",
        ]
    try:
        ceiling = policy.ceiling(str(doc.get("id")))
    except CeilingViolation as exc:
        return problems + list(exc.problems)
    for key in ("mcp", "capabilities"):
        wide = sorted(set(doc.get(key) or ()) - set(ceiling.get(key) or ()))
        if wide:
            problems.append(f"{key} outside the policy's ceiling ({policy.source}): {wide}")
    return problems


def _load_profile(
    path: Path,
    cat: servers.ServerCatalog,
    policy: Any = None,
    lock: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
        doc = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise RenderError([f"{path}: cannot read the profile: {credentials.reason(exc)}"]) from None
    if not isinstance(doc, Mapping) or not str(doc.get("id", "")).startswith("profile:"):
        raise RenderError([f"{path}: not an agent profile (no profile: id)"])
    refused = profile_refusals(doc, cat, policy, lock)
    if refused:
        raise RenderError([f"{path}: refused: {p}" for p in refused])
    return dict(doc)


def render_profile(
    cat: servers.ServerCatalog,
    profile_path: str | Path,
    client: str,
    *,
    registry: Any = None,
    params: Mapping[str, Mapping[str, Any]] | None = None,
    lanes: Iterable[str] = ("real",),
    profile_file: str | None = None,
    policy: Any = None,
    lock: Mapping[str, str] | None = None,
    npm_prefix: str | None = None,
    checkout_root: str | None = None,
    review_policy: bool = True,
) -> tuple[str, list[str]]:
    """One profile's client file (``--profile``); ``policy``/``lock``: :func:`profile_refusals`;
    ``npm_prefix``/``checkout_root``: :class:`homelabnext.mcp.servers.LaunchContext`;
    ``review_policy``: :func:`refuse_unsound_records`."""
    ctx = launch_context(npm_prefix, checkout_root)
    p = Path(profile_path)
    prof = _load_profile(p, cat, policy, lock)
    lanes = list(lanes)
    refuse_unsound_records(
        cat, _rendered_ids(cat, client, [prof]), registry=registry, review_policy=review_policy
    )
    insts = instances(
        cat, prof, lanes=lanes, params=params, profile_file=profile_file or str(p.resolve())
    )
    notes = deprecation_notes(cat, prof) + anchor_host_problems(ctx)[1]
    if client_name(client) == ORCHESTRATOR:
        block = orch_grants(insts, lanes)
        # the catalog's own refusals (a granted server that cannot be a kind); what the
        # controller accepts is its loader's to judge
        text, _ = orch_catalog(cat, {i.server for i in insts}, ctx, orch_values(insts))
        bad = orch_render_problems(
            load_strict(text, "catalog"), {prof["id"]: load_strict(block, "grants")["grants"]}
        )
        if bad:
            raise RenderError(bad)
        return block, notes
    text, skipped = render_home(insts, client, cat, registry, prof["id"], ctx)
    return text, notes + [f"{client} cannot hold {n} (not a stdio server)" for n in skipped]


def _network_problems(network: Any) -> list[str]:
    """What the render cannot write from ``network``.  Whether an address or a url is one the
    controller takes is its loader's to judge."""
    if not isinstance(network, Mapping):
        return ["network must map a server id to its url and addresses"]
    out = []
    for sid, site in network.items():
        what = f"network {_name(sid)}"
        if not isinstance(site, Mapping) or set(site) - {"url", "addresses"}:
            out.append(f"{what}: takes url and addresses, and no other key")
            continue
        addresses = site.get("addresses")
        if not isinstance(addresses, list) or not addresses:
            out.append(f"{what}: addresses must list at least one address (none is resolved)")
            addresses = []
        for value in [*addresses, *([site["url"]] if "url" in site else [])]:
            if bad := unsafe_value(value):
                out.append(f"{what}: a value {bad}")
    return out


def _spec_problems(spec: Any) -> list[str]:
    if not isinstance(spec, Mapping):
        return ["the spec must be a mapping"]
    out = []
    extra = set(spec) - {
        "client", "catalog", "registry", "lanes", "profiles", "outputs", "owns", "check_profiles",
        "policy", "lock", "npm_prefix", "checkout_root", "tool_names", "network",
    }  # fmt: skip
    if extra:
        out.append(f"unknown key(s) {sorted(extra)}")
    if "tool_names" in spec and (
        client_name(spec.get("client")) != ORCHESTRATOR or type(spec["tool_names"]) is not bool
    ):
        out.append("tool_names is true or false, for the orchestrator's catalog only")
    if "network" in spec:
        if client_name(spec.get("client")) != ORCHESTRATOR:
            out.append("network is for the orchestrator's catalog only")
        out += _network_problems(spec["network"])
    if client_name(spec.get("client")) not in CLIENTS:
        out.append(
            f"client must be one of {list(CLIENTS)} (or an old name: {sorted(CLIENT_ALIASES)})"
        )
    if not isinstance(spec.get("profiles"), list) or not spec.get("profiles"):
        out.append("profiles must list at least one profile")
    outputs = spec.get("outputs")
    if not isinstance(outputs, list) or not outputs:
        out.append("outputs must list at least one file")
        return out
    for i, o in enumerate(outputs):
        if not isinstance(o, Mapping) or not o.get("path"):
            out.append(f"outputs[{i}] needs a path")
            continue
        extra = set(o) - {"path", "home", "params", "profiles", "lanes"}
        if extra:
            out.append(f"outputs[{i}]: unknown key(s) {sorted(extra)}")
        if client_name(spec.get("client")) == ORCHESTRATOR and (
            {"home", "params", "profiles", "lanes"} & set(o)
        ):
            out.append(f"outputs[{i}]: the orchestrator's catalog has no home, params or subset")
        for key in ("profiles", "lanes"):
            if o.get(key) is not None and not (
                isinstance(o[key], list) and o[key] and all(isinstance(x, str) for x in o[key])
            ):
                out.append(f"outputs[{i}]: {key} must list at least one name")
        if o.get("home") is not None and not (
            isinstance(o["home"], str) and NAME.fullmatch(o["home"])
        ):
            out.append(f"outputs[{i}]: home must be a plain name ({NAME.pattern})")
        if o.get("params") is not None and not isinstance(o["params"], Mapping):
            out.append(f"outputs[{i}]: params must map SERVER (or SERVER@LANE) to values")
    lanes = spec.get("lanes")
    if lanes is not None and (
        not isinstance(lanes, list)
        or not lanes
        or not all(isinstance(x, str) and NAME.fullmatch(x) for x in lanes)
    ):
        out.append(f"lanes must list plain names ({NAME.pattern})")
    return out


def _inside(root: Path, rel: Any, what: str) -> Path:
    """``root / rel`` for a path the render writes (or splices): relative, not a symlink, and
    still under ``root`` once resolved."""
    raw = Path(str(rel))
    why = _paths.escape(root, raw, links=_paths.NOT_LAST)
    if why == _paths.ABSOLUTE:
        raise RenderError([f"{what}: an absolute path (write it relative to {root})"])
    if why == _paths.LINK:
        raise RenderError([f"{what}: a symlink (the render never writes through one)"])
    if why:
        raise RenderError([f"{what}: outside {root}"])
    return root / raw


def render_spec(
    spec_path: str | Path, root: str | Path | None = None, *, review_policy: bool = True
) -> Rendered:
    """Every output a render spec names (see the module docstring).  Output and ``grants_file``
    paths are relative to ``root`` (default: the spec's directory) and must stay under it.  A
    spec is trusted input (it names the catalog, the policy, the lock and where files are
    written), so it is reviewed like the code that runs it; ``review_policy``:
    :func:`refuse_unsound_records`."""
    from homelabnext.registry.model import RegistryError, load

    sp = Path(spec_path)
    try:
        spec = yaml.safe_load(sp.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RenderError([f"{sp}: cannot read: {credentials.reason(exc)}"]) from None
    problems = _spec_problems(spec)
    if problems:
        raise RenderError([f"{sp}: {p}" for p in problems])
    try:
        ctx = launch_context(spec.get("npm_prefix"), spec.get("checkout_root"))
    except RenderError as exc:
        raise RenderError([f"{sp}: {p}" for p in exc.problems]) from None
    base = sp.parent
    out_root = Path(root) if root is not None else base
    res = Rendered()
    res.notes += anchor_host_problems(ctx)[1]
    cat = servers.load((base / str(spec.get("catalog", ".."))).resolve())
    registry = None
    if spec.get("registry"):
        try:
            registry = load(base / str(spec["registry"]))
        except RegistryError as exc:
            raise RenderError([str(exc)]) from None
    policy = load_policy(base / str(spec["policy"])) if spec.get("policy") else None
    lock = load_lock(base / str(spec["lock"])) if spec.get("lock") else None
    client = client_name(spec["client"])
    lanes = [str(x) for x in spec.get("lanes") or ["real"]]
    network = spec.get("network") or {}
    every: list[Instance] = []
    blocks: dict[str, tuple[Path, str]] = {}
    budgeted: dict[str, Mapping[str, Any]] = {}  # profile id -> its compiled profile
    loaded: list[tuple[Mapping[str, Any], dict[str, Any], Path]] = []
    for entry in spec["profiles"]:
        pf = base / str(entry["file"])
        loaded.append((entry, _load_profile(pf, cat, policy, lock), pf))
    refuse_unsound_records(
        cat,
        _rendered_ids(cat, client, [prof for _, prof, _ in loaded]),
        registry=registry,
        review_policy=review_policy,
    )
    for entry, prof, pf in loaded:
        res.notes += deprecation_notes(cat, prof)
        if client != ORCHESTRATOR:
            continue
        insts = instances(
            cat,
            prof,
            lanes=lanes,
            params=entry.get("params") or {},
            profile_file=str(entry.get("profile_file") or pf.resolve()),
        )
        every += insts
        if client == ORCHESTRATOR:
            if not entry.get("grants_file"):
                raise RenderError([f"{sp}: {prof['id']}: the orchestrator needs grants_file"])
            gf = _inside(out_root, entry["grants_file"], "grants_file")
            blocks[prof["id"]] = (gf, orch_grants(insts, lanes, network))
            budgeted[prof["id"]] = prof
    if client == ORCHESTRATOR:
        # every profile the orchestrator loads must accept the catalog that replaces its own, not
        # only the profiles this spec renders: their grants' values for a pinned parameter join
        # its pins (each held to the parameter's type), and the render's own check reads them
        spliced = {str(path) for path, _ in blocks.values()}
        others: dict[str, Any] = {}
        for f in _owned(out_root, spec.get("check_profiles")):
            if str(f) not in spliced and f.is_file():
                doc = load_strict(f.read_text(encoding="utf-8"), str(f))
                if isinstance(doc, Mapping) and "grants" in doc:
                    others[str(f)] = doc.get("grants")
        values = orch_values(every)
        problems = _fold_values(cat, others, values)
        if problems:
            raise RenderError(problems)
        text, notes = orch_catalog(
            cat,
            {i.server for i in every},
            ctx,
            values,
            spec.get("tool_names") is True,
            network,
            registry,
        )
        res.notes += notes
        for out in spec["outputs"]:
            res.outputs.append(Output(_inside(out_root, out["path"], "output"), text))
        mine: dict[str, Any] = {}
        unequal: list[str] = []
        for pid, (path, block) in blocks.items():
            o = Output(path, block, splice=True)
            whole = o.expected()  # strict YAML, as the orchestrator reads the whole file
            unequal += check_budgets_written(whole, budgeted[pid], str(path))
            res.notes += budget_notes(load_strict(whole, str(path)), budgeted[pid], str(path))
            mine[str(path)] = load_strict(block, str(path)).get("grants")
            res.outputs.append(o)
        problems = orch_render_problems(load_strict(text, "catalog"), {**mine, **others})
        problems += unequal
        if problems:
            raise RenderError(problems)
    else:
        every_granted = {sid for _, prof, _ in loaded for sid in granted(prof)}
        for i, out in enumerate(spec["outputs"]):
            for key in out.get("params") or {}:
                sid, at, lane = str(key).partition("@")
                if sid not in every_granted:
                    why = f"no profile of the spec is granted {sid}"
                elif at and lane not in lanes:
                    why = f"not a rendered lane ({lanes})"
                else:
                    continue
                raise RenderError([f"{sp}: outputs[{i}].params {_name(key)}: {why}"])
        for i, out in enumerate(spec["outputs"]):
            what = f"home {out['home']}" if out.get("home") else f"{sp.name}"
            files = [str(e["file"]) for e, _, _ in loaded]
            want_files = [str(x) for x in out.get("profiles") or files]
            want_lanes = [str(x) for x in out.get("lanes") or lanes]
            bad = [f"profile {x}" for x in want_files if x not in files]
            bad += [f"lane {x}" for x in want_lanes if x not in lanes]
            if bad:
                raise RenderError([f"{sp}: outputs[{i}]: not in the spec: {', '.join(bad)}"])
            home_insts: list[Instance] = []
            for entry, prof, pf in loaded:
                if str(entry["file"]) not in want_files:
                    continue
                home_insts += [
                    inst
                    for inst in instances(
                        cat,
                        prof,
                        lanes=lanes,
                        params=_home_params(entry.get("params") or {}, out.get("params"), prof),
                        profile_file=str(entry.get("profile_file") or pf.resolve()),
                        home=str(out.get("home") or ""),
                    )
                    if inst.lane in want_lanes
                ]
            if problem := home_mixing_problem(home_insts, client, registry, ctx):
                raise RenderError([f"{sp}: outputs[{i}] ({what}): {problem}"])
            text, skipped = render_home(home_insts, client, cat, registry, what, ctx)
            res.notes += [f"{what}: {client} cannot hold {n}" for n in skipped]
            res.outputs.append(Output(_inside(out_root, out["path"], "output"), text))
    mine = {o.path.resolve() for o in res.outputs}
    res.unlisted = [f for f in _owned(out_root, spec.get("owns")) if f.resolve() not in mine]
    res.notes += [f"{f}: owned by the spec but not rendered (stale?)" for f in res.unlisted]
    return res


def launch_context(npm_prefix: Any = None, checkout_root: Any = None) -> servers.LaunchContext:
    """The anchors a render gives every launch; a value given must be an absolute path (a
    missing one is refused only by a launch that needs it), and where it already exists on the
    host the render runs on, a safe one (:func:`anchor_host_problems`)."""
    problems = [
        bad
        for value, what in ((npm_prefix, "npm_prefix"), (checkout_root, "checkout_root"))
        if value is not None and (bad := servers.anchor_problem(value, what))
    ]
    if problems:
        raise RenderError(problems)
    ctx = servers.LaunchContext(npm_prefix, checkout_root)
    problems, _ = anchor_host_problems(ctx)
    if problems:
        raise RenderError(problems)
    return ctx


def anchor_host_problems(ctx: servers.LaunchContext) -> tuple[list[str], list[str]]:
    """``(problems, notes)`` for the anchors as this host has them.  ``npm_prefix`` is never the
    filesystem root and, where it exists, is an empty directory and not a symlink: npx reads its
    project config (``.npmrc``) and ``node_modules`` from there, so a file in it would replace
    the pinned package or its registry.  Where it does not exist, a note says it must be created
    empty.  ``checkout_root`` is not a symlink (the client would run whatever it points at).
    Messages name the anchor, never its path."""
    problems: list[str] = []
    notes: list[str] = []
    if ctx.npm_prefix:
        prefix = Path(ctx.npm_prefix)
        if not str(PurePosixPath(ctx.npm_prefix)).strip("/"):
            problems.append("npm_prefix is the filesystem root (give it an empty directory)")
        elif prefix.is_symlink():
            problems.append("npm_prefix is a symlink (npx would read what it points at)")
        elif prefix.exists():
            if not prefix.is_dir():
                problems.append("npm_prefix is not a directory")
            elif any(prefix.iterdir()):
                problems.append(
                    "npm_prefix is not empty (npx reads an .npmrc or node_modules there, which "
                    "would replace the pinned package or its registry)"
                )
        else:
            notes.append(
                "npm_prefix does not exist on this host: create it as an empty directory on the "
                "client's host before the client starts"
            )
    if ctx.checkout_root and Path(ctx.checkout_root).is_symlink():
        problems.append("checkout_root is a symlink (the client would run what it points at)")
    return problems, notes


def _rendered_ids(
    cat: servers.ServerCatalog, client: str, profiles: Iterable[Mapping[str, Any]]
) -> set[str]:
    """The records a render writes: the profiles' grants, and for the orchestrator every
    grantable record (its catalog holds a kind per grantable server it can write)."""
    out = {sid for prof in profiles for sid in granted(prof)}
    if client_name(client) == ORCHESTRATOR:
        out |= {sid for sid, rec in cat if rec.get("status") in servers.GRANTABLE}
    return out


def _home_params(
    given: Mapping[str, Mapping[str, Any]], home: Any, profile: Mapping[str, Any]
) -> dict[str, dict[str, Any]]:
    """A profile's parameter values for one home: the profile entry's, overridden by the
    output's ``params`` for every server the profile is granted (``SERVER`` or ``SERVER@LANE``)."""
    out = {k: dict(v or {}) for k, v in given.items()}
    names = set(granted(profile))
    for key, values in (home or {}).items():
        if str(key).split("@", 1)[0] in names:
            out[str(key)] = {**out.get(str(key), {}), **dict(values or {})}
    return out


def _owned(root: Path, globs: Any) -> list[Path]:
    """Files under ``root`` matching a spec's globs (``owns``, ``check_profiles``)."""
    if isinstance(globs, str):
        globs = [globs]
    out: set[Path] = set()
    for g in globs or ():
        if Path(str(g)).is_absolute() or ".." in Path(str(g)).parts:
            raise RenderError([f"a glob: write it relative to {root}, inside it"])
        out |= {f for f in root.glob(str(g)) if f.is_file()}
    return sorted(out)


def write(rendered: Rendered) -> list[Path]:
    """Write every output: refuse a symlink, write a temporary file beside it and rename it over
    the old one, so a reader never sees half a file and a link never redirects the write."""
    texts = [(o.path, o.expected()) for o in rendered.outputs]  # every splice first, then write
    for path, _ in texts:
        if path.is_symlink():
            raise RenderError([f"{path}: a symlink (the render never writes through one)"])
    paths = []
    for path, text in texts:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.hnx-render")
        tmp.unlink(missing_ok=True)
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
        paths.append(path)
    return paths


def _same(text: str) -> str:
    """Text compared for drift: line endings and trailing newlines are an editor's, not drift."""
    return text.replace("\r\n", "\n").rstrip("\n")


def _tool_lists(text: str) -> dict[str, Any]:
    """``{kind: its tools}`` of an orchestrator catalog's text; {} for any other file."""
    try:
        kinds = safe_load(text)["kinds"]
        return {str(name): kind.get("tools") for name, kind in kinds.items()}
    except (yaml.YAMLError, ValueError, TypeError, KeyError, AttributeError):
        return {}


def drift(rendered: Rendered) -> list[str]:
    """The outputs whose file differs from the render (missing, hand-edited, stale), and every
    file the spec owns that no output renders."""
    out = []
    for o in rendered.outputs:
        if not o.path.is_file():
            out.append(f"{o.path}: missing")
        elif _same(o.path.read_text(encoding="utf-8")) != _same(o.expected()):
            out.append(f"{o.path}: differs from the render (hand-edited or stale)")
            if not o.splice:
                have, want = _tool_lists(o.path.read_text(encoding="utf-8")), _tool_lists(o.text)
                out += [
                    f"{o.path}: server {_name(k)}: its tools list differs from its record"
                    for k in sorted(have.keys() | want.keys())
                    if have.get(k) != want.get(k)
                ]
    out += [f"{f}: owned by the spec (owns:) but not rendered by it" for f in rendered.unlisted]
    return out
