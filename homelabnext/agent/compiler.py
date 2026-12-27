# SPDX-License-Identifier: Apache-2.0
"""Profile compiler: spec + parts library -> compiled, digested profile.

A *spec* says what an agent should be: a persona, skills, capabilities, a model role, the MCP
servers it wants, a tier and budgets.  The compiler harvests each named part from a
:class:`PartsLibrary` (keyed by logical id, resolved through :mod:`homelabnext.ids`), refuses
anything the permission **ceiling** does not allow, and emits a profile that validates against
``schemas/agent/profile.schema.json``.

Where the ceiling comes from matters.  A ceiling written in the spec it bounds is only a
statement of intent: whoever edits the spec can raise it.  The ceiling that limits a profile is
therefore read from a :class:`CeilingPolicy`, a separate file keyed by profile id that a
different owner reviews (``compile_profile(..., policy=)``, ``hnx agent compile --policy``).  A
spec may still carry a ``ceiling``; with a policy it may only narrow the policy's.  Without a
policy the spec's own ceiling is used and the result is self-consistent, nothing more.

:func:`verify_profile` checks a compiled profile against the policy (not against the ceiling
copied into the profile) and, given a lock (``{profile id: digest}``, reviewed and committed
next to the policy), that the profile is the one that was reviewed.

Rules, all enforced here and tested:

* a missing logical id is an error naming every missing id (never a silent skip);
* grants are a subset of the ceiling: MCP servers, capabilities, tier rank, and each budget;
* the output is deterministic: lists are sorted and de-duplicated, and the digest is the
  sha256 of the canonical JSON of the profile without its own ``digest`` field;
* every harvested part is recorded in ``provenance`` with the digest of its content;
* readers cannot act: a profile that reads untrusted content (``reads_untrusted``, true unless the
  spec says ``false``, and forced true by a policy entry that says so) may hold no grant whose
  capability class is shell/exec, file-write, egress or credential, nor an unclassified one
  (:mod:`homelabnext.agent.readers`).  The compiler refuses it whatever the ceiling allows, and
  :func:`verify_profile` refuses a compiled profile edited into that state;
* ``include:`` rules (:mod:`homelabnext.agent.include`) say which related knowledge goes into the
  pack; they may seed only from grants the profile holds (:class:`IncludeViolation`) and never
  add one.  A spec without ``include`` compiles to a profile without it;
* actors act only through the broker (:func:`homelabnext.agent.readers.broker_problems`, every
  profile, ADR-0030): an acting MCP server must be ``acts_via: broker`` in its catalog record (or
  a reviewed ``acts_via: direct`` one the policy's ``direct_mcp`` names for the profile), no
  acting capability but ``cap:broker``, and an acting tier only with ``cap:broker``
  (:class:`BrokerViolation`).
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from homelabnext import _wrap_up, tlp
from homelabnext.grants import TIER_RANK
from homelabnext.ids import IdError, Resolver, UnresolvedId, parse
from homelabnext.modules.rules import CLOUD_CEILING, role_ceiling
from homelabnext.registry.model_tlp import data_tier_of, send_ceiling, tier_disagreement

from .digest import digest_of, sha256_text
from .errors import (
    AgentError,
    BrokerViolation,
    BudgetError,
    CatalogViolation,
    CeilingViolation,
    MissingPartError,
    ReaderViolation,
    SpecError,
    UnverifiedProfile,
)
from .include import normalise_include
from .readers import (
    DATA_TIERS,
    ToolClasses,
    broker_problems,
    default_classes,
    grant_problems,
    profile_problems,
    reader_problems,
    server_label,
    tlp_ceiling_problems,
)
from .schemas import schema_errors

BUDGET_KEYS = ("max_input_tokens", "max_output_tokens", "max_runtime_s", "max_tool_calls")
#: the budgets a profile may leave out (ADR-0047 decision 6): compiled only when stated, so a
#: profile without them keeps its bytes and digest
RUN_BUDGET_KEYS = ("max_cost_usd", "wrap_up_tools", "wrap_up_calls")
#: an MCP catalog id (``schemas/platform/mcp_server.schema.json`` ``slug``)
_SLUG = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
#: the platform scope the compiler adds to a profile that opts in to memory consolidation
#: (ADR-0050 decision 2); no spec may declare it
CONSOLIDATION_SCOPE = "memory-consolidation"
#: ``memory_consolidation`` defaults (ADR-0050 decision 2); ``model_role`` and ``budgets`` have none
CONSOLIDATION_DEFAULTS = {
    "every": "24h",
    "hypothesis_ttl": "14d",
    "max_runs": 20,
    "max_retires": 20,
    "max_pending": 10,
    "auto_promote": False,
}
#: ``memory_index`` defaults (ADR-0050 decision 6)
INDEX_DEFAULTS = {"max_bytes": 25_000, "max_entries": 200, "tail": "off"}
#: the most a ceiling policy may allow a profile's memory index; an entry may only lower them
INDEX_CAPS = {"max_bytes": 65_536, "max_entries": 512}


@dataclass(frozen=True)
class Part:
    """One harvested part: its logical id, adapter locator and content digest."""

    id: str
    locator: str
    content: str
    digest: str


class PartsLibrary:
    """Parts keyed by logical id.

    ``resolver`` maps a logical id to an adapter locator (a relative path, a URI, anything the
    ``reader`` understands); ``reader(locator) -> str`` returns the content.  Tests and examples
    use :class:`homelabnext.ids.MappingResolver` with an in-memory ``reader``.
    """

    def __init__(
        self, resolver: Resolver, reader: Callable[[str], str], source: str = "parts-library"
    ) -> None:
        self.resolver = resolver
        self.reader = reader
        self.source = source

    def get(self, logical_id: str) -> Part:
        locator = self.resolver.resolve(logical_id)  # raises UnresolvedId
        content = self.reader(locator)
        return Part(logical_id, locator, content, sha256_text(content))

    def has(self, logical_id: str) -> bool:
        try:
            self.resolver.resolve(logical_id)
        except UnresolvedId:
            return False
        return True


def check_ceiling(grants: Mapping[str, Any], ceiling: Mapping[str, Any]) -> list[str]:
    """Every way ``grants`` exceeds ``ceiling`` (empty list = within the ceiling).

    ``grants`` has ``mcp``, ``capabilities``, ``tier``; ``ceiling`` the same plus optional
    ``budgets`` (checked by :func:`check_budgets`, not here).
    """
    problems: list[str] = []
    for key in ("mcp", "capabilities"):
        extra = sorted(set(grants.get(key, ())) - set(ceiling.get(key, ())))
        if extra:
            problems.append(f"{key} outside ceiling: {extra}")
    g, c = grants.get("tier"), ceiling.get("tier")
    if g not in TIER_RANK or c not in TIER_RANK:
        problems.append(f"tier must be one of {sorted(TIER_RANK)} (got grant {g!r}, ceiling {c!r})")
    elif TIER_RANK[g] > TIER_RANK[c]:
        problems.append(f"tier {g!r} is above the ceiling tier {c!r}")
    return problems


class CeilingPolicy:
    """Ceilings keyed by profile id, owned and reviewed separately from the profile specs.

    File shape (YAML or JSON)::

        ceilings:
          profile:reader: {mcp: [lake], capabilities: [cap:lake-query], tier: read,
                           budgets: {max_runtime_s: 900, ...}, reads_untrusted: true}

    ``reads_untrusted: true`` on an entry makes that profile a reader whatever its spec says
    (the policy owner, not the spec author, decides); ``false`` or absent leaves it to the spec.

    ``data_tier`` and ``model_role`` on an entry are what the policy owner attests for the
    profile: a profile (spec, compiled or lean) must say the same, and a profile may be granted
    a ``local-only`` MCP server only when its entry attests ``data_tier: local-only``, so a spec
    cannot declare itself local-only to receive local-only data (:meth:`attestation_problems`).
    A local-only profile is granted no MCP server that reaches the internet (a hosted server, or
    ``egress: internet``: its context would leave the lab) unless its entry names that server in
    ``internet_mcp``, an exception per profile and server that the policy owner makes.

    ``tlp_ceiling`` on an entry is the profile's TLP ceiling, attested like ``data_tier`` (ADR-0033
    decision 12): a canonical label that agrees with the entry's ``data_tier`` (``local-only`` is
    above ``clear``, ``cloud-allowed`` is ``clear``) and, without one, attests the tier it derives.
    A profile that states a ``tlp_ceiling`` must state this one, and is granted no MCP server whose
    ``tlp`` is above it.  An entry without one is read as before (:meth:`tlp_notes` says so).

    ``memory_index`` on an entry (``{max_bytes, max_entries}``, either or both) lowers the caps a
    profile's ``memory_index`` may state (ADR-0050 decision 6); without one they are
    :data:`INDEX_CAPS`.

    ``direct_mcp`` on an entry names the ``acts_via: direct`` MCP servers (an acting server that
    does not go through the broker, ADR-0030) the profile may hold: an exception per profile and
    server that the policy owner makes, on top of the record's ``direct_reason`` and human
    approve review (:func:`homelabnext.agent.readers.broker_problems`).  Without an entry the
    profile holds none.
    """

    def __init__(self, ceilings: Mapping[str, Mapping[str, Any]], source: str = "policy") -> None:
        if not isinstance(ceilings, Mapping) or not ceilings:
            raise SpecError(f"{source}: expected a non-empty 'ceilings' mapping of profile id")
        self.source = source
        self._readers = set()
        self._attested: dict[str, dict[str, str]] = {}
        self._tlp: dict[str, tlp.Label] = {}
        self._internet: dict[str, frozenset[str]] = {}
        self._direct: dict[str, frozenset[str]] = {}
        self._index_caps: dict[str, dict[str, int]] = {}
        for pid, c in ceilings.items():
            flag = c.get("reads_untrusted") if isinstance(c, Mapping) else None
            if flag is not None and not isinstance(flag, bool):
                raise SpecError(f"{source}: {pid}: reads_untrusted must be true or false")
            if flag:
                self._readers.add(_ids({"id": [pid]}, "id", "profile")[0])
            if not isinstance(c, Mapping):
                continue
            att: dict[str, str] = {}
            if c.get("data_tier") is not None:
                if c["data_tier"] not in DATA_TIERS:
                    raise SpecError(f"{source}: {pid}: data_tier must be one of {list(DATA_TIERS)}")
                att["data_tier"] = c["data_tier"]
            if c.get("tlp_ceiling") is not None:
                label = _policy_ceiling(c, f"{source}: {pid}")
                self._tlp[_ids({"id": [pid]}, "id", "profile")[0]] = label
                att.setdefault("data_tier", data_tier_of(label))
            if c.get("model_role") is not None:
                att["model_role"] = _ids({"model_role": [c["model_role"]]}, "model_role", "mdl")[0]
            if att:
                self._attested[_ids({"id": [pid]}, "id", "profile")[0]] = att
            if c.get("internet_mcp") is not None:
                names = c["internet_mcp"]
                if not isinstance(names, list) or not all(
                    isinstance(n, str) and _SLUG.fullmatch(n) for n in names
                ):
                    raise SpecError(f"{source}: {pid}: internet_mcp is a list of MCP server ids")
                self._internet[_ids({"id": [pid]}, "id", "profile")[0]] = frozenset(names)
            if c.get("memory_index") is not None:
                caps = c["memory_index"]
                if not isinstance(caps, Mapping) or not all(
                    k in INDEX_CAPS and type(v) is int and 1 <= v <= INDEX_CAPS[k]
                    for k, v in caps.items()
                ):
                    raise SpecError(
                        f"{source}: {pid}: memory_index is {{max_bytes, max_entries}}, at most "
                        f"{INDEX_CAPS}"
                    )
                self._index_caps[_ids({"id": [pid]}, "id", "profile")[0]] = dict(caps)
            if c.get("direct_mcp") is not None:
                names = c["direct_mcp"]
                if not isinstance(names, list) or not all(
                    isinstance(n, str) and _SLUG.fullmatch(n) for n in names
                ):
                    raise SpecError(f"{source}: {pid}: direct_mcp is a list of MCP server ids")
                self._direct[_ids({"id": [pid]}, "id", "profile")[0]] = frozenset(names)
        self._ceilings = {
            _ids({"id": [pid]}, "id", "profile")[0]: _normal_ceiling(c, f"{source}: {pid}")
            for pid, c in ceilings.items()
        }

    @classmethod
    def from_mapping(cls, doc: Mapping[str, Any], source: str = "policy") -> CeilingPolicy:
        if not isinstance(doc, Mapping):
            raise SpecError(f"{source}: expected a mapping with 'ceilings'")
        return cls(doc.get("ceilings"), source)

    def index_caps(self, profile_id: str) -> dict[str, int]:
        """The most ``profile_id``'s ``memory_index`` may state (:data:`INDEX_CAPS`, or less)."""
        return {**INDEX_CAPS, **self._index_caps.get(profile_id, {})}

    def covers(self, profile_id: str) -> bool:
        """True when the policy has a ceiling entry for ``profile_id``."""
        return profile_id in self._ceilings

    def ceiling(self, profile_id: str) -> dict[str, Any]:
        if profile_id not in self._ceilings:
            raise CeilingViolation([f"{self.source} has no ceiling for {profile_id}"])
        return dict(self._ceilings[profile_id])

    def direct_mcp(self, profile_id: str) -> frozenset[str]:
        """The ``acts_via: direct`` MCP servers this policy lets ``profile_id`` hold (ADR-0030);
        empty for a profile it has no entry or no ``direct_mcp`` for."""
        return self._direct.get(profile_id, frozenset())

    def direct_notes(self, classes: ToolClasses | None = None) -> list[str]:
        """Warnings for ``direct_mcp`` entries that name no ``acts_via: direct`` catalog server
        (an exception for nothing, or for a server that would not need one)."""
        meta = (classes if classes is not None else default_classes()).catalog or {}
        return [
            f"{pid} lists {name!r} in direct_mcp, which is not an acts_via: "
            "direct catalog server (remove the entry)"
            for pid, names in sorted(self._direct.items())
            for name in sorted(names)
            if (meta.get(name) or {}).get("acts_via") != "direct"
        ]

    def tlp_ceiling(self, profile_id: str) -> tlp.Label | None:
        """The TLP ceiling this policy attests for ``profile_id`` (ADR-0033 decision 12), or
        ``None`` when its entry states none."""
        return self._tlp.get(profile_id)

    def tlp_notes(self) -> list[str]:
        """One note naming the entries that attest no ``tlp_ceiling`` (each is read from its
        ``data_tier``, as before decision 12)."""
        missing = sorted(set(self._ceilings) - set(self._tlp))
        if not missing:
            return []
        return [
            f"{len(missing)} entr{'y' if len(missing) == 1 else 'ies'} attest no "
            "tlp_ceiling, so each profile's TLP ceiling is read from its data_tier (receiving: "
            "red for local-only, clear otherwise; sending to a model: clear for cloud-allowed, "
            "red otherwise; ADR-0033 decision 12): " + ", ".join(missing)
        ]

    def requires_reader(self, profile_id: str) -> bool:
        """True when the policy marks ``profile_id`` as reading untrusted content."""
        return profile_id in self._readers

    def attestation_problems(
        self,
        profile_id: str,
        data_tier: Any,
        model_role: Any,
        mcp: Iterable[str] = (),
        classes: ToolClasses | None = None,
        tlp_ceiling: Any = None,
    ) -> list[str]:
        """Where a profile's ``data_tier``/``model_role``/``tlp_ceiling`` disagree with what this
        policy attests for it (a ``tlp_ceiling`` the profile does not state is the attested one),
        a ``local-only`` MCP server granted without the policy attesting ``data_tier: local-only``
        (a profile cannot vouch for itself), a server whose ``tlp`` is above the attested TLP
        ceiling, and a local-only profile (attested, or declared when the policy attests no tier)
        granted a server that reaches the internet which its entry's ``internet_mcp`` does not
        name."""
        att = self._attested.get(profile_id, {})
        out = []
        for key, value in (("data_tier", data_tier), ("model_role", model_role)):
            if key in att and value != att[key]:
                out.append(
                    f"{self.source} attests {key} {att[key]} for {profile_id}; the profile says "
                    f"{value}"
                )
        meta = (classes if classes is not None else default_classes()).catalog or {}
        ceiling = self._tlp.get(profile_id)
        if ceiling is not None:
            if tlp_ceiling is not None and tlp_ceiling != str(ceiling):
                out.append(
                    f"{self.source} attests tlp_ceiling {ceiling} for {profile_id}; the profile "
                    f"says {tlp_ceiling}"
                )
            above = sorted(n for n in mcp if n in meta and server_label(meta[n]) > ceiling)
            if above:
                out.append(
                    f"{profile_id} is granted MCP server(s) {above}, whose data is labelled "
                    f"above the TLP ceiling {ceiling} that {self.source} attests for it "
                    "(ADR-0033 decision 12)"
                )
        if att.get("data_tier") != "local-only":
            local = sorted(n for n in mcp if (meta.get(n) or {}).get("data_tier") == "local-only")
            if local:
                out.append(
                    f"{profile_id} is granted local-only MCP server(s) {local}, but "
                    f"{self.source} does not attest data_tier: local-only for it (a profile "
                    "cannot declare itself local-only to receive local-only data)"
                )
        if att.get("data_tier", data_tier) == "local-only":
            allowed = self._internet.get(profile_id, frozenset())
            out_ = sorted(
                n for n in mcp if (meta.get(n) or {}).get("internet") and n not in allowed
            )
            if out_:
                out.append(
                    f"{profile_id} is local-only but is granted MCP server(s) {out_} that "
                    "reach the internet (a hosted server, or egress: internet), where its "
                    f"local-only context would go; {self.source} names none of them in its "
                    "internet_mcp for this profile (a named exception the policy owner makes)"
                )
        return out


def _policy_ceiling(c: Mapping[str, Any], where: str) -> tlp.Label:
    """An entry's ``tlp_ceiling``: a canonical label agreeing with its ``data_tier``."""
    raw = c["tlp_ceiling"]
    try:
        label = tlp.parse(raw)
    except ValueError as exc:
        raise SpecError(f"{where}: tlp_ceiling: {exc}") from None
    if raw != str(label):
        raise SpecError(f"{where}: tlp_ceiling {raw!r} is not written as {str(label)!r}")
    if c.get("data_tier") is not None:
        bad = tier_disagreement(c["data_tier"], label, f"tlp_ceiling {label}")
        if bad:
            raise SpecError(f"{where}: {bad}")
    return label


def _normal_ceiling(c: Any, where: str) -> dict[str, Any]:
    if not isinstance(c, Mapping):
        raise SpecError(f"{where}: ceiling must be a mapping")
    out: dict[str, Any] = {
        "mcp": sorted(set(c.get("mcp", []))),
        "capabilities": _ids(c, "capabilities", "cap"),
        "tier": c.get("tier"),
    }
    if "budgets" in c:
        out["budgets"] = dict(c["budgets"])
    return out


def _ceiling_excess(inner: Mapping[str, Any], outer: Mapping[str, Any]) -> list[str]:
    """Ways ``inner`` (a ceiling) is wider than ``outer``."""
    out = [f"ceiling wider than the policy: {p}" for p in check_ceiling(inner, outer)]
    ib, ob = inner.get("budgets") or {}, outer.get("budgets") or {}
    for k in (*BUDGET_KEYS, *RUN_BUDGET_KEYS):
        if k in ob and (k not in ib or not _within(k, ib[k], ob[k])):
            out.append(f"ceiling wider than the policy: budgets.{k} is not within {ob[k]}")
    return out


def _within(key: str, value: Any, cap: Any) -> bool:
    """Whether the budget ``value`` is of its kind and not above ``cap``."""
    if key in BUDGET_KEYS:  # the four: a ceiling of any number, a float too, as before
        return isinstance(value, int) and not value > cap
    if key == "wrap_up_tools":  # a ceiling is an allow-list: a token's limits are not its
        names = all(
            isinstance(v, list) and all(isinstance(t, str) for t in v) for v in (value, cap)
        )
        return names and set(value) <= set(cap)
    return not (_budget_problem(key, value) or _budget_problem(key, cap)) and value <= cap


def _budget_problem(key: str, v: Any) -> str | None:
    if key == "wrap_up_tools":
        ok = (
            isinstance(v, list)
            and all(isinstance(t, str) for t in v)
            and _wrap_up.tools_ok(sorted(set(v)))
        )
        if ok:
            return None
        return (
            f"budgets.{key} must be a list of at most {_wrap_up.MAX_NAMES} tool names, "
            f"{_wrap_up.MAX_CHARS} characters in all"
        )
    if key == "max_cost_usd":
        # six decimals at most: what a run token carries (homelabnext.orchestration.trace)
        ok = (
            isinstance(v, int | float)
            and not isinstance(v, bool)
            and 0 <= v <= 1_000_000_000
            and Decimal(repr(v)).as_tuple().exponent >= -6
        )
        return None if ok else f"budgets.{key} must be a number from 0, at most six decimals"
    floor = 0 if key in ("max_tool_calls", "wrap_up_calls") else 1
    if not isinstance(v, int) or isinstance(v, bool) or v < floor:
        return f"budgets.{key} must be an integer >= {floor}"
    if key == "wrap_up_calls" and v > 2**53 - 1:  # what a run token carries
        return f"budgets.{key} must be at most 2^53-1"
    return None


def check_budgets(budgets: Any, cap: Mapping[str, Any] | None = None) -> list[str]:
    if not isinstance(budgets, Mapping):
        return ["budgets must be a mapping with " + ", ".join(BUDGET_KEYS)]
    problems = []
    for k in (*BUDGET_KEYS, *RUN_BUDGET_KEYS):
        if k in RUN_BUDGET_KEYS and k not in budgets:
            if cap and k in cap:  # unstated would mean no limit, or the default: refused
                problems.append(f"budgets.{k} must be stated: the ceiling caps it")
            continue
        v = budgets.get(k)
        bad = _budget_problem(k, v)
        if bad:
            problems.append(bad)
        elif cap and k in cap and not _within(k, v, cap[k]):
            problems.append(f"budgets.{k}={v} exceeds the ceiling budget {cap[k]}")
    return problems


def _ids(spec: Mapping[str, Any], key: str, kind: str) -> list[str]:
    raw = spec.get(key, [])
    if not isinstance(raw, list):
        raise SpecError(f"{key}: must be a list of {kind}: ids")
    out = []
    for item in raw:
        try:
            lid = parse(item)
        except IdError as exc:
            raise SpecError(f"{key}: {exc}") from None
        if lid.kind != kind:
            raise SpecError(f"{key}: {item!r} is a {lid.kind}: id, expected {kind}:")
        out.append(str(lid))
    return sorted(set(out))


def compile_profile(
    spec: Mapping[str, Any],
    library: PartsLibrary,
    *,
    policy: CeilingPolicy | None = None,
    classes: ToolClasses | None = None,
    roles: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile ``spec`` into a profile dict.  Pure given the library; raises
    :class:`~homelabnext.agent.errors.AgentError` subclasses, never returns a partial profile.

    With ``policy`` the ceiling is the policy's entry for the profile id (a spec ceiling may only
    narrow it); without, it is the spec's own ``ceiling``.  ``classes`` is the capability-class
    table for the reader rule (default: the packaged ``tool_classes.yml``).

    ``roles`` is the model role table's ``roles`` mapping.  A spec with ``memory_consolidation``
    whose TLP ceiling is above a cloud role's needs it: without it, or with a consolidation role
    the table does not hold or whose ceiling is below the profile's, the spec is refused (ADR-0050
    decision 8).
    """
    if not isinstance(spec, Mapping):
        raise SpecError("spec must be a mapping")
    required = ("id", "persona", "model_role", "tier", "budgets", "data_tier")
    for key in (*required, *(() if policy else ("ceiling",))):
        if key not in spec:
            raise SpecError(f"spec is missing required key {key!r}")
    pid = _ids({"id": [spec["id"]]}, "id", "profile")[0]
    persona = _ids({"persona": [spec["persona"]]}, "persona", "persona")[0]
    model_role = _ids({"model_role": [spec["model_role"]]}, "model_role", "mdl")[0]
    skills = _ids(spec, "skills", "skill")
    caps = _ids(spec, "capabilities", "cap")
    mcp = sorted(set(spec.get("mcp", [])))
    reads = spec.get("reads_untrusted", True)  # fail closed: an actor must say false
    if not isinstance(reads, bool):
        raise SpecError("reads_untrusted must be true or false")
    bad = tlp_ceiling_problems(spec, pid)
    if bad:
        raise SpecError("; ".join(bad))
    attested = policy.tlp_ceiling(pid) if policy is not None else None
    tlp_ceiling = spec.get("tlp_ceiling", None if attested is None else str(attested))

    # 1. harvest: every logical id must be in the library, reported together
    wanted = [persona, *skills, *caps]
    missing = [i for i in wanted if not library.has(i)]
    if missing:
        raise MissingPartError(missing)
    parts = [library.get(i) for i in wanted]

    grants = {"mcp": mcp, "capabilities": caps, "tier": spec["tier"]}

    # 2. ceiling: a profile can never grant more than its ceiling
    own = _normal_ceiling(spec["ceiling"], "spec") if "ceiling" in spec else None
    violations: list[str] = []
    if policy is not None:
        ceiling = policy.ceiling(pid)
        if own is not None:
            violations += _ceiling_excess(own, ceiling)
            ceiling = own if not violations else ceiling  # a spec may narrow, never widen
    else:
        ceiling = own  # type: ignore[assignment]
    violations += check_ceiling(grants, ceiling)
    if policy is not None:
        violations += policy.attestation_problems(
            pid, spec["data_tier"], model_role, mcp, classes, tlp_ceiling
        )
    if violations:
        raise CeilingViolation(violations)

    # 3. readers cannot act: checked even when the ceiling allows every grant
    if policy is not None and policy.requires_reader(pid) and not reads:
        raise ReaderViolation(
            [
                f"{policy.source} marks {pid} as reading untrusted content; "
                "the spec may not declare reads_untrusted: false"
            ]
        )
    if reads:
        rproblems = reader_problems(grants, classes, pid)
        if rproblems:
            raise ReaderViolation(rproblems)

    # the MCP catalog: every server granted, reader or actor, is a reviewed, current catalog
    # server whose data may go where this profile's may (ADR-0024)
    gproblems = grant_problems(grants, classes, pid, spec["data_tier"], tlp_ceiling)
    if gproblems:
        raise CatalogViolation(gproblems)

    # actors act only through the broker (ADR-0030): every profile, whatever the ceiling allows;
    # a direct exception is the policy's (a spec's own ceiling never lists one)
    direct = policy.direct_mcp(pid) if policy is not None else None
    aproblems = broker_problems(grants, classes, pid, direct)
    if aproblems:
        raise BrokerViolation(aproblems)

    # 4. include: knowledge only about what is granted (IncludeViolation), never a new grant
    include = normalise_include(spec.get("include"), grants)

    # 5. budgets
    bproblems = check_budgets(spec["budgets"], ceiling.get("budgets"))
    if bproblems:
        raise BudgetError("; ".join(bproblems))

    profile: dict[str, Any] = {
        "id": pid,
        "persona": persona,
        "model_role": model_role,
        "parts": {"skills": skills, "capabilities": caps},
        "grants": grants,
        "ceiling": ceiling,
        "memory_scopes": sorted(set(spec.get("memory_scopes", []))),
        "data_tier": spec["data_tier"],
        **({"tlp_ceiling": tlp_ceiling} if tlp_ceiling is not None else {}),
        "budgets": {
            k: sorted(set(v)) if isinstance(v, list) else v
            for k, v in spec["budgets"].items()
            if k in BUDGET_KEYS or k in RUN_BUDGET_KEYS
        },
        "budget_mode": spec.get("budget_mode", "enforce"),
        "reads_untrusted": reads,
    }
    if include:
        profile["include"] = include
    # memory limits (ADR-0037 decision 6): only when the spec states them, so a profile that does
    # not use them keeps its digest
    platform_scopes = spec.get("platform_scopes")
    if platform_scopes is not None and not isinstance(platform_scopes, list):
        raise SpecError("platform_scopes must be a list of memory scopes")
    if platform_scopes:
        profile["platform_scopes"] = sorted(set(platform_scopes))
    limits = spec.get("memory_limits")
    if isinstance(limits, Mapping):  # empty parts normalise away, like platform_scopes: []
        limits = {k: copy.deepcopy(v) for k, v in limits.items() if v != {}}
    if limits:
        profile["memory_limits"] = limits
    elif limits is not None and not isinstance(limits, Mapping):
        profile["memory_limits"] = limits  # the schema refuses it
    _consolidation(spec, profile)
    mproblems = memory_limit_problems(profile) + consolidation_problems(profile, policy)
    if not mproblems:
        mproblems = _role_problems(profile, roles)
    if mproblems:
        raise SpecError("; ".join(mproblems))
    # the spec entry digests the *normalised* spec, so list order in the source file is irrelevant
    provenance = sorted(
        ({"id": p.id, "source": library.source, "digest": p.digest} for p in parts),
        key=lambda e: e["id"],
    )
    provenance.append({"id": pid, "source": "spec", "digest": digest_of(profile)})
    profile["provenance"] = provenance
    profile["digest"] = digest_of(profile)
    errs = schema_errors("agent", "profile", profile)
    if errs:
        raise SpecError("compiled profile fails its schema: " + "; ".join(errs))
    return profile


def _consolidation(spec: Mapping[str, Any], profile: dict[str, Any]) -> None:
    """Carry ``spec``'s ``memory_consolidation`` and ``memory_index`` into ``profile`` (ADR-0050),
    with every default filled in, and add the platform scope a consolidated profile holds.  A spec
    that names that scope itself is refused.  A spec without the blocks changes nothing."""
    limits = spec.get("memory_limits")
    named = [spec.get("memory_scopes"), spec.get("platform_scopes")]
    named += list(limits.values()) if isinstance(limits, Mapping) else []
    if any(isinstance(n, (list, Mapping)) and CONSOLIDATION_SCOPE in n for n in named):
        raise SpecError(
            f"{CONSOLIDATION_SCOPE!r} is the platform's memory scope: a spec may not declare it "
            "(the compiler adds it for a profile with memory_consolidation)"
        )
    for key, defaults in (("memory_consolidation", CONSOLIDATION_DEFAULTS),
                          ("memory_index", INDEX_DEFAULTS)):  # fmt: skip
        if key not in spec:
            continue
        if not isinstance(spec[key], Mapping):
            raise SpecError(f"{key} must be a mapping")
        profile[key] = {**defaults, **copy.deepcopy(dict(spec[key]))}
    block = profile.get("memory_consolidation")
    if block is None:
        return
    for need in ("model_role", "budgets"):
        if need not in block:
            raise SpecError(f"memory_consolidation needs {need}")
    block["model_role"] = _ids({"model_role": [block["model_role"]]}, "model_role", "mdl")[0]
    for key in ("memory_scopes", "platform_scopes"):
        profile[key] = sorted({*profile.get(key, []), CONSOLIDATION_SCOPE})
    merged = copy.deepcopy(dict(profile.get("memory_limits") or {}))
    # the pass's cursor and bookkeeping keys are replaced on every pass: one record each is enough
    merged["keep_last"] = {**merged.get("keep_last", {}), CONSOLIDATION_SCOPE: {"*": 1}}
    profile["memory_limits"] = merged


def consolidation_problems(
    profile: Mapping[str, Any], policy: CeilingPolicy | None = None
) -> list[str]:
    """What a compiled profile's consolidation blocks may not say (ADR-0050 decisions 1, 2, 5 and
    6): the compiler's rules, held again by :func:`verify_profile` against an edited profile."""
    block, index = profile.get("memory_consolidation"), profile.get("memory_index")
    held = [
        key
        for key in ("memory_scopes", "platform_scopes")
        if CONSOLIDATION_SCOPE in (profile.get(key) or ())
    ]
    if block is None:
        problems = [f"{key}: {CONSOLIDATION_SCOPE!r} without memory_consolidation" for key in held]
        if index is not None:
            problems.append("memory_index needs memory_consolidation")
        return problems
    problems = []
    if len(held) != 2:
        problems.append(
            f"memory_consolidation needs {CONSOLIDATION_SCOPE!r} in memory_scopes and "
            "platform_scopes"
        )
    reads = profile.get("reads_untrusted", True)
    if reads and block.get("auto_promote"):
        problems.append("auto_promote is refused on a profile that reads untrusted content")
    if reads and (index or {}).get("tail") == "keys":
        problems.append(
            "memory_index.tail: keys is refused on a profile that reads untrusted content"
        )
    caps = policy.index_caps(profile["id"]) if policy is not None else INDEX_CAPS
    for key, cap in caps.items():
        value = (index or {}).get(key)
        if isinstance(value, int) and value > cap:
            problems.append(f"memory_index.{key} {value} is above the policy's cap of {cap}")
    ceiling = (profile.get("ceiling") or {}).get("budgets")
    problems += [f"memory_consolidation.{p}" for p in check_budgets(block.get("budgets"), ceiling)]
    return problems


def _role_problems(profile: Mapping[str, Any], roles: Mapping[str, Any] | None) -> list[str]:
    """Why the consolidation role may not be bound to this profile: a role that leaves the lab
    under a TLP ceiling below the profile's (ADR-0033 decision 11, ADR-0050 decision 8)."""
    block = profile.get("memory_consolidation")
    if block is None:
        return []
    ceiling = send_ceiling(profile.get("tlp_ceiling"), profile.get("data_tier"))
    if ceiling <= CLOUD_CEILING:  # every role in the table may receive it
        return []
    role = block["model_role"]
    if roles is None:
        return [
            f"memory_consolidation.model_role {role}: the role table is needed (roles=, or "
            f"--roles) to check it against the profile's TLP ceiling {ceiling}"
        ]
    if role.removeprefix("mdl:") not in roles:
        return [f"memory_consolidation.model_role {role} is not in the role table"]
    limit = role_ceiling(dict(roles), role)
    if ceiling > limit:
        return [
            f"memory_consolidation.model_role {role} has the TLP ceiling {limit}, below the "
            f"profile's {ceiling}: it may not receive this profile's memory"
        ]
    return []


def memory_limit_problems(profile: Mapping[str, Any]) -> list[str]:
    """Where a profile's ``platform_scopes`` and ``memory_limits`` name scopes they may not
    (ADR-0037 decision 6): every platform scope and every capped scope (records or bytes) is one
    of its ``memory_scopes``, and ``keep_last`` and ``tombstones`` apply to platform scopes only."""

    def names(x: Any) -> set[str]:  # a malformed value is the schema's to report
        return set(x) if isinstance(x, (list, Mapping)) else set()

    scopes = names(profile.get("memory_scopes"))
    platform = names(profile.get("platform_scopes"))
    limits = profile.get("memory_limits")
    limits = limits if isinstance(limits, Mapping) else {}
    problems = [
        f"platform_scopes: {s!r} is not one of the profile's memory_scopes"
        for s in sorted(platform - scopes)
    ]
    problems += [
        f"memory_limits.records: {s!r} is not one of the profile's memory_scopes"
        for s in sorted(names(limits.get("records")) - scopes)
    ]
    problems += [
        f"memory_limits.bytes: {s!r} is not one of the profile's memory_scopes"
        for s in sorted(names(limits.get("bytes")) - scopes)
    ]
    problems += [
        f"memory_limits.keep_last: {s!r} is not a platform scope (keep_last compacts platform "
        "scopes only)"
        for s in sorted(names(limits.get("keep_last")) - platform)
    ]
    problems += [
        f"memory_limits.tombstones: {s!r} is not a platform scope (only platform scopes age "
        "tombstones out)"
        for s in sorted(names(limits.get("tombstones")) - platform)
    ]
    records = limits.get("records") if isinstance(limits.get("records"), Mapping) else {}
    tombstones = limits.get("tombstones")
    for s, n in sorted(tombstones.items() if isinstance(tombstones, Mapping) else []):
        cap = records.get(s, 100_000)  # the platform-scope default (agent.memory)
        if isinstance(n, int) and isinstance(cap, int) and n >= cap:
            problems.append(
                f"memory_limits.tombstones: {s!r} keeps {n} tombstones, not fewer than its record "
                f"cap {cap}; the budget must leave room for live keys"
            )
    return problems


def profile_digest(profile: Mapping[str, Any]) -> str:
    """Recompute a profile's digest (everything except ``digest`` itself)."""
    return digest_of({k: v for k, v in profile.items() if k != "digest"})


def verify_profile(
    profile: Mapping[str, Any],
    *,
    policy: CeilingPolicy | None = None,
    lock: Mapping[str, str] | None = None,
    classes: ToolClasses | None = None,
) -> list[str]:
    """Problems with an already compiled profile: schema, reader rule, ceiling, budgets, digest.

    Without ``policy`` the grants are checked against the ceiling stored *in the profile*, which
    whoever edited the profile also controls: that proves internal consistency only.  With
    ``policy`` they are checked against the policy's ceiling for the profile id, and the stored
    ceiling may not be wider.  ``lock`` maps profile ids to reviewed digests; with it, a profile
    whose digest is not the pinned one (recomputed honestly or not) is refused.

    The reader rule needs no policy: a profile that reads untrusted content (a profile without
    ``reads_untrusted`` counts as one) and holds an acting grant is refused, whatever its ceiling.
    Nor does the broker rule, except for a direct exception (the policy's ``direct_mcp``): any
    profile holding an acting grant that does not go through the broker is refused.
    """
    if isinstance(profile, VerifiedProfile):
        profile = profile.data()
    problems = schema_errors("agent", "profile", profile)
    if problems:
        return problems
    # the policy's reader pin and attestations are applied there (one copy of those rules)
    problems += profile_problems(profile, classes, policy)
    ceiling = profile["ceiling"]
    if policy is not None:
        try:
            ceiling = policy.ceiling(profile["id"])
        except CeilingViolation as exc:
            return list(exc.problems)
        problems += _ceiling_excess(_normal_ceiling(profile["ceiling"], "profile"), ceiling)
    problems += check_ceiling(profile["grants"], ceiling)
    problems += check_budgets(profile["budgets"], ceiling.get("budgets"))
    try:
        if normalise_include(profile.get("include"), profile["grants"]) != profile.get(
            "include", []
        ):
            problems.append("include is not in normalised form (edited after compile?)")
    except AgentError as exc:
        problems.append(str(exc))
    problems += memory_limit_problems(profile)
    problems += consolidation_problems(profile, policy)
    if profile_digest(profile) != profile["digest"]:
        problems.append("digest does not match the profile content (edited after compile?)")
    if lock is not None:
        pinned = lock.get(profile["id"])
        if pinned is None:
            problems.append(f"{profile['id']} is not in the lock (no reviewed digest)")
        elif pinned != profile["digest"]:
            problems.append(f"digest {profile['digest']} is not the reviewed {pinned}")
    return problems


#: only this module holds it, so only :func:`verified_profile` constructs a VerifiedProfile
_VERIFIED = object()


class VerifiedProfile(Mapping[str, Any]):
    """A compiled profile that :func:`verify_profile` passed against a ceiling policy **and** a
    lock of reviewed digests: the only profile type the consumers that act on one accept
    (:func:`~homelabnext.agent.access.start_session` and ``access_block``,
    :class:`~homelabnext.agent.memory.MemoryStore`,
    :func:`~homelabnext.agent.knowledge.select_knowledge`,
    :func:`~homelabnext.agent.keyring.build_keyring`).

    A dict that carries a digest proves nothing: anyone who can edit it can recompute the digest.
    This type can only be made by :func:`verified_profile` / :func:`load_verified_profile`
    (constructing it directly raises ``TypeError``), and it is read-only: it holds its own deep
    copy, and every value read from it is a fresh copy, so the profile that was verified is the
    profile every consumer sees.  It reads like the profile mapping (``p["id"]``, ``p.get``);
    :meth:`data` returns a plain dict copy."""

    __slots__ = ("_doc", "_policy_source")

    def __init__(self, doc: Mapping[str, Any], policy_source: str, token: object = None) -> None:
        if token is not _VERIFIED:
            raise TypeError(
                "VerifiedProfile is made only by verified_profile() or load_verified_profile() "
                "(a profile checked against the ceiling policy and the lock)"
            )
        object.__setattr__(self, "_doc", copy.deepcopy(dict(doc)))
        object.__setattr__(self, "_policy_source", policy_source)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("a VerifiedProfile is read-only")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("a VerifiedProfile is read-only")

    def __getitem__(self, key: str) -> Any:
        return copy.deepcopy(self._doc[key])

    def __iter__(self):
        return iter(self._doc)

    def __len__(self) -> int:
        return len(self._doc)

    def __copy__(self) -> VerifiedProfile:
        return self

    def __deepcopy__(self, memo: Any) -> VerifiedProfile:
        return self

    def __reduce__(self):
        raise TypeError("a VerifiedProfile is not pickled; verify the profile where it is used")

    def __repr__(self) -> str:
        return f"VerifiedProfile({self._doc.get('id')!r}, {self._doc.get('digest')!r})"

    @property
    def policy_source(self) -> str:
        """The ceiling policy it was verified against (its ``source``)."""
        return self._policy_source

    def data(self) -> dict[str, Any]:
        """A plain, mutable copy of the profile document."""
        return copy.deepcopy(self._doc)


def verified_profile(
    profile: Mapping[str, Any],
    *,
    policy: CeilingPolicy,
    lock: Mapping[str, str],
    classes: ToolClasses | None = None,
) -> VerifiedProfile:
    """``profile`` as a :class:`VerifiedProfile`, or :class:`UnverifiedProfile` naming every
    problem :func:`verify_profile` finds with ``policy`` and ``lock`` (both required: without
    them a profile is checked only against itself)."""
    if not isinstance(policy, CeilingPolicy):
        raise UnverifiedProfile(["a profile is verified only against a CeilingPolicy (policy=)"])
    if not isinstance(lock, Mapping):
        raise UnverifiedProfile(["a profile is verified only against a lock of reviewed digests"])
    if not isinstance(profile, Mapping):
        raise UnverifiedProfile(["a compiled agent profile is a mapping"])
    doc = copy.deepcopy(dict(profile))
    problems = verify_profile(doc, policy=policy, lock=lock, classes=classes)
    if problems:
        pid = doc.get("id", "<no id>")
        raise UnverifiedProfile([f"{pid}: profile does not verify: " + "; ".join(problems)])
    return VerifiedProfile(doc, policy.source, _VERIFIED)


def load_verified_profile(
    path: str | Path,
    policy: CeilingPolicy,
    lock: Mapping[str, str],
    *,
    classes: ToolClasses | None = None,
) -> VerifiedProfile:
    """Read a compiled profile file (JSON, or YAML) and verify it (:func:`verified_profile`)."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".json":
            doc = json.loads(text)
        else:
            import yaml

            try:
                doc = yaml.safe_load(text)
            except yaml.YAMLError as exc:
                raise ValueError(str(exc)) from None
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise UnverifiedProfile([f"cannot read profile {path}: {exc}"]) from None
    try:
        return verified_profile(doc, policy=policy, lock=lock, classes=classes)
    except UnverifiedProfile as exc:
        raise UnverifiedProfile([f"{path}: {p}" for p in exc.problems]) from None


def lock_from_mapping(doc: Any, source: str = "lock") -> dict[str, str]:
    """The reviewed digests of a lock file's document, ``{profiles: {<profile id>: <digest>}}``."""
    lock = doc.get("profiles") if isinstance(doc, Mapping) else None
    if not isinstance(lock, Mapping) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in lock.items()
    ):
        raise SpecError(f"{source}: expected a 'profiles' mapping of profile id -> digest")
    return dict(lock)


def require_verified(profile: Any, use: str) -> VerifiedProfile:
    """``profile`` if it is a :class:`VerifiedProfile`; else :class:`UnverifiedProfile` saying
    that ``use`` takes only one (a dict, digested or not, is refused)."""
    if isinstance(profile, VerifiedProfile):
        return profile
    raise UnverifiedProfile(
        [
            f"{use} needs a VerifiedProfile (verified_profile(profile, policy=, lock=) or "
            f"load_verified_profile), not a {type(profile).__name__}: a profile's own digest "
            "is recomputed by whoever edits it"
        ]
    )


def _plain(obj: Any) -> Any:
    """JSON-plain copy (Mapping -> dict, tuple -> list) so digests are stable across loaders."""
    if isinstance(obj, Mapping):
        return {str(k): _plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_plain(v) for v in obj]
    return obj
