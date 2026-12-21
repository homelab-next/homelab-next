# SPDX-License-Identifier: Apache-2.0
"""Readers cannot act (checklist G-03): classify grants, refuse readers that hold dangerous ones.

A profile that **reads raw or untrusted content** (``reads_untrusted``: feed items, alerts, mail,
web pages, anything an outsider can write) can be steered by that content, so it must not hold a
tool that turns a persuaded model into an action: shell/exec, file-write, network egress, or
credentials.  Work that needs both is split into a reader that reports and an actor that receives
the reader's validated structured output and acts through allowlisted broker actions (G-04).

Why ``reads_untrusted`` is declared rather than derived: nothing in a profile says what it reads.
``data_tier`` says where data may *go* (local or cloud), not where it comes from; ``memory_scopes``
name stores, not their trust; and the context manifest, whose ``source: input`` sections are the
untrusted ones, is bound to a persona, not to a profile.  So the profile declares it, and an
absent declaration counts as ``true`` (fail closed): an actor has to say ``reads_untrusted:
false`` to hold an acting tool.  A ceiling policy may also mark a profile a reader, which the spec
cannot undo.  :func:`manifest_problems` applies the same rule to a context manifest, where it *is*
derivable: a manifest with any ``source: input`` section feeds untrusted content.

The classification is data, not code: ``tool_classes.yml`` next to this module maps every
capability and broker tier to capability classes and lists the classes a reader may not hold; its
``mcp`` section is derived from the MCP catalog (:mod:`homelabnext.mcp.servers`, ADR-0024): a
server's classes are the union of its tools'.  A grant missing from that table is refused for a
reader (unknown is never assumed safe), and :func:`grant_problems` refuses, for every profile, an
MCP server the catalog does not hold, a retired or draft one, and a local-only server granted to a
profile whose data may go to the cloud.

Actors act only through the broker (checklist G-13, ADR-0030), and this applies to **every**
profile, reader or not: :func:`broker_problems` refuses a granted MCP server with a tool in a
``broker_only`` class (exec, file-write, send, credential) unless it is the broker's own front
(``acts_via: broker``, checked structurally by
:func:`homelabnext.mcp.servers.broker_front_problems`, with current reviews), or says ``acts_via:
direct`` with a ``direct_reason``, carries a current human approve review and is listed for the
profile in the ceiling policy's ``direct_mcp`` (an exception the policy owner makes per profile
and server); a capability the table does not class, or a ``broker_only`` one other than
``cap:broker``; and a tier whose classes are ``broker_only`` (execute, privileged) without
``cap:broker``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from functools import cache
from pathlib import Path
from typing import Any

from homelabnext import tlp
from homelabnext.registry.model_tlp import (
    DATA_TIERS,
    receive_ceiling,
    tier_disagreement,
    tier_label,
)

from .errors import SpecError

DEFAULT_CLASSES = Path(__file__).with_name("tool_classes.yml")
KINDS = ("mcp", "capabilities", "tiers")
#: catalog statuses a profile may be granted (an allowlist; ``deprecated`` with a note): the same
#: as :data:`homelabnext.mcp.servers.GRANTABLE`
GRANTABLE = ("active", "deprecated")
#: how a catalog server's acting tools reach the world (``acts_via``, mcp_server 1.1): through the
#: broker, or directly (an exception: a reason, a human approve review and a policy listing)
ACTS_VIA = ("broker", "direct")
#: the one acting grant a profile may hold: the broker's own capability (its tier needs it too)
BROKER_CAPABILITY = "cap:broker"
#: an id a message may quote: a profile or manifest id (``profile:<slug>``) as the schemas spell
#: it.  Messages reach stdout, stderr and CI logs, and a document under ``--grants`` is not
#: schema-checked first, so any other value (a token pasted into a grant list) is never quoted.
_ID = re.compile(r"(?:[a-z]+:)?[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
#: the rules a lint applies (``hnx agent lint --rule``): readers-cannot-act (G-03, with the
#: catalog's grant rules), actors-act-via-broker (G-13) and manifests-fit-their-profiles (every
#: profile a context manifest names passes :func:`homelabnext.agent.access.session_problems`
#: with it, the check ``start_session`` refuses a session on)
READERS = "readers-cannot-act"
BROKER = "actors-act-via-broker"
SESSIONS = "manifests-fit-their-profiles"
RULES = (READERS, BROKER, SESSIONS)


class ToolClasses:
    """The classification table: ``{mcp, capabilities, tiers}`` -> classes, plus the reader ban."""

    def __init__(
        self,
        doc: Mapping[str, Any],
        source: str = "tool classes",
        catalog: Mapping[str, Mapping[str, Any]] | None = None,
        catalog_source: str | None = None,
    ) -> None:
        #: per MCP server of the catalog the table was derived from: status, reason, data_tier,
        #: replaced_by and whether it reaches the internet (:func:`reaches_internet`)
        #: (``None`` when the table states its own ``mcp`` section: then its keys are the catalog)
        self.catalog = dict(catalog) if catalog is not None else None
        self.catalog_source = catalog_source or source
        if not isinstance(doc, Mapping):
            raise SpecError(f"{source}: expected a mapping")
        classes = doc.get("classes")
        if not isinstance(classes, Mapping) or not classes:
            raise SpecError(f"{source}: 'classes' must map each class to its description")
        self.source = source
        self.classes = dict(classes)
        self.reader_forbidden = frozenset(doc.get("reader_forbidden") or ())
        if not self.reader_forbidden:
            raise SpecError(f"{source}: 'reader_forbidden' is empty (that would allow everything)")
        #: classes no profile may hold except through the broker (G-13)
        self.broker_only = frozenset(doc.get("broker_only") or ())
        self.table: dict[str, dict[str, tuple[str, ...]]] = {}
        unknown: set[str] = (set(self.reader_forbidden) | self.broker_only) - set(self.classes)
        for kind in KINDS:
            entries = doc.get(kind) or {}
            if not isinstance(entries, Mapping):
                raise SpecError(f"{source}: '{kind}' must be a mapping of name -> [classes]")
            self.table[kind] = {}
            for name, cls in entries.items():
                if not isinstance(cls, list) or not cls:
                    raise SpecError(f"{source}: {kind}.{name} must list at least one class")
                unknown |= set(cls) - set(self.classes)
                self.table[kind][str(name)] = tuple(sorted(set(cls)))
        if unknown:
            raise SpecError(f"{source}: undeclared classes {sorted(unknown)}")
        if not self.broker_only:
            raise SpecError(
                f"{source}: 'broker_only' is empty (that would let any profile act directly)"
            )

    @classmethod
    def load(cls, path: str | Path | None = None, catalog: str | Path | None = None) -> ToolClasses:
        """The table at ``path`` (default: the packaged ``tool_classes.yml``), its ``mcp`` section
        always derived from the MCP catalog at ``catalog`` (default:
        :func:`homelabnext.mcp.servers.default_dir`, so a private overlay's catalog is used where
        its examples directory is).  A table with an ``mcp`` section of its own is refused: it
        would class servers, and skip the catalog's status and data-tier rules, by hand; so is
        one whose ``reader_forbidden`` or ``broker_only`` leaves out a class the packaged table
        lists."""
        import yaml

        p = Path(path) if path else DEFAULT_CLASSES
        doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        if not isinstance(doc, Mapping):
            return cls(doc, source=str(p))
        if "mcp" in doc:
            raise SpecError(
                f"{p}: has an mcp section; MCP servers are classed only by the MCP catalog "
                "(its records' tools), so remove it (hnx mcp catalog classes shows the derived one)"
            )
        if p.resolve() != DEFAULT_CLASSES.resolve():
            packaged = yaml.safe_load(DEFAULT_CLASSES.read_text(encoding="utf-8")) or {}
            lost = sorted(
                set(packaged.get("reader_forbidden") or ()) - set(doc.get("reader_forbidden") or ())
            )
            if lost:
                raise SpecError(
                    f"{p}: reader_forbidden leaves out {lost}, which the packaged table forbids a "
                    "reader (a table may forbid more, never less)"
                )
            lost = sorted(
                set(packaged.get("broker_only") or ()) - set(doc.get("broker_only") or ())
            )
            if lost:
                raise SpecError(
                    f"{p}: broker_only leaves out {lost}, which the packaged table lets a profile "
                    "hold only through the broker (a table may forbid more, never less)"
                )
            # a forbidden class (reader_forbidden or broker_only) is never lost from a packaged
            # capability or tier: cap:dns classed read would let an actor hold it directly
            forbidden = set(packaged.get("reader_forbidden") or ()) | set(
                packaged.get("broker_only") or ()
            )
            for kind in ("capabilities", "tiers"):
                mine = doc.get(kind) if isinstance(doc.get(kind), Mapping) else {}
                for name, was in sorted((packaged.get(kind) or {}).items()):
                    lost = (
                        sorted((set(was or ()) & forbidden) - set(mine.get(name) or ()))
                        if name in mine
                        else []
                    )
                    if lost:
                        raise SpecError(
                            f"{p}: {kind} entry {name} leaves out {lost}, which the packaged "
                            "table classes it (a table may forbid more, never less; leave it "
                            "out and it is unclassified, which is refused)"
                        )
        from homelabnext.mcp import servers

        try:
            cat = servers.load_cached(catalog)
        except servers.ServerCatalogError as exc:
            raise SpecError(f"{p}: its mcp section comes from the MCP catalog: {exc}") from None
        return cls.from_catalog(cat, doc, str(p))

    @classmethod
    def from_catalog(
        cls, cat: Any, doc: Mapping[str, Any] | None = None, source: str | None = None
    ) -> ToolClasses:
        """The table ``doc`` (default: the packaged one) with its ``mcp`` section derived from the
        loaded catalog ``cat`` (:class:`homelabnext.mcp.servers.ServerCatalog`).  A catalog that
        is not sound (a record that fails its schema, an id that is not its file name, two
        records with one id) is refused: a grant judged against it could be judged against a
        shadow record."""
        import yaml

        from homelabnext.mcp import servers

        if doc is None:
            source = source or str(DEFAULT_CLASSES)
            doc = yaml.safe_load(DEFAULT_CLASSES.read_text(encoding="utf-8")) or {}
        bad = servers.integrity_problems(cat)
        if bad:
            more = f" (+{len(bad) - 5} more)" if len(bad) > 5 else ""
            raise SpecError(
                f"the MCP catalog {cat.root} is not valid, so no grant can be judged against it: "
                + "; ".join(bad[:5])
                + more
                + " (hnx mcp catalog check)"
            )
        review_policy = _review_policy(cat)
        # the table's broker_only, read once (a default read per record cost ~20 ms each)
        floor_only = list(doc.get("broker_only") or ()) or table_broker_only()
        meta = {
            sid: {
                "status": rec.get("status"),
                "reason": rec.get("reason"),
                "data_tier": rec.get("data_tier"),
                # the label of what it returns: its tlp, or what its data_tier allows
                "tlp": str(servers.record_label(rec)),
                "replaced_by": rec.get("replaced_by"),
                "internet": reaches_internet(rec),
                "acts_via": rec.get("acts_via"),
                "direct_reason": bool(rec.get("direct_reason")),
                # only a direct server's exception needs it, so only those are evaluated
                "human_approved": rec.get("acts_via") == "direct"
                and human_approved(rec, review_policy),
                # only the structural broker front, with current reviews, acts via the broker
                "broker_front": rec.get("acts_via") == "broker"
                and not servers.broker_front_problems(rec),
                "reviewed": rec.get("acts_via") == "broker" and reviews_current(rec, review_policy),
                # its declared classes are below their floor (servers.floor_problems): what it
                # declares is not what it does, so no grant of it is judged on what it declares
                "below_floor": bool(servers.floor_problems(rec, f"{sid}.yml", floor_only)),
            }
            for sid, rec in cat
        }
        return cls(
            {**doc, "mcp": cat.classes()},
            source=f"{source or 'tool classes'} + the MCP catalog {cat.root}",
            catalog=meta,
            catalog_source=f"the MCP catalog {cat.root}",
        )

    def classify(self, kind: str, name: str) -> tuple[str, ...] | None:
        """Classes of one grant, or ``None`` if the table does not know it."""
        return self.table[kind].get(name)


def _review_policy(cat: Any) -> Any:
    """The review policy beside the catalog (``review-policy.yml``), or None; an unreadable one is
    None too, so a human review counts only as ``kind: human`` from a non-``agent:`` identity
    (``hnx mcp catalog check`` reports the policy itself)."""
    from homelabnext.mcp import servers
    from homelabnext.reviews import ReviewError

    try:
        return servers.default_policy(cat)
    except (ReviewError, OSError):
        return None


def _evaluation(rec: Mapping[str, Any], review_policy: Any = None) -> Any:
    """The record's reviews judged against its current content and status."""
    from homelabnext.mcp import servers
    from homelabnext.reviews import evaluate

    return evaluate(
        rec.get("reviews"),
        author=rec.get("author"),
        digest=servers.record_digest(rec),
        artefact=servers.ARTEFACT,
        state=str(rec.get("status")),
        policy=review_policy,
    )


def human_approved(rec: Mapping[str, Any], review_policy: Any = None) -> bool:
    """The record carries a passing ``kind: human``, ``role: approve`` review of its current
    content (a review of an earlier content does not count), from a human reviewer of
    ``review_policy`` when one is given."""
    ev = _evaluation(rec, review_policy)
    return any(r.get("role") == "approve" and r.get("kind") == "human" for r in ev.current)


def reviews_current(rec: Mapping[str, Any], review_policy: Any = None) -> bool:
    """The record carries the reviews its status needs, all of its current content: with a review
    policy, what it asks of ``mcp-server.<status>``; without one, a current human approve."""
    if review_policy is None:
        return human_approved(rec, review_policy)
    ev = _evaluation(rec, review_policy)
    return not ev.problems and not ev.missing


def reaches_internet(rec: Mapping[str, Any]) -> bool:
    """A catalog record sends what it is given out of the lab: a hosted server (the vendor's), or
    one whose ``egress`` names ``internet``."""
    egress = rec.get("egress")
    return rec.get("runtime") == "hosted" or (isinstance(egress, list) and "internet" in egress)


@cache
def default_classes() -> ToolClasses:
    return ToolClasses.load()


def table_vocabulary(path: str | Path | None = None) -> list[str]:
    """The capability classes ``tool_classes.yml`` declares (without reading the catalog)."""
    import yaml

    doc = yaml.safe_load(Path(path or DEFAULT_CLASSES).read_text(encoding="utf-8")) or {}
    return sorted((doc.get("classes") or {}) if isinstance(doc, Mapping) else ())


def table_broker_only(path: str | Path | None = None) -> list[str]:
    """The classes ``tool_classes.yml`` lets a profile hold only through the broker."""
    if path is None:  # the packaged table never changes under a running process
        return list(_packaged_broker_only())
    return list(_broker_only_of(str(path)))


@cache
def _packaged_broker_only() -> tuple[str, ...]:
    return _broker_only_of(str(DEFAULT_CLASSES))


def _broker_only_of(path: str) -> tuple[str, ...]:
    import yaml

    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return tuple(sorted((doc.get("broker_only") or ()) if isinstance(doc, Mapping) else ()))


def table_capabilities(path: str | Path | None = None) -> list[str]:
    """The ``cap:`` ids ``tool_classes.yml`` classifies."""
    import yaml

    doc = yaml.safe_load(Path(path or DEFAULT_CLASSES).read_text(encoding="utf-8")) or {}
    caps = doc.get("capabilities") if isinstance(doc, Mapping) else None
    return sorted(caps or ())


def table_capability_classes(path: str | Path | None = None) -> dict[str, list[str]]:
    """The packaged table's classes of each ``cap:`` id it classifies."""
    import yaml

    doc = yaml.safe_load(Path(path or DEFAULT_CLASSES).read_text(encoding="utf-8")) or {}
    caps = doc.get("capabilities") if isinstance(doc, Mapping) else None
    return {str(k): list(v or ()) for k, v in (caps or {}).items()}


def server_label(meta: Mapping[str, Any]) -> tlp.Label:
    """The TLP label of what a catalog server returns, from its catalog entry (``tlp``, as
    :func:`homelabnext.mcp.servers.record_label` derived it), read as data; an entry without one
    reads from its ``data_tier`` the same way (``cloud-allowed``: clear; anything else: red)."""
    if meta.get("tlp") is not None:
        return tlp.read(meta["tlp"])
    return tier_label(meta.get("data_tier"))


def profile_ceiling(doc: Mapping[str, Any]) -> tlp.Label:
    """The TLP ceiling a profile *receives* data at (ADR-0033 decision 12): its declared
    ``tlp_ceiling`` (read as data: a value that is not a label is ``red``), else what its
    ``data_tier`` lets it receive (:func:`receive_ceiling`; ``clear`` for anything but
    ``local-only``, the reading that grants least)."""
    return receive_ceiling(doc.get("tlp_ceiling"), doc.get("data_tier"))


def actor_ceiling(doc: Mapping[str, Any]) -> tlp.Label:
    """The ceiling a profile receives data at when *granting* it data (a handoff's actor), read
    so that a bad value grants the least: the lower of what its ``data_tier`` lets it receive
    (``red`` for ``local-only``, ``clear`` for anything else, absent and unknown included) and its
    declared ``tlp_ceiling`` read strictly (:func:`homelabnext.tlp.parse_stored`).  A declared
    value that is not a canonical label is ``clear``.

    :func:`profile_ceiling` reads a declared value as data (``red`` when it is not a label), the
    most a profile can receive: right for *labelling* what it holds (:func:`held_label`), wrong
    for deciding what it may be sent, where a ``cloud-allowed`` actor declaring ``red``,
    ``TLP:RED`` or ``bogus`` would read as receiving ``red``."""
    tier = receive_ceiling(None, doc.get("data_tier"))
    raw = doc.get("tlp_ceiling")
    if raw is None:
        return tier
    try:
        declared = tlp.parse_stored(raw)
    except ValueError:
        return tlp.Label.CLEAR
    return min(declared, tier)


def held_label(doc: Mapping[str, Any]) -> tlp.Label:
    """The label of what a profile may hold, and so of anything it derives (ADR-0033 decision 4:
    derived data carries its strictest input): its receive ceiling (:func:`profile_ceiling`),
    since its context may carry anything up to it (pack, MCP tool output, memory).  A profile
    that declares neither a ``tlp_ceiling`` nor a known ``data_tier`` is ``red``: what it may
    have seen is unknown, and unknown data is ``red``."""
    if doc.get("tlp_ceiling") is None and doc.get("data_tier") not in DATA_TIERS:
        return tlp.Label.RED
    return profile_ceiling(doc)


def tlp_ceiling_problems(doc: Mapping[str, Any], who: str = "profile") -> list[str]:
    """A profile's declared ``tlp_ceiling`` is a canonical label that agrees with its
    ``data_tier`` (decision 12: ``local-only`` is above ``clear``, ``cloud-allowed`` is
    ``clear``)."""
    if doc.get("tlp_ceiling") is None:
        return []
    who = _shown(who)
    raw = doc["tlp_ceiling"]
    try:
        label = tlp.parse(raw)
    except ValueError:
        return [f"{who}: tlp_ceiling is not a TLP label (one of {', '.join(tlp.LABELS)})"]
    if raw != str(label):
        return [f"{who}: tlp_ceiling is not written as {str(label)!r}"]
    if doc.get("data_tier") is None:
        return []
    bad = tier_disagreement(doc.get("data_tier"), label, f"tlp_ceiling {label}")
    return [f"{who}: {bad}"] if bad else []


def grant_problems(
    grants: Mapping[str, Any],
    classes: ToolClasses | None = None,
    who: str = "profile",
    data_tier: str | None = None,
    tlp_ceiling: Any = None,
) -> list[str]:
    """MCP grants the catalog does not allow, for any profile (reader or actor): a server the
    catalog does not hold, a retired or draft one, a ``local-only`` server granted to a
    profile whose ``data_tier`` is ``cloud-allowed`` (its context may go to a cloud model), and,
    for a profile (``data_tier`` or ``tlp_ceiling`` given), a server whose ``tlp`` is above the
    profile's TLP ceiling (:func:`receive_ceiling`, ADR-0033 decision 12)."""
    classes = classes or default_classes()
    who = _shown(who)
    problems: list[str] = []
    for at, name in _entries(grants.get("mcp")):
        if classes.catalog is None:
            if classes.classify("mcp", name) is None:
                problems.append(
                    f"{who} names an unknown MCP server (mcp entry {at}), which is not in "
                    f"{classes.source} (grant a catalog id)"
                )
            continue
        meta = classes.catalog.get(name)
        if meta is None:
            problems.append(
                f"{who} names an unknown MCP server (mcp entry {at}), which is not in "
                f"{classes.catalog_source} (add a record, or grant a catalog id)"
            )
            continue
        status = meta.get("status")
        if status == "retired":
            problems.append(
                f"{who} is granted MCP server {name!r}, which is retired (its record's reason "
                "says why)"
            )
        elif status == "draft":
            problems.append(
                f"{who} is granted MCP server {name!r}, which is a draft (not reviewed; "
                "make it active first)"
            )
        elif status not in GRANTABLE:  # an allowlist: an unknown status is never grantable
            problems.append(
                f"{who} is granted MCP server {name!r}, whose status {status!r} is not "
                f"grantable (only {', '.join(GRANTABLE)})"
            )
        server_tier = meta.get("data_tier")
        if server_tier not in DATA_TIERS:
            problems.append(
                f"{who} is granted MCP server {name!r}, which declares no known data_tier "
                f"({server_tier!r}): what it returns could reach any model"
            )
        elif data_tier is not None and data_tier != "local-only" and server_tier == "local-only":
            problems.append(
                f"{who} may send its context to the cloud (its data_tier is not local-only) "
                f"but is granted MCP server {name!r}, whose data is local-only"
            )
        elif data_tier is not None or tlp_ceiling is not None:
            label = server_label(meta)
            ceiling = receive_ceiling(tlp_ceiling, data_tier)
            if label > ceiling:
                problems.append(
                    f"{who} is granted MCP server {name!r}, which returns data labelled {label}, "
                    f"above the profile's TLP ceiling {ceiling} (ADR-0033 decision 12)"
                )
    return problems


def grant_notes(
    grants: Mapping[str, Any], classes: ToolClasses | None = None, who: str = "profile"
) -> list[str]:
    """Warnings, not refusals: every granted MCP server that is ``deprecated``, and the server to
    grant instead (``replaced_by``).  The record's free-text ``reason`` is not repeated: it is
    a value, and a message reaches logs."""
    classes = classes or default_classes()
    who = _shown(who)
    out: list[str] = []
    for name in _names(grants.get("mcp")):
        meta = (classes.catalog or {}).get(name) or {}
        if meta.get("status") == "deprecated":
            instead = meta.get("replaced_by")
            out.append(
                f"{who} is granted MCP server {name!r}, which is deprecated (its record's reason "
                "says why)" + (f"; grant {instead!r} instead" if instead else "")
            )
    return out


def reader_problems(
    grants: Mapping[str, Any], classes: ToolClasses | None = None, who: str = "profile"
) -> list[str]:
    """Every grant a reader may not hold (empty list = an acceptable reader).

    ``grants`` has ``mcp``, ``capabilities`` and optionally ``tier``.
    """
    classes = classes or default_classes()
    who = _shown(who)
    problems: list[str] = []
    wanted: list[tuple[str, str, str, str]] = [
        *(("mcp", "mcp server", n, f"mcp entry {at}") for at, n in _entries(grants.get("mcp"))),
        *(("capabilities", "capability", n, f"capabilities entry {at}")
          for at, n in _entries(grants.get("capabilities"))),
    ]  # fmt: skip
    if grants.get("tier") is not None:
        wanted.append(("tiers", "tier", str(grants["tier"]), "its tier"))
    for kind, label, name, at in wanted:
        got = classes.classify(kind, name)
        if got is None:
            problems.append(
                f"{who} reads untrusted content but holds an unknown {label} ({at}), which is "
                f"not classified in {classes.source} (unknown is refused for a reader)"
            )
            continue
        bad = sorted(set(got) & classes.reader_forbidden)
        if bad:
            problems.append(
                f"{who} reads untrusted content but holds {label} {name!r} ({', '.join(bad)}): "
                "readers cannot act; split it into a reader and an actor"
            )
    return problems


def broker_problems(
    grants: Mapping[str, Any],
    classes: ToolClasses | None = None,
    who: str = "profile",
    direct: Iterable[str] | None = None,
) -> list[str]:
    """Rule ``actors-act-via-broker`` (checklist G-13, ADR-0030), for ANY profile: every grant
    that would let it act (a ``broker_only`` class) other than through the broker.

    ``grants`` has ``mcp``, ``capabilities`` and optionally ``tier``.  ``direct`` is the ceiling
    policy's ``direct_mcp`` for this profile (:meth:`CeilingPolicy.direct_mcp`); ``None`` (no
    policy at hand) allows no ``acts_via: direct`` server.  An MCP server the catalog does not
    hold is refused here too (as an unknown capability or tier is): unknown is never assumed not
    to act, so this rule fails closed on its own, whichever rules a lint runs.
    """
    classes = classes or default_classes()
    who = _shown(who)
    only = classes.broker_only
    problems: list[str] = []
    for at, name in _entries(grants.get("mcp")):
        got = classes.classify("mcp", name)
        if got is None:
            problems.append(
                f"{who} is granted an unknown MCP server (mcp entry {at}), which is not in the "
                "catalog (unknown is never assumed not to act)"
            )
            continue
        acting = sorted(set(got) & only)
        record = (classes.catalog or {}).get(name) or {}
        # a broker claim is judged by the broker front's own test below, not by the floor
        if record.get("below_floor") and record.get("acts_via") != "broker":
            problems.append(
                f"{who} is granted MCP server {name!r}, whose record declares its tools below "
                "their class floor (hnx mcp catalog check says which): agents act only through "
                "the broker"
            )
            continue
        if not acting:
            continue
        meta = (classes.catalog or {}).get(name)
        if meta is None:
            problems.append(
                f"{who} is granted MCP server {name!r} ({', '.join(acting)}), and no catalog "
                "record says how it acts (acts_via): agents act only through the broker"
            )
            continue
        via = meta.get("acts_via")
        if via == "broker":
            if not meta.get("broker_front"):
                problems.append(
                    f"{who} is granted MCP server {name!r} ({', '.join(acting)}), which says "
                    "acts_via: broker but is not the broker's own MCP front (hnx-broker, "
                    "exactly its tools): agents act only through the broker"
                )
            elif not meta.get("reviewed"):
                problems.append(
                    f"{who} is granted MCP server {name!r} ({', '.join(acting)}), the broker's "
                    "front, whose record lacks current reviews: a change to it is reviewed "
                    "before an agent holds it"
                )
            continue
        if via != "direct":
            problems.append(
                f"{who} is granted MCP server {name!r} ({', '.join(acting)}), whose record "
                "does not say acts_via: broker: agents act only through the broker"
            )
            continue
        missing = []
        if not meta.get("direct_reason"):
            missing.append("a direct_reason on its record")
        if not meta.get("human_approved"):
            missing.append("a current human approve review on its record")
        if direct is None:
            missing.append(
                "a ceiling policy listing it in direct_mcp for this profile (none given)"
            )
        elif name not in set(direct):
            missing.append("the ceiling policy's direct_mcp entry for this profile")
        if missing:
            problems.append(
                f"{who} is granted MCP server {name!r} ({', '.join(acting)}), which acts "
                f"directly (acts_via: direct) without {' and '.join(missing)}: agents act only "
                "through the broker"
            )
    caps = set(_names(grants.get("capabilities")))
    for at, name in _entries(grants.get("capabilities")):
        if name == BROKER_CAPABILITY:
            continue
        got = classes.classify("capabilities", name)
        if got is None:  # unknown is never assumed not to act (the tier rule's own wording)
            problems.append(
                f"{who} holds an unknown capability (capabilities entry {at}), which is not "
                f"classified in {classes.source} (unknown is never assumed not to act)"
            )
            continue
        acting = sorted(set(got) & only)
        if acting:
            problems.append(
                f"{who} holds capability {name!r} ({', '.join(acting)}): agents act only "
                f"through the broker; {BROKER_CAPABILITY} is the one acting capability (ask it "
                "for a named action)"
            )
    if grants.get("tier") is not None:
        tier = str(grants["tier"])
        got = classes.classify("tiers", tier)
        if got is None:
            problems.append(
                f"{who} holds an unknown tier (its tier), which is not classified in "
                f"{classes.source} (unknown is never assumed not to act)"
            )
        elif set(got) & only and BROKER_CAPABILITY not in caps:
            problems.append(
                f"{who} holds tier {tier!r} ({', '.join(sorted(set(got) & only))}) without "
                f"{BROKER_CAPABILITY}: an acting tier acts only through the broker"
            )
    return problems


def is_reader(doc: Mapping[str, Any]) -> bool:
    """A profile or spec reads untrusted content unless it says ``reads_untrusted: false``."""
    return doc.get("reads_untrusted", True) is not False


def profile_problems(
    doc: Mapping[str, Any],
    classes: ToolClasses | None = None,
    policy: Any = None,
    rules: Iterable[str] = RULES,
) -> list[str]:
    """Catalog problems (:func:`grant_problems`, every profile), reader problems (readers) and
    broker problems (:func:`broker_problems`, every profile) for any agent-profile shape: a spec,
    a compiled ``agent/profile`` (grants under ``grants``) or the lean ``platform/agent_profile``
    (``mcp``/``capabilities`` at the top).  ``policy`` (a :class:`CeilingPolicy`) supplies the
    profile's ``direct_mcp``; without one no ``acts_via: direct`` server is allowed.  With a
    policy the catalog and reader rules also apply its pins: a profile the policy marks as a
    reader is judged as one whatever it declares (and declaring ``reads_untrusted: false`` is a
    problem), and, for a profile it has an entry for, its attestations (``data_tier``,
    ``model_role``, ``tlp_ceiling``, local-only and internet servers) must hold.  This is the one place those rules live, so ``hnx agent
    lint --policy``, ``verify_profile`` and the client render agree.  ``rules`` picks
    :data:`READERS` (catalog and reader rules) and/or :data:`BROKER`.
    """
    if "reads_untrusted" in doc and not isinstance(doc["reads_untrusted"], bool):
        return ["reads_untrusted must be true or false"]
    grants = doc.get("grants") if isinstance(doc.get("grants"), Mapping) else doc
    who = str(doc.get("id", "profile"))
    tier = doc.get("data_tier") if isinstance(doc.get("data_tier"), str) else None
    problems: list[str] = []
    if READERS in rules:
        problems += tlp_ceiling_problems(doc, who)
        problems += grant_problems(grants, classes, who, tier, doc.get("tlp_ceiling"))
        pinned = policy is not None and policy.requires_reader(who)
        if pinned and doc.get("reads_untrusted") is False:
            problems.append(
                f"{policy.source} marks {who} as reading untrusted content "
                "but the profile says reads_untrusted: false"
            )
        if pinned or is_reader(doc):
            problems += reader_problems(grants, classes, who)
        if policy is not None and policy.covers(who):  # no entry: verify refuses it anyway
            problems += policy.attestation_problems(
                who, doc.get("data_tier"), doc.get("model_role"), grants.get("mcp") or (),
                classes, doc.get("tlp_ceiling"),
            )  # fmt: skip
    if BROKER in rules:
        direct = policy.direct_mcp(who) if policy is not None else None
        problems += broker_problems(grants, classes, who, direct)
    return problems


def manifest_problems(
    doc: Mapping[str, Any],
    classes: ToolClasses | None = None,
    policy: Any = None,
    rules: Iterable[str] = RULES,
) -> list[str]:
    """A context manifest's ``tools`` (MCP servers) must be grantable catalog servers that act,
    if at all, through the broker (a manifest is bound to a persona, not to a profile, so no
    policy names a direct exception for it); and a manifest with any ``source: input`` section
    feeds untrusted content to its agent, so its tools obey the reader rule too.  The reader rule
    also refuses a ``source: input`` section declared ``tier: stable``
    (:func:`stable_input_problems`) and a delimiter that cannot fence input
    (:func:`~homelabnext.agent.pack.delimiter_problems`).  ``start_session`` refuses both too, so
    the ``sessions`` lint rule reports them again for each profile the manifest names."""
    from .pack import delimiter_problems

    sections = doc.get("sections") or []
    who = f"manifest {doc.get('id', '?')}"
    tools = {"mcp": doc.get("tools") or []}
    problems: list[str] = []
    if READERS in rules:
        problems += [f"{who}: {p}" for p in stable_input_problems(doc) + delimiter_problems(doc)]
        problems += grant_problems(tools, classes, who)
        if any(isinstance(s, Mapping) and s.get("source") == "input" for s in sections):
            problems += reader_problems(tools, classes, who)
    if BROKER in rules:
        problems += broker_problems(tools, classes, who)
    return problems


def stable_input_problems(doc: Mapping[str, Any]) -> list[str]:
    """A ``source: input`` section declared ``tier: stable``, one problem each.  A stable section
    is fenced without the per-pack nonce and its text is not escaped, because stable text comes
    from the manifest; untrusted input there could forge any section, ``instructions [stable]``
    included.  :func:`manifest_problems` (rule ``readers``), ``session_problems`` and
    ``assemble_pack`` all refuse it."""
    sections = doc.get("sections") if isinstance(doc, Mapping) else None
    return [
        f"section {s.get('name')!r}: a source: input section cannot be tier: stable (stable "
        "sections are not nonce-fenced or escaped; use session or volatile)"
        for s in (sections if isinstance(sections, list) else ())
        if isinstance(s, Mapping) and s.get("source") == "input" and s.get("tier") == "stable"
    ]


def doc_notes(doc: Mapping[str, Any], classes: ToolClasses | None = None) -> list[str]:
    """:func:`grant_notes` for a profile (any shape) or a context manifest (its ``tools``)."""
    if _kind(doc) == "manifest":
        return grant_notes({"mcp": doc.get("tools") or []}, classes, f"manifest {doc.get('id')}")
    grants = doc.get("grants") if isinstance(doc.get("grants"), Mapping) else doc
    return grant_notes(grants, classes, str(doc.get("id", "profile")))


def _names(raw: Any) -> list[str]:
    return [n for _, n in _entries(raw)]


def _entries(raw: Any) -> list[tuple[int, str]]:
    """``(position, name)`` of each distinct name of a grant list, by name; the position (from
    1, the first occurrence) is how a message points at a name it may not quote."""
    if raw is None:
        return []
    if isinstance(raw, str) or not isinstance(raw, Iterable):
        return [(1, str(raw))]
    first: dict[str, int] = {}
    for i, x in enumerate(raw, 1):
        first.setdefault(str(x), i)
    return sorted(((i, n) for n, i in first.items()), key=lambda e: e[1])


def _shown(who: str) -> str:
    """A profile or manifest label as a message may print it: ``profile``/``manifest`` with an id
    that is an id (:data:`_ID`), else the kind alone (the id is not a name, so not quoted)."""
    from homelabnext.mcp.credentials import looks_secret

    kind, _, ident = who.rpartition(" ")
    if _ID.fullmatch(ident) and len(ident) <= 80 and not looks_secret(ident.split(":")[-1]):
        return who
    return f"{kind or 'a profile'} whose id is not an id"


# ---------------------------------------------------------------- repository lint
_SKIP_PARTS = {
    "negative",
    "_frozen",
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    ".venv-ci",
    "venv",
}
_SUFFIXES = {".json", ".yml", ".yaml"}


def _candidates(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    import subprocess

    try:
        out = subprocess.run(
            [
                "git",
                "-C",
                str(path),
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            capture_output=True,
            check=False,
        )
        names = out.stdout.decode().split("\0") if out.returncode == 0 else None
    except OSError:
        names = None
    files = [path / n for n in names if n] if names is not None else list(path.rglob("*"))
    return sorted(
        f
        for f in files
        if f.suffix in _SUFFIXES
        and f.is_file()
        and not _SKIP_PARTS & set(f.relative_to(path).parts)
    )


def _kind(doc: Any) -> str | None:
    if not isinstance(doc, Mapping):
        return None
    pid = doc.get("id")
    granted = any(k in doc for k in ("grants", "mcp", "capabilities", "tier"))
    if isinstance(pid, str) and pid.startswith("profile:") and granted:
        return "profile"
    if isinstance(doc.get("sections"), list) and "tools" in doc and "persona" in doc:
        return "manifest"
    return None


def lint_paths(
    paths: Iterable[str | Path],
    classes: ToolClasses | None = None,
    notes: list[tuple[str, str]] | None = None,
    *,
    policy: Any = None,
    rules: Iterable[str] = RULES,
    by_rule: dict[str, list[tuple[str, str]]] | None = None,
) -> tuple[list[tuple[str, str]], dict[str, int]]:
    """Apply the reader rule and the broker rule (``rules``: :data:`RULES`) to every agent
    profile (spec, compiled or lean runtime view) and every context manifest found under
    ``paths`` (files, or directories searched through git); ``policy`` supplies each profile's
    ``direct_mcp`` (without one no ``acts_via: direct`` server is allowed); ``by_rule``, when
    given, receives each rule's problems (one walk of the tree serves every rule).

    :data:`SESSIONS` pairs each manifest with the profiles its ``profiles`` names and reports what
    ``start_session`` would refuse (:func:`homelabnext.agent.access.session_problems`) for every
    linted profile of that id, and a named profile no linted file has; a manifest that names no
    profile is a note (it is checked only when a session starts).

    Returns ``([(file, problem)], {"profile": n, "manifest": m})``; ``notes``, when given, receives
    ``(file, warning)`` for every deprecated grant (:func:`grant_notes`).  Schema negatives and frozen
    baselines are skipped; a named file that cannot be parsed is a problem, a discovered one is
    not (it is not an agent document).
    """
    import json

    import yaml

    rules = tuple(rules)
    problems: list[tuple[str, str]] = []
    counts = {"profile": 0, "manifest": 0}
    found: dict[str, list[tuple[Path, Mapping[str, Any]]]] = {"profile": [], "manifest": []}
    for raw in paths:
        root = Path(raw)
        if not root.exists():
            problems.append((str(root), "no such file or directory"))
            continue
        for f in _candidates(root):
            try:
                text = f.read_text(encoding="utf-8")
                docs = [json.loads(text)] if f.suffix == ".json" else list(yaml.safe_load_all(text))
            except (OSError, ValueError, yaml.YAMLError) as exc:
                if root.is_file():
                    from homelabnext.mcp.credentials import reason

                    problems.append((str(f), f"cannot parse: {reason(exc)}"))
                continue
            for doc in docs:
                kind = _kind(doc)
                if kind is None:
                    continue
                counts[kind] += 1
                found[kind].append((f, doc))
                check = profile_problems if kind == "profile" else manifest_problems
                for rule in (r for r in rules if r != SESSIONS):  # one walk, each under its rule
                    got = [(str(f), p) for p in check(doc, classes, policy, (rule,))]
                    problems += got
                    if by_rule is not None:
                        by_rule.setdefault(rule, []).extend(got)
                if notes is not None:
                    notes += [(str(f), n) for n in doc_notes(doc, classes)]
    if SESSIONS in rules:
        got, pair_notes = pair_problems(found["manifest"], found["profile"])
        problems += got
        if by_rule is not None:
            by_rule.setdefault(SESSIONS, []).extend(got)
        if notes is not None:
            notes += pair_notes
    return problems, counts


def session_view(doc: Mapping[str, Any]) -> dict[str, Any]:
    """What :func:`homelabnext.agent.access.session_problems` reads of any agent-profile shape (a
    spec, a compiled ``agent/profile``, the lean ``platform/agent_profile``)."""
    grants = doc.get("grants") if isinstance(doc.get("grants"), Mapping) else doc
    view = {k: doc[k] for k in ("id", "persona", "reads_untrusted", "memory_scopes") if k in doc}
    view["grants"] = {"mcp": list(grants.get("mcp") or [])}
    return view


def pair_problems(
    manifests: Iterable[tuple[Path, Mapping[str, Any]]],
    profiles: Iterable[tuple[Path, Mapping[str, Any]]],
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """``(problems, notes)`` of :data:`SESSIONS`: every manifest against every profile of each id
    its ``profiles`` names (each problem is one ``start_session`` would refuse the pair on); a
    named id no profile has is a problem, a manifest naming none a note."""
    from .access import session_problems

    by_id: dict[str, list[tuple[Path, Mapping[str, Any]]]] = {}
    for f, doc in profiles:
        by_id.setdefault(str(doc.get("id")), []).append((f, doc))
    problems: list[tuple[str, str]] = []
    notes: list[tuple[str, str]] = []
    for f, man in manifests:
        who = f"manifest {man.get('id', '?')}"
        named = man.get("profiles")
        if not isinstance(named, list) or not named:
            why = f"{who} names no profiles, so it is paired with one only when a session starts"
            notes.append((str(f), why + " (name them in its profiles)"))
            continue
        for pid in named:
            pid = str(pid)
            shown = pid if _ID.fullmatch(pid) else "a profile"
            if pid not in by_id:
                why = f"{who} names {shown}, which no linted profile has"
                problems.append((str(f), why + " (lint the manifest with its profiles)"))
                continue
            for pf, doc in by_id[pid]:
                problems += [
                    (str(f), f"{who} with {shown} ({pf}): {p}")
                    for p in session_problems(man, session_view(doc))
                ]
    return problems, notes
