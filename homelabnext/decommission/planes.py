# SPDX-License-Identifier: Apache-2.0
"""The planes.  Each is a read-only probe ``(Target, Adapters) -> Result`` registered by name.

Order matters only for ``claimed``: the dedicated file planes (inventory, playbooks, iac) record
the paths they reported so the generic ``live-refs`` plane does not report them twice.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any

import yaml

from .adapters import Adapters, SnapshotList
from .model import Result, Status, Target, Unreachable, term_pattern

Probe = Callable[[Target, Adapters], Result]
PLANES: dict[str, Probe] = {}
#: planes whose target is a module, not a guest: ``hnx decommission check --module ID`` runs them
#: (homelabnext.decommission.contributions); a manifest's ``lifecycle.remove.audit`` may name them
MODULE_PLANES = frozenset({"contributions"})

# A mention in these is history, not live config: a human decides, the audit does not fail.
NARRATIVE_SUFFIXES = (".md", ".rst", ".txt", ".adoc")
HISTORY_PARTS = ("adr", "history", "handovers", "evidence", "changelog", "archive")
COMMENT_PREFIXES = ("#", "//", ";", "--", "<!--")


def plane(name: str) -> Callable[[Probe], Probe]:
    def deco(fn: Probe) -> Probe:
        PLANES[name] = fn
        return fn

    return deco


def _skip(name: str, why: str) -> Result:
    return Result(name, Status.SKIP, why)


def _verdict(name: str, hits: list[str], clean: str, remnant: str) -> Result:
    return (
        Result(name, Status.REMNANT, remnant, hits) if hits else Result(name, Status.CLEAN, clean)
    )


def _parts(rel: str) -> list[str]:
    return [p.lower() for p in PurePosixPath(rel).parts]


# ---------------------------------------------------------------- file planes


def _is_inventory(rel: str) -> bool:
    parts = _parts(rel)
    return any(p in ("inventory", "inventories", "host_vars", "group_vars") for p in parts[:-1])


@plane("inventory")
def inventory(t: Target, a: Adapters) -> Result:
    if a.tree is None:
        return _skip("inventory", "no source tree configured")
    hits: list[str] = []
    notes: list[str] = []  # comment lines: history, a human decides
    for rel, text in a.tree.files():
        if not _is_inventory(rel):
            continue
        hv = _host_vars_guest(rel)
        if hv is not None and hv.lower() == t.name.lower():
            hits.append(f"{rel}: host_vars file for the guest")
            a.claimed.add(rel)
            continue
        for no, line in enumerate(text.splitlines(), 1):
            if t.matches(line):
                bucket = notes if line.lstrip().startswith(COMMENT_PREFIXES) else hits
                bucket.append(f"{rel}:{no}: {line.strip()[:100]}")
                a.claimed.add(rel)
    if not hits and notes:
        return Result("inventory", Status.REVIEW, "only comments in inventory files name it", notes)
    return _verdict(
        "inventory", hits + notes, "no inventory or host_vars entry", "still in the inventory"
    )


def _plays(text: str) -> list[dict] | None:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    return [p for p in doc if isinstance(p, dict)] if isinstance(doc, list) else None


def _host_tokens(value: Any) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return [tok for i in items for tok in re.split(r"[:,]", str(i)) if tok]


@plane("playbooks")
def playbooks(t: Target, a: Adapters) -> Result:
    """Plays that target the guest, and imports in the deploy chain that no longer resolve."""
    if a.tree is None:
        return _skip("playbooks", "no source tree configured")
    files = dict(a.tree.files())
    importers: dict[str, list[str]] = {}
    broken: list[tuple[str, str]] = []
    pbs: dict[str, list[dict]] = {}
    for rel, text in files.items():
        if not rel.endswith((".yml", ".yaml")) or _is_inventory(rel) or "tasks" in _parts(rel):
            continue
        plays = _plays(text)
        if plays is None or not any("hosts" in p or "import_playbook" in p for p in plays):
            continue
        pbs[rel] = plays
        for p in plays:
            if "import_playbook" in p:
                target = posixpath.normpath(
                    posixpath.join(posixpath.dirname(rel), str(p["import_playbook"]))
                )
                importers.setdefault(target, []).append(rel)
                if target not in files:
                    broken.append((rel, str(p["import_playbook"])))
    hits: list[str] = []
    for rel, plays in pbs.items():
        for p in plays:
            if any(tok.lower() == t.name.lower() for tok in _host_tokens(p.get("hosts", ""))):
                via = importers.get(rel)
                note = f" (imported by {', '.join(sorted(via))})" if via else " (in no chain)"
                hits.append(f"{rel}: play targets the guest{note}")
                a.claimed.add(rel)
    for rel, imp in broken:
        if t.matches(imp) or t.matches(rel):
            hits.append(f"{rel}: import_playbook {imp!r} does not resolve")
            a.claimed.add(rel)
    res = _verdict("playbooks", hits, "no play targets the guest", "playbook(s) still target it")
    other = [
        f"{r}: import_playbook {i!r} does not resolve" for r, i in broken if r not in a.claimed
    ]
    if other and res.status is Status.CLEAN:
        return Result("playbooks", Status.INFO, "broken imports unrelated to the guest", other)
    return res


def _blocks(rel: str, text: str) -> list[str]:
    """Terraform files are split per top-level block so two resources in one file stay apart."""
    if rel.endswith(".tf"):
        parts = re.split(r"(?m)^(?=resource\s|module\s|data\s)", text)
        return [p for p in parts if p.strip()]
    return [text]


@plane("iac")
def iac(t: Target, a: Adapters) -> Result:
    """IaC definitions.  A vmid that is now another live resource's is INFO: never delete by id."""
    if a.tree is None:
        return _skip("iac", "no source tree configured")
    hits: list[str] = []
    reused: list[str] = []
    for rel, text in a.tree.files():
        if not rel.endswith((".tf", ".tfvars", ".yml", ".yaml", ".json", ".hcl")):
            continue
        if _is_inventory(rel) or ("playbook" in rel.lower()):
            continue
        for block in _blocks(rel, text):
            named = t.matches(block)
            if named:
                hits.append(f"{rel}: defines/mentions {named!r}")
                a.claimed.add(rel)
            elif t.vmid is not None and re.search(rf"(?m)\bvmid\"?\s*[=:]\s*\"?{t.vmid}\b", block):
                reused.append(f"{rel}: vmid {t.vmid} belongs to a different live resource")
    if hits:
        res = Result("iac", Status.REMNANT, "still defined in IaC", hits)
        res.items += [f"INFO {r}" for r in reused]
        return res
    if reused:
        return Result(
            "iac",
            Status.INFO,
            "no definition by name; the vmid was reused. Do NOT delete by id alone",
            reused,
        )
    return Result("iac", Status.CLEAN, "no IaC definition")


def _classify(rel: str, line: str) -> str:
    parts = _parts(rel)
    if rel.lower().endswith(NARRATIVE_SUFFIXES) or any(
        p.startswith(h) for p in parts for h in HISTORY_PARTS
    ):
        return "narrative"
    if line.lstrip().startswith(COMMENT_PREFIXES):
        return "comment"
    return "live"


@plane("live-refs")
def live_refs(t: Target, a: Adapters) -> Result:
    """Everything else that names the guest.  Live config fails; comments/narrative need a look."""
    if a.tree is None:
        return _skip("live-refs", "no source tree configured")
    live: list[str] = []
    soft: list[str] = []
    for rel, text in a.tree.files():
        if rel in a.claimed:
            continue
        for no, line in enumerate(text.splitlines(), 1):
            if not t.matches(line):
                continue
            kind = _classify(rel, line)
            (live if kind == "live" else soft).append(f"{rel}:{no}: [{kind}] {line.strip()[:100]}")
    if live:
        return Result("live-refs", Status.REMNANT, "live code/config still names it", live + soft)
    if soft:
        return Result(
            "live-refs", Status.REVIEW, "only comments or narrative docs mention it", soft
        )
    return Result("live-refs", Status.CLEAN, "no code, config or doc names it")


# ---------------------------------------------------------------- hypervisor planes


def _hv(name: str, a: Adapters, t: Target, fn: Callable[[Any], Result]) -> Result:
    if a.hypervisor is None:
        return _skip(name, "no hypervisor adapter configured")
    if t.vmid is None:
        return _skip(name, "no vmid given; cannot probe the hypervisor")
    try:
        return fn(a.hypervisor)
    except Unreachable as exc:
        return _skip(name, f"unreachable: {exc}")


@plane("hv-config")
def hv_config(t: Target, a: Adapters) -> Result:
    def probe(hv: Any) -> Result:
        cfg = hv.guest_config(t.vmid)
        if cfg is None:
            return Result("hv-config", Status.CLEAN, f"no guest config for vmid {t.vmid}")
        return Result("hv-config", Status.REMNANT, "guest config still exists", [f"vmid {t.vmid}"])

    return _hv("hv-config", a, t, probe)


@plane("hv-firewall")
def hv_firewall(t: Target, a: Adapters) -> Result:
    return _hv(
        "hv-firewall",
        a,
        t,
        lambda hv: _verdict(
            "hv-firewall",
            hv.firewall_files(t.vmid),
            "no per-guest firewall file",
            "dead firewall file",
        ),
    )


def _token_pattern(term: str) -> re.Pattern[str]:
    """``term`` inside a file or volume NAME: ``gpu-host-01-user-data.yaml`` and
    ``retired-gpu-host-01-disk0`` match ``gpu-host-01``; ``gpu-host-010-x`` and ``gpu-host-01-2`` do
    not (the plain word rule stops at ``-``, which is the point of a name like this one)."""
    return re.compile(
        r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9]|-\d|\.\d)", re.IGNORECASE
    )


def _name_hits(names: list[str], t: Target, a: Adapters) -> tuple[list[str], list[str]]:
    """``(hits, ambiguous)``: names carrying the guest's name or alias (not its IPs).  A name
    that also carries a longer known guest's name (``app-core-db`` for target ``app-core``) is
    ambiguous: review it, never delete it."""
    keys = [k for k in (t.name, *t.aliases) if k]
    others = [g for g in _known_guests(t, a) if any(g.lower().startswith(k.lower()) for k in keys)]
    hits: list[str] = []
    ambiguous: list[str] = []
    for n in names:
        if not any(_token_pattern(k).search(n) for k in keys):
            continue
        owners = sorted(g for g in others if _token_pattern(g).search(n))
        if owners:
            ambiguous.append(f"{AMBIGUOUS} {n}: may belong to guest {', '.join(owners)}")
        else:
            hits.append(n)
    return hits, ambiguous


def _named_result(name: str, hits: list[str], amb: list[str], clean: str, bad: str) -> Result:
    if hits:
        return Result(name, Status.REMNANT, bad, hits + amb)
    if amb:
        return Result(name, Status.REVIEW, "ambiguous: may be another guest's", amb)
    return Result(name, Status.CLEAN, clean)


@plane("hv-volumes")
def hv_volumes(t: Target, a: Adapters) -> Result:
    """Disks and backups by vmid, plus any volume whose NAME carries the guest's name: a renamed
    keep-for-a-week disk (``retired-<name>-disk0``) is still a remnant until somebody destroys it."""

    def probe(hv: Any) -> Result:
        by_id = list(hv.volumes(t.vmid))
        hits, amb = _name_hits([v for v in hv.all_volumes() if v not in by_id], t, a)
        named = [f"{v} [renamed volume carries the guest name]" for v in hits]
        return _named_result(
            "hv-volumes",
            by_id + named,
            amb,
            "no disks or volumes left",
            "orphan disk(s)/volume(s)",
        )

    return _hv("hv-volumes", a, t, probe)


def _in_backup_job(job: dict[str, Any], vmid: int) -> bool:
    """A job lists vmids, or is an ``all`` job minus its ``exclude`` list."""
    if job.get("all"):
        return vmid not in job.get("exclude", [])
    return vmid in job.get("vmids", [])


@plane("hv-backup")
def hv_backup(t: Target, a: Adapters) -> Result:
    return _hv(
        "hv-backup",
        a,
        t,
        lambda hv: _verdict(
            "hv-backup",
            [j.get("id", "?") for j in hv.backup_jobs() if _in_backup_job(j, t.vmid)],
            "in no backup job",
            "still a member of backup job(s)",
        ),
    )


@plane("hv-ha")
def hv_ha(t: Target, a: Adapters) -> Result:
    return _hv(
        "hv-ha",
        a,
        t,
        lambda hv: _verdict(
            "hv-ha",
            [s for s in hv.ha_resources() if re.fullmatch(rf"(vm|ct):{t.vmid}", s)],
            "not an HA resource",
            "still an HA resource",
        ),
    )


@plane("hv-mapping")
def hv_mapping(t: Target, a: Adapters) -> Result:
    """PCI/USB resource mappings.  REMNANT: the target was the only user, or the description or
    id names the target.  A mapping nobody uses is INFO (orphaned), never a failure by itself."""

    def probe(hv: Any) -> Result:
        remnants: list[str] = []
        orphans: list[str] = []
        for m in hv.mappings():
            mid = str(m.get("id", "?"))
            users = {int(u) for u in m.get("users", [])}
            desc = str(m.get("description", ""))
            why = None
            if t.matches(desc) or any(_token_pattern(k).search(mid) for k in (t.name, *t.aliases)):
                why = "names the guest"
            elif t.vmid is not None and users == {t.vmid}:
                why = f"only user was vmid {t.vmid}"
            if why:
                remnants.append(f"{mid}: {why}")
            elif not users:
                orphans.append(f"{mid}: orphaned mapping (no VM uses it)")
        if remnants:
            return Result("hv-mapping", Status.REMNANT, "mapping(s) remain", remnants + orphans)
        if orphans:
            return Result(
                "hv-mapping", Status.INFO, "orphaned mapping(s), not the guest's", orphans
            )
        return Result("hv-mapping", Status.CLEAN, "no mapping names or solely serves the guest")

    return _hv("hv-mapping", a, t, probe)


@plane("hv-snippets")
def hv_snippets(t: Target, a: Adapters) -> Result:
    def probe(hv: Any) -> Result:
        hits, amb = _name_hits(hv.snippets(), t, a)
        return _named_result(
            "hv-snippets", hits, amb, "no cloud-init snippet names it", "orphaned snippet file(s)"
        )

    return _hv("hv-snippets", a, t, probe)


# ---------------------------------------------------------------- roster planes


def _roster(name: str, ad: SnapshotList | None, t: Target, clean: str, bad: str) -> Result:
    if ad is None:
        return _skip(name, "no adapter configured")
    try:
        entries = ad.entries()
    except Unreachable as exc:
        return _skip(name, f"unreachable: {exc}")
    hits = [str(e) for e in entries if t.matches(str(e))]
    return _verdict(name, hits, clean, bad)


@plane("siem-roster")
def siem_roster(t: Target, a: Adapters) -> Result:
    return _roster(
        "siem-roster", a.siem, t, "no telemetry agent registered", "agent still registered"
    )


@plane("monitoring")
def monitoring(t: Target, a: Adapters) -> Result:
    return _roster(
        "monitoring", a.monitoring, t, "no monitoring target", "still a monitoring target"
    )


def _secret_key_pattern(term: str) -> re.Pattern[str]:
    """``app-core`` as a secret-name prefix: ``app_core`` or ``app_core_<word>``, never inside
    another word (``myapp_core_token``) or a numbered sibling (``app_core_2_db_password``).
    Names are compared with ``-`` and ``.`` folded to ``_``, the way secret variables spell
    guest names."""
    key = re.escape(_fold(term))
    return re.compile(r"(?<![a-z0-9_])" + key + r"(?![a-z0-9]|_\d)")


def _fold(s: str) -> str:
    return s.lower().replace("-", "_").replace(".", "_")


def _host_vars_guest(rel: str) -> str | None:
    """The guest a host_vars path names: ``host_vars/app.yml`` and ``host_vars/app/main.yml``
    both name ``app``."""
    raw = PurePosixPath(rel).parts
    low = [p.lower() for p in raw]
    if "host_vars" not in low:
        return None
    i = low.index("host_vars")
    if i + 1 >= len(raw):
        return None
    name = raw[i + 1]
    return PurePosixPath(name).stem if i + 2 == len(raw) else name


def _known_guests(t: Target, a: Adapters) -> set[str]:
    """Other guests that exist: the snapshot's ``guests`` plus the tree's host_vars stems."""
    known = set(a.known_guests)
    if a.tree is not None:
        for rel, _ in a.tree.files():
            g = _host_vars_guest(rel)
            if g:
                known.add(g)
    own = {_fold(k) for k in (t.name, *t.aliases) if k}
    return {g for g in known if _fold(g) not in own}


AMBIGUOUS = "AMBIGUOUS"  # item prefix: may belong to another guest, so review it, never delete


@plane("secret-names")
def secret_names(t: Target, a: Adapters) -> Result:
    """Secret-store variable NAMES only.  ``app-core`` (or an ``--alias``) also matches
    ``app_core_password``, and is word-bounded like every other plane.  The prefix is still
    ambiguous (key ``app`` matches ``app_core_password``), so a name that also belongs to
    another known guest is reported ``AMBIGUOUS`` (review), never as a name to delete."""
    if a.secrets is None:
        return _skip("secret-names", "no adapter configured")
    try:
        names = [str(n) for n in a.secrets.entries()]
    except Unreachable as exc:
        return _skip("secret-names", f"unreachable: {exc}")
    keys = [(_fold(k), _secret_key_pattern(k)) for k in (t.name, *t.aliases) if k]
    others = {g: _secret_key_pattern(g) for g in _known_guests(t, a)}
    hits: list[str] = []
    ambiguous: list[str] = []
    for n in names:
        f = _fold(n)
        matched = [len(k) for k, p in keys if p.search(f)]
        if not matched:
            continue
        # a name belongs to the most specific key: another guest owns it only when its key is
        # longer than every target key that matched (key `app` vs guest `app-core`), never when
        # it is shorter (target `app-core` vs guest `app`: `app_core_*` is the target's own)
        owners = sorted(
            g for g, p in others.items() if p.search(f) and len(_fold(g)) > max(matched)
        )
        if owners:
            ambiguous.append(f"{AMBIGUOUS} {n}: may belong to guest {', '.join(owners)}")
        else:
            hits.append(n)
    if hits:
        return Result("secret-names", Status.REMNANT, "secret name(s) remain", hits + ambiguous)
    if ambiguous:
        return Result(
            "secret-names", Status.REVIEW, "ambiguous: name(s) may be another guest's", ambiguous
        )
    return _verdict("secret-names", [], "no secret named for it", "")


def _dns_hits(entries: list[Any], t: Target) -> list[str]:
    hits: list[str] = []
    for e in entries:
        if isinstance(e, dict):
            # structured record from the exporter: only address/alias records count
            typ = str(e.get("type", "")).upper()
            name, rdata = str(e.get("name", "")), str(e.get("rdata", ""))
            if typ in ("A", "AAAA", "CNAME") and (t.matches(name) or t.matches(rdata)):
                hits.append(f"{name} {typ} {rdata}")
        elif t.matches(str(e)):
            hits.append(str(e))
    return hits


@plane("dns")
def dns(t: Target, a: Adapters) -> Result:
    if a.dns is None:
        return _skip("dns", "no adapter configured")
    try:
        entries = a.dns.entries()
    except Unreachable as exc:
        return _skip("dns", f"unreachable: {exc}")
    return _verdict("dns", _dns_hits(entries, t), "no DNS record", "DNS record(s) remain")


@plane("edr-roster")
def edr_roster(t: Target, a: Adapters) -> Result:
    """Endpoint-agent (EDR) clients: one whose hostname is the guest keeps showing offline."""
    if a.edr is None:
        return _skip("edr-roster", "no adapter configured")
    try:
        entries = a.edr.entries()
    except Unreachable as exc:
        return _skip("edr-roster", f"unreachable: {exc}")
    keys = [k for k in (t.name, *t.aliases) if k]
    hits = []
    for e in entries:
        host = str(e.get("hostname", "")) if isinstance(e, dict) else str(e)
        if any(term_pattern(k).search(host) for k in keys):
            hits.append(f"{e.get('client_id', '?')} {host}" if isinstance(e, dict) else host)
    return _verdict("edr-roster", hits, "no EDR client for it", "EDR client(s) still registered")


@plane("proxy")
def proxy(t: Target, a: Adapters) -> Result:
    return _roster("proxy", a.proxy, t, "no proxy route", "proxy route(s) remain")


@plane("dhcp")
def dhcp(t: Target, a: Adapters) -> Result:
    return _roster("dhcp", a.dhcp, t, "no DHCP reservation", "DHCP reservation(s) remain")


# What to do about a non-clean plane.  `plan` prints these; nothing here executes.
ACTIONS: dict[str, str] = {
    "inventory": "remove the host from inventory and delete its host_vars file",
    "playbooks": "drop the play (or retarget it) and remove it from the deploy chain imports",
    "iac": "remove the IaC definition; confirm the vmid is unowned before touching anything by id",
    "live-refs": "update live config and code; leave history and comments to a human decision",
    "hv-config": "destroy the guest on the hypervisor (after the backups are confirmed)",
    "hv-firewall": "delete the per-guest firewall file",
    "hv-volumes": "free the orphan disks/volumes after verifying no other guest uses them",
    "hv-backup": "remove the guest from the backup job(s)",
    "hv-ha": "remove the HA resource",
    "hv-mapping": "remove or re-describe the PCI/USB mapping (metadata only; keep it if the device may return to passthrough)",
    "hv-snippets": "delete the orphaned cloud-init snippet file(s)",
    "edr-roster": "delete the client from the EDR server so it stops showing offline",
    "siem-roster": "remove the agent from the telemetry roster and revoke its key",
    "monitoring": "remove the scrape/probe target and its alert rules",
    "secret-names": "delete the secret entries by name in the secret store (values are never read)",
    "dns": "delete the DNS records and aliases",
    "proxy": "delete the proxy/edge routes",
    "dhcp": "release the DHCP reservation",
}
