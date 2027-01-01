# SPDX-License-Identifier: Apache-2.0
"""``hnx lake blue-planner``: the process edge of :mod:`homelabnext.lake.blue_planner`.

The settings are one YAML or JSON file::

    lake:      {domain, warehouse, catalog, read_catalog, namespace, user, credential_file, ca_file}
    leads:     {namespace, table, days}            the threat leads (default cti.threat_lead, 14 days)
    graph:     {max_age_hours}                     refuse to judge on a defence graph older than this (26)
    hunt:      {namespace, days, max_queries, max_observables, ignore_domains, ignore_networks, ignore_generic, tables}
    proposals: {dir, agent, shadow, max_per_run, caveats, form}
    model:     {endpoint, role, key_file, tlp, timeout_s, max_tokens, max_calls_per_run, allow_plaintext}
    max_cases_per_run: leads judged in one run (default 20)
    again:     {max_per_run}                       ask filed leads again, 1..200 (absent: never)
    deadline_s:        seconds one statement may run (default 300)
    max_age_hours:     the freshness bound of ``fresh`` (default 14)

``proposals.dir`` is an outbox: the planner only ever adds a note to it (owner and group may read
it), never rewrites and never removes one.  Whatever carries the notes to the people who decide
copies them; it must not move them, because a note already in the outbox is one of the two ways a
second run knows a lead was filed (the other is the lead's row in ``planner_case``).

``model`` is optional and names the site's own gateway: the address, the role and the key file all
come from the settings, never from this code.  With no ``model`` the detection draft is the
template's.  A model call that fails or returns something that is not an acceptable draft costs
nothing but the improvement: the template stands and the note says so.

``proposals.form`` is optional: which fields of the site's proposal form a note carries, and with
which words (:mod:`homelabnext.lake.planner_form`).

With ``again``, the end of ``run`` takes the newest ``max_per_run`` leads whose note names a gap and
asks whether the newest defence graph build still has a gap for each (:func:`~.blue_planner.
ask_again`).  An answer that differs from the lead's last one is one more ``planner_case`` row
(``trigger_kind`` ``again``, ``gap_closed`` or ``gap_open``, the proof in ``notes``); a closed gap
that is open again is ``came_back``.  A lead the build has no row for is not measured: no row.
If the asking fails the recorded cases stay, the run row says ``partial`` and ``run`` exits 100.

``run`` exits 0 when every lead it took was judged, 2 on bad settings, 100 when the lake or the
defence graph could not be read or a hunt could not be run (could not measure: no case is recorded
for a lead that was not fully judged, so the next run takes it again).  ``fresh`` exits 0 when the
newest completed run is younger than ``max_age_hours``, 1 when it is older or absent, 100 when the
lake could not be read.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

from . import blue_planner as bp
from . import planner_form
from .defence_cli import CREDENTIAL_REF, _Engine
from .defence_cli import _settings as _lake_settings
from .defence_graph import LIVE, DefenceGraphError, _q, freshness, literal
from .errors import LakeError
from .table_store import TableStore

__all__ = ["CREDENTIAL_REF", "TABLES", "PlannerStore", "run"]

_TS, _STR, _INT, _BOOL, _LIST = "timestamp(6) with time zone", "varchar", "bigint", "boolean", "array(varchar)"  # fmt: skip
#: the planner's own two tables in the ``blue`` namespace (append-only: a case is never edited)
TABLES: dict[str, tuple[tuple[str, str], ...]] = {
    "planner_case": (
        ("case_id", _STR), ("trigger_kind", _STR), ("trigger_ref", _STR), ("run_id", _STR),
        ("opened_at", _TS), ("closed_at", _TS), ("state", _STR), ("verdict", _STR),
        ("outcomes", _LIST), ("topic", _STR), ("assets", _LIST), ("techniques", _LIST),
        ("graph_build_id", _STR), ("hunt_queries", _INT), ("hunt_hits", _INT),
        ("proposal_name", _STR), ("proposal_sha256", _STR), ("proposal_text", _STR),
        ("shadow", _BOOL), ("drafted_by", _STR), ("model_calls", _INT), ("served_by", _LIST),
        ("notes", _LIST), ("source", _STR), ("tlp", _STR),
    ),
    "planner_run": (
        ("run_id", _STR), ("started_at", _TS), ("finished_at", _TS), ("status", _STR),
        ("leads_new", _INT), ("cases_closed", _INT), ("proposals_filed", _INT),
        ("deferred", _INT), ("model_calls", _INT), ("graph_build_id", _STR), ("notes", _LIST),
        ("source", _STR), ("tlp", _STR),
    ),
}  # fmt: skip
_NAME = re.compile(r"\d{4}-\d{2}-\d{2}-[a-z][a-z0-9-]{1,30}-[0-9a-f]{8,16}-[a-z0-9-]{1,48}\.md\Z")


class PlannerStore(TableStore):
    """The planner's reads of the lake and its two tables.  ``run(sql)`` executes one statement
    and returns its rows; ``write`` is the engine catalog the ``blue`` namespace is written through
    and ``read`` the one everything is read through."""

    tables = TABLES
    defaults: ClassVar[Mapping[str, str]] = {"source": "planner", "tlp": "amber"}

    def __init__(
        self,
        run: Callable[[str], list[dict[str, Any]]],
        *,
        write: str,
        read: str | None = None,
        namespace: str = "blue",
    ):
        super().__init__(run, write=write, namespace=namespace)
        self.read_name = read or write
        self.read = _q(self.read_name)

    def _graph(self, name: str) -> str:
        return f"{self.read}.{self.namespace}.{_q(name)}"

    # -- reads
    def filed_leads(self) -> dict[str, str]:
        """Every lead that already has a case: ``{lead id: proposal name or ''}``."""
        rows = self._run(
            f"SELECT trigger_ref, proposal_name FROM {self.table('planner_case')} "
            "WHERE trigger_kind = 'lead'"
        )
        return {str(r["trigger_ref"]): str(r.get("proposal_name") or "") for r in rows}

    def noted_cases(self) -> list[dict]:
        """Every case row of a lead that has a note: the lead's own and the later answers."""
        return self._run(
            "SELECT trigger_kind, trigger_ref, opened_at, topic, proposal_name, graph_build_id, "
            f"verdict, outcomes FROM {self.table('planner_case')} "
            "WHERE trigger_kind IN ('lead', 'again') AND proposal_name <> ''"
        )

    def last_build(self) -> dict[str, Any] | None:
        rows = self._run(
            f"SELECT build_id, built_at, status FROM {self._graph('build')} "
            "WHERE status = 'ok' ORDER BY built_at DESC LIMIT 1"
        )
        return rows[0] if rows else None

    def last_run(self) -> dict[str, Any] | None:
        rows = self._run(
            f"SELECT run_id AS build_id, finished_at AS built_at, status FROM {self.table('planner_run')} "
            "WHERE status = 'ok' ORDER BY finished_at DESC LIMIT 1"
        )
        return rows[0] if rows else None

    def leads(self, namespace: str, table: str, *, now: datetime, days: int) -> list[dict]:
        """The readable leads of the window, the newest row of each, oldest lead first."""
        since = literal(now - timedelta(days=days))
        rows = self._run(
            "SELECT lead_id, topic, category, cves, matches_our_stack, "
            "transform(attack_techniques, t -> t.observable) AS observables, "
            "exposure_fix, exploitation_status, detection_logic, telemetry_needed, source_urls, "
            "generated_at "
            f"FROM {self.read}.{_q(namespace)}.{_q(table)} "
            f"WHERE status = 'ok' AND generated_at >= {since}"
        )
        latest: dict[str, dict[str, Any]] = {}
        for r in rows:
            cur = latest.get(str(r["lead_id"]))
            if cur is None or (r["generated_at"] and r["generated_at"] > cur["generated_at"]):
                lead = dict(r)
                lead["attack_techniques"] = [
                    {"observable": o} for o in lead.pop("observables") or [] if o
                ]
                latest[str(r["lead_id"])] = lead
        return sorted(latest.values(), key=lambda r: (str(r["generated_at"]), str(r["lead_id"])))

    def gaps(self, lead_id: str, build_id: str) -> list[dict]:
        return self._run(
            "SELECT lead_id, item, asset_id, asset_reach, technique, match_kind, state, rules, "
            f"observing_rules, missing, stale_sources FROM {self._graph('lead_gap')} "
            f"WHERE lead_id = {literal(lead_id)} AND build_id = {literal(build_id)}"
        )

    def gaps_of(self, lead_ids: Sequence[str], build_ids: Iterable[str]) -> list[dict]:
        """The rows of many leads on several builds, in one statement."""
        return self._run(
            "SELECT lead_id, build_id, item, asset_id, technique, state, rules "
            f"FROM {self._graph('lead_gap')} "
            f"WHERE lead_id IN ({', '.join(literal(x) for x in sorted(set(lead_ids)))}) "
            f"AND build_id IN ({', '.join(literal(x) for x in sorted(set(build_ids)))})"
        )

    def exposure(self, pairs: Sequence[tuple[str, str]], build_id: str) -> list[dict]:
        if not pairs:
            return []
        where = " OR ".join(
            f"(asset_id = {literal(a)} AND lower(item) = {literal(i.lower())})"
            for a, i in sorted(set(pairs))
        )
        return self._run(
            "SELECT asset_id, asset_kind, service, product, item, version, version_source, reach, "
            f"auth, agent_input FROM {self._graph('exposure')} "
            f"WHERE build_id = {literal(build_id)} AND ({where})"
        )

    def live_decoders(self, assets: Sequence[str], build_id: str) -> list[str]:
        if not assets:
            return []
        rows = self._run(
            f"SELECT DISTINCT decoder FROM {self._graph('telemetry_source')} "
            f"WHERE build_id = {literal(build_id)} AND decoder <> '' "
            f"AND (asset_id IN ({', '.join(literal(a) for a in sorted(set(assets)))}) OR scope = 'network') "
            f"AND lower(status) IN ({', '.join(literal(s) for s in LIVE)})"
        )
        return sorted(str(r["decoder"]) for r in rows)


class ModelError(Exception):
    """The gateway call failed (its type and status only: never the reply or the key)."""


def _model(
    cfg: Mapping[str, Any], key: str, usage: type
) -> Callable[[list[dict[str, str]], str], tuple[str, str]]:
    """``ask(messages, tag) -> (reply text, the model that served it)`` through the site's gateway."""
    from homelabnext.conform.adapters.openai_compat import InferenceError, OpenAICompat

    try:
        client = OpenAICompat(
            str(cfg["endpoint"]),
            auth=lambda: f"Bearer {key}",
            timeout=float(cfg.get("timeout_s", 180)),
            features=(),
            allow_plaintext=bool(cfg.get("allow_plaintext", False)),
        )
    except ValueError as exc:
        raise usage(f"settings: model.endpoint: {exc}") from None
    role, tlp = str(cfg["role"]), str(cfg.get("tlp", "amber"))
    max_tokens = int(cfg.get("max_tokens", 4096))

    def ask(messages: list[dict[str, str]], tag: str) -> tuple[str, str]:
        try:
            got = client.chat_fields(
                role, messages, [("X-HNX-TLP", tlp), ("X-HNX-Tag", tag)], max_tokens=max_tokens
            )
        except InferenceError as exc:
            raise ModelError(f"InferenceError status {exc.status} {exc.code}".strip()) from None
        except (OSError, ValueError) as exc:
            raise ModelError(type(exc).__name__) from None
        return got.content, got.model

    return ask


def _settings(path: str, usage: type) -> dict[str, Any]:
    cfg = _lake_settings(path, usage)
    model = cfg.get("model")
    if model is not None:
        if not isinstance(model, dict):
            raise usage("settings: model is a mapping (or absent)")
        for need in ("endpoint", "role", "key_file"):
            if not model.get(need):
                raise usage(f"settings: model.{need} is required when model is given")
    again = cfg.get("again")
    if again is not None:
        most = again.get("max_per_run") if isinstance(again, dict) else None
        if type(most) is not int or not 1 <= most <= 200:
            raise usage("settings: again.max_per_run is a whole number 1..200 (or no again)")
    return cfg


def _write_note(base: Path, name: str, text: str) -> None:
    """Add one note to the outbox: a new file or nothing (an existing name is never rewritten).

    The note is the service account's own (0600): whoever collects the outbox reads it with the
    rights it already has."""
    if not _NAME.match(name):
        raise DefenceGraphError(f"not a proposal file name: {name!r}")
    tmp = base / f".{name}.part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.link(tmp, base / name)  # fails when the name exists: never an overwrite
    finally:
        tmp.unlink(missing_ok=True)


def _already_filed(base: Path, agent: str, lead_id: str) -> str:
    """The name of a note in the outbox for this lead, whatever day it was filed, or ``''``."""
    mark = f"-{agent}-{lead_id[:16]}-"
    try:
        names = sorted(p.name for p in base.iterdir() if mark in p.name and p.name.endswith(".md"))
    except OSError:
        return ""
    return names[0] if names else ""


def _same_cve(case: bp.Case, name: str, filed: Iterable[str]) -> str:
    """The newest earlier note about the CVE id ``name`` ends with, or ``''``."""
    if not case.cves:
        return ""
    tail = f"-{case.cves[0].lower()}.md"
    return max((n for n in filed if n.endswith(tail) and n != name), default="")


def _ask_again(
    store: PlannerStore,
    *,
    most: int,
    build_id: str,
    run_id: str,
    now: datetime,
    shadow: bool,
    dry: bool,
) -> tuple[str, list[str]]:
    """Ask the newest ``most`` leads whose note names a gap again; record each answer that changed.
    Returns the summary line and the lines to print."""
    rows = sorted(
        store.noted_cases(),
        key=lambda r: (str(r["opened_at"]), str(r["trigger_ref"])),
    )
    # oldest first, so the newest row of a lead is the one that stays
    first = {str(r["trigger_ref"]): r for r in rows if r["trigger_kind"] == "lead"}
    last = {str(r["trigger_ref"]): r for r in rows if r["trigger_kind"] == "again"}
    # a note that only asks for a look at hunt hits names no gap that could close, and a lead judged
    # on this very build has its answer already
    asked = [
        k
        for k, r in first.items()
        if set(r.get("outcomes") or []) & {"detection", "exposure_fix"}
        and str(r["graph_build_id"]) != build_id
    ]
    taken = asked[::-1][:most]
    gaps: dict[tuple[str, str], list[dict]] = {}
    if taken:
        builds = [build_id, *(str(first[x]["graph_build_id"]) for x in taken)]
        for g in store.gaps_of(taken, builds):
            gaps.setdefault((str(g["lead_id"]), str(g["build_id"])), []).append(g)
    count = dict.fromkeys(("closed", "open", "not_measured", "came_back"), 0)
    lines: list[str] = []
    for lead_id in taken:
        case = first[lead_id]
        judged_on = str(case["graph_build_id"])
        got = bp.ask_again(gaps.get((lead_id, judged_on), []), gaps.get((lead_id, build_id), []))
        count[got.answer] += 1
        if got.answer == "not_measured":
            if dry:
                lines.append(f"again lead-{lead_id}: not measured")
            continue
        verdict = f"gap_{got.answer}"
        before = str(last[lead_id]["verdict"]) if lead_id in last else ""
        came_back = before == "gap_closed" and verdict == "gap_open"
        count["came_back"] += came_back
        changed = verdict != before
        if dry or changed:
            lines.append(f"again lead-{lead_id}: {verdict}" + (" [came_back]" if came_back else ""))
        if dry:
            lines.extend(f"  {n}" for n in got.proof)
        elif changed:
            store.insert(
                "planner_case",
                {
                    "case_id": bp.case_id(lead_id), "trigger_kind": "again",
                    "trigger_ref": lead_id, "run_id": run_id, "opened_at": now,
                    "closed_at": now if got.answer == "closed" else None, "state": got.answer,
                    "verdict": verdict, "outcomes": ["came_back"] if came_back else [],
                    "topic": str(case.get("topic") or ""), "assets": got.assets,
                    "techniques": got.techniques, "graph_build_id": build_id,
                    "hunt_queries": 0, "hunt_hits": 0,
                    "proposal_name": str(case["proposal_name"]), "shadow": shadow,
                    "model_calls": 0, "notes": [bp.clean(n, 300) for n in got.proof],
                },
            )  # fmt: skip
    summary = (
        f"asked again {len(taken)}: closed {count['closed']}, open {count['open']}, "
        f"not measured {count['not_measured']}, came back {count['came_back']}"
    )
    return summary, lines


def run(
    ns: argparse.Namespace,
    *,
    usage: type,
    secret_from_file: Callable[[str, str], str],
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    engine_for: Callable[..., Callable[[str], list[dict[str, Any]]]] | None = None,
    model_for: Callable[..., Callable[[list[dict[str, str]], str], tuple[str, str]]] | None = None,
) -> int:
    cfg = _settings(ns.config, usage)
    live = cfg["lake"]
    now = (ns.now or clock()).astimezone(UTC)
    deadline = float(cfg.get("deadline_s", 300))
    make = engine_for or (
        lambda: _Engine(
            live, secret_from_file(live["credential_file"], "lake.credential_file"), deadline, usage
        )
    )
    store = PlannerStore(
        make(),
        write=live["catalog"],
        read=live.get("read_catalog") or live["catalog"],
        namespace=live.get("namespace", "blue"),
    )
    try:
        if ns.action == "fresh":
            ok, line = freshness(
                store.last_run(), now=now, max_age_s=int(float(cfg.get("max_age_hours", 14)) * 3600)
            )
            print(
                f"{'pass' if ok else 'FAIL':5s} blue-planner/fresh  {line.replace('build ', 'run ', 1)}"
            )
            return 0 if ok else 1
        return _run(ns, cfg, store, now, usage, secret_from_file, model_for, clock)
    except bp.PlannerError as exc:
        print(f"hnx lake blue-planner: settings: {exc}", file=sys.stderr)
        return 2
    except (DefenceGraphError, LakeError) as exc:
        print(f"hnx lake blue-planner: could not measure: {exc}", file=sys.stderr)
        return 100


def _run(
    ns, cfg, store: PlannerStore, now: datetime, usage, secret_from_file, model_for, clock
) -> int:
    dry = bool(ns.dry_run)
    leads_cfg, hunt_cfg, graph_cfg = (
        cfg.get("leads") or {},
        cfg.get("hunt") or {},
        cfg.get("graph") or {},
    )
    prop = cfg.get("proposals") or {}
    agent, shadow = str(prop.get("agent", "blue-planner")), bool(prop.get("shadow", True))
    per_run = int(ns.limit if ns.limit is not None else prop.get("max_per_run", 3))
    max_cases = int(cfg.get("max_cases_per_run", 20))
    days = int(hunt_cfg.get("days", 30))
    hunts = bp.hunts_from(hunt_cfg.get("tables"))
    soc = str(hunt_cfg.get("namespace", "soc"))
    out_dir = Path(ns.out) if ns.out else None
    base = Path(str(prop["dir"])) if prop.get("dir") else None
    if not dry and base is None:
        raise usage("settings: proposals.dir is required (or give --dry-run)")
    if not dry and not base.is_dir():
        raise usage(f"settings: proposals.dir {base} is not a directory")
    try:
        form = planner_form.load(prop["form"]) if prop.get("form") else None
    except planner_form.PlannerFormError as exc:
        raise usage(f"settings: {exc}") from None
    ask = None
    model_cfg = cfg.get("model")
    if model_cfg:
        build = model_for or (
            lambda c: _model(c, secret_from_file(str(c["key_file"]), "model.key_file"), usage)
        )
        ask = build(model_cfg)
    model_budget = int((model_cfg or {}).get("max_calls_per_run", 3))

    last = store.last_build()
    ok, line = freshness(
        last, now=now, max_age_s=int(float(graph_cfg.get("max_age_hours", 26)) * 3600)
    )
    if not ok:
        raise DefenceGraphError(f"the defence graph is not current, so nothing is judged: {line}")
    build_id, built_at = str(last["build_id"]), last["built_at"]
    if built_at.tzinfo is None:
        built_at = built_at.replace(tzinfo=UTC)

    notes: list[str] = []
    if dry:
        try:
            filed = store.filed_leads()
        except LakeError as exc:
            filed = {}
            notes.append(
                f"dry run: the case table could not be read, every lead is treated as new ({type(exc).__name__})"
            )
    else:
        store.ensure()
        filed = store.filed_leads()

    leads = store.leads(
        str(leads_cfg.get("namespace", "cti")),
        str(leads_cfg.get("table", "threat_lead")),
        now=now,
        days=int(leads_cfg.get("days", 14)),
    )
    new = [x for x in leads if str(x["lead_id"]) not in filed]
    if ns.lead:
        new = [x for x in new if str(x["lead_id"]) == ns.lead]
    run_id = f"{now:%Y%m%dT%H%M%SZ}"
    windows: dict[str, dict[str, Any]] = {}
    closed: list[bp.Case] = []
    deferred = filed_now = model_calls = 0
    lines: list[str] = []

    for lead in new:
        lead_id = str(lead["lead_id"])
        try:
            bp.case_id(lead_id)
        except bp.PlannerError:
            notes.append("a lead whose id is not a hex id was left out")
            continue
        if len(closed) + deferred >= max_cases:
            deferred += 1
            continue
        if not lead.get("matches_our_stack"):
            case = bp.plan_case(lead, gaps=[], exposure=[], graph_build_id=build_id)
            case.notes[:] = ["the lead does not match our stack (matches_our_stack is false)"]
        else:
            when = lead.get("generated_at")
            if isinstance(when, datetime) and when > built_at:
                deferred += 1
                lines.append(f"deferred {lead_id}: newer than defence graph build {build_id}")
                continue
            if filed_now >= per_run:
                deferred += 1
                lines.append(
                    f"deferred {lead_id}: this run's proposal limit ({per_run}) is reached"
                )
                continue
            gaps = store.gaps(lead_id, build_id)
            pairs = [
                (str(g["asset_id"]), str(g["item"])) for g in gaps if g.get("asset_id") != "unknown"
            ]
            found, skipped = bp.observables(
                lead,
                ignore_domains=hunt_cfg.get("ignore_domains") or (),
                ignore_networks=hunt_cfg.get("ignore_networks") or (),
                ignore_generic=hunt_cfg.get("ignore_generic", True) is not False,
                limit=int(hunt_cfg.get("max_observables", 12)),
            )
            case = bp.plan_case(
                lead,
                gaps=gaps,
                exposure=store.exposure(pairs, build_id),
                graph_build_id=build_id,
                found=found,
                skipped=skipped,
            )
        over = 0
        if case.verdict != "not_applicable":
            case.hunts, over = bp.plan_hunts(
                case.observables,
                hunts,
                catalog=store.read_name,
                namespace=soc,
                now=now,
                days=days,
                max_queries=int(hunt_cfg.get("max_queries", 24)),
            )
            unhunted = sorted({o.kind for o in case.observables if not hunts.get(o.kind)})
            if unhunted:
                case.notes.append(
                    f"no table is configured for observable kind(s): {', '.join(unhunted)}"
                )
            bp.run_hunts(
                case, store._run, catalog=store.read_name, namespace=soc, now=now, days=days,
                errors=(LakeError,), windows=windows,
            )  # fmt: skip
            failed = [h for h in case.hunts if h.status != "ok"]
            if failed and not dry:
                raise DefenceGraphError(
                    f"lead {lead_id}: {len(failed)} hunt(s) could not be run "
                    f"(first: {failed[0].table}: {failed[0].error}); no case is recorded"
                )
            bp.judge(case, hunts_over=over)
            if "detection" in case.outcomes:
                case.draft = bp.template_draft(case)
                case.drafted_by = "template" if case.draft else ""
                # with no usable indicator there is nothing for a model to improve
                if case.draft and ask is not None and model_calls < model_budget:
                    case.live_decoders = store.live_decoders(case.assets, build_id)
                    model_calls += 1
                    case.model_calls = 1
                    try:
                        reply, served = ask(bp.draft_request(case, lead), f"{agent}:{case.case_id}")
                    except ModelError as exc:
                        case.notes.append(
                            f"the model call failed ({exc}); the draft is the template's"
                        )
                    else:
                        case.served_by = [bp.clean(served, 80)] if served else []
                        draft, why = bp.accept_draft(reply)
                        if draft is None:
                            case.notes.append(
                                f"the model's draft was refused ({why}); the draft is the template's"
                            )
                        else:
                            case.draft, case.drafted_by = (
                                draft,
                                f"model:{bp.clean(model_cfg['role'], 40)}",
                            )
                elif case.draft and ask is not None:
                    case.notes.append(
                        "this run's model-call limit was reached; the draft is the template's"
                    )

        text = name = ""
        if case.files_proposal:
            name = bp.proposal_name(case, day=now, agent=agent)
            text = bp.render_proposal(
                case,
                lead,
                now=now,
                days=days,
                shadow=shadow,
                agent=agent,
                caveats=prop.get("caveats") or (),
                form=form,
                earlier=_same_cve(case, name, filed.values()),
            )
            earlier = _already_filed(base, agent, lead_id) if base is not None else ""
            if earlier:
                case.notes.append(
                    f"a note for this lead is already in the outbox ({earlier}); none was written"
                )
                name = earlier
            elif not dry:
                _write_note(base, name, text)
            if out_dir is not None:
                out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                _write_note(out_dir, name, text)
            filed[lead_id] = name
            filed_now += 1
        if not dry:
            store.insert(
                "planner_case",
                {
                    "case_id": case.case_id, "trigger_kind": "lead", "trigger_ref": lead_id,
                    "run_id": run_id, "opened_at": now, "closed_at": now, "state": "closed",
                    "verdict": case.verdict, "outcomes": case.outcomes, "topic": case.topic,
                    "assets": case.assets, "techniques": case.techniques,
                    "graph_build_id": build_id, "hunt_queries": len(case.hunts),
                    "hunt_hits": case.hits, "proposal_name": name,
                    "proposal_sha256": bp.digest(text) if text else "", "proposal_text": text,
                    "shadow": shadow, "drafted_by": case.drafted_by, "model_calls": case.model_calls,
                    "served_by": case.served_by, "notes": [bp.clean(n, 300) for n in case.notes],
                },
            )  # fmt: skip
        closed.append(case)
        lines.append(
            f"case {case.case_id}: {case.verdict}"
            + (f" [{', '.join(case.outcomes)}]" if case.outcomes else "")
            + f"; {len(case.hunts)} hunt(s), {case.hits} hit(s)"
            + (f"; proposal {name}" if name else "; no proposal")
        )

    verdicts: dict[str, int] = {}
    for c in closed:
        verdicts[c.verdict] = verdicts.get(c.verdict, 0) + 1
    # the cases above are recorded: a failure from here on does not undo them
    status, asked, asked_lines = "ok", "", []
    if cfg.get("again"):
        try:
            asked, asked_lines = _ask_again(
                store, most=cfg["again"]["max_per_run"], build_id=build_id, run_id=run_id,
                now=now, shadow=shadow, dry=dry,
            )  # fmt: skip
        except (DefenceGraphError, LakeError) as exc:
            status, asked = "partial", f"could not ask again: {type(exc).__name__}: {exc}"
            print(f"hnx lake blue-planner: could not measure: {asked}", file=sys.stderr)
    summary = {
        "run_id": run_id, "dry_run": dry, "graph_build_id": build_id, "leads_in_window": len(leads),
        "leads_new": len(new), "cases_closed": len(closed), "proposals": filed_now,
        "deferred": deferred, "model_calls": model_calls, "verdicts": dict(sorted(verdicts.items())),
    }  # fmt: skip
    if not dry:
        store.insert(
            "planner_run",
            {
                "run_id": run_id, "started_at": now, "finished_at": now if ns.now is not None else clock().astimezone(UTC),
                "status": status, "leads_new": len(new), "cases_closed": len(closed),
                "proposals_filed": filed_now, "deferred": deferred, "model_calls": model_calls,
                "graph_build_id": build_id,
                "notes": [bp.clean(n, 300) for n in [*notes, *([asked] if asked else [])]],
            },
        )  # fmt: skip
    print(json.dumps(summary, sort_keys=True))
    for text_line in [*lines, *asked_lines]:
        print(text_line)
    if asked and status == "ok":
        print(asked)
    for n in notes:
        print(f"note: {n}")
    return 0 if status == "ok" else 100
