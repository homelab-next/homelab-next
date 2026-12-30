# SPDX-License-Identifier: Apache-2.0
"""``hnx lake``: commands over the lake.

``hnx lake source-census [--config FILE | --fixture FILE] [--criterion NAME] [--no-notify]``

runs the two criteria of the ``source-census`` module (ADR-0049 decision 9) and pages on a NEWLY
flagged set only:

* ``sources-flowing``: every source of the event table against its own cadence over the window
  (:mod:`homelabnext.lake.census`); it fails on a flagged source, passes with a warning while a
  source is still learning;
* ``all-classes-dark``: no row in any of the configured tables in the last ``dark.hours`` hours.

The settings are one YAML or JSON file (``--config``): ``lake`` (``domain``, ``warehouse``, ``catalog``,
``namespace``, ``user``, ``credential_file``, ``ca_file``), ``census`` (:func:`homelabnext.lake.
census.config_from`), ``dark`` (``tables``, ``hours``), ``notify`` (``topic``, ``token_file``,
``ceiling``) and ``state`` (the paging state file).  ``--fixture FILE`` reads ``{rows: [...]}``
into the in-memory lake instead (examples and tests); ``--now`` pins the clock.  A credential is
read from a file that only its owner may read, never from the command line.

``--control FILE`` judges a recorded input for a positive control (ADR-0049 decision 7): ``{now,
rows, census?, dark?}``.  The file carries the clock and the settings, so ``--config`` is not read,
no lake is contacted, nobody is paged and no state is written, and every verdict line starts with
``CONTROL``.  A recorded input that cannot be judged exits 100, never a verdict.

Paging is state-diffed: the set of flagged items (a source, or the dark state) is compared with
the last run's; a message goes out only when the set GAINS a member, one more when it empties, and
a standing set is never sent again.  The state is saved after a successful send, so a failed page
is retried next run.  The titles are constant and carry no counts (the body does).

Exit: 0 every criterion passes (a warning included), 1 one failed, 2 usage or settings,
100 could not measure (an undelivered page and an unexpected error included: 1 only ever means
findings, so the daily unit counts it as a successful run).

``hnx lake relay-watch --config FILE [--dry-run] [--now T]``

reports, at most once per source address and day, a device that is not on the site's list and uses
an overlay network's relays (:mod:`homelabnext.lake.relay_watch`).  Exit 0 measured, 2 bad
settings, 100 could not measure.

``hnx lake mcp --config FILE [--check] [--http]``

serves the read-only lake MCP server over stdio (:mod:`homelabnext.lake.mcp_tools`, catalog id
``hnx-lake``): ``list_tables``, ``describe_table``, ``explain`` and ``query`` (one SELECT, bound ``:name``
parameters, row and time limits), signed in to the engine as the settings' own reader.  ``--check``
serves nothing: it loads the settings, signs in and lists the allowed schemas' tables, prints one
line (with the number of checked lookups when the settings have ``lookups``) and exits 0, 2 on bad
settings, 100 when the engine could not be read (a deploy's health hook).  The MCP SDK is the
``mcp`` extra (``pip install 'homelabnext[mcp]'``).  ``--http`` serves the same four tools over streamable HTTP instead (:mod:`homelabnext.lake.mcp_http`, standard library
only, no SDK): on the settings' ``listen_host`` and ``listen_port`` (both required, no default
address; ``path`` defaults to ``/mcp``), ``POST`` only, a request carrying ``Origin`` refused; the
reader, the SELECT-only gate and the read-only catalog are the stdio form's, unchanged.  With
``--check`` it also reports the address it would listen on.

``hnx lake defence-graph {build | fresh} --config FILE [--dry-run] [--out DIR] [--now T]``

``build`` rebuilds the defence graph (:mod:`homelabnext.lake.defence_graph`, ADR-0056 decision 3):
it reads the site inputs, probes versions, reads the source census, the findings and the threat
leads, and replaces the ``blue`` tables' rows with this build's.  ``--dry-run`` reads and judges
but writes nothing; ``--out DIR`` also writes each table's rows as JSON there (owner-only).
``fresh`` exits 0 when the newest completed build is younger than ``max_age_hours`` (26 by
default), 1 when it is older or absent, 100 when the lake could not be read.  ``build`` exits 0
when built, 2 on bad settings or inputs, 100 when it could not build (the ``build`` row is written
last, so a failed run never reads as a completed build).

``hnx lake blue-planner {run | fresh} --config FILE [--dry-run] [--out DIR] [--lead ID] [--limit N] [--now T]``

``run`` opens one case per new threat lead (:mod:`homelabnext.lake.blue_planner`, ADR-0056 decisions
5 and 14): the defence graph's rows for the lead, read-only hunts over the last 30 days of the
event tables, a verdict, and for a case that needs a person one proposal note in the settings'
outbox directory.  A lead that already has a case is never taken again.  It deploys no rule and
changes no host.  ``--dry-run`` reads and judges, writes nothing to the lake or the outbox, and
with ``--out DIR`` writes the notes it would file there (owner-only); ``--lead`` takes one lead;
``--limit`` overrides the settings' proposals per run.  ``fresh`` exits 0 when the newest completed
run is younger than ``max_age_hours`` (14 by default).  ``run`` exits 0 when every lead it took was
judged, 2 on bad settings, 100 when it could not measure (the lake, a stale defence graph, a hunt
that could not be run).
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext._cliargs import iso_when, load_doc
from homelabnext._secretfile import SecretFileError, read_secret_file

from .census import CensusConfig, CensusError, census, config_from, dark
from .errors import LakeError

__all__ = ["TITLE_CLEAN", "TITLE_FLAGGED", "fixture_schema", "main", "open_engine", "page"]

#: constant, count-free titles: the pair is contributed by the module (notify_pairs)
TITLE_FLAGGED = "Source census: source(s) flagged"
TITLE_CLEAN = "Source census: all sources flowing"
#: the secret name the engine client reads the reader's password under (set in-process from the file)
CREDENTIAL_REF = "secret:source-census/reader-password"
CRITERIA = ("sources-flowing", "all-classes-dark")


class _Usage(Exception):
    pass


def fixture_schema(table: str, source_columns: Sequence[str], time_column: str):
    """An in-memory table schema for a fixture: a unique ``uid``, the time and the source columns."""
    from .tables import Column, TableSchema

    cols = (
        Column("uid", "string", True),
        Column(time_column, "timestamp", True),
        *(Column(c, "string") for c in source_columns),
    )
    return TableSchema(
        name=table, schema_id=f"fixture/{table}", ocsf_class_uid=0, ocsf_version="0",
        columns=cols, key=("uid",), time_column=time_column, partition=f"day({time_column})",
    )  # fmt: skip


def _load(path: str) -> Any:
    return load_doc(path, _Usage)


def _secret_from_file(path: str, what: str) -> str:
    try:
        return read_secret_file(path, what)
    except SecretFileError as exc:
        raise _Usage(str(exc)) from exc


def _lake(
    cfg: Mapping[str, Any], census_cfg: CensusConfig, tables: Sequence[str], fixture: str | None
):
    if fixture:
        from .fake import FakeLake

        doc = _load(fixture)
        rows = doc.get("rows") if isinstance(doc, dict) else None
        if not isinstance(rows, list):
            raise _Usage(f"{fixture}: a fixture is a mapping with a rows list")
        schemas = [
            fixture_schema(t, census_cfg.source_columns, census_cfg.time_column)
            for t in dict.fromkeys(tables)
        ]
        lake = FakeLake(schemas)
        by_table: dict[str, list[dict[str, Any]]] = {}
        for i, r in enumerate(rows):
            r = dict(r)
            t = r.pop("table", census_cfg.table)
            if t not in {s.name for s in schemas}:
                raise _Usage(
                    f"{fixture}: row {i} names table {t!r}, which is not a configured table"
                )
            tc = census_cfg.time_column
            if tc not in r:
                raise _Usage(f"{fixture}: row {i} has no {tc!r}")
            r[tc] = iso_when(str(r[tc]))
            r["uid"] = f"fixture-{i}"
            by_table.setdefault(t, []).append(r)
        for t, rs in by_table.items():
            lake.write_batch(t, rs, idempotency_key=f"fixture:{t}")
        return lake
    live = cfg.get("lake") or {}
    for need in ("domain", "warehouse", "catalog", "credential_file"):
        if not live.get(need):
            raise _Usage(f"settings: lake.{need} is required (or give --fixture)")
    return _Engine(live, _secret_from_file(live["credential_file"], "lake.credential_file"))


class _Engine:
    """The census's read-only view of the lake-query endpoint: the shared engine client, signed in
    as the reader, with the catalog and namespace as its session (so a bare table name resolves).
    The census reads counts and hours only and creates nothing; the shared client factory also
    resolves the catalog endpoint, which nothing is sent to."""

    sql_dialect = "struct"

    def __init__(
        self,
        live: Mapping[str, Any],
        password: str,
        *,
        credential_ref: str = CREDENTIAL_REF,
        default_user: str = "analyzer:source-census",
    ) -> None:
        from homelabnext.conform.adapters._env import AdapterConfigError
        from homelabnext.conform.adapters.lake import make_clients

        try:
            engine, _catalog = make_clients(
                domain=live["domain"],
                warehouse=live["warehouse"],
                user=live.get("user", default_user),
                credential=credential_ref,
                password_reader=lambda: password,
                ca_file=live.get("ca_file"),
            )
        except (AdapterConfigError, LakeError, LookupError, ValueError) as exc:
            raise _Usage(f"lake endpoints: {exc}") from None
        engine.catalog, engine.schema = live["catalog"], live.get("namespace", "soc")
        self._engine = engine

    def query(self, sql: str, params: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        from .sqlparams import check_params, to_qmark

        text, args = to_qmark(sql, check_params(sql, params))
        return self._engine.execute(text, args).rows


def open_engine(live: Mapping[str, Any], *, credential_ref: str, default_user: str) -> _Engine:
    """The read-only engine client for another reader of the lake (the risk scorer): ``live`` is
    the settings' ``lake`` section; its ``credential_file`` is read here (owner-only, 0600) and the
    password is handed to the client inside this process, never on a command line or in the
    environment; ``credential_ref`` is its secret name.
    A bad file or an unreachable registry raises ``LakeError``."""
    try:
        password = _secret_from_file(live["credential_file"], "lake.credential_file")
        return _Engine(live, password, credential_ref=credential_ref, default_user=default_user)
    except _Usage as exc:
        raise LakeError(str(exc)) from None


def _sender(notify: Mapping[str, Any], domain: str | None):
    from homelabnext.notify import default_sender
    from homelabnext.notify.ceiling import CeilingSender, ceiling_arg
    from homelabnext.registry import Resolver

    for need in ("topic", "token_file", "ceiling"):
        if not notify.get(need):
            raise _Usage(f"settings: notify.{need} is required to page (or give --no-notify)")
    try:
        ceiling = ceiling_arg(str(notify["ceiling"]))
    except argparse.ArgumentTypeError as exc:
        raise _Usage(f"settings: notify.ceiling: {exc}") from None
    allow_plaintext = notify.get("allow_plaintext", False)
    if not isinstance(allow_plaintext, bool):  # "false" is truthy: never a guess about a token
        raise _Usage("settings: notify.allow_plaintext is true or false")
    token_file = notify["token_file"]
    _secret_from_file(token_file, "notify.token_file")  # refused now, read again at send time
    if not domain:
        raise _Usage("settings: lake.domain is needed to resolve the notify endpoint")
    inner = default_sender(
        resolver=Resolver(domain=domain),
        default_topic=notify["topic"],
        auth=lambda: "Bearer " + _secret_from_file(token_file, "notify.token_file"),
        allow_plaintext=allow_plaintext,
    )
    return CeilingSender(inner, ceiling)


def page(flagged: Mapping[str, str], state_path: str | Path, sender: Any, *, summary: str) -> str:
    """Send at most one message for the change in the flagged set and save the state afterwards.

    ``flagged`` is ``{item: one line}``.  Returns ``paged``, ``recovered`` or ``standing``/``clear``
    (nothing sent).  A set that only shrinks (some, not all, recovered) pages nothing and is
    recorded, so the next new item is judged against what is flagged now.
    """
    from homelabnext.notify.core import Message
    from homelabnext.state import atomic_write_text

    p = Path(state_path)
    try:
        before = set(json.loads(p.read_text(encoding="utf-8")).get("flagged", []))
    except (OSError, ValueError):
        before = set()
    now = set(flagged)
    new = sorted(now - before)
    outcome = "standing" if now else "clear"
    if new:
        lines = [f"{'NEW ' if k in new else '    '}{flagged[k]}" for k in sorted(now)]
        sender.send(
            Message(
                key="source-census",
                title=TITLE_FLAGGED,
                body=summary + "\n\n" + "\n".join(lines),
                level="warn",
            )
        )
        outcome = "paged"
    elif before and not now:
        sender.send(
            Message(
                key="source-census",
                title=TITLE_CLEAN,
                body=summary,
                level="info",
                tags=("recovered",),
            )
        )
        outcome = "recovered"
    p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(p, json.dumps({"flagged": sorted(now)}, indent=2, sort_keys=True) + "\n")
    return outcome


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx lake", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser(
        "source-census", help="every source against its own cadence; all classes dark"
    )
    src = sc.add_mutually_exclusive_group()
    src.add_argument("--config", help="the settings file (YAML or JSON)")
    src.add_argument(
        "--fixture", help="{rows: [...]} loaded into the in-memory lake (examples, tests)"
    )
    sc.add_argument("--settings", help="with --fixture: the settings file (census, dark)")
    sc.add_argument(
        "--control", help="judge this recorded input instead: {now, rows}; nothing else is read"
    )
    sc.add_argument("--criterion", choices=("all", *CRITERIA), default="all")
    sc.add_argument(
        "--now", type=iso_when, help="the clock (ISO 8601 with offset); default the real time"
    )
    sc.add_argument("--state", help="the paging state file (overrides settings state)")
    sc.add_argument(
        "--no-notify", action="store_true", help="evaluate and print; page nobody, keep no state"
    )
    dg = sub.add_parser("defence-graph", help="rebuild the blue defence-graph tables")
    dg.add_argument("action", choices=("build", "fresh"))
    dg.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    dg.add_argument("--dry-run", action="store_true", help="read and judge; write nothing")
    dg.add_argument("--out", help="also write each table's rows as JSON in this directory")
    dg.add_argument(
        "--now", type=iso_when, help="the clock (ISO 8601 with offset); default the real time"
    )
    pl = sub.add_parser(
        "blue-planner", help="one case per new threat lead; proposals, never changes"
    )
    pl.add_argument("action", choices=("run", "fresh"))
    pl.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    pl.add_argument("--dry-run", action="store_true", help="read and judge; write nothing")
    pl.add_argument("--out", help="also write the notes it would file in this directory")
    pl.add_argument("--lead", help="take only this lead id")
    pl.add_argument("--limit", type=int, help="proposals this run (overrides the settings)")
    pl.add_argument(
        "--now", type=iso_when, help="the clock (ISO 8601 with offset); default the real time"
    )
    rw = sub.add_parser("relay-watch", help="unknown devices that use an overlay network's relays")
    rw.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    rw.add_argument("--dry-run", action="store_true", help="read and judge; write no finding")
    rw.add_argument("--now", type=datetime.fromisoformat, help="pin the clock (tests)")
    mc = sub.add_parser(
        "mcp", help="the read-only lake MCP server (stdio; --http: streamable HTTP)"
    )
    mc.add_argument("--config", required=True, help="the settings file (YAML)")
    mc.add_argument(
        "--http",
        action="store_true",
        help="serve over streamable HTTP on the settings' listen_host:listen_port instead of stdio",
    )
    mc.add_argument(
        "--check",
        action="store_true",
        # module lake-mcp asks --help for the word "lookups" before it writes that setting
        help="sign in and list the allowed tables once, say how many lookups were taken, then exit "
        "(serves nothing)",
    )
    return ap


def _mcp(ns: argparse.Namespace) -> int:
    from .mcp_tools import LakeReader, SettingsError, engine_for, load_settings

    try:
        settings = load_settings(ns.config)
    except SettingsError as exc:
        raise _Usage(str(exc)) from None
    if ns.http and (settings.listen_host is None or settings.listen_port is None):
        raise _Usage("--http needs listen_host and listen_port in the settings")
    if settings.callers is not None and not ns.http:
        # the stdio form has no socket to take an owner from: serving it would ignore the list
        raise _Usage("callers is a setting of the network form: use --http, or remove callers")
    if ns.check:
        from homelabnext.mcp.server import sdk_missing

        try:
            got = LakeReader(engine_for(settings), settings).list_tables()
        except LakeError as exc:
            print(f"hnx lake mcp: could not read the lake: {exc}", file=sys.stderr)
            return 100
        # the network form is standard library only: the SDK is the stdio form's
        sdk = "missing (pip install 'homelabnext[mcp]')" if sdk_missing() else "present"
        where = (
            f"; will listen on {settings.listen_host}:{settings.listen_port}"
            if ns.http
            else f"; MCP SDK {sdk}"
        )
        print(
            f"hnx lake mcp: ok, signed in as {settings.user}, {len(got['tables'])} table(s) in "
            f"{settings.catalog}.{{{','.join(settings.schemas)}}}{where}"
            + (f"; {len(settings.callers)} caller(s)" if settings.callers is not None else "")
            + (f"; {len(settings.lookups.items)} lookup(s)" if settings.lookups is not None else "")
        )
        return 0 if (ns.http or sdk == "present") else 2
    if ns.http:
        from .mcp_http import serve as serve_http

        places = range(settings.concurrent_reads)  # an engine client is one thread's at a time
        serve_http(settings, [LakeReader(engine_for(settings), settings) for _ in places])
        return 0
    from homelabnext.mcp.server import sdk_missing

    if sdk_missing():
        raise _Usage("the MCP SDK is not installed (pip install 'homelabnext[mcp]')")
    from .mcp_tools import serve

    serve(settings)
    return 0


def _source_census(
    ns: argparse.Namespace,
    *,
    sender_for: Callable[..., Any] = _sender,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> int:
    if ns.control:
        others = [n for n in ("fixture", "now", "settings", "state") if getattr(ns, n) is not None]
        if others:
            # "usage: " first: the control runner then reads exit 2 as no verdict
            print(
                "usage: hnx lake source-census --control FILE carries its own input, clock and "
                f"settings: not with {', '.join('--' + n for n in others)}",
                file=sys.stderr,
            )
            return 2
        return _control(ns)
    if not (ns.config or ns.fixture):
        raise _Usage("one of --config, --fixture or --control is required")
    cfg = _load(ns.config or ns.settings) if (ns.config or ns.settings) else {}
    if not isinstance(cfg, dict):
        raise _Usage("the settings are a mapping")
    census_cfg = config_from(cfg.get("census") or {})
    dark_cfg = cfg.get("dark") or {}
    dark_tables = list(dark_cfg.get("tables") or [census_cfg.table])
    dark_hours = float(dark_cfg.get("hours", 24))
    lake = _lake(cfg, census_cfg, [census_cfg.table, *dark_tables], ns.fixture)
    now = ns.now or clock()
    worst, flagged, summary = _judge(ns.criterion, lake, census_cfg, dark_tables, dark_hours, now)
    if worst == 100:
        return 100

    state = ns.state or cfg.get("state")
    if not ns.no_notify and state and (cfg.get("notify") or {}) and ns.criterion == "all":
        sender = sender_for(cfg["notify"], (cfg.get("lake") or {}).get("domain"))
        outcome = page(flagged, state, sender, summary="\n".join(summary))
        print(f"[source-census] paging: {outcome}")
    return worst


def _control(ns: argparse.Namespace) -> int:
    """The criteria on a recorded input.  It pages nobody and writes no state, and whatever stops
    it is exit 100: a broken input must never read as the check having failed."""
    try:
        doc = _load(ns.control)
        if not isinstance(doc, dict) or not doc.get("now") or not isinstance(doc.get("rows"), list):
            raise _Usage("a recorded input is a mapping with now and a rows list")
        census_cfg = config_from(doc.get("census") or {})
        dark_cfg = doc.get("dark") or {}
        dark_tables = list(dark_cfg.get("tables") or [census_cfg.table])
        lake = _lake({}, census_cfg, [census_cfg.table, *dark_tables], ns.control)
        print(f"CONTROL  recorded input {ns.control}: not the live lake, nothing paged or saved")
        worst, _, _ = _judge(
            ns.criterion,
            lake,
            census_cfg,
            dark_tables,
            float(dark_cfg.get("hours", 24)),
            iso_when(str(doc["now"])),
            mark="CONTROL ",
        )
    except Exception as exc:  # never a verdict
        print(f"[source-census] could not judge the recorded input: {exc}", file=sys.stderr)
        return 100
    return worst


def _judge(
    criterion: str,
    lake: Any,
    census_cfg: CensusConfig,
    dark_tables: Sequence[str],
    dark_hours: float,
    now: datetime,
    *,
    mark: str = "",
) -> tuple[int, dict[str, str], list[str]]:
    """Print the asked criteria's verdicts: ``(exit code, flagged items, summary lines)``."""
    from .ceiling import RedGrant, raw_query

    grant = RedGrant(
        "source-census", "counts and last-seen hours only; no row content is read or kept"
    )
    run = lambda sql, params: raw_query(lake, grant, sql, params)  # noqa: E731
    wanted = CRITERIA if criterion == "all" else (criterion,)

    flagged: dict[str, str] = {}
    worst = 0
    summary: list[str] = []
    try:
        if "sources-flowing" in wanted:
            rep = census(run, lake, census_cfg, now=now)
            verdict = {"fail": "FAIL", "warn": "WARN", "pass": "pass"}[rep.status]
            print(f"{mark}{verdict:5s} source-census/sources-flowing  {rep.evidence()}")
            summary.append(rep.evidence().splitlines()[0])
            for r in rep.flagged:
                flagged[r.key] = f"[{r.status}] {r.name}: {r.detail}"
            if not rep.results:
                flagged["sources-flowing"] = "no source arrived in the window"
            worst = max(worst, 1 if rep.status == "fail" else 0)
        if "all-classes-dark" in wanted:
            d = dark(
                run, dark_tables, now=now, hours=dark_hours, time_column=census_cfg.time_column
            )
            verdict = "FAIL" if d.dark else "pass"
            print(f"{mark}{verdict:5s} source-census/all-classes-dark  {d.evidence()}")
            summary.append(d.evidence())
            if d.dark:
                flagged["all-classes-dark"] = d.evidence()
                worst = 1
    except (CensusError, LakeError) as exc:
        print(f"[source-census] could not measure: {exc}", file=sys.stderr)
        return 100, {}, []
    return worst, flagged, summary


def main(argv: Sequence[str] | None = None) -> int:
    ns = _parser().parse_args(argv)
    try:
        if ns.cmd == "source-census":
            return _source_census(ns)
        if ns.cmd == "mcp":
            return _mcp(ns)
        if ns.cmd == "relay-watch":
            from .relay_watch import command as relay_watch

            return relay_watch(ns)
        if ns.cmd == "defence-graph":
            from .defence_cli import run as defence_graph

            return defence_graph(ns, usage=_Usage, secret_from_file=_secret_from_file)
        if ns.cmd == "blue-planner":
            from .blue_planner_cli import run as blue_planner

            return blue_planner(ns, usage=_Usage, secret_from_file=_secret_from_file)
    except _Usage as exc:
        print(f"hnx lake: {exc}", file=sys.stderr)
        return 2
    except CensusError as exc:
        print(f"hnx lake: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # a failed page or send: the verdict is undelivered, never a pass
        from homelabnext.notify.core import SendError

        if isinstance(exc, SendError):
            print(f"hnx lake: the page was not delivered: {exc}", file=sys.stderr)
            return 100
        if ns.cmd != "source-census":
            raise
        # an uncaught exception would exit 1, which the census unit counts as "ran, has findings"
        traceback.print_exc()
        return 100
    return 2


if __name__ == "__main__":
    sys.exit(main())
