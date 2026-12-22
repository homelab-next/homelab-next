# SPDX-License-Identifier: Apache-2.0
"""CLI: ``python -m homelabnext.detections <cmd>``, also mounted as ``hnx detections``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from homelabnext._yaml import safe_load as _yaml_safe_load

from . import attack, coverage, detmap, lint
from .adapters import BindingError, Target, UnsupportedConstruct, get_backend, load_bindings
from .runner import compiled_backends, run_all, run_compiled
from .sigma import RuleError, load_mapping, load_rules


def _resolve_known_ids(root: Path, backend_name: str, snapshot_arg: str | None):
    """Snapshot explicitly named (``--snapshot``) wins; otherwise ask the backend, through its
    ``known_technique_ids()`` method or, when it has none, its ``known_ids_snapshot`` path
    (relative to the detections root, or absolute); return ``None`` when neither path produces
    a known set. A named or advertised snapshot that cannot be read raises.
    """
    if snapshot_arg:
        return attack.load_snapshot(snapshot_arg)
    try:
        be = get_backend(backend_name)
    except KeyError:
        return None
    fn = getattr(be, "known_technique_ids", None)
    if fn is None:
        snap = getattr(be, "known_ids_snapshot", None)
        if snap is None:
            return None
        path = Path(snap)
        return attack.load_snapshot(path if path.is_absolute() else root / path)
    try:
        ids = fn(root)
    except TypeError:
        ids = fn()
    return ids or None


def mapping_for(root: Path, backend: str) -> Path | None:
    """``mappings/<backend>.yml`` when the backend has its own field map, else
    ``mappings/generic.yml`` (with a warning for a non-generic backend), else ``None``."""
    own = root / "mappings" / f"{backend}.yml"
    if own.exists():
        return own
    generic = root / "mappings" / "generic.yml"
    if backend != "generic":
        print(
            f"warning: no mappings/{backend}.yml; compiling {backend} with the generic field map",
            file=sys.stderr,
        )
    return generic if generic.exists() else None


def _run_evtx(root: Path, map_path: Path | None, backend: str | None, out: Path | None) -> int:
    """``fixtures run-evtx``: 0 every det id caught, 1 a miss, 2 a bad map or backend, 100 could
    not measure (no reader, an unreadable or changed file, a rule that cannot be scored)."""
    import json

    from homelabnext.state import atomic_write_text

    from . import evtx

    if backend is None:
        names = compiled_backends()
        if len(names) != 1:
            print(f"name one backend with --backend: {', '.join(names)}", file=sys.stderr)
            return 2
        (backend,) = names
    elif backend not in compiled_backends():
        print(
            f"backend {backend!r} cannot evaluate what it compiles; "
            f"known: {', '.join(compiled_backends())}",
            file=sys.stderr,
        )
        return 2
    try:
        fixture_map = evtx.load_map(map_path or root / evtx.DIR / evtx.MAP_NAME)
        report = evtx.run_evtx(root, fixture_map, load_rules(root), backend)
    except (evtx.EvtxFixtureError, RuleError) as exc:
        print(exc, file=sys.stderr)
        return 2
    except evtx.EvtxReaderMissing as exc:
        print(f"could not measure: {exc}", file=sys.stderr)
        return 100  # could not measure (invariants-runner convention)
    except Exception as exc:
        # exit 1 means "missed" here, and an uncaught error would leave with 1: say what broke
        # and answer "could not measure"
        import traceback

        traceback.print_exc()
        print(f"could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 100
    print(report.render())
    if out:
        try:
            atomic_write_text(out, json.dumps(report.as_doc(), indent=2) + "\n")
        except Exception as exc:
            # the verdicts are printed above: a miss stays a miss, anything else was not recorded
            print(f"could not write {out}: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1 if report.exit_code == 1 else 100
        print(f"wrote {out}", file=sys.stderr)
    return report.exit_code


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hnx detections")
    ap.add_argument("--root", default="detections", type=Path)
    sub = ap.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("lint")
    lp.add_argument(
        "--native", action="store_true", help="lint the native rules (ADR-0049 decision 2)"
    )
    rp = sub.add_parser("run")
    rp.add_argument(
        "--native",
        action="store_true",
        help="send the native fixtures through the engine's rule tester",
    )
    rp.add_argument(
        "--engine",
        action="store_true",
        help="send the Sigma rules' engine fixtures through the engine's rule tester",
    )
    rp.add_argument(
        "--manager-url", help="the manager API (https://host:port); with --native or --engine"
    )
    rp.add_argument(
        "--ca", help="the manager's certificate (verification is never off); with --native"
    )
    rp.add_argument("--user", help="the manager API account; with --native")
    mp = sub.add_parser("map")
    mp.add_argument("--check", action="store_true")
    mp.add_argument(
        "--base",
        type=int,
        default=detmap.DEFAULT_BASE,
        help="the first engine number of a new map (an existing map continues after its highest)",
    )
    cv = sub.add_parser("coverage", help="ATT&CK coverage from rules whose fixtures pass (D-04)")
    cv.add_argument("--out", type=Path, help="write the report here (default: stdout)")
    cv.add_argument("--check", type=Path, help="fail unless this golden report is current")
    ln = sub.add_parser("lint-ids")
    ln.add_argument("paths", nargs="*", type=Path)
    cp = sub.add_parser("compile")
    cp.add_argument("backend")
    cp.add_argument("--out", type=Path, help="write the bundle here (default: stdout)")
    vt = sub.add_parser(
        "validate-techniques",
        help="check each rule's ATT&CK ids against an engine's known-id snapshot",
    )
    vt.add_argument("--backend", default="wazuh")
    vt.add_argument(
        "--snapshot",
        help="snapshot file (overrides the backend's default); .yml/.yaml/.json/.txt",
    )
    vt.add_argument(
        "--suggest-parent",
        action="store_true",
        help="for an unknown sub-technique whose parent IS known, suggest tagging the parent",
    )
    fx = sub.add_parser("fixtures", help="recorded-event fixtures (docs/detections.md)")
    fx_sub = fx.add_subparsers(dest="fixtures_cmd", required=True)
    fe = fx_sub.add_parser(
        "run-evtx",
        help="event-log files through the compiled rules: caught or missed per det id, no engine",
    )
    fe.add_argument("--map", type=Path, help="the fixture map (default: under the root)")
    fe.add_argument("--backend", help="the backend to compile with (default: the compiled one)")
    fe.add_argument("--out", type=Path, help="also write the report here, as JSON")
    a = ap.parse_args(argv)
    root: Path = a.root
    mapfile = root / "det_map.yml"

    if a.cmd == "lint" and a.native:
        from . import native

        sigma = {r.det_id for r in load_rules(root)} if (root / "sigma").is_dir() else set()
        probs = native.lint_native(root, sigma)
        print("\n".join(probs) or "native lint ok")
        return 1 if probs else 0
    if a.cmd == "run" and (a.native or a.engine):
        import os

        from . import native

        pw = os.environ.get("HNX_MANAGER_API_PASSWORD", "")
        if not (a.manager_url and a.ca and a.user and pw):
            print(
                "run --native needs --manager-url, --ca, --user and HNX_MANAGER_API_PASSWORD",
                file=sys.stderr,
            )
            return 2
        tester = native.ManagerLogtest(a.manager_url, a.user, pw, a.ca)
        if a.engine:
            from . import engine

            m = detmap.load(mapfile) if mapfile.exists() else {"entries": {}}
            probs, ran = engine.run_engine(root, load_rules(root), m["entries"], tester)
            print("\n".join(probs) or f"engine fixtures ok ({ran} through the engine)")
            return 1 if probs or ran == 0 else 0
        probs, ran = native.run_native(root, tester)
        print("\n".join(probs) or f"native fixtures ok ({ran} through the engine)")
        return 1 if probs or ran == 0 else 0
    if a.cmd == "fixtures":
        return _run_evtx(root, a.map, a.backend, a.out)
    if a.cmd == "lint":
        probs = lint.lint_rules(root)
        print("\n".join(probs) or "lint ok")
        return 1 if probs else 0
    if a.cmd == "run":
        rep = run_all(root)
        print(rep.render())
        # the same fixtures through every backend that can evaluate what it compiled
        compiled = [run_compiled(root, name, rep) for name in compiled_backends()]
        for b in compiled:
            print(b.render())
        return 0 if rep.ok and all(b.ok for b in compiled) else 1
    if a.cmd == "map":
        rules = load_rules(root)
        existing = detmap.load(mapfile) if mapfile.exists() else None
        if a.check:
            probs = detmap.check_current(rules, existing or {"entries": {}})
            print("\n".join(probs) or "det map current")
            return 1 if probs else 0
        mapfile.write_text(
            detmap.dump(detmap.generate(rules, existing, base=a.base)), encoding="utf-8"
        )
        print(f"wrote {mapfile}")
        return 0
    if a.cmd == "coverage":
        rep = coverage.report_for(root)
        if a.check:
            golden = a.check.read_text(encoding="utf-8") if a.check.exists() else "{}"
            probs = coverage.check_golden(rep, golden)
            print("\n".join(probs) or f"ATT&CK coverage report current ({a.check})")
            return 1 if probs else 0
        text = coverage.dumps(rep)
        if a.out:
            a.out.write_text(text, encoding="utf-8")
            print(f"wrote {a.out}")
        else:
            sys.stdout.write(text)
        return 0
    if a.cmd == "lint-ids":
        m = detmap.load(mapfile) if mapfile.exists() else None
        files = a.paths or lint.find_agent_files(Path("."))
        probs = lint.lint_agent_ids(files, m, str(mapfile))
        print("\n".join(probs) or "no engine rule numbers in agent-facing files")
        return 1 if probs else 0
    if a.cmd == "compile":
        m = detmap.load(mapfile) if mapfile.exists() else {"entries": {}}
        fm = mapping_for(root, a.backend)
        try:
            bindings = load_bindings(
                _yaml_safe_load(fm.read_text(encoding="utf-8")) if fm is not None else None
            )
        except BindingError as exc:
            print(f"{fm}: {exc}", file=sys.stderr)
            return 2
        tgt = Target(a.backend, load_mapping(fm), m["entries"], logsources=bindings)
        be = get_backend(a.backend)
        # an unsupported (inert) or deprecated rule is tested but never shipped to an engine; a
        # rule awaiting its source is compiled (so a port the engine cannot take shows now, not on
        # the day the source is enrolled) and left out; a rule this engine cannot express is
        # reported and left out, never aborting the bundle
        arts, skipped, waiting = [], [], []
        for r in load_rules(root):
            if not r.deployable and not r.awaiting_source:
                continue
            try:
                art = be.compile(r, tgt)
            except UnsupportedConstruct as exc:
                skipped.append(f"{r.det_id}: not expressible in {a.backend} ({exc})")
                continue
            (waiting if r.awaiting_source else arts).append(art)
        text = be.bundle(arts) if hasattr(be, "bundle") else "\n".join(x.content for x in arts)
        if a.out:
            tmp = a.out.with_name(a.out.name + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            tmp.replace(a.out)
            print(f"wrote {a.out} ({len(arts)} rule(s))", file=sys.stderr)
        else:
            sys.stdout.write(text)
        for art in waiting:
            print(f"awaiting source, compiled and left out: {art.det_id}", file=sys.stderr)
        for line in skipped:
            print(f"left out of the bundle: {line}", file=sys.stderr)
        return 1 if skipped else 0
    if a.cmd == "validate-techniques":
        rules = load_rules(root)
        try:
            known = _resolve_known_ids(root, a.backend, a.snapshot)
        except (OSError, ValueError, yaml.YAMLError) as exc:
            print(f"could not load the ATT&CK known-id snapshot: {exc}", file=sys.stderr)
            return 100  # could not measure (invariants-runner convention)
        if known is None:
            print(
                f"no ATT&CK known-id snapshot for backend {a.backend!r}; set its "
                f"'known_ids_snapshot' or pass --snapshot",
                file=sys.stderr,
            )
            return 100  # could not measure (invariants-runner convention)
        probs = attack.validate_rules(rules, known, suggest_parent=a.suggest_parent)
        print("\n".join(probs) or "ATT&CK ids all known to the engine")
        return 1 if probs else 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
