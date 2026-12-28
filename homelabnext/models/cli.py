# SPDX-License-Identifier: Apache-2.0
"""``hnx models``: the model store and the serving plan.

``hnx models store validate STORE [--roles ROLES] [--instances INSTANCES]``  the manifest is
    well formed (one copy per source, revision and quant; pinned commits; engines that can
    serve the format); with ``--roles``, every model-role binding resolves to a store entry an
    engine may serve; with ``--instances``, every ``llamacpp_adapters`` entry of every listed
    llamacpp instance fits the base it serves (ADR-0055 decision 10:
    :func:`homelabnext.models.store.adapter_fits_served`)
``hnx models store check STORE [--root DIR] [--only ID] [--sizes-only]``  the files on disk are
    the manifest's, by size and sha256 (and nothing unlisted sits beside them)
``hnx models store list STORE [--json]``  every entry with its size and digest (the value a role
    binding pins)
``hnx models serving render|check SPEC OUT_DIR``  the vllm_server role's instances from a
    serving spec (store + role table + engines), or a drift check

The instances file is JSON: ``{"instances": [{"logical_id": str, "model_store_id": str,
"adapters": [...]}]}`` — ``adapters`` is each llamacpp instance's ``llamacpp_adapters``
list; only ``id`` and ``store_id`` of each adapter are read, the role-level ``run``, ``file``
and ``digest`` are ignored.

Exit codes: 0 ok, 1 invalid or drift, 2 usage or unreadable input.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from pathlib import Path

from homelabnext.registry.models import RoleTable, RoleTableError

from . import serving
from .store import (
    StoreError,
    StoreUnreadable,
    adapter_fits_served,
    bindings_problems,
    check_disk,
    load,
)


def _instance_problems(store, path: str) -> tuple[list[str], int]:
    """Read ``path`` (JSON), run :func:`adapter_fits_served` for every instance it lists, and
    return ``(problems, exit)`` — exit is 2 if the file is unreadable or malformed, 1 if an
    instance is invalid, 0 otherwise."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return [f"instances {path}: {exc}"], 2
    try:
        doc = json.loads(text)
    except ValueError as exc:
        return [f"instances {path}: not JSON ({exc})"], 2
    if not isinstance(doc, Mapping) or not isinstance(doc.get("instances"), list):
        return [
            f"instances {path}: top level is {{'instances': [...]}}; each item is a map with "
            "'logical_id', 'model_store_id', 'adapters'"
        ], 2
    problems: list[str] = []
    for i, inst in enumerate(doc["instances"]):
        where = f"instance[{i}]"
        if not isinstance(inst, Mapping):
            problems.append(f"{where}: must be a map")
            continue
        lid = inst.get("logical_id") or f"<{i}>"
        if "model_store_id" not in inst:
            problems.append(f"instance {lid!r}: no 'model_store_id'")
            continue
        adapters = inst.get("adapters") or []
        if not isinstance(adapters, list):
            problems.append(f"instance {lid!r}: 'adapters' must be a list")
            continue
        for p in adapter_fits_served(store, str(inst["model_store_id"]), adapters):
            problems.append(f"instance {lid!r}: {p}")
    return problems, 0


def main(argv: list[str]) -> int:
    if argv[:1] == ["serving"]:
        return serving.main(argv[1:])
    ap = argparse.ArgumentParser(prog="hnx models", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("store", help="the model store manifest")
    st.add_argument("action", choices=("validate", "check", "list"))
    st.add_argument("store")
    st.add_argument("--roles", help="validate: also resolve every binding of this role table")
    st.add_argument(
        "--instances",
        help="validate: also check each llamacpp instance's adapters fit its base (JSON)",
    )
    st.add_argument("--root", help="check: the store root on disk (default: the manifest's)")
    st.add_argument("--only", action="append", help="check: this entry only (repeatable)")
    st.add_argument("--sizes-only", action="store_true", help="check: skip the sha256 pass")
    st.add_argument("--json", action="store_true", help="list: JSON")
    sub.add_parser("serving", help="render|check SPEC OUT_DIR (the vllm_server instances)")
    args = ap.parse_args(argv)
    try:
        store = load(args.store)
    except StoreUnreadable as exc:
        print(f"models: {exc}", file=sys.stderr)
        return 2
    except StoreError as exc:
        print(f"models: {args.store}: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"models: cannot read {args.store}: {exc}", file=sys.stderr)
        return 2
    if args.action == "list":
        rows = store.to_listing()
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                print(f"{r['id']}\t{r['format']}/{r['quant']}\t{r['size']}\t{r['digest']}")
        return 0
    if args.action == "validate":
        problems: list[str] = []
        if args.roles:
            try:
                problems = bindings_problems(store, RoleTable.load(args.roles))
            except RoleTableError as exc:  # readable but invalid: 1, as serving reports it
                print(f"models: role table {args.roles}: {exc}", file=sys.stderr)
                return 1
            except (OSError, ValueError) as exc:  # unreadable or not JSON
                print(f"models: role table {args.roles}: {exc}", file=sys.stderr)
                return 2
        if args.instances:
            inst_probs, inst_exit = _instance_problems(store, args.instances)
            if inst_exit:
                for p in inst_probs:
                    print(f"models: {p}", file=sys.stderr)
                return inst_exit
            problems += inst_probs
        for p in problems:
            print(f"models: {p}", file=sys.stderr)
        if not problems:
            print(f"models: {len(store.entries)} store entries valid")
        return 1 if problems else 0
    problems = check_disk(store, args.root, only=args.only, sizes_only=args.sizes_only)
    for p in problems:
        print(f"models: {p}", file=sys.stderr)
    if not problems:
        n = len(args.only) if args.only else len(store.entries)
        how = "by size" if args.sizes_only else "by sha256"
        print(f"models: {n} store entries match the manifest {how}")
    return 1 if problems else 0
