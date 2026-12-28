# SPDX-License-Identifier: Apache-2.0
"""``hnx models``: the model store and the serving plan.

``hnx models store validate STORE [--roles ROLES] [--instances INSTANCES]``  the manifest is
    well formed (one copy per source, revision and quant; pinned commits; engines that can
    serve the format); with ``--roles``, every model-role binding resolves to a store entry an
    engine may serve; with ``--instances``, every ``llamacpp_adapters`` entry of every listed
    serving instance fits the base it serves (ADR-0055 decision 10:
    :func:`homelabnext.models.store.adapter_fits_served`)
``hnx models store check STORE [--root DIR] [--only ID] [--sizes-only]``  the files on disk are
    the manifest's, by size and sha256 (and nothing unlisted sits beside them)
``hnx models store list STORE [--json]``  every entry with its size and digest (the value a role
    binding pins)
``hnx models serving render|check SPEC OUT_DIR``  the vllm_server role's instances from a
    serving spec (store + role table + engines), or a drift check

The instances file is JSON: ``{"instances": [{"logical_id": str, "model_store_id": str,
"adapters": [...]}]}`` — each ``adapters`` list is one serving instance's
``llamacpp_adapters``, with every adapter's ``id``, ``store_id``, ``run``, ``file`` and
``digest`` compared with the manifest entry.  A site runs this command in its own checks
before a deploy, where the manifest and the instance's settings are known and no file has
been laid out yet, and does not deploy on a mismatch.

Validate's instance check always prints one summary line (``N instance(s), M adapter(s)
compared``), so an empty or mis-spelt input cannot be mistaken for a passing check: an
empty ``instances`` list, an unknown key in an instance (a mis-spelt ``adapters`` key
included), a missing ``model_store_id``, and a non-UTF-8 file all exit 2.  An instance
with ``adapters: []`` is fine and counts as 0 adapters compared.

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

_INSTANCE_KEYS = frozenset({"logical_id", "model_store_id", "adapters"})


def _once(pairs: list[tuple[str, object]]) -> dict:
    """A JSON map in which no key stands twice: json keeps the last and drops the others unseen."""
    out = dict(pairs)
    if len(out) != len(pairs):
        keys = [k for k, _ in pairs]
        raise ValueError(f"key(s) given twice: {sorted({k for k in keys if keys.count(k) > 1})!r}")
    return out


def _instance_problems(store, path: str) -> tuple[list[str], int, int, int]:
    """Read ``path`` (JSON), run :func:`adapter_fits_served` for every instance it lists, and
    return ``(problems, exit, instances_compared, adapters_compared)``.

    Exit is 2 when the file is unreadable, not UTF-8 or not JSON, when a key stands twice in a
    map, when its top-level shape is wrong (another key beside ``instances`` included), when the list of instances is empty, or when an instance is malformed (missing
    ``model_store_id``, ``adapters`` not a list, keys that are not one of ``logical_id``,
    ``model_store_id`` or ``adapters``: "compared nothing" never passes).  Exit is 1 when a
    pair does not fit.  Exit is 0 only when every instance was compared against the store.
    An instance with ``adapters: []`` is fine and counts as 0 adapters compared."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return [f"instances {path}: {exc}"], 2, 0, 0
    except UnicodeDecodeError as exc:
        return [f"instances {path}: not UTF-8 ({exc})"], 2, 0, 0
    try:
        doc = json.loads(text, object_pairs_hook=_once)
    except (ValueError, RecursionError) as exc:
        return [f"instances {path}: not usable JSON ({exc})"], 2, 0, 0
    if (
        not isinstance(doc, Mapping)
        or set(doc) != {"instances"}
        or not isinstance(doc["instances"], list)
    ):
        return (
            [
                f"instances {path}: top level is {{'instances': [...]}} alone; each item is a map with "
                "'logical_id', 'model_store_id' and 'adapters' (empty list allowed)"
            ],
            2,
            0,
            0,
        )
    items = doc["instances"]
    if not items:
        return (
            [
                f"instances {path}: 'instances' is empty; name every serving instance (an "
                "'adapters: []' instance is fine, but the list itself must not be empty)"
            ],
            2,
            0,
            0,
        )
    problems: list[str] = []
    exit_code = 0
    adapters_total = 0
    for i, inst in enumerate(items):
        where = f"instance[{i}]"
        if not isinstance(inst, Mapping):
            problems.append(f"{where}: must be a map")
            exit_code = max(exit_code, 2)
            continue
        lid = inst.get("logical_id") or f"<{i}>"
        extra = sorted(k for k in inst if k not in _INSTANCE_KEYS)
        if extra:
            problems.append(
                f"instance {lid!r}: unknown key(s) {extra!r} (a misspelt key reads as 'no "
                "adapters' and lets a wrong adapter slip through)"
            )
            exit_code = max(exit_code, 2)
            continue
        if "model_store_id" not in inst:
            problems.append(f"instance {lid!r}: no 'model_store_id'")
            exit_code = max(exit_code, 2)
            continue
        if "adapters" not in inst:
            problems.append(
                f"instance {lid!r}: no 'adapters' key (write 'adapters: []' for an instance "
                "with none, so 'compared nothing' is explicit)"
            )
            exit_code = max(exit_code, 2)
            continue
        adapters = inst["adapters"]
        if not isinstance(adapters, list):
            problems.append(f"instance {lid!r}: 'adapters' must be a list")
            exit_code = max(exit_code, 2)
            continue
        adapters_total += len(adapters)
        for p in adapter_fits_served(store, str(inst["model_store_id"]), adapters):
            problems.append(f"instance {lid!r}: {p}")
            exit_code = max(exit_code, 1)
    return problems, exit_code, len(items), adapters_total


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
        help="validate: also check each serving instance's adapters fit its base (JSON)",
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
        instances_bad = False
        if args.instances is not None:
            inst_probs, instances_exit, n_inst, n_adap = _instance_problems(store, args.instances)
            for p in inst_probs:
                print(f"models: {p}", file=sys.stderr)
            # The summary line is always printed (so an empty check cannot be mistaken for
            # a passing one): it says what was compared, whatever the verdict.
            print(f"models: {n_inst} instance(s), {n_adap} adapter(s) compared")
            if instances_exit >= 2:
                return instances_exit
            instances_bad = instances_exit == 1
        for p in problems:
            print(f"models: {p}", file=sys.stderr)
        if not problems and not instances_bad:
            print(f"models: {len(store.entries)} store entries valid")
        return 1 if (problems or instances_bad) else 0
    problems = check_disk(store, args.root, only=args.only, sizes_only=args.sizes_only)
    for p in problems:
        print(f"models: {p}", file=sys.stderr)
    if not problems:
        n = len(args.only) if args.only else len(store.entries)
        how = "by size" if args.sizes_only else "by sha256"
        print(f"models: {n} store entries match the manifest {how}")
    return 1 if problems else 0
