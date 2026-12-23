# SPDX-License-Identifier: Apache-2.0
"""``hnx range``: check a range manifest and print what it would create (modules/range-composer).

``plan MANIFEST --templates F --scope F --guests DIR --classifier F`` prints one row per member and
changes nothing: it starts no process, opens no socket and writes no file.

What counts as taken: every other manifest in the folder MANIFEST really is in (a link is followed)
and every guest record in DIR: the ``*.yml`` and ``*.yaml`` files, whatever the case of the suffix,
whose names do not start with ``_``. Every neighbour must pass the manifest schema and every record
the guest model's checks (a vm or lxc with a vmid). Neither folder may hold a folder, a dangling link
or a link without a YAML suffix.

The classifier is the scope-tools file (``hnx_artex_cc.py``). It is EXECUTED as Python: name only a
file you trust.

Exit codes: 0 clean plan, 2 invalid or refused, 3 blocked (a template is missing on that node),
100 could not measure (an input is not given, unreadable or not as its schema says, or the classifier
cannot be used)."""

from __future__ import annotations

import argparse
import ipaddress
import sys
import types
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import UniqueKeyStrDateLoader
from homelabnext.compute.loader import schema_problems
from homelabnext.compute.model import Guest
from homelabnext.generators.safe import control_char_paths

from . import plan as planner

INVALID, UNMEASURED = 2, 100
_NONE: Any = object()  # not loaded; ``None`` is what an empty file loads as


class Unmeasured(Exception):
    """An input the plan needs could not be judged: never a clean plan."""


def _load(path: Path) -> Any:
    """The YAML document in ``path``. No SOPS: decrypting would start a process."""
    text = path.read_text(encoding="utf-8")
    try:
        return yaml.load(text, Loader=UniqueKeyStrDateLoader)
    except ValueError as exc:  # a number too long to convert: not a YAMLError of its own
        raise yaml.YAMLError(f"a value cannot be read: {exc}") from exc


def _is_document(path: Path) -> bool:
    return path.suffix.lower() in (".yml", ".yaml")


def _documents(directory: Path, *, skip: str | None = None) -> list[tuple[Path, Any]]:
    """Every YAML file of ``directory`` not starting with ``_``. Nothing that could hold one is
    passed over: a folder, a dangling link or a link without a YAML suffix is a failure."""
    out = []
    try:
        for path in sorted(directory.iterdir()):
            if path.is_dir():
                raise Unmeasured(f"{path} is a folder: what is inside it would not be read")
            if path.is_symlink() and not (path.exists() and _is_document(path)):
                raise Unmeasured(f"{path} is a link that leads nowhere or has no YAML suffix")
            if _is_document(path) and not path.name.startswith("_") and path.name != skip:
                try:
                    out.append((path, _load(path)))
                except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
                    raise Unmeasured(f"cannot read {path}: {exc}") from exc
    except OSError as exc:
        raise Unmeasured(f"cannot list {directory}: {exc}") from exc
    return out


def _vmid_of(address: ipaddress.IPv4Address) -> int:
    return address.packed[-1]


def _address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """An IPv4-mapped IPv6 address is the IPv4 address it names."""
    address = ipaddress.ip_address(text)
    return getattr(address, "ipv4_mapped", None) or address


def guest_claims(directory: Path) -> tuple[list[planner.Claim], int]:
    """What the guest records hold (addresses, gateways, VMIDs, hostnames), and how many there
    are. A record is read only when it is exactly what the guest schema says."""
    documents = _documents(directory)
    if not documents:
        raise Unmeasured(f"{directory} holds no guest record")
    claims = []
    for path, doc in documents:
        # the three checks of the guest model's load_guests, which itself may run sops
        unsafe = list(control_char_paths(doc))
        if unsafe:
            raise Unmeasured(f"{path}: {'; '.join(unsafe[:3])}")
        problems = schema_problems(doc, path.name)
        if problems:
            raise Unmeasured(f"{path}: {'; '.join(p.message for p in problems[:3])}")
        if Guest(doc, source=path.name).name != path.stem:
            raise Unmeasured(f"{path}: the file name is not the id {doc['id']!r}")
        network, placement = doc["network"], doc["placement"]
        vmid, node = placement.get("vmid"), placement["node"]
        if vmid is None and doc["kind"] in ("vm", "lxc"):
            raise Unmeasured(f"{path}: a {doc['kind']} without placement.vmid")
        owner = f"guest record {path.name}"
        try:
            texts = [network["ip"], *(a["address"] for a in network.get("extra_addresses", []))]
            claims += [planner.Claim(_address(t), None, owner) for t in texts]
            gateway = network.get("gateway", "inherit")
            if gateway != "inherit":
                claims.append(planner.Claim(_address(gateway), None, f"the gateway of {owner}"))
        except ValueError as exc:
            raise Unmeasured(f"{path}: {exc}") from exc
        claims.append(
            planner.Claim(
                None,
                None if vmid is None else int(vmid),
                owner,
                node=node,
                hostname=doc["id"].removeprefix("guest:"),
            )
        )
    return claims, len(documents)


def manifest_claims(manifest: Path) -> tuple[list[planner.Claim], list[tuple[str, str]]]:
    """What the other manifests beside ``manifest`` (a resolved path) hold, and each one's file
    and range name."""
    claims, names = [], []
    for path, doc in _documents(manifest.parent, skip=manifest.name):
        problems = planner.manifest_problems(doc)
        if problems:
            raise Unmeasured(
                f"{path}: {'; '.join(problems[:3])} (every YAML file in this folder is read as a "
                "manifest; names starting with _ are skipped)"
            )
        for member in doc["members"]:
            for text in member["network"]["addresses"]:
                try:
                    address = ipaddress.IPv4Address(text)
                except ValueError as exc:
                    raise Unmeasured(f"{path}: {exc}") from exc
                owner = f"manifest {path.name}"
                node = member["placement"]
                claims.append(planner.Claim(address, _vmid_of(address), owner, node=node))
        names.append((path.name, doc["name"]))
    return claims, names


#: what the classifier reads of a class; it ignores any other key, so a typo would drop a network
_CLASS_KEYS = frozenset({"cidrs", "range_slice", "aws_account_ids", "note"})
#: the classes the classifier knows
_CLASSES = frozenset({"trusted", "target", "excluded"})
#: how a top-level key starts (lower case) when it was meant for a class or a class's list
_MEANT_FOR_A_CLASS = ("exclu", "except", "trust", "target", "class", "cidr", "range_sl")


def _one_host(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address ``value`` names when it is exactly one host, else None."""
    try:
        network = ipaddress.ip_network(value) if isinstance(value, str) else None
    except ValueError:
        return None
    if network is None or network.num_addresses != 1:
        return None
    return _address(str(network.network_address))


def scope_claims(scope: Path) -> list[planner.Claim]:
    """Read the scope file strictly (a repeated key drops the first silently in the classifier's
    reader, and a misspelled one is ignored there). One host listed by itself under an unknown
    ``target`` key is let through and claimed: what the key means is not known here."""
    claims = []
    try:
        doc = _load(scope)
        meant = sorted(
            str(k) for k in doc if k != "classes" and str(k).lower().startswith(_MEANT_FOR_A_CLASS)
        )
        if meant:
            raise ValueError(f"{meant} at the top level would be ignored")
        classes = sorted(str(k) for k in set(doc["classes"]) - _CLASSES)
        if classes:
            raise ValueError(f"unknown classes {classes}")
        for name, block in doc["classes"].items():
            unknown = []
            for key in set(block or {}) - _CLASS_KEYS:
                host = _one_host(block[key]) if name == "target" else None
                if host is None:
                    unknown.append(str(key))
                    continue
                owner = f"scope key target.{key}, which the classifier ignores"
                claims.append(planner.Claim(host, None, owner))
            if unknown:
                raise ValueError(f"class {name!r} has unknown keys {sorted(unknown)}")
    except (
        OSError,
        UnicodeDecodeError,
        yaml.YAMLError,
        KeyError,
        TypeError,
        AttributeError,
        ValueError,
    ) as exc:
        raise Unmeasured(f"cannot judge the scope file {scope}: {exc}") from exc
    return claims


def load_classifier(classifier: Path, scope: Path) -> Callable[[str], str]:
    """``classify(address)`` from the given file and scope. Compiled here, not imported: an import
    would write a bytecode cache beside the file."""
    name = "hnx_range_classifier"
    module = types.ModuleType(name)
    module.__file__ = str(classifier)
    try:
        code = compile(classifier.read_bytes(), str(classifier), "exec", dont_inherit=True)
        sys.modules[name] = module  # dataclasses look their module up
        exec(code, module.__dict__)
        loader = module.ScopeClassifier.from_path
    except (Exception, SystemExit) as exc:
        raise Unmeasured(f"cannot load the classifier {classifier}: {exc!r}") from exc
    try:
        classify = loader(scope).classify
    except (Exception, SystemExit) as exc:
        raise Unmeasured(f"cannot load the scope file {scope}: {exc}") from exc

    def answer(address: str) -> str:
        try:
            return classify(address)
        except (Exception, SystemExit) as exc:
            raise Unmeasured(f"the classifier failed on {address}: {exc}") from exc

    return answer


def _table(rows: Sequence[planner.Row]) -> str:
    lines = [("HOSTNAME", "ROLE", "NODE", "TEMPLATE_VMID", "VMID", "ADDRESS")]
    for r in rows:
        template = "-" if r.template_vmid is None else str(r.template_vmid)
        lines.append((r.hostname, r.role, r.node, template, str(r.vmid), r.address))
    widths = [max(len(line[i]) for line in lines) for i in range(len(lines[0]))]
    return "\n".join(
        "  ".join(cell.ljust(w) for cell, w in zip(line, widths, strict=True)).rstrip()
        for line in lines
    )


def _plural(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"


def _plan(args: argparse.Namespace) -> int:
    unmeasured = [
        f"--{flag} was not given"
        for flag in ("templates", "scope", "guests", "classifier")
        if getattr(args, flag) is None
    ]
    invalid: list[str] = []

    def measure(fn: Callable[[], Any], *needs: str | None) -> Any:
        """``fn()``, or ``_NONE`` when an input it needs is not given or cannot be judged."""
        if None in needs:
            return _NONE
        try:
            return fn()
        except Unmeasured as exc:
            unmeasured.append(str(exc))
            return _NONE

    def document(path: Path) -> Any:
        try:
            return _load(path)
        except (OSError, UnicodeDecodeError) as exc:
            raise Unmeasured(f"cannot read {path}: {exc}") from exc
        except yaml.YAMLError as exc:
            invalid.append(f"{path}: not valid YAML: {exc}")
            return _NONE

    manifest_path = Path(args.manifest).resolve()
    if not _is_document(manifest_path):
        invalid.append(f"{manifest_path}: the manifest does not end in .yml or .yaml")
    manifest = measure(lambda: document(manifest_path))
    registry = measure(lambda: document(Path(args.templates)), args.templates)
    if registry is not _NONE:
        problems = planner.registry_problems(registry)
        invalid += [f"{args.templates}: {p}" for p in problems]
        registry = _NONE if problems else registry
    classify = measure(
        lambda: load_classifier(Path(args.classifier), Path(args.scope)),
        args.classifier,
        args.scope,
    )
    listed = measure(lambda: scope_claims(Path(args.scope)), args.scope)
    guests = measure(lambda: guest_claims(Path(args.guests)), args.guests)
    others = measure(lambda: manifest_claims(manifest_path))
    if others is not _NONE:
        seen: dict[str, str] = {}
        own = manifest.get("name") if isinstance(manifest, Mapping) else None
        mine = [(manifest_path.name, own)] if isinstance(own, str) else []
        for file, range_name in [*mine, *others[1]]:
            if range_name in seen:
                invalid.append(f"name {range_name!r} is used by both {seen[range_name]} and {file}")
            seen.setdefault(range_name, file)

    result = None
    if _NONE not in (manifest, registry, classify):
        claims = [c for found in (guests, others) if found is not _NONE for c in found[0]]
        claims += [] if listed is _NONE else listed
        planned = measure(
            lambda: planner.plan(
                manifest,
                file_stem=manifest_path.stem,
                registry=registry,
                classify=classify,
                claims=claims,
            )
        )
        result = None if planned is _NONE else planned

    for label, lines in (
        ("could not measure", unmeasured),
        ("invalid", invalid),
        ("refused", result.refused if result else []),
        ("blocked", result.blocked if result else []),
    ):
        for line in lines:
            print(f"{label}: {line}", file=sys.stderr)
    if unmeasured:
        print("hnx range: could not measure: no plan", file=sys.stderr)
        return UNMEASURED
    if invalid or result is None or result.refused:
        print("hnx range: refused: no plan", file=sys.stderr)
        return INVALID

    ttl = manifest["ttl"]
    print(
        f"range {manifest['name']}  owner {manifest['owner']}  "
        f"ttl {ttl if ttl == 'persistent' else _plural(ttl, 'day')} (information only)"
    )
    print(
        f"checked against {_plural(guests[1], 'guest record')} and "
        f"{_plural(len(others[1]), 'other manifest')}"
    )
    print(_table(result.rows))
    if result.blocked:
        print("BLOCKED: a template is missing, this range cannot be built")
    else:
        print(f"clean: {_plural(len(result.rows), 'row')}")
    return result.exit_code


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hnx range", description=__doc__.split("\n\n")[0], allow_abbrev=False
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser(
        "plan",
        help="check a manifest and print one row per member; changes nothing",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    c.add_argument("manifest", help="the range manifest, <name>.yml")
    # not argparse-required: a missing input is "could not measure" (100), not a usage error
    c.add_argument("--templates", help="the template registry (needed)")
    c.add_argument("--scope", help="the scope file the classifier reads (needed)")
    c.add_argument("--guests", help="directory of guest records (needed)")
    c.add_argument(
        "--classifier",
        help="path to hnx_artex_cc.py (needed); the file is EXECUTED, name only one you trust",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(list(argv) if argv is not None else None)
    try:
        return _plan(args)
    except Exception as exc:  # a fault here must not pass for any verdict about the range
        print(f"hnx range: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return UNMEASURED


if __name__ == "__main__":
    sys.exit(main())
