# SPDX-License-Identifier: Apache-2.0
"""The contract surface of a suite, its import-closure digest and the lock (ADR-0041 decision 2).

* :func:`extract` reads the surface of one contract version off the code: the checks live at it,
  the protocol members, the data types, the feature vocabulary and the declared schemas.  It is
  extracted, never written by hand.
* :func:`import_closure` and :func:`closure_digest` say which code a suite's checks are made of
  and hash it with documentation stripped, so a docstring edit keeps the digest and a helper edit
  changes it for every suite that imports it.  The members are the suite, everything it reaches
  through imports outside the library (helpers such as ``_util``, fakes), the protocol module the
  suite names, and the ``homelabnext`` modules those files import *directly*, not what those
  import in turn (so a library helper behind a re-export, such as ``FakeLake``, ``FakeSender``,
  ``Notifier`` or ``runtime_labels``, is outside);
  ``homelabnext.conform`` itself is never one.  Following the library all the way made some
  closures 324 modules wide, touched by 88 to 90 of 477 commits in two weeks; under this rule
  each suite's is touched by 1 to 6; a change deeper down is not seen here, and the mutants are what catch it.
* :func:`freeze` writes ``conformance/versions/<cap>.json`` (``schemas/conform/
  contract_versions.schema.json``): one entry per contract version, one patch record per digest.
  Entries and records are append-only; freezing twice changes nothing.

Modules are found by mapping a dotted name onto files under the checkout root, never through
``sys.modules``, so the result does not depend on what happens to be imported.  A suite's code is
only imported by :func:`extract`, through :func:`homelabnext.conform.registry.load_module`.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import importlib
import io
import json
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..schema_registry import schema_registry
from .core import Suite
from .registry import ConformError, find_root, load_module, module_name, schema_problems
from .versions import (
    member_tags,
    minors,
    parse,
    patch_of,
    protocol_members_at,
    suite_ceiling,
    validate,
)

__all__ = [
    "LOCK_DIR",
    "FreezeResult",
    "check_entry",
    "check_version",
    "closure_digest",
    "deprecated_in",
    "extract",
    "freeze",
    "import_closure",
    "live_versions",
    "load_lock",
    "lock_path",
    "lock_summary",
    "record_schema_loads",
    "settle_until",
    "without_new_until",
    "without_retroactive",
]

LOCK_DIR = "conformance/versions"
#: the harness itself is not part of what a suite's checks are made of (ADR-0041 decision 2)
EXCLUDED = "homelabnext.conform"
#: a module of the library is a member when a suite's own files import it, and is not followed
LIBRARY = "homelabnext"
_SCHEMA = "contract_versions"


# ---------------------------------------------------------------------------- import closure


def _file_of(name: str, root: Path) -> Path | None:
    """``a.b.c`` -> ``root/a/b/c.py`` or ``root/a/b/c/__init__.py``, else None."""
    base = root.joinpath(*name.split("."))
    for cand in (base.with_suffix(".py"), base / "__init__.py"):
        if cand.is_file():
            return cand
    return None


def _excluded(name: str) -> bool:
    return name == EXCLUDED or name.startswith(EXCLUDED + ".")


def _protocol_of(node: ast.Call) -> str | None:
    """The protocol module a ``Suite(name, summary, "module:Class")`` call names, or None."""
    if not (isinstance(node.func, ast.Name) and node.func.id == "Suite"):
        return None
    given = [*node.args[2:3], *(k.value for k in node.keywords if k.arg == "protocol")]
    for value in given:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            return value.value.partition(":")[0] or None
    return None


def _strip_docs(tree: ast.AST) -> None:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        body = node.body
        first = body[0] if body else None
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            body[:] = body[1:] or [ast.Pass()]


def _dump(node: Any) -> str:
    """The text of a syntax tree that ``ast.dump(tree, include_attributes=False)`` gives on Python 3.13,
    on every Python the package runs on.  The stock dump differs by version (3.13 leaves out a field
    that is empty or ``None``; 3.11 and 3.12 print each), so a lock frozen on one Python would never
    match the digest of another's (the nightly's 3.11 floor failed ``versions freeze`` on a lock
    written by 3.13).  A field is left out when it is ``None`` or an empty list, except the value of
    a constant, as 3.13 does."""
    if isinstance(node, ast.AST):
        keep = isinstance(node, ast.Constant | ast.MatchSingleton)
        parts = []
        for name in node._fields:
            value = getattr(node, name, None)
            if (value is None and not (keep and name == "value")) or value == []:
                continue
            parts.append(f"{name}={_dump(value)}")
        return f"{type(node).__name__}({', '.join(parts)})"
    if isinstance(node, list):
        return "[" + ", ".join(_dump(x) for x in node) + "]"
    return repr(node)


@lru_cache(maxsize=4096)
def _scan(source: bytes) -> tuple[str, tuple[tuple[int, str | None, tuple[str, ...]], ...]]:
    """``(sha256 of the syntax tree without documentation, imports)`` of one module's bytes.

    An import is ``(level, module, names)``: ``from ..a import b, c`` is ``(2, "a", ("b", "c"))``
    and ``import a.b`` is ``(0, "a.b", ())``.  The protocol module a ``Suite(...)`` call names as a
    string counts as an import, so a suite that never imports it still hashes it.  Comments never reach the tree; docstrings are
    removed from it; line numbers are not dumped.
    """
    tree = ast.parse(source)
    imports: list[tuple[int, str | None, tuple[str, ...]]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imports.append((node.level, node.module, tuple(a.name for a in node.names)))
        elif isinstance(node, ast.Import):
            imports.extend((0, a.name, ()) for a in node.names)
        elif isinstance(node, ast.Call) and (protocol := _protocol_of(node)):
            imports.append((0, protocol, ()))
    _strip_docs(tree)
    digest = hashlib.sha256(_dump(tree).encode()).hexdigest()
    return digest, tuple(imports)


def _resolve(imp: tuple[int, str | None, tuple[str, ...]], package: str) -> list[str]:
    """Dotted names an import may bring in: the module and each imported name that is a module."""
    level, module, names = imp
    if level:
        parts = package.split(".") if package else []
        keep = len(parts) - (level - 1)
        if keep < 0:
            return []
        base = ".".join(parts[:keep] + ([module] if module else []))
    else:
        base = module or ""
    if not base:
        return []
    return [base, *(f"{base}.{n}" for n in names if n != "*")]


def _ancestors(name: str) -> list[str]:
    parts = name.split(".")
    return [".".join(parts[:i]) for i in range(1, len(parts))]


def _library(name: str) -> bool:
    return name == LIBRARY or name.startswith(LIBRARY + ".")


def _walk(module: str, root: Path) -> dict[str, bytes]:
    """name -> source of the members of ``module``'s closure.

    A library module is a member but its imports are not followed.  Importing ``a.b.c`` runs
    ``a/__init__.py`` and ``a/b/__init__.py`` first, so those are members too; a library package
    ``__init__`` is, like any library module, not followed.
    """
    found: dict[str, bytes] = {}
    todo = [module]
    while todo:
        name = todo.pop()
        if name in found or _excluded(name):
            continue
        path = _file_of(name, root)
        if path is None:
            continue
        found[name] = path.read_bytes()
        todo += _ancestors(name)
        package = name if path.name == "__init__.py" else name.rpartition(".")[0]
        try:
            imports = _scan(found[name])[1]
        except SyntaxError as exc:
            raise ConformError(f"{path}: cannot be parsed: {exc.msg}") from exc
        if _library(name):
            continue
        for imp in imports:
            todo += _resolve(imp, package)
    return found


def import_closure(module: str, root: str | Path | None = None) -> list[str]:
    """Sorted dotted names of the members of ``module``'s closure: ``module``, the in-repository
    modules it reaches transitively outside ``homelabnext``, and the ``homelabnext`` modules those
    import directly, with their package ``__init__`` files.

    A ``homelabnext`` module is not followed: most of the library is reachable from a few of its
    packages, and a digest over all of that changes with nearly every commit.  A name a package
    re-exports (``from homelabnext.lake import FakeLake``) makes the package a member, not the
    file that defines the name.  Standard-library and third-party modules are not followed (they
    are not files of ``root``), and ``homelabnext.conform`` is never a member.  A module loaded by ``importlib.import_module`` with
    a computed name is not seen; the suites do not do that.
    """
    return sorted(_walk(module, find_root(root)))


def closure_digest(module: str, root: str | Path | None = None) -> str | None:
    """sha256 over the closure of ``module``: each member's name and the hash of its syntax tree
    with docstrings removed, in name order.  None when ``module`` is not a file of ``root``."""
    sources = _walk(module, find_root(root))
    if module not in sources:
        return None
    h = hashlib.sha256()
    for name in sorted(sources):
        h.update(name.encode() + b"\0" + _scan(sources[name])[0].encode() + b"\n")
    return h.hexdigest()


# ---------------------------------------------------------------------------------- surface


def _const(value: Any) -> str:
    """``repr`` of a contract constant, with sets sorted so the text does not depend on the
    interpreter's hash seed."""
    if isinstance(value, set | frozenset):
        return f"{type(value).__name__}({{{', '.join(sorted(repr(v) for v in value))}}})"
    return repr(value)


def _type_entry(shape: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"name": shape.name, "kind": shape.kind, "module": shape.module}
    if shape.kind == "exception":
        entry["base"] = shape.base
        return entry
    entry["fields"] = [{"name": f.name, "type": f.type, "default": f.default} for f in shape.fields]
    entry["methods"] = sorted(
        ({"name": m.name, "signature": _render(m)} for m in shape.methods), key=lambda m: m["name"]
    )
    if shape.kind == "dataclass":
        entry["frozen"] = shape.frozen
    return entry


def _render(method: Any) -> str:
    from homelabnext.sop.capabilities import render_signature

    return render_signature(method)


def _members(protocols: list[Any], proto_module: Any, version: str) -> list[dict[str, Any]]:
    """Protocol members live at ``version``, with the versions that bound them."""
    live = protocol_members_at(proto_module, version)
    since, until = member_tags(proto_module)
    out: list[dict[str, Any]] = []
    for shape in protocols:
        own = shape.module == proto_module.__name__
        rows = [(m.name, "method", _render(m)) for m in shape.methods] + [
            (f.name, "attribute", f.type) for f in shape.fields
        ]
        for name, kind, sig in rows:
            qual = f"{shape.name}.{name}"
            if own and qual not in live:
                continue
            out.append(
                {
                    "name": qual,
                    "kind": kind,
                    "signature": sig,
                    "since": since.get(qual, "1.0"),
                    "until": until.get(qual),
                }
            )
    return sorted(out, key=lambda m: m["name"])


def check_entry(spec: Any, version: str) -> dict[str, Any]:
    return {
        "id": spec.id,
        "severity": spec.severity_at(version),
        "summary": spec.summary,
        "requires": sorted(spec.requires),
        "skippable": spec.skippable,
        "since": spec.since,
        "until": spec.until,
        "severity_since": dict(spec.severity_since) if spec.severity_since else None,
    }


def extract(capability: str, version: str, root: str | Path | None = None) -> dict[str, Any]:
    """The contract surface of ``capability`` at contract ``version`` (``ValueError`` for a
    version the suite cannot run at).

    ``checks`` (id, severity at the version, summary, required features, skippability, ``since``,
    ``until``), ``members`` (the Protocol members live at it), ``types`` (data types, enums and
    exceptions of the contract module), ``constants``, ``features`` (the feature vocabulary of
    the live checks) and ``schemas`` (``$id`` name to major, as the suite declares in ``SCHEMAS``).
    Documentation is not part of it.
    """
    from homelabnext.sop.capabilities import contract_shapes

    smod = load_module(capability, root)
    suite: Suite = smod.SUITE
    validate(suite, version)
    if not suite.protocol:
        raise ConformError(f"{capability}: the suite names no protocol")
    mod_name, _, proto_name = suite.protocol.partition(":")
    contract = importlib.import_module(mod_name)
    protocols, data, constants, errors = contract_shapes(contract)
    protocols.sort(key=lambda s: s.name != proto_name)
    specs = sorted(suite.specs_at(version), key=lambda s: s.id)
    seen: set[str] = set()
    types: list[dict[str, Any]] = []
    for shape in [*data, *errors]:
        if shape.name not in seen:
            seen.add(shape.name)
            types.append(_type_entry(shape))
    return {
        "checks": [check_entry(s, version) for s in specs],
        "members": _members(protocols, contract, version),
        "types": sorted(types, key=lambda t: t["name"]),
        "constants": sorted(
            ({"name": n, "value": _const(getattr(contract, n))} for n, _ in constants),
            key=lambda c: c["name"],
        ),
        "features": sorted({r for s in specs for r in s.requires}),
        "schemas": {str(k): int(v) for k, v in sorted(dict(getattr(smod, "SCHEMAS", {})).items())},
    }


# --------------------------------------------------------------------------- loaded schemas

_ID = re.compile(r"/homelabnext/([a-z0-9_./-]+)/(\d+)\.\d+$")


def schema_id(path: Path) -> tuple[str, int] | None:
    """``(name, major)`` of the ``$id`` of a schema file, or None when it carries none."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    m = _ID.search(doc.get("$id", "")) if isinstance(doc, dict) else None
    return (m.group(1), int(m.group(2))) if m else None


@contextmanager
def record_schema_loads():
    """The ``$id`` names of the schema files opened inside the block (ADR-0041 decision 8): what a
    suite's run really loads, to hold against what it declares in ``SCHEMAS``.  The shared
    registry is built first, since it reads every schema whether or not anything uses it.  A
    schema read and cached before the block is not seen, so run this in a fresh interpreter."""
    schema_registry()
    paths_opened: set[str] = set()
    seen: set[str] = set()
    real = io.open

    def recording(file: Any, *args: Any, **kwargs: Any) -> Any:
        text = str(file)
        parts = Path(text).parts
        skipped = {"examples", "negative", "_frozen"} & set(parts)
        if text.endswith(".json") and "schemas" in parts and not skipped:
            paths_opened.add(text)
        return real(file, *args, **kwargs)

    io.open = builtins.open = recording
    try:
        yield seen
    finally:
        io.open = builtins.open = real
        for p in paths_opened:
            found = schema_id(Path(p))
            if found:
                seen.add(found[0])


# ------------------------------------------------------------------------------------ lock


def lock_path(capability: str, root: str | Path | None = None) -> Path:
    return find_root(root) / LOCK_DIR / f"{capability}.json"


def load_lock(
    capability: str, root: str | Path | None = None, *, validate_schema: bool = True
) -> dict[str, Any] | None:
    """The lock of ``capability``, or None when the tree has none.  A lock that is not valid JSON
    or does not match ``conform/contract_versions`` is ``ConformError`` (exit 2)."""
    path = lock_path(capability, root)
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ConformError(f"{path.name}: cannot be read: {exc}") from exc
    if validate_schema:
        problems = schema_problems(doc, _SCHEMA)
        if problems:
            raise ConformError(f"{LOCK_DIR}/{path.name}: " + "; ".join(problems))
    if not isinstance(doc, dict) or doc.get("capability") != capability:
        raise ConformError(f"{LOCK_DIR}/{path.name}: does not describe {capability!r}")
    return doc


def live_versions(capability: str, root: str | Path | None = None) -> list[str]:
    """The contract versions the lock holds and has not removed, oldest first; [] without one."""
    lock = load_lock(capability, root, validate_schema=False) or {}
    held = lock.get("versions", {})
    return sorted((v for v, e in held.items() if e.get("status") != "removed"), key=parse)


def check_version(capability: str, version: str, root: str | Path | None = None) -> None:
    """Refuse (``ValueError``) a contract version the lock does not hold or holds as ``removed``.
    A tree without a lock for the capability has no opinion."""
    lock = load_lock(capability, root, validate_schema=False)
    if lock is None:
        return
    entry = lock.get("versions", {}).get(version)
    if entry is None:
        held = ", ".join(sorted(lock.get("versions", {}))) or "none"
        raise ValueError(f"{capability}: contract version {version} is not in the lock ({held})")
    if entry.get("status") == "removed":
        raise ValueError(f"{capability}: contract version {version} is removed")


def settle_until(now: dict[str, Any], frozen: dict[str, Any]) -> dict[str, Any]:
    """``now``, a check or member row, without an ``until`` added since ``frozen``: tagging what a
    later major removes leaves the frozen version as it was (ADR-0041 decision 6).  A changed or
    dropped ``until`` still differs."""
    return {**now, "until": None} if frozen["until"] is None else now


def without_new_until(now: dict[str, Any], frozen: dict[str, Any]) -> dict[str, Any]:
    """:func:`settle_until` over the checks and members of a surface."""
    out = dict(now)
    for key, name in (("checks", "id"), ("members", "name")):
        held = {r[name]: r for r in frozen[key]}
        out[key] = [settle_until(r, held[r[name]]) if r[name] in held else r for r in now[key]]
    return out


def deprecated_in(capability: str, version: str, root: str | Path | None = None) -> str | None:
    """The release that deprecated ``version``, or None when it is not ``deprecated``."""
    lock = load_lock(capability, root, validate_schema=False) or {}
    entry = lock.get("versions", {}).get(version, {})
    if entry.get("status") != "deprecated":
        return None
    return str(entry.get("deprecated_in") or "an unnamed release")


def without_retroactive(
    now: dict[str, Any], frozen: dict[str, Any], suite: Suite
) -> tuple[dict[str, Any], list[str]]:
    """``now`` without the ``retroactive`` checks its lock entry ``frozen`` does not hold (they
    bind an already frozen version, ADR-0041 decision 11), and the ids taken out."""
    held = {c["id"] for c in frozen["checks"]}
    retro = {s.id for s in suite.specs if s.retroactive}
    taken = sorted(c["id"] for c in now["checks"] if c["id"] in retro - held)
    if not taken:
        return now, []
    checks = [c for c in now["checks"] if c["id"] not in taken]
    features = sorted({r for c in checks for r in c["requires"]})
    return {**now, "checks": checks, "features": features}, taken


@dataclass
class FreezeResult:
    path: Path
    changed: bool
    actions: list[str] = field(default_factory=list)


def _record(
    capability: str, patch: int, today: str, root: str | Path | None
) -> dict[str, Any] | None:
    start = module_name(capability)
    digest = closure_digest(start, root)
    if digest is None:
        return None
    return {
        "patch": patch,
        "suite_digest": digest,
        "closure": import_closure(start, root),
        "date": today,
        "retroactive": [],
    }


def freeze(capability: str, root: str | Path | None = None, *, today: str) -> FreezeResult:
    """Write or extend the lock of ``capability`` (``today`` is the ISO date of a new record).

    * No lock: one entry for every contract version the suite names, each ``live``, with the
      surface read now and one patch record.
    * A lock: the surface of the newest version must equal its entry (a changed surface is a new
      version, never a rewrite); a changed digest appends one patch record numbered as
      ``Suite.version`` says, and that number must be above the last one recorded.
    * Nothing changed: nothing is written, so freezing twice is the same as freezing once.

    A ``retroactive`` check may join an already frozen version; the new patch record lists it and,
    unless the newest entry's surface holds it, stores its surface entry in
    ``retroactive_checks``, which is what later changes to it are held against.

    A lock entry or record already written is never changed.  ``ConformError`` says why a freeze
    is refused.
    """
    suite: Suite = load_module(capability, root).SUITE
    ceiling = suite_ceiling(suite)
    patch = patch_of(suite.version)
    path = lock_path(capability, root)
    lock = load_lock(capability, root) or {"capability": capability, "versions": {}}
    held: dict[str, Any] = lock["versions"]
    actions: list[str] = []
    listed = {i for e in held.values() for p in e["patches"] for i in p["retroactive"]}
    joined: set[str] = set()  # retroactive checks no record lists yet
    for minor in minors(suite):
        entry = held.get(minor)
        if entry is not None and entry["status"] == "removed":
            continue  # its code is gone; the entry stays as it was
        record = _record(capability, patch if minor == ceiling else 0, today, root)
        if record is None:
            raise ConformError(f"{capability}: the suite module is not a file of the checkout")
        now = extract(capability, minor, root)
        if entry is not None:
            now, taken = without_retroactive(now, entry["surface"], suite)
            now = without_new_until(now, entry["surface"])
            joined |= set(taken) - listed
        if minor == ceiling:
            record["retroactive"] = sorted(joined)
            held_here = {c["id"] for c in entry["surface"]["checks"]} if entry else set()
            unheld = sorted(joined - held_here) if entry else []
            if unheld:
                specs = {s.id: s for s in suite.specs}
                record["retroactive_checks"] = [check_entry(specs[i], minor) for i in unheld]
        if entry is None:
            held[minor] = {"status": "live", "surface": now, "patches": [record]}
            actions.append(f"{minor}: new entry, patch {record['patch']}")
            continue
        if entry["surface"] != now:
            raise ConformError(
                f"{capability}: the surface at {minor} differs from its lock entry; a change of "
                "surface is a new contract version (an entry is never rewritten)"
            )
        if minor != ceiling:
            continue
        newest = entry["patches"][-1]
        if newest["suite_digest"] == record["suite_digest"] and newest["patch"] == patch:
            continue
        if newest["suite_digest"] == record["suite_digest"]:
            raise ConformError(
                f"{capability}: Suite.version says patch {patch} but nothing changed since "
                f"patch {newest['patch']}"
            )
        if patch <= newest["patch"]:
            raise ConformError(
                f"{capability}: the code changed; raise Suite.version above "
                f"{ceiling}.{newest['patch']} before freezing"
            )
        entry["patches"].append(record)
        actions.append(f"{minor}: patch {patch} recorded")
    if not actions:
        return FreezeResult(path, False)
    problems = schema_problems(lock, _SCHEMA)
    if problems:
        raise ConformError(f"{capability}: the lock would not match its schema: {problems[0]}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    return FreezeResult(path, True, actions)


def lock_summary(capability: str, root: str | Path | None = None) -> dict[str, Any]:
    """One row for ``hnx conform versions list``: the suite's version, and per locked version its
    status and newest patch."""
    suite: Suite = load_module(capability, root).SUITE
    lock = load_lock(capability, root)
    versions: list[dict[str, Any]] = []
    if lock is not None:
        for v, entry in lock["versions"].items():
            versions.append(
                {"version": v, "status": entry["status"], "patch": entry["patches"][-1]["patch"]}
            )
    newest = max(versions, key=lambda r: (*_key(r["version"]), r["patch"]), default=None)
    in_step = newest is not None and f"{newest['version']}.{newest['patch']}" == suite.version
    return {
        "capability": capability,
        "suite_version": suite.version,
        "locked": lock is not None,
        "in_step": in_step,
        "versions": versions,
    }


def _key(version: str) -> tuple[int, int]:
    major, minor = version.split(".")
    return int(major), int(minor)
