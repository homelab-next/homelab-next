#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: shared-helpers-lint
#   kind: check
#   purpose: Fail when a private notify, state, lake-query, schema-registry, broker-tier, records-inbox or path-containment helper is re-implemented outside the shared libraries (reviewed allowlist).
#   owner: maintainers
#   trigger: [make:helpers-lint]
#   invariant: [M-03]
#   inputs: the tracked tree and tools/shared_helpers.allow.yml
#   outputs: one line per private helper or stale allowlist entry
#   input_args: [--allowlist]
#   exit:
#     "0": clean
#     "1": a private helper or a stale allowlist entry
#     "2": usage error or a missing dependency
"""Gate (checklist M-03): helpers are shared, not copied.

Each of these seams has one shared library, with a fake (ADR-0003). Code outside the library that
re-implements the seam is a private helper: it drifts, it has no fake, and its failure modes are
not the ones the library was tested for. This lint walks the AST of every runtime Python file and
reports:

  notify  a private notification sender: ``smtplib`` anywhere, or a function (or module body)
          that both performs an HTTP send and names ntfy (a non-docstring string mentioning
          ``ntfy``, or the ntfy header keys ``Title``/``Priority``/``Tags``)
          -> use ``homelabnext.notify`` (``Notifier`` + a ``Sender``)
  state   an ad-hoc JSON state file: a function that serialises JSON to a file (``json.dump``,
          or ``write_text``/``write`` of ``json.dumps(...)``) and either replaces it atomically
          (``os.replace``/``os.rename``, or ``Path.replace``/``Path.rename``: a ``.replace(p)``
          or ``.rename(p)`` with one argument) or names it state (the written or opened path is an
          identifier or string such as ``state``, ``state_file``, ``run.state.json``)
          -> use ``homelabnext.state`` (``StateStore`` / ``KeyedState``)
  lake    a raw lake-query client: importing ``trino``, ``duckdb``, ``pyiceberg`` or ``sqlite3``,
          or a string naming the Trino REST endpoint ``/v1/statement``
          -> use ``homelabnext.lake`` (``LakeClient`` and its adapters)
  tiers   a private ranking of the broker tiers: a dict literal whose keys are exactly ``read``,
          ``write``, ``execute`` and ``privileged``
          -> use ``homelabnext.grants`` (``TIER_RANK``, ``grant_for``, ``tier_exceeds``)
  schema  a private JSON-schema registry: a call to ``referencing.Registry()``,
          ``referencing.Resource.from_contents`` or ``<specification>.create_resource``
          -> use ``homelabnext.schema_registry`` (``schema_registry``, ``registry_of``,
          ``validator``)
  records a private writer of a records inbox: a function (or module body) that names the inbox
          (a non-docstring string ``inbox`` or holding an ``inbox`` path segment, or the name
          ``AGENT_LANE``) and writes a file (``open`` for writing, ``os.open`` with ``O_CREAT``,
          ``write_text``/``write_bytes``, ``os.link``/``os.replace``/``os.rename``, a ``shutil``
          copy or move, ``write_exclusive``/``write_temp``)
          -> use ``homelabnext.records.inbox`` (``stamp`` + ``write_inbox``)
  paths   a private path-containment helper (ADR-0048 decision 3): a function named
          ``safe_join``, or ``inside``, ``within``, ``under`` or ``contained`` (with a leading
          ``_``, ``is_`` or ``path_``, a trailing ``_root``, ``_dir``, ``_base`` or ``_tree``),
          that asks the filesystem (``x.resolve()``, ``is_symlink``, ``islink``, ``lstat``,
          ``is_relative_to``, ``relative_to``, ``relpath``, ``realpath``, ``commonpath``,
          ``abspath`` with ``startswith``, or ``in x.parents`` of a path). Comparing names is
          not one, nor is a lambda or a check written inline
          -> use ``homelabnext._paths.escape``; a function that calls it is not a copy. A script
          under a role's ``files/`` is out of scope (it runs on a guest with no homelabnext
          package)

The shared libraries own their seam (``homelabnext/notify``, ``homelabnext/state``,
``homelabnext/lake``, ``homelabnext/grants.py``, ``homelabnext/schema_registry.py``, ``homelabnext/records``,
``homelabnext/_paths.py``). Test code is out of scope (tests exercise the seams on purpose). Every other
exemption is an entry in ``tools/shared_helpers.allow.yml`` naming the path, the rule and the
reason, so the list is reviewed in one place; an entry that no longer matches anything is
reported as stale.

Usage: python tools/shared_helpers_lint.py [ROOT] [--allowlist FILE] [--json]
Exit: 0 clean, 1 private helpers (or a stale allowlist entry), 2 usage / bad allowlist.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

REPO_ROOT_FOR_IMPORT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT_FOR_IMPORT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT_FOR_IMPORT))

from homelabnext.allowlist import entries  # noqa: E402

DEFAULT_ALLOWLIST = "tools/shared_helpers.allow.yml"
RULES = {
    "notify": "private notification sender; use homelabnext.notify (Notifier + Sender)",
    "state": "ad-hoc JSON state file; use homelabnext.state (StateStore / KeyedState)",
    "lake": "raw lake-query client; use homelabnext.lake (LakeClient and its adapters)",
    "records": "private records-inbox writer; use homelabnext.records.inbox (stamp + write_inbox)",
    "tiers": "private broker tier ranking; use homelabnext.grants (TIER_RANK, grant_for)",
    "schema": "private schema registry; use homelabnext.schema_registry",
    "paths": "private path-containment helper; use homelabnext._paths.escape",
}
OWNERS = {
    "notify": ("homelabnext/notify/",),
    "state": ("homelabnext/state/",),
    "lake": ("homelabnext/lake/",),
    "records": ("homelabnext/records/",),
    "tiers": ("homelabnext/grants.py",),
    "schema": ("homelabnext/schema_registry.py",),
    "paths": ("homelabnext/_paths.py",),
}
CONTAINMENT_NAME = re.compile(
    r"_*(?:safe_join|(?:is_)?(?:path_)?(?:inside|within|under|contain|contained)"
    r"(?:_root|_dir|_base|_tree)?)"
)
#: method or function names that ask about a path, whatever object they hang from
CONTAINMENT_ASKS = frozenset(
    {"is_symlink", "islink", "lstat", "is_relative_to", "relative_to", "relpath", "realpath",
     "commonpath"}
)  # fmt: skip
PATH_TYPES = frozenset({"Path", "PurePath", "PurePosixPath"})
SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    ".venv-ci",
    "venv",
    "build",
    "dist",
    ".pytest_cache",
    ".ruff_cache",
}

HTTP_SEND = {
    "urllib.request.urlopen",
    "urllib.request.Request",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "requests.post",
    "requests.put",
    "requests.request",
    "requests.Session",
    "httpx.post",
    "httpx.put",
    "httpx.request",
    "httpx.Client",
}
NTFY_HEADERS = {"title", "priority", "tags", "x-title", "x-priority", "x-tags"}
LAKE_MODULES = ("trino", "duckdb", "pyiceberg", "sqlite3")
ATOMIC = {"os.replace", "os.rename"}
#: calls that put a file (or a name for one) on disk, for the ``records`` rule
FILE_WRITES = {
    "os.link",
    "os.replace",
    "os.rename",
    "shutil.copy",
    "shutil.copy2",
    "shutil.copyfile",
    "shutil.move",
}
WRITER_HELPERS = ("write_exclusive", "write_temp")
INBOX_SEGMENT = re.compile(r"(?:^|/)inbox(?:/|$)")
BROKER_TIERS = frozenset({"read", "write", "execute", "privileged"})
SCHEMA_BUILD = {"referencing.Registry", "referencing.Resource.from_contents"}
STATE_WORD = re.compile(r"(?i)(?:^|[^a-z])state(?:s|_file|_path|_dir)?(?:[^a-z]|$)")


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    detail: str

    def as_dict(self) -> dict:
        return {"path": self.path, "line": self.line, "rule": self.rule, "detail": self.detail}


class AllowlistError(ValueError):
    pass


def _dotted(node: ast.AST, aliases: dict[str, str]) -> str:
    """``a.b.c`` for a Name/Attribute chain, with the head resolved through import aliases."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    parts.append(aliases.get(node.id, node.id))
    return ".".join(reversed(parts))


def _aliases(every: list[ast.AST]) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in every:
        if isinstance(node, ast.Import):
            for a in node.names:
                out[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                out[a.asname or a.name] = f"{node.module}.{a.name}"
    return out


def _docstrings(every: list[ast.AST]) -> set[int]:
    ids: set[int] = set()
    for node in every:
        if isinstance(node, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                ids.add(id(body[0].value))
    return ids


def _scopes(tree: ast.Module, every: list[ast.AST]):
    """The module body (minus nested defs) and every function, each as (node, inner nodes)."""

    def inner(root: ast.AST):
        stack = list(ast.iter_child_nodes(root))
        while stack:
            n = stack.pop()
            yield n
            if not isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
                stack.extend(ast.iter_child_nodes(n))

    yield tree, list(inner(tree))
    for node in every:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            yield node, list(inner(node))


def _is_json_write(call: ast.Call, aliases: dict[str, str]) -> bool:
    name = _dotted(call.func, aliases)
    if name == "json.dump":
        return True
    if isinstance(call.func, ast.Attribute) and call.func.attr in ("write_text", "write"):
        for arg in call.args:
            for sub in ast.walk(arg):
                if isinstance(sub, ast.Call) and _dotted(sub.func, aliases) == "json.dumps":
                    return True
    return False


def _path_replace(call: ast.Call) -> bool:
    """``tmp.replace(p)`` / ``tmp.rename(p)``: ``pathlib.Path``'s atomic rename.  One positional
    argument and no keywords tells it from ``str.replace(old, new)``, which always has two."""
    return (
        isinstance(call.func, ast.Attribute)
        and call.func.attr in ("replace", "rename")
        and len(call.args) == 1
        and not call.keywords
    )


def _names_state(node: ast.AST, docs: set[int]) -> bool:
    for n in ast.walk(node):
        text = (
            n.id
            if isinstance(n, ast.Name)
            else n.attr
            if isinstance(n, ast.Attribute)
            else n.value
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs
            else None
        )
        if text and STATE_WORD.search(text):
            return True
    return False


def _names_inbox(nodes: list[ast.AST], docs: set[int]) -> bool:
    for n in nodes:
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
            if INBOX_SEGMENT.search(n.value):
                return True
        elif (isinstance(n, ast.Name) and n.id == "AGENT_LANE") or (
            isinstance(n, ast.Attribute) and n.attr == "AGENT_LANE"
        ):
            return True
    return False


def _writes_file(call: ast.Call, aliases: dict[str, str]) -> bool:
    name = _dotted(call.func, aliases)
    if name in FILE_WRITES or name.rsplit(".", 1)[-1] in WRITER_HELPERS:
        return True
    if isinstance(call.func, ast.Attribute) and call.func.attr in ("write_text", "write_bytes"):
        return True
    if name == "os.open":
        return any(
            isinstance(sub, ast.Attribute | ast.Name)
            and _dotted(sub, aliases).rsplit(".", 1)[-1] == "O_CREAT"
            for arg in call.args[1:2]
            for sub in ast.walk(arg)
        )
    if name in ("open", "io.open") or (
        isinstance(call.func, ast.Attribute) and call.func.attr == "open"
    ):
        modes = [*call.args[1:2], *(k.value for k in call.keywords if k.arg == "mode")]
        if isinstance(call.func, ast.Attribute) and name not in ("io.open", "os.open"):
            modes = [*call.args[:1], *(k.value for k in call.keywords if k.arg == "mode")]
        return any(
            isinstance(m, ast.Constant) and isinstance(m.value, str) and set(m.value) & set("wxa")
            for m in modes
        )
    return False


def _parents_of_a_path(node: ast.AST) -> bool:
    """``top in p.parents`` where ``p`` is a path: the function names a path type, or also asks
    ``p == top``.  A graph's ``group in node.parents`` does neither."""
    nodes = list(ast.walk(node))
    typed = any(
        (isinstance(n, ast.Name) and n.id in PATH_TYPES)
        or (isinstance(n, ast.Attribute) and n.attr in PATH_TYPES)
        for n in nodes
    )
    equal = {
        frozenset(map(ast.dump, (n.left, n.comparators[0])))
        for n in nodes
        if isinstance(n, ast.Compare) and isinstance(n.ops[0], ast.Eq | ast.NotEq)
    }
    return any(
        isinstance(c, ast.Attribute)
        and c.attr == "parents"
        and (typed or frozenset(map(ast.dump, (n.left, c.value))) in equal)
        for n in nodes
        if isinstance(n, ast.Compare) and isinstance(n.ops[0], ast.In | ast.NotIn)
        for c in n.comparators
    )


def _asks_the_filesystem(node: ast.AST, aliases: dict[str, str]) -> bool:
    calls = [n for n in ast.walk(node) if isinstance(n, ast.Call)]
    names = {_dotted(c.func, aliases) for c in calls}
    attrs = {c.func.attr for c in calls if isinstance(c.func, ast.Attribute)}
    last = attrs | {n.rsplit(".", 1)[-1] for n in names}
    return bool(
        last & CONTAINMENT_ASKS
        # ``path.resolve()`` takes no positional argument; a name resolver's ``resolve(x)`` does
        or any(
            isinstance(c.func, ast.Attribute) and c.func.attr == "resolve" and not c.args
            for c in calls
        )
        or ("os.path.abspath" in names and "startswith" in attrs)
        or _parents_of_a_path(node)
    )


def _calls_the_shared_one(node: ast.AST, aliases: dict[str, str]) -> bool:
    return any(
        isinstance(n, ast.Call) and _dotted(n.func, aliases) == "homelabnext._paths.escape"
        for n in ast.walk(node)
    )


def _installed_script(rel: str) -> bool:
    parts = rel.split("/")[:-1]
    return "roles" in parts and "files" in parts[parts.index("roles") + 2 :]


def lint_source(source: str, rel: str = "<string>") -> list[Finding]:
    tree = ast.parse(source, filename=rel)
    every = list(ast.walk(tree))  # once: a walk is most of the time this check takes
    aliases = _aliases(every)
    docs = _docstrings(every)
    found: list[Finding] = []

    for node in every:
        mods: list[str] = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            mods = [node.module]
        for m in mods:
            top = m.split(".")[0]
            if top == "smtplib":
                found.append(Finding(rel, node.lineno, "notify", "imports smtplib"))
            if top in LAKE_MODULES:
                found.append(Finding(rel, node.lineno, "lake", f"imports {top}"))
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docs
            and "/v1/statement" in node.value
        ):
            found.append(Finding(rel, node.lineno, "lake", "names the Trino REST endpoint"))
        if (
            isinstance(node, ast.Dict)
            and len(node.keys) == len(BROKER_TIERS)
            and all(isinstance(k, ast.Constant) for k in node.keys)
            and {k.value for k in node.keys} == BROKER_TIERS  # type: ignore[union-attr]
        ):
            found.append(Finding(rel, node.lineno, "tiers", "ranks the broker tiers itself"))

    for node in every:
        if isinstance(node, ast.Call):
            name = _dotted(node.func, aliases)
            if name in SCHEMA_BUILD or (
                name.startswith("referencing.jsonschema.") and name.endswith(".create_resource")
            ):
                found.append(Finding(rel, node.lineno, "schema", f"calls {name}"))

    for node in every:
        if (
            isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
            and CONTAINMENT_NAME.fullmatch(node.name)
            and _asks_the_filesystem(node, aliases)
            and not _calls_the_shared_one(node, aliases)
            and not _installed_script(rel)
        ):
            found.append(Finding(rel, node.lineno, "paths", f"{node.name}: judges a path itself"))

    for scope, nodes in _scopes(tree, every):
        calls = [n for n in nodes if isinstance(n, ast.Call)]
        sends = [c for c in calls if _dotted(c.func, aliases) in HTTP_SEND]
        ntfy = any(
            isinstance(n, ast.Constant)
            and isinstance(n.value, str)
            and id(n) not in docs
            and "ntfy" in n.value.lower()
            for n in nodes
        ) or any(
            isinstance(n, ast.Dict)
            and any(
                isinstance(k, ast.Constant)
                and isinstance(k.value, str)
                and k.value.lower() in NTFY_HEADERS
                for k in n.keys
            )
            for n in nodes
        )
        if sends and ntfy:
            where = getattr(scope, "name", "module body")
            found.append(
                Finding(rel, sends[0].lineno, "notify", f"{where}: HTTP send to an ntfy target")
            )

        if _names_inbox(nodes, docs):
            inbox_writes = [c for c in calls if _writes_file(c, aliases)]
            if inbox_writes:
                where = getattr(scope, "name", "module body")
                found.append(
                    Finding(
                        rel, inbox_writes[0].lineno, "records", f"{where}: writes into an inbox"
                    )
                )

        if scope is tree:
            continue  # state files are written by functions; module-level writes are scripts
        writes = [c for c in calls if _is_json_write(c, aliases)]
        if not writes:
            continue
        atomic = any(_dotted(c.func, aliases) in ATOMIC or _path_replace(c) for c in calls)
        # "names a state file": the write's target, or a file the function opens, says state
        targets: list[ast.AST] = []
        for c in writes:
            if isinstance(c.func, ast.Attribute) and c.func.attr in ("write_text", "write"):
                targets.append(c.func.value)
            else:
                targets.extend(c.args[1:])
        targets += [
            a
            for c in calls
            if _dotted(c.func, aliases) in ("open", "io.open", "pathlib.Path", "os.open")
            for a in c.args
        ]
        named = any(_names_state(t, docs) for t in targets)
        if atomic or named:
            why = "atomic replace" if atomic else "names a state file"
            found.append(
                Finding(rel, writes[0].lineno, "state", f"{scope.name}: JSON file write + {why}")
            )
    return sorted(set(found), key=lambda f: (f.line, f.rule, f.detail))


def load_allowlist(path: Path | None) -> list[tuple[str, str, str]]:
    """``[(path glob, rule, reason)]``; every entry needs all three."""
    out = []
    for i, e in enumerate(entries(path, AllowlistError)):
        if e.get("rule") not in RULES:
            raise AllowlistError(f"{path}: entry {i} ({e['path']}) needs a rule from {list(RULES)}")
        out.append((str(e["path"]), e["rule"], str(e["reason"]).strip()))
    return out


def _in_scope(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1]
    if any(p in SKIP_DIRS or p.endswith(".egg-info") for p in parts):
        return False
    if parts[0] == "tests" or "tests" in parts[:-1]:
        return False  # test code exercises the seams on purpose
    return not (name.startswith("test_") or name == "conftest.py")


def iter_python(root: Path):
    for p in sorted(root.rglob("*.py")):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and not p.is_symlink() and _in_scope(rel):
            yield p, rel


def scan(root: Path, allow: list[tuple[str, str, str]]) -> tuple[list[Finding], list[str], int]:
    """(unallowed findings, stale allowlist entries, files scanned)."""
    findings: list[Finding] = []
    used: set[int] = set()
    n = 0
    for p, rel in iter_python(root):
        n += 1
        try:
            found = lint_source(p.read_text(encoding="utf-8"), rel)
        except (SyntaxError, UnicodeDecodeError) as exc:
            findings.append(Finding(rel, 0, "parse", f"cannot parse: {exc.__class__.__name__}"))
            continue
        for f in found:
            if rel.startswith(OWNERS[f.rule]):
                continue
            hit = [
                i
                for i, (g, rule, _) in enumerate(allow)
                if rule == f.rule and fnmatch.fnmatchcase(rel, g)
            ]
            if hit:
                used.update(hit)
                continue
            findings.append(f)
    stale = [f"{g} ({rule})" for i, (g, rule, _) in enumerate(allow) if i not in used]
    return findings, stale, n


def main(argv: list[str] | None = None, out=None, err=None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--allowlist", help=f"default: <root>/{DEFAULT_ALLOWLIST}")
    ap.add_argument("--json", action="store_true")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    root = Path(args.root).resolve()
    al = Path(args.allowlist) if args.allowlist else root / DEFAULT_ALLOWLIST
    if args.allowlist and not al.is_file():
        print(f"shared_helpers_lint: allowlist {al} not found", file=err)
        return 2
    try:
        allow = load_allowlist(al)
    except (AllowlistError, yaml.YAMLError) as exc:
        print(f"shared_helpers_lint: bad allowlist: {exc}", file=err)
        return 2
    findings, stale, n = scan(root, allow)
    if args.json:
        doc = {"scanned_files": n, "findings": [f.as_dict() for f in findings], "stale": stale}
        print(json.dumps(doc, indent=2), file=out)
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: [{f.rule}] {f.detail}: {RULES.get(f.rule, '')}", file=err)
        for s in stale:
            print(f"shared_helpers_lint: stale allowlist entry {s}: matches nothing", file=err)
        print(
            f"shared_helpers_lint: {len(findings)} private helper(s), {len(stale)} stale "
            f"allowlist entr{'y' if len(stale) == 1 else 'ies'}, {n} files scanned",
            file=out,
        )
    return 1 if findings or stale else 0


if __name__ == "__main__":
    raise SystemExit(main())
