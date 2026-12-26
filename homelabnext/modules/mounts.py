# SPDX-License-Identifier: Apache-2.0
"""Persistent mounts a module's roles make, read from the files (ADR-0040 step 3).

Nothing is run and nothing is rendered.  Read from each ``roles/<name>`` of the module:

* container mounts: every ``volumes:`` of a container spec or task (``compose_app_spec`` included),
  and ``--volume``, ``--mount`` and ``docker run -v`` arguments; writable binds and named volumes;
* ``command:`` and ``shell:`` lines, argument lists and a unit's ``Exec*=`` lines that run a
  container with such arguments, and a container task's ``mounts:``;
* unit templates and inline units: ``ReadWritePaths=``, ``StateDirectory=``, ``BindPaths=``;
* directories under a data area (``/var/lib``, ``/srv`` and the like) that a ``file``, ``git``,
  ``unarchive`` or ``copy`` task makes or fills.

Jinja is reduced only from the role's own ``defaults``, ``vars``, ``set_fact``, task ``vars`` and
``loop``, by a small evaluator for the few forms these need (names, strings, ``~``, ``+``, lists,
``a if c else b`` with both branches, ``default``).  A variable ``<x>_logical_id`` with no value is
the module's own instance.  Anything else is a problem, never skipped.

Each mount must lie in a dataset (its ``paths``, ``<data root>/<dataset id>`` or a ``files``
prefix) or in a ``not_state`` entry of the manifest.  Not asked about: read-only mounts and what the
role creates in a specific one (not ``/``, a data area or a data root), kernel and runtime paths, ``/var/log`` and ``/var/cache``, the shared
run-record and metrics directories, and ``<data root>/export``, the exit copy.

What is not read is listed under "Not seen" in docs/modules/data.md.
"""

from __future__ import annotations

import functools
import itertools
import posixpath
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import BudgetedLoader, ExpansionRefused, expanded_cost
from homelabnext.modules.limits import DATA_ROOT

__all__ = ["Found", "data_roots", "declared", "judge", "scan", "timer_names"]

#: an unresolvable expression and a path nothing names are two kinds of problem
UNRESOLVED = "cannot be resolved"
UNNAMED = "is named by no dataset and no not_state entry"

#: kernel, runtime and temporary paths: nothing there outlives a boot (sockets included)
RUNTIME_ROOTS = ("/run", "/var/run", "/dev", "/proc", "/sys", "/tmp", "/var/tmp")
#: the shared per-host records of job runs and metrics (docs/role-interface.md section 8)
SHARED_RECORDS = ("/var/lib/homelabnext/last-run", "/var/lib/homelabnext-textfile")
#: logs and caches by where they are (the filesystem standard): never state
NOT_STATE_ROOTS = ("/var/log", "/var/cache")
#: a directory the role creates is asked about only under one of these
DATA_AREAS = ("/var/lib", "/var/spool", "/var/opt", "/srv", "/mnt", "/media")

_MAX_ALTERNATIVES = 64
_MAX_NODES = 200_000
_MAX_FILE = 1_000_000
_MAX_DEPTH = 20
#: nested brackets, parentheses and else-branches of one expression
_MAX_PARSE = 40
_MAX_SHOWN = 300

_UNIT_KEY = re.compile(
    r"^[ \t]*(ReadWritePaths|ReadWriteDirectories|BindPaths|StateDirectory)=(.*)$", re.M
)
_TOKEN = re.compile(
    r"""\s*(?:(?P<str>'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")|(?P<num>\d+)"""
    r"""|(?P<name>[A-Za-z_]\w*)|(?P<op>==|!=|<=|>=|\*\*|//|[-+*/%~|.,:()\[\]{}<>=]))"""
)
#: a quoted string, a bracket or one other character: what :func:`_split` steps over
_PIECE = re.compile(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|\{\{|\}\}|.""", re.S)
_EXEC_LINE = re.compile(
    r"^[ \t]*Exec(?:Condition|Start|StartPre|StartPost|Stop|StopPost|Reload)=(.*)$", re.M
)
#: one word of a command line: jinja and quoted text stay whole
_WORD = re.compile(r"""(?:\{\{.*?\}\}|"(?:\\.|[^"\\])*"|'[^']*'|[^\s"'{;|&]|\{(?!\{))+""", re.S)
_QUOTED = re.compile(r"""(\{\{.*?\}\})|"((?:\\.|[^"\\])*)"|'([^']*)'""", re.S)
_PARAM = re.compile(r"""(\w+)=((?:\{\{.*?\}\}|"[^"]*"|'[^']*'|[^\s{]|\{(?!\{))+)""")
#: what an argument list built by an expression must mention to be able to run a container
_RUNNER = re.compile(r"""docker|podman|nerdctl|['"](?:run|create|-v|--volume|--mount)\b""")
# a list that starts with a verb that takes no volume: ``docker [compose [-f x]] exec`` or ``up``
_NO_VOLUME = re.compile(
    r"""\{\{\s*\[\s*'docker'\s*,\s*(?:'compose'\s*,\s*(?:'-f'\s*,[^,\]]+,\s*)?)?'(?:exec|up)'\s*[,\]]"""
)
_LIST_LITERAL = re.compile(r"(?<![\w)\]])\[")
_VOLUME_FLAG = re.compile(r"(?:^|\s)(?:-v|--volume|--mount)")
_TAG = re.compile(r"\{%.*?%\}|\{#.*?#\}", re.S)
_FOR = re.compile(r"\{%-?\s*for\s+(\w+)\s+in\s+(.+?)\s*-?%\}", re.S)


class Unresolved(Exception):
    """An expression this evaluator cannot reduce."""


@dataclass(frozen=True)
class _Unread:
    """One read-only mount entry whose source cannot be resolved: it stays in its list, so the
    entries beside it are still read, and is reported by its own text."""

    text: str


@dataclass(frozen=True, order=True)
class Found:
    """One mount: a normalized path or volume name, and the role file that makes it."""

    path: str
    file: str


@dataclass
class _Role:
    module: str
    scope: dict[str, list[Any]] = field(default_factory=dict)

    def define(self, name: str, value: Any) -> None:
        values = self.scope.setdefault(name, [])
        if value not in values:
            values.append(value)


# --- the evaluator: every result is a list of alternatives -----------------------------------


def _split(text: str) -> list[str]:
    """Literal text and ``{{ }}`` bodies, alternating, the first and last literal (a dict
    literal's braces inside an expression are counted)."""
    parts, last, start, depth = [], 0, None, 0
    for m in _PIECE.finditer(text):
        t = m.group()
        if start is None:
            if t == "{{":
                start, depth = m.end(), 0
                parts.append(text[last : m.start()])
            continue
        if t in ("{", "{{"):
            depth += len(t)
        elif t == "}}" and depth == 0:
            parts.append(text[start : m.start()].strip("-"))
            start, last = None, m.end()
        elif t in ("}", "}}"):
            depth -= len(t)
    parts.append(text[last:])
    return parts


class _Expr:
    """One ``{{ ... }}`` body, evaluated while it is parsed."""

    def __init__(self, text: str, role: _Role, local: dict[str, list[Any]], depth: int) -> None:
        self.role, self.bound, self.depth = role, local, depth
        self.tokens: list[tuple[str, str]] = []
        pos, text = 0, text.strip()
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if m is None:
                raise Unresolved
            kind = m.lastgroup or ""
            self.tokens.append((kind, m.group(kind)))
            pos = m.end()
        self.i, self.nest = 0, 0

    def peek(self) -> str:
        return self.tokens[self.i][1] if self.i < len(self.tokens) else ""

    def take(self, want: str | None = None) -> tuple[str, str]:
        if self.i >= len(self.tokens) or (want is not None and self.peek() != want):
            raise Unresolved
        self.i += 1
        return self.tokens[self.i - 1]

    def whole(self) -> list[Any]:
        out = self.ternary()
        if self.i != len(self.tokens):
            raise Unresolved
        return out

    def ternary(self) -> list[Any]:
        """Every recursion of the parser comes through here, so this bounds it."""
        if self.nest >= _MAX_PARSE:
            raise Unresolved
        self.nest += 1
        try:
            return self._ternary()
        finally:
            self.nest -= 1

    def _ternary(self) -> list[Any]:
        value = self.lazy(self.additive)
        if self.peek() != "if":
            return _forced(value)
        self.take()
        other: list[Any] = [""]
        self.condition()
        if self.peek() == "else":
            self.take()
            other = self.ternary()
        return _union(_forced(value), other)

    def condition(self) -> None:
        """Skip the condition: both branches are read, whichever it takes."""
        depth = 0
        while self.i < len(self.tokens):
            t = self.peek()
            if depth == 0 and t in ("else", ")", "]", ","):
                return
            depth += (t in "([{") - (t in ")]}") if t else 0
            self.i += 1

    def lazy(self, parse) -> Any:
        """The value, or the Unresolved it raised: a default may still replace it."""
        try:
            return parse()
        except Unresolved as exc:
            return exc

    def additive(self) -> list[Any]:
        value = self.piped()
        while self.peek() in ("+", "~"):
            op = self.take()[1]
            right = self.piped()
            pairs = itertools.islice(itertools.product(value, right), _MAX_ALTERNATIVES + 1)
            value = []
            for a, b in pairs:
                if op == "+" and isinstance(a, list) and isinstance(b, list):
                    value.append(a + b)
                else:
                    value.append(_text(a) + _text(b))
            value = _capped(value)
        return value

    def piped(self) -> list[Any]:
        value: Any = self.lazy(self.primary)
        while self.peek() == "|":
            self.take()
            name = self.take()[1]
            args = self.arguments() if self.peek() == "(" else []
            if name in ("default", "d"):
                if not args:
                    raise Unresolved
                if isinstance(value, Unresolved):
                    value = args[0]
                elif "" in value or None in value:
                    value = _union(value, args[0])
                continue
            value = _forced(value)
            try:
                value = _filtered(name, value, args)
            except (TypeError, AttributeError, KeyError, IndexError, ValueError):
                raise Unresolved from None  # a filter over a value of another shape
        return _forced(value)

    def arguments(self) -> list[list[Any]]:
        self.take("(")
        out: list[list[Any]] = []
        while self.peek() != ")":
            if self.tokens[self.i + 1 : self.i + 2] == [("op", "=")]:
                key = self.take()[1]
                self.take("=")
                out.append([{key: v} for v in self.ternary()][:1])
            else:
                out.append(self.ternary())
            if self.peek() != ")":
                self.take(",")
        self.take(")")
        return out

    def primary(self) -> list[Any]:
        kind, t = self.take()
        if kind == "str":
            value: list[Any] = [re.sub(r"\\(.)", r"\1", t[1:-1])]
        elif kind == "num":
            value = [t]
        elif t == "(":
            value = self.ternary()
            self.take(")")
        elif t == "[":
            value = [[]]
            while self.peek() != "]":
                item = self.ternary()
                value = _capped([[*v, i] for v in value for i in item])
                if self.peek() != "]":
                    self.take(",")
            self.take("]")
        elif t == "{":
            value = [{}]
            while self.peek() != "}":
                keys = [_text(k) for k in self.ternary()]
                self.take(":")
                items = self.ternary()
                value = _capped([{**v, k: i} for v in value for k in keys for i in items])
                if self.peek() != "}":
                    self.take(",")
            self.take("}")
        elif kind == "name":
            value = self.name(t)
        else:
            raise Unresolved
        while self.peek() in (".", "["):
            if self.take()[1] == ".":
                keys = [self.take()[1]]
            else:
                keys = [_text(k) for k in self.ternary()]
                self.take("]")
            if keys == ["keys"] and self.peek() == "(":
                self.arguments()
                value = [list(v) for v in value if isinstance(v, dict)]
            else:
                value = _capped(
                    [
                        x
                        for v in value
                        for k in keys
                        for x in _member(v, k, self.role, self.bound, self.depth + 1)
                    ]
                )
            if not value:
                raise Unresolved
        return value

    def name(self, name: str) -> list[Any]:
        raw = self.bound.get(name, self.role.scope.get(name))
        if raw is None:
            if name.endswith("_logical_id"):
                return [self.role.module]
            raise Unresolved
        out: list[Any] = []
        for definition in raw:
            out = _union(out, _deep(definition, self.role, self.bound, self.depth + 1))
        # left empty, the site names the shared metrics directory
        if name.endswith("_textfile_dir"):
            out = _union([v for v in out if v != ""], [] if any(out) else [SHARED_RECORDS[1]])
        return out


def _member(value: Any, key: str, role: _Role, local: dict, depth: int) -> list[Any]:
    if isinstance(value, dict) and key in value:
        return _deep(value[key], role, local, depth)
    if isinstance(value, list) and key.isdigit() and int(key) < len(value):
        return _deep(value[int(key)], role, local, depth)
    return []


def _filtered(name: str, value: list[Any], args: list[list[Any]]) -> list[Any]:
    """The few filters the roles' paths and lists go through."""
    first = args[0][0] if args else None
    if name in ("int", "string", "trim", "bool", "list", "lower", "unique", "sort"):
        return value
    if name == "dirname":
        return [posixpath.dirname(_text(v)) for v in value]
    if name == "replace" and len(args) == 2:
        return [_text(v).replace(_text(args[0][0]), _text(args[1][0])) for v in value]
    if name == "reject" and len(args) == 2 and args[0][0] == "equalto":
        return [[i for i in v if i != args[1][0]] for v in value]
    if name == "zip" and len(args) == 1 and isinstance(args[0][0], list):
        return [[list(pair) for pair in zip(v, args[0][0], strict=False)] for v in value]
    if name == "map" and first == "dirname" and len(args) == 1:
        return [[posixpath.dirname(_text(i)) for i in v] for v in value]
    if name == "map" and first == "join" and len(args) == 2:
        sep = _text(args[1][0])
        return [[sep.join(_text(x) for x in i) for i in v] for v in value]
    if name == "map" and first == "replace" and len(args) >= 3:
        old, new = _text(args[1][0]), _text(args[2][0])
        return [[_text(i).replace(old, new) for i in v] for v in value]
    if name == "combine" and len(args) == 1:
        pairs = itertools.product(value, args[0])
        return _capped([{**a, **b} for a, b in pairs if isinstance(a, dict)])
    if name == "dict2items" and not args:
        return [[{"key": k, "value": v} for k, v in d.items()] for d in value]
    if name == "product" and len(args) == 1 and isinstance(first, list):
        return [[[a, b] for a in v for b in first] for v in value if isinstance(v, list)]
    if name == "map" and len(args) == 1 and isinstance(first, dict) and "attribute" in first:
        key = first["attribute"]
        return [[i[key] for i in v if isinstance(i, dict) and key in i] for v in value]
    # a prefix or a suffix only: a role's own pattern is never run
    if name == "map" and len(args) == 3 and first == "regex_replace" and args[1][0] in ("^", "$"):
        add = _text(args[2][0])
        if args[1][0] == "^":
            return [[add + _text(i) for i in v] for v in value]
        return [[_text(i) + add for i in v] for v in value]
    raise Unresolved


def _forced(value: Any) -> list[Any]:
    if isinstance(value, Unresolved):
        raise value
    return value


def _capped(values: list[Any]) -> list[Any]:
    if len(values) > _MAX_ALTERNATIVES:
        raise Unresolved
    return values


def _union(a: list[Any], b: list[Any]) -> list[Any]:
    return _capped(a + [v for v in b if v not in a])


def _text(value: Any) -> str:
    if isinstance(value, (list, dict, _Unread)):
        raise Unresolved
    return "" if value is None else str(value)


def _deep(value: Any, role: _Role, local: dict, depth: int = 0) -> list[Any]:
    """The alternatives of a YAML value: strings are templates, a list's and a mapping's members
    are resolved when they are reached."""
    if depth > _MAX_DEPTH:
        raise Unresolved
    if isinstance(value, str):
        return _template(value, role, local, depth)
    if isinstance(value, list):
        out: list[Any] = [[]]
        for item in value:
            alternatives = _deep(item, role, local, depth + 1)
            out = _capped([[*o, a] for o in out for a in alternatives])
        return out
    return [value]


def _template(text: str, role: _Role, local: dict, depth: int = 0) -> list[Any]:
    """The alternatives of one Jinja string."""
    try:
        return _reduce(text, role, local, depth)
    except Unresolved:
        if depth and text.rstrip().endswith(":ro"):
            return [_Unread(text)]
        raise


def _reduce(text: str, role: _Role, local: dict, depth: int) -> list[Any]:
    if "{%" in text:
        raise Unresolved
    parts = _split(text.strip())
    if len(parts) == 1:
        if "{{" in text:
            raise Unresolved
        return [text.strip()]
    if len(parts) == 3 and not parts[0] and not parts[2]:
        return _Expr(parts[1], role, local, depth).whole()
    values = [[""]]
    for i, part in enumerate(parts):
        values.append(
            [_text(v) for v in _Expr(part, role, local, depth).whole()] if i % 2 else [part]
        )
    product = itertools.islice(itertools.product(*values), _MAX_ALTERNATIVES + 1)
    return _capped(["".join(p) for p in product])


# --- reading a role --------------------------------------------------------------------------


@functools.lru_cache(maxsize=4096)
def _load(text: str) -> Any:
    """YAML with libyaml where there is one (these are megabytes of task files), held to the
    shared expansion budget: an alias or merge bomb is refused before it is constructed.  The
    mount and the storage rule read the same files, so a document is kept: nothing changes one."""
    if text.count("[") + text.count("{") > 20_000 or re.search(r"^[ \t-]{200}", text, re.M):
        raise ExpansionRefused(problem="nested too deeply")
    loader = getattr(yaml, "CSafeLoader", BudgetedLoader)(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        expanded_cost(node, _MAX_NODES)
        return loader.construct_document(node)
    finally:
        loader.dispose()


def _walk(value: Any) -> Iterator[dict]:
    """Every mapping of a document."""
    stack = [value]
    for _ in range(_MAX_NODES):
        if not stack:
            return
        v = stack.pop()
        if isinstance(v, dict):
            yield v
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)


def _module_action(task: dict, *names: str) -> Any:
    """The arguments of a task's module, by its name in any collection."""
    for key, value in task.items():
        if str(key).rpartition(".")[2] in names:
            return value
    return None


def _params(action: Any) -> dict | None:
    """A module's parameters, the free form (``path=/x state=directory``) included."""
    if isinstance(action, str):
        return {k: _unquoted(v) for k, v in _PARAM.findall(action)}
    return action if isinstance(action, dict) else None


def _unquoted(word: str) -> str:
    """A shell word without its quoting; what is inside ``{{ }}`` is untouched."""
    return _QUOTED.sub(lambda m: m.group(1) or m.group(2) or m.group(3) or "", word)


def _loop_items(task: dict, role: _Role) -> list[Any]:
    """The items a task's loop goes over, raw; Unresolved when the loop cannot be reduced."""
    loop = task.get("loop", task.get("with_items"))
    if isinstance(loop, list):
        return loop
    out: list[Any] = []
    for alternative in _deep(loop, role, {}):
        if not isinstance(alternative, list):
            raise Unresolved
        out += alternative
    return out


def _loop_var(task: dict) -> str:
    control = task.get("loop_control")
    return str(control.get("loop_var", "item")) if isinstance(control, dict) else "item"


def _bind(task: dict, role: _Role) -> list[dict[str, list[Any]]]:
    """The local names of each pass of a task: one with no loop."""
    if "loop" not in task and "with_items" not in task:
        return [{}]
    return [{_loop_var(task): [item]} for item in _loop_items(task, role)]


def _unit_text(text: str) -> bool:
    return bool(_UNIT_KEY.search(text) or _EXEC_LINE.search(text))


class _Scan:
    def __init__(self, module: str, mod_dir: Path, texts: dict[Path, str] | None = None) -> None:
        self.module, self.dir = module, mod_dir
        #: files already read in this run, shared with the storage rule
        self.texts = {} if texts is None else texts
        self.role = _Role(module)
        self.mounts: set[Found] = set()
        self.readonly: set[str] = set()
        self.created: set[Found] = set()
        self.problems: set[str] = set()

    def unresolved(self, file: str, what: Any) -> None:
        shown = " ".join(str(what).split())[:_MAX_SHOWN]
        self.problems.add(f"{file}: `{shown}` {UNRESOLVED}")

    def path(self, raw: str, file: str, into: set[Found], what: Any) -> None:
        path = raw.strip()
        if not path:
            return
        # a brace or a shell variable is a name only a run has
        if "{" in path or "}" in path or "$" in path:
            self.unresolved(file, what)
            return
        if path.startswith("/"):
            path = posixpath.normpath(path)
        into.add(Found(path, file))

    # container mounts

    def volume(self, value: Any, file: str, local: dict) -> None:
        """One entry, or a whole list, of a ``volumes``."""
        if isinstance(value, _Unread):
            self.unresolved(file, value.text)
            return
        if isinstance(value, list):
            for item in value:
                self.volume(item, file, local)
            return
        if isinstance(value, dict):
            if value.get("type") == "tmpfs":
                return
            source, ro = value.get("source", value.get("src")), value.get("read_only")
            if not isinstance(source, str):
                self.unresolved(file, value)
                return
            into = self.mounts
            for alternative in self.strings(source, file, local):
                if ro is True:
                    self.readonly.add(posixpath.normpath(alternative))
                else:
                    self.path(alternative, file, into, source)
            return
        if not isinstance(value, str):
            self.unresolved(file, value)
            return
        try:
            alternatives = _template(value, self.role, local)
        except Unresolved:
            self.unresolved(file, value)
            return
        for alternative in alternatives:
            if isinstance(alternative, str):
                self.spec(alternative, file, value)
            else:
                self.volume(alternative, file, local)

    def spec(self, text: str, file: str, what: str) -> None:
        """``source:target[:options]``; a target alone is an anonymous volume."""
        if not text:
            return
        parts = text.split(":")
        if len(parts) == 1:
            self.path(f"anonymous:{text}", file, self.mounts, what)
        elif len(parts) > 2 and "ro" in parts[2].split(","):
            self.readonly.add(posixpath.normpath(parts[0]))
        else:
            self.path(parts[0], file, self.mounts, what)

    def strings(self, value: Any, file: str, local: dict) -> list[str]:
        try:
            return [_text(v) for v in _deep(value, self.role, local)]
        except Unresolved:
            self.unresolved(file, value)
            return []

    def arguments(self, argv: list, file: str, local: dict) -> None:
        """``--volume``, ``--mount`` and ``-v`` in a container runtime's argument list."""
        runs = any(a in ("run", "create") for a in argv)
        for i, arg in enumerate(argv):
            if not isinstance(arg, str):
                continue
            after = argv[i + 1] if i + 1 < len(argv) else None
            if arg.startswith("--volume="):
                self.volume(arg.split("=", 1)[1], file, local)
            elif arg == "--volume" or (arg == "-v" and runs and ":" in str(after)):
                self.volume(after, file, local)
            elif runs and arg.startswith(("-v/", "-v{", "-v=")) and ":" in arg:
                self.volume(arg[2:].lstrip("="), file, local)
            elif arg == "--mount" and after is None:
                continue
            elif arg.startswith("--mount"):
                text = arg.split("=", 1)[1] if arg.startswith("--mount=") else after
                for alternative in self.strings(text, file, local):
                    self.mount_option(alternative, file)

    def command_line(self, text: str, file: str, local: dict, depth: int = 0) -> None:
        """The same arguments in a command written as one string: a ``command:``, a shell
        script, a unit's ``Exec*=``."""
        text = _TAG.sub(" ", re.sub(r"(?m)^[ \t]*#.*$", "", text)).replace("\\\n", " ")
        words = [_unquoted(w) for w in _WORD.findall(text)]
        self.arguments(words, file, local)
        for word in words:  # ``sh -c "docker run -v ..."``
            if depth < 2 and len(word.split()) > 1 and word != text and _VOLUME_FLAG.search(word):
                self.command_line(word, file, local, depth + 1)

    def may_run(self, text: str, local: dict) -> bool:
        """Whether an unresolvable expression could be a container run: it, or what its names are
        defined as, names a runtime, ``run``, ``create`` or a volume flag, or writes out no list
        at all.  A list that starts with ``docker ... exec`` or ``up`` takes no volume."""
        if _NO_VOLUME.match(text.strip()):
            return False
        seen: set[str] = set()
        texts = [text]
        for _ in range(3):
            for name in set(re.findall(r"[A-Za-z_]\w*", " ".join(texts))) - seen:
                seen.add(name)
                texts.append(str(local.get(name, self.role.scope.get(name, ""))))
        return bool(_RUNNER.search(" ".join(texts))) or not _LIST_LITERAL.search(text)

    def command(self, action: Any, file: str, local: dict) -> None:
        """A ``command:``, ``shell:`` or ``raw:`` task in any of its forms."""
        if isinstance(action, dict):
            if "argv" in action:
                self.argv(action["argv"], file, local)
                return
            action = action.get("cmd", action.get("_raw_params"))
        if not isinstance(action, str):
            return
        whole = _split(action.strip())
        if len(whole) == 3 and not whole[0] and not whole[2]:  # nothing but one expression
            try:
                values = [_text(v) for v in _deep(action, self.role, local)]
            except Unresolved:
                if self.may_run(action, local):
                    self.unresolved(file, action)
                return
            for value in values:
                self.command_line(value, file, local)
        else:
            self.command_line(action, file, local)

    def argv(self, value: Any, file: str, local: dict) -> None:
        """An ``argv``, written out or built by an expression."""
        if isinstance(value, list):
            self.arguments(value, file, local)
            return
        try:
            alternatives = _deep(value, self.role, local)
            if not all(isinstance(a, list) for a in alternatives):
                raise Unresolved
        except Unresolved:
            if self.may_run(str(value), local):
                self.unresolved(file, value)
            return
        for alternative in alternatives:
            self.arguments(alternative, file, local)

    def mount_option(self, text: str, file: str) -> None:
        options = dict(p.partition("=")[::2] for p in text.split(","))
        source = options.get("source", options.get("src", ""))
        if options.get("type") == "tmpfs":
            return
        if "readonly" in options or "ro" in options:
            self.readonly.add(posixpath.normpath(source))
        else:
            self.path(source or f"anonymous:{text}", file, self.mounts, text)

    # units and directories

    def unit(self, text: str, file: str, bindings: list[dict]) -> None:
        for line in _EXEC_LINE.findall(text.replace("\\\n", " ")):
            for local in bindings:
                self.command_line(line, file, local)
        for key, rest in _UNIT_KEY.findall(text):
            line = _TAG.sub(" ", rest)
            words = re.findall(r"(?:\{\{.*?\}\}|[^\s{]|\{(?!\{))+", line)
            for word in words:
                word = word.lstrip("-+")
                for local in bindings:
                    for value in self.strings(word, file, local):
                        value = value.lstrip("-+")
                        if key == "StateDirectory":
                            value = f"/var/lib/{value.split(':')[0]}"
                        elif key == "BindPaths":
                            value = value.split(":")[0]
                        for one in value.split():
                            self.path(one.lstrip("-+"), file, self.mounts, word)

    def directory(self, task: dict, file: str) -> None:
        """The folders a task makes (``file``) or fills (``git``, ``unarchive``, ``copy``)."""
        for name in ("file", "git", "unarchive", "copy"):
            params = _params(_module_action(task, name))
            if params is None:
                continue
            if name == "file" and not self.may_be_directory(params.get("state")):
                continue
            raw = params.get("dest", params.get("path", params.get("name")))
            if raw is None:
                continue
            # a copy of one file fills the folder it is in
            one_file = name == "copy" and not str(params.get("src", "")).endswith("/")
            try:
                bindings, loop = _bind(task, self.role), None
            except Unresolved:
                bindings, loop = [{}], task.get("loop", task.get("with_items"))
            for local in bindings:
                try:
                    for value in _deep(raw, self.role, local):
                        path = _text(value)
                        if one_file and not path.endswith("/"):
                            path = posixpath.dirname(path)
                            if path in DATA_AREAS:
                                continue
                        self.path(path, file, self.created, raw)
                except Unresolved:
                    parent = self.parent(raw, local)
                    if parent:
                        self.path(parent, file, self.created, raw)
                    else:
                        self.unresolved(file, loop if loop is not None else raw)

    def may_be_directory(self, state: Any) -> bool:
        """Whether a ``file`` task's state can be ``directory``; an unknown one may."""
        if not isinstance(state, str) or "{" not in state:
            return state == "directory"
        try:
            return "directory" in _template(state, self.role, {})
        except Unresolved:
            return True

    def parent(self, raw: Any, local: dict, depth: int = 0) -> str:
        """The named directory a path with an unknown end is created in, or "": ``<dir>/{{ x }}``
        is inside ``<dir>``, which is judged in its place.  A data root itself names nothing: what
        lies under it is the question."""
        if not isinstance(raw, str):
            return ""
        parts = _split(raw.strip())
        # one name and nothing else: look at what it was defined as
        name = parts[1].strip() if parts[::2] == ["", ""] else ""
        definitions = local.get(name, self.role.scope.get(name))
        if definitions is not None and len(definitions) == 1 and depth < _MAX_DEPTH:
            return self.parent(definitions[0], local, depth + 1)
        known = parts[0]
        for i in range(1, len(parts), 2):
            try:
                values = _Expr(parts[i], self.role, local, 0).whole()
                if len(values) != 1:
                    break
                known += _text(values[0]) + parts[i + 1]
            except Unresolved:
                break
        parent = posixpath.normpath(known.rpartition("/")[0] or "/")
        deep = parent.count("/") >= 2 and parent not in (DATA_ROOT, *data_roots(self.module))
        return parent if deep else ""

    # the role

    def load_role(self, role_dir: Path) -> tuple[list, list[tuple[str, dict]]]:
        """The role's documents and tasks, its names defined for the evaluator."""
        self.role = _Role(self.module)
        docs: list[tuple[str, str, Any]] = []
        for part in ("defaults", "vars", "tasks", "handlers"):
            for path in sorted((role_dir / part).rglob("*.y*ml")):
                file = path.relative_to(self.dir).as_posix()
                text = self.read(path, file)
                if text is None:
                    continue
                try:
                    docs.append((part, file, _load(text)))
                except (yaml.YAMLError, ValueError, RecursionError) as exc:
                    why = getattr(exc, "problem", None) or exc.__class__.__name__
                    self.problems.add(f"{file}: {UNRESOLVED}: not readable YAML ({why})")
        tasks: list[tuple[str, dict]] = []
        for part, file, doc in docs:
            if part in ("defaults", "vars"):
                for k, v in (doc or {}).items() if isinstance(doc, dict) else ():
                    self.role.define(str(k), v)
                continue
            for node in _walk(doc):
                tasks.append((file, node))
                facts = _module_action(node, "set_fact")
                for block in (facts, node.get("vars")):
                    if isinstance(block, dict):
                        for k, v in block.items():
                            self.role.define(str(k), v)
        # what compose_app itself defines from the module's own inputs
        for name, value in (
            ("compose_app_dir", "/opt/compose/{{ compose_app_name }}"),
            ("compose_app_data_dir", "{{ compose_app_dir }}/data"),
        ):
            if name not in self.role.scope:
                self.role.define(name, value)
        return docs, tasks

    def run(self, role_dir: Path) -> None:
        docs, tasks = self.load_role(role_dir)
        for part, file, doc in docs:
            if part in ("defaults", "vars"):
                for node in _walk(doc):
                    if "volumes" in node:
                        self.volume(node["volumes"], file, {})
        for file, node in tasks:
            self.directory(node, file)
            try:
                bindings = _bind(node, self.role)
            except Unresolved:
                bindings = [{}]
            container = _module_action(node, "docker_container", "podman_container")
            command = _module_action(node, "command", "shell", "raw")
            for local in bindings:
                if "volumes" in node:
                    self.volume(node["volumes"], file, local)
                if isinstance(container, dict):
                    for key in ("mounts", "mount"):
                        if key in container:
                            self.volume(container[key], file, local)
                if command is not None:
                    self.command(command, file, local)
            if isinstance(node.get("argv"), list):
                self.arguments(node["argv"], file, {})
        for _, file, doc in docs:
            for node in _walk(doc):
                for value in node.values():
                    if isinstance(value, str) and "\n" in value and _unit_text(value):
                        self.unit(value, file, [{}])
        self.templates(role_dir, tasks)

    def templates(self, role_dir: Path, tasks: list[tuple[str, dict]]) -> None:
        for path in sorted((role_dir / "templates").rglob("*")):
            if not path.is_file():
                continue
            file = path.relative_to(self.dir).as_posix()
            text = self.read(path, file)
            if text is None or not (_unit_text(text) or "volumes:" in text):
                continue
            local: dict[str, list[Any]] = {}
            items = self.rendered_items(path.name, tasks)
            if items:
                local["item"] = items
            for var, expr in _FOR.findall(text):
                try:
                    found = _Expr(expr, self.role, local, 0).whole()
                    local[var] = [i for v in found if isinstance(v, list) for i in v]
                except Unresolved:
                    pass  # a use of the loop variable is then reported where it is used
            bindings = [{}]
            for name, values in local.items():
                bindings = [{**b, name: [v]} for b in bindings for v in values][:_MAX_ALTERNATIVES]
            if _unit_text(text):
                self.unit(text, file, bindings or [{}])
            if "volumes:" in text:
                self.compose_template(text, file, bindings or [{}])

    def rendered_items(self, name: str, tasks: list[tuple[str, dict]]) -> list[Any]:
        """The loop items of the tasks that render the template ``name``."""
        out: list[Any] = []
        for _, task in tasks:
            action = _module_action(task, "template")
            if not isinstance(action, dict):
                continue
            src = str(action.get("src", ""))
            pattern = ".*".join(re.escape(p) for p in _split(src)[::2])
            if not re.fullmatch(f"(?:.*/)?{pattern}", name):
                continue
            try:
                if "loop" in task or "with_items" in task:
                    out += [i for i in _loop_items(task, self.role) if i not in out]
            except Unresolved:
                pass
        return out

    def compose_template(self, text: str, file: str, bindings: list[dict]) -> None:
        """The items under each ``volumes:`` of a compose file written as a template."""
        indent: int | None = None
        for line in _TAG.sub("", text).splitlines():
            stripped = line.strip()
            depth = len(line) - len(line.lstrip())
            if stripped.startswith("volumes:"):
                rest = stripped[len("volumes:") :].strip()
                indent = depth
                if rest:
                    for local in bindings:
                        self.volume(rest.strip("[]").strip("\"'"), file, local)
            elif indent is not None and stripped and not stripped.startswith("#"):
                if stripped.startswith("{{") and stripped.endswith("}}"):
                    self.unresolved(file, stripped)  # it may render more entries
                elif stripped.startswith("- ") and depth >= indent:
                    for local in bindings:
                        self.volume(stripped[2:].strip().strip("\"'"), file, local)
                elif depth <= indent:
                    indent = None

    def read(self, path: Path, file: str) -> str | None:
        from homelabnext.modules.loader import Unreadable, read_bytes

        if path in self.texts:
            return self.texts[path]
        try:
            data = read_bytes(path, follow=False)
            if len(data) > _MAX_FILE:
                raise Unreadable("too large")
            text = self.texts[path] = data.decode("utf-8")
            return text
        except (OSError, Unreadable, UnicodeDecodeError) as exc:
            self.problems.add(f"{file}: {UNRESOLVED}: not read ({exc.__class__.__name__})")
            return None


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def data_roots(module: str) -> tuple[str, ...]:
    """A module's data root, under its id and its id with ``_``."""
    return tuple(
        dict.fromkeys((f"{DATA_ROOT}/{module}", f"{DATA_ROOT}/{module.replace('-', '_')}"))
    )


def _exempt(path: str, roots: Iterable[str]) -> bool:
    return (
        path == "/"
        or any(_under(path, r) for r in (*RUNTIME_ROOTS, *SHARED_RECORDS, *NOT_STATE_ROOTS))
        or any(_under(path, f"{r}/export") for r in roots)
    )


def scan(
    module: str, mod_dir: Path, texts: dict[Path, str] | None = None
) -> tuple[list[Found], list[str], int]:
    """The persistent mounts the module's roles make (one per path, with the first file that makes
    it), what could not be read or resolved, and the number of roles read."""
    s = _Scan(module, mod_dir, texts)
    roles_dir = mod_dir / "roles"
    roles = sorted(p for p in roles_dir.iterdir() if p.is_dir()) if roles_dir.is_dir() else []
    for role_dir in roles:
        try:
            s.run(role_dir)
        except RecursionError:
            role = role_dir.relative_to(mod_dir).as_posix()
            s.problems.add(f"{role}: {UNRESOLVED}: nested too deeply to read")
    roots = data_roots(module)
    # a read-only view of the whole host or of a data area says nothing about one folder
    wide = (*DATA_AREAS, DATA_ROOT, *roots)
    readonly = [r for r in s.readonly if not any(_under(a, r) for a in wide)]
    mounted = {f.path for f in s.mounts}
    every = mounted | {f.path for f in s.created}
    found = set(s.mounts)
    for f in s.created:
        if (
            any(_under(f.path, a) for a in DATA_AREAS)
            # a data root and a parent of other finds: those are judged themselves
            and f.path not in roots
            and f.path != DATA_ROOT
            and not any(p != f.path and _under(p, f.path) for p in every)
            and not (f.path not in mounted and any(_under(f.path, r) for r in readonly))
        ):
            found.add(f)
    first: dict[str, Found] = {}
    for f in sorted(found):
        if not _exempt(f.path, roots):
            first.setdefault(f.path, f)
    return list(first.values()), sorted(s.problems), len(roles)


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    for child in (
        value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    ):
        yield from _strings(child)


def timer_names(module: str, mod_dir: Path, role: str) -> tuple[set[str], bool]:
    """The timers (names without ``.timer``) a role names: its unit files and templates, the
    ``.timer`` strings of its defaults, vars and tasks, and the names its systemd tasks render;
    and whether some such text cannot be resolved.  A ``state: absent`` task installs nothing."""
    s = _Scan(module, mod_dir)
    role_dir = mod_dir / "roles" / role
    docs, tasks = s.load_role(role_dir)
    names = {
        p.name.removesuffix(".j2").removesuffix(".timer")
        for p in role_dir.rglob("*")
        if p.name.removesuffix(".j2").endswith(".timer")
    }
    unread = bool(s.problems)

    def add(text: str, bindings: list[dict]) -> set[str]:
        nonlocal unread
        out: set[str] = set()
        for local in bindings:
            try:
                out |= {_text(v) for v in _template(text, s.role, local)}
            except (Unresolved, RecursionError):
                unread = True
        names.update(
            posixpath.basename(v).removesuffix(".timer") for v in out if v.endswith(".timer")
        )
        return out

    for part, _, doc in docs:
        if part in ("defaults", "vars"):
            for text in _strings(doc):
                if ".timer" in text:
                    add(text, [{}])
    for _, task in tasks:
        # every mapping is walked, so a module's arguments are seen on their own too
        if any((_params(v) or {}).get("state") == "absent" for v in (task, *task.values())):
            continue
        try:
            bindings = _bind(task, s.role)
        except (Unresolved, RecursionError):
            bindings = [{}]
        # a block's own tasks are walked on their own
        own = {k: v for k, v in task.items() if k not in ("block", "rescue", "always")}
        for text in _strings(own):
            # "name.{{ item }}" renders a unit pair from one line
            if ".timer" in text or ".{{" in text:
                add(text, bindings)
        unit = _module_action(task, "systemd", "systemd_service", "service")
        name = unit.get("name") if isinstance(unit, dict) else None
        if isinstance(name, str) and "{{" in name and not add(name, bindings):
            unread = True
    return names, unread


def _declared(module: str, path: str) -> list[str]:
    """A manifest's path as absolute ones: relative is under the data root; a bare word may also
    be a named volume."""
    if path.startswith("/"):
        return [posixpath.normpath(path)]
    out = [posixpath.normpath(f"{r}/{path}") for r in data_roots(module)]
    return [*out, path]


def _datasets(doc: dict) -> list[str]:
    """Where a manifest's host datasets may lie."""
    module = str(doc.get("id"))
    named: list[str] = []
    for ds in doc.get("data", []):
        if ds.get("kind") not in ("files", "database", "state"):
            continue
        paths = [ds["id"], *ds.get("paths", [])]
        if ds.get("prefix"):
            paths.append(ds["prefix"])
        for p in paths:
            named += _declared(module, p)
    return named


def declared(doc: dict) -> list[str]:
    """Every path and volume name a manifest declares: its host datasets and ``not_state``."""
    module = str(doc.get("id"))
    extra = [p for e in doc.get("not_state", []) for p in _declared(module, e["path"])]
    return _datasets(doc) + extra


def judge(
    doc: dict, found: list[Found], problems: list[str], excused: set[tuple[str | None, str]]
) -> tuple[list[str], int]:
    """The problems of one module's mounts, and how many of them the counted list excuses."""
    module = str(doc.get("id"))
    named = _datasets(doc)
    out: list[str] = []
    used: set[tuple[str | None, str]] = set()
    idle = {e["id"]: _declared(module, e["path"]) for e in doc.get("not_state", [])}
    paths = dict(idle)
    for f in found:
        ids = [i for i, ps in paths.items() if any(_under(f.path, p) for p in ps)]
        for i in ids:
            idle.pop(i, None)
        if ids or any(_under(f.path, p) for p in named):
            continue
        if (None, f.path) in excused:
            used.add((None, f.path))
            continue
        out.append(f"{f.file}: {f.path} {UNNAMED}")
    for problem in problems:
        # an unresolved expression is excused only by its own text, in its own file
        expression = problem.partition("`")[2].rpartition("`")[0]
        key = (problem.partition(": ")[0], expression)
        if expression and key in excused:
            used.add(key)
            continue
        out.append(problem)
    out += [
        f"not_state.{i}: no role mounts or creates this path; remove the entry"
        for i in sorted(idle)
    ]
    out += [
        f"tools/module_state.allow.yml: the entry for mount {m!r}{f' in {f}' if f else ''} "
        "excuses nothing; remove it"
        for f, m in sorted(excused - used, key=str)
    ]
    return out, len(used)
