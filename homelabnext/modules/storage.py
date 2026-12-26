# SPDX-License-Identifier: Apache-2.0
"""No module reads or writes another module's storage (ADR-0040 decision 2, plan step 6).

Nothing is run.  Every text file of a module (roles, templates, scripts, playbooks, registries,
the manifest) is read, with Jinja reduced from the role's own values as
:mod:`homelabnext.modules.mounts` does, and three things are refused:

* **a path in another module's storage**: its data root (``<data root>/<id>``), a path its
  manifest declares (a dataset or ``not_state``) or its compose project's directory; and a mount
  that holds one of these.  A module's own declared paths are its own, so a folder two modules
  declare is shared; a data root is never shared.  ``<their data root>/export``, the exit copy,
  may be read;
* **a command in another module's container**: ``exec``, ``attach``, ``cp`` and ``compose run``;
* **a database client aimed elsewhere**: a host that is not the module's own guest or container.

What is not seen is listed in docs/modules/storage.md.
"""

from __future__ import annotations

import functools
import itertools
import posixpath
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from homelabnext.modules import mounts
from homelabnext.modules.limits import DATA_ROOT

__all__ = ["DATABASE_PORTS", "Crossing", "database_row", "judge", "scan"]

#: ports a database product listens on: a service row on one is a database's port
DATABASE_PORTS = frozenset({1433, 1521, 3306, 5432, 6379, 9042, 27017})
_COMPOSE_ROOT = "/opt/compose"
#: a part only a run knows
_UNKNOWN = "\x00"
_SKIPPED = ("conformance", "tests", "docs", "__pycache__")
#: a path, also right behind a short flag (``tar -C/x``)
_PATH = re.compile(
    r"(?:(?<![\w.\x00-])|(?<=(?<![\w-])-[A-Za-z]))/[\w.\x00${}%@+=~-]+(?:/[\w.\x00${}%@+=~-]*)*"
)
_EXPR = re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.S)
_NAME = re.compile(r"(?<![.\w'\"])[A-Za-z_]\w*")
_RUNTIMES = frozenset({"docker", "podman", "nerdctl", "docker-compose", "podman-compose"})
_EXEC_VERBS = frozenset({"exec", "attach", "cp"})
_VALUE_OPTIONS = frozenset(
    {"-u", "--user", "-e", "--env", "-w", "--workdir", "--env-file", "--index", "--detach-keys"}
)
#: ``-iu root``: a cluster of short flags whose last one takes the next word
_CLUSTER = re.compile(r"-[A-Za-z]*[uew]")
#: options of the runtime or of compose that take a value and name no project
_ENGINE_VALUE_OPTIONS = frozenset(
    {
        "-H",
        "--host",
        "-c",
        "--context",
        "--config",
        "--env-file",
        "--profile",
        "--ansi",
        "--progress",
        "-l",
        "--log-level",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
    }
)
#: compose's options that say which project, the one that wins first
_PROJECT_OPTIONS = ("-p", "--project-name", "--project-directory", "-f", "--file")
_CLIENTS = frozenset(
    {
        "psql",
        "pg_dump",
        "pg_dumpall",
        "pg_restore",
        "mysql",
        "mysqldump",
        "mariadb",
        "mariadb-dump",
        "mongosh",
        "mongodump",
        "mongorestore",
        "redis-cli",
    }
)
#: what every command the rules judge has in it: an expression, a runtime's or a client's name
_JUDGED = re.compile(
    r"\{\{|docker|podman|nerdctl|psql|pg_dump|pg_restore|mysql|mariadb|mongo|redis-cli"
)
#: the keys of a mapping that ``_read`` looks at, a module's by its short name
_READ_KEYS = frozenset(
    {
        *("docker_container_exec", "podman_container_exec", "docker_compose_v2_exec"),
        *("copy", "cron", "blockinfile", "command", "shell", "raw", "argv"),
        *("docker_container", "podman_container", "compose_app_name", "container_name"),
        *("PGHOST", "PGHOSTADDR", "MYSQL_HOST", "login_host"),
    }
)
_TERM = re.compile(r"""('[^'\\]*'|"[^"\\]*")|([A-Za-z_]\w*)""")
_JOINED = re.compile(
    r"""\s*(?:'[^'\\]*'|"[^"\\]*"|[A-Za-z_]\w*)(?:\s*[~+]\s*(?:'[^'\\]*'|"[^"\\]*"|[A-Za-z_]\w*))*\s*"""
)
_DEFAULT = re.compile(
    r"\|\s*(?:default|d)\s*\((?:[^()]|\([^()]*\))*\)|\|\s*(?:string|trim|quote)\b"
)
#: a path literal inside an expression, with what is joined to it
_CHAIN = re.compile(
    r"""(?:'/[^'\\]*'|"/[^"\\]*")(?:\s*[~+]\s*(?:'[^'\\]*'|"[^"\\]*"|[A-Za-z_]\w*))*"""
)
#: a python string, or a bare word
_PYTHON = re.compile(r"""'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"|[\w.-]+""")
_URL = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?)(?:\+\w+)?://(?:[^\s/\"']*@)?([^\s:/?\"',]+)"
)
#: mapping keys that name a database's host, and whether a compose service's name may be one
_HOST_KEYS = {"PGHOST": True, "PGHOSTADDR": True, "MYSQL_HOST": True, "login_host": False}
_HOST_ENV = re.compile(r"\b(?:PGHOST(?:ADDR)?|MYSQL_HOST)\s*[=:]\s*[\"']?([^\s\"']+)")
_CONTAINER_NAME = re.compile(r"""^\s*container_name:\s*["']?(.+?)["']?\s*$""")
#: keys whose value is a sentence for a reader, never something that runs
_PROSE = frozenset(
    {
        "description",
        "short_description",
        "reason",
        "title",
        "msg",
        "fail_msg",
        "success_msg",
        "summary",
        "purpose",
        "why",
        "what",
        "note",
        "help",
        "behaviour",
    }
)
#: what a module's own text may make each reader chew: longer is cut and reported
_MAX_LINE = 16384
_WORDS = re.compile(r"""\x00|[^\s"'`,;|&()\[\]]+""")


@dataclass(frozen=True, order=True)
class Crossing:
    """One refusal: ``what`` is what an exception names (a path, ``exec <target>`` or
    ``client <host>``)."""

    what: str
    file: str
    why: str


def database_row(row: Any) -> bool:
    """Whether a service row is a database's own port."""
    return isinstance(row, Mapping) and (
        row.get("protocol") == "postgres" or row.get("port") in DATABASE_PORTS
    )


@functools.lru_cache(maxsize=65536)
def _short(key: Any) -> str:
    """A key without its collection, as ``mounts._module_action`` compares it."""
    return str(key).rpartition(".")[2]


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


class _Roots:
    """``roots`` (a root to its owner) asked for the first one, in their order, that a path is
    under: by the path's own ancestors, for there are hundreds of roots and thousands of paths."""

    def __init__(self, roots: Mapping[str, str]) -> None:
        self._at: dict[str, list[tuple[int, str, str]]] = {}
        for i, (root, owner) in enumerate(roots.items()):
            self._at.setdefault(root.rstrip("/"), []).append((i, root, owner))

    def first(self, path: str) -> tuple[str, str] | None:
        hits: list[tuple[int, str, str]] = []
        end = len(path)
        while end >= 0:
            hits += self._at.get(path[:end], ())
            end = path.rfind("/", 0, end) if end else -1
        for _, root, owner in sorted(hits):
            if _under(path, root):
                return root, owner
        return None


def _expanded(text: str, role: mounts._Role, memo: dict | None = None, depth: int = 0) -> list[str]:
    """``text`` with each expression reduced where it only joins strings and names the role
    defines (``~``, ``+``, ``| default``); any other is left as written.  Deliberately less than
    the mount rule's evaluator, which takes minutes on every string of a large module."""
    if "{{" not in text or depth > 8:
        return [text]
    memo = {} if memo is None else memo
    choices: list[list[str]] = []
    last = 0
    for m in _EXPR.finditer(text):
        values = _value(m.group()[2:-2], role, memo, depth) if m.group().startswith("{{") else []
        choices += [[text[last : m.start()]], values or [m.group()]]
        last = m.end()
    choices.append([text[last:]])
    return list(
        dict.fromkeys("".join(c) for c in itertools.islice(itertools.product(*choices), 16))
    )


def _value(body: str, role: mounts._Role, memo: dict, depth: int) -> list[str]:
    """What one expression can be, or nothing when it cannot be told."""
    body = _DEFAULT.sub("", body).strip()
    if not _JOINED.fullmatch(body):
        return []
    parts: list[list[str]] = []
    for literal, name in _TERM.findall(body):
        if not name:
            parts.append([literal[1:-1]])
            continue
        key = (id(role), name)
        if key not in memo:
            memo[key] = []  # a name defined by itself
            found = [
                v
                for d in role.scope.get(name, [])[:8]
                if isinstance(d, str) and d
                for v in _expanded(d, role, memo, depth + 1)
                if "{{" not in v and "{%" not in v
            ]
            if name not in role.scope and name.endswith("_logical_id"):
                found = [role.module]
            memo[key] = list(dict.fromkeys(found))[:8]
        if not memo[key]:
            return []
        parts.append(memo[key])
    return ["".join(c) for c in itertools.islice(itertools.product(*parts), 16)]


def _literals(text: str, role: mounts._Role) -> list[str]:
    """The path literals inside the expressions of ``text``; one that something unknown is
    joined to ends in the unknown part."""
    out = []
    for expression in _EXPR.findall(text):
        for m in _CHAIN.finditer(expression):
            chain = m.group()
            first = chain[1 : chain.index(chain[0], 1)]
            unknown = [first + _UNKNOWN if len(chain) > len(first) + 2 else first]
            out += _value(chain, role, {}, 0) or unknown
    return out


def _marked(text: str) -> str:
    return _EXPR.sub(_UNKNOWN, text)


@dataclass
class _Module:
    name: str
    #: (file, text) of every command line and every other line or string
    texts: list[tuple[str, str, mounts._Role]]
    #: (file, host, a service's name may do, role) of every mapping key that names one
    hosts: list[tuple[str, str, bool, mounts._Role]]
    #: (file, why) of every file, or part of one, that was not read
    unread: set[tuple[str, str]]
    #: container names the module gives its own containers
    claimed: set[str]
    #: names that are other modules' projects and containers
    foreign: set[str]
    #: (file, task, role) of every task that uses a container exec module
    modules: list[tuple[str, Mapping, mounts._Role]]
    #: (file, words, task, role) of every command a task or a unit runs
    commands: list[tuple[str, list[str], Mapping, mounts._Role]]
    scripts: list[tuple[str, str, mounts._Role]]
    projects: set[str]
    mounted: set[mounts.Found]
    readonly: set[str]
    prefixes: tuple[str, ...]


def _strings(value: Any) -> Iterable[str]:
    stack, seen = [value], 0
    while stack and seen < 100_000:
        item = stack.pop()
        seen += 1
        if isinstance(item, str):
            yield item
        elif isinstance(item, Mapping):
            for key, v in item.items():
                if key in _PROSE or (key == "name" and isinstance(v, str) and " " in v):
                    continue  # a sentence, a task's name included
                stack.append(v)
                if isinstance(key, str) and "/" in key:
                    stack.append(key)
        elif isinstance(item, list):
            stack.extend(item)


def _comment(line: str) -> bool:
    start = line.lstrip()
    return start.startswith(("#", "//", "{#", "-- ", "* ")) or start in ("--", "*")


def _claims(task: Mapping, words: Iterable[list[str]]) -> Iterable[str]:
    """The names a task gives a container."""
    action = mounts._module_action(task, "docker_container", "podman_container")
    if isinstance(action, Mapping) and isinstance(action.get("name"), str):
        yield action["name"]
    for line in words:
        if "run" in line or "create" in line:
            for i, w in enumerate(line):
                if w.startswith("--name="):
                    yield w[7:]
                elif w == "--name" and i + 1 < len(line):
                    yield line[i + 1]


def _task_commands(task: Mapping, role: mounts._Role) -> Iterable[list[str]]:
    action = mounts._module_action(task, "command", "shell", "raw")
    if isinstance(action, Mapping):
        action = action.get("argv", action.get("cmd", action.get("_raw_params")))
    if action is None:
        action = task.get("argv")
    if isinstance(action, list):
        yield [str(a) for a in action]
    elif isinstance(action, str):
        whole = action.strip()
        if whole.startswith("{{") and "[" in whole:  # an argument list built by an expression
            body = whole[whole.index("[") + 1 :].split("]")[0]
            yield _listed(body)
        else:
            for line in whole.replace("\\\n", " ").splitlines():
                if not _comment(line):
                    yield _words(line[:_MAX_LINE])


def _listed(body: str) -> list[str]:
    """The elements of a list written inside an expression, each as a template."""
    out = []
    for element in re.split(r",(?=(?:[^']*'[^']*')*[^']*$)", body):
        element = element.strip()
        if len(element) > 1 and element[0] == element[-1] == "'":
            out.append(element[1:-1])
        elif element:
            out.append("{{ " + element + " }}")
    return out


def _words(line: str) -> list[str]:
    """A command line's words; an expression stays whole."""
    held: list[str] = []

    def hold(m: re.Match) -> str:
        held.append(m.group())
        return _UNKNOWN

    words = _WORDS.findall(_EXPR.sub(hold, line))
    back = iter(held)
    return [re.sub(_UNKNOWN, lambda _: next(back, ""), w) for w in words]


def _read(
    module: str, mod_dir: Path, read: Callable[[Path], str] | None, texts: dict[Path, str]
) -> _Module:
    scan_ = mounts._Scan(module, mod_dir, texts)
    names = {module, module.replace("-", "_")}
    out = _Module(module, [], [], set(), set(), set(), [], [], [], names, set(), set(), ())
    roles_dir = mod_dir / "roles"
    roles = sorted(p for p in roles_dir.iterdir() if p.is_dir()) if roles_dir.is_dir() else []
    merged = mounts._Role(module)
    scopes: dict[str, mounts._Role] = {}
    for role_dir in roles:
        try:
            scan_.run(role_dir)
        except RecursionError:
            continue  # reported by the mount rule
        scopes[role_dir.name] = scan_.role
        for name, values in scan_.role.scope.items():
            for value in values:
                merged.define(name, value)
    out.prefixes = tuple(
        dict.fromkeys(f"{p.replace('-', '_')}_" for p in (module, *(r.name for r in roles)))
    )
    out.mounted, out.readonly = scan_.mounts, scan_.readonly
    for path in sorted(mod_dir.rglob("*")):
        rel = path.relative_to(mod_dir)
        if not path.is_file() or path.is_symlink() or path.suffix in (".md", ".pyc"):
            continue
        if rel.parts[0] in _SKIPPED:
            continue
        file = rel.as_posix()
        role = scopes.get(rel.parts[1], merged) if rel.parts[0] == "roles" else merged
        try:
            with path.open("rb") as handle:
                if b"\0" in handle.read(8192):
                    continue  # not text, and not charged to the loader's budget
        except OSError:
            pass  # the read below says why
        if read is not None and rel.parts[0] != "roles":
            try:
                text = read(path)  # the loader's: each contributed file is read once a run
            except ValueError as exc:
                out.unread.add((file, f"cannot be read ({exc})"))
                continue
        elif (text := scan_.read(path, file)) is None:
            out.unread.add((file, "cannot be read (too large, or not UTF-8)"))
            continue
        doc = None
        if path.suffix in (".yml", ".yaml"):
            try:
                doc = mounts._load(text)
            except (yaml.YAMLError, ValueError, RecursionError):
                doc = None

        def lines(value: str, file: str = file) -> Iterable[str]:
            for line in value.splitlines():
                if len(line) > _MAX_LINE:
                    out.unread.add((file, f"has a line cut at {_MAX_LINE} characters"))
                if not _comment(line):
                    yield line[:_MAX_LINE]

        if doc is None:
            for line in lines(text.replace("\\\n", " ")):
                out.scripts.append((file, line, role))
                out.texts.append((file, line, role))
                if found := _CONTAINER_NAME.match(line):
                    out.claimed.update(_expanded(found[1], role))
            continue
        for value in _strings(doc):
            for line in lines(value):
                out.texts.append((file, line, role))
                if "Exec" in line and "=" in line:
                    out.scripts.append((file, line.partition("=")[2], role))
        if rel.parts[0] != "roles":
            for node in mounts._walk(doc):
                for block in (node.get("vars"),):
                    for k, v in block.items() if isinstance(block, Mapping) else ():
                        merged.define(str(k), v)
        for task in mounts._walk(doc):
            if _READ_KEYS.isdisjoint(map(_short, task)):
                continue
            for key, contained in _HOST_KEYS.items():
                if isinstance(task.get(key), str):
                    out.hosts.append((file, task[key], contained, role))
            exec_modules = ("docker_container_exec", "podman_container_exec")
            if mounts._module_action(task, *exec_modules, "docker_compose_v2_exec") is not None:
                out.modules.append((file, task, role))
            # what a task writes for something else to run
            for short, key in (("copy", "content"), ("cron", "job"), ("blockinfile", "block")):
                action = mounts._module_action(task, short)
                if isinstance(action, Mapping) and isinstance(action.get(key), str):
                    for line in lines(action[key].replace("\\\n", " ")):
                        out.scripts.append((file, line, role))
                        if found := _CONTAINER_NAME.match(line):
                            out.claimed.update(_expanded(found[1], role))
            commands = list(_task_commands(task, role))
            out.commands += [(file, words, task, role) for words in commands]
            for name in _claims(task, commands):
                out.claimed.update(_expanded(name, role))
            for key in ("compose_app_name", "container_name"):
                value = task.get(key)
                for v in _expanded(value, role) if isinstance(value, str) else ():
                    if "{" not in v:
                        (out.projects if key == "compose_app_name" else out.claimed).add(v)
    return out


def _own_name(expr: str, module: _Module) -> bool:
    """Whether an expression nothing here defines names only the module's own variables."""
    names = [n for body in _EXPR.findall(expr) for n in _NAME.findall(body)]
    names = [n for n in names if n not in ("default", "string", "trim", "quote", "stdout", "first")]
    return bool(names) and all(n.startswith(module.prefixes) for n in names)


# --- paths -------------------------------------------------------------------------------------


def _manifest_paths(doc: Mapping) -> set[str]:
    """The absolute paths a manifest declares."""
    try:
        paths = mounts.declared(dict(doc))
    except (KeyError, TypeError, AttributeError, ValueError):
        return set()
    return {
        p for p in paths if isinstance(p, str) and p.startswith("/") and p not in ("/", DATA_ROOT)
    }


class _Lines:
    def __init__(self, mods: Mapping[str, Mapping], read: Mapping[str, _Module]) -> None:
        self.roots = {r: n for n in mods for r in mounts.data_roots(n)}
        # another module's data root cannot be claimed by declaring it
        self.declared = {
            n: {
                p
                for p in _manifest_paths(d)
                if not any(m != n and _under(p, r) for r, m in self.roots.items())
            }
            for n, d in mods.items()
        }
        self.projects: dict[str, set[str]] = {}
        for n, m in read.items():
            for p in m.projects:
                self.projects.setdefault(p, set()).add(n)

    def territory(self, name: str) -> dict[str, str]:
        """Every path that is another module's and not also ``name``'s own, with its owner."""
        own = self.declared.get(name, set())
        out = {r: n for r, n in self.roots.items() if n != name}
        for n, paths in self.declared.items():
            if n != name:
                out.update({p: n for p in paths if not any(_under(p, q) for q in own)})
        for project, owners in self.projects.items():
            if name not in owners:
                out.setdefault(f"{_COMPOSE_ROOT}/{project}", min(owners))
        return out

    def path(self, name: str, path: str, theirs: _Roots) -> str:
        """Why ``name`` may not name ``path``, or ""."""
        roots = mounts.data_roots(name)
        if any(_under(path, r) for r in (*roots, *self.declared.get(name, ()))):
            return ""
        if path == DATA_ROOT:
            return "is every module's data root"
        if held := theirs.first(path):
            root, owner = held
            if _under(path, f"{root}/export") and root in self.roots:
                return ""
            return f"is {owner}'s storage"
        head = path[len(DATA_ROOT) + 1 :].split("/")[0] if _under(path, DATA_ROOT) else ""
        # ``<own id>{{ suffix }}``: the module's own, under another of its names
        if head.endswith("{…}") and head[:-3] in (name, name.replace("-", "_")):
            return ""
        if _under(path, DATA_ROOT):
            return "is under the data root and is not this module's"
        return ""


def _paths(lines: _Lines, module: _Module) -> Iterable[Crossing]:
    name = module.name
    theirs = lines.territory(name)
    roots = _Roots(theirs)
    for file, text, role in module.texts:
        if "/" not in text:
            continue
        for one in [*_expanded(text, role), *_literals(text, role)]:
            for raw in _PATH.findall(_marked(one)):
                path = posixpath.normpath(raw.rstrip("./") or "/").replace(_UNKNOWN, "{…}")
                if path == DATA_ROOT:
                    continue  # a base to build on: it counts as a mount or an argument, below
                why = lines.path(name, path, roots)
                if why:
                    yield Crossing(path, file, why)
    arguments = [(file, words, role) for file, words, _, role in module.commands]
    arguments += [
        (file, _words(line), role)
        for file, line, role in module.scripts
        if DATA_ROOT in line or "{{" in line
    ]
    for file, words, role in arguments:
        if any(v.rstrip("/") == DATA_ROOT for w in words for v in _expanded(w, role)):
            yield Crossing(DATA_ROOT, file, "is every module's data root")
    for file, why in module.unread:
        yield Crossing(f"unread {file}", file, f"{why}, so what it reaches is not judged")
    sources = [(f.path, f.file, True) for f in module.mounted]
    sources += [(p, "roles", False) for p in module.readonly]
    for path, file, writable in sources:
        if not path.startswith("/"):
            continue
        held = sorted({n for root, n in theirs.items() if root != path and _under(root, path)})
        if held:
            yield Crossing(path, file, f"is a mount that holds {held[0]}'s storage")
            continue
        owner = next((n for r, n in lines.roots.items() if _under(path, f"{r}/export")), name)
        if writable and owner != name:
            yield Crossing(path, file, f"writes into {owner}'s exit copy")


# --- commands ----------------------------------------------------------------------------------


def _verdict(target: str, module: _Module, strict: bool) -> bool:
    """Whether a container or compose project name may be the module's own."""
    if "{" in target or "$" in target:
        head = re.split(r"\{|\$", target)[0]
        if head and any(head.startswith(p) for p in module.projects):
            return True
        return not strict or _own_name(target, module)
    # the longest name of ALL modules that fits says whose it is: demo-x-db-1 is demo-x's
    fits = [
        p
        for p in module.projects | module.foreign
        if target == p or target.startswith((f"{p}-", f"{p}_"))
    ]
    return bool(fits) and max(fits, key=len) in module.projects


def _project(value: str) -> str:
    """The compose project a ``-f`` file or a project directory names."""
    path = posixpath.normpath(value)
    if path.endswith((".yml", ".yaml", ".j2")):
        path = posixpath.dirname(path)
    if _under(path, _COMPOSE_ROOT) and path != _COMPOSE_ROOT:
        return path[len(_COMPOSE_ROOT) + 1 :].split("/")[0]
    return path


def _inside(
    words: list[str], module: _Module, role: mounts._Role, chdir: str, strict: bool
) -> tuple[list[Crossing], bool]:
    """The exec rule on one command: what it refuses, and whether it runs inside an own
    container."""
    out: list[Crossing] = []
    own = False
    for start, word in enumerate(words):
        runtime = next((v for v in _expanded(word, role) if posixpath.basename(v) in _RUNTIMES), "")
        if not runtime:
            continue
        compose = runtime.endswith("compose")
        i = start + 1
        where: list[str] = []
        verb = ""
        while i < len(words):
            w = words[i]
            option, equals, value = w.partition("=")
            if compose and not verb and w[:2] in ("-p", "-f") and len(w) > 2:
                option, equals, value = w[:2], "=", w[2:].lstrip("=")
            if w == "compose" and not compose:
                compose = True
            elif compose and option in _PROJECT_OPTIONS:
                if equals:
                    where.append((option, value))
                elif i + 1 < len(words):
                    where.append((option, words[i + 1]))
                    i += 1
            elif w in _ENGINE_VALUE_OPTIONS:
                i += 1
            elif w == "container" or (w.startswith("-") and not verb):
                pass
            else:
                verb = w
                break
            i += 1
        if verb not in _EXEC_VERBS and not (compose and verb == "run"):
            continue
        if compose:
            where.sort(key=lambda o: _PROJECT_OPTIONS.index(o[0]))
            targets = [_project(v) for _, w in where[:1] for v in _expanded(w, role)]
            if not targets and chdir:
                targets = [_project(v) for v in _expanded(chdir, role)]
            targets = targets or ([""] if strict else [])
        else:
            i += 1
            while i < len(words) and words[i].startswith("-"):
                takes = words[i] in _VALUE_OPTIONS or _CLUSTER.fullmatch(words[i])
                i += 2 if takes else 1
            if verb == "cp":  # the side with a ``:`` is the container
                sides = [v for w in words[i:] for v in _expanded(w, role)]
                targets = [v.split(":")[0] for v in sides if ":" in v]
            else:
                targets = _expanded(words[i], role) if i < len(words) else []
        bad = [t for t in targets if _UNKNOWN not in t and not _verdict(t, module, strict)]
        own = own or not bad
        for t in bad:
            what = f"exec {' '.join(t.split()) or '(no project named)'}"
            out.append(Crossing(what, "", "runs in a container that is not shown to be its own"))
    return out, own


def _client(
    words: list[str], module: _Module, role: mounts._Role, contained: bool, strict: bool
) -> Iterable[Crossing]:
    names = [i for i, w in enumerate(words) if posixpath.basename(w) in _CLIENTS]
    if not names:
        return
    rest = words[names[0] + 1 :]
    for i, w in enumerate(rest):
        after = [*rest[i + 1 : i + 3], "", ""]
        joined = re.fullmatch(r"(?:--host|host(?:addr)?)=(.*)", w)
        if w in ("-h", "--host"):
            host = after[0]
        elif joined:
            host = joined[1] or after[0]  # a quote splits ``--host='x'``
        elif w in ("host", "hostaddr") and after[0] == "=":
            host = after[1]
        elif w.startswith("-h"):
            host = w[2:].lstrip("=")
        else:
            continue
        for one in _expanded(host, role):
            if not _local(one, module, contained, strict):
                what = f"client {' '.join(one.split())}"
                yield Crossing(what, "", "opens a database client against another host")


def _local(host: str, module: _Module, contained: bool, strict: bool) -> bool:
    if host in ("", "localhost", "::1", "[::1]") or host.startswith(("127.", "/")):
        return True
    if "{" in host or "$" in host:
        return not strict or _own_name(host, module)
    # a compose service's name, seen from the module's own network
    return contained and "." not in host and ":" not in host


def _python(line: str) -> list[str]:
    """The words a python line writes out as strings; a bare name is something only a run has,
    so prose in a docstring is no command."""
    return [
        m.group(1) or m.group(2) or "" if m.group()[0] in "'\"" else _UNKNOWN
        for m in _PYTHON.finditer(re.sub("``.*?``", "", line))
    ]


def _commands(module: _Module) -> Iterable[Crossing]:
    lines = [
        (file, words, task, role, True)
        for file, words, task, role in module.commands
        if any(map(_JUDGED.search, words))
    ]
    lines += [
        (file, _python(text) if file.endswith(".py") else _words(text), {}, role, False)
        for file, text, role in module.scripts
        # ``_python`` takes out what stands between double backquotes, which may join a name
        if _JUDGED.search(text) or "``" in text
    ]
    for file, words, task, role, strict in lines:
        chdir = ""
        for name in ("command", "shell"):
            action = mounts._module_action(task, name)
            if isinstance(action, Mapping):
                chdir = str(action.get("chdir", chdir))
        args = task.get("args")
        if isinstance(args, Mapping):
            chdir = str(args.get("chdir", chdir))
        refused, contained = _inside(words, module, role, chdir, strict)
        for c in [*refused, *_client(words, module, role, contained, strict)]:
            yield Crossing(c.what, file, c.why)
        for word in words:  # ``sh -c "docker exec ..."``
            if len(word.split()) > 1 and not word.lstrip().startswith("{"):
                inner = _words(word)
                refused, held = _inside(inner, module, role, chdir, strict)
                for c in [*refused, *_client(inner, module, role, contained or held, strict)]:
                    yield Crossing(c.what, file, c.why)
    for file, task, role in module.modules:
        yield from _exec_task(file, task, role, module)
    for file, value, contained, role in module.hosts:
        for host in _expanded(value, role):
            if not _local(host, module, contained, True):
                what = f"client {' '.join(host.split())}"
                yield Crossing(what, file, "names a database on another host")
    for file, text, role in module.texts:
        if "{{" not in text and "://" not in text and "HOST" not in text:
            continue  # nothing _URL or _HOST_ENV can match, and no expression to become one
        for one in _expanded(text, role):
            for host in (*_URL.findall(_marked(one)), *_HOST_ENV.findall(_marked(one))):
                host = host.strip("[]").replace(_UNKNOWN, "{…}")
                # inside a compose network a service is one bare word
                if "{" in host or "$" in host or _local(host, module, True, True):
                    continue
                yield Crossing(f"client {host}", file, "names a database on another host")


def _exec_task(file: str, task: Mapping, role: mounts._Role, module: _Module) -> Iterable[Crossing]:
    for short, keys in (
        (("docker_container_exec", "podman_container_exec"), ("container", "name")),
        (("docker_compose_v2_exec",), ("project_src", "project_name")),
    ):
        action = mounts._module_action(task, *short)
        if not isinstance(action, Mapping):
            continue
        key = next((k for k in keys if k in action), "")
        targets = _expanded(str(action.get(key, "")), role)
        if key == "project_src":
            targets = [_project(t) for t in targets]
        for t in targets:
            if not _verdict(t, module, True):
                yield Crossing(
                    f"exec {' '.join(t.split()) or '(no project named)'}",
                    file,
                    "runs in a container that is not shown to be its own",
                )


# --- the rule ----------------------------------------------------------------------------------


def scan(
    mods: Mapping[str, Mapping],
    dirs: Mapping[str, Path],
    reader: Callable[[Path], str] | None = None,
    texts: dict[Path, str] | None = None,
    judged: Collection[str] | None = None,
) -> dict[str, list[Crossing]]:
    """Every module's crossings, one per thing crossed and file.  ``reader``
    reads the files outside ``roles/`` (the loader's) and ``texts`` holds the role files already
    read, so that a run reads each file once.  With ``judged`` only those modules' crossings are
    looked for; the others are read for the names they give their containers."""
    if judged is not None and not judged:
        return {}
    texts = {} if texts is None else texts
    read = {n: _read(n, Path(dirs[n]), reader, texts) for n in sorted(mods)}
    lines = _Lines(mods, read)
    for n, module in read.items():
        others = [m for o, m in read.items() if o != n]
        module.foreign = {p for m in others for p in (*m.projects, *m.claimed)} - module.projects
        # a claimed name that starts with another module's is not thereby this one's
        theirs = {p for m in others for p in m.projects}
        module.projects |= {
            c for c in module.claimed if not any(c.startswith((f"{p}-", f"{p}_")) for p in theirs)
        }
        module.foreign -= module.projects
    out: dict[str, list[Crossing]] = {}
    for n, module in read.items():
        if judged is not None and n not in judged:
            continue
        found = sorted(
            {(c.what, c.file): c for c in (*_paths(lines, module), *_commands(module))}.values()
        )
        if found:
            out[n] = found
    return out


def judge(
    name: str, found: list[Crossing], listed: set[str], granted: set[str]
) -> tuple[list[str], int]:
    """One module's problems and how many crossings its exceptions excuse: ``listed`` from the
    counted list, ``granted`` from the site's ``grants.storage``.  One problem per thing crossed,
    naming the first file."""
    first: dict[str, Crossing] = {}
    for c in found:
        first.setdefault(c.what, c)
    found = list(first.values())
    out = [
        f"{c.file}: {c.what} {c.why} (ADR-0040 decision 2); use a slot's API, an event or the "
        f"owner's export, or grant {c.what!r} under grants.storage.{name} with why"
        for c in found
        if c.what not in listed | granted
    ]
    whats = {c.what for c in found}
    out += [
        f"tools/module_state.allow.yml: the crossing entry {w!r} excuses nothing; remove it"
        for w in sorted(listed - whats)
    ]
    out += [
        f"grants.storage.{name}: {w!r} excuses nothing; remove it" for w in sorted(granted - whats)
    ]
    return out, len(whats & (listed | granted))
