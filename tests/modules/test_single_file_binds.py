# SPDX-License-Identifier: Apache-2.0
"""A container that bind-mounts one FILE keeps the file it was created with.

Ansible writes a file by renaming a new one over it, so the running container goes on reading the
old one, and `up -d` sees no change in the container's definition. Every role that mounts a file it
rewrites must therefore mount the directory instead, or take a new (or restarted) container: either
a task that recreates or restarts it reads what the writing task registered, or a digest of the
file's source is part of the definition (an environment value with `| hash(...)`); or a task next to the
write restarts it with no condition of its own.

Read from the roles' source, per role: mounts written as `source:/target` strings (also in unit
templates) against the destinations of the copy and template tasks, and against files removed so
that they are made again. A file another role writes, and which service is restarted, are not judged.
"""

import itertools
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
ROLES = sorted([*ROOT.glob("modules/*/roles/*"), *ROOT.glob("ansible/roles/*")])
WRITERS = ("copy", "template", "lineinfile", "blockinfile", "replace", "get_url")
# a source that starts at / or a variable, and a target that does the same
MOUNT = re.compile(r"""(?:^|[\s'"=])((?:\{\{\w+\}\}|/)[^\s:'"]*):(?=\{\{|/)""")


class _Loader(yaml.SafeLoader):
    pass


_Loader.add_multi_constructor("!", lambda loader, suffix, node: None)


def _load(path):
    return yaml.load(path.read_text(), _Loader)


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _tasks(nodes, when=""):
    """Every task, with its own condition and those of the blocks around it."""
    for task in nodes or []:
        own = f"{when} {task.get('when', '')}"
        inner = [k for k in ("block", "rescue", "always") if k in task]
        for key in inner:
            yield from _tasks(task[key], own)
        if not inner:
            yield task, own


def _squash(text):
    return re.sub(r"\{\{\s*(.*?)\s*\}\}", r"{{\1}}", text)


def _expand(text, variables):
    for _ in range(5):
        text = re.sub(r"\{\{(\w+)\}\}", lambda m: variables.get(m[1], m[0]), _squash(text))
    return text


def _each_item(task, text):
    """`text` once per entry of a task's literal loop."""
    loop = task.get("loop")
    if not isinstance(loop, list):
        return [text]
    name = task.get("loop_control", {}).get("loop_var", "item")

    def fill(entry):
        def one(match):
            found = entry.get(match[1]) if match[1] and isinstance(entry, dict) else entry
            return match[0] if found is None else str(found)

        return re.sub(rf"\{{\{{{name}(?:\.(\w+))?\}}\}}", one, _squash(text))

    return [fill(entry) for entry in loop]


def _module(task, *names):
    for key, value in task.items():
        if key.removeprefix("ansible.builtin.") in names:
            return value if isinstance(value, dict) else {}
    return None


def _one_off(task):
    """A `docker run --rm`: its container reads the file and is gone."""
    command = _module(task, "command", "shell")
    return command is not None and {"run", "--rm"} <= set(" ".join(_strings(command)).split())


def _mounted(role, variables, documents):
    """The host paths the role hands to a lasting container, by the string that names them."""
    strings = [s for doc in documents for s in _strings(doc)]
    # `root ~ '/dir:' ~ target` inside an expression reads as `{{root}}/dir:{{target}}`
    strings += [re.sub(r"(\w+) ~ '([^']*:)' ~ (\w+)", r"{{\1}}\2{{\3}}", s) for s in strings]
    strings += [
        line
        for template in role.glob("templates/**/*.j2")
        for line in template.read_text().splitlines()
        if re.search(r"(^|\s)(-v|--volume)[ =]", line)
    ]
    return _mounted_in(strings, variables)


def _mounted_in(strings, variables):
    return {_expand(src, variables) for s in strings for src in MOUNT.findall(_squash(s))}


def _written(task, when, variables):
    """(path, how a change is seen) for each file this task changes."""
    for name in WRITERS:
        args = _module(task, name)
        if args is None:
            continue
        dest = str(args.get("dest") or args.get("path") or "")
        src = str(args.get("src", ""))
        if src.endswith("/"):
            return  # a tree: its destination is a directory
        content = str(args.get("content", ""))
        digest_of = re.findall(r"\{\{\s*(\w+)\s*\|\s*to_(?:nice_)?json", content)
        for path, source in zip(_each_item(task, dest), _each_item(task, src), strict=True):
            sources = [*digest_of, *([Path(source).name] if source else [])]
            yield _expand(path, variables), ({task.get("register")}, sources, "notify" in task)
    args = _module(task, "file")
    if args and args.get("state") == "absent":  # removed so that a later task makes it again
        seen = set(re.findall(r"(\w+) is changed", when))
        for path in _each_item(task, str(args.get("path", ""))):
            yield _expand(path, variables), (seen, [], False)


def _restarts(task):
    command = _module(task, "command", "shell")
    if command is not None:
        words = " ".join(_strings(command))
        return "compose" in words and bool(re.search(r"--force-recreate|\brestart\b", words))
    service = _module(task, "systemd", "systemd_service", "service") or {}
    return service.get("state") == "restarted"


def _restarted_beside(task, tasks_files):
    """Is there an unconditional restart after this write, in the same list of tasks?"""
    for nodes in tasks_files:
        for block in _lists(nodes):
            if task in block:
                return any(_restarts(t) and "when" not in t for t in block[block.index(task) :])
    return False


def _lists(nodes):
    yield nodes or []
    for node in nodes or []:
        for key in ("block", "rescue", "always"):
            if key in node:
                yield from _lists(node[key])


def _reaches_a_restart(registered, tasks):
    """Does a restarting task read what was registered, directly or through set_fact?"""
    seen = {name for name in registered if name}
    if not seen:
        return False

    def reads(value):
        return any(re.search(rf"\b{n}\b", s) for s in value for n in seen)

    for task, when in itertools.chain(tasks, tasks, tasks):
        facts = _module(task, "set_fact")
        if facts and reads([*_strings(facts), when]):
            seen |= set(facts)
    return any(
        _restarts(task) and reads([when, *_strings(task.get("loop")), *_strings(task)])
        for task, when in tasks
    )


def test_a_rewritten_file_mounted_on_its_own_reaches_the_running_container():
    judged, stale = set(), []
    for role in ROLES:
        files = {k: sorted(role.glob(f"{k}/**/*.yml")) for k in ("defaults", "vars", "tasks")}
        docs = {path: _load(path) for group in files.values() for path in group}
        variables = {
            key: _squash(value)
            for path in [*files["defaults"], *files["vars"]]
            for key, value in (docs[path] or {}).items()
            if isinstance(value, str)
        }
        tasks = [pair for path in files["tasks"] for pair in _tasks(docs[path])]
        one_off = [s for t, _ in tasks if _one_off(t) for s in _strings(t)]
        mounted = _mounted(role, variables, docs.values()) - _mounted_in(one_off, variables)
        digests = [
            s for doc in docs.values() for s in _strings(doc) if re.search(r"\|\s*hash\(", s)
        ]
        handlers = any(
            _restarts(t) for p in role.glob("handlers/*.yml") for t, _ in _tasks(_load(p))
        )
        for task, when in tasks:
            if str(task.get("when")) == "ansible_check_mode":
                continue  # a dry run's report: nothing runs from it
            for path, (registered, sources, notifies) in _written(task, when, variables):
                if path not in mounted:
                    continue
                judged.add(path.rsplit("/", 1)[-1])
                in_definition = any(n in s for s in digests for n in sources)
                beside = _restarted_beside(task, [docs[p] for p in files["tasks"]])
                told = (notifies and handlers) or beside or _reaches_a_restart(registered, tasks)
                if not (in_definition or told):
                    stale.append(f"{role.relative_to(ROOT)}: {task.get('name')}: {path}")
    # the reading itself: one mount of each shape it has to understand (the last is in a unit template)
    assert judged >= {"config.yml", "http.conf", "htpasswd", "vector.yaml", "indexer.pem"}, judged
    assert any(name.startswith("hnx-local.") for name in judged), judged
    assert not stale, "the container keeps the old file:\n" + "\n".join(stale)
