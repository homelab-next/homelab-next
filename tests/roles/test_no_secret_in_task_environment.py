# SPDX-License-Identifier: Apache-2.0
"""No task hands a secret to a process by the ``environment:`` keyword.

With ``become`` the values stand on the privilege tool's command line, which the guest logs, and
every child process inherits them. The check reads every play, role and module: a task, block or
play ``environment:`` whose text, or any variable it names (transitively), looks a secret up.
The places that still do are listed below; the list only gets shorter."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
TOPS = ("ansible", "modules")
NESTED = ("block", "rescue", "always", "tasks", "pre_tasks", "post_tasks", "handlers")

#: file: how many of its ``environment:`` keywords still carry a secret
KNOWN: dict[str, int] = {
    "ansible/roles/events_bus/tasks/main.yml": 1,
    "ansible/roles/model_store/tasks/fetch_entry.yml": 1,
    "modules/assemblyline/roles/assemblyline/tasks/exec.yml": 1,
    "modules/cape/roles/cape/tasks/web.yml": 2,
    "modules/documents/roles/documents/tasks/token.yml": 2,
    "modules/freshrss/roles/freshrss/tasks/export_one.yml": 1,
    "modules/freshrss/roles/freshrss/tasks/health_one.yml": 1,
    "modules/freshrss/roles/freshrss/tasks/opml_one.yml": 1,
    "modules/freshrss/roles/freshrss/tasks/restore_one.yml": 2,
    "modules/freshrss/roles/freshrss/tasks/user_one.yml": 1,
    "modules/gitea/roles/gitea/tasks/seed.yml": 3,
    "modules/intelowl/roles/intelowl/tasks/exec.yml": 1,
    "modules/lake-writer/roles/lake_writer/tasks/health.yml": 2,
    "modules/lake-writer/roles/lake_writer/tasks/main.yml": 1,
    "modules/lake-writer/roles/lake_writer/tasks/upgrade.yml": 1,
    "modules/misp/roles/misp/tasks/counts.yml": 1,
    "modules/misp/roles/misp/tasks/export.yml": 1,
    "modules/misp/roles/misp/tasks/feeds_resync.yml": 1,
    "modules/misp/roles/misp/tasks/health_one.yml": 1,
    "modules/misp/roles/misp/tasks/helper.yml": 1,
    "modules/misp/roles/misp/tasks/key_one.yml": 3,
    "modules/misp/roles/misp/tasks/main.yml": 1,
    "modules/misp/roles/misp/tasks/settle.yml": 2,
    "modules/synapse-cortex/roles/synapse_cortex/tasks/auth.yml": 1,
    "modules/synapse-cortex/roles/synapse_cortex/tasks/health.yml": 1,
    "modules/technitium/roles/technitium/tasks/export.yml": 1,
    "modules/technitium/roles/technitium/tasks/health.yml": 2,
    "modules/technitium/roles/technitium/tasks/query_log.yml": 1,
    "modules/technitium/roles/technitium/tasks/restore.yml": 1,
    "modules/technitium/roles/technitium/tasks/restore_archive.yml": 1,
    "modules/wazuh/roles/wazuh/tasks/config.yml": 1,
    "modules/wazuh/roles/wazuh/tasks/dump.yml": 1,
    "modules/wazuh/roles/wazuh/tasks/restore.yml": 1,
}


class _Loader(yaml.SafeLoader):
    pass


_Loader.add_multi_constructor("!", lambda *_: None)  # !vault, !unsafe: no lookup is in them

_LOOKUP = re.compile(r"\b(?:lookup|query|q)\(\s*['\"](?:[\w.]+\.)?hnx_secret['\"]")
#: a lookup piped straight into a digest hands on no secret
_DIGEST = re.compile(_LOOKUP.pattern + r"[^()]*\)\s*\|\s*(?:password_)?hash\(")


def _role(path: str) -> str:
    m = re.match(r"(.*roles/[^/]+)/", path)
    return m.group(1) if m else path


def _text(value) -> str:
    """Every string in ``value`` as written (``str`` of a mapping would escape quotes and breaks)."""
    if isinstance(value, dict):
        return " ".join(_text(v) for pair in value.items() for v in pair)
    if isinstance(value, list):
        return " ".join(map(_text, value))
    return str(value)


def scan(files: dict[str, list]) -> Counter:
    """``{path: number of leaking environment keywords}`` for parsed YAML documents by path."""
    names: dict[str, list] = {}
    keywords: list[tuple[str, object, dict]] = []  # (path, value, the task's own loop item)

    def define(path, mapping):
        if isinstance(mapping, dict):
            for name, value in mapping.items():
                names.setdefault(name, []).append((path, value))

    def tasks(path, node):
        if isinstance(node, list):
            for item in node:
                tasks(path, item)
        if not isinstance(node, dict):
            return
        loop = [v for k, v in node.items() if k == "loop" or k.startswith("with_")]
        item = (node.get("loop_control") or {}).get("loop_var", "item")
        if loop and item != "item":
            define(path, {item: loop})  # an included file names it too
        if "environment" in node:
            keywords.append((path, node["environment"], {item: loop} if loop else {}))
        for entry in node.get("roles") or []:
            if isinstance(entry, dict):
                define(path, entry)  # role parameters given beside ``role:``
                tasks(path, entry)
        for key in ("vars", "set_fact", "ansible.builtin.set_fact"):
            define(path, node.get(key))
        for value in node.values():  # include_tasks/include_role ... apply: {environment}
            if isinstance(value, dict) and isinstance(value.get("apply"), dict):
                tasks(path, value["apply"])
        for key in NESTED:
            tasks(path, node.get(key))

    for path, docs in files.items():
        for doc in docs:
            if re.search(r"/(defaults|vars|group_vars|host_vars)(/|\.)", path):
                define(path, doc)
            else:
                tasks(path, doc)

    def secret(value, path, seen, own):
        text = _text(value)
        if len(_LOOKUP.findall(text)) > len(_DIGEST.findall(text)):
            return True
        templated = " ".join(re.findall(r"\{[{%](.*?)[%}]\}", text, re.S))
        for name in set(re.findall(r"[A-Za-z_]\w*", templated)) - seen:
            found = [(path, own[name])] if name in own else names.get(name, [])
            if not found:
                continue
            seen.add(name)
            near = [d for d in found if _role(d[0]) == _role(path)] or found
            if any(secret(v, p, seen, own) for p, v in near):
                return True
        return False

    return Counter(path for path, value, own in keywords if secret(value, path, set(), own))


def _tree() -> dict[str, list]:
    files = {}
    for top in TOPS:
        for path in sorted((ROOT / top).rglob("*.y*ml")):
            files[path.relative_to(ROOT).as_posix()] = list(
                yaml.load_all(path.read_text(encoding="utf-8"), Loader=_Loader)
            )
    return files


@pytest.mark.static
def test_no_task_passes_a_secret_by_environment_beyond_the_listed_places():
    found = scan(_tree())
    assert dict(found) == KNOWN, (
        "a secret must reach a process by stdin or an owner-only file, never environment: "
        "(a place that was repaired is removed from KNOWN)"
    )


_GET = "{{ lookup('hnx_secret', ref) }}"


@pytest.mark.parametrize(
    "files",
    [
        {"m/roles/r/tasks/a.yml": [[{"command": "x", "environment": {"P": _GET}}]]},
        {
            "m/roles/r/vars/main.yml": [{"env": {"P": "{{ inner }}"}, "inner": _GET}],
            "m/roles/r/tasks/a.yml": [[{"block": [{"command": "x"}], "environment": "{{ env }}"}]],
        },
        {
            "m/roles/r/tasks/a.yml": [
                [{"ansible.builtin.set_fact": {"held": _GET}}, {"environment": {"P": "{{ held }}"}}]
            ]
        },
        {"m/playbooks/p.yml": [[{"hosts": "all", "environment": {"P": _GET}, "tasks": []}]]},
        {
            "m/roles/r/tasks/a.yml": [
                [{"include_tasks": {"file": "b.yml", "apply": {"environment": {"P": _GET}}}}]
            ]
        },
        {"m/roles/r/tasks/a.yml": [[{"environment": {"P": _GET[:-3] + ' | default("") }}'}}]]},
        {"m/roles/r/tasks/a.yml": [[{"environment": {"P": "{{ lookup(\n'hnx_secret', ref) }}"}}]]},
        {"m/roles/r/tasks/a.yml": [[{"environment": {"P": "{{ q('hnx_secret', ref) | first }}"}}]]},
        {
            "m/roles/r/tasks/a.yml": [
                [{"loop": [{"p": _GET}], "environment": {"P": "{{ item.p }}"}}]
            ]
        },
        {
            "m/roles/r/tasks/a.yml": [
                [{"include_tasks": "b.yml", "loop": [_GET], "loop_control": {"loop_var": "one"}}]
            ],
            "m/roles/r/tasks/b.yml": [[{"environment": {"P": "{{ one }}"}}]],
        },
        {
            "m/playbooks/p.yml": [[{"roles": [{"role": "r", "vars": {"pw": _GET}}]}]],
            "m/roles/r/tasks/a.yml": [[{"environment": {"P": "{{ pw }}"}}]],
        },
        {"m/playbooks/p.yml": [[{"roles": [{"role": "r", "environment": {"P": _GET}}]}]]},
    ],
    ids=[
        "direct",
        "through-variables",
        "through-a-fact",
        "play",
        "apply",
        "both-quote-kinds",
        "broken-line",
        "q",
        "loop-item",
        "loop-var",
        "role-parameter",
        "role-entry",
    ],
)
def test_the_check_sees_a_planted_secret(files):
    assert sum(scan(files).values()) == 1


def test_a_digest_and_a_containers_own_environment_are_not_a_task_environment():
    spec = {"services": {"a": {"environment": {"P": _GET}}}}
    files = {
        "m/roles/r/tasks/a.yml": [
            [
                {"include_role": {"name": "compose_app"}, "vars": {"spec": spec}},
                {"environment": {"D": "{{ lookup('hnx_secret', ref) | hash('sha256') }}"}},
            ]
        ]
    }
    assert not scan(files)
