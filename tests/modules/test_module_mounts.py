# SPDX-License-Identifier: Apache-2.0
"""ADR-0040 step 3: every persistent mount a module's roles make is named by a dataset or a
``not_state`` entry, read from the files alone (homelabnext.modules.mounts)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from homelabnext.modules import mounts, review_tier

ROOT = Path(__file__).resolve().parents[2]
DATA = "/var/lib/hnx-modules/demo"


def _module(tmp_path: Path, files: dict[str, str]) -> Path:
    mod = tmp_path / "demo"
    for rel, text in files.items():
        path = mod / "roles" / "demo" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return mod


def _spec(*entries: str) -> str:
    spec = {"services": {"web": {"volumes": list(entries)}}}
    return yaml.safe_dump([{"set_fact": {"demo_app": {"compose_app_spec": spec}}}])


def _scan(tmp_path, files) -> tuple[list[str], list[str]]:
    found, problems, roles = mounts.scan("demo", _module(tmp_path, files))
    assert roles == 1
    return sorted(f.path for f in found), problems


def test_writable_binds_and_named_volumes_are_found(tmp_path) -> None:
    found, problems = _scan(
        tmp_path,
        {
            "tasks/app.yml": _spec(
                "cache-volume:/c",
                "/srv/demo/x:/x:rw",
                "{{ demo_root }}/db:/db",
                "{{ demo_root }}/conf:/conf:ro",
                "/var/run/docker.sock:/var/run/docker.sock",
                "/anonymous-target",
            ),
            "defaults/main.yml": f"demo_root: {DATA}\n",
        },
    )
    assert problems == []
    assert found == ["/srv/demo/x", f"{DATA}/db", "anonymous:/anonymous-target", "cache-volume"]


def test_long_syntax_and_runtime_arguments(tmp_path) -> None:
    tasks = [
        {"set_fact": {"spec": {"volumes": [
            {"type": "bind", "source": "/srv/long", "target": "/l"},
            {"type": "bind", "source": "/srv/ro", "target": "/r", "read_only": True},
            {"type": "tmpfs", "target": "/t"},
        ]}}},
        {"command": {"argv": ["docker", "run", "-v", "/srv/short:/s", "--volume=/srv/eq:/e",
                              "--volume", "named:/n", "--mount",
                              "type=bind,source=/srv/mount,target=/m", "image"]}},
    ]  # fmt: skip
    found, problems = _scan(tmp_path, {"tasks/main.yml": yaml.safe_dump(tasks)})
    assert problems == []
    assert found == ["/srv/eq", "/srv/long", "/srv/mount", "/srv/short", "named"]


def test_unit_paths_and_state_directories(tmp_path) -> None:
    unit = (
        "[Service]\nReadWritePaths=-{{ a }}/one {{ a }}/two{% if b %} {{ b }}{% endif %}\n"
        "StateDirectory=demo-state\nReadWritePaths={{ item.path }}\n"
    )
    found, problems = _scan(
        tmp_path,
        {
            "defaults/main.yml": "a: /srv/demo\nb: /etc/demo\n",
            "templates/demo.service.j2": unit,
            "tasks/main.yml": "- template: {src: demo.service.j2, dest: /x}\n"
            "  loop: [{path: /srv/looped}]\n",
        },
    )
    assert problems == []
    assert found == ["/etc/demo", "/srv/demo/one", "/srv/demo/two", "/srv/looped",
                     "/var/lib/demo-state"]  # fmt: skip


def test_compose_template_volumes(tmp_path) -> None:
    text = "services:\n  web:\n    volumes:\n      - named:/n\n      - /srv/t:/t:ro\n    x: 1\n"
    found, problems = _scan(tmp_path, {"templates/compose.yml.j2": text})
    assert (found, problems) == (["named"], [])


def test_created_data_directories_and_their_exemptions(tmp_path) -> None:
    paths = [
        DATA,
        f"{DATA}/store",
        f"{DATA}/export/x",
        f"{DATA}/conf",
        "/etc/demo",
        "/var/log/demo",
        "/var/lib/homelabnext/last-run",
        f"{DATA}/stage/{{{{ now }}}}",
        f"{DATA}/export/{{{{ now }}}}.incoming",
        f"{DATA}/parent",
        f"{DATA}/parent/child",
    ]
    tasks = [
        {"file": {"path": "{{ item }}", "state": "directory"}, "loop": paths},
        {"set_fact": {"spec": {"volumes": [f"{DATA}/conf:/c:ro"]}}},
    ]
    found, problems = _scan(tmp_path, {"tasks/main.yml": yaml.safe_dump(tasks)})
    assert problems == []
    assert found == [f"{DATA}/parent/child", f"{DATA}/stage", f"{DATA}/store"]


@pytest.mark.parametrize(
    "expression",
    [
        "{{ nobody_sets_this }}/x:/x",
        "{{ a | b64decode }}:/x",
        "{% if a %}/srv/a{% endif %}:/x",
        "{{ a.missing }}:/x",
        "{{ a + }}:/x",
        "{{ a | dict2items | product(a) }}:/x",
        "{{ loop_one }}:/x",
    ],
)
def test_an_unresolvable_mount_is_a_problem_naming_the_file(tmp_path, expression) -> None:
    files = {
        "tasks/app.yml": _spec(expression),
        "defaults/main.yml": "a: 5\nloop_one: '{{ loop_one }}'\n",
    }
    found, problems = _scan(tmp_path, files)
    assert found == [] and len(problems) == 1, problems
    assert problems[0].startswith("roles/demo/tasks/app.yml: ")
    assert mounts.UNRESOLVED in problems[0]


def test_an_unknown_child_of_a_data_root_is_a_problem(tmp_path) -> None:
    task = {"file": {"path": f"{DATA}/{{{{ who }}}}", "state": "directory"}}
    found, problems = _scan(tmp_path, {"tasks/main.yml": yaml.safe_dump([task])})
    assert found == [] and len(problems) == 1, problems


def test_the_forms_the_evaluator_reduces(tmp_path) -> None:
    facts = """
    a: /srv/a
    subs: [x, y]
    dirs: {d: 1}
    pairs: "{{ [a] | product(subs) | list }}"
    mounts:
      - "{{ a ~ '/one' }}:/1"
      - "{{ (a + '/two') if flag else (a | default('/srv/b')) ~ '/three' }}:/2"
      - "{{ unset | default('/srv/default') }}:/3"
      - "{{ {'k': a} | combine(dirs) | dict2items | map(attribute='key') | map('regex_replace', '$', ':/m') | list }}"
      - "{{ subs | map('regex_replace', '^', a ~ '/p/') | map('regex_replace', '$', ':/t') | list }}"
    textfile: "{{ demo_textfile_dir }}/demo.prom:/m"
    demo_textfile_dir: ""
    instance: "/srv/{{ demo_logical_id }}:/i"
    """
    task = '- set_fact: {spec: {volumes: "{{ mounts + [textfile, instance] }}"}}\n'
    found, problems = _scan(
        tmp_path, {"defaults/main.yml": facts.replace("\n    ", "\n"), "tasks/main.yml": task}
    )
    assert found == ["/srv/a/one", "/srv/a/p/x", "/srv/a/p/y", "/srv/a/three", "/srv/a/two",
                     "/srv/default", "/srv/demo", "d", "k"], problems  # fmt: skip
    assert problems == []


def test_a_file_that_cannot_be_read_is_a_problem(tmp_path) -> None:
    bomb = "a: &a [x, x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"{n}: &{n} [{', '.join(['*' + p] * 10)}]\n"
        for p, n in zip("abcdefg", "bcdefgh", strict=True)
    )
    _, problems = _scan(tmp_path, {"tasks/main.yml": bomb, "vars/main.yml": "a: [\n"})
    assert len(problems) == 2 and all("not readable YAML" in p for p in problems), problems


def _judged(doc, *paths, excused=()) -> tuple[list[str], int]:
    found = [mounts.Found(p, "roles/demo/tasks/main.yml") for p in paths]
    return mounts.judge({"id": "demo", **doc}, found, [], {(None, p) for p in excused})


def test_a_dataset_or_a_not_state_entry_names_a_mount() -> None:
    doc = {
        "data": [
            {"id": "db", "kind": "database", "paths": ["pgdata", "named"]},
            {"id": "up", "kind": "files", "prefix": "uploads/"},
            {"id": "slot", "kind": "lake-table"},
        ],
        "not_state": [{"id": "c", "path": "/var/opt/c", "reason": "r"}],
    }
    covered = [f"{DATA}/db", f"{DATA}/pgdata/x", "named", f"{DATA}/uploads", "/var/opt/c/d"]
    assert _judged(doc, *covered) == ([], 0)
    got, _ = _judged(doc, *covered, f"{DATA}/slot", f"{DATA}/pgdata2")
    assert len(got) == 2 and all(mounts.UNNAMED in p for p in got), got


def test_an_entry_that_names_no_mount_is_refused() -> None:
    doc = {"not_state": [{"id": "gone", "path": "cache", "reason": "r"}]}
    got, _ = _judged(doc)
    assert len(got) == 1 and "not_state.gone" in got[0], got
    got, used = _judged({}, "/srv/x", excused={"/srv/x", "/srv/y"})
    assert used == 1 and len(got) == 1 and "'/srv/y' excuses nothing" in got[0], got


def _tree(tmp_path: Path, extra: dict[str, str], under: str = "modules") -> Path:
    """A tree holding a copy of one module with no mount entry in the list, with files added to
    its role, and an empty list of its own."""
    mod = tmp_path / under / "gateway"
    shutil.copytree(ROOT / "modules" / "gateway", mod)
    for rel, text in extra.items():
        (mod / "roles" / "gateway" / rel).parent.mkdir(exist_ok=True)
        (mod / "roles" / "gateway" / rel).write_text(text)
    (tmp_path / "tools").mkdir(exist_ok=True)
    (tmp_path / ld.MODULE_STATE_ALLOW).write_text("allow: []\n")
    return tmp_path / under


def _checked(public: Path, overlay: Path | None = None) -> tuple[list[str], list[str]]:
    tree, _ = ld.discover(public=public, overlay=overlay)
    slots = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
    report = ld.check(tree, slots=slots, roles={}, in_tree_roots=(public,))
    marks = (mounts.UNNAMED, mounts.UNRESOLVED, "not_state.", "entry for mount")
    return [str(p) for p in report.problems if any(m in str(p) for m in marks)], report.notes


PLANTS = {
    "named volume": ("tasks/planted.yml", _spec("planted-volume:/p"), "planted-volume"),
    "bind": ("tasks/planted.yml", _spec("/srv/planted:/p"), "/srv/planted"),
    "unit": (
        "templates/planted.service.j2",
        "[Service]\nReadWritePaths=/srv/planted-unit\n",
        "/srv/planted-unit",
    ),
    "unresolved": ("tasks/planted.yml", _spec("{{ planted }}:/p"), "{{ planted }}"),
}


@pytest.mark.parametrize("installed", [False, True])
@pytest.mark.parametrize("overlay", [False, True])
@pytest.mark.parametrize("plant", PLANTS)
def test_a_planted_mount_is_refused(tmp_path, monkeypatch, plant, overlay, installed) -> None:
    rel, text, shown = PLANTS[plant]
    if installed:
        monkeypatch.setattr(ld.paths, "checkout_root", lambda: None)
    if overlay:
        _tree(tmp_path, {rel: text}, "overlay/lab/modules")
        got, _ = _checked(tmp_path / "no-public", tmp_path / "overlay")
    else:
        got, _ = _checked(_tree(tmp_path, {rel: text}))
    assert len(got) == 1 and f"roles/gateway/{rel}: " in got[0] and shown in got[0], got


def test_a_declared_mount_passes_and_is_counted(tmp_path) -> None:
    def mounts(notes: list[str]) -> int:
        (n,) = [n for n in notes if "persistent mount(s) read in 1 role(s)" in n]
        return int(n.split()[0])

    before = mounts(_checked(_tree(tmp_path / "before", {}))[1])
    public = _tree(tmp_path / "planted", {"tasks/planted.yml": _spec("planted-volume:/p")})
    manifest = public / "gateway" / "module.yml"
    doc = yaml.safe_load(manifest.read_text())
    doc.setdefault("not_state", []).append(
        {"id": "planted", "path": "planted-volume", "reason": "a cache"}
    )
    manifest.write_text(yaml.safe_dump(doc))
    got, notes = _checked(public)
    assert got == []
    assert mounts(notes) == before + 1, notes


def test_the_list_excuses_a_public_module_and_never_an_overlay_one(tmp_path) -> None:
    rel, text, _ = PLANTS["bind"]
    entry = "allow: [{module: gateway, mount: /srv/planted, reason: r}]\n"
    public = _tree(tmp_path / "a", {rel: text})
    (tmp_path / "a" / ld.MODULE_STATE_ALLOW).write_text(entry)
    assert _checked(public)[0] == []
    _tree(tmp_path / "over", {rel: text}, "lab/modules")
    (tmp_path / "over" / ld.MODULE_STATE_ALLOW).write_text(entry)
    got, _ = _checked(tmp_path / "no-public", tmp_path / "over")
    assert len(got) == 1 and "/srv/planted" in got[0], got


@pytest.mark.parametrize("expression", ["{{ nope }}:/x:ro", "{{ nope }}/y:/x:ro,z"])
def test_an_unresolvable_read_only_mount_is_reported_by_its_expression(
    tmp_path, expression
) -> None:
    found, problems = _scan(tmp_path, {"tasks/app.yml": _spec(expression)})
    assert found == [], found
    assert problems == [f"roles/demo/tasks/app.yml: `{expression}` {mounts.UNRESOLVED}"]


def test_one_unresolvable_name_in_a_list_does_not_hide_the_others(tmp_path) -> None:
    facts = 'one: "/srv/one:/1"\ntwo: "{{ nope }}:/2:ro"\n'
    task = '- set_fact: {spec: {volumes: "{{ [one, two] }}"}}\n'
    found, problems = _scan(tmp_path, {"defaults/main.yml": facts, "tasks/main.yml": task})
    assert found == ["/srv/one"]
    assert len(problems) == 1 and "`{{ nope }}:/2:ro`" in problems[0], problems


RUNS = {
    "cmd": {"command": {"cmd": "docker run --rm -v /srv/hit:/h image"}},
    "command string": {"command": "docker run --volume=/srv/hit:/h image"},
    "shell string": {"shell": "podman create \\\n  --mount type=bind,src=/srv/hit,dst=/h image\n"},
    "shell cli": {"ansible.builtin.shell": {"cmd": "{{ x_docker_cli }} run -v '/srv/hit:/h' i"}},
    "container mounts": {
        "community.docker.docker_container": {
            "name": "c",
            "mounts": [{"type": "bind", "source": "/srv/hit", "target": "/h"}],
        }
    },
}


@pytest.mark.parametrize("run", RUNS)
def test_a_container_run_in_a_task_is_read(tmp_path, run) -> None:
    found, problems = _scan(tmp_path, {"tasks/main.yml": yaml.safe_dump([RUNS[run]])})
    assert (found, problems) == (["/srv/hit"], [])


@pytest.mark.parametrize(
    ("start", "problems"),
    [
        ("'docker', 'compose', '-f', dir ~ '/c.yml', 'exec', '-T'", 0),
        ("'docker', 'exec'", 0),
        ("'docker', 'compose', 'up', '-d'", 0),
        ("'docker', 'compose', '-f', dir ~ '/c.yml', 'run'", 1),
        ("'docker', 'run', '--name', 'exec'", 1),
    ],
)
def test_an_unresolvable_argument_list_that_starts_with_exec_mounts_nothing(
    tmp_path, start, problems
) -> None:
    task = {"command": {"argv": "{{ [" + start + "] + nope }}"}}
    found = _scan(tmp_path, {"tasks/main.yml": yaml.safe_dump([task])})
    assert (found[0], len(found[1])) == ([], problems)


def test_a_container_run_in_a_unit_is_read(tmp_path) -> None:
    unit = (
        "[Service]\nExecStartPre=-/usr/bin/docker rm -f x\n"
        "ExecStart=/usr/bin/docker run --rm \\\n  -v {{ d }}/hit:/h \\\n  image\n"
    )
    files = {"templates/x.service.j2": unit, "defaults/main.yml": "d: /srv\n"}
    assert _scan(tmp_path, files) == (["/srv/hit"], [])


@pytest.mark.parametrize(
    "task",
    [
        {"command": {"argv": "{{ nope }}"}},
        {"command": "{{ nope }}"},
        {"community.docker.docker_container": {"mounts": "{{ nope }}"}},
        {"command": "docker run -v $PWD/x:/h image"},
    ],
)
def test_a_run_that_cannot_be_read_is_a_problem(tmp_path, task) -> None:
    found, problems = _scan(tmp_path, {"tasks/main.yml": yaml.safe_dump([task])})
    assert found == [] and len(problems) == 1 and mounts.UNRESOLVED in problems[0], problems


def test_a_comment_or_a_filter_line_in_a_compose_template(tmp_path) -> None:
    text = "services:\n  web:\n    volumes:\n# c\n      - /srv/after:/a\n"
    assert _scan(tmp_path, {"templates/compose.yml.j2": text}) == (["/srv/after"], [])
    text += "{{ extra | to_yaml }}\n      - /srv/later:/l\n"
    found, problems, _ = mounts.scan("demo", tmp_path / "demo")
    assert problems == []
    (tmp_path / "demo" / "roles" / "demo" / "templates" / "compose.yml.j2").write_text(text)
    found, problems, _ = mounts.scan("demo", tmp_path / "demo")
    assert sorted(f.path for f in found) == ["/srv/after", "/srv/later"]
    assert len(problems) == 1 and "to_yaml" in problems[0], problems


FOLDERS = {
    "free form": {"file": f"path={DATA}/hit state=directory mode=0700"},
    "templated state": {"file": {"path": f"{DATA}/hit", "state": "{{ 'directory' }}"}},
    "unknown state": {"file": {"path": f"{DATA}/hit", "state": "{{ nope }}"}},
    "git": {"git": {"repo": "https://example.com/r", "dest": f"{DATA}/hit"}},
    "unarchive": {"unarchive": {"src": "a.tar", "dest": f"{DATA}/hit"}},
    "copy of a folder": {"copy": {"src": "seed/", "dest": f"{DATA}/hit"}},
    "copy of a file": {"copy": {"content": "x", "dest": f"{DATA}/hit/a.json"}},
}


@pytest.mark.parametrize("folder", FOLDERS)
def test_a_folder_a_task_makes_is_found(tmp_path, folder) -> None:
    found, problems = _scan(tmp_path, {"tasks/main.yml": yaml.safe_dump([FOLDERS[folder]])})
    assert (found, problems) == ([f"{DATA}/hit"], [])


@pytest.mark.parametrize("source", ["/", "/var/lib", "/var/lib/hnx-modules", DATA])
def test_a_wide_read_only_mount_silences_no_folder(tmp_path, source) -> None:
    tasks = [
        {"file": {"path": f"{DATA}/store", "state": "directory"}},
        {"set_fact": {"spec": {"volumes": [f"{source}:/host:ro"]}}},
    ]
    found, _ = _scan(tmp_path, {"tasks/main.yml": yaml.safe_dump(tasks)})
    assert found == [f"{DATA}/store"]


@pytest.mark.parametrize(
    "files",
    [
        {"templates/x.service.j2": "ReadWritePaths={{ " + "(" * 5000 + "1" + ")" * 5000 + " }}\n"},
        {"tasks/main.yml": "- x: " + "[" * 5000 + "]" * 5000 + "\n"},
        {"tasks/main.yml": '- set_fact: {v: {volumes: "{{ ' + "(" * 5000 + ")" * 5000 + ' }}"}}\n'},
    ],
)
def test_deep_nesting_is_a_problem_naming_the_file(tmp_path, files) -> None:
    _, problems = _scan(tmp_path, files)
    assert len(problems) == 1 and problems[0].startswith(f"roles/demo/{next(iter(files))}: ")


@pytest.mark.parametrize("kind", ["not utf-8", "oversize", "symlink"])
@pytest.mark.parametrize("rel", ["tasks/main.yml", "templates/x.service.j2"])
def test_a_role_file_that_cannot_be_read(tmp_path, kind, rel) -> None:
    mod = _module(tmp_path, {rel: ""})
    path = mod / "roles" / "demo" / rel
    if kind == "not utf-8":
        path.write_bytes(b"\xf3\n")
    elif kind == "oversize":
        path.write_text("# x\n" * 300_000)
    else:
        (tmp_path / "outside").write_text("x: 1\n")
        path.unlink()
        path.symlink_to(tmp_path / "outside")
    _, problems, _ = mounts.scan("demo", mod)
    assert len(problems) == 1 and problems[0].startswith(f"roles/demo/{rel}: "), problems


def test_an_expression_is_excused_in_its_own_file_only() -> None:
    problem = "roles/demo/tasks/{}.yml: `{{{{ a }}}}:/a` " + mounts.UNRESOLVED
    entry = ("roles/demo/tasks/one.yml", "{{ a }}:/a")
    doc = {"id": "demo"}
    got, used = mounts.judge(doc, [], [problem.format("one"), problem.format("two")], {entry})
    assert used == 1 and got == [problem.format("two")], got
    got, _ = mounts.judge(doc, [], [problem.format("one")], {(None, "{{ a }}:/a")})
    assert len(got) == 2, got


def test_an_expression_entry_names_its_file(tmp_path) -> None:
    (tmp_path / "tools").mkdir()
    listed = tmp_path / ld.MODULE_STATE_ALLOW
    listed.write_text("allow: [{module: m, mount: '{{ a }}', file: roles/m/t.yml, reason: r}]\n")
    assert ld._module_state_allowed(tmp_path)["m"][3] == {("roles/m/t.yml", "{{ a }}")}
    listed.write_text("allow: [{module: m, dataset: d, file: f, reason: r}]\n")
    with pytest.raises(ld.LoaderError):
        ld._module_state_allowed(tmp_path)


def test_the_cli_rates_a_not_state_change_human_approve(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    examples = ROOT / "examples" / "modules"
    shutil.copytree(examples / "external-collector", root / "modules" / "external-collector")
    (root / "examples" / "modules").mkdir(parents=True)
    shutil.copy(examples / "slots.yml", root / review_tier.SLOTS)
    (root / "schemas" / "platform").mkdir(parents=True)
    shutil.copy(ROOT / review_tier.SCHEMA, root / review_tier.SCHEMA)
    (root / ".github").mkdir()
    (root / ".github" / "CODEOWNERS").write_text("/modules/ @owner\n")
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}  # fmt: skip
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "c"]):
        subprocess.run(["git", "-C", str(root), *args], check=True, env=env)
    manifest = root / "modules" / "external-collector" / "module.yml"
    doc = yaml.safe_load(manifest.read_text())
    doc["not_state"] = [{"id": "c", "path": "cache", "reason": "r"}]
    manifest.write_text(yaml.safe_dump(doc, sort_keys=False))
    assert mcli.main(["review-tier", "--root", str(root), "--base", "HEAD", "--json"]) == 0
    (module,) = json.loads(capsys.readouterr().out)["manifests"]
    tiers = {c["field"]: c["tier"] for c in module["changes"]}
    assert tiers == {"not_state": review_tier.HUMAN}


@pytest.mark.parametrize(
    ("argv", "defaults", "reported"),
    [
        ("{{ [tool_cli] + item }}", "tool_cli: systemctl\n", False),
        ("{{ x_cli + ['status', y] }}", "x_cli: [docker, run]\n", True),
        ("{{ ['run', y] }}", "", True),
        ("{{ prefix + ['gen', y] }}", "prefix: [hnx]\n", False),
    ],
)
def test_a_built_argv_is_reported_when_it_could_run_a_container(
    tmp_path, argv, defaults, reported
) -> None:
    files = {
        "defaults/main.yml": defaults,
        "tasks/main.yml": yaml.safe_dump([{"command": {"argv": argv}}]),
    }
    _, problems = _scan(tmp_path, files)
    assert bool(problems) is reported, problems


def test_a_loop_item_is_bound_in_a_command(tmp_path) -> None:
    task = {"command": {"argv": "{{ item }}"}, "loop": [["docker", "run", "-v", "/srv/l:/l"]]}
    assert _scan(tmp_path, {"tasks/main.yml": yaml.safe_dump([task])}) == (["/srv/l"], [])


def test_the_state_a_restore_moved_aside_is_listed_as_debt() -> None:
    for manifest in (ROOT / "modules").glob("*/module.yml"):
        entries = yaml.safe_load(manifest.read_text()).get("not_state", [])
        assert "before-restore" not in {e["path"] for e in entries}, manifest
    listed = [m for debt in ld._module_state_allowed(ROOT).values() for _, m in debt[3]]
    assert any(m.endswith("/before-restore/conf") for m in listed)
