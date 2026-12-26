# SPDX-License-Identifier: Apache-2.0
"""ADR-0040 step 6: no module reads or writes another module's storage
(homelabnext.modules.storage).  Every violation here is planted, and refused by name."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import egress as eg
from homelabnext.modules import loader as ld
from homelabnext.modules import storage

ROOT = Path(__file__).resolve().parents[2]
ROOTS = "/var/lib/hnx-modules"
THEIRS = f"{ROOTS}/other"


def _tree(tmp_path: Path, files: dict[str, str], *, declares=(), theirs=()) -> tuple[dict, dict]:
    """Two modules: ``demo`` holds ``files``, ``other`` is the one it may not touch."""
    mods, dirs = {}, {}
    for name, paths in (("demo", declares), ("other", theirs)):
        mods[name] = {
            "id": name,
            "not_state": [{"id": f"n{i}", "path": p} for i, p in enumerate(paths)],
        }
        dirs[name] = tmp_path / name
        dirs[name].mkdir(parents=True)
    own = {"other": {"roles/other/tasks/main.yml": "- {compose_app_name: other}\n"}, "demo": files}
    for name, written in own.items():
        for rel, text in written.items():
            path = dirs[name] / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    return mods, dirs


def _found(tmp_path: Path, files: dict[str, str], **kwargs) -> list[str]:
    mods, dirs = _tree(tmp_path, files, **kwargs)
    return [c.what for c in storage.scan(mods, dirs).get("demo", [])]


def _mount(entry: str) -> dict[str, str]:
    spec = {"services": {"web": {"volumes": [entry]}}}
    return {"roles/demo/tasks/app.yml": yaml.safe_dump([{"set_fact": {"demo_app": spec}}])}


def _task(task: str, defaults: str = "") -> dict[str, str]:
    return {"roles/demo/tasks/main.yml": task, "roles/demo/defaults/main.yml": defaults or "{}\n"}


def _command(line: str, defaults: str = "") -> dict[str, str]:
    return _task(yaml.safe_dump([{"ansible.builtin.command": line}], width=10_000), defaults)


@pytest.mark.parametrize(
    ("entry", "what"),
    [
        (f"{THEIRS}/db:/db", f"{THEIRS}/db"),
        # a backup role that mounts another module's root, read-only too
        (f"{THEIRS}:/source:ro", THEIRS),
        (f"{ROOTS}:/all:ro", ROOTS),
        ("/var/lib:/host:ro", "/var/lib"),
        (f"{THEIRS}/export:/x", f"{THEIRS}/export"),
        ("/opt/compose/other/data:/d:ro", "/opt/compose/other/data"),
    ],
)
def test_a_mount_of_another_modules_storage_is_refused(tmp_path, entry, what) -> None:
    assert what in _found(tmp_path, _mount(entry))


def test_the_exit_copy_may_be_read_and_the_own_root_written(tmp_path) -> None:
    assert _found(tmp_path, _mount(f"{THEIRS}/export:/x:ro")) == []
    assert _found(tmp_path / "b", _mount(f"{ROOTS}/demo/db:/db")) == []


@pytest.mark.parametrize(
    "files",
    [
        {"roles/demo/templates/u.service.j2": f"[Service]\nReadOnlyPaths={THEIRS}/db\n"},
        {"roles/demo/templates/u.service.j2": f"[Service]\nExecStart=/bin/cat {THEIRS}/db\n"},
        {"roles/demo/files/copy.py": f'SOURCE = "{THEIRS}/db"\n'},
        {"registry/jobs.yml": f"jobs: {{j: {{argv: [cat, {THEIRS}/db]}}}}\n"},
        {"playbooks/p.yml": f"- hosts: all\n  tasks:\n    - command: cat {THEIRS}/db\n"},
        _command(
            "cat {{ demo_base }}/{{ demo_peer }}/db",
            f"demo_base: {ROOTS}\ndemo_peer: other\n",
        ),
        _command("cat {{ demo_x | default('" + THEIRS + "/db') }}"),
        _command("cat {{ '" + ROOTS + "/' ~ someone }}/db"),
    ],
)
def test_a_path_named_anywhere_is_refused(tmp_path, files) -> None:
    assert any(w.startswith(ROOTS) for w in _found(tmp_path, files))


def test_a_folder_both_declare_is_shared_and_a_data_root_never_is(tmp_path) -> None:
    use = _mount("/srv/shelf/a:/a")
    assert _found(tmp_path, use, theirs=["/srv/shelf"]) == ["/srv/shelf/a"]
    assert _found(tmp_path / "b", use, theirs=["/srv/shelf"], declares=["/srv/shelf"]) == []
    claimed = _found(tmp_path / "c", _mount(f"{THEIRS}/db:/db"), declares=[f"{THEIRS}/db"])
    assert f"{THEIRS}/db" in claimed


@pytest.mark.parametrize(
    "files",
    [
        _command("docker exec other-db-1 cat /x"),
        _command("docker -H unix:///var/run/docker.sock container exec other-db-1 sh"),
        _command("{{ demo_runtime }} exec other-db-1 sh", "demo_runtime: /usr/bin/docker\n"),
        _command("docker compose -f /opt/compose/other/docker-compose.yml exec -T db sh"),
        _command("docker compose -p other run --rm db sh"),
        _command(
            "docker compose -f {{ demo_peer }}/docker-compose.yml exec db sh",
            "demo_peer: /opt/compose/other\n",
        ),
        _command("docker exec {{ someone_else }} sh"),
        _command("docker exec -u root {{ demo_target }} sh", "demo_target: other-db-1\n"),
        _command("sh -c 'docker exec other-db-1 sh'"),
        _task("- command: {argv: [docker, exec, -i, other-db-1, sh]}\n"),
        _task("- command: {cmd: docker compose exec db sh, chdir: /opt/compose/other}\n"),
        _task("- community.docker.docker_container_exec: {container: other-db-1, command: sh}\n"),
        _task("- community.docker.docker_compose_v2_exec: {project_src: /opt/compose/other}\n"),
        {"roles/demo/files/run.sh": "docker exec other-db-1 sh\n"},
        {"roles/demo/templates/run.sh.j2": "docker compose -p other exec db sh\n"},
        {"roles/demo/files/run.py": 'run(["docker", "exec", "other-db-1", "sh"])\n'},
    ],
)
def test_a_command_in_another_modules_container_is_refused(tmp_path, files) -> None:
    assert any(w.startswith(("exec ", "/opt/compose/other")) for w in _found(tmp_path, files))


@pytest.mark.parametrize(
    "files",
    [
        _command(
            'docker compose -f "{{ demo_dir }}/docker-compose.yml" exec -T db psql -U demo',
            "demo_dir: /opt/compose/demo\n",
        )
        | {"roles/demo/tasks/app.yml": "- {compose_app_name: demo}\n"},
        _command("docker exec demo-db-1 psql -h db -U demo"),
        _command("docker exec {{ demo_container_id }} php -v"),
        _command("psql -h localhost -U demo"),
        {"roles/demo/files/run.py": 'argv = ["docker", "compose", "-f", compose, "exec"]\n'},
        {"roles/demo/files/note.py": '"""Run as ``docker exec NAME x``."""\n'},
    ],
)
def test_the_modules_own_database_and_containers_are_not_flagged(tmp_path, files) -> None:
    assert _found(tmp_path, files) == []


@pytest.mark.parametrize(
    "files",
    [
        _command("psql -h records.example.com -U demo"),
        _command("pg_dump --host={{ hostvars['records'].ansible_host }} demo"),
        _command("docker run --rm postgres psql -h records.example.com"),
        _command("docker exec demo-db-1 mysql -h records.example.com -e 'select 1'"),
        _command("redis-cli -h {{ demo_peer }} ping", "demo_peer: cache.example.com\n"),
        {"roles/demo/templates/env.j2": "URL=postgresql://u:p@records.example.com:5432/x\n"},
        {"roles/demo/files/run.sh": "PGHOST=records.example.com psql\n"},
        _command("mysql -hrecords.example.com -e 'select 1'"),
        _command("psql -d 'host=records.example.com dbname=x'"),
        _task("- community.postgresql.postgresql_query: {login_host: records.example.com}\n"),
    ],
)
def test_a_client_against_another_database_is_refused(tmp_path, files) -> None:
    assert any(w.startswith("client ") for w in _found(tmp_path, files))


def test_an_exception_is_named_and_one_that_excuses_nothing_is_refused(tmp_path) -> None:
    mods, dirs = _tree(tmp_path, _command("docker exec other-db-1 sh"))
    found = storage.scan(mods, dirs)["demo"]
    said, used = storage.judge("demo", found, set(), set())
    assert used == 0 and "roles/demo/tasks/main.yml: exec other-db-1" in said[0]
    assert "grants.storage.demo" in said[0]
    assert storage.judge("demo", found, set(), {"exec other-db-1"}) == ([], 1)
    assert storage.judge("demo", found, {"exec other-db-1"}, set()) == ([], 1)
    said, _ = storage.judge("demo", [], {"/a"}, {"/b"})
    assert len(said) == 2 and all("excuses nothing" in s for s in said)


def test_the_shipped_modules_cross_only_where_the_counted_list_says() -> None:
    dirs = {p.parent.name: p.parent for p in (ROOT / "modules").glob("*/module.yml")}
    mods = {n: yaml.safe_load((d / "module.yml").read_text()) for n, d in dirs.items()}
    found = {n: sorted({c.what for c in cs}) for n, cs in storage.scan(mods, dirs).items()}
    listed = yaml.safe_load((ROOT / ld.MODULE_STATE_ALLOW).read_text())["allow"]
    assert found == {e["module"]: [e["crossing"]] for e in listed if "crossing" in e}


def test_the_role_lint_refuses_a_command_in_another_modules_container(tmp_path) -> None:
    from tools import role_lint

    mods, dirs = _tree(tmp_path / "modules", _command("docker exec other-db-1 sh"))
    for name, doc in mods.items():
        (dirs[name] / "module.yml").write_text(yaml.safe_dump(doc))
    found = [f for f in role_lint.lint_role(dirs["demo"] / "roles" / "demo") if f.rule == "RL017"]
    assert len(found) == 1 and "exec other-db-1" in found[0].message


# --- egress ------------------------------------------------------------------------------------

_DB = {"capability": "records", "host": "server", "protocol": "postgres", "port": 5432}


#: a documentation address, from an example site
_HOST = next(
    iter(
        yaml.safe_load((ROOT / "examples/modules/sites/small-lab.yml").read_text())[
            "hosts"
        ].values()
    )
)


def _site(rows: dict, data: list) -> eg._Site:
    site = {
        "hosts": {"a": _HOST},
        "slots": {"records": [{"provider": "store", "instance": "main", "hosts": {"server": "a"}}]},
    }
    mods = {"store": {"id": "store", "kind": "provider", "data": data,
                      "requires": {"hosts": [{"role": "server"}]}}}  # fmt: skip
    return eg._Site(site, mods, lambda _: copy.deepcopy(rows))


def test_a_database_port_opens_only_along_a_declared_edge(monkeypatch) -> None:
    monkeypatch.setattr(eg, "selected", lambda site, mods: mods)
    monkeypatch.setattr(eg, "_placed", lambda site, sel: [("store", "main", "server", None, "a")])
    api = {"capability": "records", "host": "server", "protocol": "https", "port": 8443}
    with_both = _site({"db": _DB, "api": api}, [])
    assert [a.port for a in with_both.slot("x", "records")] == [5432, 8443]
    assert [a.port for a in with_both.service("x", "records")] == [8443]
    for name in ("records", "main"):
        with pytest.raises(eg.EgressError, match="database's port"):
            _site({"db": _DB}, []).service("x", name)
    with pytest.raises(eg.EgressError, match="has a database port"):
        _site({}, [{"id": "d", "kind": "database"}]).slot("x", "records")


# --- what a second reader's probes found ------------------------------------------------------

_FAR = "records.example.com"


@pytest.mark.parametrize(
    "files",
    [
        _task(f"- ansible.builtin.command: psql\n  environment: {{PGHOST: {_FAR}}}\n"),
        _task(f"- ansible.builtin.command: psql\n  environment: {{PGHOSTADDR: {_FAR}}}\n"),
        _task(f"- ansible.builtin.command: mysql\n  environment: {{MYSQL_HOST: {_FAR}}}\n"),
        _command(f"psql --host='{_FAR}'"),
        _command(f"psql -h{_FAR}"),
        _command(f"psql 'host = {_FAR}'"),
        _task(f'- copy: {{dest: /x, content: "#!/bin/sh\\npsql -h {_FAR}\\n"}}\n'),
        _task(f"- cron: {{name: x, job: psql -h {_FAR}}}\n"),
    ],
)
def test_every_spelling_of_a_host_is_read(tmp_path, files) -> None:
    assert f"client {_FAR}" in _found(tmp_path, files)


@pytest.mark.parametrize(
    "line",
    [
        "docker compose -f /opt/compose/demo/c.yml -p other exec db sh",
        "docker compose -f /opt/compose/demo/c.yml -pother exec db sh",
        "docker compose --project-directory /opt/compose/demo --project-name=other exec db sh",
        "docker compose -p=other exec db sh",
        "docker compose --file=/opt/compose/other/c.yml exec db sh",
        "docker --log-level debug exec other-db-1 sh",
        "docker -l debug --tlscacert /x exec other-db-1 sh",
    ],
)
def test_every_spelling_of_a_project_is_read(tmp_path, line) -> None:
    for files in (_command(line), {"roles/demo/files/run.sh": line + "\n"}):
        found = _found(tmp_path / str(len(list(tmp_path.glob("*")))), files)
        assert any(w.startswith(("exec other", "/opt/compose/other")) for w in found), found


@pytest.mark.parametrize(
    "line",
    [
        "docker compose --project-name=demo exec db sh",
        "docker compose -pdemo exec db sh",
        "docker compose -f/opt/compose/demo/c.yml exec db sh",
        "docker cp /tmp/x demo-db-1:/x",
        "docker exec -iu root demo-db-1 sh",
    ],
)
def test_the_own_project_is_known_in_every_spelling(tmp_path, line) -> None:
    assert _found(tmp_path, _command(line)) == []


def test_a_copy_out_of_another_modules_container_is_refused(tmp_path) -> None:
    assert _found(tmp_path, _command("docker cp other-db-1:/x /tmp/x")) == ["exec other-db-1"]


def test_a_script_written_by_a_task_is_read(tmp_path) -> None:
    files = _task('- copy: {dest: /x, content: "true\\ndocker exec other-db-1 sh\\n"}\n')
    assert "exec other-db-1" in _found(tmp_path, files)
    files = _task("- cron: {name: x, job: docker exec other-db-1 sh}\n")
    assert "exec other-db-1" in _found(tmp_path / "b", files)


def test_the_longest_name_of_all_modules_owns_a_container(tmp_path) -> None:
    mods, dirs = _tree(tmp_path, _command("docker exec demo-x-db-1 sh"))
    mods["demo-x"], dirs["demo-x"] = {"id": "demo-x"}, tmp_path / "demo-x"
    dirs["demo-x"].mkdir()
    assert [c.what for c in storage.scan(mods, dirs)["demo"]] == ["exec demo-x-db-1"]


@pytest.mark.parametrize(
    "files",
    [
        _task(
            "- community.docker.docker_container: {name: scratch}\n"
            "- command: docker exec scratch sh\n"
        ),
        _task("- command: docker run -d --name scratch img\n- command: docker exec scratch sh\n"),
        {
            "roles/demo/templates/c.yml.j2": "services:\n  w:\n    container_name: scratch\n",
            "roles/demo/files/run.sh": "docker exec scratch sh\n",
            **_command("docker exec scratch sh"),
        },
    ],
)
def test_a_container_the_module_names_is_its_own(tmp_path, files) -> None:
    assert _found(tmp_path, files) == []


def test_a_claim_does_not_take_another_modules_name(tmp_path) -> None:
    files = _task("- community.docker.docker_container: {name: other-db-1}\n"
                  "- command: docker exec other-db-1 sh\n")  # fmt: skip
    assert "exec other-db-1" in _found(tmp_path, files)


def test_a_path_behind_a_short_flag_is_read(tmp_path) -> None:
    assert THEIRS in _found(tmp_path, _command(f"tar -C{THEIRS} -c ."))


def test_the_bare_data_root_counts_as_a_mount_or_an_argument_only(tmp_path) -> None:
    joined = _task(
        f"- assert: {{that: true, fail_msg: must lie under {ROOTS}}}\n",
        f'demo_base: {ROOTS}\ndemo_dir: "{{{{ demo_base }}}}/demo"\n',
    )
    assert _found(tmp_path, joined) == []
    assert ROOTS in _found(tmp_path / "b", _command(f"tar -c {ROOTS}"))
    assert ROOTS in _found(tmp_path / "c", _command("ls {{ demo_base }}", f"demo_base: {ROOTS}\n"))


def test_prose_is_not_a_crossing(tmp_path) -> None:
    files = {
        "module.yml": f"description: never reads {THEIRS}/db\nnotes: [{{why: {THEIRS}}}]\n",
        "roles/demo/tasks/main.yml": f"- name: Leave {THEIRS} alone\n  debug: {{msg: {THEIRS}}}\n",
        "roles/demo/files/q.sql": f"-- not {THEIRS}\n",
        "roles/demo/files/a.c": f" * see {THEIRS}\n",
    }
    assert _found(tmp_path, files) == []


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("files/big.sh", b"x" * 1_100_000),
        ("files/latin.sh", b"caf\xe9\n"),
        ("templates/long.j2", b"{{ " * 7000),
    ],
)
def test_what_is_not_read_is_said(tmp_path, name, data) -> None:
    mods, dirs = _tree(tmp_path, {})
    path = dirs["demo"] / "roles" / "demo" / name
    path.parent.mkdir(parents=True)
    path.write_bytes(data)
    assert [c.what for c in storage.scan(mods, dirs)["demo"]] == [f"unread roles/demo/{name}"]
    path.write_bytes(b"\0" + data)  # a binary is no text
    assert storage.scan(mods, dirs) == {}


def test_a_file_the_loader_will_not_read_is_named(tmp_path) -> None:
    mods, dirs = _tree(tmp_path, {"registry/jobs.yml": "jobs: {}\n"})

    def refuses(path):
        raise ld.Unreadable("over the module's budget")

    found = storage.scan(mods, dirs, refuses)["demo"]
    assert [c.what for c in found] == ["unread registry/jobs.yml"]
    assert "budget" in found[0].why


def test_a_provider_with_rows_for_other_slots_still_renders(monkeypatch) -> None:
    monkeypatch.setattr(eg, "selected", lambda site, mods: mods)
    monkeypatch.setattr(eg, "_placed", lambda site, sel: [("store", "main", "server", None, "a")])
    other = {"capability": "events", "host": "server", "protocol": "tcp", "port": 1514}
    data = [{"id": "d", "kind": "database"}]
    assert [a.port for a in _site({"r": other}, data).slot("x", "records")] == [None]
    with pytest.raises(eg.EgressError, match="has a database port"):
        _site({"r": other | {"port": 5432}}, []).slot("x", "records")


@pytest.mark.parametrize(("listed", "judged"), [(None, False), ("allow: []\n", True)])
def test_a_tree_without_the_list_of_exceptions_is_not_judged(tmp_path, listed, judged) -> None:
    """Its own exceptions are in that list: judged without it, each would be refused."""
    mods, dirs = _tree(tmp_path / "modules", _command(f"cat {THEIRS}/x"))
    mods["demo"]["state"] = "private"  # what makes a tree owe the list
    if listed is not None:
        (tmp_path / "tools").mkdir()
        (tmp_path / ld.MODULE_STATE_ALLOW).write_text(listed)
    tree = ld.Tree(mods, dirs, dict.fromkeys(mods, "public"))
    debt = ld._StateDebt(tree)
    assert bool(debt.missing) is not judged
    said, _ = ld._storage_problems(tree, debt, None, set(mods), None, {})
    assert [p.where for p in said if THEIRS in str(p)] == (["demo"] if judged else [])


def test_only_the_judged_modules_are_looked_at_and_the_others_still_claim_their_names(tmp_path):
    mods, dirs = _tree(tmp_path, _command("docker exec other-db-1 id"))
    assert storage.scan(mods, dirs, judged=()) == {}
    assert storage.scan(mods, dirs, judged={"other"}) == {}
    assert [c.what for c in storage.scan(mods, dirs, judged={"demo"})["demo"]] == [
        "exec other-db-1"
    ]


@pytest.mark.parametrize(
    ("path", "found"),
    [
        ("/a", None),
        ("/a/", ("/a/", "slash")),
        ("/a/b", ("/a/", "slash")),
        ("/a/b/c", ("/a/", "slash")),
        ("/ab/c", None),
        ("/x/y/z", ("/x/y", "deep")),
        ("/x/z", ("/x", "wide")),
        ("x/y", None),
    ],
)
def test_the_first_root_that_holds_a_path_wins(path, found) -> None:
    roots = {"/a/": "slash", "/x/y": "deep", "/x": "wide", "/a/b": "late"}
    assert storage._Roots(roots).first(path) == found
    slow = next(((r, o) for r, o in roots.items() if storage._under(path, r)), None)
    assert slow == found
