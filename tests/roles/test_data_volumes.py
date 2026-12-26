# SPDX-License-Identifier: Apache-2.0
"""The module_census role's data_volumes module: names only, and what it may not read or ask is
said, never answered as empty.  The engine here is a stand-in."""

from __future__ import annotations

import importlib.util
import json
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / "ansible/roles/module_census/library/data_volumes.py"
pytest.importorskip("ansible.errors")
spec = importlib.util.spec_from_file_location("data_volumes", PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

ANON = "a" * 64
UNUSED = "b" * 64
HIDDEN = "never-in-the-answer"


def _engine(tmp_path: Path, containers: dict, volumes: dict, fail: str = "") -> str:
    """A stand-in docker: lists and inspects what it is given, and logs each call."""
    body = f"""#!{sys.executable}
import json, sys
args = sys.argv[3:]
open({str(tmp_path / "docker.log")!r}, "a").write(" ".join(sys.argv[1:4]) + "\\n")
containers, volumes = json.loads({json.dumps(containers)!r}), json.loads({json.dumps(volumes)!r})
if {fail!r} and {fail!r} in " ".join(args):
    sys.exit("permission denied {HIDDEN}")
if args[0] == "ps":
    print("\\n".join(containers))
elif args[:2] == ["volume", "ls"]:
    print("\\n".join(volumes))
else:
    held = volumes if args[0] == "volume" else containers
    for name in args[args.index("--format") + 2:]:
        print(json.dumps(held[name]))
"""
    cli = tmp_path / "docker"
    cli.write_text(body)
    cli.chmod(0o755)
    return str(cli)


def _data(tmp_path: Path) -> Path:
    data = tmp_path / "hnx-modules"
    for d in ("alpha/pgdata", "lost+found", ".images", "gone"):
        (data / d).mkdir(parents=True)
    (data / "a-file").write_text("contents")
    (data / "alpha" / "pgdata" / "a-secret-name").write_text("contents")
    (data / "linked").symlink_to("/etc")
    return data


def _gather(tmp_path: Path, data: Path, cli: str = "no-such-docker", **over) -> dict:
    mountinfo = tmp_path / "mountinfo"
    if not mountinfo.exists():
        mountinfo.write_text("")
    args = {
        "data_root": str(data),
        "docker": cli,
        "socket": str(tmp_path / "docker.sock"),
        "podman": "no-such-podman",
        "mountinfo": str(mountinfo),
        **over,
    }
    return mod.gather(**args)


def _names(answer: dict, kind: str) -> list[str]:
    return sorted(i["name"] for i in answer["found"] if i["kind"] == kind)


def test_folders_are_the_first_level_only_and_never_a_file(tmp_path):
    data = _data(tmp_path)
    answer = _gather(tmp_path, data)
    assert _names(answer, "folder") == [f"{data}/alpha", f"{data}/gone", f"{data}/linked"]
    assert answer["unread"] == [] and "secret" not in json.dumps(answer)


def test_a_missing_data_root_is_empty_and_an_unlistable_one_is_said(tmp_path):
    assert _gather(tmp_path, tmp_path / "none")["unread"] == []
    (tmp_path / "plain").write_text("")
    answer = _gather(tmp_path, tmp_path / "plain")
    assert answer["found"] == []
    assert answer["unread"][0].startswith("folders: the data root cannot be listed")


def test_mount_points_under_the_data_root_but_not_the_root_itself(tmp_path):
    data = _data(tmp_path)
    (tmp_path / "mountinfo").write_text(
        f"1 0 8:1 / {data} rw - ext4 d rw\n"
        f"2 1 8:2 / {data}/alpha rw - ext4 d rw\n"
        f"3 1 8:3 / {data}/alpha/with\\040space rw - ext4 d rw\n"
        "4 1 8:4 / /srv/elsewhere rw - ext4 d rw\n"
    )
    answer = _gather(tmp_path, data)
    assert _names(answer, "mount") == [f"{data}/alpha", f"{data}/alpha/with%20space"]


def test_an_unreadable_mount_table_is_said(tmp_path):
    answer = _gather(tmp_path, _data(tmp_path), mountinfo=str(tmp_path / "none"))
    assert answer["unread"][0].startswith("mount points: the mount table cannot be read")


def test_binds_named_and_anonymous_volumes_by_name(tmp_path):
    data = _data(tmp_path)
    containers = {
        "c1": {
            "name": "/alpha-cache-1",
            "image": "registry.example.com/redis:7@sha256:00",
            "project": "alpha",
            "service": "cache",
            "mounts": [
                {"Type": "bind", "Source": f"{data}/alpha/pgdata", "RW": True},
                {"Type": "bind", "Source": f"{data}/alpha/conf", "RW": False},
                {"Type": "bind", "Source": "/etc/localtime", "RW": True},
                {"Type": "volume", "Name": ANON, "Destination": "/data"},
                {"Type": "tmpfs", "Destination": "/tmp"},
            ],
        },
        "c2": {
            "name": "/tool",
            "image": "registry.example.com:5000/tool:1",
            "project": "",
            "service": "",
            "mounts": [{"Type": "volume", "Name": ANON, "Destination": "/data"}],
        },
    }
    volumes = {
        "alpha_db": {
            "name": "alpha_db",
            "labels": {"com.docker.compose.project": "alpha", "com.docker.compose.volume": "db"},
            "options": None,
        },
        "orphan": {"name": "orphan", "labels": None, "options": {"o": f"password={HIDDEN}"}},
        "view": {
            "name": "view",
            "labels": {},
            "options": {"type": "none", "o": "bind", "device": f"{data}/alpha/pgdata"},
        },
        ANON: {"name": ANON, "labels": {}, "options": None},
        UNUSED: {"name": UNUSED, "labels": {"com.docker.volume.anonymous": ""}, "options": None},
    }
    answer = _gather(tmp_path, data, _engine(tmp_path, containers, volumes))
    assert answer["unread"] == []
    assert _names(answer, "bind") == [f"{data}/alpha/pgdata"]
    assert _names(answer, "volume") == ["alpha_db", "orphan", "view"]
    assert _names(answer, "anonymous") == [
        "anonymous:alpha/cache:/data",
        "anonymous:registry.example.com:5000/tool:/data",
    ]
    assert answer["unused_anonymous"] == 1
    held = {i["container"]: i for i in answer["found"] if i["kind"] == "anonymous"}
    assert held["alpha-cache-1"]["target"] == "/data" and held["tool"]["image"].endswith(":1")
    items = {i["name"]: i for i in answer["found"]}
    assert items["alpha_db"]["project"] == "alpha" and items["alpha_db"]["volume"] == "db"
    assert items["view"]["device"] == f"{data}/alpha/pgdata"
    assert HIDDEN not in json.dumps(answer)
    # only the system engine is asked, whatever the user's own context says
    log = (tmp_path / "docker.log").read_text().splitlines()
    assert all(line.startswith(f"--host unix://{tmp_path}/docker.sock ") for line in log)


@pytest.mark.parametrize("fail", ["ps", "volume ls", "volume inspect"])
def test_an_engine_that_refuses_is_said_never_an_empty_list(tmp_path, fail):
    volumes = {"v": {"name": "v", "labels": None, "options": None}}
    answer = _gather(tmp_path, _data(tmp_path), _engine(tmp_path, {}, volumes, fail))
    assert [w.partition(":")[0] for w in answer["unread"]] == ["container volumes and binds"]
    assert _names(answer, "volume") == [] and HIDDEN not in json.dumps(answer)
    assert _names(answer, "folder")  # the other parts are still listed


def test_a_user_who_may_not_ask_the_engine_says_so(tmp_path, monkeypatch):
    # root may ask any socket, so the answer is given here and not by the file's mode
    monkeypatch.setattr(mod.os, "access", lambda path, mode: False)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(tmp_path / "docker.sock"))
        answer = _gather(tmp_path, _data(tmp_path), _engine(tmp_path, {}, {}, "ps"))
    assert answer["unread"] == [
        "container volumes and binds: the connection user may not ask the container engine "
        "(module_census_volumes_become)"
    ]


def test_an_engine_socket_with_no_command_and_podman_are_said(tmp_path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(tmp_path / "docker.sock"))
        answer = _gather(tmp_path, _data(tmp_path), podman=sys.executable)
    assert [w.partition(": ")[2] for w in answer["unread"]] == [
        "podman is installed and is not read",
        "there is an engine socket and no docker command",
    ]


def test_items_over_the_bounds_are_counted_and_the_rest_listed(tmp_path, monkeypatch):
    data = _data(tmp_path)
    monkeypatch.setattr(mod, "MAX_ITEMS", 2)
    answer = _gather(tmp_path, data)
    assert len(answer["found"]) == 2 and answer["unread"][0].startswith("1 item(s) are not")
    monkeypatch.setattr(mod, "MAX_ITEMS", 4096)
    monkeypatch.setattr(mod, "MAX_ANSWER_BYTES", len(str(data)) + 60)
    answer = _gather(tmp_path, data)
    assert len(answer["found"]) == 1 and answer["unread"][0].startswith("2 item(s) are not")


def test_a_name_too_long_leaves_out_its_item_only(tmp_path):
    data = _data(tmp_path)
    (data / ("%" * 200)).mkdir()  # 600 characters once encoded
    part = "/" + "p" * 300
    containers = {
        "c1": {
            "name": "/box",
            "image": "example.com/i:1",
            "project": "p" * 300,
            "service": "s",
            "mounts": [
                # each part fits, the joined name does not
                {"Type": "volume", "Name": ANON, "Destination": part},
                {"Type": "bind", "Source": f"{data}/alpha/{'b' * 600}", "RW": True},
                {"Type": "bind", "Source": f"{data}/alpha", "RW": True},
            ],
        }
    }
    volumes = {
        name: {"name": name, "labels": None, "options": None} for name in (ANON, "v" * 600, "fine")
    }
    answer = _gather(tmp_path, data, _engine(tmp_path, containers, volumes))
    assert answer["unread"] == ["4 item(s) with a name over 512 characters are not listed"]
    assert _names(answer, "volume") == ["fine"] and _names(answer, "bind") == [f"{data}/alpha"]
    assert len(_names(answer, "folder")) == 3 and _names(answer, "anonymous") == []
    assert answer["unused_anonymous"] == 0
    assert all(len(i["name"]) <= 512 for i in answer["found"])


def _script(tmp_path: Path, body: str) -> str:
    cli = tmp_path / "docker"
    cli.write_text(f"#!{sys.executable}\nimport sys, time\n{body}\n")
    cli.chmod(0o755)
    return str(cli)


@pytest.mark.parametrize(
    ("body", "bound", "why"),
    [
        ("time.sleep(60)", ("TIMEOUT", 1), "refused or did not answer"),
        ("print('x' * 100)", ("MAX_OUTPUT", 50), "over the size read"),
        (
            "sys.stdout.write('abc' if sys.argv[3] == 'ps' else '')",
            None,
            "did not answer for every object",
        ),
    ],
)
def test_an_engine_that_hangs_floods_or_answers_short_is_said(
    tmp_path, monkeypatch, body, bound, why
):
    if bound:
        monkeypatch.setattr(mod, *bound)
    answer = _gather(tmp_path, tmp_path / "no-data", _script(tmp_path, body))
    assert answer["found"] == []
    assert why in answer["unread"][0]
