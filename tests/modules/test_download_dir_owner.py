# SPDX-License-Identifier: Apache-2.0
"""A download directory bind-mounted over an image's own is writable by the user that downloads.

Where an image gives a directory to its service user and the application writes into it, the host
directory mounted over it must have the same owner: a root-owned one makes every download end in a
permission error. A role that has such a pair names it ``<prefix>_app_uid`` / ``<prefix>_app_gid`` and
``<prefix>_container_files`` in its vars.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

jinja2 = pytest.importorskip("jinja2")

ROOT = Path(__file__).resolve().parents[2]


def _load(path: Path):
    return yaml.safe_load(path.read_text())


def _roles() -> list[tuple[Path, str]]:
    found = []
    for path in sorted(ROOT.glob("modules/*/roles/*/vars/main.yml")):
        for key in _load(path) or {}:
            if key.endswith("_app_uid"):
                found.append((path.parents[1], key.removesuffix("_app_uid")))
    return found


ROLES = _roles()


def _render(role: Path, value: str) -> str:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    given = {**_load(role / "defaults" / "main.yml"), **_load(role / "vars" / "main.yml")}
    given.update({k: "/data" for k in given if k.endswith("_data_root")})
    return env.from_string(value).render(given)


@pytest.mark.static
def test_there_is_a_role_to_check():
    assert ROLES


@pytest.mark.static
@pytest.mark.parametrize(("role", "prefix"), ROLES, ids=lambda x: getattr(x, "name", x))
def test_the_download_directory_belongs_to_the_images_service_user(role, prefix):
    spec = _load(role / "tasks" / "app.yml")[0]["ansible.builtin.set_fact"]
    services = next(iter(spec.values()))["compose_app_spec"]["services"]
    mounted = {
        _render(role, volume).split(":")[0]
        for service in services.values()
        for volume in service.get("volumes", [])
        if f"{prefix}_container_files" in volume
    }
    assert len(mounted) == 1, mounted  # every container that mounts it mounts the same one
    (task,) = _load(role / "tasks" / "dirs.yml")
    entry = next(d for d in task["loop"] if _render(role, d["path"]) in mounted)
    for field, var in (("owner", "app_uid"), ("group", "app_gid")):
        assert _render(role, entry[field]) == _render(role, "{{ " + f"{prefix}_{var}" + " }}")
        assert _render(role, entry[field]) != "0"  # a service user, not root
    assert int(entry["mode"], 8) & 0o700 == 0o700
