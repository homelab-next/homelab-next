# SPDX-License-Identifier: Apache-2.0
"""Run each upgrade playbook that takes alternative targets to its end, for each of them, with stand-in roles
that record the image values their converge was handed (the hooks themselves are tested with their
roles). Until 2026-12-22 seven of these playbooks failed at that step with a recursive template."""

import grp
import json
import os
import pwd
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.roles.rolerun import run_role

ROOT = Path(__file__).resolve().parents[2]

#: module -> (role -> the image variables its converge reads)
ROLES = {
    "caddy": {"caddy": ["caddy_image"], "caddy_auth_proxy": ["caddy_auth_proxy_image"]},
    "dfir-iris": {"dfir_iris": [f"dfir_iris_{n}_image" for n in ("app", "nginx", "db", "broker")]},
    "intelowl": {"intelowl": [f"intelowl_{n}image" for n in ("", "nginx_", "postgres_", "redis_")]},
    "keycloak": {"keycloak": ["keycloak_image", "keycloak_postgres_image"]},
    "lakekeeper": {"lakekeeper": ["lakekeeper_image", "lakekeeper_postgres_image"]},
    "openproject": {"openproject": [f"openproject_{n}image" for n in ("", "postgres_", "cache_")]},
    "wazuh": {"wazuh": [f"wazuh_{n}_image" for n in ("manager", "indexer", "dashboard")]},
}
#: module -> one {target variable: the image variable it sets} per kind of run its hook admits
CASES = {
    "caddy": [
        {"caddy_target_image": "caddy_image"},
        {"caddy_auth_proxy_target_image": "caddy_auth_proxy_image"},
        {"caddy_target_image": "caddy_image",
         "caddy_auth_proxy_target_image": "caddy_auth_proxy_image"},
    ],
    "dfir-iris": [
        {"dfir_iris_target_image": "dfir_iris_app_image"},
        {"dfir_iris_target_nginx_image": "dfir_iris_nginx_image"},
        {"dfir_iris_target_db_image": "dfir_iris_db_image"},
        {"dfir_iris_target_broker_image": "dfir_iris_broker_image"},
    ],
    "intelowl": [
        {"intelowl_target_image": "intelowl_image",
         "intelowl_target_nginx_image": "intelowl_nginx_image"},
        {"intelowl_target_postgres_image": "intelowl_postgres_image"},
        {"intelowl_target_redis_image": "intelowl_redis_image"},
    ],
    "keycloak": [
        {"keycloak_target_image": "keycloak_image"},
        {"keycloak_target_postgres_image": "keycloak_postgres_image"},
    ],
    "lakekeeper": [
        {"lakekeeper_target_image": "lakekeeper_image"},
        {"lakekeeper_target_postgres_image": "lakekeeper_postgres_image"},
    ],
    "openproject": [
        {"openproject_target_image": "openproject_image"},
        {"openproject_target_postgres_image": "openproject_postgres_image"},
        {"openproject_target_cache_image": "openproject_cache_image"},
    ],
    "wazuh": [{f"wazuh_target_{n}_image": f"wazuh_{n}_image"}
              for n in ("manager", "indexer", "dashboard")],
}  # fmt: skip


def test_every_playbook_with_a_conditional_converge_has_a_case():
    found = set()
    for p in (ROOT / "modules").glob("*/playbooks/upgrade.yml"):
        tasks = [t for play in yaml.safe_load(p.read_text()) for t in play.get("tasks", [])]
        if any("_target_" in str(t.get("when", "")) and "vars" in t for t in tasks):
            found.add(p.parts[-3])
    assert found == set(CASES)


@pytest.mark.parametrize(
    "module,case", [(m, c) for m, cases in CASES.items() for c in cases], ids=str
)
def test_the_upgrade_playbook_converges_once_with_the_target(tmp_path, module, case):
    given = {target: f"new-{image}" for target, image in case.items()}
    got = _run_to_its_end(tmp_path, module, ROLES[module], given)
    targeted = {role for role, images in ROLES[module].items() if set(images) & set(case.values())}
    assert sorted(g["role"] for g in got) == sorted(targeted), "one converge per targeted role"
    for g in got:
        role = g.pop("role")
        assert g == {
            i: f"new-{i}" if i in case.values() else f"old-{i}" for i in ROLES[module][role]
        }


def test_the_upgrade_playbook_with_one_plain_converge_runs_to_its_end_for_the_broker(tmp_path):
    """The automation playbook converges on the site's own variables, so it has no case above."""
    module = next(
        p.parts[-2]
        for p in (ROOT / "modules").glob("*/module.yml")
        if "automation" in (yaml.safe_load(p.read_text()).get("provides") or {}).get("slots", {})
    )
    defaults = yaml.safe_load(
        (ROOT / "modules" / module / "roles" / module / "defaults" / "main.yml").read_text()
    )
    image = next(k for k in defaults if k.endswith("mq_image"))
    given = {
        f"{module}_target_service": image[len(module) + 1 : -len("_image")],
        f"{module}_target_image": f"new-{image}",
    }
    got = _run_to_its_end(tmp_path, module, {module: [image]}, given)
    assert got == [{"role": module, image: f"old-{image}"}]


def _run_to_its_end(tmp_path, module, roles, given):
    """The module's real upgrade playbook over stand-in roles: what each converge was handed."""
    record = tmp_path / "converges.jsonl"
    for role, images in roles.items():
        base = tmp_path / "roles" / role
        (base / "tasks").mkdir(parents=True)
        (base / "defaults").mkdir()
        (base / "defaults" / "main.yml").write_text("".join(f"{i}: old-{i}\n" for i in images))
        for hook in ("upgrade", "export", "notifier_backlog"):
            (base / "tasks" / f"{hook}.yml").write_text("[]\n")
        values = ", ".join(f"'{i}': {i}" for i in images)
        (base / "tasks" / "main.yml").write_text(
            "- ansible.builtin.command:\n"
            "    argv:\n"
            f"      - {sys.executable}\n"
            "      - -c\n"
            "      - 'import sys; open(sys.argv[1], \"a\").write(sys.argv[2] + chr(10))'\n"
            f"      - {record}\n"
            f"      - \"{{{{ {{'role': '{role}', {values}}} | to_json }}}}\"\n"
        )
    playbook = ROOT / "modules" / module / "playbooks" / "upgrade.yml"
    hosts = next(
        line.split(":", 1)[1].strip()
        for line in playbook.read_text().splitlines()
        if line.strip().startswith("hosts:")
    )
    (tmp_path / "inv.ini").write_text(f"[{hosts}]\nlocalhost ansible_connection=local\n")
    given = dict(given, ansible_become=False, ansible_python_interpreter=sys.executable)
    (tmp_path / "vars.json").write_text(json.dumps(given))
    env = dict(
        os.environ,
        ANSIBLE_ROLES_PATH=str(tmp_path / "roles"),
        ANSIBLE_HOME=str(tmp_path / ".ansible"),
        ANSIBLE_NOCOLOR="1",
    )
    r = subprocess.run(
        ["ansible-playbook", "-i", "inv.ini", "-e", "@vars.json", str(playbook)],
        capture_output=True, text=True, env=env, cwd=tmp_path,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1000:]
    return [json.loads(line) for line in record.read_text().splitlines()]


def test_a_run_without_the_slice_of_the_running_containers_is_refused(tmp_path):
    """An upgrade playbook run by hand carries no ``hnx_module_slice``; converging then would
    recreate the containers outside their slice."""
    slice_ = "hnx-demo-server.slice"
    (tmp_path / "docker-compose.yml").write_text(
        f'services:\n  web:\n    cgroup_parent: "{slice_}"\n'
    )
    spec = {
        "services": {
            "web": {"image": "example.com/web", "tag": "1", "digest": "sha256:" + "a" * 64}
        }
    }
    base = {
        "compose_app_name": "demo", "compose_app_dir": str(tmp_path), "compose_app_spec": spec,
        "compose_app_owner": pwd.getpwuid(os.getuid()).pw_name,
        "compose_app_group": grp.getgrgid(os.getgid()).gr_name,
        "compose_app_upgrade_service": "web", "compose_app_upgrade_tag": "2",
        "compose_app_upgrade_digest": "sha256:" + "b" * 64,
    }  # fmt: skip
    refused = run_role(tmp_path, "compose_app", "upgrade", base)
    assert refused.returncode != 0 and f"-e hnx_module_slice={slice_}" in refused.stdout
    assert not (tmp_path / "pending-upgrade.json").exists()
    ok = run_role(tmp_path, "compose_app", "upgrade", {**base, "hnx_module_slice": slice_})
    assert ok.returncode == 0, ok.stdout
    assert (tmp_path / "pending-upgrade.json").exists()
