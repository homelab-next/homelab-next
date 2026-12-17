# SPDX-License-Identifier: Apache-2.0
"""compose_app's fixed host name: a program that names its records after its host (the SIEM manager)
would otherwise be a new host after every new container."""

from __future__ import annotations

import pytest
import yaml
from test_compose_app_shared_netns import run, svc


def test_a_host_name_is_rendered_and_none_by_default(tmp_path):
    r = run(tmp_path, {"services": {"a": svc(hostname="siem-manager"), "b": svc()}})
    assert r.returncode == 0, r.stdout + r.stderr
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"]
    assert doc["a"]["hostname"] == "siem-manager" and "hostname" not in doc["b"]


@pytest.mark.parametrize(
    "over",
    [
        {"hostname": "Upper"},
        {"hostname": "two.labels"},
        {"hostname": "-x"},
        {"hostname": "x\ny"},
        {"hostname": "${HOME}"},
        {"hostname": 7},
        {"hostname": "x", "network_mode": "service:b", "depends_on": ["b"]},
    ],
)
def test_a_bad_host_name_is_refused(tmp_path, over):
    r = run(tmp_path, {"services": {"a": svc(**over), "b": svc()}})
    assert r.returncode != 0 and "hostname is one lower-case label" in " ".join(r.stdout.split())
