# SPDX-License-Identifier: Apache-2.0
"""A role var whose whole value is one ``{% for %}`` block renders to ``None`` when the loop has nothing
to emit (Ansible 2.19+ templating), not to ``""``. Passed as an ``environment:`` value, ``None`` reaches the
program as the text ``None``: the lake writer's empty ``lake_writer_max_oldest_age_overrides`` default
made ``ensure-tables`` refuse ``'None' is not <table>=<seconds>`` on every deploy. Build such values with a
filter chain ending in ``join``, which always yields a string."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
BARE_LOOP = re.compile(r'^\s*[A-Za-z_][A-Za-z0-9_]*:\s*"\{%-?\s*for\b.*\{%-?\s*endfor\s*-?%\}"\s*$')
LW_VARS = ROOT / "modules/lake-writer/roles/lake_writer/vars/main.yml"


@pytest.mark.static
def test_no_role_var_is_a_bare_for_loop_template():
    hits = []
    for base in ("ansible", "modules"):
        for p in sorted((ROOT / base).rglob("*.yml")):
            if not {"vars", "defaults", "group_vars", "host_vars"} & set(p.parts):
                continue
            for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                if BARE_LOOP.match(line):
                    hits.append(f"{p.relative_to(ROOT)}:{n}")
    assert hits == [], (
        "build it with a filter chain ending in join (an empty loop renders None): "
        + ", ".join(hits)
    )


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, ""),
        ({"raw_archive": 7200}, "raw_archive=7200"),
        ({"raw_archive": "7200", "dns_activity": 3600}, "dns_activity=3600,raw_archive=7200"),
    ],
)
def test_lake_writer_overrides_text_is_a_string_in_the_environment(tmp_path, overrides, expected):
    text = yaml.safe_load(LW_VARS.read_text())["lake_writer_oldest_overrides_text"]
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {
                "lake_writer_max_oldest_age_overrides": overrides,
                "lake_writer_oldest_overrides_text": text,
                "ansible_python_interpreter": sys.executable,
            },
            "tasks": [
                {
                    "ansible.builtin.command": {"argv": ["sh", "-c", 'printf "[%s]" "$V"']},
                    "environment": {"V": "{{ lake_writer_oldest_overrides_text }}"},
                    "register": "r",
                },
                {
                    "ansible.builtin.copy": {
                        "content": "{{ r.stdout }}",
                        "dest": str(tmp_path / "out.txt"),
                    }
                },
            ],
        }
    ]
    pb = tmp_path / "play.yml"
    pb.write_text(yaml.safe_dump(play))
    env = {
        "ANSIBLE_HOME": str(tmp_path / ".ansible"),
        "ANSIBLE_LOCALHOST_WARNING": "False",
        "PATH": os.environ["PATH"],
    }
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", str(pb)], capture_output=True, text=True, env=env
    )
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    assert (tmp_path / "out.txt").read_text() == f"[{expected}]"
