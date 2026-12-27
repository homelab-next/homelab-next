# SPDX-License-Identifier: Apache-2.0
"""The sensor's capture logs are not world readable (audit finding: the log root and the capture
directories were 0755 and the container's default umask made every file 0644).  The module is the
one filling the network-sensor slot (the tests name the slot, not the product)."""

import pytest
import yaml

from tests.modules.network_monitor_module import ROLE_DIR

pytestmark = pytest.mark.static


def test_the_log_root_and_every_capture_directory_are_not_world_accessible():
    tasks = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text())
    by_name = {t["name"]: t for t in tasks}
    root = by_name["Create the build and log directories"]
    modes = [i["mode"] for i in root["loop"] if i["path"].endswith("_log_root }}")]
    # 2750: nothing for others; setgid, so what a capture writes is readable by the criteria's group
    assert modes == ["2750"]
    assert by_name["Create one log directory per capture"]["ansible.builtin.file"]["mode"] == "2750"


def test_the_capture_runs_under_umask_027_and_still_execs_the_sensor():
    unit = (ROLE_DIR / "templates" / "unit.service.j2").read_text()
    assert "--entrypoint /bin/sh" in unit
    assert "umask 027 && exec " in unit and "-i {{ item.interface }}" in unit
    # the capability set and the read-only root are untouched
    assert "--cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN" in unit and "--read-only" in unit
