# SPDX-License-Identifier: Apache-2.0
"""Both needrestart checks judge a waiting kernel by the RUNNING flavour: needrestart itself names
the newest installed release whatever its flavour, so a host with the generic and the cloud build of
one version looked as if a reboot were pending.  Each template is rendered and its batch parser
called, with a temporary directory as the boot directory."""

from __future__ import annotations

import json
import runpy
from pathlib import Path

import pytest

jinja2 = pytest.importorskip("jinja2")

TEMPLATES = Path(__file__).resolve().parents[2] / "ansible/roles/needrestart/templates"
BOTH_FLAVOURS = ["7.2.12+deb13-amd64", "7.2.12+deb13-cloud-amd64"]


def waiting(tmp_path, name, installed, running, newest, status="3"):
    """The release this check says a reboot waits for, or "" when it says none."""
    boot = tmp_path / "boot"
    boot.mkdir()
    for release in installed:
        (boot / f"vmlinuz-{release}").touch()

    class Anything(jinja2.Undefined):
        def __str__(self):
            return ""

    env = jinja2.Environment(undefined=Anything)
    env.filters["to_json"] = lambda v: "None" if isinstance(v, Anything) else json.dumps(v)
    env.filters["int"] = lambda v: 0
    env.filters["bool"] = lambda v: False
    script = tmp_path / "check.py"
    script.write_text(
        env.from_string((TEMPLATES / name).read_text()).render(
            needrestart_boot_dir=str(boot), needrestart_state_dir=str(tmp_path / "state")
        )
    )
    module = runpy.run_path(str(script), run_name="under_test")
    text = f"NEEDRESTART-KCUR: {running}\nNEEDRESTART-KEXP: {newest}\nNEEDRESTART-KSTA: {status}\n"
    if name == "reboot-check.py.j2":
        reasons, _ = module["parse_needrestart"](text)
        if not reasons:
            return ""
        assert reasons[0].startswith("a newer kernel waits (")
        return reasons[0].split("(")[1].split(";")[0]
    _, kernel = module["parse"](text)
    assert kernel["reboot_pending"] == (kernel["status"] in ("2", "3"))
    return kernel["expected"] if kernel["reboot_pending"] else ""


@pytest.mark.parametrize("name", ["needrestart-check.py.j2", "reboot-check.py.j2"])
@pytest.mark.parametrize(
    ("installed", "running", "newest", "expected"),
    [
        # both flavours of one version, the generic one running: nothing waits
        (BOTH_FLAVOURS, BOTH_FLAVOURS[0], BOTH_FLAVOURS[1], ""),
        # a newer build of the running flavour beside the other flavour: that one waits
        (
            [*BOTH_FLAVOURS, "7.2.13+deb13-amd64", "7.2.13+deb13-cloud-amd64"],
            BOTH_FLAVOURS[0],
            "7.2.13+deb13-cloud-amd64",
            "7.2.13+deb13-amd64",
        ),
        # only the other flavour moved on: nothing waits
        (
            [*BOTH_FLAVOURS, "7.2.13+deb13-cloud-amd64"],
            BOTH_FLAVOURS[0],
            "7.2.13+deb13-cloud-amd64",
            "",
        ),
        # one flavour: needrestart's answer stands
        (
            ["6.1.0-25-amd64", "6.1.0-26-amd64"],
            "6.1.0-25-amd64",
            "6.1.0-26-amd64",
            "6.1.0-26-amd64",
        ),
        # the running kernel is not in the boot directory: no verdict of our own
        (["7.2.12+deb13-cloud-amd64"], BOTH_FLAVOURS[0], BOTH_FLAVOURS[1], BOTH_FLAVOURS[1]),
        # a release with no flavour part: needrestart's answer stands
        (["6.6.1", "6.6.2"], "6.6.1", "6.6.2", "6.6.2"),
    ],
)
def test_the_running_flavour_decides(tmp_path, name, installed, running, newest, expected):
    assert waiting(tmp_path, name, installed, running, newest) == expected


@pytest.mark.parametrize("name", ["needrestart-check.py.j2", "reboot-check.py.j2"])
def test_a_current_kernel_stays_current(tmp_path, name):
    assert waiting(tmp_path, name, BOTH_FLAVOURS, *BOTH_FLAVOURS, status="1") == ""
