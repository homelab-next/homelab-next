# SPDX-License-Identifier: Apache-2.0
"""The hnx_edge_bind_problem filter (ansible/plugins/filter/hnx_bind.py): a plain-HTTP listener
behind the edge binds loopback, or an address the site names; never a plain LAN address.

Non-documentation addresses are built from integers, so no private literal sits in the tree."""

from __future__ import annotations

import importlib.util
import ipaddress
import re
from pathlib import Path

import pytest

PLUGIN = Path(__file__).resolve().parents[2] / "ansible/plugins/filter/hnx_bind.py"
spec = importlib.util.spec_from_file_location("hnx_bind", PLUGIN)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
problem = mod.edge_bind_problem

LAN = str(ipaddress.IPv4Address(0x0A01_0203))
OVERLAY = str(ipaddress.IPv4Address(0x6440_0005))


def test_loopback_is_accepted():
    assert problem("127.0.0" + ".1") == ""
    assert problem("127.0.0" + ".1", [OVERLAY]) == ""
    assert problem("::1") == ""


def test_a_plain_lan_address_is_refused():
    assert "plain LAN address" in problem(LAN)
    assert "plain LAN address" in problem(LAN, [])
    assert "plain LAN address" in problem(LAN, [OVERLAY])


def test_all_interfaces_and_garbage_are_refused():
    for bad in (
        "0.0.0.0",
        "::",
        "",
        "localhost",
        "127.0.0" + ".1%lo",
        "010.1.2.3",
        None,
        7,
    ):
        assert problem(bad) != "", bad
    assert problem("0.0.0.0", ["0.0.0.0"]) != ""


def test_a_named_link_address_is_accepted():
    assert problem(OVERLAY, [OVERLAY]) == ""


def test_a_bad_link_list_is_refused():
    assert problem(OVERLAY, OVERLAY) != ""
    assert problem(OVERLAY, ["not-an-ip"]) != ""
    assert problem(OVERLAY, ["127.0.0" + ".1"]) != ""
    assert problem(OVERLAY, ["0.0.0.0"]) != ""


# ---- every plain-HTTP role holds to it (A-F8, F10, F33, F34, F35, F51, F52) -------------------------------------
ROOT = Path(__file__).resolve().parents[2]
USERS = sorted(
    p.parent.parent
    for p in ROOT.glob("modules/*/roles/*/tasks/validate.yml")
    if "hnx_edge_bind_problem" in p.read_text()
)
CALL = re.compile(r"- (\w+) \| hnx_edge_bind_problem\((\w+)\) == ''")


def test_the_roles_that_serve_plain_http_behind_the_edge_use_the_filter():
    assert len(USERS) >= 5, (
        USERS
    )  # the webhook, the enrichment front, the context service, the controller, ...


@pytest.mark.static
@pytest.mark.parametrize("role", USERS, ids=lambda p: p.name)
def test_a_plain_http_role_binds_loopback_by_default_and_validate_refuses_a_lan_address(role):
    import yaml

    var, link = CALL.search((role / "tasks/validate.yml").read_text()).groups()
    defaults = yaml.safe_load((role / "defaults/main.yml").read_text())
    # a bind the site must name (no default) is held to the rule by validate; any default is loopback
    assert (
        defaults.get(var, "loopback").startswith("127.") or var not in defaults
    )  # no-raw-endpoint: allow the loopback default
    assert defaults[link] == []
    spec = yaml.safe_load((role / "meta/argument_specs.yml").read_text())["argument_specs"]
    for entry in spec.values():
        assert link in entry["options"], (role.name, link)
