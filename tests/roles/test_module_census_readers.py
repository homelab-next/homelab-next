# SPDX-License-Identifier: Apache-2.0
"""Role module_census, the labelled kinds (docs/modules/census.md): each reader runs only where a
site sets it up, its identity goes on stdin and into no log, and a reader that cannot read fails
the census.  The readers and nft are stand-ins; the play runs on localhost."""

from __future__ import annotations

import json
import sys

import pytest
from rolerun import fake, run_role

from homelabnext.modules import census

pytestmark = pytest.mark.requires_tool("ansible-playbook")

#: made here so no secret-shaped literal is committed
VALUE = "-".join(["census", "reader", "value", "0001"])

#: a reader that wants its value on stdin and no argument, and prints its own kind (and another's,
#: which the role must not take)
READER = """import json, sys
cfg = json.load(sys.stdin)
if cfg.get("secret") != "-".join(["census", "reader", "value", "0001"]) or len(sys.argv) != 1:
    sys.exit("stand-in: no identity")
if cfg.get("fail"):
    sys.exit("stand-in: list metadata: HTTP 403")
print(json.dumps({KIND: [{"name": cfg["name"], "label": None}], "other": []}))
"""

RULESET = {
    "nftables": [
        {"metainfo": {}},
        {"chain": {"family": "inet", "table": "hnx_egress", "name": "m_gone__web"}},
    ]
}

SUDO = """import os, sys
args, i = sys.argv[1:], 0
while i < len(args) and args[i].startswith("-"):
    i += 2 if args[i] == "-u" else 1
os.execvp(args[i], args[i:])
"""


def _setup(tmp_path) -> dict:
    out = tmp_path / "census"
    out.mkdir()
    (tmp_path / "net").mkdir()
    for name in ("tcp", "tcp6", "udp", "udp6"):
        (tmp_path / "net" / name).write_text("  sl  local_address rem_address   st\n")
    (tmp_path / "mountinfo").write_text("")
    for module, kind in (("fake-idp", "sso_clients"), ("fake-dns", "dns_records")):
        d = tmp_path / "modules" / module / "census"
        d.mkdir(parents=True)
        (d / f"{module}_read.py").write_text(READER.replace("KIND", repr(kind)))
    (tmp_path / "secrets_read.py").write_text(READER.replace("KIND", repr("secrets")))
    nft = fake(tmp_path / "nft", f"import sys\nsys.stdout.write({json.dumps(RULESET)!r})\n")
    return {
        "module_census_dir": str(out),
        "module_census_systemctl_cli": fake(tmp_path / "systemctl", "import sys\n"),
        "module_census_pairs_dir": str(tmp_path / "pairs"),
        "module_census_socket_tables": str(tmp_path / "net"),
        "module_census_data_root": str(tmp_path / "data"),
        "module_census_docker": str(tmp_path / "no-docker"),
        "module_census_docker_socket": str(tmp_path / "no-docker.sock"),
        "module_census_podman": str(tmp_path / "no-podman"),
        "module_census_mountinfo": str(tmp_path / "mountinfo"),
        "module_census_modules_dir": str(tmp_path / "modules"),
        "module_census_secrets_reader_file": str(tmp_path / "secrets_read.py"),
        "module_census_nft": nft,
        "ansible_become_exe": fake(tmp_path / "sudo", SUDO),
        "ansible_python_interpreter": sys.executable,
    }


ENV = {"HNX_SECRET_CENSUS_READER": VALUE, "ANSIBLE_BECOME_ALLOW_SAME_USER": "True"}
SET_UP = {
    "module_census_sso_reader": "fake-idp",
    "module_census_sso_settings": {"name": "client-a"},
    "module_census_sso_secret_ref": "secret:census/reader",
    "module_census_dns_reader": "fake-dns",
    "module_census_dns_settings": {"name": "a.example.com/A"},
    "module_census_dns_secret_ref": "secret:census/reader",
    "module_census_secrets_reader": "fake_store",
    "module_census_secrets_settings": {"name": "secret:x/y"},
    "module_census_secrets_secret_ref": "secret:census/reader",
    "module_census_firewall_become": True,
}


def test_the_readers_set_up_are_read_and_their_identity_is_in_no_log(tmp_path):
    v = _setup(tmp_path)
    r = run_role(tmp_path, "module_census", "main", {**v, **SET_UP}, env=ENV, verbose=True)
    assert r.returncode == 0, r.stdout + r.stderr
    out = tmp_path / "census"
    assert json.loads((out / "localhost.json").read_text())["labelled"] == {
        "sso_clients": [{"name": "client-a", "label": None}],
        "dns_records": [{"name": "a.example.com/A", "label": None}],
        "secrets": [{"name": "secret:x/y", "label": None}],
        "firewall_rules": [{"name": "localhost/inet/hnx_egress/m_gone__web", "label": None}],
    }
    assert VALUE not in r.stdout + r.stderr + (out / "localhost.json").read_text()
    inventory, _ = census.gather(out)
    assert not {"sso_clients", "dns_records", "secrets", "firewall_rules"} & set(
        inventory["not_gathered"]
    )


def test_no_reader_runs_until_it_is_set_up(tmp_path):
    v = _setup(tmp_path)
    r = run_role(tmp_path, "module_census", "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "labelled" not in json.loads((tmp_path / "census" / "localhost.json").read_text())
    _, notes = census.gather(tmp_path / "census")
    for setting in census.LABELLED_SETTINGS.values():
        assert any(setting in n and "not gathered" in n for n in notes), setting


def test_a_reader_that_cannot_read_fails_the_census(tmp_path):
    v = _setup(tmp_path)
    refused = fake(tmp_path / "nft-refused", "import sys\nsys.exit('Operation not permitted')\n")
    cases = [
        {**SET_UP, "module_census_sso_settings": {"name": "c", "fail": True}},
        {**SET_UP, "module_census_nft": refused},
        {"module_census_sso_secret_ref": "secret:census/reader"},  # a reference with no reader
        {
            "module_census_dns_reader": "../x",
            "module_census_dns_secret_ref": "secret:census/reader",
        },
    ]
    # one run each: the stand-in paths are role vars, which only extra vars override
    said = []
    for case in cases:
        r = run_role(tmp_path, "module_census", "main", {**v, **case}, env=ENV)
        assert r.returncode != 0, r.stdout + r.stderr
        said.append(r.stdout + r.stderr)
    assert "sso_clients were not read" in said[0] and "HTTP 403" in said[0]
    assert "Operation not permitted" in said[1]
    assert "set up in whole" in said[2] and "set up in whole" in said[3]
    assert not (tmp_path / "census" / "localhost.json").exists()
    assert not any(VALUE in text for text in said)
