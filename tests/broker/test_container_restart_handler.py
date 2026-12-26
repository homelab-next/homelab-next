# SPDX-License-Identifier: Apache-2.0
"""container.restart, the broker's side: the handler sends exactly three words to the guest the site's file names, and
says nothing it does not know.  ``ssh`` is a stand-in on PATH that records its arguments."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from homelabnext.broker.execute import file_digest

ROOT = Path(__file__).resolve().parents[2]
HANDLER = ROOT / "workflows" / "handlers" / "container-restart.sh"
DOC = json.loads(HANDLER.with_name("container-restart.handler.json").read_text())
TABLE = json.loads((ROOT / "workflows" / "broker.manifest.json").read_text())
ASK = {"guest": "host-a", "container": "dashboards-web-1"}
ANSWER = '{"status": "restarted", "health": "healthy"}'


@pytest.fixture
def run(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "guests").write_text(
        "host-a host-a.example.test\nhost-bad -oProxyCommand=id\n100 other.example.test\n"
    )
    fake = tmp_path / "bin" / "ssh"
    fake.parent.mkdir()
    fake.write_text(
        '#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done >"$SSH_LOG"\n'
        'printf "%s\\n" "$SSH_OUT"\nexit "$SSH_RC"\n'
    )
    fake.chmod(0o755)
    log = tmp_path / "argv"

    def go(params=ASK, target="svc:dashboards", out=ANSWER, rc=0, site_dir=site):
        log.unlink(missing_ok=True)
        env = {"PATH": f"{fake.parent}:{os.environ['PATH']}", "HNX_CONTAINER_RESTART_DIR": str(site_dir),
               "SSH_LOG": str(log), "SSH_OUT": out, "SSH_RC": str(rc)}  # fmt: skip
        if target is not None:
            env["HNX_BROKER_TARGET"] = target
        p = subprocess.run(["sh", str(HANDLER)], input=json.dumps(params), env=env,
                           capture_output=True, text=True, timeout=60)  # fmt: skip
        return p, (log.read_text().splitlines() if log.exists() else None)

    return go


def test_it_sends_three_words_to_the_guest_of_the_file_and_passes_the_answer_on(run):
    p, argv = run()
    assert (p.returncode, json.loads(p.stdout)["status"]) == (0, "restarted"), p.stderr
    assert argv[-3:] == ["--", "host-a.example.test", "restart dashboards-web-1 dashboards"]
    assert argv[argv.index("-l") + 1] == "hnx-restart"
    for option in ("BatchMode=yes", "IdentitiesOnly=yes", "StrictHostKeyChecking=yes"):
        assert option in argv
    assert any(
        a.startswith("UserKnownHostsFile=") and a.endswith("/site/known_hosts") for a in argv
    )


def test_a_refusal_of_the_guest_is_an_answer(run):
    p, _ = run(out='{"status": "refused", "reason": "not-listed"}')
    assert (p.returncode, json.loads(p.stdout)["reason"]) == (0, "not-listed")


@pytest.mark.parametrize(
    "change, needle",
    [
        ({"params": {**ASK, "guest": "host-z"}}, "is not in"),
        ({"params": {**ASK, "guest": "host-bad"}}, "is not one"),
        ({"params": {**ASK, "guest": "0100"}}, "is not in"),  # a name is text: not the guest 100
        ({"params": {**ASK, "guest": "1e2"}}, "is not in"),
        ({"params": {**ASK, "container": "a b"}}, "no usable guest"),
        ({"params": {**ASK, "container": "x;id"}}, "no usable guest"),
        ({"params": {"container": "x"}}, "no usable guest"),
        ({"target": None}, "names no target"),
        ({"target": "svc:a b"}, "names no target"),
        ({"site_dir": "/nonexistent"}, "cannot be read"),
    ],
)
def test_what_is_not_usable_ends_before_any_connection(run, change, needle):
    p, argv = run(**change)
    assert (p.returncode, p.stdout, argv) == (1, "", None)
    assert needle in p.stderr


@pytest.mark.parametrize(
    "change, needle",
    [
        ({"rc": 255, "out": ""}, "was not reached"),
        ({"rc": 64, "out": ""}, "exit 64"),
        ({"out": ""}, "no answer"),
        ({"out": "Welcome to host-a"}, "no answer"),
    ],
)
def test_no_answer_is_exit_1_and_never_a_success(run, change, needle):
    p, argv = run(**change)
    assert (p.returncode, p.stdout) == (1, "") and argv
    assert needle in p.stderr


@pytest.mark.parametrize(
    "params, good",
    [
        (ASK, True),
        ({"guest": "host-a"}, False),
        ({**ASK, "force": True}, False),
        ({**ASK, "guest": "Host-A"}, False),
        ({**ASK, "guest": "-oProxyCommand"}, False),
        ({**ASK, "container": "*"}, False),
        ({**ASK, "container": "web-1\n"}, False),
        ({**ASK, "container": "a" * 129}, False),
    ],
)
def test_the_documents_schema(params, good):
    assert Draft202012Validator(DOC["params_schema"]).is_valid(params) is good


def test_this_restart_is_the_only_action_above_write_the_agents_profile_is_given():
    """A manifest allows one grant per profile, so ``max_tier: execute`` covers every name on its list.  A second
    action that acts on a system is a decision of its own: whoever adds one changes this line and says why."""
    (grant,) = [g for g in TABLE["grants"] if g["profile"] == "profile:workflow-agents"]
    tier = {a["action"]: a["tier"] for a in TABLE["actions"]}
    above_write = [a for a in grant["actions"] if tier[a] not in ("read", "write")]
    assert (above_write, grant["max_tier"]) == (["container.restart"], "execute")


def test_the_document_the_table_and_the_pack_agree():
    assert DOC["handler_digest"] == file_digest(HANDLER)
    assert (DOC["target"], DOC["idempotent"], DOC["secrets"]) == ("required", False, [])
    (entry,) = [a for a in TABLE["actions"] if a["action"] == "container.restart"]
    assert (entry["tier"], entry["requires_approval"]) == ("execute", True)
    assert (DOC["tier"], DOC["requires_approval"]) == ("execute", True)
    # not relaxable: an enforcing risk gate must not take the person's yes away
    assert entry["risk"] == {
        "reversibility": 1, "blast_radius": 0, "sensitivity": 1, "reach": 0,
    }  # fmt: skip
    # a reference with invented names: nothing pins it, so no rule can start it
    pins = yaml.safe_load((ROOT / "workflows" / "deploy.yml").read_text())["pins"]
    assert "unhealthy-container-restart" not in {p["pack"] for p in pins}
