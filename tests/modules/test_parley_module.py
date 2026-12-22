# SPDX-License-Identifier: Apache-2.0
"""``modules/parley``: the voice agent as a provider module (ADR-0059 step 5).

* The public tree loads clean with it; the row is public through the edge only (``auth: idp`` with
  roles), the command the unit runs is a verb of the runtime's own CLI, and the role reads the
  module's declared secret.
* The speech-to-text entry is valid for the model store and is an unpinned template the role refuses.
* The voice is a second install of the unchanged ``tts`` module: an overlay selecting it twice checks
  clean, renders both guests, and the second row is named by the instance.
"""

from __future__ import annotations

import copy
import json
import shlex
from pathlib import Path

import pytest
import yaml
from test_tts_module import GUEST, _args, _check, _dump, bound_row, overlay

from homelabnext import cli
from homelabnext.models import store as model_store
from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "parley"
DOC = ld.load_yaml(MODULE / "module.yml")
ROLE = MODULE / "roles" / "parley"


def _vars() -> dict:
    v = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    v.update(yaml.safe_load((ROLE / "vars" / "main.yml").read_text()))
    return v


def _expand(text: str, v: dict) -> str:
    for _ in range(4):
        for k, val in v.items():
            if isinstance(val, str):
                text = text.replace("{{ " + k + " }}", val)
    return text


@pytest.mark.static
def test_the_public_tree_loads_clean_with_it(capsys):
    assert mcli.main(["check", "--root", str(ROOT)]) == 0
    assert " 0 problem(s)" in capsys.readouterr().out


def test_the_module_is_a_provider_of_the_voice_slot_with_no_egress_and_no_data():
    assert DOC["kind"] == "provider" and DOC["id"] == "parley"
    assert set(DOC["provides"]["slots"]) == {"voice"} and DOC["egress"] == "none"
    assert "data" not in DOC  # nothing of a conversation is kept (ADR-0059 decision 16)
    assert [c["cap"] for c in DOC["prefers"]["capabilities"]] == ["cap:tts"]  # text when it is down
    slots = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
    assert slots["voice"]["contract"] is None and slots["voice"]["stateful"] is False


def test_the_row_is_public_through_the_edge_only_with_roles():
    row = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]["voice"]
    assert row["auth"] == "idp" and row["roles"] and row["tls"] == "none"
    assert row["public_hostname"].endswith(".example.internal")  # the site's value, an example here
    assert row["health"]["path"] == "/health" and "version" not in row
    assert {"inference", "tts"} <= set(row["upstreams"])


@pytest.mark.static
def test_the_command_is_a_verb_the_runtime_answers_and_the_key_is_the_declared_secret():
    v = _vars()
    command = shlex.split(_expand(v["parley_command"], v))
    assert command[1] == "parley" and command[2] == "--config" and "--registry" in command
    assert "parley" in cli.COMMANDS
    unit = (ROLE / "templates" / "parley.service.j2").read_text()
    assert "ExecStart={{ parley_command }}" in unit
    refs = [c["secret"] for c in DOC["credentials"]]
    assert refs == [v["parley_llm_key_ref"]] and refs[0].startswith("secret:" + DOC["id"] + "/")


def test_there_is_no_default_address_port_edge_or_pinned_revision():
    v = _vars()
    assert v["parley_listen_host"] == "" and v["parley_listen_port"] == 0
    assert v["parley_clients"] == [] and v["parley_public_url"] == ""
    assert v["parley_stt_revision"] == "" and v["parley_servers"] == {}
    assert v["parley_stt_service"] == ""  # the in-process engine stays the default


@pytest.mark.static
def test_the_speech_to_text_entry_is_valid_for_the_store_and_an_unpinned_template():
    doc = json.loads(
        (ROOT / "schemas" / "platform" / "examples" / "model_store.stt.json").read_text()
    )
    store = model_store.Store.from_dict(doc)
    (entry,) = store.entries.values() if isinstance(store.entries, dict) else store.entries
    assert entry.engines == ("stt-server",) and entry.revision == "0" * 40
    assert doc["models"]["whisper-small"]["license"] == "MIT"
    assert doc["models"]["whisper-small"]["description"].startswith("UNPINNED TEMPLATE")
    assert _vars()["parley_stt_repo"] == doc["models"]["whisper-small"]["source"]["repo"]


@pytest.mark.static
def test_the_readme_names_the_edge_the_origin_the_weights_and_the_second_voice():
    text = (MODULE / "README.md").read_text()
    for needle in (
        "parley_clients", "Origin", "parley_public_url", "unpinned template", "stt-server",
        "parley-tts", "tts_idle_unload_s: 0", "tts_backend: cuda", "200 W", "local files",
    ):  # fmt: skip
        assert needle in text, needle
    # one screen and a little: lines of text; empty lines and embedded videos (a bare user-attachments link) do not count
    lines = [
        ln
        for ln in text.splitlines()
        if ln.strip() and not ln.startswith("https://github.com/user-attachments/assets/")
    ]
    assert len(lines) <= 60


# --------------------------------------------------------------- the second install of tts
def _two_voices(tmp: Path) -> Path:
    """The tts module's own test overlay plus a second guest, instance and row for PARLEY's voice."""
    ov = overlay(tmp)
    lab = ov / "lab"
    reg = ld.load_yaml(lab / "services.yml")
    reg["hosts"]["tts-2"] = {"address": GUEST, "zone": "mgmt", "role": "tts"}
    row = copy.deepcopy(bound_row())
    row["host"] = "tts-2"  # the port stays the module's: a row that changes it is refused (below)
    reg["services"]["parley-tts"] = row
    (lab / "services.yml").write_text(_dump(reg))
    guest = (lab / "guests" / "tts-1.yml").read_text()
    (lab / "guests" / "tts-2.yml").write_text(
        guest.replace("guest:tts-1", "guest:tts-2").replace("vmid: 241", "vmid: 242")
    )
    sel = ld.load_yaml(lab / "modules.yml")
    sel["hosts"]["tts2"] = {"guest": "guest:tts-2"}
    sel["slots"]["tts"].append(
        {"provider": "tts", "instance": "parley-tts", "placement": {"server": "tts2"}}
    )
    (lab / "modules.yml").write_text(_dump(sel))
    return ov


def test_the_tts_module_can_be_selected_twice_for_the_voice_of_parley(tmp_path, capsys):
    ov = _two_voices(tmp_path / "ov")
    code, out = _check(ov, capsys)
    assert code == 0, out
    dest = tmp_path / "out"
    assert mcli.main(["render", *_args(ov), "--out", str(dest)]) == 0, capsys.readouterr().out
    books = yaml.safe_load((dest / "modules.yml").read_text())
    (play,) = [p for p in books if p["hosts"] == "mod_tts_server"]  # both guests, one role
    assert play["roles"][0]["role"].endswith("modules/tts/roles/tts")
    # each placed guest has its own limits slice and egress table: two installs, not one
    assert (dest / "limits" / "tts" / "hnx-tts-server.slice").is_file()
    assert (dest / "limits" / "tts2" / "hnx-tts-server.slice").is_file()
    assert "modhost_tts2" in (dest / "modules.yml").read_text()


def test_a_second_voice_cannot_take_its_own_port_without_changing_the_module(tmp_path, capsys):
    ov = _two_voices(tmp_path / "ov")
    reg = ld.load_yaml(ov / "lab" / "services.yml")
    reg["services"]["parley-tts"]["port"] = 8092
    (ov / "lab" / "services.yml").write_text(_dump(reg))
    code, out = _check(ov, capsys)
    assert code == 1 and "registry: services.parley-tts.port" in out, out


def test_a_second_row_that_differs_from_the_module_is_still_named(tmp_path, capsys):
    ov = _two_voices(tmp_path / "ov")
    reg = ld.load_yaml(ov / "lab" / "services.yml")
    reg["services"]["parley-tts"]["auth"] = "idp"
    (ov / "lab" / "services.yml").write_text(_dump(reg))
    code, out = _check(ov, capsys)
    assert code == 1 and "services.parley-tts" in out, out


def test_the_registry_row_admits_lab_admins_only():
    # PARLEY reads case notes, alerts and indicators aloud: a household account must not reach it
    rows = yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "modules/parley/registry/services.yml").read_text()
    )
    row = next(iter(rows["services"].values())) if isinstance(rows.get("services"), dict) else None
    if row is None:
        row = next(v for v in rows.values() if isinstance(v, dict) and "roles" in v)
    assert row["roles"] == {"user": ["lab-admins"]}


def test_the_model_may_be_named_on_this_guests_loopback_and_only_there():
    # the lab's gateway is on PARLEY's own guest; PARLEY sends its key over plain http to loopback only,
    # so the role can name the model on loopback through the registry's override variable (ADR-0059 decision 5)
    import ipaddress
    import re

    loop = str(ipaddress.IPv4Address(0x7F000001))
    doc = str(ipaddress.IPv4Address(0xC000020A))  # a documentation address
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert defaults["parley_llm_loopback_url"] == ""
    assert defaults["parley_llm_endpoint_env"] == "HNX_ENDPOINT_INFERENCE"
    checks = yaml.safe_load((ROLE / "tasks" / "validate.yml").read_text())[0][
        "ansible.builtin.assert"
    ]["that"]
    rule = next(c for c in checks if c.startswith("parley_llm_loopback_url == ''"))
    pattern = re.search(r"match\('(.+)'\)\)", rule).group(1)
    for good in (f"http://{loop}:4100", f"http://{loop}:4100/"):
        assert re.match(pattern, good), good
    for bad in (f"http://{doc}:4100", f"https://{loop}:4100", "http://localhost" + ":4100",
                f"http://{loop}.example.test:4100", f"http://{loop}:4100/v1"):  # fmt: skip
        assert not re.match(pattern, bad), bad
    unit = (ROLE / "templates" / "parley.service.j2").read_text()
    assert "{% if parley_llm_loopback_url != '' %}" in unit
    assert "Environment={{ parley_llm_endpoint_env }}={{ parley_llm_loopback_url }}" in unit
    health = (ROLE / "tasks" / "health.yml").read_text()
    assert (
        "environment: \"{{ {parley_llm_endpoint_env: parley_llm_loopback_url} if parley_llm_loopback_url != '' else {} }}\""
        in health
    )


def _tasks(tasks):
    for t in tasks:
        yield t
        yield from _tasks(t.get("block", []))


def test_the_health_probe_runs_from_an_admitted_client_never_the_guest_itself():
    # the admission table admits parley_clients (the edge) and drops every other source, the guest's
    # own address included: a probe of /health from the guest timed out live and could never pass
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert defaults["parley_health_from"] == ""
    tasks = list(_tasks(yaml.safe_load((ROLE / "tasks" / "health.yml").read_text())))
    probes = [
        t
        for t in tasks
        if "ansible.builtin.uri" in t and "/health" in t["ansible.builtin.uri"]["url"]
    ]
    assert len(probes) == 1
    probe = probes[0]
    assert probe["delegate_to"] == "{{ parley_health_from or inventory_hostname }}"
    assert probe["when"] == "parley_health_from != ''" and probe["become"] is False
    listen = next(t for t in tasks if t.get("name") == "The page listens on the declared address")
    assert listen["ansible.builtin.command"]["argv"][0] == "ss"
    assert "parley_listen_host ~ ':' ~ parley_listen_port" in listen["failed_when"]
    checks = yaml.safe_load((ROLE / "tasks" / "validate.yml").read_text())[0][
        "ansible.builtin.assert"
    ]["that"]
    assert any(c.startswith("parley_health_from is string") for c in checks)
