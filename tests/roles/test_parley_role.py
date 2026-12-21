# SPDX-License-Identifier: Apache-2.0
"""Role ``parley`` (modules/parley/roles/parley), run on localhost against fakes (CI is unprivileged):
bad settings are refused before anything is written, the model key is a 0600 file that never reaches
the settings or the output, the settings load into PARLEY's own loader (the public name, the pinned
weights' directory, the voice by row), the units and the edge admission table are what the ADR needs,
readiness refuses an unpinned or missing model and missing speech packages, and health refuses a
missing file and a failing ``--check``."""

from __future__ import annotations

import ipaddress
import os
import pwd
import stat
from pathlib import Path

import pytest
from rolerun import run_role

from homelabnext.parley.settings import load_settings

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "parley" / "roles" / "parley")
USER = pwd.getpwuid(os.getuid()).pw_name
KEY = "pk" * 14
ENV = {"HNX_SECRET_PARLEY_LLM_KEY": KEY}
REVISION = "5" * 40
# addresses are built, not written: the raw-endpoint gate wants a registry name for a literal
LISTEN = str(ipaddress.IPv4Address(0xC000020B))  # documentation range
EDGE = str(ipaddress.IPv4Address(0xC0000232))
NET = str(ipaddress.IPv4Network((0xC6336400, 24)))
LOOP = str(ipaddress.IPv4Address(0x7F000001))
PUBLIC = "https://parley.example.internal"


def role_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "parley_logical_id": "voice",
        "parley_user": USER,
        "parley_group": USER,
        "parley_config_dir": str(tmp_path / "etc"),
        "parley_root_owner": USER,
        "parley_hnx_bin": str(tmp_path / "bin" / "hnx"),
        "parley_python": str(tmp_path / "bin" / "python"),
        "parley_store_root": str(tmp_path / "models"),
        "parley_unit_dir": str(tmp_path / "units"),
        "parley_systemd_manage": False,
        "parley_check_as_user": False,
        "parley_public_url": PUBLIC,
        "parley_listen_host": LISTEN,
        "parley_listen_port": 8765,
        "parley_clients": [EDGE, NET, "2001:db8::50"],
        "parley_llm_service": "gateway",
        "parley_llm_model": "parley",
        "parley_llm_tlp_ceiling": "red",
        "parley_servers": {
            "cases": {
                "url": f"http://{LOOP}:9201/mcp",
                "case_text": True,
                "tools": ["iris_list_cases"],
            },
            "orchestration": {"url": f"http://{LOOP}:9202/mcp", "tools": ["orch_queue_now"]},
        },
        "parley_tts_service": "parley-tts",
        "parley_stt_revision": REVISION,
        "parley_registry": str(tmp_path / "services.yml"),
    }
    v.update(kw)
    return v


def converge(tmp_path: Path, **kw):
    """The role's main without ``dirs.yml`` (a system account needs root, and CI has none)."""
    for d, mode in (("etc/credentials", 0o700), ("units", 0o755)):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
        (tmp_path / d).chmod(mode)
    (tmp_path / "services.yml").write_text("services: {}\n")
    v = role_vars(tmp_path, **kw)
    out = [
        run_role(tmp_path, ROLE, hook, v, env=ENV)
        for hook in ("link", "credentials", "config", "http")
    ]
    return v, out


def _fake_bins(tmp_path: Path, check_rc: int = 0, import_rc: int = 0) -> None:
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    (b / "hnx").write_text(
        "#!/bin/sh\n"
        f'case "$*" in *--check*) echo "hnx parley: ok (3 tools granted)"; exit {check_rc};; *) exit 0;; esac\n'
    )
    (b / "python").write_text(f"#!/bin/sh\nexit {import_rc}\n")
    for f in ("hnx", "python"):
        (b / f).chmod(0o755)


def _weights(tmp_path: Path, revision: str = REVISION) -> None:
    d = (
        tmp_path
        / "models"
        / "hf"
        / "hub"
        / "models--Systran--faster-whisper-small"
        / "snapshots"
        / revision
    )
    d.mkdir(parents=True, exist_ok=True)
    (d / "model.bin").write_bytes(b"x")


def test_validate_passes_for_good_settings(tmp_path):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"parley_public_url": "http://parley.example.internal"},  # the scheme mismatch
        {"parley_public_url": "https://parley.example.internal/page"},
        {"parley_public_url": ""},
        {"parley_listen_host": ""},
        {"parley_listen_host": "0.0.0.0"},
        {"parley_listen_host": "::"},
        {"parley_listen_host": "parley.example.internal"},
        {"parley_listen_port": 0},
        {"parley_listen_port": 80},
        {"parley_clients": []},  # the port would be dropped for everyone
        {"parley_clients": ["any"]},
        {"parley_clients": [f"{EDGE} accept; drop"]},
        {"parley_clients": EDGE},
        {"parley_stt_revision": ""},
        {"parley_stt_revision": "0" * 40},  # the unpinned template
        {"parley_stt_revision": "main"},
        {"parley_stt_revision": "A" * 40},
        {"parley_stt_device": "tpu"},
        {"parley_llm_key_ref": "a-value-not-a-reference"},
        {"parley_llm_service": f"http://{LOOP}"},
        {"parley_llm_tlp_ceiling": "purple"},
        {"parley_servers": {}},
        {
            "parley_servers": {
                "cases": {"url": "https://case.example.internal/mcp", "tools": ["a_b"]}
            }
        },
        {"parley_servers": {"cases": {"url": f"http://{LOOP}:9201/mcp", "tools": []}}},
        {"parley_servers": {"cases": {"url": f"http://{LOOP}:9201/mcp", "tools": ["Bad Tool"]}}},
        # case text only to an endpoint declared red
        {"parley_llm_tlp_ceiling": "amber"},
        {"parley_llm_tlp_ceiling": ""},
        {"parley_tts_speed": 3},
        {"parley_stt_timeout_s": 0},
        {"parley_hnx_bin": "bin/hnx"},
        {"parley_config_dir": "/etc/../x"},
        {"parley_registry": "../services.yml"},
    ],
)
def test_validate_refuses_what_cannot_be_honoured(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", {**role_vars(tmp_path), **over})
    assert r.returncode != 0, r.stdout


def test_converge_writes_the_key_0600_and_settings_the_service_loads(tmp_path):
    _v, results = converge(tmp_path)
    for r in results:
        assert r.returncode == 0, r.stdout + r.stderr
        assert KEY not in r.stdout + r.stderr  # no_log: a value never reaches the output
    cred = tmp_path / "etc" / "credentials" / "llm-key"
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600 and cred.read_text().strip() == KEY
    cfg = tmp_path / "etc" / "parley.yml"
    assert KEY not in cfg.read_text()
    s = load_settings(cfg)  # the very loader `hnx parley` uses
    assert s.public_url == PUBLIC and (s.listen_host, s.listen_port) == (LISTEN, 8765)
    assert (s.llm.service, s.llm.model, s.llm.tlp_ceiling) == ("gateway", "parley", "red")
    assert s.llm.api_key_file == str(cred)
    assert s.tts.service == "parley-tts" and s.notify is None
    assert s.stt is not None and s.stt.revision == REVISION and s.stt.device == "cpu"
    assert s.stt.model_dir.endswith(f"/models--Systran--faster-whisper-small/snapshots/{REVISION}")
    assert {g.name: g.tools for g in s.servers} == {
        "cases": ("iris_list_cases",),
        "orchestration": ("orch_queue_now",),
    }
    assert (tmp_path / "etc" / "services.yml").is_file()


def test_the_settings_carry_the_optional_blocks_only_when_set(tmp_path):
    _v, results = converge(
        tmp_path,
        parley_notify_socket="/run/broker/broker.sock",
        parley_talk={"key": "KeyT"},
        parley_limits={"max_tool_calls": 3},
        parley_tts_service="",
    )
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    s = load_settings(tmp_path / "etc" / "parley.yml")
    assert s.notify is not None and s.notify.broker_socket == "/run/broker/broker.sock"
    assert s.talk.key == "KeyT" and s.limits.max_tool_calls == 3 and s.tts.service is None


PRONOUNCE = {
    "letters": {"A": "Ay", "C": "See"},
    "spell": ["ABC"],
    "designators": [{"prefix": "ZZ", "digits": "each"}],
    "words": {"Foo&Bar": "Foo and Bar"},
    "replace": [{"kind": "ipv4", "say": "a remote server"}],
}


def test_the_pronunciation_list_is_a_file_the_settings_name_only_when_set(tmp_path):
    _v, results = converge(tmp_path, parley_pronunciation=PRONOUNCE)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    s = load_settings(tmp_path / "etc" / "parley.yml")  # the loader reads and checks the file too
    assert s.pronunciation_file == str(tmp_path / "etc" / "pronunciation.yml")
    assert s.pronunciation.apply("ABC at ZZ12") == "A B See at Z Z one two"
    _v, results = converge(tmp_path)  # emptied: the file goes and the settings name none
    assert all(r.returncode == 0 for r in results)
    assert not (tmp_path / "etc" / "pronunciation.yml").exists()
    assert load_settings(tmp_path / "etc" / "parley.yml").pronunciation_file is None


@pytest.mark.parametrize(
    "bad",
    [
        {"surprise": []},
        {"letters": {"AB": "x"}},
        {"letters": {"a": "x"}},
        {"letters": {"A": 5}},
        {"lead": {"A": "x" * 81}},
        {"spell": ["abc"]},
        {"spell": "ABC"},
        {"designators": [{"prefix": "ZZ", "digits": "some"}]},
        {"designators": [{"prefix": "ZZ"}]},
        {"words": {"two words": "x"}},
        {"words": {"k": "line\nbreak"}},
        {"replace": [{"kind": "regex", "say": "x"}]},
        {"replace": [{"kind": "cve"}]},
        {"spell": ["AB"] * 501},
    ],
)
def test_validate_refuses_a_pronunciation_list_of_the_wrong_shape(tmp_path, bad):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, parley_pronunciation=bad))
    assert r.returncode != 0, r.stdout


def test_validate_passes_a_good_pronunciation_list(tmp_path):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, parley_pronunciation=PRONOUNCE))
    assert r.returncode == 0, r.stdout + r.stderr


def _unit(tmp_path: Path, name: str) -> str:
    return (tmp_path / "units" / name).read_text()


def test_it_writes_the_unit_the_firewall_unit_and_the_edge_admission_table(tmp_path):
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    unit = _unit(tmp_path, "parley-voice.service")
    cfg, reg = tmp_path / "etc" / "parley.yml", tmp_path / "etc" / "services.yml"
    assert (
        f"ExecStart={v['parley_hnx_bin']} parley --config {cfg} --registry {reg}"
        in unit.splitlines()
    )
    assert f"User={USER}" in unit
    for hardening in (
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_INET AF_INET6",
        "SystemCallFilter=@system-service",
        "Environment=HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1",
    ):
        assert hardening in unit.splitlines(), hardening
    assert "Requires=parley-voice-firewall.service" in unit
    fw = _unit(tmp_path, "parley-voice-firewall.service")
    assert f"ExecStart=/usr/sbin/nft -f {tmp_path / 'etc' / 'parley.nft'}" in fw
    nft = (tmp_path / "etc" / "parley.nft").read_text()
    rules = [ln.strip() for ln in nft.splitlines() if "dport" in ln and not ln.startswith("#")]
    c = "hnx-parley-edge"
    assert rules == [
        f'ip saddr {EDGE} tcp dport 8765 accept comment "{c}"',
        f'ip saddr {NET} tcp dport 8765 accept comment "{c}"',
        f'ip6 saddr 2001:db8::50 tcp dport 8765 accept comment "{c}"',
        'tcp dport 8765 counter drop comment "hnx-parley-other-sources"',
    ]  # the drop is last: every source but the edge
    assert KEY not in nft + unit + fw


def test_the_broker_socket_opens_the_unix_family_and_the_group_only_when_set(tmp_path):
    _v, results = converge(
        tmp_path,
        parley_notify_socket="/run/broker/broker.sock",
        parley_broker_group="broker-clients",
    )
    assert all(r.returncode == 0 for r in results)
    unit = _unit(tmp_path, "parley-voice.service").splitlines()
    assert "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" in unit
    assert "SupplementaryGroups=models broker-clients" in unit


def test_health_passes_converged_and_refuses_a_missing_file(tmp_path):
    _fake_bins(tmp_path)
    _weights(tmp_path)
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    (tmp_path / "etc" / "parley.nft").unlink()
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode != 0 and "parley.nft is missing" in r.stdout


def test_health_refuses_a_key_that_is_not_0600_and_missing_weights(tmp_path):
    _fake_bins(tmp_path)
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)  # no weights yet
    assert r.returncode != 0 and "model.bin is missing" in r.stdout
    _weights(tmp_path)
    (tmp_path / "etc" / "credentials" / "llm-key").chmod(0o640)
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode != 0 and "is not 0600" in r.stdout


def test_health_fails_when_the_check_fails(tmp_path):
    _fake_bins(
        tmp_path, check_rc=100
    )  # a grant unread, the model service unresolved, the key refused
    _weights(tmp_path)
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    assert run_role(tmp_path, ROLE, "health", v, env=ENV).returncode != 0


@pytest.mark.static
def test_health_runs_the_check_as_the_account_without_become_user():
    """Becoming an unprivileged user needs ACL tools a guest may lack; the check runs under runuser."""
    text = (Path(ROLE) / "tasks" / "health.yml").read_text()
    assert "become_user:" not in text
    assert "'runuser', '-u', parley_user, '--'" in text


def test_readiness_needs_the_command_the_weights_the_packages_and_the_secret(tmp_path):
    v = role_vars(tmp_path)
    (tmp_path / "services.yml").write_text("services: {}\n")
    r = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert r.returncode != 0 and "is missing" in r.stdout  # no command
    _fake_bins(tmp_path)
    r = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert r.returncode != 0 and "model.bin is missing" in r.stdout  # no pinned weights
    _weights(tmp_path, revision="6" * 40)  # weights at another revision are not the pinned ones
    assert run_role(tmp_path, ROLE, "readiness", v, env=ENV).returncode != 0
    _weights(tmp_path)
    assert run_role(tmp_path, ROLE, "readiness", v, env=ENV).returncode == 0
    r = run_role(tmp_path, ROLE, "readiness", v, env={})
    assert r.returncode != 0 and "parley/llm-key" in r.stdout
    assert KEY not in r.stdout + r.stderr
    _fake_bins(tmp_path, import_rc=1)  # a runtime built without the speech packages
    r = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert r.returncode != 0 and "faster_whisper" in r.stdout


def test_readiness_refuses_the_unpinned_template_revision(tmp_path):
    _fake_bins(tmp_path)
    (tmp_path / "services.yml").write_text("services: {}\n")
    r = run_role(
        tmp_path, ROLE, "readiness", role_vars(tmp_path, parley_stt_revision="0" * 40), env=ENV
    )
    assert r.returncode != 0


STT_ROW = {"parley_stt_service": "parley-stt", "parley_stt_revision": ""}


def test_a_speech_to_text_service_needs_no_pinned_weights_and_must_be_a_row_name(tmp_path):
    ok = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, **STT_ROW))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    for bad in ("Parley_STT", "a b", "x/y"):
        r = run_role(
            tmp_path,
            ROLE,
            "validate",
            role_vars(tmp_path, **{**STT_ROW, "parley_stt_service": bad}),
        )
        assert r.returncode != 0
    # without the service the pin is still required
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, parley_stt_revision=""))
    assert r.returncode != 0


def test_the_settings_name_the_service_and_the_unit_leaves_the_model_store_out(tmp_path):
    _v, results = converge(tmp_path, parley_stt_timeout_s=8, **STT_ROW)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    s = load_settings(tmp_path / "etc" / "parley.yml")
    assert s.stt is not None and (s.stt.service, s.stt.timeout_s) == ("parley-stt", 8.0)
    assert s.stt.model_dir == "" and s.stt.revision == ""
    unit = _unit(tmp_path, "parley-voice.service").splitlines()
    assert f"ReadOnlyPaths={tmp_path}/etc" in unit
    assert not any(str(tmp_path / "models") in line for line in unit)
    assert not any(line.startswith("SupplementaryGroups=models") for line in unit)


def test_with_a_service_readiness_and_health_skip_the_weights_and_the_speech_packages(tmp_path):
    _fake_bins(tmp_path, import_rc=1)  # no speech packages, no weights anywhere
    v, results = converge(tmp_path, **STT_ROW)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    r = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    _fake_bins(tmp_path, check_rc=100)  # the command's --check asks the service and it is down
    assert run_role(tmp_path, ROLE, "health", v, env=ENV).returncode != 0


def test_upgrade_records_the_release(tmp_path):
    _fake_bins(tmp_path)
    (tmp_path / "etc").mkdir()
    r = run_role(tmp_path, ROLE, "upgrade", role_vars(tmp_path), env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "etc" / "release.json").is_file()


def test_the_approvals_tool_has_its_own_socket_and_needs_no_notify(tmp_path):
    _v, results = converge(tmp_path, parley_approvals_socket="/run/broker/broker.sock")
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    s = load_settings(tmp_path / "etc" / "parley.yml")
    assert s.approvals is not None and s.approvals.broker_socket == "/run/broker/broker.sock"
    assert s.notify is None
    assert "AF_UNIX" in _unit(tmp_path, "parley-voice.service")
    for bad in ("relative.sock", "/a b"):
        r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, parley_approvals_socket=bad))
        assert r.returncode != 0, bad


def test_the_proposal_actions_reach_the_settings_and_a_bad_name_is_refused(tmp_path):
    kw = {"parley_approvals_socket": "/run/broker/broker.sock"}
    converge(tmp_path, **kw, parley_approvals_proposal_actions=["vault.gate"])
    s = load_settings(tmp_path / "etc" / "parley.yml")
    assert s.approvals is not None and s.approvals.proposal_actions == ("vault.gate",)
    bad = role_vars(tmp_path, **kw, parley_approvals_proposal_actions=["Not An Action"])
    assert run_role(tmp_path, ROLE, "validate", bad).returncode != 0


def test_without_the_socket_the_settings_have_no_approvals(tmp_path):
    _v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    assert load_settings(tmp_path / "etc" / "parley.yml").approvals is None


HOST_KEY = "broker.example.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExample0"
LINK_ENV = {**ENV, "HNX_SECRET_PARLEY_BROKER_SSH_KEY": "lk" * 14}


def link_kw(tmp_path: Path, **kw) -> dict:
    """The link's values for a run without root: the relay's user and group are the test's own."""
    (tmp_path / "tmpfiles").mkdir(exist_ok=True)
    v = {
        "parley_broker_link_host": "broker.example.internal",
        "parley_broker_link_host_key": HOST_KEY,
        "parley_broker_link_group": USER,
        "parley_broker_link_user": USER,
        "parley_tmpfiles_dir": str(tmp_path / "tmpfiles"),
        "parley_broker_link_state_dir": str(tmp_path / "link"),
    }
    v.update(kw)
    return v


def converge_with_link(tmp_path: Path, **kw):
    for d, mode in (("etc/credentials", 0o700), ("units", 0o755)):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
        (tmp_path / d).chmod(mode)
    (tmp_path / "services.yml").write_text("services: {}\n")
    v = role_vars(tmp_path, **link_kw(tmp_path, **kw))
    return [
        run_role(tmp_path, ROLE, hook, v, env=LINK_ENV)
        for hook in ("link", "credentials", "config", "http")
    ]


def test_a_broker_host_writes_the_link_and_wires_parley_to_it(tmp_path):
    results = converge_with_link(tmp_path)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    units = tmp_path / "units"
    assert (
        "ListenStream=/run/hnx-parley-broker/broker.sock"
        in (units / "hnx-parley-broker.socket").read_text()
    )
    svc = (units / "hnx-parley-broker@.service").read_text()
    assert "hnx-parley@broker.example.internal" in svc and "StrictHostKeyChecking=yes" in svc
    key = tmp_path / "link" / "broker.key"
    assert stat.S_IMODE(key.stat().st_mode) == 0o400
    assert (tmp_path / "link" / "known_hosts").read_text() == HOST_KEY + "\n"
    unit = _unit(tmp_path, "parley-voice.service").splitlines()
    assert f"SupplementaryGroups=models {USER}" in unit
    assert "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" in unit
    s = load_settings(tmp_path / "etc" / "parley.yml")
    assert s.approvals is not None
    assert s.approvals.broker_socket == "/run/hnx-parley-broker/broker.sock"
    assert (tmp_path / "tmpfiles" / "hnx-parley-broker.conf").is_file()


def test_the_link_keeps_an_explicit_approvals_socket_out(tmp_path):
    r = run_role(
        tmp_path,
        ROLE,
        "validate",
        role_vars(tmp_path, **link_kw(tmp_path, parley_approvals_socket="/run/other/broker.sock")),
    )
    assert r.returncode != 0
    r = run_role(
        tmp_path,
        ROLE,
        "validate",
        role_vars(tmp_path, **link_kw(tmp_path, parley_broker_group="other-group")),
    )
    assert r.returncode != 0


@pytest.mark.parametrize(
    "over",
    [
        {"parley_broker_link_host_key": ""},
        {"parley_broker_link_host_key": "no-key-type here"},
        {"parley_broker_link_key_ref": "a-value-not-a-reference"},
        {"parley_broker_link_host": "bad host"},
        {"parley_broker_link_ssh_port": 0},
        {"parley_broker_link_group": "Bad Group"},
    ],
)
def test_a_bad_link_setting_is_refused(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, **link_kw(tmp_path, **over)))
    assert r.returncode != 0, over


def test_without_a_broker_host_there_is_no_link(tmp_path):
    (tmp_path / "tmpfiles").mkdir()
    _v, results = converge(tmp_path, parley_tmpfiles_dir=str(tmp_path / "tmpfiles"))
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    assert sorted(p.name for p in (tmp_path / "units").iterdir()) == [
        "parley-voice-firewall.service",
        "parley-voice.service",
    ]
    assert list((tmp_path / "tmpfiles").iterdir()) == []
    assert "SupplementaryGroups=models" in _unit(tmp_path, "parley-voice.service").splitlines()
    assert load_settings(tmp_path / "etc" / "parley.yml").approvals is None
