# SPDX-License-Identifier: Apache-2.0
"""Role ``prometheus`` (modules/prometheus/roles/prometheus), run on localhost (CI is unprivileged,
nothing is started): the steps main does before the container.

* Its settings are refused when they could widen the listener, change the hnx command or break a
  rule: an address that is not the guest's IPv4, a bad retention, a threshold out of range.
* An unset ``secret:`` reference is refused by name, before anything is written; a token that is
  not a token is refused; so is a scrape credential that is not one line.
* The target lists it installs are exactly the generator's for the lab's registry (a service row
  with a metrics block is a job, every registry host is a host-exporter target, an excluded host
  is not); the scrape credential a row names is written from the store, owner-group readable, and
  removed again when the registry stops naming it; a second run is ``changed=0``.
* The configuration it renders passes the product's own ``promtool check config`` and the four
  default rules pass ``promtool test rules`` against series that should and should not fire them
  (docker, as the lab's other container tests: skipped where there is none).
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import pty
import pwd
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from rolerun import _invocation, first_run, run_role

from homelabnext.generators import generate
from homelabnext.registry import load
from homelabnext.registry.model import secret_env_name
from tests.suite_policy import require_tool

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "prometheus"
ROLE = str(MODULE / "roles" / "prometheus")
REGISTRY = ROOT / "examples" / "services.yml"
USER = pwd.getpwuid(os.getuid()).pw_name
GUEST = str(load(REGISTRY).hosts["mon-core"].address)  # the example lab's monitoring host
TOKEN = "tk_fakefakefakefakefakefakefake0"
SCRAPE_PASSWORD = "scrape-password-fake"
_ROWS = yaml.safe_load(REGISTRY.read_text())["services"]
# the example row whose metrics endpoint needs a credential: its secret reference, the variable the
# store delivers it in, and the file the generated job reads it from
AUTH_ROW = next(n for n, r in _ROWS.items() if "auth" in (r.get("metrics") or {}))
SCRAPE_REF = _ROWS[AUTH_ROW]["metrics"]["auth"]["secret"]
SCRAPE_ENV = secret_env_name(SCRAPE_REF)
SCRAPE_FILE = "/".join(["scrape-credentials", SCRAPE_REF.removeprefix("secret:") + ".credentials"])
SECRETS = {
    "PYTHONPATH": str(ROOT),  # the checkout's homelabnext, when it is not installed
    "HNX_SECRET_PROMETHEUS_NOTIFY_TOKEN": TOKEN,
    SCRAPE_ENV: SCRAPE_PASSWORD,
}
IMAGE = yaml.safe_load((MODULE / "roles" / "prometheus" / "defaults" / "main.yml").read_text())[
    "prometheus_image"
]
RENDER = ["validate", "app", "generate", "credentials", "dirs", "render"]
HOSTS = sorted(load(REGISTRY).hosts)


NETMASK = ".".join(["255", "255", "255", "0"])  # a /24


def net(a, b, c, d, prefix=24):
    """A CIDR built from its octets, so no address literal sits in a test."""
    return f"{ipaddress.IPv4Address((a << 24) | (b << 16) | (c << 8) | d)}/{prefix}"


SUBNET = net(10, 231, 77, 0)  # a free private /24 stands in for the site's own
SELF = "localhost"  # the container itself
SELF_PORT = 9090  # the port the service listens on inside it


def pvars(tmp_path: Path, **kw) -> dict:
    v = {
        "prometheus_logical_id": "metrics",
        "ansible_host": GUEST,
        "prometheus_dir": str(tmp_path / "app"),
        "prometheus_data_root": str(tmp_path / "data"),
        "prometheus_state_dir": str(tmp_path / "state"),
        "prometheus_owner": USER,
        "prometheus_uid": os.getuid(),
        "prometheus_gid": os.getgid(),
        "prometheus_registry": str(REGISTRY),
        "prometheus_node_exporter_port": 9100,
        "prometheus_network_subnet": SUBNET,
        "prometheus_hnx_cli": [sys.executable, "-m", "homelabnext.cli"],
        "prometheus_start": False,
        "prometheus_validate_with_docker": False,
    }
    v.update(kw)
    return v


def run_steps(tmp_path: Path, steps: list[str], extra: dict, env: dict | None = None):
    """Several task files of the role in one play, in order (rolerun runs one)."""
    cmd, run_env = _invocation(tmp_path, ROLE, steps[0], extra, env)
    play = yaml.safe_load((tmp_path / "play.yml").read_text())
    play[0]["tasks"] = [
        {"ansible.builtin.include_role": {"name": ROLE, "tasks_from": s}} for s in steps
    ]
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    return subprocess.run(cmd, capture_output=True, text=True, env=run_env, cwd=tmp_path)


def render(tmp_path: Path, **kw):
    return run_steps(tmp_path, RENDER, pvars(tmp_path, **kw), SECRETS)


# ----------------------------------------------------------------------------- settings


@pytest.mark.parametrize(
    "over",
    [
        {"prometheus_bind": "0.0.0.0"},
        {"prometheus_bind": "metrics.example.internal"},
        {"prometheus_port": 0},
        {"prometheus_node_exporter_port": 70000},
        {"prometheus_retention_time": "30 days"},
        {"prometheus_retention_time": "0d"},
        {"prometheus_retention_size": "lots"},
        {"prometheus_scrape_interval": "1h"},
        {"prometheus_alert_disk_used_percent": 100},
        {"prometheus_alert_memory_available_percent": 0},
        {"prometheus_alert_target_down_for": "10 minutes"},
        {"prometheus_hnx_cli": ["/bin/sh", "-c", "true"]},
        {"prometheus_registry": "relative/services.yml"},
        {"prometheus_node_exporter_exclude": ["Not A Host"]},
        {"prometheus_notify_auth_ref": "not-a-ref"},
        {"prometheus_alert_schedule": "*-*-* *:*:00/5 UTC"},
        {"prometheus_alert_readonly_ignore": '/boot"} or vector(1) #'},
        {"prometheus_uid": 10},
        {"prometheus_data_root": "/var/lib/../etc"},
    ],
    ids=lambda o: next(iter(o)) + "=" + str(next(iter(o.values()))),
)
def test_a_setting_that_could_widen_or_break_the_service_is_refused(tmp_path, over):
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path, **over), SECRETS)
    assert r.returncode != 0, r.stdout
    assert "prometheus: a registry id" in r.stdout, r.stdout


def _first_main_renders_nothing_for_a_refused_setting(tmp_path):
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": pvars(tmp_path, prometheus_bind="0.0.0.0"),
        "env": SECRETS,
    }


@first_run(_first_main_renders_nothing_for_a_refused_setting)
def test_main_renders_nothing_for_a_refused_setting(first):
    r, tmp_path = first
    assert r.returncode != 0
    assert not (tmp_path / "data").exists()


# ----------------------------------------------------------------------------- secrets


def test_an_unset_secret_reference_is_refused_by_name_before_anything_is_written(tmp_path):
    env = {k: v for k, v in SECRETS.items() if "NOTIFY" not in k}
    r = run_steps(tmp_path, RENDER, pvars(tmp_path), env)
    assert r.returncode != 0
    assert "secret:prometheus/notify-token" in r.stdout + r.stderr
    assert not (tmp_path / "data").exists()


def test_an_unset_scrape_credential_is_refused_by_name(tmp_path):
    env = {k: v for k, v in SECRETS.items() if k != SCRAPE_ENV}
    r = run_steps(tmp_path, RENDER, pvars(tmp_path), env)
    assert r.returncode != 0
    assert SCRAPE_REF in r.stdout + r.stderr
    assert not (tmp_path / "data").exists()


@pytest.mark.parametrize(
    "bad", ["short", "has space in it", "two\nlines-of-token"], ids=["short", "space", "lines"]
)
def test_a_token_that_is_not_a_token_is_refused(tmp_path, bad):
    env = {**SECRETS, "HNX_SECRET_PROMETHEUS_NOTIFY_TOKEN": bad}
    r = run_steps(tmp_path, RENDER, pvars(tmp_path), env)
    assert r.returncode != 0 and "must be a publish token" in r.stdout, r.stdout
    assert not (tmp_path / "data").exists()


def test_a_scrape_credential_of_two_lines_is_refused_without_its_value(tmp_path):
    env = {**SECRETS, SCRAPE_ENV: "line-one\nline-two"}
    r = run_steps(tmp_path, RENDER, pvars(tmp_path), env)
    assert r.returncode != 0
    assert SCRAPE_REF in r.stdout
    assert "line-one" not in r.stdout + r.stderr


# ----------------------------------------------------------------------------- the render


def test_the_installed_target_lists_are_the_generators_for_this_registry(tmp_path):
    r = render(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    gen = generate(load(REGISTRY), ["prometheus"], {"node_targets": {"port": 9100}})["prometheus"]
    out = tmp_path / "data" / "config" / "generated"
    # byte-identical but for the one job the role points at the container itself (next tests)
    mine = yaml.safe_load((out / "scrape_configs.yml").read_text())["scrape_configs"]
    theirs = yaml.safe_load(gen["prometheus/scrape_configs.yml"])["scrape_configs"]
    assert [j for j in mine if j["job_name"] != "metrics"] == [
        j for j in theirs if j["job_name"] != "metrics"
    ]
    assert (out / "scrape_configs.yml").read_text().startswith("#")  # the header survives
    assert (out / "node_targets.yml").read_text() == gen["prometheus/node_targets.yml"]
    nodes = yaml.safe_load((out / "node_targets.yml").read_text())
    assert [n["labels"]["host"] for n in nodes] == HOSTS
    jobs = {
        j["job_name"]
        for j in yaml.safe_load((out / "scrape_configs.yml").read_text())["scrape_configs"]
    }
    assert {"metrics", AUTH_ROW} <= jobs  # a job per row with a metrics block


def _jobs(tmp_path: Path) -> dict:
    cfg = yaml.safe_load((tmp_path / "data/config/generated/scrape_configs.yml").read_text())
    return {j["job_name"]: j for j in cfg["scrape_configs"]}


def test_the_service_scrapes_itself_inside_its_container_with_its_instance_name_kept(tmp_path):
    """A container reaching the guest's own address arrives on the guest's INPUT chain, which has
    no rule for it (a live 'context deadline exceeded'): the self job targets localhost in the
    container, and the instance label stays the registry's address so series do not change."""
    r = render(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    gen = generate(load(REGISTRY), ["prometheus"], {"node_targets": {"port": 9100}})["prometheus"]
    orig = {
        j["job_name"]: j
        for j in yaml.safe_load(gen["prometheus/scrape_configs.yml"])["scrape_configs"]
    }["metrics"]
    own = _jobs(tmp_path)["metrics"]
    (sc,) = own["static_configs"]
    assert sc["targets"] == [f"{SELF}:{SELF_PORT}"]
    assert sc["labels"] == {
        **orig["static_configs"][0]["labels"],
        "instance": orig["static_configs"][0]["targets"][0],
    }
    assert {k: v for k, v in own.items() if k != "static_configs"} == {
        k: v for k, v in orig.items() if k != "static_configs"
    }


def _selfscrape(tmp_path: Path, text: str):
    """The self-scrape rewrite alone, on crafted generator output; returns (result, output text)."""
    cmd, run_env = _invocation(
        tmp_path, ROLE, "selfscrape", pvars(tmp_path) | {"crafted_text": text}, SECRETS
    )
    play = yaml.safe_load((tmp_path / "play.yml").read_text())
    play[0]["tasks"] = [
        # set_fact, as generate.yml does (an extra var could not be overridden by the rewrite)
        {"ansible.builtin.set_fact": {"prometheus_scrape_text": "{{ crafted_text }}"}},
        {"ansible.builtin.include_role": {"name": ROLE, "tasks_from": "selfscrape"}},
        {
            "ansible.builtin.copy": {
                "content": "{{ prometheus_scrape_text }}",
                "dest": str(tmp_path / "out.yml"),
            }
        },
    ]
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    r = subprocess.run(cmd, capture_output=True, text=True, env=run_env, cwd=tmp_path)
    out = tmp_path / "out.yml"
    return r, out.read_text() if out.exists() else None


def _job(name, service, targets=("a:1",), scheme=None, static=True):
    j = {"job_name": name, "metrics_path": "/metrics"}
    if scheme:
        j["scheme"] = scheme
    if static:
        j["static_configs"] = [{"targets": list(targets), "labels": {"service": service}}]
    return j


def _text(*jobs):
    return "# Managed header\n" + yaml.safe_dump({"scrape_configs": list(jobs)})


def test_the_generators_text_is_kept_byte_for_byte_when_no_job_is_the_services_own(tmp_path):
    text = _text(_job("a", "other"), _job("b", "another", scheme="https"))
    r, out = _selfscrape(tmp_path, text)
    assert r.returncode == 0, r.stdout + r.stderr
    assert out == text


def test_a_job_without_static_configs_is_kept_and_does_not_break_the_rewrite(tmp_path):
    r, out = _selfscrape(
        tmp_path, _text(_job("odd", "x", static=False), _job("metrics", "metrics", ("h:9090",)))
    )
    assert r.returncode == 0, r.stdout + r.stderr
    jobs = {j["job_name"]: j for j in yaml.safe_load(out)["scrape_configs"]}
    assert "static_configs" not in jobs["odd"]
    (sc,) = jobs["metrics"]["static_configs"]
    assert sc["targets"] == [f"{SELF}:{SELF_PORT}"] and sc["labels"]["instance"] == "h:9090"
    assert out.startswith("# Managed header\n")


def test_the_services_own_https_job_is_left_alone(tmp_path):
    text = _text(_job("metrics", "metrics", ("h:9090",), scheme="https"))
    r, out = _selfscrape(tmp_path, text)
    assert r.returncode == 0, r.stdout + r.stderr
    assert out == text


@pytest.mark.parametrize("targets", [(), ("h:1", "h:2")])
def test_the_services_own_job_of_an_unexpected_shape_is_refused_clearly(tmp_path, targets):
    r, _ = _selfscrape(tmp_path, _text(_job("metrics", "metrics", targets)))
    assert r.returncode != 0
    assert "exactly one" in r.stdout + r.stderr


def test_the_self_job_follows_the_container_port_not_the_published_one(tmp_path):
    assert render(tmp_path, prometheus_port=9191).returncode == 0
    assert _jobs(tmp_path)["metrics"]["static_configs"][0]["targets"] == [f"{SELF}:{SELF_PORT}"]


def test_the_own_host_exporter_target_is_unchanged(tmp_path):
    """Its address is the host's, reached through the pinned subnet's firewall rule, not a rewrite."""
    assert render(tmp_path).returncode == 0
    nodes = yaml.safe_load((tmp_path / "data/config/generated/node_targets.yml").read_text())
    assert f"{GUEST}:9100" in [x for n in nodes for x in n["targets"]]


def _first_the_pinned_subnet_is_in_the_compose_file_main_produces(tmp_path):
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": pvars(tmp_path, prometheus_unit_dir=str(tmp_path / "units")),
        "env": SECRETS,
    }


@first_run(_first_the_pinned_subnet_is_in_the_compose_file_main_produces)
def test_the_pinned_subnet_is_in_the_compose_file_main_produces(first):
    """main runs compose_app for real (nothing started); the example registry has no notify service,
    so the run stops at the alert forwarder's first task, after the compose file is written."""
    r, tmp_path = first
    assert "Resolve the notify endpoint" in r.stdout + r.stderr, r.stdout + r.stderr
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    assert doc["networks"] == {"default": {"ipam": {"config": [{"subnet": SUBNET}]}}}


SUBNET_REFUSED = {
    "empty": "",
    "no prefix": net(10, 231, 77, 0).split("/")[0],
    "prefix too short": net(10, 0, 0, 0, 8),
    "prefix too long": net(10, 231, 77, 0, 30),
    "not an address": "x/24",
    "loopback": net(127, 0, 0, 0, 16),
    "link-local": net(169, 254, 0, 0, 16),
    "multicast": net(224, 0, 0, 0, 16),
    "unspecified": net(0, 0, 0, 0, 16),
    "public": net(8, 8, 0, 0, 16),
    "the whole LAN range": net(
        192, 168, 0, 0, 16
    ),  # fine as a range, refused when it holds the guest
    "host bits set": net(10, 0, 0, 5),
}


@pytest.mark.parametrize("bad", list(SUBNET_REFUSED.values()), ids=list(SUBNET_REFUSED))
def test_a_network_subnet_that_is_not_a_free_private_network_is_refused(tmp_path, bad):
    extra = {}
    if bad == net(192, 168, 0, 0, 16):  # the guest sits inside it
        extra = {
            "ansible_host": str(ipaddress.IPv4Address((192 << 24) | (168 << 16) | (1 << 8) | 20)),
            "ansible_default_ipv4": {
                "network": str(ipaddress.IPv4Address((192 << 24) | (168 << 16) | (1 << 8))),
                "netmask": NETMASK,
            },
        }
    r = run_steps(
        tmp_path, ["validate"], pvars(tmp_path, prometheus_network_subnet=bad, **extra), SECRETS
    )
    assert r.returncode != 0, r.stdout
    assert "network_subnet" in r.stdout + r.stderr


def test_the_guests_own_address_inside_the_subnet_is_refused(tmp_path):
    inside = str(ipaddress.IPv4Address((10 << 24) | (231 << 16) | (77 << 8) | 9))
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path, ansible_host=inside), SECRETS)
    assert r.returncode != 0 and "must not contain the guest" in r.stdout + r.stderr


def test_a_free_private_subnet_beside_the_guest_is_accepted(tmp_path):
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path), SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_network_subnet_has_no_default(tmp_path):
    v = pvars(tmp_path)
    del v["prometheus_network_subnet"]
    r = run_steps(tmp_path, ["validate"], v, SECRETS)
    assert r.returncode != 0 and "network_subnet" in r.stdout + r.stderr


def test_an_excluded_host_is_not_a_target(tmp_path):
    r = render(tmp_path, prometheus_node_exporter_exclude=[HOSTS[0]])
    assert r.returncode == 0, r.stdout + r.stderr
    nodes = yaml.safe_load((tmp_path / "data/config/generated/node_targets.yml").read_text())
    assert HOSTS[0] not in [n["labels"]["host"] for n in nodes] and len(nodes) == len(HOSTS) - 1


def test_a_host_the_registry_lacks_cannot_be_excluded(tmp_path):
    r = render(tmp_path, prometheus_node_exporter_exclude=["old-lab-host"])
    assert r.returncode != 0 and "names no registry host" in r.stdout + r.stderr


def test_the_configuration_carries_the_retention_and_the_generated_lists(tmp_path):
    r = render(tmp_path, prometheus_retention_time="45d", prometheus_retention_size="20GB")
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "data/config/prometheus.yml").read_text())
    assert cfg["storage"]["tsdb"]["retention"] == {"time": "45d", "size": "20GB"}
    assert cfg["scrape_config_files"] == ["/etc/prometheus/generated/scrape_configs.yml"]
    node = next(j for j in cfg["scrape_configs"] if j["job_name"] == "node")
    assert node["file_sd_configs"] == [{"files": ["/etc/prometheus/generated/node_targets.yml"]}]
    assert cfg["rule_files"] == ["/etc/prometheus/rules.yml"]


def test_the_default_retention_is_thirty_days_without_a_size_cap(tmp_path):
    assert render(tmp_path).returncode == 0
    cfg = yaml.safe_load((tmp_path / "data/config/prometheus.yml").read_text())
    assert cfg["storage"]["tsdb"]["retention"] == {"time": "30d"}


def test_the_four_default_rules_use_the_settings(tmp_path):
    r = render(
        tmp_path,
        prometheus_alert_disk_used_percent=85,
        prometheus_alert_memory_available_percent=15,
        prometheus_alert_target_down_for="20m",
    )
    assert r.returncode == 0, r.stdout + r.stderr
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    by = {
        x["alert"]: x
        for g in rules["groups"]
        if g["name"] == "hnx-default"
        for x in g["rules"]
        if "alert" in x
    }
    assert sorted(by) == [
        "DiskAlmostFull", "FilesystemReadOnly", "HostRebootRequired", "MemoryPressure", "NoTargets",
        "TargetDown", "UpsCheckStale", "UpsLowBattery", "UpsMonitorDown", "UpsOnBattery",
        "UpsReplaceBattery", "UpsUnreadable", "Watchdog",
    ]  # fmt: skip
    assert by["TargetDown"]["for"] == "20m" and by["TargetDown"]["expr"] == "up == 0"
    assert "> 85" in by["DiskAlmostFull"]["expr"]
    assert "< 15" in by["MemoryPressure"]["expr"]
    assert by["FilesystemReadOnly"]["expr"] == "node_filesystem_readonly == 1"
    assert "{{ $labels.instance }}" in by["MemoryPressure"]["annotations"]["summary"]
    # LL-564: the HostRebootRequired rule has the right expression, window, severity and label
    assert by["HostRebootRequired"]["expr"] == "host_reboot_required == 1"
    assert by["HostRebootRequired"]["for"] == "24h"
    assert by["HostRebootRequired"]["labels"] == {"severity": "warning"}
    assert "{{ $labels.guest }}" in by["HostRebootRequired"]["annotations"]["summary"]


def test_a_deliberate_read_only_mount_can_be_left_out_of_the_rule(tmp_path):
    r = render(tmp_path, prometheus_alert_readonly_ignore="/boot/efi|/mnt/media")
    assert r.returncode == 0, r.stdout + r.stderr
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    by = {x["alert"]: x for g in rules["groups"] for x in g["rules"] if "alert" in x}
    assert (
        by["FilesystemReadOnly"]["expr"]
        == 'node_filesystem_readonly{mountpoint!~"/boot/efi|/mnt/media"} == 1'
    )


def test_the_scrape_credential_is_written_group_readable_and_removed_when_unnamed(tmp_path):
    r = render(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    cred = tmp_path / "data" / SCRAPE_FILE
    assert cred.read_text() == SCRAPE_PASSWORD + "\n"
    assert oct(cred.stat().st_mode & 0o777) == "0o640"
    # the registry stops naming it: the file goes, and so does nothing else
    doc = yaml.safe_load(REGISTRY.read_text())
    del doc["services"][AUTH_ROW]["metrics"]["auth"]
    reg = tmp_path / "services.yml"
    reg.write_text(yaml.safe_dump(doc))
    r = run_steps(tmp_path, RENDER, pvars(tmp_path, prometheus_registry=str(reg)), SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not cred.exists()
    assert (tmp_path / "data/config/prometheus.yml").exists()


def test_a_second_run_changes_nothing(tmp_path):
    assert render(tmp_path).returncode == 0
    again = render(tmp_path)
    assert again.returncode == 0, again.stdout + again.stderr
    assert "changed=0" in again.stdout, again.stdout


# ----------------------------------------------------------------------------- the site's own rule files


def _site_rules(tmp_path: Path, name="nightly.rules.yml", text=None) -> Path:
    f = tmp_path / "site" / name
    f.parent.mkdir(exist_ok=True)
    f.write_text(
        text
        or "groups:\n  - name: nightly\n    rules:\n      - alert: NightlyJobStale\n        expr: vector(time()) > 0\n"
    )
    return f


def test_no_site_rule_files_by_default(tmp_path):
    assert render(tmp_path).returncode == 0
    cfg = yaml.safe_load((tmp_path / "data/config/prometheus.yml").read_text())
    assert cfg["rule_files"] == ["/etc/prometheus/rules.yml"]
    assert not (tmp_path / "data/config/extra-rules").exists()


def test_a_site_rule_file_is_installed_named_and_removed_again(tmp_path):
    rules = _site_rules(tmp_path)
    r = render(tmp_path, prometheus_extra_rule_files=[str(rules)])
    assert r.returncode == 0, r.stdout + r.stderr
    installed = tmp_path / "data/config/extra-rules/nightly.rules.yml"
    assert installed.read_text() == rules.read_text()
    cfg = yaml.safe_load((tmp_path / "data/config/prometheus.yml").read_text())
    assert cfg["rule_files"] == [
        "/etc/prometheus/rules.yml",
        "/etc/prometheus/extra-rules/nightly.rules.yml",
    ]
    again = render(tmp_path, prometheus_extra_rule_files=[str(rules)])
    assert "changed=0" in again.stdout, again.stdout
    r = render(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not installed.exists()
    assert yaml.safe_load((tmp_path / "data/config/prometheus.yml").read_text())["rule_files"] == [
        "/etc/prometheus/rules.yml"
    ]


def test_a_rule_file_promtool_refuses_is_not_installed_or_named(tmp_path):
    fake_docker = tmp_path / "bin" / "docker"
    fake_docker.parent.mkdir()
    # stands for `docker run -i ... promtool check rules`: refuses a rule file on stdin that holds BROKEN
    fake_docker.write_text(
        '#!/bin/sh\ncase " $* " in *" check rules "*) ! grep -q BROKEN; exit;; esac\nexit 2\n'
    )
    fake_docker.chmod(0o755)
    env = {**SECRETS, "PATH": f"{fake_docker.parent}:{os.environ['PATH']}"}
    good = _site_rules(tmp_path)
    bad = _site_rules(tmp_path, "broken.rules.yml", "BROKEN\n")
    over = {
        "prometheus_validate_with_docker": True,
        "prometheus_extra_rule_files": [str(good), str(bad)],
    }
    r = run_steps(tmp_path, RENDER, pvars(tmp_path, **over), env)
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "data/config/extra-rules").exists()  # not even the good one
    assert not (tmp_path / "data/config/prometheus.yml").exists()
    over["prometheus_extra_rule_files"] = [str(good)]
    r = run_steps(tmp_path, RENDER, pvars(tmp_path, **over), env)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "bad", ["relative.rules.yml", "/srv/no/such/file.yml", "not-a-list", "twice", "wrong-suffix"]
)
def test_a_site_rule_file_setting_that_is_not_a_list_of_distinct_yml_paths_is_refused(
    tmp_path, bad
):
    rules = _site_rules(tmp_path)
    value = {
        "not-a-list": str(rules),
        "twice": [str(rules), str(rules)],
        "wrong-suffix": [str(_site_rules(tmp_path, "r.txt"))],
    }.get(bad, [bad])
    r = run_steps(
        tmp_path, ["validate"], pvars(tmp_path, prometheus_extra_rule_files=value), SECRETS
    )
    assert r.returncode != 0, r.stdout
    assert "prometheus_extra_rule_files" in r.stdout, r.stdout


CRASH_LOOPING = (
    "increase(hw_container_restarts_total[30m]) >= 3 and on (instance, container) "
    "(hw_container_uptime_seconds < 300 or hw_container_healthy == 0 or hw_container_running == 0 "
    "or count_over_time((increase(hw_container_restarts_total[10m]) > 0)[30m:1m]) > 15)"
)
RESTARTING_REPEATEDLY = (
    "increase(hw_container_restarts_total[3h]) >= 3 and on (instance, container) "
    "count_over_time((increase(hw_container_restarts_total[10m]) > 0)[3h:1m]) > 15"
)


# ----------------------------------------------------------------------------- the product's own checks


def _promtool(tmp_path: Path, *args: str, mounts: dict[Path, str]):
    docker = require_tool("docker")
    cmd = [docker, "run", "--rm", "--entrypoint", "promtool"]
    for src, dst in mounts.items():
        cmd += ["-v", f"{src}:{dst}:ro"]
    return subprocess.run([*cmd, IMAGE, *args], capture_output=True, text=True, timeout=300)


def test_the_rendered_configuration_passes_promtool(tmp_path):
    require_tool("docker")
    assert render(tmp_path).returncode == 0
    data = tmp_path / "data"
    for p in data.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)  # the container's promtool runs as another user
    data.chmod(0o755)
    r = _promtool(
        tmp_path,
        "check", "config", "/etc/prometheus/prometheus.yml",
        mounts={data / "config": "/etc/prometheus",
                data / "scrape-credentials": "/etc/hnx/scrape-credentials"},
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SUCCESS" in r.stdout


def _restart_series() -> str:
    """One container a host, a sample a minute for 75 minutes: restarts, uptime, health, running."""
    minutes = range(75)
    cases = {
        # a guest restarts: the service is up before its database, 8 restarts in 30 seconds, then healthy
        "night": (lambda m: 8 if m >= 3 else 0, lambda m: 33000 + 60 * m if m < 3 else max(0, 60 * (m - 4)),
                  lambda m: "_" if m in (3, 4) else 1),  # no health series while it starts
        "nocheck": (lambda m: 8 if m >= 3 else 0, lambda m: 33000 + 60 * m if m < 3 else max(0, 60 * (m - 4)), None),
        # the runtime's longest pause, a minute between tries; no healthcheck
        "fast": (lambda m: m + 1 if m >= 2 else 0, lambda m: 30, None),
        "every5": (lambda m: m // 5, lambda m: 60 * (m % 5), lambda m: 1),
        "slow20": (lambda m: m // 20, lambda m: 60 * (m % 20), lambda m: 1),
        # a burst that ended with the container up and failing its healthcheck
        "stuck": (lambda m: 8 if m >= 3 else 0, lambda m: 1000 + 60 * m, lambda m: 0),
    }  # fmt: skip
    lines = []
    for host, (restarts, uptime, healthy) in cases.items():
        families = {"restarts_total": restarts, "uptime_seconds": uptime, "healthy": healthy,
                    "running": lambda m: 1}  # fmt: skip
        for family, value in families.items():
            if value is not None:
                series = f'hw_container_{family}{{instance="{host}", container="app"}}'
                values = " ".join(str(value(m)) for m in minutes)
                lines.append(f"      - {{series: '{series}', values: '{values}'}}")
    return "\n".join(lines)


def _restart_expectations() -> str:
    """At each instant, exactly these hosts have the alert firing."""
    loop, slow = "ContainerCrashLooping", "ContainerRestartingRepeatedly"
    expected = [
        (loop, 9, []),
        (loop, 12, ["fast", "stuck"]),
        (loop, 30, ["every5", "fast", "stuck"]),
        (loop, 70, ["every5", "fast"]),
        (slow, 12, []),
        (slow, 30, ["every5", "fast"]),
        (slow, 59, ["every5", "fast"]),
        (slow, 61, ["every5", "fast", "slow20"]),
    ]
    lines = []
    for name, minute, hosts in expected:
        expr = f'count by (instance) (ALERTS{{alertname="{name}", alertstate="firing"}})'
        samples = ", ".join(f"{{labels: '{{instance=\"{h}\"}}', value: 1}}" for h in hosts)
        lines += [
            f"      - expr: '{expr}'",
            f"        eval_time: {minute}m",
            f"        exp_samples: [{samples}]",
        ]
    return "\n".join(lines)


def test_a_burst_of_restarts_that_ended_rings_nothing_and_a_loop_still_rings(tmp_path):
    require_tool("docker")
    assert render(tmp_path).returncode == 0
    work = tmp_path / "rules"
    work.mkdir()
    shutil.copy(tmp_path / "data/config/rules.yml", work / "rules.yml")
    (work / "tests.yml").write_text(
        "rule_files: [/etc/prometheus/rules.yml]\nevaluation_interval: 1m\ntests:\n"
        f"  - interval: 1m\n    input_series:\n{_restart_series()}\n"
        f"    promql_expr_test:\n{_restart_expectations()}\n"
    )
    for p in (work, work / "rules.yml", work / "tests.yml"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = _promtool(
        tmp_path,
        "test", "rules", "/work/tests.yml",
        mounts={work / "rules.yml": "/etc/prometheus/rules.yml", work / "tests.yml": "/work/tests.yml"},
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr


RULE_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a target that is down for the whole window fires; one that came back does not
    interval: 1m
    input_series:
      - {series: 'up{job="node", instance="a"}', values: '0x15'}
      - {series: 'up{job="node", instance="b"}', values: '0x5 1x10'}
    alert_rule_test:
      - eval_time: 12m
        alertname: TargetDown
        exp_alerts:
          - exp_labels: {severity: critical, job: node, instance: a}
            exp_annotations: {summary: "node target a has been unreachable"}
  - name: a disk over the threshold fires, one under it does not
    interval: 1m
    input_series:
      - {series: 'node_filesystem_size_bytes{instance="a", mountpoint="/"}', values: '100x20'}
      - {series: 'node_filesystem_avail_bytes{instance="a", mountpoint="/"}', values: '5x20'}
      - {series: 'node_filesystem_size_bytes{instance="b", mountpoint="/"}', values: '100x20'}
      - {series: 'node_filesystem_avail_bytes{instance="b", mountpoint="/"}', values: '50x20'}
    alert_rule_test:
      - eval_time: 15m
        alertname: DiskAlmostFull
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, mountpoint: "/"}
            exp_annotations: {summary: "a / is over 90% full"}
  - name: a read-only filesystem fires
    interval: 1m
    input_series:
      - {series: 'node_filesystem_readonly{instance="a", mountpoint="/data"}', values: '1x10'}
      - {series: 'node_filesystem_readonly{instance="b", mountpoint="/"}', values: '0x10'}
    alert_rule_test:
      - eval_time: 5m
        alertname: FilesystemReadOnly
        exp_alerts:
          - exp_labels: {severity: critical, instance: a, mountpoint: "/data"}
            exp_annotations: {summary: "a /data is mounted read-only"}
  - name: an empty host target list fires, a scraped one does not
    interval: 1m
    input_series:
      - {series: 'up{job="other", instance="a"}', values: '1x20'}
    alert_rule_test:
      - eval_time: 15m
        alertname: NoTargets
        exp_alerts:
          - exp_labels: {severity: critical, job: node}
            exp_annotations: {summary: "no host target is being scraped: the generated target list is empty or was not loaded"}
  - name: a host short of memory fires, one with enough does not
    interval: 1m
    input_series:
      - {series: 'node_memory_MemTotal_bytes{instance="a"}', values: '1000x20'}
      - {series: 'node_memory_MemAvailable_bytes{instance="a"}', values: '50x20'}
      - {series: 'node_memory_MemTotal_bytes{instance="b"}', values: '1000x20'}
      - {series: 'node_memory_MemAvailable_bytes{instance="b"}', values: '500x20'}
    alert_rule_test:
      - eval_time: 15m
        alertname: MemoryPressure
        exp_alerts:
          - exp_labels: {severity: warning, instance: a}
            exp_annotations: {summary: "a has under 10% of its memory available"}
  - name: a host on UPS battery fires, one on mains does not
    interval: 1m
    input_series:
      - {series: 'nut_ups_on_battery{instance="a", ups="u"}', values: '0 0 1x20'}
      - {series: 'nut_ups_on_battery{instance="b", ups="u"}', values: '0x20'}
    alert_rule_test:
      - eval_time: 10m
        alertname: UpsOnBattery
        exp_alerts:
          - exp_labels: {severity: critical, instance: a, ups: u}
            exp_annotations: {summary: "a is running on UPS battery (mains lost); a clean shutdown follows at low battery"}
  - name: a failed shutdown monitor fires, a running one does not
    interval: 1m
    input_series:
      - {series: 'nut_monitor_active{instance="a"}', values: '0x20'}
      - {series: 'nut_monitor_active{instance="b"}', values: '1x20'}
    alert_rule_test:
      - eval_time: 10m
        alertname: UpsMonitorDown
        exp_alerts:
          - exp_labels: {severity: critical, instance: a}
            exp_annotations: {summary: "a nut-monitor (the UPS shutdown controller) is not running: no automatic shutdown on power loss"}
  - name: replace battery fires only after two hours, and a UPS without the flag never does
    interval: 1m
    input_series:
      - {series: 'nut_ups_replace_battery{instance="a", ups="u"}', values: '0 1x200'}
      - {series: 'nut_ups_replace_battery{instance="b", ups="u"}', values: '0x200'}
    alert_rule_test:
      - eval_time: 60m
        alertname: UpsReplaceBattery
        exp_alerts: []
      - eval_time: 150m
        alertname: UpsReplaceBattery
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, ups: u}
            exp_annotations: {summary: "a UPS reports replace battery (RB): its pack no longer holds its rated runtime"}
  - name: low battery fires at once, and a host with no UPS metrics never fires a UPS rule
    interval: 1m
    input_series:
      - {series: 'nut_ups_low_battery{instance="a", ups="u"}', values: '0 1x5'}
      - {series: 'node_memory_MemTotal_bytes{instance="c"}', values: '1000x20'}
    alert_rule_test:
      - eval_time: 3m
        alertname: UpsLowBattery
        exp_alerts:
          - exp_labels: {severity: critical, instance: a, ups: u}
            exp_annotations: {summary: "a UPS reports low battery: the host is shutting down"}
      - eval_time: 10m
        alertname: UpsUnreadable
        exp_alerts: []
  - name: stale ingest events fire, none do not
    interval: 1m
    input_series:
      - {series: 'hnx_intel_ingest_events_stale{instance="a"}', values: '2x10'}
      - {series: 'hnx_intel_ingest_events_stale{instance="b"}', values: '0x10'}
    alert_rule_test:
      - eval_time: 5m
        alertname: IntelIngestBehind
        exp_alerts:
          - exp_labels: {severity: warning, instance: a}
            exp_annotations: {summary: "a indicator ingest: 2 event(s) still unread after more than two finished runs"}
  - name: a first pass that records no event for two days fires, a moving or finished one does not
    interval: 1m
    input_series:
      - {series: 'hnx_intel_ingest_first_pass_done{instance="a"}', values: '0x3660'}
      - {series: 'hnx_intel_ingest_first_pass_done{instance="b"}', values: '0x3660'}
      - {series: 'hnx_intel_ingest_first_pass_done{instance="c"}', values: '1x3660'}
      - {series: 'hnx_intel_ingest_last_recorded_timestamp_seconds{instance="a"}', values: '0x3660'}
      - {series: 'hnx_intel_ingest_last_recorded_timestamp_seconds{instance="b"}', values: '172800x3660'}
      - {series: 'hnx_intel_ingest_last_recorded_timestamp_seconds{instance="c"}', values: '0x3660'}
    alert_rule_test:
      - eval_time: 60h
        alertname: IntelIngestFirstPassStuck
        exp_alerts:
          - exp_labels: {severity: warning, instance: a}
            exp_annotations: {summary: "a indicator ingest: the first pass over all events has read none in two days (the unit's journal)"}
  - name: an ingest that last finished over two days ago fires, a younger one does not
    interval: 1m
    input_series:
      - {series: 'hnx_intel_ingest_last_finished_timestamp_seconds{instance="a"}', values: '0x3660'}
      - {series: 'hnx_intel_ingest_last_finished_timestamp_seconds{instance="b"}', values: '172800x3660'}
    alert_rule_test:
      - eval_time: 60h
        alertname: IntelIngestStale
        exp_alerts:
          - exp_labels: {severity: warning, instance: a}
            exp_annotations: {summary: "a indicator ingest: no finished run in two days, or no metrics at all (the unit's journal; node_exporter's textfile directory)"}
  - name: a retro hunt run with a sighting fires, one with none does not
    interval: 1m
    input_series:
      - {series: 'hnx_retro_sightings_last_run{instance="a"}', values: '3x10'}
      - {series: 'hnx_retro_sightings_last_run{instance="b"}', values: '0x10'}
    alert_rule_test:
      - eval_time: 5m
        alertname: RetroHuntSighting
        exp_alerts:
          - exp_labels: {severity: warning, instance: a}
            exp_annotations: {summary: "a retro hunt: 3 sighting(s) in the last run; read retro.sighting in the lake (found later, not caught at the time)"}
  - name: a gate that fails open fires, also on its first count; a quiet one does not
    interval: 1m
    input_series:
      - {series: 'hnx_decide_asks_total{instance="a", question="q", result="let_through"}', values: '0x5 1x10'}
      - {series: 'hnx_decide_asks_total{instance="b", question="q", result="let_through"}', values: '0x15'}
      - {series: 'hnx_decide_asks_total{instance="c", question="q", result="let_through"}', values: '_x5 1x10'}
    alert_rule_test:
      - eval_time: 10m
        alertname: DecideGateFailedOpen
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, question: q, result: let_through}
            exp_annotations: {summary: "a decision question q failed open: an item went through with no answer (hnx_decide_fallthrough_total has the reason)"}
          - exp_labels: {severity: warning, instance: c, question: q, result: let_through}
            exp_annotations: {summary: "c decision question q failed open: an item went through with no answer (hnx_decide_fallthrough_total has the reason)"}
  - name: an old fail-open count stays quiet, also after a scrape gap; a first and a later one fire
    interval: 1m
    input_series:
      - {series: 'hnx_decide_asks_total{instance="old", question="q", result="let_through"}', values: '3x200'}
      - {series: 'hnx_decide_asks_total{instance="gap", question="q", result="let_through"}', values: '3x60 _x70 3x70'}
      - {series: 'hnx_decide_asks_total{instance="first", question="q", result="let_through"}', values: '_x130 1x70'}
      - {series: 'hnx_decide_asks_total{instance="later", question="q", result="let_through"}', values: '0x130 1x70'}
    alert_rule_test:
      - eval_time: 135m
        alertname: DecideGateFailedOpen
        exp_alerts:
          - exp_labels: {severity: warning, instance: first, question: q, result: let_through}
            exp_annotations: {summary: "first decision question q failed open: an item went through with no answer (hnx_decide_fallthrough_total has the reason)"}
          - exp_labels: {severity: warning, instance: later, question: q, result: let_through}
            exp_annotations: {summary: "later decision question q failed open: an item went through with no answer (hnx_decide_fallthrough_total has the reason)"}
  - name: asks that no model answered fire; unsure models and too few asks do not
    interval: 5m
    input_series:
      - {series: 'hnx_decide_asks_total{instance="a", question="q", result="person"}', values: '0+1x30'}
      - {series: 'hnx_decide_fallthrough_total{instance="a", question="q", tier="fallback", reason="error"}', values: '0+1x30'}
      - {series: 'hnx_decide_asks_total{instance="b", question="q", result="person"}', values: '0+1x30'}
      - {series: 'hnx_decide_fallthrough_total{instance="b", question="q", tier="fallback", reason="low-confidence"}', values: '0+1x30'}
      - {series: 'hnx_decide_asks_total{instance="c", question="q", result="let_through"}', values: '0x20 2x10'}
      - {series: 'hnx_decide_fallthrough_total{instance="c", question="q", tier="fallback", reason="timeout"}', values: '0x20 2x10'}
    alert_rule_test:
      - eval_time: 2h
        alertname: DecideGateNobodyAnswers
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, question: q}
            exp_annotations: {summary: "a decision question q: most asks of the last hour got no answer because a model failed or timed out (hnx_decide_fallthrough_total has the reason)"}
  - name: a question mostly answered by the fallback fires; one mostly answered fast does not
    interval: 5m
    input_series:
      - {series: 'hnx_decide_asks_total{instance="a", question="q", result="fallback"}', values: '0+2x40'}
      - {series: 'hnx_decide_asks_total{instance="a", question="q", result="fast"}', values: '0+1x40'}
      - {series: 'hnx_decide_asks_total{instance="b", question="q", result="fallback"}', values: '0+1x40'}
      - {series: 'hnx_decide_asks_total{instance="b", question="q", result="fast"}', values: '0+2x40'}
    alert_rule_test:
      - eval_time: 3h
        alertname: DecideGateMostlyFallback
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, question: q}
            exp_annotations: {summary: "a decision question q: most answers of the last day came from the fallback role (hnx_decide_fallthrough_total has the reason)"}
  - name: a reboot pending for over the window fires, a cleared one does not, and a host that flipped back to 0 recently does not
    interval: 1m
    input_series:
      # 25 hours of 1 (1500 1-minute samples), past the 24h window
      - {series: 'host_reboot_required{instance="a", guest="core-host"}', values: '1x1500'}
      # 25 hours of 0 (never pending)
      - {series: 'host_reboot_required{instance="b", guest="apps-host"}', values: '0x1500'}
      # pending for 10h then cleared for the rest: no streak reaches 24h
      - {series: 'host_reboot_required{instance="c", guest="edge-host"}', values: '1x600 0x900'}
    alert_rule_test:
      - eval_time: 25h
        alertname: HostRebootRequired
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, guest: core-host}
            exp_annotations: {summary: "core-host has had a reboot pending for over 24h: nothing restarts it by itself, the operator decides when"}
"""


def test_the_real_promtool_reads_a_site_rule_file_from_stdin(tmp_path):
    docker = require_tool("docker")
    argv = [
        docker,
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--entrypoint",
        "promtool",
        IMAGE,
        "check",
        "rules",
    ]
    good = subprocess.run(
        argv, input=_site_rules(tmp_path).read_text(), capture_output=True, text=True, timeout=300
    )
    assert good.returncode == 0 and "1 rules found" in good.stdout, good.stdout + good.stderr
    bad = subprocess.run(
        argv,
        input="groups:\n  - name: x\n    rules:\n      - alert: X\n        expr: up ==\n",
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert bad.returncode != 0, bad.stdout


def test_the_default_rules_fire_on_what_they_should_and_not_on_what_they_should_not(tmp_path):
    require_tool("docker")
    assert render(tmp_path).returncode == 0
    work = tmp_path / "rules"
    work.mkdir()
    shutil.copy(tmp_path / "data/config/rules.yml", work / "rules.yml")
    (work / "tests.yml").write_text(RULE_TESTS)
    for p in (work, work / "rules.yml", work / "tests.yml"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = _promtool(
        tmp_path, "test", "rules", "/etc/prometheus/tests.yml", mounts={work: "/etc/prometheus"}
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SUCCESS" in r.stdout


# ----------------------------------------------------------------------------- the forwarder's record


def _record(tmp_path: Path, finished: str | None):
    d = tmp_path / "last-run"
    d.mkdir(exist_ok=True)
    rec = {"job": "timer:prometheus/alerts", "finished_at": finished, "running": finished is None}
    (d / "timer%3Aprometheus%2Falerts.json").write_text(json.dumps(rec))
    return d


def _forwarder(tmp_path: Path, d: Path, retries: int = 1, delay: int = 1):
    values = {
        "prometheus_last_run_dir": str(d),
        "prometheus_forwarder_read_retries": retries,
        "prometheus_forwarder_read_delay": delay,
    }
    return run_role(tmp_path, ROLE, "forwarder", values)


def _ago(seconds: int) -> str:
    """The host's own clock, as the role's check reads it."""
    out = subprocess.run(
        ["date", "-u", "-d", f"{seconds} seconds ago", "+%Y-%m-%dT%H:%M:%SZ"],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    return out.stdout.strip()


def test_health_passes_when_the_forwarder_finished_lately(tmp_path):
    r = _forwarder(tmp_path, _record(tmp_path, _ago(30)))
    assert r.returncode == 0, r.stdout + r.stderr


def test_a_forwarder_that_cannot_write_its_record_fails_health_visibly(tmp_path):
    """The unit ignores a failed last-run write (the - prefix), so a timer that runs but cannot
    write (ProtectSystem=strict without the directory) has no record: health must say so."""
    d = tmp_path / "last-run"
    d.mkdir()
    r = _forwarder(tmp_path, d)
    assert r.returncode != 0
    assert "no fresh last-run record" in r.stdout and "ReadWritePaths" in r.stdout


@pytest.mark.parametrize("finished", [None, "garbage"], ids=["never-finished", "malformed"])
def test_an_unfinished_or_malformed_record_fails_health(tmp_path, finished):
    r = _forwarder(tmp_path, _record(tmp_path, finished))
    assert r.returncode != 0 and "no fresh last-run record" in r.stdout


def _lines(cmd, env, cwd):
    """The lines of a program as it writes them, and then its exit code.  Through a terminal: ansible
    does not flush, so through a pipe all its lines can come at the end; PYTHONUNBUFFERED does not
    help an installed copy whose start line says ``python -E``."""
    main, side = pty.openpty()
    with subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=side, stderr=side, env=env, cwd=cwd
    ) as play:
        os.close(side)
        with open(main, encoding="utf-8", errors="replace") as said, contextlib.suppress(OSError):
            yield from said  # the end of a terminal is an error (EIO) on Linux
    yield play.returncode


def test_a_read_during_a_run_is_repeated_until_the_run_has_ended(tmp_path):
    """The record of a run under way has no finish time: health reads again, no false red."""
    d = _record(tmp_path, None)
    finished = {"job": "timer:prometheus/alerts", "finished_at": _ago(0), "running": False}
    values = {
        "prometheus_last_run_dir": str(d),
        "prometheus_forwarder_read_retries": 30,
        "prometheus_forwarder_read_delay": 1,
    }
    cmd, env = _invocation(tmp_path, ROLE, "forwarder", values)
    out = []
    for line in _lines(cmd, env, tmp_path):
        out.append(line)
        # the run "ends" only after a read has found it unfinished, however slow this machine is
        if "FAILED - RETRYING" in str(line) and not (d / ".ended").exists():
            (d / ".ended").write_text(json.dumps(finished))
            shutil.copy(d / ".ended", d / ".next")
            (d / ".next").replace(d / "timer%3Aprometheus%2Falerts.json")
    assert out.pop() == 0, "".join(out)
    assert (d / ".ended").exists(), "no read was repeated: nothing was shown"


def test_a_stale_record_fails_health(tmp_path):
    r = _forwarder(tmp_path, _record(tmp_path, _ago(3600)))
    assert r.returncode != 0 and "no fresh last-run record" in r.stdout


# ----------------------------------------------------------------------------- the dead-man heartbeat


def test_the_watchdog_rule_always_fires_and_carries_no_severity_that_pages(tmp_path):
    assert render(tmp_path).returncode == 0
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    by = {x["alert"]: x for g in rules["groups"] for x in g["rules"] if "alert" in x}
    assert by["Watchdog"]["expr"] == "vector(1)" and "for" not in by["Watchdog"]
    assert by["Watchdog"]["labels"]["severity"] == "none"


def _placement(tmp_path, notify_host=None):
    """A registry with both rows (the module's metrics row and the notify row) and the notify row
    on ``notify_host`` (None: as the example has it, on the same host as the metrics row)."""
    doc = yaml.safe_load(REGISTRY.read_text())
    if notify_host:
        doc["services"]["notify"]["host"] = notify_host
    path = tmp_path / "registry.yml"
    path.write_text(yaml.safe_dump(doc))
    return path


GETENT = """import json, sys
names = json.load(open(NAMES))
addrs = names.get(sys.argv[2])
if addrs is None:
    sys.exit(2)
for a in addrs:
    print(a + "      STREAM " + sys.argv[2])
"""
ELSEWHERE = str(load(REGISTRY).hosts["lake-core"].address)  # another host of the example lab


def _alerts(tmp_path, registry, resolves=None, **kw):
    """``resolves``: what the fake getent answers by name (default: the notify alias resolves to an
    address that is not this guest's)."""
    from rolerun import fake

    names = tmp_path / "names.json"
    names.write_text(
        json.dumps(
            resolves if resolves is not None else {"notify.svc.example.internal": [ELSEWHERE]}
        )
    )
    kw.setdefault(
        "prometheus_getent_cli",
        fake(tmp_path / "getent", GETENT.replace("NAMES", repr(str(names)))),
    )
    extra = pvars(
        tmp_path,
        prometheus_unit_dir=str(tmp_path / "units"),
        prometheus_notify_allow_plain_http=True,
        prometheus_notify_auth_file=str(tmp_path / "auth" / "token"),
        prometheus_notify_test_on_change=False,
        **kw,
    )
    extra["hnx_registry_file"] = str(registry)
    return run_role(tmp_path, ROLE, "alerts", extra, env=SECRETS, check=True)


def _outcome(out, task):
    """How the named task ended in the play's output: ok, skipping, fatal (or None: not reached)."""
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("TASK [") and task in line:
            for nxt in lines[i + 1 :]:
                if nxt.strip():
                    return nxt.split(":")[0].strip() if not nxt.startswith("[ERROR]") else "fatal"
    return None


def test_a_heartbeat_receiver_on_the_metrics_guest_is_refused(tmp_path):
    """The notify service on the metrics guest is watched by the thing it watches (LL-571)."""
    r = _alerts(tmp_path, _placement(tmp_path))
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "runs on this" in out and "LL-571" in out
    assert not (tmp_path / "state").exists()  # nothing was written before the refusal


ALIAS = "notify.svc.example.internal"


@pytest.mark.parametrize(
    "answer",
    [[GUEST], ["::1"], [__import__("socket").gethostbyname("localhost")], [ELSEWHERE, GUEST]],
    ids=["an alias of this guest", "loopback v6", "loopback v4", "one of several is this guest"],
)
def test_a_receiver_that_resolves_to_this_guest_is_refused_whatever_the_registry_says(
    tmp_path, answer
):
    r = _alerts(tmp_path, _placement(tmp_path, "lake-core"), resolves={ALIAS: answer})
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "runs on this" in out and "resolves to" in out


def test_a_receiver_that_does_not_resolve_is_refused_unless_accepted(tmp_path):
    reg = _placement(tmp_path, "lake-core")
    r = _alerts(tmp_path, reg, resolves={})
    assert r.returncode != 0 and "does not resolve" in r.stdout + r.stderr
    ok = _alerts(tmp_path, reg, resolves={}, prometheus_heartbeat_allow_unresolved=True)
    assert _outcome(ok.stdout + ok.stderr, "Refuse a receiver that does not resolve") == "skipping"


def test_the_refusal_is_lifted_by_turning_the_heartbeat_off(tmp_path):
    r = _alerts(tmp_path, _placement(tmp_path), prometheus_heartbeat_topic="")
    out = r.stdout + r.stderr
    assert _outcome(out, "Refuse a heartbeat receiver") == "skipping", out


def test_a_receiver_on_another_host_passes_the_placement_check(tmp_path):
    r = _alerts(tmp_path, _placement(tmp_path, "lake-core"))
    out = r.stdout + r.stderr
    assert _outcome(out, "Refuse a heartbeat receiver") == "ok", out


@pytest.mark.parametrize(
    "over",
    [
        {"prometheus_heartbeat_topic": "has space"},
        {"prometheus_heartbeat_topic": "homelabnext-alerts"},  # the alert topic itself
        {"prometheus_heartbeat_every_minutes": 0},
        {"prometheus_heartbeat_every_minutes": 61},
    ],
)
def test_a_malformed_heartbeat_setting_is_refused(tmp_path, over):
    r = render(tmp_path, **over)
    assert r.returncode != 0 and "prometheus: a registry id" in r.stdout + r.stderr


# ----------------------------------------------------------------------------- alert routes

WEBHOOK_REF = "secret:prometheus/gpu-repair-webhook-token"
WEBHOOK_TOKEN = "wh_fakefakefakefakefakefakefake1"
ROUTE_SECRETS = {**SECRETS, secret_env_name(WEBHOOK_REF): WEBHOOK_TOKEN}


def _route(**over):
    """The lab's GPU route (the README's example), with ``over`` applied (None deletes a key)."""
    route = {
        "name": "gpu",
        "match": {
            "label_regex": {"service": "^qwen4-"},
            "alertname_in": ["GpuLost", "GpuCountDropped", "LlmDecodeCollapsed"],
        },
        "topic": "gpu-critical",
        "priority": 5,
        "webhook_url": "https://repair.example.internal/trigger",
        "webhook_auth_ref": WEBHOOK_REF,
    }
    route.update(over)
    return {k: v for k, v in route.items() if v is not None}


def test_a_well_formed_alert_route_is_accepted(tmp_path):
    routes = [_route(), _route(name="held", hold=True)]
    r = run_steps(tmp_path, RENDER, pvars(tmp_path, prometheus_alert_routes=routes), ROUTE_SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "routes",
    [
        "gpu",
        [_route(), _route()],  # two routes of one name
        [_route(name="GPU Route")],
        [_route(name=None)],
        [_route(match=None)],
        [_route(match={})],
        [_route(match={"alertname_in": [], "label_regex": {}})],
        [_route(match={"alertname_in": "GpuLost"})],
        [_route(match={"alertname_in": ["Gpu Lost"]})],
        [_route(match={"label_regex": {"bad label": "x"}})],
        [_route(match={"label_regex": {"service": ""}})],
        [_route(match={"alertname_in": ["GpuLost"], "severity": "critical"})],
        [_route(topic="")],
        [_route(topic=None)],
        [_route(topic="has space")],
        [_route(topic="hnx-heartbeat-metrics")],  # the heartbeat topic
        [_route(priority=0)],
        [_route(priority=6)],
        [_route(priority=None)],
        [_route(webhook_url="ftp://repair.example.internal/trigger")],
        [_route(webhook_url="repair.example.internal/trigger")],
        [_route(webhook_auth_ref=None)],
        [_route(webhook_auth_ref="plain-token-value")],
        [_route(webhook_every_minutes=0)],
        [_route(unknown_key=1)],
        [_route(hold="yes")],
    ],
    ids=lambda r: json.dumps(r)[:60],
)
def test_a_malformed_alert_route_is_refused(tmp_path, routes):
    r = run_steps(
        tmp_path, ["validate"], pvars(tmp_path, prometheus_alert_routes=routes), ROUTE_SECRETS
    )
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert "prometheus: alert route" in out or "prometheus_alert_routes" in out, out


def test_an_unset_webhook_secret_is_refused_by_name(tmp_path):
    r = run_steps(tmp_path, RENDER, pvars(tmp_path, prometheus_alert_routes=[_route()]), SECRETS)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "secret store has no value" in out and WEBHOOK_REF in out


def test_a_route_without_a_webhook_needs_no_token(tmp_path):
    route = _route(webhook_url=None, webhook_auth_ref=None)
    r = run_steps(tmp_path, RENDER, pvars(tmp_path, prometheus_alert_routes=[route]), SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_webhook_token_is_written_owner_only_and_removed_with_its_webhook(tmp_path):
    """The alerts step applied for real (units, systemctl and the last-run writer under tmp_path):
    the route's token goes where the forwarder reads it, 0600, and goes again when the route stops
    having a webhook; the rendered forwarder carries the route but never the token."""
    import grp

    from rolerun import fake

    names = tmp_path / "names.json"
    names.write_text(json.dumps({"notify.svc.example.internal": [ELSEWHERE]}))
    auth = tmp_path / "auth"
    (tmp_path / "units").mkdir()

    def apply(routes):
        extra = pvars(
            tmp_path,
            prometheus_unit_dir=str(tmp_path / "units"),
            prometheus_notify_allow_plain_http=True,
            prometheus_notify_auth_file=str(auth / "token"),
            prometheus_route_auth_dir=str(auth),
            prometheus_notify_test_on_change=False,
            prometheus_alert_script=str(tmp_path / "bin" / "prometheus-alert-notify"),
            prometheus_last_run_writer=str(tmp_path / "bin" / "hnx-last-run"),
            prometheus_last_run_dir=str(tmp_path / "last-run"),
            prometheus_last_run_group=grp.getgrgid(os.getgid()).gr_name,
            prometheus_systemctl_cli=fake(tmp_path / "systemctl", "print('enabled')"),
            prometheus_getent_cli=fake(
                tmp_path / "getent", GETENT.replace("NAMES", repr(str(names)))
            ),
            prometheus_alert_routes=routes,
        )
        extra["hnx_registry_file"] = str(_placement(tmp_path, "lake-core"))
        return run_role(tmp_path, ROLE, "alerts", extra, env=ROUTE_SECRETS)

    r = apply([_route()])
    assert r.returncode == 0, r.stdout + r.stderr
    token = auth / "prometheus-route-gpu.auth"
    assert token.read_text() == WEBHOOK_TOKEN + "\n"
    assert oct(token.stat().st_mode & 0o777) == "0o600"
    script = (tmp_path / "bin" / "prometheus-alert-notify").read_text()
    assert '"webhook_url": "https://repair.example.internal/trigger"' in script
    assert '"webhook_every": 1800' in script and WEBHOOK_TOKEN not in script
    compile(script, "prometheus-alert-notify", "exec")  # the rendered routes are valid Python
    r = apply([_route(webhook_url=None, webhook_auth_ref=None)])
    assert r.returncode == 0, r.stdout + r.stderr
    assert not token.exists() and (auth / "token").exists()


# ----------------------------------------------------------------------------- alert events

EVENT_REF = "secret:prometheus/event-intake-token"
EVENT_TOKEN = "ev_fakefakefakefakefakefakefake2"
EVENT_URL = "https://intake.example.internal/v1/events"
EVENT_SECRETS = {**SECRETS, secret_env_name(EVENT_REF): EVENT_TOKEN}


def test_events_are_off_by_default_and_need_no_token(tmp_path):
    r = run_steps(tmp_path, RENDER, pvars(tmp_path), SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr


def test_a_well_formed_events_setup_is_accepted_and_its_token_must_exist(tmp_path):
    kw = {
        "prometheus_event_intake_url": EVENT_URL,
        "prometheus_event_ignore_alertnames": ["AgentJobFailed", "EventBridge*", "Other"],
        "prometheus_event_max_per_run": 100,
    }
    r = run_steps(tmp_path, RENDER, pvars(tmp_path, **kw), EVENT_SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    r = run_steps(tmp_path, RENDER, pvars(tmp_path, **kw), SECRETS)  # the token is not in the store
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "secret store has no value" in out and EVENT_REF in out


@pytest.mark.parametrize(
    "bad",
    [
        {"prometheus_event_intake_url": "ftp://intake.example.internal/v1/events"},
        {"prometheus_event_intake_url": "https://user:pw@intake.example.internal/v1/events"},
        {"prometheus_event_intake_url": "intake.example.internal/v1/events"},
        {"prometheus_event_intake_auth_ref": "plain-token-value"},
        {"prometheus_event_source": "metrics"},
        {"prometheus_event_source": "svc:Metrics"},
        {"prometheus_event_ignore_alertnames": "AgentJobFailed"},
        {"prometheus_event_ignore_alertnames": ["Agent Job"]},
        {"prometheus_event_ignore_alertnames": ["*Failed"]},
        {"prometheus_event_max_per_run": 0},
        {"prometheus_event_max_per_run": 101},
    ],
    ids=lambda b: json.dumps(b)[:70],
)
def test_a_malformed_events_setting_is_refused(tmp_path, bad):
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path, **bad), EVENT_SECRETS)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "alert events settings" in out, out


def test_the_event_token_over_plain_http_needs_the_explicit_opt_in(tmp_path):
    plain = EVENT_URL.replace("https:", "http:")
    registry = _placement(tmp_path, "lake-core")
    refused = _alerts(tmp_path, registry, prometheus_event_intake_url=plain)
    out = refused.stdout + refused.stderr
    assert refused.returncode != 0 and "is plain http" in out
    assert not (tmp_path / "state").exists()  # nothing was written before the refusal


def test_the_event_token_is_written_owner_only_read_by_the_forwarder_and_removed_when_off(tmp_path):
    import grp

    from rolerun import fake

    names = tmp_path / "names.json"
    names.write_text(json.dumps({"notify.svc.example.internal": [ELSEWHERE]}))
    auth = tmp_path / "auth"
    (tmp_path / "units").mkdir()

    def apply(url):
        extra = pvars(
            tmp_path,
            prometheus_unit_dir=str(tmp_path / "units"),
            prometheus_notify_allow_plain_http=True,
            prometheus_notify_auth_file=str(auth / "token"),
            prometheus_event_auth_file=str(auth / "event-token"),
            prometheus_route_auth_dir=str(auth),
            prometheus_notify_test_on_change=False,
            prometheus_alert_script=str(tmp_path / "bin" / "prometheus-alert-notify"),
            prometheus_last_run_writer=str(tmp_path / "bin" / "hnx-last-run"),
            prometheus_last_run_dir=str(tmp_path / "last-run"),
            prometheus_last_run_group=grp.getgrgid(os.getgid()).gr_name,
            prometheus_systemctl_cli=fake(tmp_path / "systemctl", "print('enabled')"),
            prometheus_getent_cli=fake(
                tmp_path / "getent", GETENT.replace("NAMES", repr(str(names)))
            ),
            prometheus_event_intake_url=url,
        )
        extra["hnx_registry_file"] = str(_placement(tmp_path, "lake-core"))
        return run_role(tmp_path, ROLE, "alerts", extra, env=EVENT_SECRETS)

    r = apply(EVENT_URL)
    assert r.returncode == 0, r.stdout + r.stderr
    token = auth / "event-token"
    assert token.read_text() == EVENT_TOKEN + "\n"
    assert oct(token.stat().st_mode & 0o777) == "0o600"
    script = (tmp_path / "bin" / "prometheus-alert-notify").read_text()
    assert f'EVENT_URL = "{EVENT_URL}"' in script and EVENT_TOKEN not in script
    assert 'EVENT_IGNORE = ["AgentJobFailed", "EventBridge*"]' in script
    compile(script, "prometheus-alert-notify", "exec")
    r = apply("")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not token.exists() and (auth / "token").exists()
    assert 'EVENT_URL = ""' in (tmp_path / "bin" / "prometheus-alert-notify").read_text()


# ----------------------------------------------------------------------------- HTTP(S) probes

BLACKBOX_IMAGE = yaml.safe_load(
    (MODULE / "roles" / "prometheus" / "defaults" / "main.yml").read_text()
)["prometheus_blackbox_image"]


def _probe_expected() -> list:
    return generate(load(REGISTRY), ["prometheus"], {"probe_targets": {}})["prometheus"][
        "prometheus/probe_targets.yml"
    ]


def test_probes_are_off_by_default_nothing_probe_is_rendered(tmp_path):
    assert render(tmp_path).returncode == 0
    cfg = yaml.safe_load((tmp_path / "data/config/prometheus.yml").read_text())
    assert "probe" not in [j["job_name"] for j in cfg["scrape_configs"]]
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    assert "ProbeDown" not in {x.get("alert") for g in rules["groups"] for x in g["rules"]}
    assert not (tmp_path / "data/config/generated/probe_targets.yml").exists()


def test_probes_on_render_the_target_list_the_job_the_modules_and_the_rule(tmp_path):
    r = render(tmp_path, prometheus_probes_enabled=True)
    assert r.returncode == 0, r.stdout + r.stderr
    data = tmp_path / "data/config"
    # the installed list is exactly the generator's for this registry
    assert (data / "generated/probe_targets.yml").read_text() == _probe_expected()
    cfg = yaml.safe_load((data / "prometheus.yml").read_text())
    job = next(j for j in cfg["scrape_configs"] if j["job_name"] == "probe")
    assert job["metrics_path"] == "/probe"
    assert job["file_sd_configs"] == [{"files": ["/etc/prometheus/generated/probe_targets.yml"]}]
    assert {"source_labels": ["module"], "target_label": "__param_module"} in job["relabel_configs"]
    assert {"target_label": "__address__", "replacement": "blackbox:9115"} in job["relabel_configs"]
    rules = yaml.safe_load((data / "rules.yml").read_text())
    by = {x["alert"]: x for g in rules["groups"] for x in g["rules"] if "alert" in x}
    assert by["ProbeDown"]["expr"] == 'probe_success{job="probe"} == 0'
    assert by["ProbeDown"]["for"] == "5m" and by["ProbeDown"]["labels"]["severity"] == "critical"
    mods = yaml.safe_load((data / "blackbox/blackbox.yml").read_text())["modules"]
    assert set(mods) == {"http_edge", "http_2xx"}
    assert 502 not in mods["http_edge"]["http"]["valid_status_codes"]
    assert mods["http_edge"]["http"]["no_follow_redirects"] is True
    assert "insecure_skip_verify" not in (data / "blackbox/blackbox.yml").read_text()


def test_the_probe_exclusion_and_alert_window_are_settings(tmp_path):
    gone = sorted(e["labels"]["service"] for e in yaml.safe_load(_probe_expected()))[0]
    r = render(
        tmp_path,
        prometheus_probes_enabled=True,
        prometheus_probe_exclude=[gone],
        prometheus_alert_probe_down_for="7m",
    )
    assert r.returncode == 0, r.stdout + r.stderr
    got = yaml.safe_load((tmp_path / "data/config/generated/probe_targets.yml").read_text())
    assert gone not in {e["labels"]["service"] for e in got}
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    by = {x["alert"]: x for g in rules["groups"] for x in g["rules"] if "alert" in x}
    assert by["ProbeDown"]["for"] == "7m"


def test_a_service_without_a_metrics_path_is_left_out_of_the_scrape(tmp_path):
    def services(root):
        text = (root / "data/config/generated/scrape_configs.yml").read_text()
        jobs = yaml.safe_load(text)["scrape_configs"]
        return [j["static_configs"][0]["labels"]["service"] for j in jobs]

    (tmp_path / "all").mkdir()
    (tmp_path / "less").mkdir()
    assert render(tmp_path / "all").returncode == 0
    everything = services(tmp_path / "all")
    r = render(tmp_path / "less", prometheus_scrape_exclude=[everything[0]])
    assert r.returncode == 0, r.stdout + r.stderr
    assert services(tmp_path / "less") == everything[1:]


def test_turning_probes_off_again_removes_the_target_list(tmp_path):
    assert render(tmp_path, prometheus_probes_enabled=True).returncode == 0
    listing = tmp_path / "data/config/generated/probe_targets.yml"
    assert listing.exists()
    assert render(tmp_path).returncode == 0
    assert not listing.exists()


def test_a_second_run_with_probes_changes_nothing(tmp_path):
    assert render(tmp_path, prometheus_probes_enabled=True).returncode == 0
    again = render(tmp_path, prometheus_probes_enabled=True)
    assert again.returncode == 0, again.stdout + again.stderr
    assert "changed=0" in again.stdout, again.stdout


LAB_CA = "-----BEGIN CERTIFICATE-----\nTEST-LAB-CA\n-----END CERTIFICATE-----"


def _with_ca(tmp_path: Path, **kw):
    roots = tmp_path / "roots.pem"
    roots.write_text("-----BEGIN CERTIFICATE-----\nTEST-ROOT\n-----END CERTIFICATE-----\n")
    v = pvars(
        tmp_path,
        prometheus_probes_enabled=True,
        prometheus_probe_ca_ref="secret:prometheus/probe-ca",
        prometheus_probe_system_roots=str(roots),
        **kw,
    )
    return run_steps(tmp_path, RENDER, v, {**SECRETS, "HNX_SECRET_PROMETHEUS_PROBE_CA": LAB_CA})


def test_a_named_lab_ca_is_trusted_beside_the_system_roots(tmp_path):
    """Services on the lab's internal certificates are verified, not refused: both probe modules
    name one bundle of the system roots plus the lab CA (a public name still verifies); nothing is
    skipped, and a second run changes nothing."""
    r = _with_ca(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    bundle = (tmp_path / "data/config/blackbox/probe-ca.pem").read_text()
    assert bundle.index("TEST-ROOT") < bundle.index("TEST-LAB-CA")
    text = (tmp_path / "data/config/blackbox/blackbox.yml").read_text()
    mods = yaml.safe_load(text)["modules"]
    for m in ("http_edge", "http_2xx"):
        assert mods[m]["http"]["tls_config"] == {"ca_file": "/etc/blackbox/probe-ca.pem"}
    assert "insecure_skip_verify" not in text
    again = _with_ca(tmp_path)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def test_without_a_lab_ca_the_probes_use_the_system_roots(tmp_path):
    assert render(tmp_path, prometheus_probes_enabled=True).returncode == 0
    mods = yaml.safe_load((tmp_path / "data/config/blackbox/blackbox.yml").read_text())["modules"]
    assert all("tls_config" not in m["http"] for m in mods.values())
    assert not (tmp_path / "data/config/blackbox/probe-ca.pem").exists()


def test_a_probe_ca_that_is_not_a_secret_reference_is_refused(tmp_path):
    r = render(tmp_path, prometheus_probes_enabled=True, prometheus_probe_ca_ref="/etc/ca.pem")
    assert r.returncode != 0


def test_the_exporter_image_is_pinned_by_tag_and_a_full_digest():
    name, digest = BLACKBOX_IMAGE.split("@")
    assert ":" in name.rsplit("/", 1)[1] and not name.endswith(":latest")
    assert len(digest) == len("sha256:") + 64 and digest.startswith("sha256:")


def _first_main_probes(tmp_path):
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": pvars(
            tmp_path, prometheus_probes_enabled=True, prometheus_unit_dir=str(tmp_path / "units")
        ),
        "env": SECRETS,
    }


@first_run(_first_main_probes)
def test_the_compose_file_has_the_exporter_by_digest_read_only_and_unpublished(first):
    r, tmp_path = first
    assert "Resolve the notify endpoint" in r.stdout + r.stderr, r.stdout + r.stderr
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    svc = doc["services"]["blackbox"]
    assert svc["image"] == BLACKBOX_IMAGE
    assert svc["read_only"] is True and "ports" not in svc
    assert svc["cap_drop"] == ["ALL"]
    assert any(v.endswith("/etc/blackbox:ro") for v in svc["volumes"])
    assert doc["services"]["prometheus"]["image"] == IMAGE


@pytest.mark.parametrize(
    "over",
    [
        {"prometheus_probes_enabled": "maybe"},
        {"prometheus_probe_exclude": "idp"},
        {"prometheus_probe_exclude": ["Not A Row"]},
        {"prometheus_scrape_exclude": "idp"},
        {"prometheus_scrape_exclude": ["Not A Row"]},
        {"prometheus_probe_interval": "1h"},
        {"prometheus_probe_timeout": "0s"},
        {"prometheus_probe_timeout": "90s"},
        {"prometheus_probe_timeout": "10 seconds"},
        {"prometheus_alert_probe_down_for": "5 minutes"},
        {"prometheus_blackbox_image": "docker.io/prom/blackbox-exporter:latest"},
        {"prometheus_blackbox_mem_limit": "lots"},
    ],
    ids=lambda o: next(iter(o)) + "=" + str(next(iter(o.values()))),
)
def test_a_malformed_probe_setting_is_refused(tmp_path, over):
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path, **over), SECRETS)
    assert r.returncode != 0, r.stdout
    assert "prometheus: a registry id" in r.stdout, r.stdout


PROBE_RULE_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a probe that fails for the whole window fires, one that recovered or is new does not
    interval: 1m
    input_series:
      - {series: 'probe_success{job="probe", service="a", instance="https://a.example.internal/"}', values: '0x15'}
      - {series: 'probe_success{job="probe", service="b", instance="https://b.example.internal/"}', values: '0x3 1x12'}
      - {series: 'probe_success{job="probe", service="c", instance="https://c.example.internal/"}', values: '1x15'}
      # an LLM completion probe failing is LlmProbeFailed's, never a second ProbeDown for the same failure
      - {series: 'probe_success{job="llm-probe", role="main-reasoner", instance="main-reasoner"}', values: '0x15'}
    alert_rule_test:
      - eval_time: 3m
        alertname: ProbeDown
        exp_alerts: []
      - eval_time: 8m
        alertname: ProbeDown
        exp_alerts:
          - exp_labels: {severity: critical, job: probe, service: a, instance: "https://a.example.internal/"}
            exp_annotations: {summary: "a is down: the probe of https://a.example.internal/ has failed"}
      - eval_time: 12m
        alertname: ProbeDown
        exp_alerts:
          - exp_labels: {severity: critical, job: probe, service: a, instance: "https://a.example.internal/"}
            exp_annotations: {summary: "a is down: the probe of https://a.example.internal/ has failed"}
"""


JOB_RULE_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a job whose last run failed warns, across the gaps of its reruns; a successful one does not
    interval: 1m
    input_series:
      - {series: 'hw_job_last_run_ok{instance="a", exported_job="timer:m/j", unit="j.service"}', values: '0x5 _x5 0x5 _x5 0x20'}
      - {series: 'hw_job_last_run_ok{instance="b", exported_job="timer:m/j", unit="j.service"}', values: '1x40'}
    alert_rule_test:
      - eval_time: 10m
        alertname: JobLastRunFailed
        exp_alerts: []
      - eval_time: 30m
        alertname: JobLastRunFailed
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, exported_job: "timer:m/j", unit: j.service}
            exp_annotations: {summary: "a job timer:m/j failed on its last run (systemctl status j.service; journalctl -u j.service)"}
  - name: a job past its due time for an hour warns; not one due later, nor one in a metrics file that stopped, nor one that runs every minute
    interval: 1m
    input_series:
      - {series: 'hw_job_next_run_due_timestamp_seconds{instance="a", exported_job="timer:m/j", unit="j.service"}', values: '600x100'}
      - {series: 'hw_collector_last_run_timestamp_seconds{instance="a"}', values: '0+60x100'}
      - {series: 'hw_job_next_run_due_timestamp_seconds{instance="b", exported_job="timer:m/j", unit="j.service"}', values: '90000x100'}
      - {series: 'hw_collector_last_run_timestamp_seconds{instance="b"}', values: '0+60x100'}
      - {series: 'hw_job_next_run_due_timestamp_seconds{instance="c", exported_job="timer:m/j", unit="j.service"}', values: '600x100'}
      - {series: 'hw_collector_last_run_timestamp_seconds{instance="c"}', values: '0x100'}
      # every minute: the collector looked 50 s ago and the job was next due 20 s after that, so 30 s ago as of now
      - {series: 'hw_job_next_run_due_timestamp_seconds{instance="d", exported_job="timer:m/j", unit="j.service"}', values: '-30+60x100'}
      - {series: 'hw_collector_last_run_timestamp_seconds{instance="d"}', values: '-50+60x100'}
    alert_rule_test:
      - eval_time: 60m
        alertname: JobNotRunRecently
        exp_alerts: []
      - eval_time: 90m
        alertname: JobNotRunRecently
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, exported_job: "timer:m/j", unit: j.service}
            exp_annotations: {summary: "a job timer:m/j has not run since it was due 1h 20m 0s ago (systemctl list-timers; systemctl status j.service)"}
"""


CONTAINER_RULE_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a scaler-stopped AssemblyLine service container (no compose project) raises neither alert, for a day
    interval: 1h
    input_series:
      - {series: 'hw_container_should_run{instance="a", container="al_cape_1", app="assemblyline", privilege="service"}', values: '1x30'}
      - {series: 'hw_container_running{instance="a", container="al_cape_1", app="assemblyline", privilege="service"}', values: '0x30'}
      - {series: 'hw_container_healthy{instance="a", container="al_cape_1", app="assemblyline", privilege="service"}', values: '0x30'}
    alert_rule_test:
      - {eval_time: 25h, alertname: ContainerNotRunning, exp_alerts: []}
      - {eval_time: 25h, alertname: ContainerUnhealthy, exp_alerts: []}
  - name: a Compose container of AssemblyLine's labelled app and privilege is skipped too (the scope is the labels)
    interval: 1m
    input_series:
      - {series: 'hw_container_should_run{instance="a", container="al_x", project="assemblyline", service="x", app="assemblyline", privilege="service"}', values: '1x30'}
      - {series: 'hw_container_running{instance="a", container="al_x", project="assemblyline", service="x", app="assemblyline", privilege="service"}', values: '0x30'}
    alert_rule_test:
      - {eval_time: 20m, alertname: ContainerNotRunning, exp_alerts: []}
  - name: a stopped scaler (a Compose service) and an ordinary stopped Compose container page; an unhealthy Compose container warns
    interval: 1m
    input_series:
      - {series: 'hw_container_should_run{instance="a", container="assemblyline-scaler-1", project="assemblyline", service="scaler"}', values: '1x30'}
      - {series: 'hw_container_running{instance="a", container="assemblyline-scaler-1", project="assemblyline", service="scaler"}', values: '0x30'}
      - {series: 'hw_container_should_run{instance="a", container="web-1", project="shop", service="web"}', values: '1x30'}
      - {series: 'hw_container_running{instance="a", container="web-1", project="shop", service="web"}', values: '0x30'}
      - {series: 'hw_container_should_run{instance="a", container="db-1", project="shop", service="db"}', values: '1x30'}
      - {series: 'hw_container_running{instance="a", container="db-1", project="shop", service="db"}', values: '1x30'}
      - {series: 'hw_container_healthy{instance="a", container="db-1", project="shop", service="db"}', values: '0x30'}
    alert_rule_test:
      - eval_time: 20m
        alertname: ContainerNotRunning
        exp_alerts:
          - exp_labels: {severity: critical, instance: a, container: assemblyline-scaler-1, project: assemblyline, service: scaler}
            exp_annotations: {summary: "a container assemblyline-scaler-1 is not running although its restart policy keeps it up (docker ps -a, State and ExitCode in docker inspect assemblyline-scaler-1, its log); stopped on purpose? remove it (docker compose down)"}
          - exp_labels: {severity: critical, instance: a, container: web-1, project: shop, service: web}
            exp_annotations: {summary: "a container web-1 is not running although its restart policy keeps it up (docker ps -a, State and ExitCode in docker inspect web-1, its log); stopped on purpose? remove it (docker compose down)"}
      - eval_time: 20m
        alertname: ContainerUnhealthy
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, container: db-1, project: shop, service: db}
            exp_annotations: {summary: "a container db-1 fails its healthcheck (State.Health in docker inspect db-1, and its log)"}
  # Docker reports a stopped container as unhealthy: that is not a failing healthcheck
  - name: a stopped container that no restart policy keeps up raises nothing
    interval: 1m
    input_series:
      - {series: 'hw_container_should_run{instance="a", container="trial-1", project="shop", service="trial"}', values: '0x30'}
      - {series: 'hw_container_running{instance="a", container="trial-1", project="shop", service="trial"}', values: '0x30'}
      - {series: 'hw_container_healthy{instance="a", container="trial-1", project="shop", service="trial"}', values: '0x30'}
    alert_rule_test:
      - {eval_time: 20m, alertname: ContainerNotRunning, exp_alerts: []}
      - {eval_time: 20m, alertname: ContainerUnhealthy, exp_alerts: []}
  - name: a stopped container that should run is told once, as not running
    interval: 1m
    input_series:
      - {series: 'hw_container_should_run{instance="a", container="queue-1", project="shop", service="queue"}', values: '1x30'}
      - {series: 'hw_container_running{instance="a", container="queue-1", project="shop", service="queue"}', values: '0x30'}
      - {series: 'hw_container_healthy{instance="a", container="queue-1", project="shop", service="queue"}', values: '0x30'}
    alert_rule_test:
      - eval_time: 20m
        alertname: ContainerNotRunning
        exp_alerts:
          - exp_labels: {severity: critical, instance: a, container: queue-1, project: shop, service: queue}
            exp_annotations: {summary: "a container queue-1 is not running although its restart policy keeps it up (docker ps -a, State and ExitCode in docker inspect queue-1, its log); stopped on purpose? remove it (docker compose down)"}
      - {eval_time: 20m, alertname: ContainerUnhealthy, exp_alerts: []}
  # the rule leaves out what is known to be stopped, so a missing running series never silences it
  - name: an unhealthy container with no running series still warns
    interval: 1m
    input_series:
      - {series: 'hw_container_healthy{instance="a", container="cache-1", project="shop", service="cache"}', values: '0x30'}
    alert_rule_test:
      - eval_time: 20m
        alertname: ContainerUnhealthy
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, container: cache-1, project: shop, service: cache}
            exp_annotations: {summary: "a container cache-1 fails its healthcheck (State.Health in docker inspect cache-1, and its log)"}
  - name: a container of the same name stopped on another host does not silence a running unhealthy one
    interval: 1m
    input_series:
      - {series: 'hw_container_healthy{instance="a", container="api-1", project="shop", service="api"}', values: '0x30'}
      - {series: 'hw_container_running{instance="a", container="api-1", project="shop", service="api"}', values: '1x30'}
      - {series: 'hw_container_running{instance="b", container="api-1", project="shop", service="api"}', values: '0x30'}
    alert_rule_test:
      - eval_time: 20m
        alertname: ContainerUnhealthy
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, container: api-1, project: shop, service: api}
            exp_annotations: {summary: "a container api-1 fails its healthcheck (State.Health in docker inspect api-1, and its log)"}
"""


def test_the_container_rules_skip_scaler_managed_containers_and_still_page_the_scaler(tmp_path):
    """LL-770: al_cape_1 exited (0) for a day raises no alert; a stopped assemblyline-scaler-1 does."""
    require_tool("docker")
    assert render(tmp_path).returncode == 0
    work = tmp_path / "rules"
    work.mkdir()
    shutil.copy(tmp_path / "data/config/rules.yml", work / "rules.yml")
    (work / "tests.yml").write_text(CONTAINER_RULE_TESTS)
    for p in (work, work / "rules.yml", work / "tests.yml"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = _promtool(
        tmp_path, "test", "rules", "/etc/prometheus/tests.yml", mounts={work: "/etc/prometheus"}
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_scheduled_job_rules_fire_on_a_failed_and_an_overdue_job_only(tmp_path):
    require_tool("docker")
    assert render(tmp_path).returncode == 0
    work = tmp_path / "rules"
    work.mkdir()
    shutil.copy(tmp_path / "data/config/rules.yml", work / "rules.yml")
    (work / "tests.yml").write_text(JOB_RULE_TESTS)
    for p in (work, work / "rules.yml", work / "tests.yml"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = _promtool(
        tmp_path, "test", "rules", "/etc/prometheus/tests.yml", mounts={work: "/etc/prometheus"}
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_probedown_fires_after_five_minutes_and_clears_on_recovery(tmp_path):
    require_tool("docker")
    assert render(tmp_path, prometheus_probes_enabled=True).returncode == 0
    work = tmp_path / "rules"
    work.mkdir()
    shutil.copy(tmp_path / "data/config/rules.yml", work / "rules.yml")
    (work / "tests.yml").write_text(PROBE_RULE_TESTS)
    for p in (work, work / "rules.yml", work / "tests.yml"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = _promtool(
        tmp_path, "test", "rules", "/etc/prometheus/tests.yml", mounts={work: "/etc/prometheus"}
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_probe_configuration_passes_the_products_own_checks(tmp_path):
    docker = require_tool("docker")
    assert render(tmp_path, prometheus_probes_enabled=True).returncode == 0
    data = tmp_path / "data"
    for p in data.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    data.chmod(0o755)
    r = _promtool(
        tmp_path,
        "check", "config", "/etc/prometheus/prometheus.yml",
        mounts={data / "config": "/etc/prometheus",
                data / "scrape-credentials": "/etc/hnx/scrape-credentials"},
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    bb = subprocess.run(
        [docker, "run", "--rm", "-v", f"{data / 'config/blackbox'}:/etc/blackbox:ro",
         BLACKBOX_IMAGE, "--config.file=/etc/blackbox/blackbox.yml", "--config.check"],
        capture_output=True, text=True, timeout=300,
    )  # fmt: skip
    assert bb.returncode == 0, bb.stdout + bb.stderr


# ----------------------------------------------------------------------------- hardware, SNMP and LLM-probe rules
# (README "Hardware alerts", "SNMP polling", "Inference probes"): each rule fires on the series it is
# for, stays silent on the healthy twin, and the event rules clear once their window has passed.

ROLE_DEFAULTS = (
    Path(__file__).resolve().parents[2] / "modules/prometheus/roles/prometheus/defaults/main.yml"
)
COMMUNITY_ENV = "HNX_SECRET_PROMETHEUS_SNMP_COMMUNITY"
KEY_ENV = "HNX_SECRET_PROMETHEUS_GATEWAY_PROBE_KEY"
ON = {
    "prometheus_snmp_enabled": True,
    "prometheus_snmp_community_ref": "secret:prometheus/snmp-community",
    "prometheus_snmp_targets": [
        {"host": "edge-core", "modules": ["if_mib"], "watch_ports": "eth[0-4]"},
        {"host": "lake-core", "modules": ["if_mib", "nas_storage"], "watch_ports": "eth0"},
    ],
    "prometheus_probes_enabled": True,
    "prometheus_llm_probe_gateway": "llm-gateway",
    "prometheus_llm_probe_roles": ["main-reasoner"],
    "prometheus_llm_probe_key_ref": "secret:prometheus/gateway-probe-key",
}
ENV_ON = {
    **SECRETS,
    COMMUNITY_ENV: "-".join(["comm", "fake"]),
    KEY_ENV: "-".join(["sk", "fake", "probe"]),
}

HW_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a CPU over the critical line fires within its window and clears when it cools; a cool one never does
    interval: 1m
    input_series:
      - {series: 'node_hwmon_chip_names{instance="a", chip="pci0", chip_name="k10temp"}', values: '1x30'}
      - {series: 'node_hwmon_temp_celsius{instance="a", chip="pci0", sensor="temp1"}', values: '60x5 96x10 60x15'}
      - {series: 'node_hwmon_chip_names{instance="b", chip="pci0", chip_name="k10temp"}', values: '1x30'}
      - {series: 'node_hwmon_temp_celsius{instance="b", chip="pci0", sensor="temp1"}', values: '60x30'}
      - {series: 'node_hwmon_chip_names{instance="a", chip="nic", chip_name="bnxt_en"}', values: '1x30'}
      - {series: 'node_hwmon_temp_celsius{instance="a", chip="nic", sensor="temp1"}', values: '99x30'}
    alert_rule_test:
      - eval_time: 9m
        alertname: CpuTemperatureCritical
        exp_alerts:
          - exp_labels: {severity: critical, instance: a, chip: pci0}
            exp_annotations: {summary: "a CPU pci0 is at 96 C (critical over 92 C): check fans and cooling now"}
      - eval_time: 25m
        alertname: CpuTemperatureCritical
        exp_alerts: []
  - name: an NVMe drive hot for ten minutes warns
    interval: 1m
    input_series:
      - {series: 'node_hwmon_chip_names{instance="a", chip="nvme_nvme0", chip_name="nvme"}', values: '1x20'}
      - {series: 'node_hwmon_temp_celsius{instance="a", chip="nvme_nvme0", sensor="temp1"}', values: '75x20'}
      - {series: 'node_hwmon_temp_celsius{instance="a", chip="nvme_nvme0", sensor="temp2"}', values: '90x20'}
    alert_rule_test:
      - eval_time: 15m
        alertname: NvmeTemperatureHigh
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, chip: nvme_nvme0, sensor: temp1}
            exp_annotations: {summary: "a nvme_nvme0 composite temperature is 75 C (warning over 70 C)"}
  - name: a GPU spike over the cap is accepted; a sustained draw over it and a limit over it alert
    interval: 1m
    input_series:
      - {series: 'hw_gpu_power_watts{instance="g", gpu="0", bus="b0", driver="nvidia"}', values: '150 215 150x20'}
      - {series: 'hw_gpu_power_watts{instance="g", gpu="1", bus="b1", driver="nvidia"}', values: '230x20'}
      - {series: 'hw_gpu_power_limit_watts{instance="g", gpu="0", bus="b0", driver="nvidia"}', values: '200x20'}
      - {series: 'hw_gpu_power_limit_watts{instance="g", gpu="1", bus="b1", driver="nvidia"}', values: '250x20'}
    alert_rule_test:
      - eval_time: 10m
        alertname: GpuPowerOverCap
        exp_alerts:
          - exp_labels: {severity: warning, instance: g, gpu: "1", bus: b1, driver: nvidia}
            exp_annotations: {summary: "g GPU 1 (b1) has drawn 230 W for 5m, over the 200 W cap"}
      - eval_time: 15m
        alertname: GpuPowerCapNotApplied
        exp_alerts:
          - exp_labels: {severity: critical, instance: g, gpu: "1", bus: b1, driver: nvidia}
            exp_annotations: {summary: "g GPU 1 (b1) power limit is 250 W, over the 200 W cap: re-apply the cap"}
  - name: an energy-counter GPU gets a power series; a hot GPU fires critical
    interval: 1m
    input_series:
      - {series: 'hw_gpu_energy_joules_total{instance="x", gpu="0", bus="b", driver="xe"}', values: '0+12000x20'}
      - {series: 'hw_gpu_temperature_celsius{instance="x", gpu="0", bus="b", driver="xe"}', values: '50x3 95x10'}
    promql_expr_test:
      - expr: hw:gpu_power_watts
        eval_time: 10m
        exp_samples:
          - {labels: 'hw:gpu_power_watts{instance="x", gpu="0", bus="b", driver="xe"}', value: 200}
    alert_rule_test:
      - eval_time: 8m
        alertname: GpuTemperatureCritical
        exp_alerts:
          - exp_labels: {severity: critical, instance: x, gpu: "0", bus: b, driver: xe}
            exp_annotations: {summary: "x GPU 0 (b) is at 95 C (critical over 92 C): it is near its slowdown temperature"}
  - name: a card fallen off the bus fires GpuLost, GpuCountDropped and GpuDriverError, which clears after its window
    interval: 1m
    input_series:
      - {series: 'hw_gpu_count{instance="g", driver="nvidia"}', values: '3x10 2x50'}
      - {series: 'hw_gpu_pci_devices{instance="g", driver="nvidia"}', values: '3x60'}
      - {series: 'hw_gpu_lost{instance="g", driver="nvidia"}', values: '0x10 1x50'}
      - {series: 'hw_gpu_driver_errors_total{instance="g", driver="nvidia"}', values: '0x10 2x50'}
    alert_rule_test:
      - eval_time: 14m
        alertname: GpuLost
        exp_alerts:
          - exp_labels: {severity: critical, instance: g, driver: nvidia}
            exp_annotations: {summary: "g nvidia: 1 GPU(s) cannot be reached by the driver (lost, fallen off the bus or not bound)"}
      - eval_time: 17m
        alertname: GpuCountDropped
        exp_alerts:
          - exp_labels: {severity: critical, instance: g, driver: nvidia}
            exp_annotations: {summary: "g nvidia: only 2 GPU(s) are reachable, fewer than in the last day"}
      - eval_time: 12m
        alertname: GpuDriverError
        exp_alerts:
          - exp_labels: {severity: critical, instance: g, driver: nvidia}
            exp_annotations: {summary: "g nvidia driver reported a GPU fault in the kernel log (journalctl -k)"}
      - eval_time: 50m
        alertname: GpuDriverError
        exp_alerts: []
  - name: an inference host with no process on its GPUs fires; one that is not expected to compute does not
    interval: 1m
    input_series:
      - {series: 'hw_gpu_compute_processes{instance="g", host="gpu1", gpu="0", driver="nvidia"}', values: '1x5 0x20'}
      - {series: 'hw_gpu_compute_processes{instance="g", host="gpu1", gpu="1", driver="nvidia"}', values: '1x5 0x20'}
      - {series: 'hw_gpu_processes_expected{instance="g", driver="nvidia"}', values: '1x25'}
      - {series: 'hw_gpu_compute_processes{instance="h", host="gpu2", gpu="0", driver="xe"}', values: '0x25'}
    alert_rule_test:
      - eval_time: 20m
        alertname: GpuNotComputing
        exp_alerts:
          - exp_labels: {severity: critical, instance: g, host: gpu1, driver: nvidia}
            exp_annotations: {summary: "g no process is computing on its nvidia GPUs: the inference server fell back to the CPU or stopped"}
      - eval_time: 4m
        alertname: GpuNotComputing
        exp_alerts: []
  - name: pools - unhealthy, data errors and nearly full fire; a healthy pool does not
    interval: 1m
    input_series:
      - {series: 'hw_zfs_pool_healthy{instance="p", pool="tank"}', values: '0x20'}
      - {series: 'hw_zfs_pool_health_info{instance="p", pool="tank", health="DEGRADED"}', values: '1x20'}
      - {series: 'hw_zfs_pool_healthy{instance="p", pool="fast"}', values: '1x20'}
      - {series: 'hw_zfs_pool_health_info{instance="p", pool="fast", health="ONLINE"}', values: '1x20'}
      - {series: 'hw_zfs_pool_data_errors{instance="p", pool="fast"}', values: '1x20'}
      - {series: 'hw_zfs_pool_data_errors{instance="p", pool="tank"}', values: '0x20'}
      - {series: 'hw_zfs_pool_capacity_percent{instance="p", pool="fast"}', values: '90x20'}
      - {series: 'hw_zfs_pool_capacity_percent{instance="p", pool="tank"}', values: '10x20'}
    alert_rule_test:
      - eval_time: 5m
        alertname: PoolUnhealthy
        exp_alerts:
          - exp_labels: {severity: critical, instance: p, pool: tank, health: DEGRADED}
            exp_annotations: {summary: "p pool tank is DEGRADED"}
      - eval_time: 1m
        alertname: PoolDataErrors
        exp_alerts:
          - exp_labels: {severity: critical, instance: p, pool: fast}
            exp_annotations: {summary: "p pool fast has permanent errors in 1 file(s) (zpool status -v)"}
      - eval_time: 18m
        alertname: PoolAlmostFull
        exp_alerts:
          - exp_labels: {severity: warning, instance: p, pool: fast}
            exp_annotations: {summary: "p pool fast is 90% full (warning at 85%)"}
  - name: disks - a rise in pending or reallocated sectors fires; a steady high count never does (LL-717)
    interval: 1m
    input_series:
      - {series: 'hw_smart_pending_sectors{instance="p", device="/dev/sdf", model="M", serial="S1"}', values: '0x10 40x30'}
      - {series: 'hw_smart_reallocated_sectors{instance="p", device="/dev/sdf", model="M", serial="S1"}', values: '8848x40'}
      - {series: 'hw_smart_reallocated_sectors{instance="p", device="/dev/sda", model="M", serial="S2"}', values: '0x10 8x30'}
      - {series: 'hw_smart_nvme_critical_warning{instance="p", device="/dev/nvme0", model="N", serial="S3"}', values: '0x5 1x10'}
    alert_rule_test:
      - eval_time: 15m
        alertname: DiskPendingSectorsIncreasing
        exp_alerts:
          - exp_labels: {severity: critical, instance: p, device: /dev/sdf, model: M, serial: S1}
            exp_annotations: {summary: "p disk /dev/sdf (M S1) has more pending sectors than 2h ago: it is failing, plan a replacement now (smartctl -a)"}
      - eval_time: 15m
        alertname: DiskReallocatedSectorsIncreasing
        exp_alerts:
          - exp_labels: {severity: critical, instance: p, device: /dev/sda, model: M, serial: S2}
            exp_annotations: {summary: "p disk /dev/sda (M S2) has more reallocated sectors than 2h ago (0 before, 8 now): one rise alone is a sign to watch, so check pending and uncorrectable sectors; a second rise within weeks means plan a replacement (smartctl -a)"}
      - eval_time: 10m
        alertname: DiskSmartCriticalWarning
        exp_alerts:
          - exp_labels: {severity: critical, instance: p, device: /dev/nvme0, model: N, serial: S3}
            exp_annotations: {summary: "p disk /dev/nvme0 (N S3) reports a SMART failure (overall verdict failed, or an NVMe critical warning)"}
  - name: the board - a critical sensor, a stopped fan and a fan that lost its reading fire; an absent fan never does
    interval: 1m
    input_series:
      - {series: 'hw_ipmi_sensor_state{instance="m", sensor="PS2_Status", kind="discrete"}', values: '0 2x10'}
      - {series: 'hw_ipmi_sensor_state{instance="m", sensor="CPU0_FAN", kind="fan"}', values: '0x20'}
      - {series: 'hw_ipmi_fan_rpm{instance="m", sensor="CPU0_FAN"}', values: '1500 1500 0x20'}
      - {series: 'hw_ipmi_fan_rpm{instance="m", sensor="SYS_FAN1"}', values: '2700x3'}
      - {series: 'hw_collector_up{instance="m", collector="ipmi"}', values: '1x20'}
    alert_rule_test:
      - eval_time: 4m
        alertname: BoardSensorCritical
        exp_alerts:
          - exp_labels: {severity: critical, instance: m, sensor: PS2_Status, kind: discrete}
            exp_annotations: {summary: "m board sensor PS2_Status (discrete) is past its critical threshold or asserts a fault"}
      - eval_time: 6m
        alertname: FanFailed
        exp_alerts:
          - exp_labels: {severity: critical, instance: m, sensor: CPU0_FAN}
            exp_annotations: {summary: "m fan CPU0_FAN has stopped or is under its critical speed"}
      - eval_time: 16m
        alertname: FanReadingLost
        exp_alerts:
          - exp_labels: {severity: critical, instance: m, sensor: SYS_FAN1}
            exp_annotations: {summary: "m fan SYS_FAN1 no longer reports a speed (unplugged or dead)"}
  - name: a new critical event-log entry fires with its sensor and event, and clears after the window
    interval: 1m
    input_series:
      - {series: 'hw_ipmi_sel_critical_events_total{instance="m"}', values: '5x10 6x60'}
      - {series: 'hw_ipmi_sel_last_critical_info{instance="m", sensor="Processor CPU0_Status", event="Thermal Trip"}', values: '1x70'}
    alert_rule_test:
      - eval_time: 9m
        alertname: BoardCriticalEvent
        exp_alerts: []
      - eval_time: 15m
        alertname: BoardCriticalEvent
        exp_alerts:
          - exp_labels: {severity: critical, instance: m, sensor: "Processor CPU0_Status", event: "Thermal Trip"}
            exp_annotations: {summary: "m board event log: Processor CPU0_Status: Thermal Trip"}
      - eval_time: 50m
        alertname: BoardCriticalEvent
        exp_alerts: []
  - name: a stopped guest set to start at boot fires; a stopped one that is not does not
    interval: 1m
    input_series:
      - {series: 'hw_guest_running{instance="n", vmid="130", name="apps", type="qemu"}', values: '0x10'}
      - {series: 'hw_guest_onboot{instance="n", vmid="130", name="apps", type="qemu"}', values: '1x10'}
      - {series: 'hw_guest_running{instance="n", vmid="9101", name="smoke", type="qemu"}', values: '0x10'}
      - {series: 'hw_guest_onboot{instance="n", vmid="9101", name="smoke", type="qemu"}', values: '0x10'}
    alert_rule_test:
      - eval_time: 8m
        alertname: GuestDown
        exp_alerts:
          - exp_labels: {severity: critical, instance: n, vmid: "130", name: apps, type: qemu}
            exp_annotations: {summary: "n guest 130 (apps) is not running but is set to start at boot"}
  - name: a model server generating under 5 tokens/s fires (CPU fallback); a normal one and an idle one do not
    interval: 1m
    input_series:
      # cpu: 30 tokens a minute over 60 s of generation = 0.5 tok/s; gpu: 1140 tokens over 60 s = 19 tok/s; idle: nothing generated
      - {series: 'srv:tokens_predicted_total{job="inference-large", instance="cpu"}', values: '0+30x40'}
      - {series: 'srv:tokens_predicted_seconds_total{job="inference-large", instance="cpu"}', values: '0+60x40'}
      - {series: 'srv:tokens_predicted_total{job="inference-small", instance="gpu"}', values: '0+1140x40'}
      - {series: 'srv:tokens_predicted_seconds_total{job="inference-small", instance="gpu"}', values: '0+60x40'}
      - {series: 'srv:tokens_predicted_total{job="inference-idle", instance="idle"}', values: '5x40'}
      - {series: 'srv:tokens_predicted_seconds_total{job="inference-idle", instance="idle"}', values: '9x40'}
    alert_rule_test:
      - eval_time: 30m
        alertname: LlmDecodeCollapsed
        exp_alerts:
          - exp_labels: {severity: critical, job: inference-large, instance: cpu}
            exp_annotations: {summary: "model server inference-large is generating at 0.50 tokens/s (alarm under 5): almost certainly running on the CPU after a GPU fault - every AI job is crawling; check GpuLost/GpuNotComputing and the server's CUDA start"}
      - eval_time: 5m
        alertname: LlmDecodeCollapsed
        exp_alerts: []
  - name: a GPU watchdog that cannot page for 15 minutes fires and clears; a short outage and a healthy one do not
    interval: 1m
    input_series:
      - {series: 'hnx_gpu_watchdog_can_page{instance="a"}', values: '1x5 0x20 1x20'}
      - {series: 'hnx_gpu_watchdog_can_page{instance="b"}', values: '1x45'}
      - {series: 'hnx_gpu_watchdog_can_page{instance="c"}', values: '0x10 1x35'}
    alert_rule_test:
      - eval_time: 15m
        alertname: GpuWatchdogCannotPage
        exp_alerts: []
      - eval_time: 24m
        alertname: GpuWatchdogCannotPage
        exp_alerts:
          - exp_labels: {severity: critical, instance: a}
            exp_annotations: {summary: "a the GPU watchdog cannot page (the notify server is unreachable, its token is missing or a page failed and none has got through): a GPU fault here would go unannounced; run its --check-notify and read the problems it names"}
      - eval_time: 40m
        alertname: GpuWatchdogCannotPage
        exp_alerts: []
  - name: a GPU watchdog whose last tick is over 10 minutes old fires; a ticking one does not
    interval: 1m
    input_series:
      - {series: 'hnx_gpu_watchdog_last_tick_timestamp_seconds{instance="a"}', values: '0+60x45'}
      - {series: 'hnx_gpu_watchdog_last_tick_timestamp_seconds{instance="b"}', values: '0+60x4 240x41'}
    alert_rule_test:
      - eval_time: 10m
        alertname: GpuWatchdogStale
        exp_alerts: []
      - eval_time: 20m
        alertname: GpuWatchdogStale
        exp_alerts:
          - exp_labels: {severity: warning, instance: b}
            exp_annotations: {summary: "b the GPU watchdog has not run for over 10 minutes (its timer, journalctl -u on its service): nothing is repairing this host's GPUs or inference units"}
  - name: a watchdog measured from other machines is named by its node; two measurers of one node give one alert
    interval: 1m
    input_series:
      - {series: 'hnx_gpu_watchdog_can_page{instance="seat1", host="seat1", node="n1"}', values: '0x45'}
      - {series: 'hnx_gpu_watchdog_can_page{instance="seat2", host="seat2", node="n1"}', values: '0x45'}
      - {series: 'hnx_gpu_watchdog_can_page{instance="seat1", host="seat1", node="n2"}', values: '1x45'}
      - {series: 'hnx_gpu_watchdog_last_tick_timestamp_seconds{instance="seat1", host="seat1", node="n1"}', values: '0x45'}
      - {series: 'hnx_gpu_watchdog_last_tick_timestamp_seconds{instance="seat1", host="seat1", node="n2"}', values: '0x45'}
      - {series: 'hnx_gpu_watchdog_last_tick_timestamp_seconds{instance="seat2", host="seat2", node="n2"}', values: '0+60x45'}
    alert_rule_test:
      - eval_time: 20m
        alertname: GpuWatchdogCannotPage
        exp_alerts:
          - exp_labels: {severity: critical, instance: n1, host: n1, node: n1}
            exp_annotations: {summary: "n1 the GPU watchdog cannot page (the notify server is unreachable, its token is missing or a page failed and none has got through): a GPU fault here would go unannounced; run its --check-notify and read the problems it names"}
      - eval_time: 20m
        alertname: GpuWatchdogStale
        exp_alerts:
          - exp_labels: {severity: warning, instance: n1, host: n1, node: n1}
            exp_annotations: {summary: "n1 the GPU watchdog has not run for over 10 minutes (its timer, journalctl -u on its service): nothing is repairing this host's GPUs or inference units"}
"""

ON_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a watched port going down fires and clears when it comes back; an unwatched or disabled one never does
    interval: 1m
    input_series:
      - {series: 'ifOperStatus{instance="r", host="router", ifIndex="9", ifName="eth0", watched="1"}', values: '1x3 2x10 1x10'}
      - {series: 'ifAdminStatus{instance="r", host="router", ifIndex="9", ifName="eth0", watched="1"}', values: '1x25'}
      - {series: 'ifOperStatus{instance="r", host="router", ifIndex="20", ifName="wifi0"}', values: '2x25'}
      - {series: 'ifAdminStatus{instance="r", host="router", ifIndex="20", ifName="wifi0"}', values: '1x25'}
      - {series: 'ifOperStatus{instance="r", host="router", ifIndex="10", ifName="eth1", watched="1"}', values: '2x25'}
      - {series: 'ifAdminStatus{instance="r", host="router", ifIndex="10", ifName="eth1", watched="1"}', values: '2x25'}
    alert_rule_test:
      - eval_time: 10m
        alertname: NetworkPortDown
        exp_alerts:
          - exp_labels: {severity: critical, instance: r, host: router, ifIndex: "9", ifName: eth0, watched: "1"}
            exp_annotations: {summary: "router port eth0 is down (enabled, but no link)"}
      - eval_time: 20m
        alertname: NetworkPortDown
        exp_alerts: []
  - name: a NAS disk whose SMART goes bad, a volume not ready and a nearly full volume fire
    interval: 1m
    input_series:
      - {series: 'nas_disk_status{instance="q", host="nas", disk="1", disk_name="HDD1"}', values: '0x20'}
      - {series: 'nas_disk_smart_good{instance="q", host="nas", disk="1", disk_name="HDD1"}', values: '1 1 0x20'}
      - {series: 'nas_disk_status{instance="q", host="nas", disk="2", disk_name="HDD2"}', values: '0x20'}
      - {series: 'nas_disk_smart_good{instance="q", host="nas", disk="2", disk_name="HDD2"}', values: '1x20'}
      - {series: 'nas_volume_status_ready{instance="q", host="nas", volume="1", volume_name="DataVol1"}', values: '0x20'}
      - {series: 'nas_volume_size_kilobytes{instance="q", host="nas", volume="1", volume_name="DataVol1"}', values: '1000x20'}
      - {series: 'nas_volume_free_kilobytes{instance="q", host="nas", volume="1", volume_name="DataVol1"}', values: '100x20'}
    alert_rule_test:
      - eval_time: 10m
        alertname: NasDiskUnhealthy
        exp_alerts:
          - exp_labels: {severity: critical, instance: q, host: nas, disk: "1", disk_name: HDD1}
            exp_annotations: {summary: "nas disk HDD1 is not healthy (status or SMART)"}
      - eval_time: 10m
        alertname: NasVolumeNotReady
        exp_alerts:
          - exp_labels: {severity: critical, instance: q, host: nas, volume: "1", volume_name: DataVol1}
            exp_annotations: {summary: "nas volume DataVol1 is not ready (degraded, rebuilding or failed)"}
      - eval_time: 18m
        alertname: NasVolumeAlmostFull
        exp_alerts:
          - exp_labels: {severity: warning, instance: q, host: nas, volume: "1", volume_name: DataVol1}
            exp_annotations: {summary: "nas volume DataVol1 is 90% full (warning at 85%)"}
  - name: the gateway failing a role's completion fires after its window and clears; a slow answer warns
    interval: 1m
    input_series:
      - {series: 'probe_success{job="llm-probe", instance="main-reasoner", role="main-reasoner"}', values: '1x3 0x15 1x15'}
      - {series: 'probe_success{job="llm-probe", instance="fast", role="fast"}', values: '1x40'}
      - {series: 'probe_duration_seconds{job="llm-probe", instance="fast", role="fast"}', values: '75x40'}
    alert_rule_test:
      - eval_time: 16m
        alertname: LlmProbeFailed
        exp_alerts:
          - exp_labels: {severity: critical, job: llm-probe, instance: main-reasoner, role: main-reasoner}
            exp_annotations: {summary: "the gateway cannot serve model role main-reasoner: a one-token completion failed (refused, upstream unavailable or timed out)"}
      - eval_time: 30m
        alertname: LlmProbeFailed
        exp_alerts: []
      - eval_time: 20m
        alertname: LlmProbeSlow
        exp_alerts:
          - exp_labels: {severity: warning, job: llm-probe, instance: fast, role: fast}
            exp_annotations: {summary: "model role fast took 75 s for a one-token completion (over 60 s): a GPU fault (CPU fallback) or a saturated server"}
"""


def _rules_test(tmp_path, tests: str):
    work = tmp_path / "rules"
    work.mkdir()
    shutil.copy(tmp_path / "data/config/rules.yml", work / "rules.yml")
    (work / "tests.yml").write_text(tests)
    for p in (work, work / "rules.yml", work / "tests.yml"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    return _promtool(
        tmp_path, "test", "rules", "/etc/prometheus/tests.yml", mounts={work: "/etc/prometheus"}
    )


def test_the_hardware_rules_fire_and_clear_on_what_they_should(tmp_path):
    require_tool("docker")
    assert render(tmp_path, prometheus_inference_metric_prefix="srv:").returncode == 0
    r = _rules_test(tmp_path, HW_TESTS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SUCCESS" in r.stdout


def test_without_an_inference_metric_prefix_the_throughput_rule_is_not_rendered(tmp_path):
    assert render(tmp_path).returncode == 0
    rules = (tmp_path / "data/config/rules.yml").read_text()
    assert "LlmDecodeCollapsed" not in rules and "hnx-llm-throughput" not in rules


def test_one_rise_in_reallocated_sectors_is_not_called_a_failing_disk(tmp_path):
    assert render(tmp_path).returncode == 0  # reads the words where there is no promtool
    groups = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())["groups"]
    said = {
        r["alert"]: r["annotations"]["summary"] for g in groups for r in g["rules"] if "alert" in r
    }
    reallocated = said.pop("DiskReallocatedSectorsIncreasing")
    assert "it is failing" not in reallocated
    assert "a second rise within weeks means plan a replacement" in reallocated
    assert "it is failing, plan a replacement now" in said["DiskPendingSectorsIncreasing"]


KEPT_DISK_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a worn disk that is kept pages for spots it cannot read, not for spots it moved; its neighbour for both
    interval: 1m
    input_series:
      - {series: 'hw_smart_reallocated_sectors{instance="p", device="/dev/sda", model="M", serial="KEPT1"}', values: '0x10 8x30'}
      - {series: 'hw_smart_reallocated_sectors{instance="p", device="/dev/sdb", model="M", serial="KEPT10"}', values: '0x10 8x30'}
      - {series: 'hw_smart_pending_sectors{instance="p", device="/dev/sda", model="M", serial="KEPT1"}', values: '0x10 8x30'}
    promql_expr_test:
      - expr: count by (serial) (ALERTS{alertname="DiskReallocatedSectorsIncreasing"})
        eval_time: 15m
        exp_samples: [{labels: '{serial="KEPT10"}', value: 1}]
      - expr: count by (serial) (ALERTS{alertname="DiskPendingSectorsIncreasing"})
        eval_time: 15m
        exp_samples: [{labels: '{serial="KEPT1"}', value: 1}]
"""


def test_a_worn_disk_the_operator_keeps_is_left_out_of_one_rule_only(tmp_path):
    require_tool("docker")
    assert render(tmp_path, prometheus_alert_disks_kept=["KEPT1", "OTHER-2"]).returncode == 0
    r = _rules_test(tmp_path, KEPT_DISK_TESTS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SUCCESS" in r.stdout


def test_the_snmp_and_llm_probe_rules_fire_and_clear_on_what_they_should(tmp_path):
    require_tool("docker")
    r = run_steps(tmp_path, ["validate", "app", "generate", "credentials", "dirs", "render"],
                  pvars(tmp_path, **ON), ENV_ON)  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    r = _rules_test(tmp_path, ON_TESTS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SUCCESS" in r.stdout


def test_with_snmp_and_llm_probes_on_the_jobs_modules_and_credentials_are_rendered(tmp_path):
    r = run_steps(tmp_path, ["validate", "app", "generate", "credentials", "dirs", "render"],
                  pvars(tmp_path, **ON), ENV_ON)  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = yaml.safe_load((tmp_path / "data/config/prometheus.yml").read_text())
    jobs = {j["job_name"]: j for j in cfg["scrape_configs"]}
    edge = jobs["snmp-edge-core"]
    assert edge["params"] == {"module": ["if_mib"], "auth": ["hnx"]}
    assert edge["static_configs"][0]["labels"] == {"host": "edge-core"}
    assert edge["metric_relabel_configs"][0]["regex"] == "eth[0-4]"
    assert jobs["snmp-lake-core"]["params"]["module"] == ["if_mib,nas_storage"]
    llm = jobs["llm-probe"]
    assert llm["static_configs"][0]["targets"][0].endswith("/v1/chat/completions")
    assert llm["static_configs"][0]["labels"]["module"] == "llm_main_reasoner"
    auth = yaml.safe_load((tmp_path / "data/snmp-credentials/auth.yml").read_text())
    assert auth == {"auths": {"hnx": {"community": "comm-fake", "version": 2}}}
    assert (tmp_path / "data/probe-credentials/gateway-key").read_text() == "sk-fake-probe\n"
    for p in ("snmp-credentials/auth.yml", "probe-credentials/gateway-key"):
        assert oct((tmp_path / "data" / p).stat().st_mode & 0o777) == "0o640"
    bb = yaml.safe_load((tmp_path / "data/config/blackbox/blackbox.yml").read_text())
    mod = bb["modules"]["llm_main_reasoner"]["http"]
    assert mod["method"] == "POST" and mod["valid_status_codes"] == [200]
    assert '"model": "main-reasoner"' in mod["body"] and '"max_tokens": 1' in mod["body"]
    assert mod["authorization"]["credentials_file"] == "/etc/hnx/probe-credentials/gateway-key"
    # the secrets never reach the files the metrics container mounts
    for f in (tmp_path / "data/config").rglob("*"):
        if f.is_file():
            assert "comm-fake" not in f.read_text() and "sk-fake-probe" not in f.read_text()
    # turned off again, the credential files are removed
    r = run_steps(tmp_path, ["validate", "app", "generate", "credentials", "dirs", "render"],
                  pvars(tmp_path), SECRETS)  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "data/snmp-credentials/auth.yml").exists()
    assert not (tmp_path / "data/probe-credentials/gateway-key").exists()


def test_the_configuration_with_snmp_and_llm_probes_on_passes_the_products_checks(tmp_path):
    require_tool("docker")
    r = run_steps(tmp_path, ["validate", "app", "generate", "credentials", "dirs", "render"],
                  pvars(tmp_path, **ON), ENV_ON)  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    data = tmp_path / "data"
    for p in data.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    data.chmod(0o755)
    r = _promtool(tmp_path, "check", "config", "/etc/prometheus/prometheus.yml",
                  mounts={data / "config": "/etc/prometheus",
                          data / "scrape-credentials": "/etc/hnx/scrape-credentials"})  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_snmp_exporter_reads_its_bundled_modules_the_roles_and_the_community(tmp_path):
    """The exporter's own --dry-run with exactly the three files the container is given."""
    docker = require_tool("docker")
    r = run_steps(tmp_path, ["validate", "app", "generate", "credentials", "dirs", "render"],
                  pvars(tmp_path, **ON), ENV_ON)  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    data = tmp_path / "data"
    for p in data.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    data.chmod(0o755)
    image = yaml.safe_load((ROLE_DEFAULTS).read_text())["prometheus_snmp_image"]
    out = subprocess.run(
        [docker, "run", "--rm", "-v", f"{data}/config/snmp:/etc/hnx-snmp:ro",
         "-v", f"{data}/snmp-credentials:/etc/hnx/snmp-credentials:ro", image,
         "--config.file=/etc/snmp_exporter/snmp.yml", "--config.file=/etc/hnx-snmp/snmp.yml",
         "--config.file=/etc/hnx/snmp-credentials/auth.yml", "--dry-run"],
        capture_output=True, text=True, timeout=300)  # fmt: skip
    assert out.returncode == 0, out.stdout + out.stderr
    assert "Configuration parsed successfully" in out.stdout + out.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"prometheus_alert_cpu_temp_warning_celsius": 95},
        {"prometheus_alert_gpu_power_cap_watts": 5},
        {"prometheus_alert_pool_used_percent": 100},
        {"prometheus_alert_disks_kept": ["KEPT.*"]},
        {"prometheus_alert_gpu_idle_for": "ten minutes"},
        {"prometheus_alert_container_down_for": "ten minutes"},
        {"prometheus_alert_container_unhealthy_for": "5 min"},
        {"prometheus_alert_job_failed_for": "soon"},
        {"prometheus_alert_job_overdue_for": "1 h"},
        {"prometheus_alert_agent_job_failed_window": "half an hour"},
        {"prometheus_alert_agent_job_failed_ignore": 'x"} or up{job="'},
        {"prometheus_alert_runtime_stale_for": "soon"},
        {"prometheus_alert_event_bridge_quarantine_window": "1 h"},
        {
            "prometheus_snmp_enabled": True,
            "prometheus_snmp_community_ref": "secret:x/y",
            "prometheus_snmp_targets": [],
        },
        {"prometheus_snmp_targets": [{"host": "edge-core", "modules": ["everything"]}]},
        {
            "prometheus_snmp_targets": [
                {"host": "edge-core", "modules": ["if_mib"], "watch_ports": 'eth0"} or'}
            ]
        },
        {"prometheus_snmp_targets": [{"host": "Edge Core", "modules": ["if_mib"]}]},
        {
            "prometheus_snmp_enabled": True,
            "prometheus_snmp_targets": [{"host": "edge-core", "modules": ["if_mib"]}],
        },
        {
            "prometheus_llm_probe_roles": ["main-reasoner"],
            "prometheus_llm_probe_gateway": "llm-gateway",
            "prometheus_llm_probe_key_ref": "secret:x/y",
        },
        {
            "prometheus_probes_enabled": True,
            "prometheus_llm_probe_roles": ["Main Reasoner"],
            "prometheus_llm_probe_gateway": "llm-gateway",
            "prometheus_llm_probe_key_ref": "secret:x/y",
        },
        {"prometheus_llm_probe_timeout": "5s"},
    ],
    ids=lambda o: ",".join(o),
)
def test_a_hardware_snmp_or_probe_setting_that_could_break_a_rule_is_refused(tmp_path, over):
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path, **over), SECRETS)
    assert r.returncode != 0, r.stdout
    assert "prometheus: a registry id" in r.stdout, r.stdout


def test_an_snmp_target_the_registry_has_no_host_for_is_refused_by_name(tmp_path):
    over = {**ON, "prometheus_snmp_targets": [{"host": "no-such-host", "modules": ["if_mib"]}]}
    r = run_steps(tmp_path, ["validate", "app", "generate", "credentials", "dirs", "render"],
                  pvars(tmp_path, **over), ENV_ON)  # fmt: skip
    assert r.returncode != 0
    assert "no-such-host" in r.stdout and "are not hosts of the registry" in r.stdout


def test_the_log_pipeline_rules_page_on_a_stalled_archive_stream_and_a_crash_loop(tmp_path):
    r = render(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    by = {
        x["alert"]: x
        for g in rules["groups"]
        if g["name"] == "hnx-log-pipeline"
        for x in g["rules"]
    }
    assert sorted(by) == [
        "LogPipelineArchiveIntakeStalled",
        "LogPipelineContainerDown",
        "LogPipelineContainerUnhealthy",
        "LogPipelineCrashLooping",
        "LogPipelineLivenessCheckStale",
        "LogPipelineStatusStale",
    ]
    stalled = by["LogPipelineArchiveIntakeStalled"]
    assert "[15m]" in stalled["expr"] and "siem-archives" in stalled["expr"]
    assert stalled["labels"]["severity"] == "critical" and stalled["for"] == "2m"
    assert (
        ">= 3" in by["LogPipelineCrashLooping"]["expr"]
        and "[15m]" in by["LogPipelineCrashLooping"]["expr"]
    )
    assert "> 300" in by["LogPipelineStatusStale"]["expr"]
    assert all("{{ $labels.instance }}" in x["annotations"]["summary"] for x in by.values())


def test_the_container_rules_page_on_a_crash_loop_a_slow_one_a_stopped_and_an_unhealthy_container(
    tmp_path,
):
    r = render(
        tmp_path,
        prometheus_alert_container_down_for="7m",
        prometheus_alert_container_unhealthy_for="3m",
    )
    assert r.returncode == 0, r.stdout + r.stderr
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    by = {
        x["alert"]: x
        for g in rules["groups"]
        if g["name"] == "hnx-hardware"
        for x in g["rules"]
        if "alert" in x
    }
    loop, slow = by["ContainerCrashLooping"], by["ContainerRestartingRepeatedly"]
    assert loop["expr"] == CRASH_LOOPING and loop["for"] == "8m"
    assert (
        loop["labels"]["severity"] == "critical" and "OOMKilled" in loop["annotations"]["summary"]
    )
    assert slow["expr"] == RESTARTING_REPEATEDLY and "for" not in slow
    assert slow["labels"]["severity"] == "warning"
    down, sick = by["ContainerNotRunning"], by["ContainerUnhealthy"]
    assert down["expr"].startswith(
        '(hw_container_should_run{project!=""} unless on (instance, container)'
    )
    assert 'app="assemblyline", privilege="service"' in down["expr"]
    assert down["for"] == "7m" and down["labels"]["severity"] == "critical"
    assert sick["expr"].startswith(
        'hw_container_healthy{project!=""} == 0 unless on (instance, container)'
    )
    assert 'app="assemblyline", privilege="service"' in sick["expr"] and sick["for"] == "3m"
    assert sick["expr"].endswith(" unless on (instance, container) hw_container_running == 0")
    assert sick["labels"]["severity"] == "warning"
    for name in (
        "ContainerCrashLooping",
        "ContainerRestartingRepeatedly",
        "ContainerNotRunning",
        "ContainerUnhealthy",
    ):
        s = by[name]["annotations"]["summary"]
        assert "{{ $labels.instance }}" in s and "{{ $labels.container }}" in s
    # the vector rule is untouched and the two are not the same alert
    log = {
        x["alert"] for g in rules["groups"] if g["name"] == "hnx-log-pipeline" for x in g["rules"]
    }
    assert "LogPipelineCrashLooping" in log


SIEM_DELIVERY_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a held alert aging past 30 minutes fires after 10 more; an empty outbox never does
    interval: 1m
    input_series:
      - {series: 'siem_manager_check_timestamp_seconds{instance="s"}', values: '0+60x90'}
      - {series: 'siem_alert_outbox_oldest_age_seconds{instance="s"}', values: '0+60x90'}
      - {series: 'siem_alert_outbox_files{instance="s"}', values: '1x90'}
      - {series: 'siem_manager_check_timestamp_seconds{instance="q"}', values: '0+60x90'}
      - {series: 'siem_alert_outbox_oldest_age_seconds{instance="q"}', values: '0x90'}
      - {series: 'siem_alert_outbox_files{instance="q"}', values: '0x90'}
    alert_rule_test:
      - {eval_time: 39m, alertname: SiemAlertDeliveryStalled, exp_alerts: []}
      - eval_time: 42m
        alertname: SiemAlertDeliveryStalled
        exp_alerts:
          - exp_labels: {severity: critical, instance: s}
            exp_annotations: {summary: "s SIEM alerts are not reaching the case store: the oldest held alert has waited 42m 0s; check the hook URL's TLS and token from inside the manager (do not purge the outbox)"}
  - name: a SIEM whose liveness reports but exports no delivery series fires after 15 minutes
    interval: 1m
    input_series:
      - {series: 'siem_manager_check_timestamp_seconds{instance="s"}', values: '0+60x40'}
    alert_rule_test:
      - {eval_time: 14m, alertname: SiemAlertDeliveryStalled, exp_alerts: []}
      - eval_time: 17m
        alertname: SiemAlertDeliveryStalled
        exp_alerts:
          - exp_labels: {severity: critical, instance: s}
            exp_annotations: {summary: "s SIEM alert delivery is not measured (no siem_alert_outbox_files series): a stall would be silent; check the SIEM guest's liveness timer and its textfile"}
"""

SIEM_SENDER_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a sender that stopped looking fires; one that looks, with nothing to send, never does
    interval: 1m
    input_series:
      - {series: 'siem_alert_sender_checked_timestamp_seconds{instance="s"}', values: '0+60x10 600x40'}
      - {series: 'siem_alert_sender_refused{instance="s"}', values: '0x20 1x30'}
      - {series: 'siem_alert_sender_checked_timestamp_seconds{instance="q"}', values: '0+60x50'}
      - {series: 'siem_alert_sender_refused{instance="q"}', values: '0x50'}
      - {series: 'siem_alert_sender_gaps_total{instance="q"}', values: '3x50'}
      - {series: 'siem_alert_sender_gaps_total{instance="s"}', values: '0x20 1x30'}
    alert_rule_test:
      - {eval_time: 24m, alertname: SiemAlertSenderStopped, exp_alerts: []}
      - eval_time: 27m
        alertname: SiemAlertSenderStopped
        exp_alerts:
          - exp_labels: {severity: critical, instance: s}
            exp_annotations: {summary: "s the SIEM's alert sender has not read the alert stream for over 10 minutes: no alert reaches the case store; look at the journal of its service"}
      - {eval_time: 20m, alertname: SiemAlertSenderLoss, exp_alerts: []}
      - eval_time: 22m
        alertname: SiemAlertSenderLoss
        exp_alerts:
          - exp_labels: {severity: warning, instance: s}
            exp_annotations: {summary: "s the SIEM's alert sender met a line it could not read or lost its place in the alert stream: an alert may be missing in the case store; its journal says which"}
      - {eval_time: 20m, alertname: SiemAlertSenderRefused, exp_alerts: []}
      - eval_time: 22m
        alertname: SiemAlertSenderRefused
        exp_alerts:
          - exp_labels: {severity: critical, instance: s}
            exp_annotations: {summary: "s the case store refused 1 SIEM alert(s) for good and nobody was told of them; read the .refused files in the sender's outbox, then delete them"}
"""

NO_SIEM_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: no SIEM series at all
    interval: 1m
    input_series:
      - {series: 'up{instance="x", job="node"}', values: '1x40'}
    alert_rule_test:
      - eval_time: 20m
        alertname: SiemAlertDeliveryStalled
        exp_alerts: EXPECTED
"""


def test_the_siem_delivery_rules_fire_on_a_stall_and_on_a_missing_series(tmp_path):
    require_tool("docker")
    assert render(tmp_path).returncode == 0
    r = _rules_test(tmp_path, SIEM_DELIVERY_TESTS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SUCCESS" in r.stdout


def test_the_siem_sender_rules_fire_on_a_stopped_sender_and_on_a_loss(tmp_path):
    require_tool("docker")
    assert render(tmp_path).returncode == 0
    r = _rules_test(tmp_path, SIEM_SENDER_TESTS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SUCCESS" in r.stdout


INDEX_READER_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a reader that stopped looking, or lost something, fires; a healthy one never does
    interval: 1m
    input_series:
      - {series: 'siem_index_reader_checked_timestamp_seconds{instance="s"}', values: '0+60x10 600x40'}
      - {series: 'siem_index_reader_checked_timestamp_seconds{instance="q"}', values: '0+60x50'}
      - {series: 'siem_index_reader_last_event_timestamp_seconds{instance="q"}', values: '0+60x50'}
      - {series: 'siem_index_reader_lost_total{instance="s"}', values: '0x20 1x30'}
      - {series: 'siem_index_reader_lost_total{instance="q"}', values: '3x50'}
      - {series: 'siem_index_reader_alerts_unavailable_total{instance="q"}', values: '2x50'}
      # above 0 from its first sample, and one that stays 0
      - {series: 'siem_index_reader_write_errors_total{instance="s"}', values: '_x20 3x200'}
      - {series: 'siem_index_reader_write_errors_total{instance="q"}', values: '0x200'}
    alert_rule_test:
      - {eval_time: 24m, alertname: SiemIndexReaderStopped, exp_alerts: []}
      - eval_time: 27m
        alertname: SiemIndexReaderStopped
        exp_alerts:
          - exp_labels: {severity: critical, instance: s}
            exp_annotations: {summary: "s the SIEM's index reader has not looked at the indexer for over 10 minutes, or reports nothing at all: nothing reaches the alert sender or the log pipeline; look at the journal of its service"}
      - {eval_time: 20m, alertname: SiemIndexReaderLost, exp_alerts: []}
      - eval_time: 22m
        alertname: SiemIndexReaderLost
        exp_alerts:
          - exp_labels: {severity: warning, instance: s}
            exp_annotations: {summary: "s the indexer deleted events before the SIEM's index reader had read them, or it cannot tell: they do not come back; its journal says which index"}
      - {eval_time: 40m, alertname: SiemIndexReaderCountingRulesSilent, exp_alerts: []}
      - {eval_time: 40m, alertname: SiemIndexReaderNoNewEvent, exp_alerts: []}
      - {eval_time: 19m, alertname: SiemIndexReaderOddData, exp_alerts: []}
      - eval_time: 22m
        alertname: SiemIndexReaderOddData
        exp_alerts: &odd
          - exp_labels: {severity: warning, instance: s}
            exp_annotations: {summary: "s the SIEM's index reader wrote a document without its text, read an index again, met a monitor in error or could not write to disk; its journal says which"}
      - {eval_time: 100m, alertname: SiemIndexReaderOddData, exp_alerts: []}
  - name: no reader reports at all
    interval: 1m
    input_series:
      - {series: 'up{instance="s"}', values: '1x20'}
    alert_rule_test:
      - {eval_time: 4m, alertname: SiemIndexReaderStopped, exp_alerts: []}
      - eval_time: 10m
        alertname: SiemIndexReaderStopped
        exp_alerts:
          - exp_labels: {severity: critical}
            exp_annotations: {summary: " the SIEM's index reader has not looked at the indexer for over 10 minutes, or reports nothing at all: nothing reaches the alert sender or the log pipeline; look at the journal of its service"}
"""


def test_the_index_reader_rules_are_there_only_where_a_site_asks(tmp_path):
    assert render(tmp_path).returncode == 0
    off = (tmp_path / "data/config/rules.yml").read_text()
    assert "SiemIndexReader" not in off and "siem_index_reader" not in off
    assert render(tmp_path, prometheus_alert_siem_index_reader=True).returncode == 0
    doc = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    group = next(g for g in doc["groups"] if g["name"] == "hnx-siem-index-reader")
    assert [(r["alert"], r.get("for"), r["labels"]["severity"]) for r in group["rules"]] == [
        ("SiemIndexReaderStopped", "5m", "critical"),
        ("SiemIndexReaderNoNewEvent", "5m", "critical"),
        ("SiemIndexReaderCountingRulesSilent", "15m", "critical"),
        ("SiemIndexReaderLost", None, "warning"),
        ("SiemIndexReaderIndexerUnanswered", "30m", "warning"),
        ("SiemIndexReaderOddData", None, "warning"),
    ]
    by = {r["alert"]: r["expr"] for r in group["rules"]}
    stopped = by["SiemIndexReaderStopped"]
    assert "or absent(siem_index_reader_checked_timestamp_seconds)" in stopped
    for name in ("not_converted", "read_again", "monitor_errors", "write_errors"):
        m = f"siem_index_reader_{name}_total"
        assert (
            f"increase({m}[1h]) > 0 or ({m} > 0 unless {m} offset 1h)"
            in by["SiemIndexReaderOddData"]
        )
    assert [g["name"] for g in yaml.safe_load(off)["groups"]] == [
        g["name"] for g in doc["groups"] if g is not group
    ]


def test_the_index_reader_rules_fire_on_a_stopped_reader_and_on_a_loss(tmp_path):
    require_tool("docker")
    assert render(tmp_path, prometheus_alert_siem_index_reader=True).returncode == 0
    r = _rules_test(tmp_path, INDEX_READER_TESTS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SUCCESS" in r.stdout


@pytest.mark.parametrize("expected", [False, True])
def test_a_site_that_expects_siem_delivery_is_paged_when_every_siem_series_is_gone(
    tmp_path, expected
):
    require_tool("docker")
    assert render(tmp_path, prometheus_alert_siem_delivery_expected=expected).returncode == 0
    page = (
        '[{exp_labels: {severity: critical}, exp_annotations: {summary: " SIEM alert delivery is '
        "not measured (no siem_alert_outbox_files series): a stall would be silent; check "
        "the SIEM guest's liveness timer and its textfile\"}}]"
    )
    r = _rules_test(tmp_path, NO_SIEM_TESTS.replace("EXPECTED", page if expected else "[]"))
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_network_sensor_rules_alert_on_drop_ratio_reassembly_failures_and_a_blind_export(
    tmp_path,
):
    r = render(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    by = {
        x["alert"]: x
        for g in rules["groups"]
        if g["name"] == "hnx-network-sensor"
        for x in g["rules"]
    }
    assert sorted(by) == [
        "NetworkSensorKernelDropsHigh",
        "NetworkSensorMetricsBlind",
        "NetworkSensorStreamInsertFailures",
    ]
    drops = by["NetworkSensorKernelDropsHigh"]["expr"]
    assert "increase(hnx_network_sensor_capture_kernel_drops[15m])" in drops and "0.05 *" in drops
    assert "hnx_network_sensor_up == 0" in by["NetworkSensorMetricsBlind"]["expr"]


SENSOR_INSERT_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a storm of failed inserts fires after 30 minutes; a few a day, an idle or a restarted sensor never do
    interval: 5m
    input_series:
      - {series: 'hnx_network_sensor_capture_kernel_packets{instance="storm"}', values: '0+100000x30'}
      - {series: 'hnx_network_sensor_tcp_insert_data_normal_fail{instance="storm"}', values: '0+2000x30'}
      - {series: 'hnx_network_sensor_capture_kernel_packets{instance="few"}', values: '0+100000x30'}
      - {series: 'hnx_network_sensor_tcp_insert_data_normal_fail{instance="few"}', values: '0+500x30'}
      - {series: 'hnx_network_sensor_capture_kernel_packets{instance="idle"}', values: '0+100x30'}
      - {series: 'hnx_network_sensor_tcp_insert_data_normal_fail{instance="idle"}', values: '0+90x30'}
      - {series: 'hnx_network_sensor_capture_kernel_packets{instance="burst"}', values: '0+100000x30'}
      - {series: 'hnx_network_sensor_tcp_insert_data_normal_fail{instance="burst"}', values: '0x8 20000x22'}
    alert_rule_test:
      - {eval_time: 30m, alertname: NetworkSensorStreamInsertFailures, exp_alerts: []}
      - eval_time: 60m
        alertname: NetworkSensorStreamInsertFailures
        exp_alerts: &storm
          - exp_labels: {severity: warning, instance: storm}
            exp_annotations: {summary: "storm the sensor's stream reassembler could not insert TCP segments for 30 minutes, more than 1% of the captured packets (tcp.insert_data_normal_fail): the reassembly memcap is hit or a flow's sequence state was lost, so stream rules fire on every packet"}
      - {eval_time: 120m, alertname: NetworkSensorStreamInsertFailures, exp_alerts: *storm}
"""


def test_failed_inserts_of_the_network_sensor_alert_as_a_share_of_its_packets(tmp_path):
    require_tool("docker")
    assert render(tmp_path).returncode == 0
    r = _rules_test(tmp_path, SENSOR_INSERT_TESTS)
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_lake_writer_rules_alert_on_a_stalled_backlog_a_broken_pointer_and_a_blind_check(
    tmp_path,
):
    r = render(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    by = {
        x["alert"]: x for g in rules["groups"] if g["name"] == "hnx-lake-writer" for x in g["rules"]
    }
    assert sorted(by) == [
        "LakeHealthExportBlind",
        "LakeHealthExportMissing",
        "LakeTableMetadataBroken",
        "LakeWriterBacklogOld",
        "LakeWriterCommitSlowerThanStaging",
        "LakeWriterNeverRan",
        "LakeWriterRejectBacklogAccumulating",
        "LakeWriterRowsSilentlyRejected",
        "LakeWriterRunFailing",
        "LakeWriterRunKilled",
        "LakeWriterStateNotMeasured",
    ]
    # a finished failed run held for three timer runs; a killed run (a partial record past twice the budget)
    failing, killed = by["LakeWriterRunFailing"], by["LakeWriterRunKilled"]
    assert (
        failing["expr"]
        == "hnx_lake_writer_last_run_ok == 0 and hnx_lake_writer_last_run_partial == 0"
    )
    assert failing["for"] == "30m" and failing["labels"]["severity"] == "critical"
    assert "hnx_lake_writer_last_run_partial == 1" in killed["expr"]
    assert "last_run_age_seconds > 2 * hnx_lake_writer_run_budget_seconds" in killed["expr"]
    assert "never finished" in killed["annotations"]["summary"]
    # a partial-reject run reads ok=1 (one row through is enough); rows_rejected is per-run, so
    # the standing _rejected/ backlog has its own slower rule so a live producer bug still pages
    rejected, backlog = (
        by["LakeWriterRowsSilentlyRejected"],
        by["LakeWriterRejectBacklogAccumulating"],
    )
    assert rejected["expr"] == "hnx_lake_writer_rows_rejected > 0"
    assert rejected["for"] == "30m" and rejected["labels"]["severity"] == "warning"
    assert "_rejected/" in rejected["annotations"]["summary"]
    assert backlog["expr"] == "hnx_lake_writer_rejected_objects > 0"
    assert backlog["for"] == "6h" and backlog["labels"]["severity"] == "warning"
    assert "_rejected/" in backlog["annotations"]["summary"]
    # the limit is the writer's own per-table series, so one table's bound never loosens another's
    lag = by["LakeWriterBacklogOld"]["expr"]
    assert "oldest_pending_age_seconds > hnx_lake_writer_oldest_pending_limit_seconds" in lag
    assert by["LakeWriterBacklogOld"]["labels"]["severity"] == "critical"
    assert by["LakeTableMetadataBroken"]["expr"] == "hnx_lake_table_metadata_ok == 0"
    # "could not measure" is its own alert, never a pass
    # ... and the state check has its own alert, so one unreadable table does not read "lake unanswered"
    assert 'measured{check=~"lag|metadata"} == 0' in by["LakeHealthExportBlind"]["expr"]
    assert 'measured{check=~"state|runtime"} == 0' in by["LakeWriterStateNotMeasured"]["expr"]
    assert "state" in by["LakeWriterStateNotMeasured"]["annotations"]["summary"]
    assert "last_run_present == 0" in by["LakeWriterNeverRan"]["expr"]
    # a vanished metrics file leaves no series for the age rule: its own rule, scoped to hosts that exported
    # within a day (a bare absent() would page every host that never ran the writer)
    miss = by["LakeHealthExportMissing"]["expr"]
    assert miss == (
        "last_over_time(hnx_lake_writer_export_timestamp_seconds[1d]) "
        "unless hnx_lake_writer_export_timestamp_seconds"
    )
    assert "absent(" not in miss
    assert "export_timestamp_seconds > 3600" in by["LakeHealthExportBlind"]["expr"]
    assert all("{{ $labels.instance }}" in x["annotations"]["summary"] for x in by.values())


# ----------------------------------------------------------------------------- reliability alerts

RELIABILITY_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a unit failed for the window warns; a flapping-to-active or a healthy one does not; a critical unit is not a warning
    interval: 1m
    input_series:
      - {series: 'node_systemd_unit_state{instance="a", name="foo.service", state="failed"}', values: '1x40'}
      - {series: 'node_systemd_unit_state{instance="b", name="foo.service", state="failed"}', values: '0x40'}
      - {series: 'node_systemd_unit_state{instance="c", name="foo.service", state="failed"}', values: '1x5 0x35'}
      - {series: 'node_systemd_unit_state{instance="a", name="wazuh-agent.service", state="failed"}', values: '1x40'}
      - {series: 'node_systemd_unit_state{instance="a", name="foo.service", state="active"}', values: '0x40'}
    alert_rule_test:
      - eval_time: 30m
        alertname: SystemdUnitFailed
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, name: foo.service, state: failed}
            exp_annotations: {summary: "a unit foo.service has been failed for most of 15m (systemctl status; journalctl -u)"}
  - name: a critical unit (an agent, a lake writer instance, the model server) pages as critical over the short window, and only that
    interval: 1m
    input_series:
      - {series: 'node_systemd_unit_state{instance="a", name="wazuh-agent.service", state="failed"}', values: '1x20'}
      - {series: 'node_systemd_unit_state{instance="s", name="hnx-lake-writer@raw_archive.service", state="failed"}', values: '1x20'}
      - {series: 'node_systemd_unit_state{instance="g", name="hnx-llamacpp-large.service", state="failed"}', values: '0x20'}
      - {series: 'node_systemd_unit_state{instance="a", name="foo.service", state="failed"}', values: '1x20'}
    alert_rule_test:
      - eval_time: 10m
        alertname: CriticalUnitFailed
        exp_alerts:
          - exp_labels: {severity: critical, instance: a, name: wazuh-agent.service, state: failed}
            exp_annotations: {summary: "a critical unit wazuh-agent.service has been failed for most of 5m: a blind spot or a stopped pipeline (systemctl status; journalctl -u)"}
          - exp_labels: {severity: critical, instance: s, name: "hnx-lake-writer@raw_archive.service", state: failed}
            exp_annotations: {summary: "s critical unit hnx-lake-writer@raw_archive.service has been failed for most of 5m: a blind spot or a stopped pipeline (systemctl status; journalctl -u)"}
      # only foo.service is the generic rule's: the critical names are left out of it
      - eval_time: 10m
        alertname: SystemdUnitFailed
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, name: foo.service, state: failed}
            exp_annotations: {summary: "a unit foo.service has been failed for most of 15m (systemctl status; journalctl -u)"}
  - name: a timer job whose runs all failed for an hour fires; one that succeeded since, or whose timer stopped, does not
    interval: 1m
    input_series:
      # failing every run: failed state throughout, the timer firing every 10 minutes
      - {series: 'node_systemd_unit_state{instance="a", name="job.service", state="failed", type="oneshot"}', values: '1x100'}
      - {series: 'node_systemd_timer_last_trigger_seconds{instance="a", name="job.timer"}', values: '0x9 600x10 1200x10 1800x10 2400x10 3000x10 3600x10 4200x10 4800x10 5400x20'}
      # failed once, then a run succeeded
      - {series: 'node_systemd_unit_state{instance="b", name="job.service", state="failed", type="oneshot"}', values: '1x30 0x70'}
      - {series: 'node_systemd_timer_last_trigger_seconds{instance="b", name="job.timer"}', values: '0x9 600x10 1200x10 1800x10 2400x10 3000x10 3600x10 4200x10 4800x10 5400x20'}
      # a failed oneshot whose timer never fires inside the window (a manual unit): the generic rule's, not this one
      - {series: 'node_systemd_unit_state{instance="c", name="job.service", state="failed", type="oneshot"}', values: '1x100'}
      - {series: 'node_systemd_timer_last_trigger_seconds{instance="c", name="job.timer"}', values: '100x100'}
    alert_rule_test:
      - eval_time: 90m
        alertname: TimerJobNotSucceeding
        exp_alerts:
          - exp_labels: {severity: critical, instance: a, name: job.service, state: failed, type: oneshot}
            exp_annotations: {summary: "a timer job job.service has failed on every run for 1h: nothing it feeds is being updated (journalctl -u)"}
  - name: a unit that failed for seconds and was then unloaded does not ring; one still failed does, also after a target outage
    interval: 1m
    input_series:
      - {series: 'up{instance="gone", job="node"}', values: '1x40'}
      - {series: 'node_systemd_unit_state{instance="gone", job="node", name="foo.service", state="failed"}', values: '_x20 1 1 stale'}
      - {series: 'node_systemd_unit_state{instance="gone", job="node", name="wazuh-agent.service", state="failed"}', values: '_x25 1 stale'}
      - {series: 'up{instance="kept", job="node"}', values: '1x40'}
      - {series: 'node_systemd_unit_state{instance="kept", job="node", name="foo.service", state="failed"}', values: '1x40'}
      # the target was unreachable for two thirds of the window: the unit is judged on the scrapes that worked
      - {series: 'up{instance="outage", job="node"}', values: '1x15 0x9 1x15'}
      - {series: 'node_systemd_unit_state{instance="outage", job="node", name="foo.service", state="failed"}', values: '1x15 stale _x9 1x15'}
    alert_rule_test:
      - eval_time: 27m
        alertname: CriticalUnitFailed
        exp_alerts: []
      - eval_time: 27m
        alertname: SystemdUnitFailed
        exp_alerts:
          - exp_labels: {severity: warning, instance: kept, job: node, name: foo.service, state: failed}
            exp_annotations: {summary: "kept unit foo.service has been failed for most of 15m (systemctl status; journalctl -u)"}
          - exp_labels: {severity: warning, instance: outage, job: node, name: foo.service, state: failed}
            exp_annotations: {summary: "outage unit foo.service has been failed for most of 15m (systemctl status; journalctl -u)"}
  - name: a timer job flips to activating at each run and rings as before; one that was unloaded after seconds does not
    interval: 1m
    input_series:
      - {series: 'up{instance="a", job="node"}', values: '1x100'}
      - {series: 'node_systemd_unit_state{instance="a", job="node", name="job.service", state="failed", type="oneshot"}', values: '1x44 0 1x54'}
      - {series: 'node_systemd_timer_last_trigger_seconds{instance="a", job="node", name="job.timer"}', values: '0x44 600x55'}
      - {series: 'up{instance="gone", job="node"}', values: '1x100'}
      - {series: 'node_systemd_unit_state{instance="gone", job="node", name="job.service", state="failed", type="oneshot"}', values: '_x50 1 1 stale'}
      - {series: 'node_systemd_timer_last_trigger_seconds{instance="gone", job="node", name="job.timer"}', values: '_x50 0 600 stale'}
    alert_rule_test:
      - eval_time: 90m
        alertname: TimerJobNotSucceeding
        exp_alerts:
          - exp_labels: {severity: critical, instance: a, job: node, name: job.service, state: failed, type: oneshot}
            exp_annotations: {summary: "a timer job job.service has failed on every run for 1h: nothing it feeds is being updated (journalctl -u)"}
  - name: an OOM kill in the window fires; a counter that is not moving does not
    interval: 1m
    input_series:
      - {series: 'node_vmstat_oom_kill{instance="a"}', values: '3x5 4x15'}
      - {series: 'node_vmstat_oom_kill{instance="b"}', values: '7x20'}
    alert_rule_test:
      - eval_time: 7m
        alertname: HostOomKill
        exp_alerts:
          - exp_labels: {severity: warning, instance: a}
            exp_annotations: {summary: "a the kernel OOM-killed 1 process(es) in the last 10m (journalctl -k | grep -i oom): the host or its cgroup is short of memory"}
      - eval_time: 20m
        alertname: HostOomKill
        exp_alerts: []
  - name: a filesystem draining toward zero within the horizon fires; a flat or tmpfs one does not
    interval: 1m
    input_series:
      # 1000 bytes of 10000, losing 1 a minute: a day of that is 1440, so it ends within the horizon
      - {series: 'node_filesystem_avail_bytes{instance="a", mountpoint="/data", fstype="ext4"}', values: '1000-1x300'}
      - {series: 'node_filesystem_size_bytes{instance="a", mountpoint="/data", fstype="ext4"}', values: '10000x300'}
      - {series: 'node_filesystem_avail_bytes{instance="b", mountpoint="/data", fstype="ext4"}', values: '1000x300'}
      - {series: 'node_filesystem_size_bytes{instance="b", mountpoint="/data", fstype="ext4"}', values: '10000x300'}
      - {series: 'node_filesystem_avail_bytes{instance="c", mountpoint="/run", fstype="tmpfs"}', values: '1000-1x300'}
      - {series: 'node_filesystem_size_bytes{instance="c", mountpoint="/run", fstype="tmpfs"}', values: '10000x300'}
    alert_rule_test:
      - eval_time: 300m
        alertname: FilesystemFillPredicted
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, mountpoint: /data, fstype: ext4}
            exp_annotations: {summary: "a /data is filling at its recent rate and will be full within 24 h (-740B projected)"}
  - name: a copy of two hours fires until 75 minutes after its end at most, though the six-hour trend goes on falling for five hours
    interval: 5m
    input_series:
      # 3000 of 10000 go between 50 h and 52 h, then nothing moves
      - {series: 'node_filesystem_avail_bytes{instance="a", mountpoint="/", fstype="ext4"}', values: '4500x600 4500-125x24 1500x120'}
      - {series: 'node_filesystem_size_bytes{instance="a", mountpoint="/", fstype="ext4"}', values: '10000x800'}
    alert_rule_test:
      - eval_time: 52h45m
        alertname: FilesystemFillPredicted
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, mountpoint: /, fstype: ext4}
            exp_annotations: {summary: "a / is filling at its recent rate and will be full within 24 h (-11.8kiB projected)"}
      - {eval_time: 54h, alertname: FilesystemFillPredicted, exp_alerts: []}
      - {eval_time: 56h, alertname: FilesystemFillPredicted, exp_alerts: []}
      - {eval_time: 57h, alertname: FilesystemFillPredicted, exp_alerts: []}
  - name: a filesystem that loses a piece at once every hour fires while there is time, by the recent window
    interval: 1m
    input_series:
      # 300 of 10000 every hour from 50 h on: empty at 64 h
      - {series: 'node_filesystem_avail_bytes{instance="a", mountpoint="/", fstype="ext4"}', values: '4500x2999 4200x59 3900x59 3600x59 3300x59 3000x59'}
      - {series: 'node_filesystem_size_bytes{instance="a", mountpoint="/", fstype="ext4"}', values: '10000x3300'}
    alert_rule_test:
      - eval_time: 3290m
        alertname: FilesystemFillPredicted
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, mountpoint: /, fstype: ext4}
            exp_annotations: {summary: "a / is filling at its recent rate and will be full within 24 h (-3.965kiB projected)"}
  - name: steps four hours apart fire by the trend of the six hours before, while the recent window is flat
    interval: 5m
    input_series:
      # 750 of 10000 every four hours from 50 h on; the last one before 65 h comes at 62 h
      - {series: 'node_filesystem_avail_bytes{instance="a", mountpoint="/", fstype="ext4"}', values: '4500x599 3750x47 3000x47 2250x47 1500x47'}
      - {series: 'node_filesystem_size_bytes{instance="a", mountpoint="/", fstype="ext4"}', values: '10000x800'}
    alert_rule_test:
      - eval_time: 65h
        alertname: FilesystemFillPredicted
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, mountpoint: /, fstype: ext4}
            exp_annotations: {summary: "a / is filling at its recent rate and will be full within 24 h (-3.112kiB projected)"}
  - name: a module slice the kernel keeps throttling at its MemoryHigh fires; a flat counter, one throttled only once and one that waits for nothing do not (LL-735)
    interval: 1m
    input_series:
      - {series: 'hw_slice_memory_high_events_total{instance="a", slice="hnx_m-server"}', values: '0+100x40'}
      - {series: 'hw_slice_memory_high_events_total{instance="b", slice="hnx_m-server"}', values: '6500000x40'}
      - {series: 'hw_slice_memory_high_events_total{instance="c", slice="hnx_m-server"}', values: '0x5 50x35'}
      # d: touches MemoryHigh all the time and never waits (reclaimed file cache)
      - {series: 'hw_slice_memory_high_events_total{instance="d", slice="hnx_m-server"}', values: '0+100x40'}
      - {series: 'hw_slice_memory_pressure_some_avg300{instance="a", slice="hnx_m-server"}', values: '4x40'}
      - {series: 'hw_slice_memory_pressure_some_avg300{instance="b", slice="hnx_m-server"}', values: '4x40'}
      - {series: 'hw_slice_memory_pressure_some_avg300{instance="c", slice="hnx_m-server"}', values: '4x40'}
      - {series: 'hw_slice_memory_pressure_some_avg300{instance="d", slice="hnx_m-server"}', values: '0x40'}
    alert_rule_test:
      - eval_time: 30m
        alertname: SliceMemoryThrottled
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, slice: hnx_m-server}
            exp_annotations: {summary: "a slice hnx_m-server was throttled at its MemoryHigh 1000 time(s) in 10 minutes: raise the module's memory_mb (its footprint) or lower its container limits"}
  - name: a module slice that spends a tenth of five minutes waiting for memory fires; a calm one does not (LL-735)
    interval: 1m
    input_series:
      - {series: 'hw_slice_memory_pressure_some_avg300{instance="a", slice="hnx_m-server"}', values: '0x5 25x35'}
      - {series: 'hw_slice_memory_pressure_some_avg300{instance="b", slice="hnx_m-server"}', values: '4x40'}
    alert_rule_test:
      - eval_time: 9m
        alertname: SliceMemoryPressure
        exp_alerts: []
      - eval_time: 30m
        alertname: SliceMemoryPressure
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, slice: hnx_m-server}
            exp_annotations: {summary: "a slice hnx_m-server spent 25% of the last five minutes waiting for memory"}
  - name: a lake table falling behind with a growing backlog fires; a writer that only commits in steps does not (LL-661)
    interval: 1m
    input_series:
      # a: the LL-661 lag: 60 rows a minute arrive, 10 leave, the queue grows
      - {series: 'hnx_lake_writer_rows_staged_total{instance="a", table="t"}', values: '0+60x150'}
      - {series: 'hnx_lake_writer_rows_committed_total{instance="a", table="t"}', values: '0+10x150'}
      - {series: 'hnx_lake_writer_rows_rejected_total{instance="a", table="t"}', values: '0x150'}
      - {series: 'hnx_lake_writer_pending_objects{instance="a", table="t"}', values: '1400+1x150'}
      # b: keeps up; c: within the estimate's slack with the refused rows; d: nothing arrives, a flat queue
      - {series: 'hnx_lake_writer_rows_staged_total{instance="b", table="t"}', values: '0+60x150'}
      - {series: 'hnx_lake_writer_rows_committed_total{instance="b", table="t"}', values: '0+60x150'}
      - {series: 'hnx_lake_writer_rows_rejected_total{instance="b", table="t"}', values: '0x150'}
      - {series: 'hnx_lake_writer_pending_objects{instance="b", table="t"}', values: '1+1x150'}
      - {series: 'hnx_lake_writer_rows_staged_total{instance="c", table="t"}', values: '0+60x150'}
      - {series: 'hnx_lake_writer_rows_committed_total{instance="c", table="t"}', values: '0+57x150'}
      - {series: 'hnx_lake_writer_rows_rejected_total{instance="c", table="t"}', values: '0+3x150'}
      - {series: 'hnx_lake_writer_pending_objects{instance="c", table="t"}', values: '1+1x150'}
      - {series: 'hnx_lake_writer_rows_staged_total{instance="d", table="t"}', values: '5x150'}
      - {series: 'hnx_lake_writer_rows_committed_total{instance="d", table="t"}', values: '5x150'}
      - {series: 'hnx_lake_writer_rows_rejected_total{instance="d", table="t"}', values: '0x150'}
      - {series: 'hnx_lake_writer_pending_objects{instance="d", table="t"}', values: '5x150'}
      # e: seen 2026-12-22: 143.5 rows/s staged, 125.7 committed, 12 objects waiting at most an hour
      - {series: 'hnx_lake_writer_rows_staged_total{instance="e", table="t"}', values: '0+8610x150'}
      - {series: 'hnx_lake_writer_rows_committed_total{instance="e", table="t"}', values: '0+7542x150'}
      - {series: 'hnx_lake_writer_rows_rejected_total{instance="e", table="t"}', values: '0x150'}
      - {series: 'hnx_lake_writer_pending_objects{instance="e", table="t"}', values: '12x150'}
      - {series: 'hnx_lake_writer_oldest_pending_age_seconds{instance="e", table="t"}', values: '3601x150'}
      - {series: 'hnx_lake_writer_oldest_pending_limit_seconds{instance="e", table="t"}', values: '21600x150'}
      # f: seen the same day: 6.40 staged, 5.32 committed, one object
      - {series: 'hnx_lake_writer_rows_staged_total{instance="f", table="t"}', values: '0+384x150'}
      - {series: 'hnx_lake_writer_rows_committed_total{instance="f", table="t"}', values: '0+319x150'}
      - {series: 'hnx_lake_writer_rows_rejected_total{instance="f", table="t"}', values: '0x150'}
      - {series: 'hnx_lake_writer_pending_objects{instance="f", table="t"}', values: '1x150'}
      - {series: 'hnx_lake_writer_oldest_pending_age_seconds{instance="f", table="t"}', values: '300x150'}
      - {series: 'hnx_lake_writer_oldest_pending_limit_seconds{instance="f", table="t"}', values: '21600x150'}
      # g: a stopped writer: no counter moves, the queue grows
      - {series: 'hnx_lake_writer_rows_staged_total{instance="g", table="t"}', values: '900x150'}
      - {series: 'hnx_lake_writer_rows_committed_total{instance="g", table="t"}', values: '900x150'}
      - {series: 'hnx_lake_writer_rows_rejected_total{instance="g", table="t"}', values: '0x150'}
      - {series: 'hnx_lake_writer_pending_objects{instance="g", table="t"}', values: '1+1x150'}
      - {series: 'hnx_lake_writer_oldest_pending_age_seconds{instance="g", table="t"}', values: '0+60x150'}
      - {series: 'hnx_lake_writer_oldest_pending_limit_seconds{instance="g", table="t"}', values: '21600x150'}
      # h: big objects: the count stays flat while the oldest ages past half its limit
      - {series: 'hnx_lake_writer_rows_staged_total{instance="h", table="t"}', values: '0+60x150'}
      - {series: 'hnx_lake_writer_rows_committed_total{instance="h", table="t"}', values: '0+10x150'}
      - {series: 'hnx_lake_writer_rows_rejected_total{instance="h", table="t"}', values: '0x150'}
      - {series: 'hnx_lake_writer_pending_objects{instance="h", table="t"}', values: '40x150'}
      - {series: 'hnx_lake_writer_oldest_pending_age_seconds{instance="h", table="t"}', values: '12000x150'}
      - {series: 'hnx_lake_writer_oldest_pending_limit_seconds{instance="h", table="t"}', values: '21600x150'}
      # i: a table with no age limit (0): the age alone says nothing
      - {series: 'hnx_lake_writer_rows_staged_total{instance="i", table="t"}', values: '0+60x150'}
      - {series: 'hnx_lake_writer_rows_committed_total{instance="i", table="t"}', values: '0+10x150'}
      - {series: 'hnx_lake_writer_rows_rejected_total{instance="i", table="t"}', values: '0x150'}
      - {series: 'hnx_lake_writer_pending_objects{instance="i", table="t"}', values: '40x150'}
      - {series: 'hnx_lake_writer_oldest_pending_age_seconds{instance="i", table="t"}', values: '12000x150'}
      - {series: 'hnx_lake_writer_oldest_pending_limit_seconds{instance="i", table="t"}', values: '0x150'}
    alert_rule_test:
      - eval_time: 20m
        alertname: LakeWriterCommitSlowerThanStaging
        exp_alerts: []
      - eval_time: 100m
        alertname: LakeWriterCommitSlowerThanStaging
        exp_alerts:
          - exp_labels: {severity: warning, instance: a, table: t}
            exp_annotations: {summary: "a lake table t: rows are committed more slowly than they arrive, or not at all (0.2 rows/s), for 30 minutes and the backlog is growing (hnx-lake-writer status; journalctl -u 'hnx-lake-writer@t')"}
          - exp_labels: {severity: warning, instance: g, table: t}
            exp_annotations: {summary: "g lake table t: rows are committed more slowly than they arrive, or not at all (0.0 rows/s), for 30 minutes and the backlog is growing (hnx-lake-writer status; journalctl -u 'hnx-lake-writer@t')"}
          - exp_labels: {severity: warning, instance: h, table: t}
            exp_annotations: {summary: "h lake table t: rows are committed more slowly than they arrive, or not at all (0.2 rows/s), for 30 minutes and the backlog is growing (hnx-lake-writer status; journalctl -u 'hnx-lake-writer@t')"}
"""

CERT_TESTS = """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a certificate under 14 days warns, under 3 days pages, a long one and a non-TLS probe do not
    interval: 1h
    input_series:
      # expiry timestamps against the evaluation time (3600 s into the test): 10 d left, 2 d left, already expired, 60 d left, a plain-HTTP probe's 0
      - {series: 'probe_success{job="probe", service="w", instance="https://w/"}', values: '1x3'}
      - {series: 'probe_ssl_earliest_cert_expiry{job="probe", service="w", instance="https://w/"}', values: '867600x3'}
      - {series: 'probe_ssl_earliest_cert_expiry{job="probe", service="c", instance="https://c/"}', values: '176400x3'}
      - {series: 'probe_ssl_earliest_cert_expiry{job="probe", service="x", instance="https://x/"}', values: '1x3'}
      - {series: 'probe_ssl_earliest_cert_expiry{job="probe", service="ok", instance="https://ok/"}', values: '5184000x3'}
      - {series: 'probe_ssl_earliest_cert_expiry{job="probe", service="plain", instance="http://p/"}', values: '0x3'}
    alert_rule_test:
      - eval_time: 1h
        alertname: CertExpiringSoon
        exp_alerts:
          - exp_labels: {severity: warning, job: probe, service: w, instance: "https://w/"}
            exp_annotations: {summary: "w (https://w/) certificate expires in 10d 0h 0m 0s: under 14 days, renewal is not happening"}
      - eval_time: 1h
        alertname: CertExpiryCritical
        exp_alerts:
          - exp_labels: {severity: critical, job: probe, service: c, instance: "https://c/"}
            exp_annotations: {summary: "c (https://c/) certificate expires in 2d 0h 0m 0s (or has expired): under 3 days"}
          - exp_labels: {severity: critical, job: probe, service: x, instance: "https://x/"}
            exp_annotations: {summary: "x (https://x/) certificate expires in -59m 59s (or has expired): under 3 days"}
"""


def _rule_unit_test(tmp_path, text, **over):
    require_tool("docker")
    assert render(tmp_path, **over).returncode == 0
    work = tmp_path / "rules"
    work.mkdir()
    shutil.copy(tmp_path / "data/config/rules.yml", work / "rules.yml")
    (work / "tests.yml").write_text(text)
    for p in (work, work / "rules.yml", work / "tests.yml"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = _promtool(
        tmp_path, "test", "rules", "/etc/prometheus/tests.yml", mounts={work: "/etc/prometheus"}
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_reliability_rules_fire_on_what_they_should_and_not_on_what_they_should_not(tmp_path):
    _rule_unit_test(
        tmp_path,
        RELIABILITY_TESTS,
        prometheus_alert_critical_units=r"wazuh-agent\.service|hnx-lake-writer@.+\.service|vector\.service|hnx-llamacpp.*\.service",
    )


def test_the_failed_unit_rules_want_the_unit_seen_in_half_of_the_good_scrapes(tmp_path):
    """Without it, a unit unloaded after seconds in failed is judged on those samples alone (runs without promtool)."""
    assert render(tmp_path).returncode == 0
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    by = {x["alert"]: x for g in rules["groups"] for x in g["rules"] if "alert" in x}
    for name, window in (
        ("SystemdUnitFailed", "15m"),
        ("CriticalUnitFailed", "5m"),
        ("TimerJobNotSucceeding", "1h"),
    ):
        expr = by[name]["expr"]
        selector = re.search(r"avg_over_time\((.+?)\[", expr)[1]
        assert (
            f"unless (count_over_time({selector}[{window}]) < on (instance, job) group_left () "
            f"(0.5 * max by (instance, job) (sum_over_time(up[{window}]))))"
        ) in expr, name


def test_the_certificate_rules_bands_and_the_non_tls_probe(tmp_path):
    _rule_unit_test(tmp_path, CERT_TESTS, prometheus_probes_enabled=True)


def test_no_certificate_rule_without_probes(tmp_path):
    assert render(tmp_path).returncode == 0
    text = (tmp_path / "data/config/rules.yml").read_text()
    assert "CertExpir" not in text and "CriticalUnitFailed" in text


@pytest.mark.parametrize(
    "over",
    [
        {"prometheus_alert_critical_units": 'a"b'},
        {"prometheus_alert_critical_units": "a`b"},
        {"prometheus_alert_unit_failed_for": "soon"},
        {"prometheus_alert_fill_horizon_hours": 0},
        {"prometheus_alert_cert_warning_days": 2, "prometheus_alert_cert_critical_days": 3},
    ],
)
def test_a_malformed_reliability_setting_is_refused(tmp_path, over):
    assert render(tmp_path, **over).returncode != 0


# GatewayRoleAllFailing exists for a model role whose every call failed (502 upstream_unavailable,
# after a few hang-ups) for five days, in bursts of a few calls an hour, while nothing watched the
# gateway's own outcomes. The gateway starts every role's outcome counters at 0.
_GW_FIRING = """\
          - exp_labels: {severity: critical, role: fast}
            exp_annotations:
              summary: "model role fast has answered no call successfully in 6h (5 or more failed): every caller of it is getting errors (upstream_unavailable or hang-ups)"
              runbook: "modules/prometheus/README.md#gateway-role-alert: compare the role's bound model with the backend's /v1/models, read hnx_gateway_upstream_attempts_total for the failing deployment, then the gateway log's 'deployment failed' reason"
"""  # fmt: skip

GATEWAY_TESTS = f"""\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: a role with only failures in the window fires, and clears on its first success
    interval: 5m
    input_series:
      # 3 hang-ups, then 2 errors every 30 min; one success at 4h
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="fast", outcome="client_gone"}}', values: '0 3x60'}}
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="fast", outcome="error"}}', values: '0 0 0 0 0 0 2 2 2 2 2 2 4 4 4 4 4 4 6 6 6 6 6 6 8x40'}}
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="fast", outcome="ok"}}', values: '7x47 8x20'}}
    alert_rule_test:
      - eval_time: 20m
        alertname: GatewayRoleAllFailing
        exp_alerts: []
      - eval_time: 60m
        alertname: GatewayRoleAllFailing
        exp_alerts:
{_GW_FIRING}      - eval_time: 4h10m
        alertname: GatewayRoleAllFailing
        exp_alerts: []
  - name: failures beside successes, refusals alone and a few failures do not fire
    interval: 5m
    input_series:
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="mixed", outcome="error"}}', values: '0+1x60'}}
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="mixed", outcome="ok"}}', values: '0+1x60'}}
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="denied", outcome="refused"}}', values: '0+5x60'}}
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="denied", outcome="ok"}}', values: '0x60'}}
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="few", outcome="error"}}', values: '0 1 2 3x60'}}
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="few", outcome="ok"}}', values: '0x60'}}
    alert_rule_test:
      - eval_time: 2h
        alertname: GatewayRoleAllFailing
        exp_alerts: []
  - name: a gateway restart (every counter back to 0) neither hides the failures nor reads as a success
    interval: 5m
    input_series:
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="fast", outcome="error"}}', values: '0 2 4 6 0 2 4 6 8x20'}}
      - {{series: 'hnx_gateway_requests_total{{job="inference", role="fast", outcome="ok"}}', values: '4 4 4 4 0x24'}}
    alert_rule_test:
      - eval_time: 60m
        alertname: GatewayRoleAllFailing
        exp_alerts:
{_GW_FIRING}"""


def test_the_gateway_role_rule_fires_and_clears_on_what_it_should(tmp_path):
    _rule_unit_test(tmp_path, GATEWAY_TESTS)
    rules = (tmp_path / "data/config/rules.yml").read_text()
    assert "- name: hnx-gateway" in rules and "alert: GatewayRoleAllFailing" in rules


@pytest.mark.parametrize(
    "over",
    [
        {"prometheus_alert_gateway_role_window": "six hours"},
        {"prometheus_alert_gateway_role_for": "0m"},
        {"prometheus_alert_gateway_role_min_failures": 0},
    ],
)
def test_a_malformed_gateway_rule_setting_is_refused(tmp_path, over):
    assert render(tmp_path, **over).returncode != 0


_PROMPT_REFUSED = """\
          - exp_labels: {severity: warning, role: far}
            exp_annotations:
              summary: "model role far: the prompt check refused a call in the last 1h: nothing was sent and the job that asked got no answer"
              runbook: "modules/prometheus/README.md#gateway-prompt-refusal-alert: the gateway's log line 'prompt check' with verdict=refused names the caller, classes and digest; a held prompt is listed by hnx prompt-check held and an operator releases it once with hnx prompt-check release; if the refusal was right, nothing needs doing"
"""  # fmt: skip

PROMPT_REFUSED_TESTS = f"""\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: the first refusal fires at once and clears when it leaves the window
    interval: 1m
    input_series:
      - {{series: 'hnx_gateway_prompt_refused_total{{job="inference", role="far"}}', values: '0x9 1x120'}}
    alert_rule_test:
      - eval_time: 9m
        alertname: GatewayPromptRefused
        exp_alerts: []
      - eval_time: 11m
        alertname: GatewayPromptRefused
        exp_alerts:
{_PROMPT_REFUSED}      - eval_time: 90m
        alertname: GatewayPromptRefused
        exp_alerts: []
  - name: a counter that stays where it is, and a restart back to 0, stay quiet
    interval: 1m
    input_series:
      - {{series: 'hnx_gateway_prompt_refused_total{{job="inference", role="quiet"}}', values: '0x120'}}
      - {{series: 'hnx_gateway_prompt_refused_total{{job="inference", role="old"}}', values: '3x60 0x60'}}
    alert_rule_test:
      - eval_time: 30m
        alertname: GatewayPromptRefused
        exp_alerts: []
      - eval_time: 90m
        alertname: GatewayPromptRefused
        exp_alerts: []
"""


def test_the_refused_prompt_rule_fires_on_the_first_refusal_and_stays_quiet_without_one(tmp_path):
    _rule_unit_test(tmp_path, PROMPT_REFUSED_TESTS)


def test_the_refused_prompt_window_is_a_setting(tmp_path):
    assert render(tmp_path, prometheus_alert_gateway_prompt_refused_window="6h").returncode == 0
    rules = (tmp_path / "data/config/rules.yml").read_text()
    assert "increase(hnx_gateway_prompt_refused_total[6h])) > 0" in rules


def test_a_malformed_refused_prompt_window_is_refused(tmp_path):
    assert render(tmp_path, prometheus_alert_gateway_prompt_refused_window="soon").returncode != 0


# ----------------------------------------------------------------------------- gateway backend probes
# (README "Gateway backend probes"). On 2026-12-07 one of four main-reasoner backends was dead for 49 min:
# the gateway routed around it and the role never failed a call, so only a per-backend probe sees it. The
# targets are the gateway role's own generator output for the site's spec (the gateway role's fixture
# here: two local backends serving three deployments, one cloud deployment that is never probed).

GW_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "gateway"


def _gw_spec(tmp_path: Path) -> str:
    d = tmp_path / "site"
    d.mkdir(exist_ok=True)
    for f in ("gateway.yml", "model_roles.json"):
        (d / f).write_text((GW_FIXTURES / f).read_text())
    return str(d / "gateway.yml")


def _gw_on(tmp_path: Path, **kw) -> dict:
    return {
        "prometheus_probes_enabled": True,
        "prometheus_gateway_backend_probes": True,
        "prometheus_gateway_spec": _gw_spec(tmp_path),
        **kw,
    }


def _rules_by_name(tmp_path: Path) -> dict:
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    out: dict = {}
    for g in rules["groups"]:
        for x in g["rules"]:
            if "alert" in x:
                out.setdefault(x["alert"], []).append(x)
    return out


def test_gateway_backend_probes_are_off_by_default(tmp_path):
    assert render(tmp_path).returncode == 0
    cfg = yaml.safe_load((tmp_path / "data/config/prometheus.yml").read_text())
    jobs = [j["job_name"] for j in cfg["scrape_configs"]]
    assert "gateway-backend" not in jobs and "gateway-backend-drain" not in jobs
    by = _rules_by_name(tmp_path)
    assert "GatewayBackendDown" not in by and "GatewayBackendUnprobed" not in by
    # the traffic rule needs only the gateway's counters, so it is always there
    assert "GatewayBackendFailing" in by
    assert not (tmp_path / "data/config/generated/gateway_backend_targets.yml").exists()
    assert (tmp_path / "data/config/drain").is_dir()


def test_the_backend_targets_are_every_local_deployment_of_the_gateway_spec(tmp_path):
    r = render(tmp_path, **_gw_on(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    data = tmp_path / "data/config"
    targets = yaml.safe_load((data / "generated/gateway_backend_targets.yml").read_text())
    got = {t["labels"]["deployment"]: (t["targets"], t["labels"]) for t in targets}
    # the generator's own rendering of the same spec: each local deployment's base_url + /health
    out = tmp_path / "gw-render"
    cli = [sys.executable, "-m", "homelabnext.cli", "gen", "gateway", "render"]
    g = subprocess.run(
        [*cli, _gw_spec(tmp_path), str(out)],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
    )
    assert g.returncode == 0, g.stdout + g.stderr
    base = {
        d["id"]: d["base_url"]
        for r in json.loads((out / "gateway/gateway.json").read_text())["roles"].values()
        for d in r["deployments"]
    }
    fast = base["fast-classifier-1"] + "/health"
    pool = base["general-1"] + "/health"
    assert (
        base["embedder-1"] == base["fast-classifier-1"]
    )  # two roles bound to one backend: two targets
    assert got == {
        "embedder-1": (
            [fast],
            {"role": "embedder", "deployment": "embedder-1", "backend": "fast-classifier"},
        ),
        "fast-classifier-1": (
            [fast],
            {
                "role": "fast-classifier",
                "deployment": "fast-classifier-1",
                "backend": "fast-classifier",
            },
        ),
        "general-1": (
            [pool],
            {"role": "general", "deployment": "general-1", "backend": "pool"},
        ),
    }  # general-2 is the cloud deployment: never probed
    cfg = yaml.safe_load((data / "prometheus.yml").read_text())
    job = next(j for j in cfg["scrape_configs"] if j["job_name"] == "gateway-backend")
    assert job["params"] == {"module": ["gateway_backend"]}
    assert job["file_sd_configs"] == [
        {"files": ["/etc/prometheus/generated/gateway_backend_targets.yml"]}
    ]
    assert {"target_label": "__address__", "replacement": "blackbox:9115"} in job["relabel_configs"]
    drain = next(j for j in cfg["scrape_configs"] if j["job_name"] == "gateway-backend-drain")
    assert drain["file_sd_configs"][0]["files"] == ["/etc/prometheus/drain/*.yml"]
    mod = yaml.safe_load((data / "blackbox/blackbox.yml").read_text())["modules"]["gateway_backend"]
    assert mod["http"]["valid_status_codes"] == [200]
    assert mod["http"]["fail_if_body_matches_regexp"] == [
        '"loading"\\s*:\\s*true',
        '"value"\\s*:\\s*"loading"',
    ]
    by = _rules_by_name(tmp_path)
    down = by["GatewayBackendDown"]
    assert [d["labels"]["reason"] for d in down] == ["unreachable", "loading"]
    assert [d["for"] for d in down] == ["5m", "10m"]
    assert all(d["labels"]["severity"] == "critical" for d in down)
    # the cloud deployment is known to the gateway and deliberately unprobed: not reported
    assert 'deployment!~"general-2"' in by["GatewayBackendUnprobed"][0]["expr"]
    assert by["GatewayBackendDrainedTooLong"][0]["for"] == "24h"


def test_an_excluded_deployment_is_not_probed_and_not_reported_unprobed(tmp_path):
    r = render(tmp_path, **_gw_on(tmp_path, prometheus_gateway_backend_exclude=["embedder-1"]))
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "data/config/generated/gateway_backend_targets.yml").read_text()
    assert "embedder-1" not in text and "general-1" in text
    assert (
        'deployment!~"embedder-1|general-2"'
        in _rules_by_name(tmp_path)["GatewayBackendUnprobed"][0]["expr"]
    )


def test_a_spec_the_generator_cannot_render_fails_the_deploy(tmp_path):
    over = _gw_on(tmp_path)
    over["prometheus_gateway_spec"] = str(tmp_path / "site" / "missing.yml")
    assert render(tmp_path, **over).returncode != 0
    assert not (tmp_path / "data/config/generated/gateway_backend_targets.yml").exists()


def test_turning_the_backend_probes_off_removes_the_target_list(tmp_path):
    assert render(tmp_path, **_gw_on(tmp_path)).returncode == 0
    listing = tmp_path / "data/config/generated/gateway_backend_targets.yml"
    assert listing.exists()
    assert render(tmp_path, prometheus_probes_enabled=True).returncode == 0
    assert not listing.exists()


def test_a_drain_file_survives_a_deploy(tmp_path):
    assert render(tmp_path, **_gw_on(tmp_path)).returncode == 0
    drain = tmp_path / "data/config/drain/general-1.yml"
    drain.write_text("- targets: [general-1]\n  labels: {reason: bench}\n")
    assert render(tmp_path, **_gw_on(tmp_path)).returncode == 0
    assert drain.read_text().startswith("- targets: [general-1]")


def test_a_second_run_with_backend_probes_changes_nothing(tmp_path):
    assert render(tmp_path, **_gw_on(tmp_path)).returncode == 0
    again = render(tmp_path, **_gw_on(tmp_path))
    assert again.returncode == 0, again.stdout + again.stderr
    assert "changed=0" in again.stdout, again.stdout


@pytest.mark.parametrize(
    "over",
    [
        {"prometheus_probes_enabled": False},
        {"prometheus_gateway_spec": "relative/gateway.yml"},
        {"prometheus_gateway_spec": ""},
        {"prometheus_gateway_spec_root": "../site"},
        {"prometheus_gateway_backend_probe_path": "health"},
        {"prometheus_gateway_backend_probe_path": "/health?x=1"},
        {"prometheus_gateway_backend_probe_timeout": "60s"},
        {"prometheus_gateway_backend_probe_interval": "1h"},
        {"prometheus_gateway_backend_exclude": ["Main Reasoner"]},
        {"prometheus_gateway_backend_exclude": "general-1"},
        {"prometheus_alert_gateway_backend_down_for": "five minutes"},
        {"prometheus_alert_gateway_backend_drain_max": "0h"},
        {"prometheus_alert_gateway_backend_failing_min": 0},
    ],
    ids=lambda o: next(iter(o)) + "=" + str(next(iter(o.values()))),
)
def test_a_malformed_gateway_backend_setting_is_refused(tmp_path, over):
    assert render(tmp_path, **_gw_on(tmp_path, **over)).returncode != 0


def test_the_configuration_with_gateway_backend_probes_passes_the_products_checks(tmp_path):
    docker = require_tool("docker")
    assert render(tmp_path, **_gw_on(tmp_path)).returncode == 0
    data = tmp_path / "data"
    (data / "config/drain/general-1.yml").write_text(
        "- targets: [general-1]\n  labels: {reason: bench}\n"
    )
    for p in data.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    data.chmod(0o755)
    r = _promtool(
        tmp_path,
        "check", "config", "/etc/prometheus/prometheus.yml",
        mounts={data / "config": "/etc/prometheus",
                data / "scrape-credentials": "/etc/hnx/scrape-credentials"},
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    bb = subprocess.run(
        [docker, "run", "--rm", "-v", f"{data / 'config/blackbox'}:/etc/blackbox:ro",
         BLACKBOX_IMAGE, "--config.file=/etc/blackbox/blackbox.yml", "--config.check"],
        capture_output=True, text=True, timeout=300,
    )  # fmt: skip
    assert bb.returncode == 0, bb.stdout + bb.stderr


_GWB_DOWN = """\
          - exp_labels: {severity: critical, reason: unreachable, job: gateway-backend, role: mr, deployment: mr-4, instance: "b4-8014.example.internal/health"}
            exp_annotations:
              summary: "gateway backend mr-4 (role mr) is not answering b4-8014.example.internal/health (for 5m): the gateway is routing around it, the role is short of capacity"
              runbook: "modules/prometheus/README.md#gateway-backend-probes: curl the backend's health path from the gateway's guest, then the backend's own service; for planned work, drain it (a file in the drain directory)"
"""  # fmt: skip


def _gwb_loading(dep: str, port: int) -> str:
    return f"""\
          - exp_labels: {{severity: critical, reason: loading, job: gateway-backend, role: mr, deployment: {dep}, instance: "b-{port}.example.internal/health"}}
            exp_annotations:
              summary: "gateway backend {dep} (role mr) has been loading its model for 10m (b-{port}.example.internal/health): a load that long is stuck; the gateway is routing around it"
              runbook: "modules/prometheus/README.md#gateway-backend-probes: read the backend's own log for the load; for planned work, drain it (a file in the drain directory)"
"""  # fmt: skip


_P4 = 'job="gateway-backend", role="mr", deployment="mr-4", instance="b4-8014.example.internal/health"'
_P1 = 'job="gateway-backend", role="mr", deployment="mr-1", instance="b1-8000.example.internal/health"'
_D4 = 'job="gateway-backend-drain", deployment="mr-4", instance="mr-4"'

GATEWAY_BACKEND_TESTS = (
    """\
rule_files: [/etc/prometheus/rules.yml]
evaluation_interval: 1m
tests:
  - name: the 2026-12-07 shape - one backend resets every connection while its siblings answer - pages after 5m and clears
    interval: 1m
    input_series:
      - {series: 'probe_success{P4}', values: '1 1 0x9 1x6'}
      - {series: 'probe_http_status_code{P4}', values: '200 200 0x9 200x6'}
      - {series: 'probe_success{P1}', values: '1x17'}
      - {series: 'probe_http_status_code{P1}', values: '200x17'}
    alert_rule_test:
      - eval_time: 6m
        alertname: GatewayBackendDown
        exp_alerts: []
      - eval_time: 8m
        alertname: GatewayBackendDown
        exp_alerts:
DOWN      - eval_time: 14m
        alertname: GatewayBackendDown
        exp_alerts: []
  - name: a model still loading (a 200 that says loading, or llama.cpp's 503) waits 10m, not 5m
    interval: 1m
    input_series:
      - {series: 'probe_success{job="gateway-backend", role="mr", deployment="mr-5", instance="b-8015.example.internal/health"}', values: '1 0x15'}
      - {series: 'probe_http_status_code{job="gateway-backend", role="mr", deployment="mr-5", instance="b-8015.example.internal/health"}', values: '200x16'}
      - {series: 'probe_success{job="gateway-backend", role="mr", deployment="mr-6", instance="b-8016.example.internal/health"}', values: '1 0x15'}
      - {series: 'probe_http_status_code{job="gateway-backend", role="mr", deployment="mr-6", instance="b-8016.example.internal/health"}', values: '200 503x15'}
    alert_rule_test:
      - eval_time: 8m
        alertname: GatewayBackendDown
        exp_alerts: []
      - eval_time: 12m
        alertname: GatewayBackendDown
        exp_alerts:
LOAD5LOAD6  - name: a drained backend does not page, and pages again 5m after the drain is removed
    interval: 1m
    input_series:
      - {series: 'probe_success{P4}', values: '1 0x25'}
      - {series: 'probe_http_status_code{P4}', values: '200 0x25'}
      - {series: 'up{D4}', values: '1x11 stale'}
    alert_rule_test:
      - eval_time: 10m
        alertname: GatewayBackendDown
        exp_alerts: []
      - eval_time: 15m
        alertname: GatewayBackendDown
        exp_alerts: []
      - eval_time: 19m
        alertname: GatewayBackendDown
        exp_alerts:
DOWN  - name: a drain still in place after 24h warns
    interval: 1m
    input_series:
      - {series: 'up{D4}', values: '1x1500'}
    alert_rule_test:
      - eval_time: 23h
        alertname: GatewayBackendDrainedTooLong
        exp_alerts: []
      - eval_time: 24h10m
        alertname: GatewayBackendDrainedTooLong
        exp_alerts:
          - exp_labels: {severity: warning, job: gateway-backend-drain, deployment: mr-4, instance: mr-4}
            exp_annotations:
              summary: "gateway backend mr-4 has been drained (its alerts silenced) for 24h: remove its file from the drain directory, or remove the backend from the gateway spec"
  - name: a deployment whose every call fails while its health probe passes warns; not one already down, not one that also answers
    interval: 1m
    input_series:
      - {series: 'hnx_gateway_upstream_attempts_total{job="inference", role="mr", deployment="mr-2", result="failed"}', values: '0+1x40'}
      - {series: 'hnx_gateway_upstream_attempts_total{job="inference", role="mr", deployment="mr-2", result="answered"}', values: '3x40'}
      - {series: 'probe_success{job="gateway-backend", role="mr", deployment="mr-2", instance="b2-8001.example.internal/health"}', values: '1x40'}
      - {series: 'hnx_gateway_upstream_attempts_total{job="inference", role="mr", deployment="mr-3", result="failed"}', values: '0+1x40'}
      - {series: 'hnx_gateway_upstream_attempts_total{job="inference", role="mr", deployment="mr-3", result="answered"}', values: '3x40'}
      - {series: 'probe_success{job="gateway-backend", role="mr", deployment="mr-3", instance="b3-8013.example.internal/health"}', values: '0x40'}
      - {series: 'hnx_gateway_upstream_attempts_total{job="inference", role="mr", deployment="mr-1", result="failed"}', values: '0+1x40'}
      - {series: 'hnx_gateway_upstream_attempts_total{job="inference", role="mr", deployment="mr-1", result="answered"}', values: '0+1x40'}
    alert_rule_test:
      - eval_time: 4m
        alertname: GatewayBackendFailing
        exp_alerts: []
      - eval_time: 20m
        alertname: GatewayBackendFailing
        exp_alerts:
          - exp_labels: {severity: warning, role: mr, deployment: mr-2}
            exp_annotations:
              summary: "gateway backend mr-2 (role mr) failed every call it was given in 30m (5 or more): the gateway routes around it, the role is short of capacity"
              runbook: "modules/prometheus/README.md#gateway-backend-probes: read the gateway log's 'deployment failed' reason for the deployment, then compare its /v1/models with the role's bound model"
  - name: a deployment the running gateway counts and no probe covers warns; the cloud one and a probed one do not
    interval: 1m
    input_series:
      - {series: 'hnx_gateway_upstream_attempts_total{job="inference", role="mr", deployment="mr-9", result="answered"}', values: '0x40'}
      - {series: 'hnx_gateway_upstream_attempts_total{job="inference", role="general", deployment="general-2", result="answered"}', values: '0x40'}
      - {series: 'hnx_gateway_upstream_attempts_total{job="inference", role="mr", deployment="mr-1", result="answered"}', values: '0x40'}
      - {series: 'probe_success{P1}', values: '1x40'}
    alert_rule_test:
      - eval_time: 20m
        alertname: GatewayBackendUnprobed
        exp_alerts: []
      - eval_time: 35m
        alertname: GatewayBackendUnprobed
        exp_alerts:
          - exp_labels: {severity: warning, role: mr, deployment: mr-9}
            exp_annotations:
              summary: "gateway deployment mr-9 (role mr) has no backend probe: redeploy the metrics module so its target list matches the gateway's spec"
""".replace("{P4}", "{" + _P4 + "}")
    .replace("{P1}", "{" + _P1 + "}")
    .replace("{D4}", "{" + _D4 + "}")
    .replace("DOWN", _GWB_DOWN)
    .replace("LOAD5", _gwb_loading("mr-5", 8015))
    .replace("LOAD6", _gwb_loading("mr-6", 8016))
)


def test_the_gateway_backend_rules_fire_and_clear_on_what_they_should(tmp_path):
    _rule_unit_test(tmp_path, GATEWAY_BACKEND_TESTS, **_gw_on(tmp_path))


def test_a_site_that_expects_the_ingest_is_also_paged_when_it_says_nothing(tmp_path):
    def expr(**over):
        assert render(tmp_path, **over).returncode == 0
        rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
        return next(
            x["expr"]
            for g in rules["groups"]
            for x in g["rules"]
            if x.get("alert") == "IntelIngestStale"
        )

    assert "absent" not in expr()
    assert "or absent(hnx_intel_ingest_last_finished_timestamp_seconds)" in expr(
        prometheus_alert_intel_ingest_expected=True
    )


# ----------------------------------------------------------------------------- incident routes


def _incident_host(**over):
    host = {
        "name": "gpu-a",
        "instance_regex": "gpu-a:9100",
        "service_regex": "model-a",
        "self_repair": True,
        "recovered_when": ['hw_gpu_count{host="gpu-a"} == bool 2'],
    }
    host.update(over)
    return {k: v for k, v in host.items() if v is not None}


def _incident(**over):
    """The README's incident route, with ``over`` applied (None deletes a key)."""
    route = {
        "name": "cards",
        "topic": "gpu-critical",
        "match": {"alertname_in": ["GpuLost"], "label_regex": {"service": "model-"}},
        "hosts": [_incident_host()],
    }
    route.update(over)
    return {k: v for k, v in route.items() if v is not None}


@pytest.mark.parametrize(
    "over",
    [
        {},
        {"mode": "at_once"},
        {"mode": "off"},
        {"mode": False},  # what YAML makes of a bare off
        {"ring_after_seconds": 600, "lingers": ["GpuDriverError"], "general_topic_too": True},
        {"subjects": [{"name": "Graphics card", "alertname_in": ["GpuLost"]}, {"name": "Server"}]},
        {"hosts": [_incident_host(note="It runs the classifier; nothing else does its work.")]},
        {
            "hosts": [
                _incident_host(instance_regex=None, service_regex=None, label_regex={"node": "a"})
            ]
        },
    ],
    ids=lambda o: json.dumps(o)[:60],
)
def test_a_well_formed_incident_route_is_accepted(tmp_path, over):
    extra = pvars(
        tmp_path,
        prometheus_incident_routes=[_incident(**over)],
        prometheus_incident_timezone="Europe/Berlin",
        prometheus_incident_history=[{"host": "gpu-a", "start": "2026-01-31T12:00:00Z"}],
    )
    r = run_steps(tmp_path, RENDER, extra, SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "bad",
    [
        {"prometheus_incident_routes": "cards"},
        {"prometheus_incident_routes": [_incident(), _incident()]},
        {"prometheus_incident_timezone": "Berlin time"},
        {"prometheus_incident_history": [{"host": "gpu-a", "start": "yesterday"}]},
        {
            "prometheus_incident_history": [
                {"host": "gpu-a", "start": "2026-01-31T12:00:00Z", "x": 1}
            ]
        },
        *(
            {"prometheus_incident_routes": [_incident(**over)]}
            for over in (
                {"name": "GPU Route"},
                {"topic": None},
                {"topic": "hnx-heartbeat-metrics"},  # the heartbeat topic
                {"match": {}},
                {"match": {"alertname_in": "GpuLost"}},
                {"mode": "loud"},
                {"ring_after_seconds": 59},
                {"ring_after_seconds": "soon"},
                {"lingers": ["Gpu Lost"]},
                {"subjects": []},
                {"subjects": [{"name": 'Card "x"'}]},
                {"general_topic_too": "yes"},
                {"unknown_key": 1},
                {"hosts": []},
                {"hosts": None},
                {"hosts": [_incident_host(), _incident_host()]},
                {"hosts": [_incident_host(self_repair=None)]},
                {"hosts": [_incident_host(self_repair="yes")]},
                {"hosts": [_incident_host(recovered_when=[])]},  # a host nothing can prove back
                {"hosts": [_incident_host(recovered_when="up")]},
                {"hosts": [_incident_host(instance_regex=None, service_regex=None)]},
                {"hosts": [_incident_host(note="a\nb")]},
                {"hosts": [_incident_host(unknown_key=1)]},
            )
        ),
    ],
    ids=lambda b: json.dumps(b)[:110],
)
def test_a_malformed_incident_setting_is_refused(tmp_path, bad):
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path, **bad), SECRETS)
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert "incident route" in out or "prometheus_incident_" in out, out


def _incidents(tmp_path, routes, **over):
    """The incidents step applied for real, with systemctl's calls in ``systemctl.log``."""
    import grp

    from rolerun import fake

    (tmp_path / "units").mkdir(exist_ok=True)
    (tmp_path / "bin").mkdir(exist_ok=True)
    (tmp_path / "state").mkdir(exist_ok=True)
    called = tmp_path / "systemctl.log"
    extra = pvars(
        tmp_path,
        prometheus_unit_dir=str(tmp_path / "units"),
        prometheus_state_dir=str(tmp_path / "state"),
        prometheus_notify_auth_file=str(tmp_path / "token"),
        prometheus_notify_url="https://notify.example.invalid",  # alerts.yml resolves it first
        prometheus_notify_test_on_change=False,
        prometheus_incident_script=str(tmp_path / "bin" / "prometheus-incident-notify"),
        prometheus_last_run_dir=str(tmp_path / "last-run"),
        prometheus_last_run_group=grp.getgrgid(os.getgid()).gr_name,
        prometheus_systemctl_cli=fake(
            tmp_path / "systemctl",
            f"import sys; open({str(called)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')",
        ),
        prometheus_incident_routes=routes,
    )
    extra.update(over)
    r = run_role(tmp_path, ROLE, "incidents", extra, env=SECRETS)
    return r, called.read_text().splitlines() if called.exists() else []


def test_without_an_incident_route_nothing_is_installed(tmp_path):
    r, called = _incidents(tmp_path, [])
    assert r.returncode == 0, r.stdout + r.stderr
    assert called == [] and not list((tmp_path / "units").iterdir())
    assert not list((tmp_path / "bin").iterdir())


def test_the_incident_sender_is_installed_and_goes_again_with_its_last_route(tmp_path):
    route = _incident(general_topic_too=True, hosts=[_incident_host(note="A sentence.")])
    r, called = _incidents(tmp_path, [route, _incident(name="quiet-one", mode="off")])
    assert r.returncode == 0, r.stdout + r.stderr
    script = tmp_path / "bin" / "prometheus-incident-notify"
    assert oct(script.stat().st_mode & 0o777) == "0o700"
    text = script.read_text()
    compile(text, "prometheus-incident-notify", "exec")  # the rendered routes are valid Python
    assert '"self_repair": True' in text and '"mode": "off"' in text
    assert "daemon-reload" in called and "enable --now hnx-prometheus-incidents.timer" in called
    service = (tmp_path / "units" / "hnx-prometheus-incidents.service").read_text()
    # one sender never waits for the other
    assert "hnx-prometheus-alerts" not in service and "After=" not in service
    assert "ExecStart=/usr/local/libexec/homelabnext/prometheus-incident-notify\n" in service

    for name in ("incident-state.json", "incident-wait.json", "incidents.jsonl"):
        (tmp_path / "state" / name).write_text("{}\n")
    r, called = _incidents(tmp_path, [])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "disable --now hnx-prometheus-incidents.timer" in called
    assert not script.exists() and not list((tmp_path / "units").iterdir())
    assert [p.name for p in (tmp_path / "state").iterdir()] == [
        "incidents.jsonl"
    ]  # the record stays


@pytest.mark.parametrize(
    "age, good", [(60, True), (3600, False), (None, False)], ids=["recent", "old", "never"]
)
def test_the_health_hook_wants_a_recent_good_run_of_the_incident_sender(tmp_path, age, good):
    (tmp_path / "state").mkdir()
    if age is not None:
        state = {"ok_at": datetime.fromisoformat(_ago(age)).timestamp()}
        (tmp_path / "state" / "incident-state.json").write_text(json.dumps(state))
    extra = pvars(tmp_path, prometheus_forwarder_read_retries=-5, prometheus_forwarder_read_delay=0)
    r = run_role(tmp_path, ROLE, "incidents_health", extra, env=SECRETS)
    out = r.stdout + r.stderr
    assert (r.returncode == 0) is good, out
    assert good or "no good run in 10 minutes" in out


def test_an_incident_topic_that_cannot_be_reached_fails_before_the_timer_starts(tmp_path):
    (tmp_path / "token").write_text("tk_fakefakefakefakefakefakefake0\n")
    r, called = _incidents(
        tmp_path,
        [_incident()],
        prometheus_notify_test_on_change=True,
        prometheus_notify_url="https://notify.example.invalid",  # a name that never resolves
    )
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "did not deliver its test message" in out, out
    assert called == [] and not list((tmp_path / "units").iterdir())
    assert "tk_fake" not in out


# ----------------------------------------------------------------------------- the broker's risk gate


def _gate_rules(tmp_path, **over) -> list[str]:
    assert render(tmp_path, **over).returncode == 0
    rules = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())
    return [
        x["alert"] for g in rules["groups"] if g["name"] == "hnx-broker-gate" for x in g["rules"]
    ]


def test_the_gate_alerts_come_in_two_steps_and_are_off_by_default(tmp_path):
    wired = ["BrokerGateMetricsMissing", "BrokerGateCanaryStale", "BrokerGateNotWired"]
    enforcing = [*wired, "BrokerGateNotEnforcing", "BrokerGateModeNotEnforce"]
    assert _gate_rules(tmp_path) == []
    assert _gate_rules(tmp_path, prometheus_alert_broker_gate="wired") == wired
    assert _gate_rules(tmp_path, prometheus_alert_broker_gate="enforcing") == enforcing
    assert render(tmp_path, prometheus_alert_broker_gate="on").returncode != 0


def test_the_gate_alerts_read_the_gauges_the_broker_writes(tmp_path):
    from homelabnext.broker import gate

    now = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
    page = gate.metrics_text(gate.verdict([], now), now)
    assert render(tmp_path, prometheus_alert_broker_gate="enforcing").returncode == 0
    text = (tmp_path / "data/config/rules.yml").read_text()
    read = set(re.findall(r"hnx_broker_gate_\w+", text))
    assert read and read <= set(re.findall(r"^hnx_broker_gate_\w+", page, re.M))
    assert f"_timestamp_seconds > {gate.CANARY_MAX_AGE_S}\n" in text  # both call the same set old


#: instance -> its gauges: well in shadow; well and enforcing; no test action since minute 0;
#: judged by something else than the site's policy; measured last at minute 0
_NOW, _THEN = "0+60x90", "0x90"
GATE_HOSTS = {
    "shadow": {"mode": 1, "wired": 1, "enforcing": 0},
    "good": {"mode": 2, "wired": 1, "enforcing": 1},
    "quiet": {"mode": 2, "wired": 0, "enforcing": 0, "canary_set_timestamp_seconds": _THEN},
    "wrong": {"mode": 2, "wired": 0, "enforcing": 0},
    "dead": {"mode": 2, "wired": 1, "enforcing": 1, "export_timestamp_seconds": _THEN},
}
#: minute, alert, severity, who fires it, the start of its summary
GATE_CHECKS = [
    (25, "BrokerGateMetricsMissing", "warning", [], ""),
    (40, "BrokerGateMetricsMissing", "warning", ["dead"], "nothing has measured the risk gate"),
    (44, "BrokerGateCanaryStale", "warning", [], ""),
    (55, "BrokerGateCanaryStale", "warning", ["quiet"], "no full set of test actions reached"),
    (55, "BrokerGateNotWired", "critical", ["wrong"], "the risk gate did not judge"),
    (55, "BrokerGateNotEnforcing", "critical", ["shadow", "wrong"], "a test action got the wrong"),
    (55, "BrokerGateModeNotEnforce", "critical", ["shadow"], "the risk gate last judged in mode 1"),
]


def test_the_gate_alerts_fire_for_the_right_broker(tmp_path):
    assert render(tmp_path, prometheus_alert_broker_gate="enforcing").returncode == 0
    groups = yaml.safe_load((tmp_path / "data/config/rules.yml").read_text())["groups"]
    [rules] = [g["rules"] for g in groups if g["name"] == "hnx-broker-gate"]
    said = {r["alert"]: r["annotations"]["summary"] for r in rules}

    def expected(alert, severity, host, start):
        summary = said[alert].replace("{{ $labels.instance }}", host)
        summary = summary.replace("{{ $value }}", str(GATE_HOSTS[host]["mode"]))
        assert summary.startswith(f"{host} broker: {start}"), summary
        return {
            "exp_labels": {"severity": severity, "instance": host},
            "exp_annotations": {"summary": summary},
        }

    clocks = {"canary_set_timestamp_seconds": _NOW, "export_timestamp_seconds": _NOW}
    series = [
        {
            "series": f'hnx_broker_gate_{name}{{instance="{host}"}}',
            "values": f"{value}x90" if isinstance(value, int) else value,
        }
        for host, gauges in GATE_HOSTS.items()
        for name, value in {**clocks, **gauges}.items()
    ]
    checks = [
        {
            "eval_time": f"{minute}m",
            "alertname": alert,
            "exp_alerts": [expected(alert, severity, host, start) for host in hosts],
        }
        for minute, alert, severity, hosts, start in GATE_CHECKS
    ]
    tests = [{"interval": "1m", "input_series": series, "alert_rule_test": checks}]
    tests.append(  # no broker writes them at all
        {
            "interval": "1m",
            "input_series": [{"series": "up", "values": "1x90"}],
            "alert_rule_test": [
                {
                    "eval_time": "15m",
                    "alertname": "BrokerGateMetricsMissing",
                    "exp_alerts": [
                        {
                            "exp_labels": {"severity": "warning"},
                            "exp_annotations": {
                                "summary": said["BrokerGateMetricsMissing"].replace(
                                    "{{ $labels.instance }}", ""
                                )
                            },
                        }
                    ],
                }
            ],
        }
    )
    doc = {"rule_files": ["/etc/prometheus/rules.yml"], "evaluation_interval": "1m", "tests": tests}
    _rule_unit_test(tmp_path, yaml.safe_dump(doc), prometheus_alert_broker_gate="enforcing")


# ----------------------------------------------------------------------------- held alerts


def _hold(**over):
    return {
        "match": {"label_regex": {"alertname": "JobLastRunFailed$"}},
        "for_seconds": 3600,
        **over,
    }


def test_a_well_formed_hold_is_accepted(tmp_path):
    holds = [_hold(), _hold(match={"alertname_in": ["ContainerNotRunning"]}, for_seconds=86400)]
    r = run_steps(tmp_path, RENDER, pvars(tmp_path, prometheus_alert_hold=holds), SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "holds",
    [
        "all",
        [_hold(match=None)],
        [_hold(match={})],
        [_hold(match={"alertname_in": [], "label_regex": {}})],
        [_hold(match={"alertname_in": ["A"], "label_regex": {"severity": "x"}})],
        [_hold(match={"alertname_in": "A"})],
        [_hold(match={"label_regex": {"name": ""}})],
        [_hold(for_seconds=0)],
        [_hold(for_seconds=86401)],
        [_hold(for_seconds="4h")],
        [_hold(unknown_key=1)],
    ],
    ids=lambda h: json.dumps(h)[:60],
)
def test_a_malformed_hold_is_refused(tmp_path, holds):
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path, prometheus_alert_hold=holds), SECRETS)
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert "held alerts" in out or "prometheus_alert_hold" in out, out


# ----------------------------------------------------------------------------- the quiet topic

OWN_JOBS = {"label_regex": {"alertname": "JobLastRunFailed$", "unit": "(?!.*backup)"}}


def _quiet(*entries, topic="quiet-topic", **over):
    return {
        "prometheus_notify_quiet_topic": topic,
        "prometheus_alert_quiet": list(entries),
        **over,
    }


def _long(size):
    """An entry with one pattern of so many characters: the names that are never quiet add up."""
    return {"label_regex": {"name": f"own-(?!.*({'x' * (size - 12)}))"}}


def test_the_quiet_topic_is_off_by_default():
    defaults = yaml.safe_load((Path(ROLE) / "defaults" / "main.yml").read_text())
    assert defaults["prometheus_notify_quiet_topic"] == ""
    assert defaults["prometheus_alert_quiet"] == []


@pytest.mark.parametrize(
    "good",
    [_quiet(), _quiet(OWN_JOBS, {"alertname_in": ["ContainerNotRunning"]}), _quiet(_long(800))],
)
def test_a_well_formed_quiet_setup_is_accepted(tmp_path, good):
    routes = {"prometheus_alert_routes": [_route()], "prometheus_incident_routes": [_incident()]}
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path, **good, **routes), ROUTE_SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "bad",
    [
        _quiet(topic="has space"),
        _quiet(topic="homelabnext-alerts"),  # the alert topic
        _quiet(topic="hnx-heartbeat-metrics"),  # the heartbeat topic
        _quiet(prometheus_alert_routes=[_route(topic="quiet-topic")]),
        _quiet(prometheus_incident_routes=[_incident(topic="quiet-topic")]),
        _quiet(OWN_JOBS, topic=""),  # entries and nowhere to post them
        {**_quiet(), "prometheus_alert_quiet": "all"},
        _quiet("JobLastRunFailed"),
        _quiet({}),
        _quiet({"alertname_in": [], "label_regex": {}}),
        _quiet({"alertname_in": ["A"], "label_regex": {"severity": "x"}}),
        _quiet({"alertname_in": "A"}),
        _quiet({"alertname_in": ["Watchdog"]}),
        _quiet({"label_regex": {"name": ""}}),
        _quiet({"label_regex": {"name": "("}}),
        _quiet({"label_regex": {"name": ".*"}}),
        _quiet({"label_regex": {"name": ".+", "unit": ".+"}}),
        _quiet({"label_regex": {"name": "(?!.*backup)"}}),
        _quiet({"match": OWN_JOBS}),
        _quiet({**OWN_JOBS, "for_seconds": 60}),
        _quiet(_long(801)),
    ],
    ids=lambda b: json.dumps(b)[:110],
)
def test_a_malformed_quiet_setting_is_refused(tmp_path, bad):
    r = run_steps(tmp_path, ["validate"], pvars(tmp_path, **bad), ROUTE_SECRETS)
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert "quiet" in out, out


def test_a_new_quiet_topic_is_tested_once_at_deploy_and_its_entries_are_valid_python(tmp_path):
    import grp
    import http.server
    import threading

    from rolerun import fake

    seen = []

    class Notify(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer((SELF, 0), Notify)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    (tmp_path / "units").mkdir()

    def apply(**over):
        extra = pvars(
            tmp_path,
            prometheus_unit_dir=str(tmp_path / "units"),
            prometheus_notify_url=f"http://{SELF}:{server.server_port}",
            prometheus_notify_allow_plain_http=True,
            prometheus_heartbeat_topic="",
            prometheus_notify_auth_file=str(tmp_path / "auth" / "token"),
            prometheus_route_auth_dir=str(tmp_path / "auth"),
            prometheus_alert_script=str(tmp_path / "bin" / "prometheus-alert-notify"),
            prometheus_last_run_writer=str(tmp_path / "bin" / "hnx-last-run"),
            prometheus_last_run_dir=str(tmp_path / "last-run"),
            prometheus_last_run_group=grp.getgrgid(os.getgid()).gr_name,
            prometheus_systemctl_cli=fake(tmp_path / "systemctl", "print('enabled')"),
            **over,
        )
        extra["hnx_registry_file"] = str(_placement(tmp_path, "lake-core"))
        seen.clear()
        r = run_role(tmp_path, ROLE, "alerts", extra, env=SECRETS)
        assert r.returncode == 0, r.stdout + r.stderr
        return list(seen)

    try:
        assert apply() == ["/homelabnext-alerts"]
        assert apply(**_quiet(OWN_JOBS)) == ["/homelabnext-alerts", "/quiet-topic"]
        assert apply(**_quiet(OWN_JOBS)) == []
    finally:
        server.shutdown()
        server.server_close()
    script = (tmp_path / "bin" / "prometheus-alert-notify").read_text()
    compile(script, "prometheus-alert-notify", "exec")
    assert '"unit": "(?!.*backup)"' in script and 'QUIET_TOPIC = "quiet-topic"' in script


@pytest.mark.parametrize("textfiles", ["", "/var/lib/homelabnext-textfile"])
def test_the_unit_may_write_the_gauge_only_where_a_directory_is_set(textfiles):
    import jinja2

    unit = Path(ROLE) / "templates" / "alerts.service.j2"
    text = (
        jinja2.Environment(  # trim_blocks as Ansible; a unit file, not html: from_string stays unescaped
            undefined=jinja2.StrictUndefined,
            trim_blocks=True,
            autoescape=jinja2.select_autoescape(default_for_string=False),
        )
        .from_string(unit.read_text())
        .render(
            prometheus_state_dir="/s",
            prometheus_last_run_dir="/l",
            prometheus_last_run_group="g",
            prometheus_alert_schedule="*",
            prometheus_alert_hold_textfile_dir=textfiles,
        )
    )
    [line] = [ln for ln in text.splitlines() if ln.startswith("ReadWritePaths=")]
    assert line == "ReadWritePaths=/s /l" + (f" -{textfiles}" if textfiles else "")
    assert "PrivateTmp=true" in text.splitlines()
