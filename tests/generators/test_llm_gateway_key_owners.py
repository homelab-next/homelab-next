# SPDX-License-Identifier: Apache-2.0
"""ADR-0045 decision 6: every service that calls the gateway has its own key, and
``hnx gen gateway render --check --registry`` refuses a spec where one does not."""

from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext.generators.llm_gateway import load_spec, main, render

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples/llm-orchestrator-gateway"
REGISTRY = ROOT / "examples/services.yml"  # its one caller of the gateway: orchestrator
TODAY = datetime.date(2026, 6, 1)
S = "secret" + ":"
OWN = f"{S}llm-gateway/key-svc-orchestrator"
HOME_EXCEPTION = {
    "match": "llm-gateway/key-home-*",
    "why": "one key per home until the controller's cutover",
    "expires": "2026-06-01",
    "replaced_by": "per-run agent keys",
}


def commit(repo: Path, name: str, on: str = "2026-05-01T12:00:00+00:00") -> None:
    """The spec's date is read from git: it is judged only where it is committed."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = on
    base = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    if not (repo / ".git").is_dir():
        subprocess.run([*base, "init", "-q"], check=True, env=env)
    subprocess.run([*base, "add", name], check=True, env=env)
    subprocess.run([*base, "commit", "-q", "--allow-empty", "-m", "c"], check=True, env=env)


class Lab:
    def __init__(self, tmp_path: Path):
        self.dir = tmp_path
        shutil.copytree(EXAMPLE, tmp_path / "gw")
        self.doc = yaml.safe_load((tmp_path / "gw/gateway.yml").read_text())
        self.services = yaml.safe_load(REGISTRY.read_text())
        self.exceptions = [dict(HOME_EXCEPTION)]

    def key(self, name: str, secret: str, **extra) -> None:
        self.doc["keys"].append(
            {"name": name, "key": secret, "roles": ["mdl:main-reasoner-a"], **extra}
        )

    def spec(self) -> Path:
        path = self.dir / "gw/gateway.yml"
        path.write_text(yaml.safe_dump(self.doc, sort_keys=False))
        return path

    def check(self, *extra: str, today: datetime.date = TODAY) -> int:
        out = self.dir / "out"
        spec = str(self.spec())
        assert main(["render", spec, str(out)]) == 0
        (self.dir / "services.yml").write_text(yaml.safe_dump(self.services))
        rules = [{"match": "llm-gateway/*", "kind": "token", "max_age": "90d"}]
        (self.dir / "secrets.yml").write_text(
            yaml.safe_dump({"secrets_version": 1, "rules": rules, "exceptions": self.exceptions})
        )
        commit(self.dir, "secrets.yml")
        args = ["render", spec, str(out), "--check"]
        args += ["--registry", str(self.dir / "services.yml")]
        args += ["--secrets", str(self.dir / "secrets.yml"), *extra]
        return main(args, today=today)


@pytest.fixture
def lab(tmp_path):
    made = Lab(tmp_path)
    made.key("orchestrator", OWN, owner="orchestrator")
    return made


def said(capsys) -> str:
    return capsys.readouterr().err


def test_a_caller_with_its_key_and_covered_home_keys_passes(lab, capsys):
    assert lab.check() == 0, said(capsys)


def test_without_registry_nothing_is_judged_and_the_owner_is_rendered_nowhere(lab, tmp_path):
    with_owner = render(load_spec(lab.spec(), root=tmp_path))
    del lab.doc["keys"][-1]["owner"]
    assert render(load_spec(lab.spec(), root=tmp_path)) == with_owner
    out = tmp_path / "out"
    assert main(["render", str(lab.spec()), str(out)]) == 0
    assert main(["render", str(lab.spec()), str(out), "--check"]) == 0


def test_a_caller_with_no_key_of_its_own_is_refused(lab, capsys):
    del lab.doc["keys"][-1]
    assert lab.check() == 1
    assert "service orchestrator calls the gateway and has no key of its own" in said(capsys)


def test_the_gateway_is_its_capability_whatever_its_row_is_called(lab, capsys):
    services = lab.services["services"]
    services["model-door"] = services.pop("llm-gateway")
    del lab.doc["keys"][-1]
    assert lab.check() == 1
    assert "service orchestrator calls the gateway" in said(capsys)


@pytest.mark.parametrize(
    ("extra", "needle"),
    [
        ({"owner": "nobody"}, "'nobody' is not a registry service or a profile"),
        ({"owner": "profile:ghost"}, "'profile:ghost' is not a registry service or a profile"),
        ({"owner": 7}, "'7' is not a registry service or a profile"),
        ({}, "no owner"),
    ],
)
def test_a_key_needs_a_registered_owner(lab, capsys, extra, needle):
    lab.key("chat", f"{S}llm-gateway/key-chat", **extra)
    assert lab.check() == 1
    assert needle in said(capsys)


def test_a_service_key_is_named_for_its_service(lab, capsys):
    lab.doc["keys"][-1]["key"] = f"{S}llm-gateway/key-runs"
    assert lab.check() == 1
    assert f"its secret is {OWN}" in said(capsys)


def test_a_service_has_one_key(lab, capsys):
    lab.key("second", f"{S}llm-gateway/key-second", owner="orchestrator")
    assert lab.check() == 1
    assert "owns 2 keys" in said(capsys)


@pytest.mark.parametrize("holder", ["notify", "events"])
def test_a_key_two_services_hold_is_refused(lab, capsys, holder):
    lab.services["services"][holder]["credentials"] = {"holds": [OWN]}
    assert lab.check() == 1
    assert f"held by services {holder} and orchestrator" in said(capsys)


def test_a_key_two_services_list_without_an_owner_in_the_spec(lab, capsys):
    shared = lab.doc["keys"][0]["key"]
    lab.services["services"]["notify"]["credentials"] = {"holds": [shared]}
    assert lab.check() == 0, said(capsys)  # one holder
    lab.doc["keys"][0]["owner"] = "orchestrator"
    assert lab.check() == 1
    assert "held by services notify and orchestrator" in said(capsys)


@pytest.mark.parametrize(
    ("change", "today"),
    [
        (lambda lab: lab.exceptions.clear(), TODAY),
        (lambda lab: None, TODAY + datetime.timedelta(days=1)),  # expired
        (
            lambda lab: lab.exceptions.__setitem__(
                0, {"match": "llm-gateway/key-home-*", "why": "w", "permanent": True}
            ),
            TODAY,
        ),
        (lambda lab: lab.doc.pop("controller"), TODAY),
    ],
    ids=["no exception", "expired", "permanent", "no controller"],
)
def test_a_backend_home_key_needs_a_live_transitional_exception(lab, capsys, change, today):
    change(lab)
    assert lab.check(today=today) == 1
    assert f"key {lab.doc['keys'][0]['name']}: no owner" in said(capsys)


def test_an_agent_s_key_is_its_profile_s(lab, capsys):
    profile = {"id": "profile:watcher", "model_role": "mdl:main-reasoner-a"}
    (lab.dir / "gw/watcher.json").write_text(json.dumps({**profile, "data_tier": "local-only"}))
    lab.doc["profiles"] = ["watcher.json"]
    assert lab.check() == 0, said(capsys)


def test_a_profile_slug_may_not_begin_like_a_service_s_key(lab, capsys):
    profile = {"id": "profile:svc-orchestrator", "model_role": "mdl:main-reasoner-a"}
    (lab.dir / "gw/p.json").write_text(json.dumps({**profile, "data_tier": "local-only"}))
    lab.doc["profiles"] = ["p.json"]
    assert main(["render", str(lab.spec()), str(lab.dir / "out")]) == 1
    assert "may not start with 'svc-'" in said(capsys)


@pytest.mark.parametrize(
    "extra", [["--registry", str(REGISTRY)], ["--check", "--secrets", "x.yml"]]
)
def test_the_switches_go_together(lab, capsys, extra):
    assert main(["render", str(lab.spec()), str(lab.dir / "out"), *extra]) == 2


def test_an_unreadable_registry_or_spec_is_a_usage_error(lab, capsys):
    out = str(lab.dir / "out")
    args = ["render", str(lab.spec()), out, "--check"]
    assert main([*args, "--registry", str(lab.dir / "none.yml")]) == 2
    assert main([*args, "--registry", str(REGISTRY), "--secrets", str(lab.dir / "none.yml")]) == 2


def test_a_home_key_exception_is_held_to_the_180_days(lab, capsys):
    lab.exceptions[0]["expires"] = "2099-01-01"
    assert lab.check() == 1
    err = said(capsys)
    assert "a transitional exception lasts at most 180" in err and "no owner" in err


def test_only_a_home_key_is_excused(lab, capsys):
    lab.exceptions = [{**HOME_EXCEPTION, "match": "llm-gateway/*"}]
    lab.key("chat", f"{S}llm-gateway/key-chat")
    assert lab.check() == 1
    assert "key chat: no owner" in said(capsys)


def test_a_profile_cannot_share_a_service_s_key(lab, capsys):
    del lab.doc["keys"][-1]  # (two entries with one secret the render itself refuses)
    lab.key("shadow", OWN, owner="profile:ghost")
    assert lab.check() == 1
    assert "is the key of service orchestrator alone" in said(capsys)
