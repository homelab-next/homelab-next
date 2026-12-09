# SPDX-License-Identifier: Apache-2.0
"""The keyring comes from the sources (checklist M-12): generated, and 0 drift from them."""

import json
import shutil
from pathlib import Path

import pytest
import yaml
from agent_support import library, spec, verified, write_policy_lock

from homelabnext import cli
from homelabnext.agent import (
    SpecError,
    UnverifiedProfile,
    build_keyring,
    compile_profile,
    profile_digest,
)
from homelabnext.agent.keyring import build_from_sources, drift, render_keyring
from homelabnext.registry import load

REPO = Path(__file__).resolve().parents[2]
SOURCES = REPO / "examples" / "keyring" / "sources.yml"
BROKER = json.loads((REPO / "schemas/broker/examples/manifest.example.json").read_text())


@pytest.fixture(scope="module")
def registry():
    return load(REPO / "examples" / "services.yml")


@pytest.mark.static
def test_the_committed_keyring_has_no_drift_from_its_sources(capsys):
    assert cli.main(["agent", "keyring", "check", str(SOURCES)]) == 0
    text, out = build_from_sources(SOURCES)
    assert out.read_text() == text


def test_every_principal_of_every_source_is_in_the_keyring(registry):
    reader = verified(compile_profile(spec(), library()))
    doc = build_keyring(registry, [reader], broker=BROKER)
    rows = {r["principal"]: r for r in doc["principals"]}
    assert rows["profile:reader"]["kind"] == "agent"
    assert rows["profile:operator"]["profile"] is None  # granted by the broker, no profile
    assert rows["sso:approver-one"]["grants"][0]["level"] == "privileged"
    assert {f"zone:{z}" for z in registry.zones} <= set(rows)
    grants = {g["resource"]: g for g in rows["profile:reader"]["grants"]}
    assert grants["cap:lake-query"]["endpoint"] == "lake-query.svc.example.internal"
    assert grants["action:service.status"]["level"] == "read"
    denied = {d["resource"] for d in rows["profile:reader"]["denials"]}
    assert {"cap:secrets", "action:host.reboot"} <= denied and not denied & set(grants)


def test_build_is_deterministic(registry):
    a = verified(compile_profile(spec(), library()))
    s = spec()
    s["id"] = "profile:second"
    b = verified(compile_profile(s, library()))
    assert render_keyring(build_keyring(registry, [a, b])) == render_keyring(
        build_keyring(registry, [b, a])
    )


@pytest.mark.parametrize("redigest", [False, True])
def test_an_edited_or_duplicated_profile_is_refused(registry, redigest):
    p = compile_profile(spec(), library())
    bad = dict(p, grants={**p["grants"], "capabilities": ["cap:lake-query", "cap:secrets"]})
    if redigest:  # an honest digest of an edited profile proves nothing
        bad["digest"] = profile_digest(bad)
    with pytest.raises(UnverifiedProfile, match="needs a VerifiedProfile"):
        build_keyring(registry, [bad])
    with pytest.raises(UnverifiedProfile, match="needs a VerifiedProfile"):
        build_keyring(registry, [p])  # a dict, even an unedited one
    with pytest.raises(SpecError, match="twice"):
        build_keyring(registry, [verified(p), verified(p)])


@pytest.fixture
def lab(tmp_path):
    shutil.copy(REPO / "examples" / "services.yml", tmp_path / "services.yml")
    (tmp_path / "profiles").mkdir()
    p = compile_profile(spec(), library())
    (tmp_path / "profiles" / "p.json").write_text(json.dumps(p))
    write_policy_lock(tmp_path, p)
    (tmp_path / "sources.yml").write_text(
        yaml.safe_dump(
            {
                "registry": "services.yml",
                "profiles": ["profiles/*.json"],
                "policy": "policy.json",
                "lock": "lock.json",
                "out": "keyring.json",
            }
        )
    )
    assert cli.main(["agent", "keyring", "build", str(tmp_path / "sources.yml")]) == 0
    assert cli.main(["agent", "keyring", "check", str(tmp_path / "sources.yml")]) == 0
    return tmp_path


def test_drift_is_caught_when_a_source_changes(lab, capsys):
    s = spec()
    s["capabilities"] = ["cap:lake-query", "cap:records-propose"]
    s["tier"] = "write"
    p = compile_profile(s, library())
    (lab / "profiles" / "p.json").write_text(json.dumps(p))
    write_policy_lock(lab, p)  # the reviewed change: the policy and the lock move with it
    assert cli.main(["agent", "keyring", "check", str(lab / "sources.yml")]) == 1
    err = capsys.readouterr().err
    assert "principal profile:reader differs" in err and "keyring build" in err


def test_drift_is_caught_when_the_registry_changes(lab, capsys):
    reg = lab / "services.yml"
    reg.write_text(
        reg.read_text().replace("clients: [data, compute]", "clients: [data, compute, edge]", 1)
    )
    assert cli.main(["agent", "keyring", "check", str(lab / "sources.yml")]) == 1
    assert "zone:edge differs" in capsys.readouterr().err


def test_drift_is_caught_when_the_keyring_is_edited_by_hand(lab, capsys):
    kr = lab / "keyring.json"
    doc = json.loads(kr.read_text())
    doc["principals"].append(
        {"principal": "profile:ghost", "kind": "agent", "grants": [], "denials": []}
    )
    kr.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    assert cli.main(["agent", "keyring", "check", str(lab / "sources.yml")]) == 1
    assert "profile:ghost is in the keyring but in no source" in capsys.readouterr().err
    kr.unlink()
    assert drift("{}", None)
    assert cli.main(["agent", "keyring", "check", str(lab / "sources.yml")]) == 1


def test_a_sources_file_naming_nothing_is_refused(tmp_path, capsys):
    (tmp_path / "s.yml").write_text("registry: services.yml\nprofiles: [none.json]\nout: k.json\n")
    shutil.copy(REPO / "examples" / "services.yml", tmp_path / "services.yml")
    assert cli.main(["agent", "keyring", "check", str(tmp_path / "s.yml")]) == 1
    assert "names no file" in capsys.readouterr().err


def test_a_profile_is_verified_against_the_sources_policy_and_lock(lab, capsys):
    """An edited profile file is refused even with its digest recomputed, and a sources file
    with profiles but no policy or lock is refused."""
    path = lab / "profiles" / "p.json"
    edited = json.loads(path.read_text())
    edited["memory_scopes"] = ["analyst", "someone-else"]
    edited["digest"] = profile_digest(edited)
    path.write_text(json.dumps(edited))
    assert cli.main(["agent", "keyring", "check", str(lab / "sources.yml")]) == 1
    assert "is not the reviewed" in capsys.readouterr().err
    doc = yaml.safe_load((lab / "sources.yml").read_text())
    del doc["lock"]
    (lab / "sources.yml").write_text(yaml.safe_dump(doc))
    assert cli.main(["agent", "keyring", "check", str(lab / "sources.yml")]) == 1
    assert "name both" in capsys.readouterr().err


# ---------------------------------------------------------------- the caller refusals (ADR-0045 d7)
def _with_broker(lab, *, callers="absent", production=None, **manifest):
    """The lab's sources, now naming a broker manifest (the example's, plus ``manifest``)."""
    doc = dict(BROKER, **manifest)
    if callers != "absent":
        doc["callers"] = callers
    (lab / "manifest.json").write_text(json.dumps(doc))
    src = yaml.safe_load((lab / "sources.yml").read_text())
    src["broker"] = "manifest.json"
    src.pop("production", None)
    if production is not None:
        src["production"] = production
    (lab / "sources.yml").write_text(yaml.safe_dump(src))
    return str(lab / "sources.yml")


READER = {"user": "hnx-agent-reader", "profile": "profile:reader"}
OTHER = {"user": "hnx-agent-other", "profile": "profile:operator"}


def _refused(src, capsys, *words):
    for action in ("check", "build"):
        assert cli.main(["agent", "keyring", action, src]) == 1
        err = capsys.readouterr().err
        assert all(w in err for w in words), err


def test_a_profile_with_no_callers_entry_is_refused(lab, capsys):
    _refused(
        _with_broker(lab, callers=[OTHER]),
        capsys,
        "profile:reader: no callers entry in the broker manifest",
    )
    # an empty list is a declared, empty mapping: the profile is still unmapped
    _refused(_with_broker(lab, callers=[]), capsys, "profile:reader: no callers entry")


def test_two_callers_with_one_uid_or_one_user_are_refused(lab, capsys):
    _refused(
        _with_broker(lab, callers=[READER, dict(OTHER, user=READER["user"])]),
        capsys,
        "share the caller user 'hnx-agent-reader'",
    )
    uids = [
        {"uid": 4001, "profile": "profile:reader"},
        {"uid": 4001, "profile": "profile:operator"},
    ]
    _refused(_with_broker(lab, callers=uids), capsys, "share the caller uid 4001")


def test_a_production_manifest_with_dev_identity_is_refused(lab, capsys):
    good = [READER, OTHER]
    _refused(
        _with_broker(lab, callers=good, production=True, dev_identity=True),
        capsys,
        "production manifest has dev_identity: true",
    )
    # the same manifest is fine when the sources are not production, or dev_identity is off
    assert (
        cli.main(["agent", "keyring", "build", _with_broker(lab, callers=good, dev_identity=True)])
        == 0
    )
    assert (
        cli.main(
            [
                "agent",
                "keyring",
                "build",
                _with_broker(lab, callers=good, production=True, dev_identity=False),
            ]
        )
        == 0
    )
    assert (
        cli.main(["agent", "keyring", "build", _with_broker(lab, callers=good, production=True)])
        == 0
    )
    assert cli.main(["agent", "keyring", "check", str(lab / "sources.yml")]) == 0


def test_production_needs_callers_and_a_manifest(lab, capsys):
    _refused(_with_broker(lab, production=True), capsys, "profile:reader: no callers entry")
    src = yaml.safe_load((lab / "sources.yml").read_text())
    del src["broker"]
    (lab / "sources.yml").write_text(yaml.safe_dump(src))
    _refused(str(lab / "sources.yml"), capsys, "production sources name no broker manifest")
    src["production"] = "yes"
    (lab / "sources.yml").write_text(yaml.safe_dump(src))
    _refused(str(lab / "sources.yml"), capsys, "'production' is true or false")


def test_a_development_source_without_callers_still_builds(lab, capsys):
    """Scoped on purpose: the example sources' manifest declares no callers and stays green."""
    assert "callers" not in BROKER
    assert cli.main(["agent", "keyring", "check", str(SOURCES)]) == 0
    assert cli.main(["agent", "keyring", "build", _with_broker(lab)]) == 0
