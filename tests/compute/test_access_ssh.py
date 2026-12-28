# SPDX-License-Identifier: Apache-2.0
"""Site ``access.ssh`` (site 1.7, ADR-0045 decision 8): what ``hnx guests validate`` refuses with
certificates, and that a site which changed nothing is judged as before."""

import datetime as dt
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext.compute import cli

ROOT = Path(__file__).resolve().parents[2]
MINIMAL = ROOT / "examples" / "minimal"
CA = ROOT / "examples" / "private-overlay" / "lab" / "ssh-ca.yml"
CERTS = {"ssh": "certificates", "break_glass_key": "rescue", "deploy_account": "ansible"}
#: conftest.py fixes the day the fleet is judged on
TODAY = dt.date(2026, 10, 27)
RULE = {"match": "deploy/ssh-key", "kind": "external", "how": "the deploy key", "max_age": "90d"}


def site(tmp_path, access=None, ca=True, key="rescue", sudo=None, user="ansible", secrets=None):
    lab = tmp_path / "lab"
    shutil.copytree(MINIMAL, lab)
    for f in (lab / "guests").glob("*.yml"):
        doc = yaml.safe_load(f.read_text())
        if f.name.startswith("_") or "cloudinit" not in doc:
            continue
        doc["cloudinit"]["ssh_authorized_keys"] = [key]
        if f.stem == "bus-core":
            doc["cloudinit"]["user"] = user
            if sudo:
                doc["cloudinit"]["sudo"] = sudo
        f.write_text(yaml.safe_dump(doc))
    doc = yaml.safe_load((lab / "site.yml").read_text())
    if access is not None:
        doc["access"] = access
    (lab / "site.yml").write_text(yaml.safe_dump(doc))
    if ca:
        shutil.copy(CA, lab / "ssh-ca.yml")
    if secrets is not None:
        (lab / "secrets.yml").write_text(
            yaml.safe_dump({"secrets_version": 1, "rules": [RULE], "exceptions": secrets})
        )
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    return lab


def validate(lab, capsys, keys=("rescue", "operator")):
    argv = ["validate", str(lab / "guests"), "--site", str(lab / "site.yml")]
    if keys:
        doc = {"keys": {k: f"ssh-ed25519 AAAAC3Nza{k} {k}" for k in keys}}
        (lab.parent / "keys.yml").write_text(yaml.safe_dump(doc))
        argv += ["--keys", str(lab.parent / "keys.yml")]
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out.out + out.err


def exception(days, **kw):
    return {
        "match": "deploy/ssh-key",
        "why": "the deploy still holds a key",
        "expires": (TODAY + dt.timedelta(days=days)).isoformat(),
        "replaced_by": "SSH certificates",
        **kw,
    }


def test_a_site_that_changed_nothing_passes_without_a_word_about_access(tmp_path, capsys):
    code, text = validate(site(tmp_path, ca=False, sudo="nopasswd", user="someone"), capsys)
    assert code == 0, text
    assert "access" not in text


def test_a_ca_spec_without_the_access_section_is_a_line_and_no_refusal(tmp_path, capsys):
    code, text = validate(site(tmp_path, sudo="nopasswd", user="someone"), capsys)
    assert code == 0, text
    assert "note: ssh-ca.yml lies beside the site file" in text


def test_certificates_accept_the_break_glass_key_and_the_deploy_accounts_nopasswd(tmp_path, capsys):
    code, text = validate(site(tmp_path, CERTS, sudo="nopasswd"), capsys)
    assert code == 0, text


@pytest.mark.parametrize(
    "kwargs,words",
    [
        ({"key": "operator"}, "only the break-glass key (rescue) may be listed"),
        ({"sudo": "nopasswd", "user": "someone"}, "is for the deploy account (ansible) only"),
        ({"ca": False}, "needs ssh-ca.yml beside the site file"),
    ],
)
def test_certificates_refuse(tmp_path, capsys, kwargs, words):
    code, text = validate(site(tmp_path, CERTS, **kwargs), capsys)
    assert code == 1 and words in text, text


@pytest.mark.parametrize(
    "access,words",
    [
        ({"ssh": "certificates", "deploy_account": "ansible"}, "needs access.break_glass_key"),
        ({"ssh": "certificates", "break_glass_key": "rescue"}, "needs access.deploy_account"),
        ({**CERTS, "deploy_account": "root"}, "needs access.deploy_account"),
        ({"ssh": "certificate"}, "access.ssh is one of certificates, static"),
        (None, "access.ssh is one of"),
    ],
)
def test_a_malformed_access_section_is_refused(tmp_path, capsys, access, words):
    lab = site(tmp_path, access or {"ssh": "static"})
    if access is None:
        with (lab / "site.yml").open() as f:
            doc = yaml.safe_load(f)
        doc["access"] = None
        (lab / "site.yml").write_text(yaml.safe_dump(doc))
    code, text = validate(lab, capsys)
    assert code == 1 and words in text, text


def test_certificates_need_a_deploy_role(tmp_path, capsys):
    lab = site(tmp_path, CERTS)
    doc = yaml.safe_load((lab / "ssh-ca.yml").read_text())
    doc["roles"] = [r for r in doc["roles"] if r["for"] != "deploy"]
    (lab / "ssh-ca.yml").write_text(yaml.safe_dump(doc))
    code, text = validate(lab, capsys)
    assert code == 1 and "has no role for: deploy" in text, text
    (lab / "ssh-ca.yml").write_text("ssh_ca_version: 9\n")
    code, text = validate(lab, capsys)
    assert code == 1 and "cannot be read" in text, text


def test_static_without_a_ca_spec_needs_nothing(tmp_path, capsys):
    code, text = validate(site(tmp_path, {"ssh": "static"}, ca=False), capsys)
    assert code == 0, text


def test_static_with_a_ca_spec_passes_while_the_exception_is_in_force(tmp_path, capsys):
    code, text = validate(site(tmp_path, {"ssh": "static"}, secrets=[exception(30)]), capsys)
    assert code == 0, text


@pytest.mark.parametrize(
    "secrets,words",
    [
        (None, "there is no secrets.yml"),
        ([], "no transitional exception for deploy/ssh-key"),
        ([exception(30, match="*")], "match may not be '*' alone"),
        ([{"match": "deploy/ssh-key", "why": "kept", "permanent": True}], "no transitional"),
        ([exception(-1)], "has expired"),
        ([exception(400)], "a transitional exception lasts at most 180"),
    ],
)
def test_static_with_a_ca_spec_is_refused_without_the_exception(tmp_path, capsys, secrets, words):
    code, text = validate(site(tmp_path, {"ssh": "static"}, secrets=secrets), capsys)
    assert code == 1 and words in text, text


@pytest.mark.parametrize(
    "keys,words",
    [(("operator",), "rescue is not in the keys file"), ((), "give --keys")],
)
def test_certificates_hold_the_break_glass_key_against_the_keys_file(tmp_path, capsys, keys, words):
    code, text = validate(site(tmp_path, CERTS), capsys, keys)
    assert code == 1 and words in text, text


def test_certificates_refuse_a_deploy_account_nobody_has(tmp_path, capsys):
    code, text = validate(site(tmp_path, {**CERTS, "deploy_account": "ansibel"}), capsys)
    assert code == 1 and "no guest's cloudinit.user and no principal" in text, text


def test_certificates_refuse_root_as_a_guests_user(tmp_path, capsys):
    code, text = validate(site(tmp_path, CERTS, user="root"), capsys)
    assert code == 1 and "cloudinit.user is never root" in text, text


def test_certificates_refuse_a_handler_role_for_the_deploy_account(tmp_path, capsys):
    lab = site(tmp_path, CERTS)
    doc = yaml.safe_load((lab / "ssh-ca.yml").read_text())
    doc["roles"].append(
        {
            "name": "h-restart",
            "for": "broker",
            "handler": "service.restart",
            "principals": ["ansible"],
            "ttl": "5m",
            "source_addresses": ["198.51.100.0/24"],
        }
    )
    (lab / "ssh-ca.yml").write_text(yaml.safe_dump(doc))
    code, text = validate(lab, capsys)
    assert code == 1 and "a handler would have its rights" in text, text
