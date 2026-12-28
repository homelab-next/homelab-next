# SPDX-License-Identifier: Apache-2.0
"""``for: broker`` roles (ADR-0045 step 13): one account and one signing role per handler, at most
15 minutes and at most the handler's ``timeout_s``, bound to a source address."""

from pathlib import Path

import pytest
import yaml

from homelabnext import sshca

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "examples" / "broker" / "manifest.yml"
SOURCE = "192.0.2.10/32"  # no-raw-endpoint: allow a documentation-range source address


def role(**kw):
    out = {
        "name": "h-restart",
        "for": "broker",
        "handler": "service.restart",
        "principals": ["h-restart"],
        "ttl": "30s",
        "source_addresses": [SOURCE],
        **kw,
    }
    return {k: v for k, v in out.items() if v is not None}


DEPLOY = {"name": "d", "for": "deploy", "principals": ["hnx-deploy"], "ttl": "1h"}
#: a second handler of the manifest, pointed at the first one's account
SAME_ACCOUNT = {"name": "x", "handler": "service.status", "principals": ["h-restart"]}


def spec(tmp_path, *roles):
    f = tmp_path / "ssh-ca.yml"
    f.write_text(yaml.safe_dump({"ssh_ca_version": 1, "roles": list(roles)}))
    return str(f)


def run(capsys, *argv):
    code = sshca.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_a_broker_role_renders_for_one_account_of_one_handler(tmp_path, capsys):
    path = spec(tmp_path, DEPLOY, role())
    code, out, err = run(capsys, "render", path, "--manifest", str(MANIFEST), "--format", "sh")
    assert code == 0, err
    assert '"allowed_users":"h-restart"' in out and '"max_ttl":"30s"' in out
    assert f'"source-address":"{SOURCE}"' in out
    assert "# add to the broker's token policies: hnx-ssh-h-restart" in out
    assert "auth/oidc/role/h-restart" not in out


@pytest.mark.parametrize(
    "roles,words",
    [
        ([role(ttl="31s")], "longer than the handler's timeout_s (30)"),
        ([role(ttl="10s", max_ttl="31s")], "longer than the handler's timeout_s (30)"),
        ([role(ttl="901s")], "longer than a broker certificate may live"),
        ([role(), role(**SAME_ACCOUNT)], "each handler has an account of its own"),
        ([DEPLOY, role(principals=["hnx-deploy"])], "each handler has an account of its own"),
        ([role(), role(name="again", principals=["other"])], "a handler has two broker roles"),
        ([role(principals=["a", "b"])], "exactly one account"),
        ([role(principals=["root"])], "root is never a principal"),
        ([role(source_addresses=None)], "binds source_addresses"),
        ([role(extensions=["permit-pty"])], "carries no extension"),
        ([role(groups=["hnx-admins"])], "not for groups"),
        ([role(handler=None)], "handler names the broker action"),
        ([role(handler="no.such")], "is no handler of the manifest"),
        ([role(handler="memory.write")], "is no handler of the manifest"),
        ([{**DEPLOY, "handler": "service.restart"}], "handler is for a broker role"),
    ],
)
def test_broker_roles_are_refused(tmp_path, capsys, roles, words):
    code, out, err = run(capsys, "check", spec(tmp_path, *roles), "--manifest", str(MANIFEST))
    assert code == 1 and words in err and not out, err


def test_the_cap_is_15_minutes_even_for_a_slow_handler():
    assert sshca.CAP["broker"] == 900


def test_a_broker_role_is_not_passed_without_the_manifest(tmp_path, capsys):
    path = spec(tmp_path, role())
    code, _, err = run(capsys, "check", path)
    assert code == 1 and "give --manifest" in err
    code, _, err = run(capsys, "check", path, "--manifest", str(tmp_path / "none.yml"))
    assert code == 1 and "none.yml" in err


def test_a_spec_without_broker_roles_needs_no_manifest(tmp_path, capsys):
    code, _, err = run(capsys, "check", spec(tmp_path, DEPLOY))
    assert code == 0, err
