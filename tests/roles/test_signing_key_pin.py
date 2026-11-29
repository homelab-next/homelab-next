# SPDX-License-Identifier: Apache-2.0
"""Every vendor signing-key task list pins the key the same way, and refuses a bypass.

GnuPG prints an ``rvk:`` (designated revoker) record between a primary key's ``pub:`` and
``fpr:`` lines, so a key list read with "a ``pub:`` line whose very next line is ``fpr:``" skips
such a key.  A file holding the pinned vendor key plus an attacker's key with a revoker then
passed the pin, and the whole served file became apt's keyring.  Two controls close it, in every
role that fetches a vendor key: the number of ``pub:`` records must equal the number of
fingerprints read, and only the matched pinned fingerprints are exported into the keyring."""

import os
import re
from pathlib import Path

import pytest
import yaml
from rolerun import first_run, run_role

REPO = Path(__file__).resolve().parents[2]
SIGNING_KEYS = sorted(REPO.rglob("signing_key.yml"))
ROLES = ["wazuh_agent", "trivy", "tailscale_node", "docker_engine", "nvidia_container_toolkit"]


def _tasks(path):
    (block,) = [t for t in yaml.safe_load(path.read_text()) if "block" in t]
    return block["block"]


@pytest.mark.static
def test_every_signing_key_task_list_is_one_this_test_covers():
    assert sorted(p.parent.parent.name for p in SIGNING_KEYS) == sorted(ROLES)


@pytest.mark.static
@pytest.mark.parametrize("path", SIGNING_KEYS, ids=lambda p: p.parent.parent.name)
def test_every_signing_key_exports_only_the_pinned_fingerprints(path):
    role = path.parent.parent.name
    text = path.read_text()
    tasks = _tasks(path)
    (assert_task,) = [t for t in tasks if "ansible.builtin.assert" in t]
    that = " ".join(assert_task["ansible.builtin.assert"]["that"])
    # every pub record must have been read with its fingerprint
    assert f"{role}_key_found | length == {role}_key_count" in that, path
    assert "regex_findall('(?m)^pub:')" in text, path
    # the keyring is an export of the matched fingerprints, never the downloaded file
    exports = [t for t in tasks if "--export" in str(t.get("ansible.builtin.command"))]
    assert len(exports) == 1, path
    assert f"{role}_key_found" in str(exports[0]), path
    (install,) = [t for t in tasks if "ansible.builtin.copy" in t]
    src = install["ansible.builtin.copy"]["src"]
    assert src.endswith(".checked") and ".download" not in src, (path, src)
    # the export runs after the assert that proves every key was read and pinned
    names = [t["name"] for t in tasks]
    assert names.index(assert_task["name"]) < names.index(exports[0]["name"]), path


def _first(tmp, role):
    """A listing with a second primary key whose ``fpr:`` does not directly follow its ``pub:``
    (an ``rvk:`` record sits between), as gpg prints for a key with a designated revoker."""
    from rolerun import fake
    from test_product_roles import key_setup

    v, ring, _ = key_setup(tmp, role)
    pin = v[f"{role}_key_fingerprints"][0]
    fake(tmp / "gpg", (
        "import sys\n"
        f"print('pub:-:255:22:AAAA:1:::::::scSC:::::ed25519:::0:')\nprint('fpr:::::::::{pin}:')\n"
        "print('pub:-:255:22:BBBB:1:::::::scSC:::::ed25519:::0:')\n"
        "print('rvk:::1::::::" + "C" * 40 + ":80:')\nprint('fpr:::::::::" + "D" * 40 + ":')\n"
    ))  # fmt: skip
    return {"role": role, "tasks_from": "signing_key", "extra_vars": v,
            "env": {"PATH": f"{tmp}:" + os.environ["PATH"]},
            "setup": {"ring": ring}}  # fmt: skip


@pytest.mark.requires_tool("gpg")
@pytest.mark.parametrize("role", ROLES)
@first_run(_first)
def test_a_key_with_a_revoker_record_before_its_fingerprint_is_refused(first, role):
    r, _ = first
    assert r.returncode != 0, r.stdout + r.stderr
    assert re.search(r"key_found \| length == \S+_key_count", r.stdout), r.stdout
    assert not first.setup["ring"].exists()


@pytest.mark.requires_tool("gpg")
@pytest.mark.parametrize("role", ROLES)
def test_the_installed_keyring_holds_exactly_the_pinned_key(tmp_path, role):
    """A real key, run end to end: the keyring lists the pinned fingerprint and nothing else."""
    import subprocess

    from test_product_roles import key_setup

    v, ring, _ = key_setup(tmp_path, role)
    r = run_role(tmp_path, role, "signing_key", v)
    assert r.returncode == 0, r.stdout + r.stderr
    home = tmp_path / "check-home"
    home.mkdir(mode=0o700)
    out = subprocess.run(["gpg", "--batch", "--homedir", str(home), "--with-colons", "--show-keys", str(ring)],
                         capture_output=True, text=True, check=True).stdout  # fmt: skip
    assert out.count("\npub:") + out.startswith("pub:") == 1
    assert v[f"{role}_key_fingerprints"][0] in out
