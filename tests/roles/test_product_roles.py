# SPDX-License-Identifier: Apache-2.0
"""The product roles bound to the baseline controls (ADR-0016 decision 7): wazuh_agent,
tailscale_node, suricata_enroll and greenbone_target (and, for the vendor signing keys, trivy and
docker_engine, whose other hooks tests/roles/test_docker_engine.py runs).

The central roles run end to end on localhost against fake ``suricata``/``suricatasc``/``gvm-cli``
commands; the per-guest roles install vendor packages, so their input validation and health hooks
run here and their install path is proven only by ``--syntax-check`` of the generated playbook
(``tests/compute/test_products.py``).  Every refusal is shown failing on a bad input and passing
on a good one."""

import grp
import ipaddress
import json
import os
import pwd
import re
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml
from rolerun import fake, first_run, run_cases, run_role

ROOT = Path(__file__).resolve().parents[2]
ANSIBLE = ROOT / "ansible"
pytestmark = pytest.mark.requires_tool("ansible-playbook")
GUESTS = [
    {
        "id": "guest:bus-core",
        "name": "bus-core",
        "fqdn": "bus-core.example.internal",
        "ip": "198.51.100.50",
        "zone": "data",
    },
    {
        "id": "guest:edge-core",
        "name": "edge-core",
        "fqdn": "edge-core.example.internal",
        "ip": "203.0.113.10",
        "zone": "edge",
    },
    {
        "id": "guest:lake-core",
        "name": "lake-core",
        "fqdn": "lake-core.example.internal",
        "ip": "198.51.100.40",
        "zone": "data",
    },
]


# ---------------------------------------------------------------- wazuh_agent
SIEM_ROLE = "wazuh_agent"


def wazuh_vars(tmp_path, **kw):
    d = {
        "wazuh_agent_manager_id": "siem",
        "wazuh_agent_state_file": str(tmp_path / "wazuh-agentd.state"),
        "wazuh_agent_manifest_dir": str(tmp_path / "manifest"),
    }
    d.update(kw)
    return d


def _first(tmp_path):
    return {"role": SIEM_ROLE, "tasks_from": "validate", "extra_vars": wazuh_vars(tmp_path)}


@first_run(_first)
def test_wazuh_agent_accepts_good_inputs(first):
    r, _ = first
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"wazuh_agent_manager_id": "siem.example.internal"},
        {"wazuh_agent_version": "4.14"},
        {"wazuh_agent_version": "4.14.9\nPackage: evil"},
        {"wazuh_agent_package_revision": "1 evil"},
        {"wazuh_agent_repository": "ftp://mirror.example.internal"},
        {"wazuh_agent_enrollment_ref": "plain-password-fake"},
        {"wazuh_agent_enrollment_ref": "secret:../escape-token"},
        {"wazuh_agent_name": "a b"},
        {"wazuh_agent_key_fingerprints": []},
        {"wazuh_agent_key_fingerprints": ["0dcfca5547b19d2a6099506096b3ee5f29111145"]},
        {"wazuh_agent_groups": ["ok", "x,y"]},
    ],
)
@first_run(lambda tmp, over: {"role": SIEM_ROLE, "tasks_from": "validate",
                               "extra_vars": wazuh_vars(tmp, **over)})  # fmt: skip
def test_wazuh_agent_refuses_bad_inputs(first, over):
    r, _ = first
    assert r.returncode != 0, over
    assert "wazuh_agent: manager id" in r.stdout


def _first(tmp_path):
    v = wazuh_vars(tmp_path)
    del v["wazuh_agent_manager_id"]
    return {"role": SIEM_ROLE, "tasks_from": "main", "extra_vars": v}


@first_run(_first)
def test_wazuh_agent_needs_a_manager(first):
    r, _ = first
    assert r.returncode != 0 and "wazuh_agent_manager_id" in r.stdout + r.stderr


HEALTH_CASES = {
    # case: (state file, ossec.conf, failure message or None)
    "connected, the registry's manager": ("connected", "<address>siem-01.example.internal</address>", None),
    "disconnected": ("disconnected", "<address>siem-01.example.internal</address>", "not connected"),
    "connected to a manager that moved": ("connected", "<address>old.example.internal</address>", "old.example.internal"),
    "no manager configured": ("connected", "<ossec_config></ossec_config>", "no manager"),
    "the registry's manager only in a comment": (
        "connected",
        "<!-- <address>siem-01.example.internal</address> --><address>old.example.internal</address>",
        "old.example.internal",
    ),
    "the manager among several": (
        "connected",
        "<address>old.example.internal</address><address> siem-01.example.internal </address>",
        None,
    ),
}  # fmt: skip


def _first(tmp_path):
    # each case is an agent home: <home>/var/run/<state file> and <home>/etc/ossec.conf
    overrides = []
    for i, (status, conf, _) in enumerate(HEALTH_CASES.values()):
        home = tmp_path / f"home{i}"
        (home / "var" / "run").mkdir(parents=True)
        (home / "etc").mkdir()
        (home / "var" / "run" / "agentd.state").write_text(f"# State file\nstatus='{status}'\n")
        (home / "etc" / "ossec.conf").write_text(f"<server>{conf}</server>")
        overrides.append({"wazuh_agent_state_file": str(home / "var" / "run" / "agentd.state")})
    return {
        "runner": run_cases,
        "role": SIEM_ROLE,
        "tasks_from": "health",
        "base_vars": wazuh_vars(tmp_path),
        "overrides": overrides,
    }


@first_run(_first)
def test_wazuh_agent_health_reads_the_state_file_and_the_configured_manager(first):
    results, _ = first
    for (name, (_, _, msg)), (failed, got) in zip(HEALTH_CASES.items(), results, strict=True):
        assert failed is (msg is not None), (name, got)
        assert msg is None or msg in got, (name, got)
    assert "reinstall" in results[2][1]


def _first(tmp_path):
    v = wazuh_vars(tmp_path)
    return {"role": SIEM_ROLE, "tasks_from": "backup", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_wazuh_agent_upgrade_and_backup_hooks(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    manifest = json.loads((tmp_path / "manifest" / "backup-manifest.json").read_text())
    assert manifest["paths"] == []
    ok = run_role(tmp_path, SIEM_ROLE, "upgrade", {**v, "wazuh_agent_target_version": "4.15.0"})
    assert ok.returncode == 0, ok.stdout
    assert (tmp_path / "manifest" / "pending-version").read_text() == "4.15.0\n"
    bad = run_role(tmp_path, SIEM_ROLE, "upgrade", {**v, "wazuh_agent_target_version": "4.9.0"})
    assert bad.returncode != 0


# ---------------------------------------------------------------- the pinned, held packages
@pytest.mark.parametrize(
    ("role", "package"), [("wazuh_agent", "wazuh-agent"), ("tailscale_node", "tailscale")]
)
def test_the_pinned_install_may_move_its_own_held_package(role, package):
    """The package is dpkg-held, so the bump path (set a new version, re-run main) needs apt to
    change that held package, for that package alone, and the hold must be set again after."""
    tasks = yaml.safe_load((ANSIBLE / "roles" / role / "tasks" / "main.yml").read_text())
    names = [t.get("ansible.builtin.apt", {}).get("name", "") for t in tasks]
    (i,) = [n for n, name in enumerate(names) if str(name).startswith(f"{package}=")]
    install = tasks[i]["ansible.builtin.apt"]
    assert install["allow_change_held_packages"] is True
    assert isinstance(install["name"], str) and "," not in install["name"]  # this package only
    holds = [n for n, t in enumerate(tasks) if "ansible.builtin.dpkg_selections" in t]
    assert holds and min(holds) > i
    hold = tasks[min(holds)]["ansible.builtin.dpkg_selections"]
    assert hold == {"name": package, "selection": "hold"}


# ---------------------------------------------------------------- the vendor signing keys
def make_key(tmp_path: Path, name: str, out: Path, armor: bool) -> str:
    """A throwaway OpenPGP key exported to ``out``; returns its primary fingerprint."""
    home = tmp_path / f"gnupg-{name}"
    home.mkdir(mode=0o700)
    gpg = ["gpg", "--batch", "--homedir", str(home), "--pinentry-mode", "loopback"]
    uid = f"Fake vendor key {name}"
    subprocess.run([*gpg, "--passphrase", "", "--quick-gen-key", uid, "ed25519", "sign", "never"],
                   check=True, capture_output=True)  # fmt: skip
    listing = subprocess.run([*gpg, "--with-colons", "--list-keys", uid], check=True,
                             capture_output=True, text=True).stdout  # fmt: skip
    fpr = next(x.split(":")[9] for x in listing.splitlines() if x.startswith("fpr:"))
    exported = subprocess.run([*gpg, *(["--armor"] if armor else []), "--export", fpr],
                              check=True, capture_output=True).stdout  # fmt: skip
    subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(out.read_bytes() + exported if out.exists() else exported)
    return fpr


KEY_CASES = {
    # role: (served path under the repository root, armoured, keyring, extra vars)
    "wazuh_agent": ("key/GPG-KEY-WAZUH", True, "hnx-wazuh.asc", {}),
    "tailscale_node": ("debian/bookworm.noarmor.gpg", False, "hnx-tailscale.gpg",
                       {"tailscale_node_distribution": "Debian", "tailscale_node_release": "bookworm"}),
    "docker_engine": ("debian/gpg", True, "hnx-docker.asc",
                      {"docker_engine_distribution": "Debian", "docker_engine_release": "trixie"}),
    "nvidia_container_toolkit": ("gpgkey", True, "hnx-nvidia-container-toolkit.asc", {}),
}  # fmt: skip


def key_setup(tmp_path, role, pins=None, extra_key=False):
    served, armor, keyring, extra = KEY_CASES[role]
    repo = tmp_path / "repo"
    fpr = make_key(tmp_path, "vendor", repo / served, armor)
    if extra_key:
        make_key(tmp_path, "other", repo / served, armor)
    ring = tmp_path / "keyrings" / keyring
    v = {
        f"{role}_repository": f"file://{repo}",
        f"{role}_keyring": str(ring),
        f"{role}_key_fingerprints": [fpr] if pins is None else pins,
        **extra,
    }
    return v, ring, (repo / served).read_bytes()


def _first(tmp_path, role):
    v, ring, served = key_setup(tmp_path, role)
    return {
        "role": role,
        "tasks_from": "signing_key",
        "extra_vars": v,
        "setup": {"v": v, "ring": ring, "served": served},
    }


@pytest.mark.requires_tool("gpg")
@pytest.mark.parametrize("role", sorted(KEY_CASES))
@first_run(_first)
def test_the_signing_key_is_installed_only_when_it_is_the_pinned_one(first, role):
    ok, tmp_path = first
    v = first.setup["v"]
    ring = first.setup["ring"]
    served = first.setup["served"]
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert ring.read_bytes() == served
    assert sorted(p.name for p in ring.parent.iterdir()) == [ring.name]  # no staging file left
    ring.unlink()
    other = run_role(tmp_path, role, "signing_key", {**v, f"{role}_key_fingerprints": ["A" * 40]})
    assert other.returncode != 0 and "not the pinned" in other.stdout
    assert list(ring.parent.iterdir()) == []  # refused: not installed, staging file removed


@pytest.mark.requires_tool("gpg")
@pytest.mark.parametrize("role", sorted(KEY_CASES))
@first_run(_first)
def test_a_second_signing_key_run_changes_nothing(first, role):
    """The staging file and scratch GnuPG home are removed on every run; removing them is not a
    change to the host, so the second run (key already installed) ends changed=0."""
    ok, tmp_path = first
    assert ok.returncode == 0, ok.stdout + ok.stderr
    again = run_role(tmp_path, role, "signing_key", first.setup["v"])
    assert again.returncode == 0, again.stdout + again.stderr
    assert re.search(r"localhost\s*:\s*ok=\d+\s+changed=0\s", again.stdout), again.stdout


def _first(tmp_path, role):
    v, ring, _ = key_setup(tmp_path, role, extra_key=True)
    return {"role": role, "tasks_from": "signing_key", "extra_vars": v, "setup": {"ring": ring}}


@pytest.mark.requires_tool("gpg")
@pytest.mark.parametrize("role", sorted(KEY_CASES))
@first_run(_first)
def test_a_signing_key_file_with_an_unpinned_key_beside_the_pinned_one_is_refused(first, role):
    r, _ = first
    ring = first.setup["ring"]
    assert r.returncode != 0 and "not the pinned" in r.stdout and not ring.exists()


def make_expired_key(tmp_path: Path, ring: Path) -> str:
    """Puts an already expired key into the keyring file; returns its fingerprint."""
    home = tmp_path / "gnupg-expired"
    home.mkdir(mode=0o700)
    # made in the past, valid for one day
    gpg = ["gpg", "--batch", "--homedir", str(home), "--pinentry-mode", "loopback", "--faked-system-time", "20200101T000000!"]  # fmt: skip
    subprocess.run([*gpg, "--passphrase", "", "--quick-gen-key", "Old key", "ed25519", "sign", "1d"],
                   check=True, capture_output=True)  # fmt: skip
    listing = subprocess.run([*gpg, "--with-colons", "--list-keys"], check=True,
                             capture_output=True, text=True).stdout  # fmt: skip
    fpr = next(x.split(":")[9] for x in listing.splitlines() if x.startswith("fpr:"))
    ring.write_bytes(subprocess.run(["gpg", "--batch", "--homedir", str(home), "--armor", "--export", fpr],
                                    check=True, capture_output=True).stdout)  # fmt: skip
    subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)
    return fpr


def _closed(tmp_path, installed=True):
    """The SIEM agent's key run on a guest with the right key on disk and a repository that is not
    there: any download fails."""
    v, ring, served = key_setup(tmp_path, SIEM_ROLE)
    first = run_role(tmp_path, SIEM_ROLE, "signing_key", v)
    assert first.returncode == 0, first.stdout + first.stderr
    away = {**v, f"{SIEM_ROLE}_repository": f"file://{tmp_path}/no-repository"}
    return {**away, "siem_agent_pinned_installed": installed}, v, ring, served


@pytest.mark.requires_tool("gpg")
def test_siem_agent_keeps_the_pinned_key_without_a_download(tmp_path):
    closed, _, ring, served = _closed(tmp_path)
    ring.chmod(0o600)
    r = run_role(tmp_path, SIEM_ROLE, "signing_key", closed)
    assert r.returncode == 0, r.stdout + r.stderr
    assert ring.read_bytes() == served and ring.stat().st_mode & 0o777 == 0o644
    again = run_role(tmp_path, SIEM_ROLE, "signing_key", closed)
    assert re.search(r"localhost\s*:\s*ok=\d+\s+changed=0\s", again.stdout), again.stdout


@pytest.mark.requires_tool("gpg")
@pytest.mark.parametrize(
    "case", ["missing", "other key", "appended", "expired", "new pin", "not installed"]
)
def test_siem_agent_fetches_when_the_installed_key_cannot_stay(tmp_path, case):
    closed, served_from, ring, served = _closed(tmp_path, installed=case != "not installed")
    pins_var, repo_var = f"{SIEM_ROLE}_key_fingerprints", f"{SIEM_ROLE}_repository"
    if case == "missing":
        ring.unlink()
    elif case == "new pin":  # a rotation: a second pin the installed file does not hold
        pins = [*closed[pins_var], "A" * 40]
        closed = {**closed, pins_var: pins}
    elif case == "expired":
        closed[pins_var] = [make_expired_key(tmp_path, ring)]
    elif case != "not installed":
        other = tmp_path / "other.asc"
        make_key(tmp_path, "other", other, armor=True)
        ring.write_bytes(other.read_bytes() if case == "other key" else served + other.read_bytes())
    away = run_role(tmp_path, SIEM_ROLE, "signing_key", closed)
    assert away.returncode != 0 and "Fetch the signing key to a staging file" in away.stdout
    if case == "expired":
        return  # the fixture's repository serves the other (vendor) key, which this pin refuses
    back = {**closed, repo_var: served_from[repo_var]}
    r = run_role(tmp_path, SIEM_ROLE, "signing_key", back)
    assert r.returncode == 0, r.stdout + r.stderr
    assert ring.read_bytes() == served


@pytest.mark.static
def test_siem_agent_fetches_no_package_list_when_the_pinned_version_is_installed():
    tasks = yaml.safe_load((ANSIBLE / "roles" / SIEM_ROLE / "tasks" / "main.yml").read_text())
    by_name = {t["name"]: t for t in tasks}
    install = by_name["Install the pinned agent (the first install enrolls it with the manager)"]
    assert install["ansible.builtin.apt"]["update_cache"] == "{{ not siem_agent_pinned_installed }}"
    fact = by_name["Note whether the pinned version is installed"]["ansible.builtin.set_fact"]
    assert "'installed ' ~ siem_agent_pinned_version" in fact["siem_agent_pinned_installed"]


@pytest.mark.static
def test_the_pinned_fingerprints_are_the_vendor_keys():
    pins = {
        "wazuh_agent": ["0DCFCA5547B19D2A6099506096B3EE5F29111145"],  # Wazuh.com (Wazuh Signing Key)
        "tailscale_node": ["2596A99EAAB33821893C0A79458CA832957F5868"],  # Tailscale Inc. (Package repository signing key)
        "docker_engine": ["9DC858229FC7DD38854AE2D88D81803C0EBFCD88"],  # Docker Release (CE deb) (download.docker.com/linux/debian/gpg)
        "nvidia_container_toolkit": ["C95B321B61E88C1809C4F759DDCAE044F796ECB0"],  # NVIDIA CORPORATION (Open Source Projects) (nvidia.github.io/libnvidia-container/gpgkey)
    }  # fmt: skip
    for role, want in pins.items():
        d = yaml.safe_load((ANSIBLE / "roles" / role / "defaults" / "main.yml").read_text())
        assert d[f"{role}_key_fingerprints"] == want


# ---------------------------------------------------------------- tailscale_node
TS_ROLE = "tailscale_node"


def ts_vars(tmp_path, **kw):
    d = {"tailscale_node_auth_key_ref": "secret:remote-access/authkey-secret", "hnx_zone": "edge"}
    d.update(kw)
    return d


def _first(tmp_path):
    v = ts_vars(tmp_path, hnx_zone="mgmt", tailscale_node_extra_tags=["tag:dns"])
    return {"role": TS_ROLE, "tasks_from": "validate", "extra_vars": v, "verbose": True}


@first_run(_first)
def test_tailscale_node_tags_the_zone(first):
    r, _ = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert '"tailscale_node_tags": ["tag:zone-mgmt", "tag:dns"]' in r.stdout


@pytest.mark.static
def test_the_role_and_the_policy_agree_on_the_zone_tag():
    from homelabnext.compute.gen.tailscale_acl import ZONE_TAG_PREFIX

    fixed = yaml.safe_load((ANSIBLE / "roles/tailscale_node/vars/main.yml").read_text())
    assert fixed["tailscale_node_zone_tag_prefix"] == ZONE_TAG_PREFIX


@pytest.mark.parametrize(
    "over",
    [
        {"hnx_zone": "Edge"},
        {"hnx_zone": "edge,tag:admin"},
        {"tailscale_node_extra_tags": ["admin"]},
        {"tailscale_node_auth_key_ref": "tskey-auth-fake"},
        {"tailscale_node_hostname": "a b"},
        {"tailscale_node_key_fingerprints": []},
        {"tailscale_node_key_fingerprints": ["458CA832957F5868"]},
        {"tailscale_node_repository": "http://mirror.example.internal/debian"},
    ],
)
@first_run(lambda tmp, over: {"role": TS_ROLE, "tasks_from": "validate",
                               "extra_vars": ts_vars(tmp, **over)})  # fmt: skip
def test_tailscale_node_refuses_bad_inputs(first, over):
    r, _ = first
    assert r.returncode != 0, over
    assert "tailscale_node: version" in r.stdout


@pytest.mark.parametrize(
    ("distribution", "release", "ok"),
    [("Debian", "bookworm", True), ("Ubuntu", "noble", True), ("Linuxmint", "wilma", False),
     ("Ubuntu", "noble/../x", False)],
)  # fmt: skip
@first_run(
    lambda tmp, distribution, release, ok: {
        "role": TS_ROLE,
        "tasks_from": "platform",
        "extra_vars": ts_vars(
            tmp, tailscale_node_distribution=distribution, tailscale_node_release=release
        ),
    }
)
def test_tailscale_node_takes_debian_and_ubuntu_only(first, distribution, release, ok):
    r, _ = first
    assert (r.returncode == 0) is ok, r.stdout


def _first(tmp_path):
    repo = tmp_path / "repo"
    fpr = make_key(tmp_path, "vendor", repo / "ubuntu" / "noble.noarmor.gpg", armor=False)
    ring = tmp_path / "keyrings" / "hnx-tailscale.gpg"
    v = ts_vars(tmp_path, tailscale_node_repository=f"file://{repo}", tailscale_node_keyring=str(ring),
                tailscale_node_key_fingerprints=[fpr], tailscale_node_distribution="Ubuntu",
                tailscale_node_release="noble")  # fmt: skip
    return {
        "role": TS_ROLE,
        "tasks_from": "signing_key",
        "extra_vars": v,
        "setup": {"repo": repo, "ring": ring},
    }


@pytest.mark.requires_tool("gpg")
@first_run(_first)
def test_tailscale_node_reads_the_ubuntu_repository_on_ubuntu(first):
    """The vendor's apt layout is <track>/ubuntu/<codename> on Ubuntu (its installer.sh), so the
    key comes from there, and the apt source uses the same root."""
    r, _ = first
    repo = first.setup["repo"]
    ring = first.setup["ring"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert ring.read_bytes() == (repo / "ubuntu" / "noble.noarmor.gpg").read_bytes()
    tasks = yaml.safe_load((ANSIBLE / "roles/tailscale_node/tasks/main.yml").read_text())
    (src,) = [
        t["ansible.builtin.deb822_repository"]
        for t in tasks
        if "ansible.builtin.deb822_repository" in t
    ]
    assert (
        src["uris"] == "{{ tailscale_node_apt_uri }}"
        and src["suites"] == "{{ tailscale_node_release }}"
    )


JOINED = {"BackendState": "Running", "Self": {"Online": True, "Tags": ["tag:zone-edge", "tag:x"]}}
KEY = "secret:remote-access/authkey-secret"


@pytest.mark.parametrize(
    ("doc", "key", "ok"),
    [
        (JOINED, "", True),  # joined by hand with the declared tags: no key, no change
        (JOINED, KEY, True),  # key given, still left alone
        (
            {"BackendState": "Running", "Self": {"Tags": ["tag:zone-mgmt"]}},
            "",
            False,
        ),  # wrong tags, no key
        ({"BackendState": "NeedsLogin"}, "", False),  # not joined, no key
    ],
)
@first_run(
    lambda tmp, doc, key, ok: {
        "role": TS_ROLE,
        "tasks_from": "join",
        "extra_vars": {
            "node_cli": status_cli(tmp, doc),
            "node_tags": ["tag:zone-edge"],
            "node_key_ref": key,
            "node_key_file": str(tmp / "authkey"),
            "node_hostname": "",
        },
    }
)
def test_an_already_joined_node_needs_no_key(first, doc, key, ok):
    r, _ = first
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
    if ok:
        assert re.search(r"localhost\s*:\s*ok=\d+\s+changed=0\s", r.stdout), r.stdout
    else:
        assert "key reference is set" in " ".join(r.stdout.split())


def join_vars(tmp_path, cli, key):
    return {
        "node_cli": cli,
        "node_tags": ["tag:zone-edge"],
        "node_key_ref": key,
        "node_key_file": str(tmp_path / "authkey"),
        "node_hostname": "",
    }


@pytest.mark.parametrize(
    ("doc", "key", "ok", "changed"),
    [
        (JOINED, "", True, 0),  # joined: the status is read under --check, nothing to do
        (None, "", True, 1),  # no client yet: the install comes first on a real run
        (None, KEY, True, 1),
        ({"BackendState": "NeedsLogin"}, KEY, True, 1),  # would join: reported, not done
        ({"BackendState": "NeedsLogin"}, "", False, 0),  # a real run would refuse this too
    ],
)
@first_run(
    lambda tmp, doc, key, ok, changed: {
        "role": TS_ROLE,
        "tasks_from": "join",
        "extra_vars": join_vars(
            tmp, str(tmp / "absent") if doc is None else status_cli(tmp, doc), key
        ),
        "check": True,
    }
)
def test_a_dry_run_reads_the_node_state(first, doc, key, ok, changed):
    r, tmp_path = first
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
    if ok:
        assert re.search(rf"localhost\s*:\s*ok=\d+\s+changed={changed}\s", r.stdout), r.stdout
    else:
        assert "key reference is set" in " ".join(r.stdout.split())
    assert not list(tmp_path.glob("**/hnx-nodekey-*"))


@pytest.mark.static
def test_a_dry_run_goes_past_the_steps_that_need_the_package():
    """Under --check nothing adds the vendor repository or refreshes the package lists: apt, the
    hold and the unit each fail on a node without the client.  Only a dry run may go past that."""
    tasks = yaml.safe_load((ANSIBLE / "roles" / TS_ROLE / "tasks/main.yml").read_text())
    (install,) = [  # the pinned one: the only package installed at a version
        n
        for n, t in enumerate(tasks)
        if "=" in str(t.get("ansible.builtin.apt", {}).get("name", ""))
    ]
    needing = [install] + [
        n
        for n, t in enumerate(tasks)
        if "ansible.builtin.dpkg_selections" in t or "ansible.builtin.systemd_service" in t
    ]
    assert len(needing) == 3
    assert [tasks[n].get("ignore_errors") for n in needing] == ["{{ ansible_check_mode }}"] * 3
    report = tasks[install + 1]
    assert report["changed_when"] is True
    assert report["when"] == f"ansible_check_mode and {tasks[install]['register']} is failed"


@first_run(lambda tmp: {"role": TS_ROLE, "tasks_from": "validate", "extra_vars": ts_vars(tmp, tailscale_node_auth_key_ref="")})  # fmt: skip
def test_no_key_declared_validates(first):
    r, _ = first
    assert r.returncode == 0, r.stdout + r.stderr


def status_cli(tmp_path, doc):
    out = tmp_path / "status.json"
    out.write_text(json.dumps(doc))
    return fake(tmp_path / "tailscale", f"print(open({str(out)!r}).read())\n")


@pytest.mark.parametrize(
    ("doc", "ok"),
    [
        ({"BackendState": "Running", "Self": {"Online": True, "Tags": ["tag:zone-edge"]}}, True),
        ({"BackendState": "NeedsLogin", "Self": {"Online": False}}, False),
        ({"BackendState": "Running", "Self": {"Online": True, "Tags": ["tag:zone-mgmt"]}}, False),
        ({"BackendState": "Running", "Self": {"Online": False, "Tags": ["tag:zone-edge"]}}, False),
    ],
)
@first_run(
    lambda tmp, doc, ok: {
        "role": TS_ROLE,
        "tasks_from": "health",
        "extra_vars": ts_vars(tmp, tailscale_node_cli=status_cli(tmp, doc)),
    }
)
def test_tailscale_node_health(first, doc, ok):
    r, _ = first
    assert (r.returncode == 0) is ok, r.stdout


# ---------------------------------------------------------------- suricata_enroll
SURICATA_YAML = """%YAML 1.1
---
vars:
  address-groups:
    include: hnx-address-groups.yaml
  port-groups:
    HTTP_PORTS: "80"
"""


SURICATA_FAKE = r"""
import os, re, sys
log, fail = LOG, FAIL
args = sys.argv[1:]
line = " ".join(args)
if "-T" in args:  # name the groups file the tested configuration includes, and its HOME_NET
    conf = args[args.index("-c") + 1]
    inc = re.search(r"address-groups:\s*\n\s+include:\s*(\S+)", open(conf).read()).group(1)
    groups = open(os.path.join(os.path.dirname(conf), inc)).read()
    line += f" [{inc} {re.search(r'^HOME_NET: (.*)$', groups, re.M).group(1)}]"
open(log, "a").write(line + "\n")
sys.exit(1 if os.path.exists(fail) else 0)
"""


def suricata_setup(tmp_path, conf=SURICATA_YAML):
    etc = tmp_path / "etc"
    etc.mkdir(exist_ok=True)
    (etc / "suricata.yaml").write_text(conf)
    log = tmp_path / "calls.log"

    def cli(name):
        body = SURICATA_FAKE.replace("LOG", repr(str(log)))
        return fake(tmp_path / name, body.replace("FAIL", repr(str(tmp_path / f"{name}.fails"))))

    return {
        "suricata_enroll_guests": GUESTS,
        "suricata_enroll_config_dir": str(etc),
        "suricata_enroll_suricata_cli": cli("suricata"),
        "suricata_enroll_suricatasc_cli": cli("suricatasc"),
    }, log


TESTED = "-T -c {etc}/.suricata.yaml.hnx-test [.hnx-address-groups.yaml.hnx-staged {home}]"
ALL_HOME = '"[198.51.100.40,198.51.100.50,203.0.113.10]"'
LIVE_ONLY = ["hnx-address-groups.yaml", "suricata.yaml"]  # nothing staged or pending


def _first(tmp_path):
    v, log = suricata_setup(tmp_path)
    return {
        "role": "suricata_enroll",
        "tasks_from": "main",
        "extra_vars": v,
        "setup": {"v": v, "log": log},
    }


@first_run(_first)
def test_suricata_enroll_writes_groups_tests_and_reloads_once(first):
    r, tmp_path = first
    v = first.setup["v"]
    log = first.setup["log"]
    assert r.returncode == 0, r.stdout + r.stderr
    groups = yaml.safe_load((tmp_path / "etc" / "hnx-address-groups.yaml").read_text())
    assert groups["HOME_NET"] == "[198.51.100.40,198.51.100.50,203.0.113.10]"
    assert groups["HNX_ZONE_DATA"] == "[198.51.100.40,198.51.100.50]"
    assert groups["HNX_ZONE_EDGE"] == "[203.0.113.10]"
    assert groups["EXTERNAL_NET"] == "!$HOME_NET" and groups["HTTP_SERVERS"] == "$HOME_NET"
    calls = log.read_text().splitlines()
    assert calls == [TESTED.format(etc=tmp_path / "etc", home=ALL_HOME), "-c reload-rules"]
    assert sorted(p.name for p in (tmp_path / "etc").iterdir()) == LIVE_ONLY
    again = run_role(tmp_path, "suricata_enroll", "main", v)  # unchanged: no test, no reload
    assert again.returncode == 0 and log.read_text().splitlines() == calls


def _first(tmp_path):
    v, log = suricata_setup(tmp_path)
    live = tmp_path / "etc" / "hnx-address-groups.yaml"
    return {
        "role": "suricata_enroll",
        "tasks_from": "main",
        "extra_vars": v,
        "setup": {"v": v, "log": log, "live": live},
    }


def _check_first(tmp_path, first_case=_first):
    case = first_case(tmp_path)
    case["check"] = True
    return case


@first_run(_check_first)
def test_network_sensor_enrolment_under_check_reports_the_change_and_touches_nothing(first):
    """Under --check no staged file exists, so the install step used to fail whenever HOME_NET
    would change; now the change is reported and nothing is staged, tested, installed or reloaded."""
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "would change" in r.stdout, r.stdout + r.stderr
    assert not first.setup["log"].exists()
    assert [p.suffix for p in (tmp_path / "etc").iterdir()] == [".yaml"]


@first_run(_first)
def test_suricata_enroll_never_installs_a_file_that_fails_the_test(first):
    r, tmp_path = first
    v = first.setup["v"]
    log = first.setup["log"]
    live = first.setup["live"]
    assert r.returncode == 0, r.stdout + r.stderr
    good = live.read_text()
    # guests with the other addresses they send from (guest 1.6), as the baseline playbook passes
    # them (with the zone's subnet, and edge's IPv6 prefix, site 1.4), in two zones, and one naming
    # none: every address is HOME_NET, and each zone's group holds its own guests' addresses only
    data = {"subnet": "198.51.100.0/24", "extra_addresses": ["2001:db8:0:32::5", "198.51.100.51"]}
    edge = {
        "subnet": "203.0.113.0/24",
        "subnet6": "2001:db8:0:28::/64",
        "extra_addresses": ["203.0.113.11", "2001:db8:0:28::b"],
    }
    changed = {
        **v,
        "suricata_enroll_guests": [
            {**GUESTS[0], **data},
            {**GUESTS[1], **edge},
            {**GUESTS[2], "extra_addresses": []},
        ],
    }
    (tmp_path / "suricata.fails").touch()
    r = run_role(tmp_path, "suricata_enroll", "main", changed)
    assert r.returncode != 0
    assert live.read_text() == good  # the failing file never went live
    assert sorted(p.name for p in (tmp_path / "etc").iterdir()) == LIVE_ONLY
    assert log.read_text().splitlines()[-1].startswith("-T ")  # tested, never reloaded
    (tmp_path / "suricata.fails").unlink()
    log.write_text("")
    fixed = run_role(tmp_path, "suricata_enroll", "main", changed)  # the next run tests again
    assert fixed.returncode == 0, fixed.stdout
    zone_data = "198.51.100.40,198.51.100.50,198.51.100.51,2001:db8:0:32::5"
    home = (
        "[198.51.100.40,198.51.100.50,198.51.100.51,2001:db8:0:28::b,2001:db8:0:32::5,"
        "203.0.113.10,203.0.113.11]"
    )
    assert log.read_text().splitlines() == [
        TESTED.format(etc=tmp_path / "etc", home=f'"{home}"'),
        "-c reload-rules",
    ]
    groups = yaml.safe_load(live.read_text())
    assert groups["HOME_NET"] == home and groups["HNX_ZONE_DATA"] == f"[{zone_data}]"
    assert groups["HNX_ZONE_EDGE"] == "[2001:db8:0:28::b,203.0.113.10,203.0.113.11]"


def _first(tmp_path):
    v, log = suricata_setup(tmp_path)
    (tmp_path / "suricatasc.fails").touch()
    return {
        "role": "suricata_enroll",
        "tasks_from": "main",
        "extra_vars": v,
        "setup": {"v": v, "log": log},
    }


@first_run(_first)
def test_suricata_enroll_retries_a_failed_reload(first):
    r, tmp_path = first
    v = first.setup["v"]
    log = first.setup["log"]
    assert r.returncode != 0, r.stdout + r.stderr
    assert (tmp_path / "etc" / "hnx-address-groups.yaml").exists()  # tested, so live
    (tmp_path / "suricatasc.fails").unlink()
    log.write_text("")
    again = run_role(tmp_path, "suricata_enroll", "main", v)  # file unchanged, reload still owed
    assert again.returncode == 0, again.stdout
    assert log.read_text().splitlines() == ["-c reload-rules"]
    log.write_text("")
    assert run_role(tmp_path, "suricata_enroll", "main", v).returncode == 0
    assert log.read_text() == ""  # confirmed: nothing more to do
    assert sorted(p.name for p in (tmp_path / "etc").iterdir()) == LIVE_ONLY


def _first(tmp_path):
    v, log = suricata_setup(tmp_path)
    return {
        "role": "suricata_enroll",
        "tasks_from": "main",
        "extra_vars": {**v, "suricata_enroll_reload": False},
        "setup": {"v": v, "log": log},
    }


@first_run(_first)
def test_suricata_enroll_keeps_the_reload_owed_while_reloads_are_off(first):
    off, tmp_path = first
    v = first.setup["v"]
    log = first.setup["log"]
    assert off.returncode == 0 and "-c reload-rules" not in log.read_text()
    assert run_role(tmp_path, "suricata_enroll", "main", v).returncode == 0
    assert log.read_text().splitlines()[-1] == "-c reload-rules"


def _first(tmp_path):
    v, log = suricata_setup(tmp_path, conf="vars:\n  address-groups:\n    HOME_NET: any\n")
    return {"role": "suricata_enroll", "tasks_from": "main", "extra_vars": v, "setup": {"log": log}}


@first_run(_first)
def test_suricata_enroll_refuses_a_config_that_does_not_include_the_groups(first):
    r, tmp_path = first
    log = first.setup["log"]
    assert r.returncode != 0 and "must hold, in place of its own" in r.stdout
    assert not (tmp_path / "etc" / "hnx-address-groups.yaml").exists() and not log.exists()


# an internet address and an IPv4-mapped one, built from integers (no literal for the leak scan);
# the address checks themselves are tests/roles/test_hnx_address_filter.py, called directly
PUBLIC = str(ipaddress.IPv4Address(0x0808_0808))
MAPPED = str(ipaddress.IPv6Address(0xFFFF_C633_6405))
BAD_EXTRAS = [PUBLIC, "::", "1:2:3", "999.1.1.1", "127.0.0.1", "203.0.113.5", MAPPED]


@pytest.mark.parametrize(
    ("guests", "named"),
    [
        ([], []),
        ([{**GUESTS[0], "ip": "198.51.100.50\nHOME_NET: any"}], ["ip '198.51.100.50\\nHOME_NET"]),
        ([{**GUESTS[0], "ip": "any"}], ["ip 'any' is not an IP address"]),
        ([{**GUESTS[0], "zone": "data: x"}], []),
        (
            [{**GUESTS[0], "extra_addresses": ["2001:db8::5\nHOME_NET: any"]}],
            ["is not an IP address"],
        ),
        ([{**GUESTS[0], "extra_addresses": "198.51.100.51"}], ["extra_addresses is not a list"]),
        # one run, every bad address named: outside the zone, special-purpose, malformed, mapped
        (
            [{**GUESTS[0], "subnet": "198.51.100.0/24", "extra_addresses": BAD_EXTRAS}],
            [f"extra address '{x}'" for x in BAD_EXTRAS],
        ),
    ],
)
@first_run(lambda tmp, guests, named: {"role": "suricata_enroll", "tasks_from": "main",
                                       "extra_vars": {**suricata_setup(tmp)[0],
                                                      "suricata_enroll_guests": guests}})  # fmt: skip
def test_suricata_enroll_refuses_bad_guests(first, guests, named):
    r, tmp_path = first
    assert r.returncode != 0 and "suricata_enroll: at least one guest" in r.stdout
    for part in named:
        assert part in r.stdout, (part, r.stdout)
    assert not (tmp_path / "etc" / "hnx-address-groups.yaml").exists()


# ---------------------------------------------------------------- greenbone_target
GVM_CLI = r"""
import configparser, json, re, sys
import xml.etree.ElementTree as ET
args = sys.argv[1:]
state_file = STATE
conf = configparser.ConfigParser(default_section="main")  # as gvm-tools reads its config
conf.read(args[args.index("--config") + 1])
assert dict(conf.items("gmp"))["password"] == PASSWORD, "gvm-tools would read another password"
assert args[args.index("--socketpath") + 1] == "/run/gvmd/gvmd.sock"
xml = args[args.index("--xml") + 1]
state = json.load(open(state_file))
state["calls"].append(xml)


def filter_name():
    # gvmd's split_filter: a quoted value is one term; an unquoted one ends at the first space
    f = ET.fromstring(xml).get("filter")
    m = re.fullmatch(r'name="([^"]*)"', f)
    return m.group(1) if m else re.match(r"name=(\S*)", f).group(1)


if xml.startswith("<get_credentials"):
    found = filter_name() in ("lab-ssh", "Lab SSH login")
    body = '<credential id="11111111-2222-3333-4444-555555555555"/>' if found else ""
    out = '<get_credentials_response status="200" status_text="OK">' + body + "</get_credentials_response>"
elif xml.startswith("<get_targets"):
    body = '<target id="t-1"/>' if filter_name() in state["targets"] else ""
    out = '<get_targets_response status="200" status_text="OK">' + body + "</get_targets_response>"
elif xml.startswith("<create_target"):
    state["targets"].append(re.search("<name>([^<]+)</name>", xml).group(1))
    out = '<create_target_response status="201" status_text="OK, resource created" id="t-2"/>'
else:
    out = '<get_version_response status="200" status_text="OK"><version>22.7</version></get_version_response>'
json.dump(state, open(state_file, "w"))
print(out)
"""


def gvm_setup(tmp_path, password="gmp-pass-fake", **kw):
    state = tmp_path / "gvm-state.json"
    state.write_text(json.dumps({"calls": [], "targets": ["hnx-edge-core"]}))
    body = GVM_CLI.replace("STATE", repr(str(state))).replace("PASSWORD", repr(password))
    cli = fake(tmp_path / "gvm-cli", body)
    v = {
        "greenbone_target_guests": GUESTS,
        "greenbone_target_scan_login": "lab-ssh",
        "greenbone_target_gvm_cli": cli,
        "greenbone_target_become_user": "",
        "greenbone_target_work_dir": str(tmp_path / "work"),
        **kw,
    }
    env = {"HNX_SECRET_ASSESSMENT_GMP_PASSWORD": password}
    return v, env, state


def _first(tmp_path):
    v, env, state = gvm_setup(tmp_path, greenbone_target_scan_login="Lab SSH login")
    return {
        "role": "greenbone_target",
        "tasks_from": "main",
        "extra_vars": v,
        "env": env,
        "setup": {"state": state},
    }


@first_run(_first)
def test_greenbone_target_finds_a_scan_login_whose_name_has_spaces(first):
    r, _ = first
    state = first.setup["state"]
    assert r.returncode == 0, r.stdout + r.stderr
    calls = json.loads(state.read_text())["calls"]
    assert calls[0] == '<get_credentials filter="name=&quot;Lab SSH login&quot;"/>'
    assert '<get_targets filter="name=&quot;hnx-bus-core&quot;"/>' in calls


def _gvm_run(tasks_from):
    """A greenbone_target hook (``first_run``) on gvm_setup's fakes, with the test's ``password``
    or ``over``; gvm_setup keeps the fake's state in gvm-state.json."""

    def case(tmp, password="gmp-pass-fake", over=None):
        v, env, _ = gvm_setup(tmp, password=password, **(over or {}))
        return {"role": "greenbone_target", "tasks_from": tasks_from, "extra_vars": v, "env": env}

    return case


@pytest.mark.parametrize("password", ["gmp%pass-fake", "gmp%(user)s-fake", "100%%-fake"])
@first_run(_gvm_run("health"))
def test_greenbone_target_writes_a_password_with_percent_signs_gvm_tools_reads_back(
    first, password
):
    r, tmp_path = first
    state = tmp_path / "gvm-state.json"
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads(state.read_text())["calls"] == ["<get_version/>"]
    assert password not in r.stdout


@pytest.mark.parametrize(
    "password",
    ["gmp-pass-fake\nusername=root", "gmp-pass-fake\r", " gmp-pass-fake", "gmp-pass-fake "],
)
@first_run(_gvm_run("main"))
def test_greenbone_target_refuses_a_password_the_ini_file_cannot_hold(first, password):
    r, tmp_path = first
    state = tmp_path / "gvm-state.json"
    assert r.returncode != 0
    assert "the GMP password (secret:assessment/gmp-password) holds a line break" in r.stdout
    assert json.loads(state.read_text())["calls"] == []
    assert not (tmp_path / "work" / "gvm-tools.conf").exists()
    assert "gmp-pass-fake" not in r.stdout


def _first(tmp_path):
    v, env, state = gvm_setup(tmp_path)
    return {
        "role": "greenbone_target",
        "tasks_from": "main",
        "extra_vars": v,
        "env": env,
        "setup": {"v": v, "env": env, "state": state},
    }


@first_run(_first)
def test_greenbone_target_creates_the_missing_targets_only(first):
    r, tmp_path = first
    v = first.setup["v"]
    env = first.setup["env"]
    state = first.setup["state"]
    assert r.returncode == 0, r.stdout + r.stderr
    doc = json.loads(state.read_text())
    assert doc["targets"] == ["hnx-edge-core", "hnx-bus-core", "hnx-lake-core"]
    created = [c for c in doc["calls"] if c.startswith("<create_target")]
    assert len(created) == 2
    assert (
        "<hosts>198.51.100.50</hosts><comment>zone data; homelabnext baseline vuln-scan</comment>"
        '<ssh_credential id="11111111-2222-3333-4444-555555555555"/>'
        "<port_range>T:1-65535</port_range>" in created[0]
    )
    assert not (tmp_path / "work" / "gvm-tools.conf").exists()  # the login never stays behind
    assert "gmp-pass-fake" not in r.stdout
    again = run_role(tmp_path, "greenbone_target", "main", v, env)
    assert again.returncode == 0
    assert len([c for c in json.loads(state.read_text())["calls"] if "<create_" in c]) == 2


def _first(tmp_path):
    v, env, _ = gvm_setup(tmp_path, greenbone_target_scan_login="nope")
    return {"role": "greenbone_target", "tasks_from": "main", "extra_vars": v, "env": env}


@first_run(_first)
def test_greenbone_target_refuses_an_unknown_scan_login(first):
    r, tmp_path = first
    assert r.returncode != 0 and "no Greenbone credential named" in r.stdout
    assert not (tmp_path / "work" / "gvm-tools.conf").exists()


def _first(tmp_path):
    v, _, _ = gvm_setup(tmp_path)
    return {"role": "greenbone_target", "tasks_from": "main", "extra_vars": v, "env": {}}


@first_run(_first)
def test_greenbone_target_needs_the_gmp_secret(first):
    r, _ = first
    assert r.returncode != 0
    assert "secret:assessment/gmp-password is not set" in r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"greenbone_target_guests": [{**GUESTS[0], "name": "x</name><hosts>0.0.0.0/0"}]},
        {"greenbone_target_guests": [{**GUESTS[0], "ip": "198.51.100.0/24"}]},
        {"greenbone_target_scan_login": 'lab"/><x'},
        {"greenbone_target_port_range": "T:1-65535</port_range>"},
        {"greenbone_target_gmp_auth_ref": "plain-fake"},
    ],
)
@first_run(_gvm_run("main"))
def test_greenbone_target_refuses_values_that_would_rewrite_the_request(first, over):
    r, tmp_path = first
    state = tmp_path / "gvm-state.json"
    assert r.returncode != 0 and "greenbone_target: at least one guest" in r.stdout
    assert json.loads(state.read_text())["calls"] == []


def _first(tmp_path):
    v, env, state = gvm_setup(tmp_path)
    return {
        "role": "greenbone_target",
        "tasks_from": "health",
        "extra_vars": v,
        "env": env,
        "setup": {"state": state},
    }


@first_run(_first)
def test_greenbone_target_health(first):
    r, _ = first
    state = first.setup["state"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads(state.read_text())["calls"] == ["<get_version/>"]


# ------------------------------------------- the vendor signing key under --check
def _check_mode_first(tmp_path):
    v, ring, _ = key_setup(tmp_path, TS_ROLE)
    return {"role": TS_ROLE, "tasks_from": "signing_key", "extra_vars": v, "check": True,
            "setup": {"ring": ring}}  # fmt: skip


@pytest.mark.requires_tool("gpg")
@first_run(_check_mode_first)
def test_the_key_listing_waits_for_a_real_run_under_check(first):
    """Under --check the staging file and scratch GnuPG home are never made, so the key listing
    that reads them cannot run (it failed on the scratch home's missing path); it waits for a
    real run and nothing is installed or left behind."""
    r, _ = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert not first.setup["ring"].exists()
    assert not first.setup["ring"].parent.exists()


@pytest.mark.static
def test_every_scratch_gnupg_home_is_made_outside_check_mode():
    """A tempfile under --check makes nothing, so a later task reading its ``path`` fails the run
    (tailscale_node, then wazuh_agent and nvidia_container_toolkit on real guests). Every role task
    file that makes a scratch GnuPG home keeps it in a block that does not run under --check."""
    roles = Path(__file__).resolve().parents[2] / "ansible" / "roles"
    found = []
    for f in sorted(roles.glob("*/tasks/*.yml")):
        for top in yaml.safe_load(f.read_text()) or []:
            inner = top.get("block") or []
            if any("ansible.builtin.tempfile" in t and ".hnx-gnupg" in str(t) for t in inner):
                found.append(f.relative_to(roles).as_posix())
                assert "not ansible_check_mode" in str(top.get("when", "")), f
    assert len(found) >= 4, found


# The enrolment password reaches the agent as its password file, never as a task's environment (an
# environment is part of the command line sudo records).
ENROLMENT_ENV = {"HNX_SECRET_SIEM_ENROLLMENT_PASSWORD": "new-enrolment-pass"}


def _enrolling_agent(tmp_path: Path, keys: str | None = "", old_file: str | None = None):
    etc = tmp_path / "agent" / "etc"
    etc.mkdir(parents=True)
    if keys is not None:
        (etc / "client.keys").write_text(keys)
    if old_file is not None:
        (etc / "authd.pass").write_text(old_file)
    v = {
        "siem_agent_enrolment_ref": "secret:siem/enrollment-password",
        "siem_agent_etc_dir": str(etc),
        "siem_agent_config_owner": pwd.getpwuid(os.getuid()).pw_name,
        "siem_agent_config_group": grp.getgrgid(os.getgid()).gr_name,
    }
    return etc, v


def _enrol(tmp_path, v, check=False, verbose=False):
    r = run_role(
        tmp_path, SIEM_ROLE, "enrollment_password", v,
        env=ENROLMENT_ENV, check=check, verbose=verbose,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    assert "new-enrolment-pass" not in r.stdout + r.stderr  # never printed
    return r.stdout


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("keys", ["", None])
def test_an_agent_not_yet_enrolled_gets_the_password_file_once(tmp_path, keys):
    etc, v = _enrolling_agent(tmp_path, keys=keys)
    assert "changed=1" in _enrol(tmp_path, v)
    assert (etc / "authd.pass").read_text() == "new-enrolment-pass\n"  # as the package wrote it
    assert (etc / "authd.pass").stat().st_mode & 0o777 == 0o640
    assert "changed=0" in _enrol(tmp_path, v)


@pytest.mark.requires_tool("ansible-playbook")
def test_an_enrolled_agent_without_a_password_file_is_not_touched(tmp_path):
    etc, v = _enrolling_agent(tmp_path, keys="001 host any key\n")
    assert "changed=0" in _enrol(tmp_path, v)
    assert not (etc / "authd.pass").exists()


@pytest.mark.requires_tool("ansible-playbook")
def test_an_old_password_file_is_replaced_and_the_key_is_left_alone(tmp_path):
    etc, v = _enrolling_agent(tmp_path, keys="001 host any key\n", old_file="old\n")
    assert "changed=1" in _enrol(tmp_path, v)
    assert (etc / "authd.pass").read_text() == "new-enrolment-pass\n"
    assert (etc / "client.keys").read_text() == "001 host any key\n"


@pytest.mark.requires_tool("ansible-playbook")
def test_enrolment_check_mode_writes_nothing_and_needs_no_agent(tmp_path):
    etc, v = _enrolling_agent(tmp_path, old_file="old\n")
    assert "changed=1" in _enrol(tmp_path, v, check=True)
    assert (etc / "authd.pass").read_text() == "old\n"
    v["siem_agent_etc_dir"] = str(tmp_path / "not-installed")
    assert "changed=0" in _enrol(tmp_path, v, check=True)


def _restart_noted(out: str) -> bool:
    found = re.findall(r'"siem_agent_enrolment_restart": (true|false)', out)
    assert len(found) == 1, out
    return found[0] == "true"


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("keys", ["", None])
@pytest.mark.parametrize("old_file", ["old\n", None])
def test_a_new_password_restarts_an_agent_without_a_key_once(tmp_path, keys, old_file):
    _, v = _enrolling_agent(tmp_path, keys=keys, old_file=old_file)
    assert _restart_noted(_enrol(tmp_path, v, verbose=True))
    second = _enrol(tmp_path, v, verbose=True)
    assert "changed=0" in second and not _restart_noted(second)


@pytest.mark.requires_tool("ansible-playbook")
def test_a_new_password_does_not_restart_an_enrolled_agent(tmp_path):
    _, v = _enrolling_agent(tmp_path, keys="001 host any key\n", old_file="old\n")
    out = _enrol(tmp_path, v, verbose=True)
    assert "changed=1" in out and not _restart_noted(out)


@pytest.mark.static
@pytest.mark.parametrize(
    "facts, state",
    [
        ({}, "started"),
        ({"siem_agent_enrolment_restart": False, "siem_agent_watch_changed": False}, "started"),
        ({"siem_agent_enrolment_restart": True}, "restarted"),
        ({"siem_agent_watch_changed": True, "siem_agent_enrolment_restart": False}, "restarted"),
    ],
)
def test_the_start_task_restarts_for_a_new_password_or_watch_change(facts, state):
    tasks = yaml.safe_load((ANSIBLE / "roles" / SIEM_ROLE / "tasks" / "main.yml").read_text())
    (start,) = [t for t in tasks if "state" in t.get("ansible.builtin.systemd_service", {})]
    env = jinja2.Environment(autoescape=True)  # a state name: nothing to escape
    env.filters["bool"] = bool
    template = env.from_string(start["ansible.builtin.systemd_service"]["state"])
    assert template.render(**facts) == state


@pytest.mark.static
def test_the_password_file_is_written_between_the_install_and_the_start():
    tasks = yaml.safe_load((ANSIBLE / "roles" / SIEM_ROLE / "tasks" / "main.yml").read_text())
    assert not any("PASSWORD" in str(t.get("environment", "")) for t in tasks)
    names = [t["name"] for t in tasks]
    install = names.index(
        "Install the pinned agent (the first install enrolls it with the manager)"
    )
    write = names.index("Give the agent the enrolment password")
    starts = [
        i for i, t in enumerate(tasks) if t.get("ansible.builtin.systemd_service", {}).get("state")
    ]
    assert install < write < min(starts)
