# SPDX-License-Identifier: Apache-2.0
"""Role ``research_intake`` (modules/research-intake), run on localhost: the files it writes are the ones the
service loads, a sender's key never reaches the guest or the output, a folder that is no noexec disk of its own
stops the play before it writes anything, the health hook judges what the service says and looks at the disk
itself, and the removal leaves the files and the index."""

from __future__ import annotations

import grp
import hashlib
import json
import os
import pwd
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from rolerun import ANSIBLE, calls, fake, run_role

from tests.modules.research_intake_module import (
    DESK,
    GUEST,
    MID,
    MODULE,
    READER,
    ROLE_DIR,
    SCRIPT,
    env_for,
    ref,
    var,
)

ROLE = str(ROLE_DIR)
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
OLD, NEW = "o" * 43, "n" * 43
PEM = "-----BEGIN {0}-----\ninvented\n-----END {0}-----"
PUBKEY = "ssh-ed25519 " + "A" * 68 + " reader"
SECRETS = {
    ref("tls-cert"): PEM.format("CERTIFICATE"),
    ref("tls-key"): PEM.format("PRIVATE KEY"),
    ref("ca"): PEM.format("CERTIFICATE"),
    ref("old"): OLD + "\n",
    ref("new"): NEW,
    ref("reader"): PUBKEY + "\n",
}
SENDERS = [
    {
        "name": "desk",
        "address": DESK,
        "bearers": [
            {"id": "k0", "ref": ref("old"), "valid_from": "2026-01-01T00:00:00Z", "valid_until": "2026-06-01T00:00:00Z"},
            {"id": "k1", "ref": ref("new"), "valid_from": "2026-05-01T00:00:00Z", "valid_until": "2026-12-01T00:00:00Z"},
        ],
    }
]  # fmt: skip


def role_vars(tmp: Path, **over) -> dict:
    v = {
        "logical_id": MID,
        "listen_address": GUEST,
        "hostname": "intake.example.test",
        "senders": SENDERS,
        "incoming_dir": str(tmp / "disk" / "incoming"),
        "config_dir": str(tmp / "etc" / "hnx" / MID),
        "data_root": str(tmp / "var" / "modules" / MID),
        "bin_dir": str(tmp / "usr" / "libexec"),
        "unit_dir": str(tmp / "units"),
        "owner": USER,
        "owner_group": GROUP,
        "user": USER,
        "group": GROUP,
        "manage_accounts": False,
        "reader_pubkey_ref": ref("reader"),
        "reader_address": READER,
        "start": False,
        "findmnt_cli": str(tmp / "findmnt"),
        "systemctl_cli": "true",
        **over,
    }
    return {var(k): x for k, x in v.items()}


def run(tmp: Path, hook: str, secrets=SECRETS, check=False, **over):
    env = {env_for(k): x for k, x in secrets.items()}
    return run_role(tmp, ROLE, hook, role_vars(tmp, **over), env=env, check=check)


def mounted(tmp: Path, text: str, rc: int = 0) -> None:
    """A findmnt that answers ``text`` for every folder."""
    tool = tmp / "findmnt"
    tool.write_text(f"#!/bin/sh\necho '{text}'\nexit {rc}\n")
    tool.chmod(0o755)


@pytest.fixture
def host(tmp_path: Path) -> Path:
    (tmp_path / "disk").mkdir()
    (tmp_path / "units").mkdir()
    mounted(tmp_path, "/srv/samples rw,nosuid,nodev,noexec,relatime")
    return tmp_path


def written(tmp: Path) -> list[str]:
    return sorted(str(p.relative_to(tmp)) for top in ("etc", "var", "usr", "units") for p in (tmp / top).rglob("*") if p.is_file())  # fmt: skip


def test_what_it_writes_loads_holds_no_key_and_a_second_run_changes_nothing(host):
    r = run(host, "main")
    assert r.returncode == 0, r.stdout + r.stderr
    etc = host / "etc" / "hnx" / MID
    for args in (
        ["--config", etc / "intake.json"],
        ["--senders", etc / "credentials" / "senders.json"],
    ):
        subprocess.run([sys.executable, "-I", str(SCRIPT), "check", *map(str, args)], check=True)
    rows = json.loads((etc / "credentials" / "senders.json").read_text())
    assert [(x["key"], x["sha256"]) for x in rows] == [
        (
            "k0",
            hashlib.sha256(OLD.encode()).hexdigest(),
        ),  # the line end of the secret is not the key's
        ("k1", hashlib.sha256(NEW.encode()).hexdigest()),
    ]
    settings = json.loads((etc / "intake.json").read_text())
    assert settings["max_file_bytes"] == 2 * 1024**3 and settings["retention_delete"] is False
    everything = "".join((host / name).read_text() for name in written(host)) + r.stdout + r.stderr
    assert OLD not in everything and NEW not in everything
    for name in ("senders.json", "tls.crt", "tls.key"):
        assert (etc / "credentials" / name).stat().st_mode & 0o777 == 0o600
    assert (host / "disk" / "incoming").stat().st_mode & 0o777 == 0o750
    index = host / "var" / "modules" / MID / "index"
    assert index.stat().st_mode & 0o7777 == 0o2750
    line = (index.parent / "reader" / ".ssh" / "authorized_keys").read_text().splitlines()[1]
    script = host / "usr" / "libexec" / "hnx-research-intake"
    assert line == (
        f'restrict,from="{READER}",command="/usr/bin/python3 -I {script} print-index'
        f' --index {index}/requests.jsonl" {PUBKEY}'
    )
    r = run(host, "main")
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout + r.stderr


def test_the_service_joins_the_modules_slice_when_the_site_gives_one(host):
    service = host / "units" / f"hnx-{MID}.service"
    v = {**role_vars(host), "hnx_module_slice": "hnx-x-server.slice"}
    r = run_role(host, ROLE, "main", v, env={env_for(k): x for k, x in SECRETS.items()})
    assert r.returncode == 0 and "\nSlice=hnx-x-server.slice\n" in service.read_text(), r.stdout
    assert run(host, "main").returncode == 0 and "Slice=" not in service.read_text()


def test_a_check_run_of_a_new_guest_passes_and_writes_nothing(host):
    r = run(host, "main", check=True, start=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert written(host) == [] and not (host / "disk" / "incoming").exists()


def test_a_check_run_before_the_first_install_passes_where_the_folder_is_there_already(host):
    """The site made the folder on the samples' disk; the service's accounts do not exist yet."""
    (host / "disk" / "incoming").mkdir()
    new = {"user": "hnx-nobody-yet", "group": "hnx-nobody-yet", "manage_accounts": True}
    r = run(host, "main", check=True, start=True, **new)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "makes the accounts first" in r.stdout and written(host) == []


#: what the systemd module asks, and a log of what it was told to do
SYSTEMCTL = """
import pathlib, sys
box = pathlib.Path(__file__).parent.parent
args = [a for a in sys.argv[1:] if not a.startswith("--")]
if args[0] == "show":
    print("LoadState=loaded\\nActiveState=active\\nUnitFileState=enabled")
elif args[0] == "is-enabled":
    print("enabled")
else:
    with open(box / "calls.log", "a") as f:
        f.write(" ".join(args) + "\\n")
"""


def on_systemd(host: Path) -> dict[str, str]:
    (host / "sbin").mkdir(exist_ok=True)
    fake(host / "sbin" / "systemctl", SYSTEMCTL)
    return {"PATH": f"{host / 'sbin'}:{os.environ['PATH']}"}


def converge(host: Path, **secrets) -> list[str]:
    """One run with a systemd that notes its orders; the orders of this run."""
    before = len(calls(host))
    env = {env_for(k): x for k, x in {**SECRETS, **secrets}.items()} | on_systemd(host)
    r = run_role(host, ROLE, "main", role_vars(host, start=True), env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    return calls(host)[before:]


def test_a_new_certificate_or_key_restarts_the_service_and_nothing_else_does(host):
    unit = f"hnx-{MID}"
    assert converge(host)[-1] == f"restart {unit}.service"
    assert converge(host) == []
    for name in ("tls-cert", "tls-key"):
        kind = "CERTIFICATE" if name == "tls-cert" else "PRIVATE KEY"
        renewed = PEM.format(kind).replace("invented", "renewed")
        assert converge(host, **{ref(name): renewed}) == [f"restart {unit}.service"]
        converge(host)  # back to the first one


def test_the_removal_keeps_the_files_and_the_index(host):
    assert run(host, "main").returncode == 0
    kept = [host / "disk" / "incoming" / ("0" * 64) / "sample",
            host / "var" / "modules" / MID / "index" / "requests.jsonl"]  # fmt: skip
    for path in kept:
        path.parent.mkdir(exist_ok=True)
        path.write_text("invented\n")
    (host / "hosts").write_text(
        f"[mod_{ROLE_DIR.name}_server]\nlocalhost ansible_connection=local\n"
    )
    values = {"ansible_become": False, "ansible_python_interpreter": sys.executable}
    (host / "all.json").write_text(json.dumps({**role_vars(host), **values}))
    r = subprocess.run(
        ["ansible-playbook", "-i", str(host / "hosts"), "-e", f"@{host / 'all.json'}",
         str(MODULE / "playbooks" / "remove.yml")],
        capture_output=True, text=True, check=False,
        env={**os.environ, **on_systemd(host), "ANSIBLE_CONFIG": str(ANSIBLE / "ansible.cfg"),
             "ANSIBLE_HOME": str(host / ".ansible"), "ANSIBLE_NOCOLOR": "1"},
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    assert [p.read_text() for p in kept] == ["invented\n"] * 2
    assert written(host) == [
        str(kept[1].relative_to(host))
    ]  # units, settings, script, reader: gone
    stopped = [c for c in calls(host) if re.match("(stop|disable) ", c)]
    assert f"stop hnx-{MID}.socket" in stopped and f"stop hnx-{MID}.service" in stopped


def test_a_site_that_names_no_reader_leaves_no_key(host):
    assert run(host, "main").returncode == 0
    keys = host / "var" / "modules" / MID / "reader" / ".ssh" / "authorized_keys"
    assert keys.exists()
    r = run(host, "main", reader_pubkey_ref="", reader_address="")
    assert r.returncode == 0 and not keys.exists(), r.stdout + r.stderr


@pytest.mark.parametrize("hook", ["readiness", "main"])
@pytest.mark.parametrize(
    ("text", "rc"),
    [
        ("/ rw,relatime", 0),  # nothing is mounted there: it is the system disk
        ("/ rw,noexec", 0),
        ("/srv/samples rw,nosuid,nodev,relatime", 0),
        ("/srv/samples rw,noexecutive", 0),
        ("", 1),
    ],
)
def test_without_a_noexec_disk_of_its_own_it_says_so_and_writes_nothing(host, hook, text, rc):
    mounted(host, text, rc)
    r = run(host, hook)
    assert r.returncode != 0 and written(host) == [] and not (host / "disk" / "incoming").exists()
    assert "must not lie on the system disk" in " ".join(r.stdout.split())


def test_readiness_passes_on_a_ready_guest(host):
    r = run(host, "readiness")
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "bad",
    [
        {ref("new"): "short"},
        {ref("new"): "with a space in it, and long enough for a key"},
        {ref("new"): OLD},  # one value for two keys
        {ref("tls-key"): PEM.format("ENCRYPTED PRIVATE KEY")},
        {ref("ca"): PEM.format("PRIVATE KEY")},
        {ref("reader"): 'command="sh" ' + PUBKEY},
    ],
)
def test_a_secret_in_the_wrong_form_stops_it_unnamed(host, bad):
    r = run(host, "main", secrets={**SECRETS, **bad})
    assert r.returncode != 0 and written(host) == []
    out = r.stdout + r.stderr
    assert "not usable" in out and not [x for x in bad.values() if x in out]


def bearer(**over):
    return [{**SENDERS[0], "bearers": [{**SENDERS[0]["bearers"][0], **over}]}]


@pytest.mark.parametrize(
    "over",
    [
        {"listen_address": "0.0.0.0"},
        {"senders": []},
        {"senders": [{**SENDERS[0], "address": DESK + "/24"}]},
        {"senders": [{**SENDERS[0], "bearers": []}]},
        {"senders": [SENDERS[0], SENDERS[0]]},
        {"senders": bearer(valid_until="2026-06-01")},
        {"senders": bearer(ref="the-value-itself")},
        {"incoming_dir": "/srv/../etc"},
        {"max_file_bytes": 0},
        {"reader_address": ""},
        {"reader_address": READER + '",command="sh'},
        {"user": "root"},
    ],
)
def test_a_bad_input_is_refused(host, over):
    assert run(host, "validate").returncode == 0
    assert run(host, "validate", **over).returncode != 0


def test_a_key_that_ends_before_it_begins_keeps_the_old_file(host):
    assert run(host, "main").returncode == 0
    senders = host / "etc" / "hnx" / MID / "credentials" / "senders.json"
    before = senders.read_bytes()
    r = run(host, "main", senders=bearer(valid_until="2025-01-01T00:00:00Z"))
    assert r.returncode != 0 and senders.read_bytes() == before


@pytest.mark.parametrize(
    ("said", "ok"),
    [
        ({}, True),
        ({"problems": ["no key of desk is valid now"]}, False),
        ({"certificate_days": 3}, False),
        ({"time": timedelta(hours=1)}, False),
        ({"time": timedelta(hours=-1)}, False),
        (None, False),  # it does not answer
    ],
)
def test_health_judges_what_the_service_says(host, said, ok):
    now = datetime.now(UTC)  # hermetic: allow the hook compares two real clocks
    libexec = host / "usr" / "libexec"
    libexec.mkdir(parents=True)
    script = libexec / "hnx-research-intake"
    if said is None:
        script.write_text("import sys\nsys.exit(2)\n")
    else:
        when = now + said.get("time", timedelta())
        doc = {"problems": [], "certificate_days": 200, "keys_end": {"desk": None}, "retention": None,
               **said, "time": when.strftime("%Y-%m-%dT%H:%M:%SZ")}  # fmt: skip
        script.write_text(f"print({json.dumps(doc)!r})\n")
    r = run(host, "health")
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
    if said == {}:  # all is well, but the disk came back without noexec
        mounted(host, "/srv/samples rw,nosuid,nodev,relatime")
        r = run(host, "health")
        assert r.returncode != 0 and "/srv/samples rw,nosuid,nodev,relatime" in r.stdout
