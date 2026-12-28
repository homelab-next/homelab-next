# SPDX-License-Identifier: Apache-2.0
"""The hub's pull with a short-lived SSH certificate (ADR-0049 decision 7): the real pull helper, ssh
client, sshd (one ``sshd -i`` per connection, over a pipe: no port, no daemon), the principals file the
ssh_hardening role writes and the real forced reader; the secret store is a stand-in on the loopback
address that signs with ssh-keygen."""

from __future__ import annotations

import getpass
import importlib.util
import ipaddress
import json
import os
import shlex
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jinja2
import pytest
import yaml
from rolerun import fake, run_role

from homelabnext.status.collectors import COLLECTORS, CollectContext, CollectError
from homelabnext.status.model import SourceSpec

ROOT = Path(__file__).resolve().parents[2]
ROLES = ROOT / "ansible/roles"
spec = importlib.util.spec_from_file_location(
    "hnx_hub_pull_certs", ROLES / "status_hub/files/hnx-hub-pull.py"
)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

READER = ROLES / "criteria_runner/files/hnx-status-reader.py"
PRINCIPAL = "hnx-pull-criteria"
VERDICT = {"schema": "x", "results": {"N-01": {"status": "pass"}}}
ROLE_ID = "hub-role"
LOOPBACK = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))  # the stand-in store's only address
CLOSED = f"https://{LOOPBACK}:1"
EXAMPLE_STORE = "https://store.example.com"
SOURCE = f"{LOOPBACK}/32"
PREVIOUS = '{"previous": true}'


def tool(name: str) -> str:
    found = shutil.which(name, path=os.environ["PATH"] + ":/usr/sbin")
    assert found, name
    return found


def keygen(path: Path, *extra: str) -> Path:
    subprocess.run(
        [tool("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f", str(path), *extra], check=True
    )
    return path


class Store:
    """The two writes of the store's API the helper makes, over TLS on the loopback address."""

    def __init__(self, base: Path):
        self.base = base
        self.ca = keygen(base / "user_ca")
        cert, key = base / "tls.pem", base / "tls.key"
        subprocess.run(
            [
                tool("openssl"), "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=store",
                "-addext", f"subjectAltName=IP:{LOOPBACK}", "-keyout", str(key), "-out", str(cert),
            ],
            check=True, capture_output=True,
        )  # fmt: skip
        self.cafile = cert
        self.status = {"login": 200, "sign": 200}
        self.principal: str | None = None  # None: the one asked for
        self.validity = "-1m:+5m"
        self.drip = 0
        self.requests: list[tuple[str, dict, str | None]] = []
        store = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                store.requests.append((self.path, body, self.headers.get("X-Vault-Token")))
                kind = "login" if self.path.endswith("/login") else "sign"
                if store.drip:
                    self.send_response(200)
                    self.send_header("Content-Length", str(store.drip))
                    self.end_headers()
                    try:
                        for _ in range(store.drip):
                            self.wfile.write(b" ")
                            self.wfile.flush()
                            threading.Event().wait(0.2)
                    except OSError:
                        pass  # the caller gave up
                    return
                status = store.status[kind]
                if status != 200:
                    answer = {"errors": ["no"]}
                elif kind == "login":
                    answer = {"auth": {"client_token": "t-1"}}
                else:
                    answer = {"data": {"signed_key": store.sign(body)}}
                data = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer((LOOPBACK, 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.address = f"https://{LOOPBACK}:{self.server.server_address[1]}"

    def sign(self, body: dict) -> str:
        with tempfile.TemporaryDirectory(dir=self.base) as d:
            pub = Path(d) / "k.pub"
            pub.write_text(body["public_key"] + "\n")
            subprocess.run(
                [
                    tool("ssh-keygen"), "-q", "-s", str(self.ca), "-I", "hub-pull", "-n",
                    self.principal or body["valid_principals"], "-V", self.validity,
                    "-O", "clear", str(pub),
                ],
                check=True,
            )  # fmt: skip
            return (Path(d) / "k-cert.pub").read_text()


class Site:
    """A hub and one producer in ``base``: the producer's sshd trusts the store's authority, and its
    principals file is the one role ssh_hardening writes."""

    def __init__(self, base: Path, store: Store, principals: list[str] | None = None):
        self.base, self.store = base, store
        self.user = getpass.getuser()
        self.results = base / "results"
        self.results.mkdir()
        (self.results / "source-census.daily.json").write_text(json.dumps(VERDICT))
        self.command = f"/usr/bin/python3 -I {READER} --dir {self.results}"
        self.principals_dir = base / "principals"
        self.write_principals(principals or [PRINCIPAL])
        host_key = keygen(base / "host_key")
        self.sshd_log = base / "sshd.log"
        config = base / "sshd_config"
        config.write_text(
            f"HostKey {host_key}\n"
            f"TrustedUserCAKeys {store.ca}.pub\n"
            f"AuthorizedPrincipalsFile {self.principals_dir}/%u\n"
            "AuthorizedKeysFile none\nStrictModes no\nUsePAM no\nPasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\nLogLevel VERBOSE\n"
        )
        self.sshd_config = config
        proxy = f"{tool('sshd')} -i -f {config} -E {self.sshd_log}"
        self.ssh = base / "ssh"
        self.ssh.write_text(
            f'#!/bin/sh\nexec {tool("ssh")} -o {shlex.quote("ProxyCommand=" + proxy)} "$@"\n'
        )
        self.ssh.chmod(0o755)
        kind, blob = (base / "host_key.pub").read_text().split()[:2]
        (base / "known_hosts").write_text(f"producer {kind} {blob}\n")
        (base / "secret_id").write_text("s-1\n")
        self.root = base / "files"
        self.root.mkdir()
        self.cfg = {
            "known_hosts": str(base / "known_hosts"),
            "root": str(self.root),
            "group": None,
            "ssh": str(self.ssh),
            "ssh_keygen": tool("ssh-keygen"),
            "certificates": {
                "address": store.address,
                "ca_file": str(store.cafile),
                "approle_mount": "approle",
                "role_id": ROLE_ID,
                "secret_id_file": str(base / "secret_id"),
                "ssh_mount": "ssh",
                "sign_role": "hnx-hub-pull",
            },
            "entries": [self.entry("criteria")],
        }

    def entry(self, name: str) -> dict:
        return {
            "name": name,
            "address": "producer",
            "user": self.user,
            "principal": PRINCIPAL,
            "dest": f"{name}/verdicts.json",
        }

    def write_principals(self, principals: list[str]) -> None:
        r = run_role(
            self.base,
            "ssh_hardening",
            "config",
            {
                "ssh_hardening_keep_user": "kept-account",
                "ssh_hardening_trusted_user_ca_keys": [
                    Path(f"{self.store.ca}.pub").read_text().strip()
                ],
                "ssh_hardening_keep_user_cert_only": True,
                "ssh_hardening_authorized_principals": {
                    "kept-account": ["hnx-deploy"],
                    self.user: principals,
                },
                "ssh_hardening_forced_commands": {self.user: self.command},
                "ssh_hardening_manage_membership": False,
                "ssh_hardening_reload": False,
                "ssh_hardening_sshd_cli": fake(self.base / "fake-sshd", SSHD_T.format(self.base)),
                "ssh_hardening_id_cli": fake(self.base / "id", "print('kept-account hnx-ssh')\n"),
                "ssh_hardening_getent_cli": fake(
                    self.base / "getent", "print('kept-account:x:900:900::/nonexistent:/bin/sh')\n"
                ),
                "ssh_hardening_dropin": str(self.base / "dropin.conf"),
                "ssh_hardening_main_config": str(self.base / "main_config"),
                "ssh_hardening_state_dir": str(self.base / "ssh-state"),
                "ssh_hardening_trusted_user_ca_file": str(self.base / "role_ca.pub"),
                "ssh_hardening_principals_dir": str(self.principals_dir),
            },
        )
        assert r.returncode == 0, r.stdout + r.stderr

    def run(self, now=time.time) -> tuple[int, dict]:
        path = self.base / "pulls.json"
        path.write_text(json.dumps(self.cfg))
        code = helper.main(["hnx-hub-pull", "--config", str(path)], now=now)
        report = self.root / ".pulls.json"
        return code, json.loads(report.read_text())["entries"] if report.exists() else {}

    def previous(self, name: str = "criteria") -> Path:
        out = self.root / name / "verdicts.json"
        out.parent.mkdir(exist_ok=True)
        out.write_text(PREVIOUS)
        return out


SSHD_T = """
import sys
if "-T" in sys.argv:
    print("permitrootlogin no\\npasswordauthentication no\\nkbdinteractiveauthentication no\\n"
          "pubkeyauthentication yes\\nauthenticationmethods publickey\\nallowgroups hnx-ssh\\n"
          "trustedusercakeys {0}/role_ca.pub\\n"
          "authorizedprincipalsfile {0}/principals/%u")
"""

needs_sshd = [pytest.mark.requires_tool(t) for t in ("sshd", "ssh-keygen", "openssl")]


def real(test):
    for mark in [*needs_sshd, pytest.mark.requires_tool("ansible-playbook")]:
        test = mark(test)
    return test


@pytest.fixture
def store(tmp_path):
    made = Store(tmp_path)
    yield made
    made.server.shutdown()
    made.server.server_close()


@pytest.fixture
def site(tmp_path, store):
    base = tmp_path / "site"
    base.mkdir()
    return Site(base, store)


@real
def test_a_pull_signs_in_with_a_certificate_and_no_standing_key(site, store):
    code, report = site.run()
    assert code == 0, report
    filed = json.loads((site.root / "criteria/verdicts.json").read_text())
    assert filed == {"files": {"source-census.daily.json": VERDICT}}
    assert report["criteria"]["certificate"] == PRINCIPAL and "key_file" not in site.cfg
    assert (site.principals_dir / site.user).read_text() == (
        f'restrict,command="{site.command}" {PRINCIPAL}\n'
    )
    # what left the hub: the sign-in, the public half and the one principal asked for
    (login, sign) = store.requests
    assert login[0] == "/v1/auth/approle/login" and sign[0] == "/v1/ssh/sign/hnx-hub-pull"
    assert sign[1]["valid_principals"] == PRINCIPAL and sign[2] == "t-1"
    assert sign[1]["public_key"].startswith("ssh-ed25519 ")
    assert "PRIVATE" not in json.dumps([r[1] for r in store.requests])


@real
def test_the_producer_role_accepts_what_ssh_hardening_wrote_under_a_real_sshd(site, tmp_path):
    """The line criteria_runner looks for is the line ssh_hardening writes, and ``sshd -T`` says it
    as the role reads it. With a key to remove, sshd's own log of the hub's pull is the proof."""
    keys = tmp_path / "home/.ssh/authorized_keys"
    keys.parent.mkdir(parents=True)
    keys.write_text("# managed\nrestrict ssh-ed25519 AAAAStandingKey\n")
    assert site.run()[0] == 0
    wrapper = tmp_path / "sshd-t"
    wrapper.write_text(f'#!/bin/sh\nexec {tool("sshd")} -f {site.sshd_config} "$@"\n')
    wrapper.chmod(0o755)
    r = run_role(
        tmp_path,
        "criteria_runner",
        "reader_certificates",
        {
            "criteria_runner_reader_user": site.user,
            "criteria_runner_reader_command": site.command,
            "criteria_runner_reader_principal": PRINCIPAL,
            "criteria_runner_reader_principals_dir": str(site.principals_dir),
            "criteria_runner_sshd_cli": str(wrapper),
            "criteria_runner_reader_home": str(tmp_path / "home"),
            "criteria_runner_journalctl_cli": journal(tmp_path / "journalctl", site.sshd_log),
        },
    )
    assert r.returncode == 0, r.stdout + r.stderr


@real
def test_the_certificate_runs_no_other_command_and_opens_nothing(site, tmp_path):
    folder = tmp_path / "key"
    folder.mkdir()
    key, _ = helper.certificate(site.cfg, PRINCIPAL, str(folder), time.time)
    argv = helper.ssh_argv(site.cfg, site.cfg["entries"][0], key)
    marker = tmp_path / "ran"

    def ssh(before: list[str], after: list[str]):
        cut = argv.index("--")
        return subprocess.run(
            [*argv[:cut], *before, *argv[cut:], *after],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False,
        )  # fmt: skip

    got = ssh([], [f"touch {marker}"])
    assert not marker.exists()
    assert json.loads(got.stdout)["files"], got.stderr
    assert b"PTY allocation request failed" in ssh(["-tt"], []).stderr
    forwarded = ssh(["-W", f"{LOOPBACK}:9"], [])
    assert forwarded.returncode != 0 and b"prohibited" in forwarded.stderr


@real
def test_a_record_of_another_host_is_filed_nowhere(site):
    """The stream names a path of another host: only the configured modules' names are filed."""
    site.command = f"/bin/cat {site.base}/stream.json"
    (site.base / "stream.json").write_text(
        json.dumps({"files": {"../other-host/source-census.daily.json": VERDICT}})
    )
    site.write_principals([PRINCIPAL])
    entry = site.cfg["entries"][0]
    del entry["dest"]
    entry["bundle"] = {"dir": "host-a", "modules": ["source-census"]}
    assert site.run()[0] == 0
    assert [p.name for p in site.root.rglob("*") if p.is_file()] == [".pulls.json"]


@real
def test_expired_by_the_producers_clock_is_refused_and_said(site, store):
    store.validity = "-20m:-10m"
    previous = site.previous()
    # the hub's clock is behind: by it the certificate still holds, by the producer's it does not
    behind = time.time() - 900  # hermetic: allow sshd judges the certificate by the real clock
    code, report = site.run(now=lambda: behind)
    assert code == 1 and previous.read_text() == PREVIOUS
    assert "producer refused the certificate" in report["criteria"]["error"]
    assert "expired by that host's clock" in report["criteria"]["error"]
    assert "expired" in site.sshd_log.read_text().lower()


@real
def test_a_principal_the_account_does_not_list_is_refused_and_said(site):
    site.write_principals(["hnx-pull-other"])
    code, report = site.run()
    assert code == 1 and "lists another principal" in report["criteria"]["error"]
    assert not (site.root / "criteria/verdicts.json").exists()


@pytest.mark.requires_tool("ssh-keygen")
@pytest.mark.requires_tool("openssl")
@pytest.mark.parametrize(
    ("change", "says"),
    [
        ({"status": {"login": 503, "sign": 200}}, "sealed or down"),
        ({"status": {"login": 400, "sign": 200}}, "refused the hub's sign-in (HTTP 400)"),
        ({"status": {"login": 200, "sign": 403}}, "no right to sign with the role hnx-hub-pull"),
        ({"status": {"login": 200, "sign": 400}}, "refused the signing request (HTTP 400)"),
        ({"principal": "hnx-admin"}, "certificate for another principal than hnx-pull-criteria"),
        ({"principal": f"{PRINCIPAL},hnx-admin"}, "certificate for another principal"),
        ({"validity": "-20m:-10m"}, "expired at"),
        ({"address": CLOSED}, "down or cannot be reached"),
    ],
)
def test_each_failure_is_a_sentence_and_nothing_falls_back(tmp_path, store, change, says):
    """No sshd: none of these may dial the producer at all."""
    dialled = tmp_path / "dialled"
    ssh = fake(tmp_path / "ssh", f"open({str(dialled)!r}, 'w').write('x')\n")
    for name in ("status", "principal", "validity"):
        if name in change:
            setattr(store, name, change[name])
    (tmp_path / "secret_id").write_text("s-1\n")
    previous = tmp_path / "files/criteria.json"
    previous.parent.mkdir()
    previous.write_text(PREVIOUS)
    cfg = {
        "key_file": str(tmp_path / "standing"),
        "known_hosts": str(tmp_path / "known_hosts"),
        "root": str(tmp_path / "files"),
        "group": None,
        "ssh": ssh,
        "ssh_keygen": tool("ssh-keygen"),
        "certificates": {
            "address": change.get("address", store.address),
            "ca_file": str(store.cafile),
            "approle_mount": "approle",
            "role_id": ROLE_ID,
            "secret_id_file": str(tmp_path / "secret_id"),
            "ssh_mount": "ssh",
            "sign_role": "hnx-hub-pull",
        },
        "entries": [
            {"name": "criteria", "address": "producer", "user": "reader",
             "principal": PRINCIPAL, "dest": "criteria.json"}
        ],
    }  # fmt: skip
    path = tmp_path / "pulls.json"
    path.write_text(json.dumps(cfg))
    assert helper.main(["hnx-hub-pull", "--config", str(path)]) == 1
    entry = json.loads((tmp_path / "files/.pulls.json").read_text())["entries"]["criteria"]
    assert says in entry["error"] and entry["certificate"] == PRINCIPAL and not entry["ok"]
    assert previous.read_text() == PREVIOUS and not dialled.exists()


@pytest.mark.requires_tool("ssh-keygen")
@pytest.mark.requires_tool("openssl")
def test_a_store_that_is_down_is_asked_once_a_run(tmp_path, store):
    store.status["login"] = 503
    (tmp_path / "secret_id").write_text("s-1\n")
    one = {"address": "producer", "user": "reader", "principal": PRINCIPAL}
    cfg = {
        "known_hosts": str(tmp_path / "known_hosts"), "root": str(tmp_path), "group": None,
        "ssh_keygen": tool("ssh-keygen"),
        "certificates": {
            "address": store.address, "ca_file": str(store.cafile), "approle_mount": "approle",
            "role_id": ROLE_ID, "secret_id_file": str(tmp_path / "secret_id"),
            "ssh_mount": "ssh", "sign_role": "hnx-hub-pull",
        },
        "entries": [{"name": n, "dest": f"{n}.json", **one} for n in ("a", "b", "c")],
    }  # fmt: skip
    path = tmp_path / "pulls.json"
    path.write_text(json.dumps(cfg))
    assert helper.main(["hnx-hub-pull", "--config", str(path)]) == 1
    entries = json.loads((tmp_path / ".pulls.json").read_text())["entries"]
    assert len({e["error"] for e in entries.values()}) == 1 and len(store.requests) == 1


GOOD_STORE = {
    "address": EXAMPLE_STORE, "ca_file": None, "approle_mount": "approle",
    "role_id": "r", "secret_id_file": "/s", "ssh_mount": "ssh", "sign_role": "pull",
}  # fmt: skip


@pytest.mark.parametrize(
    ("principal", "store_block", "ok"),
    [
        (PRINCIPAL, GOOD_STORE, True),
        ("root", GOOD_STORE, False),
        ("a b", GOOD_STORE, False),
        (PRINCIPAL, None, False),
        (PRINCIPAL, {**GOOD_STORE, "address": EXAMPLE_STORE.replace("https", "http")}, False),
    ],
)
def test_a_bad_certificate_configuration_is_refused(tmp_path, principal, store_block, ok):
    """``ok``: no key_file, as no entry uses the standing key."""
    entry = {"name": "a", "address": "producer", "user": "reader", "dest": "a.json",
             "principal": principal}  # fmt: skip
    cfg = {"known_hosts": "/k", "root": str(tmp_path), "group": None, "entries": [entry],
           "certificates": store_block}  # fmt: skip
    path = tmp_path / "pulls.json"
    path.write_text(json.dumps(cfg))
    if ok:
        assert helper.load_config(str(path))["entries"]
    else:
        assert helper.main(["hnx-hub-pull", "--config", str(path)]) == 2


# ---- what the hub's page says


def _source(file: str, mapping: str) -> SourceSpec:
    return SourceSpec(id="s", kind="poll-file", service="hub", capability="status-hub",
                      interval_s=300, what="w", file=file, mapping={"builtin": mapping})  # fmt: skip


def _failed(root: Path, **entry) -> None:
    (root / ".pulls.json").write_text(
        json.dumps({"run": "a", "entries": {"p": {"ok": False, "ok_once": True,
                    "error": "the secret store is sealed or down", **entry}}})
    )  # fmt: skip


@pytest.mark.parametrize(
    ("file", "pull"),
    [
        ("invariants/results.json", {"dest": "invariants/results.json"}),
        (
            "invariants/sensor-a.hourly.json",
            {"bundle": {"dir": "invariants", "modules": ["sensor-a"]}},
        ),
    ],
)
def test_the_file_of_a_failed_certificate_pull_is_not_read_as_current(tmp_path, file, pull):
    (tmp_path / "invariants").mkdir()
    (tmp_path / file).write_text(json.dumps(VERDICT))
    _failed(tmp_path, certificate=PRINCIPAL, **pull)
    with pytest.raises(CollectError, match="could not measure: the secret store is sealed"):
        COLLECTORS["poll-file"].collect(
            _source(file, "invariants-results"), CollectContext(root=tmp_path)
        )


def test_a_last_run_record_of_a_failed_certificate_pull_is_listed_unread(tmp_path, monkeypatch):
    from homelabnext.status import collectors

    (tmp_path / "last-run/host-a").mkdir(parents=True)
    (tmp_path / "last-run/host-a/job.json").write_text('{"old": true}')
    _failed(tmp_path, certificate=PRINCIPAL, dest="last-run/host-a/job.json")
    seen = {}
    monkeypatch.setattr(collectors, "_map", lambda spec, payload, ctx: seen.update(payload) or [])
    COLLECTORS["poll-file"].collect(
        _source("last-run", "job-last-run"), CollectContext(root=tmp_path)
    )
    assert seen["records"] == [] and seen["unreadable"] == [
        ("host-a/job.json", "could not measure: the secret store is sealed or down")
    ]


# ---- the roles


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    ("changes", "refused"),
    [
        ({}, False),
        ({"ssh_hardening_forced_commands": {"ansible": "/bin/true"}}, True),
        ({"ssh_hardening_forced_commands": {"reader": 'x" ,pty'}}, True),
        ({"ssh_hardening_forced_commands": {"nobody-listed": "/bin/true"}}, True),
        # the pull's principal on an account with no command would be a shell there
        ({"ssh_hardening_authorized_principals": {"reader": ["p"], "admin": ["p"]}}, True),
    ],
)
def test_ssh_hardening_refuses_a_forced_command_that_leaves_a_door(tmp_path, changes, refused):
    values = {
        "ssh_hardening_keep_user": "ansible",
        "ssh_hardening_authorized_principals": {"reader": ["p"], "ansible": ["hnx-deploy"]},
        "ssh_hardening_forced_commands": {"reader": "/usr/bin/reader --dir /var/lib/x"},
        **changes,
    }
    r = run_role(tmp_path, "ssh_hardening", "validate", values)
    assert (r.returncode != 0) is refused, r.stdout + r.stderr


SSHD_READER = "print('trustedusercakeys /etc/ssh/ca.pub\\nauthorizedprincipalsfile {}/%u')\n"
COMMAND = "/usr/local/libexec/hnx-status/hnx-status-reader --dir /var/lib/hnx-criteria/results"
BOUND = f'restrict,command="{COMMAND}" {PRINCIPAL}\n'


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    ("principal", "line", "sshd", "refused"),
    [
        (PRINCIPAL, BOUND, SSHD_READER, False),
        ("", BOUND, SSHD_READER, False),
        ("", None, SSHD_READER, False),
        # no principals file yet: removing the key would leave the hub no way in
        (PRINCIPAL, None, SSHD_READER, True),
        (PRINCIPAL, BOUND.replace(PRINCIPAL, "other"), SSHD_READER, True),
        # a bare principal is a shell for its certificate, switched or not
        ("", PRINCIPAL + "\n", SSHD_READER, True),
        (PRINCIPAL, BOUND + "hnx-admin\n", SSHD_READER, True),
        (PRINCIPAL, BOUND, "print('trustedusercakeys none')\n", True),
    ],
)
def test_the_reader_keeps_its_keys_until_a_certificate_can_get_in(
    tmp_path, principal, line, sshd, refused
):
    principals = tmp_path / "principals"
    principals.mkdir()
    if line is not None:
        (principals / "hnx-status-reader").write_text(line)
    r = run_role(
        tmp_path,
        "criteria_runner",
        "reader_certificates",
        {
            "criteria_runner_reader_principal": principal,
            "criteria_runner_reader_principals_dir": str(principals),
            "criteria_runner_sshd_cli": fake(tmp_path / "sshd", sshd.format(principals)),
            "criteria_runner_reader_home": str(tmp_path / "home"),
        },
    )
    assert (r.returncode != 0) is refused, r.stdout + r.stderr


@pytest.mark.parametrize("principal", ["", PRINCIPAL])
def test_the_standing_key_line_is_written_only_while_the_reader_is_not_switched(principal):
    tasks = yaml.safe_load((ROLES / "criteria_runner/tasks/reader.yml").read_text())
    content = next(
        t["ansible.builtin.copy"]["content"]
        for t in tasks
        if t.get("name", "").startswith("The reader keys")
    )
    env = jinja2.Environment(
        autoescape=jinja2.select_autoescape(default_for_string=False), trim_blocks=True
    )
    text = env.from_string(content).render(
        criteria_runner_marker="m",
        criteria_runner_reader_options="restrict",
        criteria_runner_readers=["ssh-ed25519 AAAAStandingKey"],
        criteria_runner_reader_principal=principal,
    )
    assert ("AAAAStandingKey" in text) is (principal == "")


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("certificates", [False, True])
def test_the_hub_role_drops_the_standing_key_once_every_pull_uses_a_certificate(
    tmp_path, certificates
):
    """A dry run with its diff: what the role would write and remove."""
    (tmp_path / "etc/pull").mkdir(parents=True)
    (tmp_path / "etc/pull/id_pull").write_text("old\n")
    r = hub_dry_run(tmp_path, certificates)
    assert r.returncode == 0, r.stdout + r.stderr

    def said(task: str) -> str:
        return r.stdout.split(f"TASK [status_hub : {task}")[1].split("TASK [")[0]

    removed = said("Remove the standing pull key")
    assert ("changed: [localhost]" in removed) is certificates, r.stdout
    config = said("Write the helper's configuration")
    assert (PRINCIPAL in config) is certificates and "key_file" in config
    assert ("secret_id_file" in config) is certificates


def hub_dry_run(tmp_path: Path, certificates: bool, issued: bool = True):
    """status_hub's pulls tasks in check mode with their diff."""
    registry = tmp_path / "registry.yml"
    registry.write_text("hosts: {producer: {address: producer.example.com}}\nservices: {}\n")
    pull = {"name": "a", "host": "producer", "user": "reader",
            "host_key": "ssh-ed25519 " + "A" * 44, "dest": "a.json"}  # fmt: skip
    if certificates:
        pull["principal"] = PRINCIPAL
    env = {"HNX_SECRET_HUB_PULL_KEY": "k", "ANSIBLE_DIFF_ALWAYS": "True"}
    if issued:
        env["HNX_SECRET_HUB_PULL_SIGNIN"] = "s"
    return run_role(
        tmp_path,
        "status_hub",
        "pulls",
        {
            "status_hub_logical_id": "status-hub",
            "status_hub_pulls": [pull],
            "status_hub_config_dir": str(tmp_path / "etc"),
            "status_hub_state_dir": str(tmp_path / "state"),
            "status_hub_libexec_dir": str(tmp_path / "libexec"),
            "status_hub_systemd_dir": str(tmp_path),
            "status_hub_registry": str(registry),
            "hnx_registry_file": str(registry),
            "status_hub_pull_key_ref": "secret:hub/pull-key",
            "status_hub_pull_store_address": EXAMPLE_STORE,
            "status_hub_pull_role_id": "r",
            "status_hub_pull_secret_id_ref": "secret:hub/pull-signin",
            "status_hub_pull_sign_role": "hnx-hub-pull",
        },
        env=env,
        check=True,
    )  # fmt: skip


# ---- the store's side


def test_a_pull_role_signs_and_does_nothing_else(tmp_path):
    from homelabnext import sshca

    role = {"name": "hnx-hub-pull", "for": "pull", "principals": [PRINCIPAL, "hnx-pull-checks"],
            "ttl": "5m", "source_addresses": [SOURCE]}  # fmt: skip
    writes = {w["path"]: w["data"] for w in sshca.writes(sshca.parse(
        {"ssh_ca_version": 1, "roles": [role]}))}  # fmt: skip
    policy = writes["sys/policies/acl/hnx-ssh-hnx-hub-pull"]["policy"]
    assert policy == 'path "ssh/sign/hnx-hub-pull" {\n  capabilities = ["update"]\n}\n'
    signing = writes["ssh/roles/hnx-hub-pull"]
    assert signing["allowed_users"] == f"{PRINCIPAL},hnx-pull-checks"
    assert signing["allowed_extensions"] == "" and signing["default_extensions"] == {}
    approle = writes["auth/approle/role/hnx-ssh-hnx-hub-pull"]
    assert approle["token_policies"] == ["hnx-ssh-hnx-hub-pull"]
    assert approle["token_no_default_policy"] is True and approle["token_num_uses"] == 1


@pytest.mark.parametrize(
    ("changes", "words"),
    [
        ({"ttl": "16m"}, "longer than a pull certificate may live"),
        ({"extensions": ["permit-pty"]}, "carries no extension"),
        ({"source_addresses": []}, "binds source_addresses"),
        ({"principals": ["hnx-pull-shared"]}, "is the pull's alone"),
    ],
)
def test_a_pull_role_is_refused(changes, words):
    from homelabnext import sshca

    role = {"name": "p", "for": "pull", "principals": [PRINCIPAL], "ttl": "5m",
            "source_addresses": [SOURCE], **changes}  # fmt: skip
    deploy = {"name": "d", "for": "deploy", "principals": ["hnx-pull-shared"], "ttl": "1h"}
    with pytest.raises(sshca.SpecError, match=words):
        sshca.parse({"ssh_ca_version": 1, "roles": [role, deploy]})


def journal(path: Path, log: Path) -> str:
    """A journalctl that applies its ``--grep`` to sshd's real log file."""
    return fake(
        path,
        "import pathlib, re, sys\n"
        "pattern = next(a for a in sys.argv if a.startswith('--grep='))[7:]\n"
        f"log = pathlib.Path({str(log)!r})\n"
        "lines = log.read_text().splitlines() if log.exists() else []\n"
        "found = [line for line in lines if re.search(pattern, line)]\n"
        "print('\\n'.join(found[-1:]))\n"
        "sys.exit(0 if found else 1)\n",
    )


# ---- what a second reader found


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    ("log", "keys", "refused"),
    [
        ("", "restrict ssh-ed25519 AAAAStandingKey\n", True),
        # a key sign-in is not a certificate sign-in
        ("Accepted publickey for hnx-status-reader from hub.example.com port 1 ssh2: ED25519 SHA256:x\n",
         "restrict ssh-ed25519 AAAAStandingKey\n", True),
        ("Accepted publickey for hnx-status-reader from hub.example.com port 1 ssh2: ED25519-CERT S ID i\n",
         "restrict ssh-ed25519 AAAAStandingKey\n", False),
        # what a stranger typed as a user name is no sign-in, whatever it says
        ("Invalid user Accepted publickey for hnx-status-reader from x port 1 ssh2: X-CERT  from host.example.com port 2\n",
         "restrict ssh-ed25519 AAAAStandingKey\n", True),
        # nothing left to remove: a rotated journal does not stop a switched host
        ("", "# managed\n", False),
    ],
)  # fmt: skip
def test_the_keys_stay_until_the_hub_has_signed_in_with_a_certificate(tmp_path, log, keys, refused):
    principals = tmp_path / "principals"
    principals.mkdir()
    (principals / "hnx-status-reader").write_text(BOUND)
    (tmp_path / "home/.ssh").mkdir(parents=True)
    (tmp_path / "home/.ssh/authorized_keys").write_text(keys)
    (tmp_path / "log").write_text(log)
    r = run_role(
        tmp_path,
        "criteria_runner",
        "reader_certificates",
        {
            "criteria_runner_reader_principal": PRINCIPAL,
            "criteria_runner_reader_principals_dir": str(principals),
            "criteria_runner_reader_home": str(tmp_path / "home"),
            "criteria_runner_sshd_cli": fake(tmp_path / "sshd", SSHD_READER.format(principals)),
            "criteria_runner_journalctl_cli": journal(tmp_path / "journalctl", tmp_path / "log"),
        },
    )
    assert (r.returncode != 0) is refused, r.stdout + r.stderr
    assert ("has not switched yet" in r.stdout) is refused


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "listed",
    [
        # the reader with no forced command (missing, or its variable misspelt)
        {"reader": [PRINCIPAL], "ansible": ["hnx-deploy"]},
        # the kept account, on a host with no reader
        {"ansible": ["hnx-deploy", PRINCIPAL]},
    ],
    ids=["reader", "kept-account"],
)
def test_a_pull_principal_without_a_forced_command_is_refused(tmp_path, listed):
    r = run_role(
        tmp_path,
        "ssh_hardening",
        "validate",
        {"ssh_hardening_keep_user": "ansible", "ssh_hardening_authorized_principals": listed},
    )
    assert r.returncode != 0 and "hnx-pull-" in r.stdout, r.stdout + r.stderr


def test_a_pull_role_cannot_leave_the_prefix(tmp_path):
    from homelabnext import sshca

    role = {"name": "p", "for": "pull", "principals": ["criteria"], "ttl": "5m",
            "source_addresses": [SOURCE]}  # fmt: skip
    with pytest.raises(sshca.SpecError, match="start with hnx-pull-"):
        sshca.parse({"ssh_ca_version": 1, "roles": [role]})


def test_a_store_that_drips_ends_at_the_total_limit(tmp_path, store, monkeypatch):
    """Every byte arrives inside the socket timeout; the whole never may."""
    monkeypatch.setattr(helper, "STORE_DEADLINE", 1.0, raising=False)
    store.drip = 60  # bytes, five a second
    (tmp_path / "secret_id").write_text("s-1\n")
    cfg = {
        "known_hosts": str(tmp_path / "known_hosts"), "root": str(tmp_path), "group": None,
        "ssh_keygen": tool("ssh-keygen"),
        "certificates": {
            "address": store.address, "ca_file": str(store.cafile), "approle_mount": "approle",
            "role_id": ROLE_ID, "secret_id_file": str(tmp_path / "secret_id"),
            "ssh_mount": "ssh", "sign_role": "hnx-hub-pull",
        },
        "entries": [{"name": "a", "address": "producer", "user": "reader",
                     "principal": PRINCIPAL, "dest": "a.json"}],
    }  # fmt: skip
    path = tmp_path / "pulls.json"
    path.write_text(json.dumps(cfg))
    assert helper.main(["hnx-hub-pull", "--config", str(path)]) == 1
    entry = json.loads((tmp_path / ".pulls.json").read_text())["entries"]["a"]
    assert entry["ok"] is False and "did not answer in full within 1 s" in entry["error"]


def _failures(count: int, sentence: str = "x" * 300) -> dict:
    return {
        f"p{i}": {"ok": False, "ok_once": True, "certificate": PRINCIPAL, "error": sentence,
                  "dest": f"d/{i}.json"}
        for i in range(count)
    }  # fmt: skip


@pytest.mark.parametrize("count", [3, 250, 3000, 20000])
def test_however_many_pulls_fail_the_hub_reads_it_as_not_measured(tmp_path, count):
    (tmp_path / "d").mkdir()
    (tmp_path / "d/0.json").write_text(json.dumps(VERDICT))
    body = helper.report_body(_failures(count))
    assert len(body) <= helper.MAX_REPORT
    (tmp_path / ".pulls.json").write_bytes(body)
    with pytest.raises(CollectError, match="could not measure"):
        COLLECTORS["poll-file"].collect(
            _source("d/0.json", "invariants-results"), CollectContext(root=tmp_path)
        )


@pytest.mark.parametrize("report", ["not json", "[]", "{}", " " * (1 << 20) + "{}"])
def test_a_report_that_cannot_be_read_is_not_measured(tmp_path, report):
    (tmp_path / "results.json").write_text(json.dumps(VERDICT))
    (tmp_path / ".pulls.json").write_text(report)
    with pytest.raises(CollectError, match="could not measure: the pull report"):
        COLLECTORS["poll-file"].collect(
            _source("results.json", "invariants-results"), CollectContext(root=tmp_path)
        )


@pytest.mark.requires_tool("ansible-playbook")
def test_a_hub_run_that_stops_half_way_keeps_the_standing_key(tmp_path):
    """The secret_id's reference is not issued yet: the play fails, and nothing was removed."""
    (tmp_path / "etc/pull").mkdir(parents=True)
    (tmp_path / "etc/pull/id_pull").write_text("old\n")
    r = hub_dry_run(tmp_path, certificates=True, issued=False)
    assert r.returncode != 0, r.stdout
    assert "Remove the standing pull key" not in r.stdout


def test_the_standing_key_and_the_sign_in_are_removed_after_the_new_configuration():
    names = [t["name"] for t in yaml.safe_load((ROLES / "status_hub/tasks/pulls.yml").read_text())]
    assert [n.startswith("Remove the") for n in names[-2:]] == [True, True]
