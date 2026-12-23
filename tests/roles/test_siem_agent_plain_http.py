# SPDX-License-Identifier: Apache-2.0
"""The SIEM agent role: its package repository may be https or plain http (a guest behind an update
relay that opens no tunnel).  Over http the signing key passes the same fingerprint check and the apt
source is signed by it.

The repository task writes under /etc/apt, so it is stood in for by a ``copy`` of its own arguments;
the key tasks run as they are, against a proxy on loopback that serves a throwaway key."""

import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from rolerun import _invocation, run_cases
from test_product_roles import KEY_CASES, make_key

pytestmark = pytest.mark.requires_tool("ansible-playbook")
ROOT = Path(__file__).resolve().parents[2]
# the role the example baseline binds to the control: these tests name the slot, not the product
BASELINES = ROOT / "examples" / "minimal" / "guests" / "_baselines.yml"
ROLE = re.search(r"(?m)^  siem-agent:\n(?:    .*\n)*?    role: (\w+)", BASELINES.read_text())[1]
MAIN = ROOT / "ansible" / "roles" / ROLE / "tasks" / "main.yml"
SERVED, _, KEYRING, _ = KEY_CASES[ROLE]
REPO, PINS = f"{ROLE}_repository", f"{ROLE}_key_fingerprints"
REPOSITORY = "http://mirror.example.test"  # resolves nowhere: only the proxy can answer


def test_siem_agent_takes_an_https_or_http_repository_and_nothing_else(tmp_path):
    host = "mirror.example.test"
    cases = [(f"https://{host}", False), (REPOSITORY, False), (f"{REPOSITORY}:8080/apt", False)]
    cases += [(bad, True) for bad in (
        f"ftp://{host}", "file:///srv/mirror", host, f"//{host}",
        f"http://user@{host}", f"https://user:word@{host}",
        f"[trusted=yes] http://{host}", f"{REPOSITORY} trusted=yes", f"{REPOSITORY}\nTrusted: yes",
        REPOSITORY.replace("http", "HTTP"), f"{REPOSITORY}/", f"{REPOSITORY}?a=1",
    )]  # fmt: skip
    got = run_cases(tmp_path, ROLE, "validate", {f"{ROLE}_manager_id": "siem"},
                    [{REPO: address} for address, _ in cases])  # fmt: skip
    for (address, refused), (failed, msg) in zip(cases, got, strict=True):
        assert failed is refused, (address, msg)


def _repository_task():
    (task,) = [
        t for t in yaml.safe_load(MAIN.read_text()) if "ansible.builtin.deb822_repository" in t
    ]
    return task["ansible.builtin.deb822_repository"]


@pytest.mark.static
def test_siem_agent_writes_one_signed_source_after_the_key_check():
    tasks = yaml.safe_load(MAIN.read_text())
    names = [t["name"] for t in tasks]
    # what plain http rests on: the key check always runs and stops the play, and apt installs
    # only what that key signed, so neither task may take anything more
    (include,) = [t for t in tasks if t.get("ansible.builtin.include_tasks") == "signing_key.yml"]
    assert set(include) == {"name", "ansible.builtin.include_tasks"}
    (install,) = [
        t for t in tasks if "name" in t.get("ansible.builtin.apt", {}) and "environment" in t
    ]
    assert set(install["ansible.builtin.apt"]) == {
        "name",
        "allow_change_held_packages",
        "update_cache",
    }
    assert names.index(
        "Fetch the vendor signing key and check it against the pinned fingerprints"
    ) < (names.index("Add the vendor apt repository, signed by the checked vendor key"))
    source = _repository_task()
    # one file whatever the scheme (its name is fixed), and no way to an unchecked source
    assert source["name"] == ROLE.split("_")[0]
    assert source["signed_by"] == f"{{{{ {ROLE}_keyring }}}}"
    assert set(source) == {"name", "types", "uris", "suites", "components", "signed_by"}


def _source_step(dest):
    """main.yml's repository task with only the module that writes /etc/apt replaced."""
    return {"ansible.builtin.copy": {"dest": str(dest), "mode": "0644",
                                     "content": "{{ wanted | to_json }}"},
            "vars": {"wanted": _repository_task()}}  # fmt: skip


def test_siem_agent_source_follows_the_address_from_https_to_http_and_back(tmp_path):
    """One source under one name: the address follows the setting from https to http and back.

    The second run without a change is shown for the stand-in that writes the role's address
    template, not for ``deb822_repository`` itself (it writes under /etc/apt, so it needs root)."""
    source = tmp_path / "source.json"
    defaults = yaml.safe_load((MAIN.parents[1] / "defaults" / "main.yml").read_text())
    major = defaults[f"{ROLE}_version"].split(".")[0]
    for scheme, changed in (("https", 1), ("http", 1), ("http", 0), ("https", 1)):
        address = f"{scheme}://mirror.example.test"
        extra = {REPO: address, f"{ROLE}_version": defaults[f"{ROLE}_version"],
                 f"{ROLE}_keyring": str(tmp_path / "ring.asc"),
                 "ansible_python_interpreter": sys.executable}  # fmt: skip
        cmd, env = _invocation(tmp_path, ROLE, "validate", extra)
        play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
                 "tasks": [_source_step(source)]}]  # fmt: skip
        (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
        r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=tmp_path)
        assert re.search(rf"localhost\s*:\s*ok=\d+\s+changed={changed}\s", r.stdout), r.stdout
        written = json.loads(source.read_text())
        assert written["uris"] == f"{address}/{major}.x/apt/"
        assert written["signed_by"] == str(tmp_path / "ring.asc") and "trusted" not in written


def _proxy(files, asked):
    class Proxy(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)  # a proxy is asked for the whole address
            body = files.get(self.path)
            self.send_response(200 if body else 404)
            self.send_header("Content-Length", str(len(body or b"")))
            self.end_headers()
            self.wfile.write(body or b"")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("localhost", 0), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.mark.requires_tool("gpg")
@pytest.mark.parametrize("served", ["pinned", "another"])
def test_siem_agent_key_over_http_through_the_runs_proxy(tmp_path, served):
    """The pinned key: installed, then the source.  Another key: neither is left behind."""
    key = tmp_path / "vendor.asc"
    pin = make_key(tmp_path, "vendor", key, armor=True)
    if served == "another":
        key = tmp_path / "other.asc"
        make_key(tmp_path, "other", key, armor=True)
    ring, source = tmp_path / "keyrings" / KEYRING, tmp_path / "source.json"
    main = yaml.safe_load(MAIN.read_text())
    version = yaml.safe_load((MAIN.parents[1] / "defaults" / "main.yml").read_text())
    extra = {
        REPO: REPOSITORY,
        f"{ROLE}_version": version[f"{ROLE}_version"],
        f"{ROLE}_keyring": str(ring),
        PINS: [pin],
        "ansible_python_interpreter": sys.executable,
    }
    # main.yml's own two steps, in its order
    steps = [
        {"ansible.builtin.include_role": {"name": ROLE, "tasks_from": "signing_key"}},
        _source_step(source),
    ]  # fmt: skip
    assert [t["name"] for t in main].count(
        "Fetch the vendor signing key and check it against the pinned fingerprints"
    ) == 1
    asked = []
    server = _proxy({f"{REPOSITORY}/{SERVED}": key.read_bytes()}, asked)
    try:
        cmd, env = _invocation(tmp_path, ROLE, "signing_key", extra)
        proxy = f"http://localhost:{server.server_address[1]}"
        play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
                 "environment": {"http_proxy": proxy, "no_proxy": ""}, "tasks": steps}]  # fmt: skip
        (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
        r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=tmp_path)
        assert asked == [f"{REPOSITORY}/{SERVED}"], r.stdout + r.stderr
        if served == "another":
            assert r.returncode != 0 and "not the pinned" in r.stdout, r.stdout + r.stderr
            assert not source.exists() and list(ring.parent.iterdir()) == []
            return
        assert r.returncode == 0, r.stdout + r.stderr
        assert ring.read_bytes() == key.read_bytes()
        written = json.loads(source.read_text())
        major = version[f"{ROLE}_version"].split(".")[0]
        assert written["uris"] == f"{REPOSITORY}/{major}.x/apt/" and written["signed_by"] == str(
            ring
        )
        again = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=tmp_path)
        assert re.search(r"localhost\s*:\s*ok=\d+\s+changed=0\s", again.stdout), again.stdout
    finally:
        server.shutdown()
        server.server_close()
