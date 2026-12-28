# SPDX-License-Identifier: Apache-2.0
"""The endpoint-forensics server role against the REAL pinned image and a real container engine.

Marked ``live``: it needs docker and the image (pulled from the registry), so the default CI job
(``-m "not live"``) never runs it, and it only runs when ``HNX_LIVE_IMAGE=1``. It is what the
unit-level tests stand in for, run by hand before a change to the role or an image bump:

* the role converges on a real server (first start generates the configuration, the principal is
  made, the server restarted once) and ``health`` passes, which runs the host script's probes in
  the real container: both ports verified against the server's own authority, the principal's
  effective policy equal to the allow-list, ``execve`` and ``artifact_set`` refused;
* the cycle reads a real client's hunt, sources included (the unit-level stand-in answered ``source=``
  with rows; the real server gives none): each source's rows are the count the server's flows state;
  a hunt left without them is read again;
* a container restart and a recreate keep the configuration's sha256 (the start guard, LL-087);
* the image's own entrypoint, run the way the guard prevents, DOES rotate it (the control).
"""

from __future__ import annotations

import grp
import hashlib
import json
import os
import pwd
import socket
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

from tests.modules.endpoint_forensics_module import MID, SERVER, SP, env_for, ref, server_defaults
from tests.modules.endpoint_forensics_script import catalog_doc

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get("HNX_LIVE_IMAGE") != "1",
        reason="the real image is not available (set HNX_LIVE_IMAGE=1 with docker)",
    ),
]

PASSWORD = "fake-pw-live-run"
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("localhost", 0))
        return s.getsockname()[1]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compose(app: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", "-f", str(app / "docker-compose.yml"), *args],
        capture_output=True, text=True, check=False,
    )  # fmt: skip


def wait_healthy(app: Path, seconds: int = 120) -> None:
    for _ in range(seconds // 3):
        out = compose(app, "ps", "--all", "--format", "json").stdout
        if '"Health":"healthy"' in out.replace(" ", ""):
            return
        time.sleep(3)
    raise AssertionError("the container did not become healthy: " + out[-500:])


def wait_for(what, seconds: int = 180):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if got := what():
            return got
        time.sleep(3)
    raise AssertionError("not seen in time")


def read_a_real_hunt(tmp_path: Path, cycle: list[str], hunt: str) -> None:
    """One client from the same image joins the cycle's hunt; the cycle reads it."""
    app, config = tmp_path / "app", tmp_path / "etc" / "config.json"
    server_vars = yaml.safe_load((SERVER / "vars" / "main.yml").read_text())
    server = ("exec", "-T", MID, f"/bin/{MID}", "--config", f"/etc/{MID}/server.config.yaml")
    doc = yaml.safe_load(compose(app, *server, "config", "client").stdout)
    inside = server_vars[f"{SP}container_frontend_port"]
    doc["Client"]["server_urls"] = [f"https://localhost:{inside}/"]
    doc["Client"]["writeback_linux"] = "/tmp/live-client.writeback.yaml"
    doc["Client"]["tempdir_linux"] = "/tmp"
    (tmp_path / "data" / "etc" / "live-client.yaml").write_text(yaml.safe_dump(doc))
    ran = compose(app, "exec", "-d", "-T", MID, f"/bin/{MID}", "--config",
                  f"/etc/{MID}/live-client.yaml", "client")  # fmt: skip
    assert ran.returncode == 0, ran.stderr

    def flows() -> list[dict]:
        out = compose(app, "exec", "-T", MID, f"/bin/{MID}", "--api_config",
                      f"/etc/{MID}/hunt.api.config.yaml", "query",
                      f"SELECT Flow FROM hunt_flows(hunt_id='{hunt}')", "--format", "jsonl")  # fmt: skip
        return [json.loads(x)["Flow"] for x in out.stdout.splitlines() if x.startswith("{")]

    (flow,) = wait_for(lambda: [f for f in flows() if f.get("state") == "FINISHED"])
    listing = compose(app, "exec", "-T", MID, f"/bin/{MID}", "--api_config",
                      f"/etc/{MID}/hunt.api.config.yaml", "query",
                      f"SELECT create_time FROM hunts(hunt_id='{hunt}')", "--format", "jsonl")  # fmt: skip
    made = json.loads(listing.stdout.splitlines()[0])["create_time"] / 1e6
    started = datetime.fromtimestamp(made, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    said: dict[str, int] = {}
    for q in flow["query_stats"]:
        if len(q["names_with_response"]) == 1:
            name = q["names_with_response"][0]
            said[name] = said.get(name, 0) + q["result_rows"]
    listed = {
        f"{a['name']}/{s}" if s else a["name"]
        for a in catalog_doc()["artifacts"]
        for s in a.get("sources") or [""]
    }
    said = {k: v for k, v in said.items() if k in listed and v}
    assert any("/" in k for k in said), flow["artifacts_with_results"]  # a source with rows
    print("SERVER SAYS", said)

    config.write_text(json.dumps({**json.loads(config.read_text()), "collect_after_minutes": 0}))
    out = tmp_path / "data" / "results" / "hunts" / f"hunts-{hunt}.jsonl"
    mark = tmp_path / "data" / "state" / "marks" / f"{hunt}.json"

    def read() -> dict[str, int]:
        done = subprocess.run(cycle, capture_output=True, text=True, check=False, timeout=300)
        assert done.returncode == 0, done.stderr
        status = json.loads((tmp_path / "data" / "status" / "fleet.json").read_text())
        assert status["problems"] == [] and status["reading"] is None
        assert status["repair"] == {"to_read": 0, "given_up": {}}
        clients = status["hunt_clients"][hunt]
        assert (clients["finished"], clients["error"], clients["unfinished"]) == (1, 0, 0)
        assert json.loads(mark.read_text())["missing"] == []
        got: dict[str, int] = {}
        for r in map(json.loads, out.read_text().splitlines()):
            assert r["hunt_started"] == started, r
            name = f"{r['artifact']}/{r['source']}" if r["source"] else r["artifact"]
            got[name] = got.get(name, 0) + 1
        return got

    assert read() == said
    # as the earlier code left it: the sources' rows gone, no mark: read again, and only once
    kept = [x for x in out.read_text().splitlines() if not json.loads(x)["source"]]
    out.write_text("".join(x + "\n" for x in kept))
    mark.unlink()
    assert read() == said
    assert out.read_text().splitlines()[: len(kept)] == kept
    inode = out.stat().st_ino
    mark.unlink()
    assert read() == said and out.stat().st_ino == inode


def test_the_role_converges_on_the_real_image_and_the_start_guard_keeps_the_authority(tmp_path):
    bind = socket.gethostbyname("localhost")
    (tmp_path / "bin").mkdir()
    sc = fake(
        tmp_path / "bin" / "systemctl",
        "import sys\nsys.exit(0 if sys.argv[1] != 'is-enabled' else 3)\n",
    )
    (tmp_path / "units").mkdir()
    v = {
        f"{SP}logical_id": "endpoint-forensics",
        f"{SP}frontend_hostname": "localhost",
        "ansible_host": bind,
        f"{SP}dir": str(tmp_path / "app"),
        f"{SP}data_root": str(tmp_path / "data"),
        f"{SP}owner": USER,
        f"{SP}group": GROUP,
        f"{SP}uid": os.getuid(),
        f"{SP}gid": os.getgid(),
        f"{SP}client_config_group": GROUP,
        f"{SP}results_group": GROUP,
        f"{SP}frontend_port": free_port(),
        f"{SP}gui_port": free_port(),
        f"{SP}unit_dir": str(tmp_path / "units"),
        f"{SP}systemctl_cli": sc,
        f"{SP}last_run_dir": str(tmp_path / "last-run"),
        f"{SP}last_run_group": GROUP,
        f"{SP}last_run_writer": str(tmp_path / "libexec" / "hnx-last-run"),
        f"{SP}script": str(tmp_path / "libexec" / "cycle"),
        f"{SP}check_script": str(tmp_path / "libexec" / "check"),
        f"{SP}config_dir": str(tmp_path / "etc"),
        f"{SP}config_file": str(tmp_path / "etc" / "config.json"),
        f"{SP}catalog_file": str(tmp_path / "etc" / "catalog.yml"),
    }
    env = {env_for(ref("admin-password")): PASSWORD}
    try:
        r = run_role(tmp_path, str(SERVER), "main", v, env=env)
        assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1000:]
        etc = tmp_path / "data" / "etc"
        before = sha(etc / "server.config.yaml")
        h = run_role(tmp_path, str(SERVER), "health", v, env=env)
        assert h.returncode == 0, h.stdout[-3000:] + h.stderr[-1000:]
        # the cycle, on the real server: the fleet is read, one hunt over the allow-list is started
        cycle = [
            str(tmp_path / "libexec" / "cycle"),
            "--config",
            str(tmp_path / "etc" / "config.json"),
            "cycle",
        ]
        done = subprocess.run(cycle, capture_output=True, text=True, check=False, timeout=300)
        assert done.returncode == 0, done.stderr
        status = json.loads((tmp_path / "data" / "status" / "fleet.json").read_text())
        assert (
            status["service_up"] is True
            and status["problems"] == []
            and status["clients_total"] == 0
        )
        (hunt,) = json.loads((tmp_path / "data" / "state" / "hunts.json").read_text())["hunts"]
        assert hunt["hunt_id"].startswith("H.") and hunt["collected"] is False
        assert (
            subprocess.run(
                cycle, capture_output=True, text=True, check=False, timeout=300
            ).returncode
            == 0
        )
        assert (
            len(json.loads((tmp_path / "data" / "state" / "hunts.json").read_text())["hunts"]) == 1
        )
        # the principal holds exactly the allow-list's permissions, in the real server
        want = {p.lower() for p in catalog_doc()["principal"]["permissions"]}
        out = compose(tmp_path / "app", "exec", "-T", MID, f"/bin/{MID}", "--config",
                      f"/etc/{MID}/server.config.yaml", "acl", "show", "hnx-hunt")  # fmt: skip
        assert {
            k for k, x in json.loads(out.stdout.strip().splitlines()[-1]).items() if x is True
        } == want
        read_a_real_hunt(tmp_path, cycle, hunt["hunt_id"])
        # restart and recreate: the guard keeps the configuration and its authority
        assert compose(tmp_path / "app", "restart", MID).returncode == 0
        assert compose(tmp_path / "app", "up", "-d", "--force-recreate").returncode == 0
        wait_healthy(tmp_path / "app")
        again = run_role(tmp_path, str(SERVER), "health", v, env=env)
        assert again.returncode == 0, again.stdout[-3000:]
        assert sha(etc / "server.config.yaml") == before
        # the control: the image's own entrypoint on the same volume rotates the authority
        image = server_defaults()[f"{SP}image"]
        stock = subprocess.run(
            ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL",
             "-e", f"{MID.upper()}_NO_INITIALIZE=1", "-e", f"{MID.upper()}_HOSTNAME=localhost",
             "-v", f"{etc}:/etc/{MID}", "-v", f"{tmp_path / 'data' / 'datastore'}:/datastore",
             "--entrypoint", "/bin/sh", image, "-c",
             f"/bin/{MID} query -f /bin/init.vql >/dev/null 2>&1; echo done"],
            capture_output=True, text=True, check=False, timeout=120,
        )  # fmt: skip
        assert stock.returncode == 0
        assert (
            sha(etc / "server.config.yaml") != before
        )  # which is what the guard exists to prevent
    finally:
        compose(tmp_path / "app", "down", "-v")
