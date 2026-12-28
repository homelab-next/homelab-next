# SPDX-License-Identifier: Apache-2.0
"""The rotation drill of a gateway client key (ADR-0045 step 14), on loopback: the key belongs to
a registry row of the drill's own, ``hnx gen gateway render --check --registry`` accepts it, and
this repository's gateway binary is the verifier.  A deploy is a restart of the gateway with the
value the store holds then; after it the old key is refused (401) and the new one served."""

from __future__ import annotations

import datetime
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

from homelabnext.generators.llm_gateway import main as gateway_main
from homelabnext.secretseed.cli import main
from tests.conform.controller_rig import OFFLINE, ROOT
from tests.suite_policy import require_tool

sys.path.insert(0, str(ROOT / "tests" / "overlay"))
sys.path.insert(0, str(ROOT / "tests" / "secretseed"))
from test_secret_seed import FakeStore

NOW = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)
TOKEN = "fake-operator-token"
S = "secret" + ":"
NAME = "llm-gateway/key-svc-drill-gateway"
ORCHESTRATOR = "llm-gateway/key-svc-orchestrator"
LOOPBACK = socket.gethostbyname("localhost")


def lab_files(work: Path, url: str) -> Path:
    """The example gateway and registry with the drill's row and its key added; the rendered
    gateway config."""
    shutil.copytree(ROOT / "examples/llm-orchestrator-gateway", work / "gw")
    doc = yaml.safe_load((work / "gw/gateway.yml").read_text())
    for owner, secret in (("orchestrator", ORCHESTRATOR), ("drill-gateway", NAME)):
        doc["keys"].append(
            {"name": owner, "key": S + secret, "owner": owner, "roles": ["mdl:main-reasoner-a"],
             "data_tier": "local-only"}
        )  # fmt: skip
    (work / "gw/gateway.yml").write_text(yaml.safe_dump(doc, sort_keys=False))
    services = yaml.safe_load((ROOT / "examples/services.yml").read_text())
    services["services"]["llm-gateway"]["credentials"] = {"verifies": [S + NAME]}
    services["services"]["drill-gateway"] = {
        "capability": "drill-client", "impl": "drill-client", "host": "infer-core",
        "protocol": "http", "port": 4999, "health": {"kind": "http", "path": "/healthz",
        "expect_status": 200}, "upstreams": ["llm-gateway"], "owner": "ml-team",
        "version": "1.0.0", "tls": "none", "tags": ["compute"],
        "credentials": {"holds": [S + NAME]},
    }  # fmt: skip
    (work / "services.yml").write_text(yaml.safe_dump(services))
    (work / "secrets.yml").write_text(
        "secrets_version: " + "1\n"
        'rules: [{match: "llm-gateway/*", kind: token, max_age: 90d}]\n'
        'exceptions: [{match: "llm-gateway/key-home-*", why: w, expires: "2026-06-01", '
        "replaced_by: r}]\n"
        f"drill: [{NAME}]\n"
        "drill_rows: [drill-gateway]\n"
        f'probes: [{{match: {NAME}, verifier: "service:llm-gateway", url: "{url}"}}]\n'
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    git = ["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    for args in (["init", "-q"], ["add", "secrets.yml"], ["commit", "-q", "-m", "c"]):
        subprocess.run([*git, *args], check=True, env=env)
    spec, out = str(work / "gw/gateway.yml"), str(work / "out")
    assert gateway_main(["render", spec, out]) == 0
    checked = ["render", spec, out, "--check", "--registry", str(work / "services.yml")]
    # step 8's rule: the drill's row owns its key, so the gateway spec with it is accepted
    assert gateway_main([*checked, "--secrets", str(work / "secrets.yml")], today=NOW.date()) == 0
    config = Path(out) / "gateway" / "gateway.json"
    return config


class Gateway:
    """The binary over one rendered config; ``deploy`` restarts it with the store's values."""

    def __init__(self, binary: Path, work: Path, config: Path, port: int, bao: FakeStore):
        self.binary, self.work, self.config, self.bao = binary, work, config, bao
        self.url = f"http://{LOOPBACK}:{port}"
        self.listen = f"{LOOPBACK}:{port}"
        self.proc = None
        names = set()

        def walk(node):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k.endswith("_env") and isinstance(v, str):
                        names.add(v)
                    elif k == "run_token_keys":
                        names.update(v.values())
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)

        walk(json.loads(config.read_text()))
        self.env = {n: "sk-" + secrets.token_hex(32) for n in names}  # hermetic: allow a run's key
        (self.drilled,) = [n for n in names if n.endswith("KEY_SVC_DRILL_GATEWAY")]

    def deploy(self) -> None:
        self.stop()
        self.env[self.drilled] = self.bao.values[f"secret/{NAME}"]["value"]
        with (self.work / "gateway.log").open("ab") as log:
            self.proc = subprocess.Popen(
                [str(self.binary), "-config", str(self.config), "-listen", self.listen,
                 "-usage", str(self.work / "usage.jsonl")],
                stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **self.env},
            )  # fmt: skip
        deadline = time.monotonic() + 30  # hermetic: allow a bounded wait for the child to listen
        while self.status("x") is None:
            log_text = (self.work / "gateway.log").read_text(errors="replace")
            assert self.proc.poll() is None and time.monotonic() < deadline, log_text
            time.sleep(0.05)

    def status(self, key: str) -> int | None:
        request = urllib.request.Request(
            f"{self.url}/v1/models", headers={"Authorization": f"Bearer {key}"}
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as answer:
                return answer.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except OSError:
            return None

    def stop(self) -> None:
        if self.proc:
            self.proc.terminate()
            self.proc.wait(30)
            self.proc = None


@pytest.fixture
def port() -> int:
    with socket.socket() as s:
        s.bind((LOOPBACK, 0))
        return s.getsockname()[1]


def test_a_gateway_client_key_is_drilled_against_the_gateway(tmp_path, monkeypatch, port, capsys):
    require_tool("go")
    binary = tmp_path / "gateway"
    subprocess.run(
        ["go", "build", "-o", str(binary), "./cmd/gateway"],
        cwd=ROOT / "orchestrator",
        check=True,
        env=OFFLINE,
    )
    work = tmp_path / "lab"
    work.mkdir()
    config = lab_files(work, f"http://{LOOPBACK}:{port}/v1/models")
    with FakeStore(tokens=(TOKEN,)) as bao:
        monkeypatch.setenv("BAO_ADDR", bao.url)
        monkeypatch.setenv("BAO_TOKEN", TOKEN)
        gateway = Gateway(binary, work, config, port, bao)

        def drill(step: str) -> int:
            args = ["drill", step, "--spec", work / "secrets.yml"]
            args += ["--registry", work / "services.yml", "--record", work / "drills.json"]
            args += ["--site", work / "gw", work / "secrets.yml", work / "services.yml"]
            return main([str(a) for a in args], now=NOW)

        def key() -> str:
            return bao.values[f"secret/{NAME}"]["value"]

        try:
            assert drill("run") == 100  # created
            gateway.deploy()
            old = key()
            assert gateway.status(old) == 200
            assert drill("run") == 0
            new = key()
            gateway.deploy()
            assert (gateway.status(old), gateway.status(new)) == (401, 200)
            assert drill("verify") == 100  # the way back is written
            gateway.deploy()
            assert (gateway.status(old), gateway.status(new)) == (200, 401)
            assert drill("verify") == 100  # rotated again
            gateway.deploy()
            assert (gateway.status(old), gateway.status(key())) == (401, 200)
            assert drill("verify") == 0
        finally:
            gateway.stop()
        values = bao.ever()

    entry = json.loads((work / "drills.json").read_text())["entries"][-1]
    assert entry["result"] == "passed" and entry["verifiers"] == ["service:llm-gateway"]
    said = capsys.readouterr()
    written = [said.out, said.err, (work / "drills.json").read_text()]
    written.append((work / "gateway.log").read_text(errors="replace"))
    for value in values:
        assert not any(value in text for text in written)
