# SPDX-License-Identifier: Apache-2.0
"""The second program of the inference provider module (``<module>_program: sensenova-decision``):
a decision model served by its maker's program and Python server, in an image the site builds.

* the default program's rendered files hold nothing of it;
* the second one's command, environment, health check, read-only root and unit (the pre-start check
  still first, the long-state check still after);
* each setting it does not take is refused before a file is written;
* an archive is loaded only when its sha256 is the pinned one;
* ``health`` passes against a stand-in of its server and fails for another model;
* ``upgrade``, and the rules of its starter and Dockerfile."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml
from rolerun import run_role
from test_inference_server_role import (
    DEFAULTS,
    GUEST,
    MID,
    MODEL_FILE,
    MODULE,
    REPO,
    ROLE,
    _docker_with_image,
    _fakes,
    compose,
    health_vars,
    role_vars,
    shard,
)

from conformance.fakes.openai_server import LOOPBACK

IMAGE_DIR = MODULE / "image-sensenova"
DOCKERFILE = (IMAGE_DIR / "Dockerfile").read_text()
COMMIT = re.search(r"^ARG SENSENOVA_COMMIT=([0-9a-f]{40})$", DOCKERFILE, re.M).group(1)
VERSION = re.search(r"^ARG SENSENOVA_VERSION=([0-9.]+)$", DOCKERFILE, re.M).group(1)
NAME = "SenseNova-Decision"
TAG = f"sensenova-vulkan-{VERSION}-{COMMIT[:12]}"
REPOSITORY = "localhost/hnx-sensenova-decision"
IMAGE = f"{REPOSITORY}:{TAG}@sha256:{'cd' * 32}"


def second(**kw) -> dict:
    """The settings a site changes to switch, as role_vars takes them."""
    return {
        "program": "sensenova-decision",
        "mode": "decision",
        "served_model_name": NAME,
        "image": IMAGE,
        "context_size": 16384,
        **kw,
    }


def unit_text(tmp_path) -> str:
    return next((tmp_path / "units").glob("*.service")).read_text()


# ----------------------------------------------------------------------------- main


def test_the_default_program_renders_none_of_the_second_ones_settings(tmp_path):
    r = run_role(tmp_path, ROLE, "main", role_vars(tmp_path, mode="decision"))
    assert r.returncode == 0, r.stdout + r.stderr
    svc = compose(tmp_path)
    assert set(svc) == {
        "image", "restart", "user", "security_opt", "cap_drop", "devices", "group_add",
        "command", "environment", "ports", "volumes", "healthcheck", "logging",
    }  # fmt: skip
    assert set(svc["environment"]) == {"HOME", "XDG_CACHE_HOME", "LLAMA_CACHE"}
    assert svc["healthcheck"]["test"][:3] == ["CMD", "curl", "-f"]
    assert svc["command"][0] == "-m"
    assert "Description=llama-server inference-small" in unit_text(tmp_path)
    assert DEFAULTS[f"{MID}_program"] == "llama-server"


def test_main_renders_the_second_program_and_converges(tmp_path):
    check = str(tmp_path / "bin" / "longcheck")
    env = _docker_with_image(tmp_path, has_image=True)
    v = role_vars(
        tmp_path,
        **second(decision_state_chars=20000, longcheck_bin=check, max_inflight=4),
    )
    r = run_role(tmp_path, ROLE, "main", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    svc = compose(tmp_path)
    assert svc["image"] == IMAGE
    assert svc["command"] == [
        "--host", "0.0.0.0", "--port", "8080", "--model-name", NAME,
        "--media-root", "/opt/sensenova/media", "--max-request-mib", "1", "--max-inflight", "4",
    ]  # fmt: skip
    assert svc["environment"] == {
        "HOME": "/cache",
        "XDG_CACHE_HOME": "/cache",
        "SENSENOVA_DECISION_MODEL": f"/models/{MODEL_FILE}",
        "SENSENOVA_DECISION_MAX_CTX": "16384",
    }
    test = svc["healthcheck"]["test"]
    assert test[:3] == ["CMD", "python3", "-c"] and ":8080/health'" in test[3]
    assert svc["read_only"] is True and svc["init"] is True
    # everything around the program is the same
    assert svc["cap_drop"] == ["ALL"] and svc["security_opt"] == ["no-new-privileges:true"]
    assert "privileged" not in svc and "cap_add" not in svc
    assert svc["devices"] == ["/dev/dri/renderD128"] and svc["restart"] == "no"
    assert svc["ports"] == [f"{GUEST}:{DEFAULTS[f'{MID}_port']}:8080"]
    store_dir = tmp_path / "store" / "gguf" / REPO
    assert svc["volumes"] == [f"{store_dir}:/models:ro", f"{tmp_path / 'data' / 'cache'}:/cache"]
    unit = unit_text(tmp_path)
    assert "Description=SenseNova-Decision inference-small" in unit
    lines = unit.splitlines()
    pre = next(i for i, x in enumerate(lines) if x.startswith("ExecStartPre="))
    start = next(i for i, x in enumerate(lines) if x.startswith("ExecStart="))
    assert pre < start and "--max-watts 200" in lines[pre] and "--digest sha256:" in lines[pre]
    assert f"ExecStartPost={check} " in unit and f"--model {NAME} --chars 20000" in unit
    again = run_role(tmp_path, ROLE, "main", v, env=env)
    assert again.returncode == 0 and re.search(r"changed=0\b", again.stdout), again.stdout


REFUSED = {
    "unknown-program": {"program": "other"},
    "generate-mode": {"mode": "generate"},
    "cuda": {"backend": "cuda", "image": IMAGE},
    "cpu": {"backend": "cpu", "image": IMAGE},
    "another-model-name": {"served_model_name": "clef"},
    "published-engine-image": {"image": DEFAULTS[f"{MID}_image"]},
    "tag-without-commit": {"image": IMAGE.replace(f"-{COMMIT[:12]}", "")},
    "extra-args": {"extra_args": {"threads": 4}},
    "layers": {"n_gpu_layers": "20"},
    "flash-attention": {"flash_attn": "on"},
    "slots": {"parallel": 4},
    "start-log-checks": {
        "startup_log_checks": [{"line": "x", "every_match": "x", "timeout_s": 10}]
    },
    "split-model": {"model_file": shard(1)},
    "inflight-zero": {"max_inflight": 0},
    "inflight-huge": {"max_inflight": 65},
    "archive-without-sha256": {"image_archive": "/srv/images/a.oci.tar"},
    "malformed-sha256": {"image_archive_sha256": "abc"},
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_main_refuses_what_the_second_program_does_not_take(tmp_path, case):
    r = run_role(tmp_path, ROLE, "main", role_vars(tmp_path, **second(**REFUSED[case])))
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()
    assert not list((tmp_path / "units").glob("*.service"))


@pytest.mark.parametrize(
    "extra",
    [{"max_inflight": 16}, {"image": IMAGE}],
    ids=["inflight-on-llama-server", "site-image-on-llama-server"],
)
def test_llama_server_refuses_the_second_programs_settings(tmp_path, extra):
    r = run_role(tmp_path, ROLE, "main", role_vars(tmp_path, **extra))
    assert r.returncode != 0 and not list((tmp_path / "units").glob("*.service"))


@pytest.mark.parametrize("right", [True, False], ids=["pinned", "another-file"])
def test_an_archive_is_loaded_only_when_its_sha256_is_the_pinned_one(tmp_path, right):
    archive = tmp_path / "image.oci.tar"
    archive.write_bytes(b"not read by the fake")
    digest = hashlib.sha256(archive.read_bytes() if right else b"other").hexdigest()
    v = role_vars(tmp_path, **second(image_archive=str(archive), image_archive_sha256=digest))
    r = run_role(tmp_path, ROLE, "main", v, env=_docker_with_image(tmp_path, has_image=False))
    log = (tmp_path / "docker.log").read_text()
    if right:
        assert r.returncode == 0, r.stdout + r.stderr
        assert f"load -i {archive}" in log
    else:
        assert r.returncode != 0 and "not the archive of the pinned" in r.stdout + r.stderr
        assert "load" not in log and not list((tmp_path / "units").glob("*.service"))


@pytest.mark.parametrize("present", [True, False], ids=["in-the-daemon", "missing"])
def test_without_an_archive_the_image_must_already_be_there(tmp_path, present):
    """No registry has it: a missing image stops the role before it touches the running server."""
    v = role_vars(tmp_path, **second())
    r = run_role(tmp_path, ROLE, "main", v, env=_docker_with_image(tmp_path, has_image=present))
    units = list((tmp_path / "units").glob("*.service"))
    if present:
        assert r.returncode == 0 and units, r.stdout + r.stderr
    else:
        assert r.returncode != 0 and "no registry publishes" in r.stdout + r.stderr
        assert not units and not (tmp_path / "app" / "docker-compose.yml").exists()


# ----------------------------------------------------------------------------- health


class SecondServer:
    """The second program's server as health sees it: /health, the models by name, systemone and
    no /metrics."""

    def __init__(self, model: str = NAME):
        self.requests: list[tuple[str, str]] = []
        srv = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body):
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                srv.requests.append(("GET", self.path))
                if self.path == "/health":
                    self._send(200, {"status": "ok"})
                elif self.path == "/v1/models":
                    self._send(200, {"models": [{"name": model}]})
                else:
                    self._send(404, {"detail": "Not found"})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                srv.requests.append(("POST", self.path))
                if self.path != "/v1/systemone" or body.get("model") != NAME:
                    return self._send(404, {"detail": "Not found"})
                answers = {q: {"type": "noul", "noul": 0.9} for q in body["questions"]}
                self._send(200, {"model": NAME, "answers": answers, "usage": {}})

        self._httpd = ThreadingHTTPServer((LOOPBACK, 0), Handler)
        self.port = self._httpd.server_address[1]

    def __enter__(self):
        threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        return self

    def __exit__(self, *exc):
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.mark.parametrize("served", [NAME, "another"], ids=["passes", "another-model"])
def test_health_of_the_second_program(tmp_path, served):
    env = _fakes(tmp_path)
    with SecondServer(served) as srv:
        r = run_role(tmp_path, ROLE, "health", health_vars(tmp_path, srv, **second()), env=env)
    paths = [p for _, p in srv.requests]
    if served == NAME:
        assert r.returncode == 0, r.stdout + r.stderr
        # warm-up, the tiny state and the long one; never /metrics or a chat completion
        assert paths == ["/health", "/health", "/v1/models"] + ["/v1/systemone"] * 3
    else:
        assert r.returncode != 0 and "should serve" in r.stdout


# ----------------------------------------------------------------------------- upgrade


def test_upgrade_takes_another_digest_of_a_version_not_older(tmp_path):
    v = role_vars(tmp_path, **second())
    (tmp_path / "app").mkdir()
    other = "sha256:" + "ef" * 32
    for tag, digest, ok in (
        (TAG, other, True),
        (f"sensenova-vulkan-1.1.0-{'a' * 12}", other, True),
        (TAG, "sha256:" + "cd" * 32, False),  # what runs now
        (f"sensenova-vulkan-0.9.0-{'a' * 12}", other, False),  # older
        ("server-vulkan-b99999", other, False),  # the other program's build
    ):
        v[f"{MID}_target_image"] = f"{REPOSITORY}:{tag}@{digest}"
        r = run_role(tmp_path, ROLE, "upgrade", v)
        assert (r.returncode == 0) is ok, (tag, digest, r.stdout)


# ----------------------------------------------------------------------------- the image


@pytest.mark.static
def test_the_starter_gives_the_program_the_model_and_nothing_builds_at_run_time():
    lines = (IMAGE_DIR / "run.sh").read_text().splitlines()
    assert lines[0] == "#!/bin/sh"
    assert lines[-1] == (
        'exec /opt/sensenova/bin/sensenova-decision-infer "$SENSENOVA_DECISION_MODEL" --worker'
    )


@pytest.mark.parametrize("card", [True, False], ids=["card", "no-card"])
def test_the_starter_refuses_to_run_without_a_card(tmp_path, card):
    text = (IMAGE_DIR / "run.sh").read_text()
    dri = tmp_path / "dri"
    dri.mkdir()
    if card:
        (dri / "renderD128").touch()
    program = tmp_path / "infer"
    program.write_text('#!/bin/sh\necho "$@"\n')
    program.chmod(0o755)
    for old, new in (
        ("/dev/dri/", f"{dri}/"),
        ("/opt/sensenova/bin/sensenova-decision-infer", str(program)),
    ):
        assert old in text
        text = text.replace(old, new)
    r = subprocess.run(
        ["/bin/sh", "-c", text],
        env={"PATH": os.environ["PATH"], "SENSENOVA_DECISION_MODEL": "/models/a b.gguf"},
        capture_output=True,
        text=True,
        timeout=20,
    )
    if card:
        assert (r.returncode, r.stdout) == (0, "/models/a b.gguf --worker\n"), r.stderr
    else:
        assert r.returncode == 1 and not r.stdout and "renderD" in r.stderr


@pytest.mark.static
def test_the_dockerfile_pins_its_inputs_and_ships_no_weights_root_or_nvidia():
    code = "\n".join(x for x in DOCKERFILE.splitlines() if not x.lstrip().startswith("#"))
    assert re.search(r"^ARG BASE=ubuntu:26\.04@sha256:[0-9a-f]{64}$", code, re.M)
    assert re.findall(r"^FROM (\S+)", code, re.M) == ["${BASE}", "${BASE}"]
    # both sources are fetched by their commit and refused if it is another one
    assert 'fetch -q --depth 1 "https://github.com/$2.git" "$3"' in code
    assert '[ "$got" = "$3" ] ||' in code
    assert 'pinned /src OpenSenseNova/SenseNova-Decision "${SENSENOVA_COMMIT}"' in code
    # the maker's copy of the engine has no Vulkan backend, and GGML_VULKAN=ON needs its folder
    second = re.search(r'pinned /upstream \S+ "\$\{(\w+)\}"', code)
    assert second and re.search(rf"^ARG {second[1]}=[0-9a-f]{{40}}$", code, re.M)
    assert re.search(r"archive \S+ ggml/src/ggml-vulkan \| tar -x -C /src/src/\S+;", code)
    assert "-DGGML_VULKAN=ON -DGGML_CUDA=OFF -DGGML_NATIVE=OFF" in code
    # the canary of a swap reads a 501 as "does not chat"; the maker's 404 it cannot judge
    assert re.search(
        r"if path == \"/v1/chat/completions\":.*\n +return self\.send_json\(501, ",
        code.replace("\\n", "\n"),
    )
    assert re.findall(r"^USER (\S+)", code, re.M) == ["61000:61000"]
    assert not re.search(r"(?i)nvidia|nvcc|GGML_CUDA=ON|\.gguf|safetensors", code)
    ignore = (IMAGE_DIR / "Dockerfile.dockerignore").read_text().split()
    assert ignore == ["*", "!image-sensenova/run.sh"]
    readme = (MODULE / "README.md").read_text()
    assert COMMIT in readme and f"{REPOSITORY}:{TAG}" in readme
    spec = yaml.safe_load((MODULE / "roles" / MID / "vars" / "main.yml").read_text())
    assert re.match(spec[f"{MID}_sensenova_tag_pattern"], TAG)
