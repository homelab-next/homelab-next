# SPDX-License-Identifier: Apache-2.0
"""``smoke.sh --service-drill`` (ADR-0042 step 3) with a stand-in docker.

The stand-in logs every call, answers the export runner's dump commands with a small "database",
keeps what was restored per project and counts it back. No container runs.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.recovery import drill_target

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "compose" / "lab-in-a-box"
STACK = yaml.safe_load((LAB / "docker-compose.yml").read_text())["services"]
DRILL = yaml.safe_load((LAB / "drill.yml").read_text())
#: the drill's service that stands for each service of the stack
COPIES = {
    "drill-db": "postgres",
    "drill-catalog-migrate": "catalog-migrate",
    "drill-catalog": "lake-catalog",
    "drill-object-store": "object-store",
    "drill-init": "lab-init",
    "drill-query": "lake-query",
}
CONTENT = "row-of-dumped-data"
_SPEC = importlib.util.spec_from_file_location("lab_drill_service", LAB / "drill_service.py")
_SERVICE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_SERVICE)
ENDPOINTS = _SERVICE.ENDPOINTS
CATALOG = "http://drill-catalog:8181"  # no-raw-endpoint: allow the drill's own service

FAKE_DOCKER = """
import json, os, pathlib, signal, sys, time

d = pathlib.Path(os.environ["FAKE_DIR"])
args = sys.argv[1:]
with (d / "calls").open("a") as f:
    f.write(json.dumps([args, os.environ.get("LAB_DRILL_DB_IMAGE", "")]) + "\\n")
fail = os.environ.get("FAKE_FAIL", "")
if args[0] == "pull" and os.environ.get("FAKE_PULL"):
    print(os.environ["FAKE_PULL"], file=sys.stderr)
    sys.exit(1)
if args[0] != "compose":
    if os.environ.get("FAKE_LEFT") == args[0]:
        print("abc123")
    sys.exit(0)
args = args[1:]
while args[0] in ("--env-file", "-f", "-p"):
    args = args[2:]
cmd = args[0]
line = " ".join(args)
term = os.environ.get("FAKE_TERM", "")
if term and term in line:
    os.kill(os.getppid(), signal.SIGTERM)
    time.sleep(2)
    sys.exit(1)
if fail and fail in line:
    print("error: CONTENT", file=sys.stderr)
    sys.exit(1)
if cmd == "exec":
    rest = args[1:]
    while rest[0] in ("-T", "-e"):
        rest = rest[1 if rest[0] == "-T" else 2 :]
    service, argv = rest[0], rest[1:]
    script = argv[2] if argv[:2] == ["sh", "-c"] else " ".join(argv)
    if "select datname" in script:
        print("catalog")
    elif "pg_dumpall" in script:
        print("-- PostgreSQL database cluster dump complete")
    elif "pg_dump " in script:
        sys.stdout.write("PGDMP CONTENT")
    elif "show server_version" in line:
        print("18.6")
    elif "information_schema.tables" in line:
        rows = 3
        if service == "drill-db":
            rows = int(os.environ.get("FAKE_ROWS", "3"))
            if "PGDMP CONTENT" not in (d / "restored").read_text():
                rows = 0
        print(f"public.warehouse|{rows}")
    elif "pg_restore" in script:
        (d / "restored").write_bytes(sys.stdin.buffer.read())
    elif "psql" in script:
        sys.stdin.buffer.read()
    elif service == "drill-runner":
        mount = pathlib.Path(os.environ["LAB_DRILL_DIR"])
        modes = [p.stat().st_mode & 0o777 for p in (mount, mount / "target.yml")]
        (d / "modes").write_text(json.dumps(modes))
        print("  [FAIL] write-counts-rows  saw CONTENT")
        sys.exit(int(os.environ.get("FAKE_SUITE", "0")))
""".replace("CONTENT", CONTENT)


@pytest.fixture
def lab(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(f"#!{sys.executable}\n{FAKE_DOCKER}")
    docker.chmod(0o755)
    (tmp_path / "tmp").mkdir()
    return {
        "PATH": f"{bin_dir}:{Path(sys.executable).parent}:/usr/bin:/bin",
        "FAKE_DIR": str(tmp_path),
        "TMPDIR": str(tmp_path / "tmp"),
    }


def drill(tmp_path, env):
    """drill_service.py as smoke.sh calls it: (process, the record, the docker calls)."""
    p = subprocess.run(
        [sys.executable, str(LAB / "drill_service.py"), "--report-dir", str(tmp_path / "r"),
         "--", "docker", "compose"],
        env=env, capture_output=True, text=True, timeout=90,
    )  # fmt: skip
    assert (tmp_path / "r" / "drills.json").exists(), p.stderr
    doc = json.loads((tmp_path / "r" / "drills.json").read_text())
    calls = [json.loads(x) for x in (tmp_path / "calls").read_text().splitlines()]
    assert not list((tmp_path / "tmp").iterdir()), "the folder with the dump is still there"
    assert CONTENT not in p.stdout + p.stderr + json.dumps(doc)
    return p, doc["services"]["lake-catalog"]["service"], calls


def lines(calls):
    return [" ".join(args) for args, _ in calls]


def test_the_drill_dumps_restores_runs_the_suite_and_tears_down(tmp_path, lab):
    p, record, calls = drill(tmp_path, lab)
    assert p.returncode == 0, p.stderr
    assert record["verified"] and record["fingerprint_match"] and record["suite"] == "lake-catalog"
    done = lines(calls)

    def first(*words):
        return next(i for i, x in enumerate(done) if all(w in x for w in words))

    order = [
        first("stop lake-catalog"),
        first("pg_dump "),
        first("start lake-catalog"),
        first("up -d", "drill-db"),
        first("pg_restore"),
        first("up -d", "drill-runner"),
        first("conform run lake-catalog"),
        first("down --volumes"),
    ]
    assert order == sorted(order)
    # the restore runs the image that wrote the dump, by digest alone
    digest = STACK["postgres"]["image"].split("@")[1]
    assert {image for args, image in calls if "up" in args} == {f"postgres@{digest}"}
    suite = done[first("conform run")]
    assert f"HNX_ENDPOINT_LAKE_CATALOG={CATALOG}" in suite
    # one project of its own for everything that is not the dump
    drilled = [a for a, _ in calls if "-p" in a]
    assert len({a[a.index("-p") + 1] for a in drilled}) == 1
    assert all(a[a.index("-f") + 1].endswith("drill.yml") for a in drilled)


@pytest.mark.parametrize(
    ("env", "reason"),
    [
        ({"FAKE_ROWS": "2"}, "fingerprint-mismatch"),
        ({"FAKE_FAIL": "pg_restore"}, "restore-failed"),
        ({"FAKE_FAIL": "pg_dump "}, "no-dump"),
        ({"FAKE_SUITE": "1"}, "suite-failed"),
        ({"FAKE_FAIL": "down --volumes"}, "teardown-failed"),
        ({"FAKE_LEFT": "volume"}, "teardown-failed"),
    ],
)
def test_a_failure_is_recorded_and_the_drill_is_removed(tmp_path, lab, env, reason):
    p, record, calls = drill(tmp_path, {**lab, **env})
    assert p.returncode == 1 and record["failure"].startswith(f"{reason}: "), record
    started = any("up -d" in x for x in lines(calls))
    assert started == (reason != "no-dump")
    assert any("down --volumes" in x for x in lines(calls)) == started
    assert any("start lake-catalog" in x for x in lines(calls))


# ---------------------------------------------------------------- the files


def test_the_drill_has_a_network_of_its_own_and_publishes_nothing():
    assert DRILL["networks"] == {"drill": {"internal": True}}
    for name, svc in DRILL["services"].items():
        assert "ports" not in svc and "extra_hosts" not in svc and "privileged" not in svc, name
        nets = svc.get("networks", [])
        assert list(nets) == ["drill"] or svc.get("network_mode") == "service:drill-query", name
        assert svc["security_opt"] == ["no-new-privileges:true"] and svc["cap_drop"] == ["ALL"]
    assert not any(v for v in DRILL["volumes"].values()), "no volume of the stack"


def test_the_drill_runs_the_stack_s_images():
    for name, original in COPIES.items():
        image = DRILL["services"][name]["image"]
        if name == "drill-db":
            assert image.startswith("${LAB_DRILL_DB_IMAGE:?")
        else:
            assert image == STACK[original]["image"], name
    assert DRILL["services"]["drill-runner"]["image"] == STACK["broker-edge"]["image"]


def test_only_the_nightly_runs_the_drill():
    smoke = (LAB / "smoke.sh").read_text()
    assert 'python3 "$here/drill_service.py"' in smoke
    flows = ROOT / ".github" / "workflows"
    assert "--service-drill" not in (flows / "ci.yml").read_text()
    jobs = yaml.safe_load((flows / "nightly.yml").read_text())["jobs"]
    job = jobs["lab-service-drill"]
    assert job["permissions"] == {"contents": "read"}
    assert any("--service-drill" in s.get("run", "") for s in job["steps"])


def test_the_runner_can_read_what_is_mounted_into_it(tmp_path, lab):
    old = os.umask(0o077)
    try:
        drill(tmp_path, lab)
    finally:
        os.umask(old)
    assert json.loads((tmp_path / "modes").read_text()) == [0o755, 0o644]


def test_a_terminated_drill_removes_what_it_made(tmp_path, lab):
    p = subprocess.run(
        [sys.executable, str(LAB / "drill_service.py"), "--report-dir", str(tmp_path / "r"),
         "--", "docker", "compose"],
        env={**lab, "FAKE_TERM": "pg_restore"}, capture_output=True, text=True, timeout=90,
    )  # fmt: skip
    assert p.returncode == 143, p.stderr
    done = [json.loads(x)[0] for x in (tmp_path / "calls").read_text().splitlines()]
    assert any("down" in args for args in done)
    assert not list((tmp_path / "tmp").iterdir())


def test_the_drill_s_query_port_is_one_the_lab_does_not_publish():
    text = (LAB / "config" / "drill-query.properties").read_text()
    query = ENDPOINTS["lake-query"].rsplit(":", 1)[1]
    assert f"http-server.http.port={query}\n" in text
    assert int(query) not in drill_target.published_ports(LAB / "docker-compose.yml", {})
    mounted = [v.split(":") for v in DRILL["services"]["drill-query"]["volumes"]]
    (target,) = [to for source, to, *_ in mounted if source == "./config/drill-query.properties"]
    assert target.endswith("/config.properties")


@pytest.mark.parametrize(
    ("said", "reason"),
    [
        ("Error: manifest unknown", "image-gone"),
        ("Error: dial tcp: connection refused", "start-failed"),
    ],
)
def test_an_image_the_registry_no_longer_holds_is_said(tmp_path, lab, said, reason):
    p, record, _ = drill(tmp_path, {**lab, "FAKE_FAIL": "up -d", "FAKE_PULL": said})
    assert p.returncode == 1 and record["failure"].startswith(f"{reason}: "), record


def test_the_teardown_leaves_the_dumps_for_a_second_start(tmp_path, monkeypatch):
    monkeypatch.setattr(_SERVICE, "command", lambda *a, **k: "")
    work = tmp_path / "work"
    (work / "export").mkdir(parents=True)
    (work / "export" / "dump").write_text("x")
    instance = _SERVICE.Instance(["docker", "compose"], None, work)
    instance.env["LAB_DRILL_DB_IMAGE"] = "x"
    instance.mount.mkdir()
    assert instance.teardown() == []
    assert (work / "export" / "dump").exists() and not instance.mount.exists()


def test_lab_down_and_the_refusal_name_the_override():
    make = (ROOT / "Makefile").read_text().split("\nlab-down:\n", 1)[1].split("\n", 1)[0]
    assert "-f $(LAB_DIR)/server-secrets.yml down --volumes" in make
    said = (LAB / "server_secrets.py").read_text()
    assert ".env.example -f docker-compose.yml -f server-secrets.yml down --volumes" in said
