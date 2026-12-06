# SPDX-License-Identifier: Apache-2.0
"""Unit tests for pure Docker container crash triage."""

import json
from pathlib import Path

from homelabnext.container_triage import diagnose_container

FIXTURE = Path(__file__).parents[1] / "fixtures" / "container-triage" / "query-engine-inspect.json"
METASPACE_LOG = "Terminating due to java.lang.OutOfMemoryError: Metaspace"


def inspect(
    *, exit_code=1, restart_count=3, oom_killed=False, health=None, running=False, memory=0
):
    state = {"ExitCode": exit_code, "OOMKilled": oom_killed, "Running": running}
    if health:
        state["Health"] = {"Status": health}
    return {
        "RestartCount": restart_count,
        "State": state,
        "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}, "Memory": memory},
    }


def test_query_engine_metaspace_replay():
    result = diagnose_container(json.loads(FIXTURE.read_text()), METASPACE_LOG)
    assert result["class"] == "jvm_oom_metaspace"
    assert result["confidence"] == "high"
    assert "metaspace" in result["suggested_change"].lower()
    assert result["facts"]["oom_killed"] is False
    assert result["facts"]["memory_limit_bytes"] == 20 * 1024**3
    assert result["evidence"] == [METASPACE_LOG]


def test_jvm_heap_oom():
    assert (
        diagnose_container(inspect(), "java.lang.OutOfMemoryError: Java heap space")["class"]
        == "jvm_oom_heap"
    )


def test_jvm_other_oom():
    assert (
        diagnose_container(inspect(), "java.lang.OutOfMemoryError: Direct buffer memory")["class"]
        == "jvm_oom_other"
    )


def test_container_oom_killed():
    result = diagnose_container(
        inspect(exit_code=137, oom_killed=True, memory=1024), "process stopped"
    )
    assert result["class"] == "oom_killed"
    assert result["confidence"] == "high"


def test_dependency_refused():
    assert (
        diagnose_container(inspect(), "startup failed: connection refused")["class"]
        == "dependency_refused"
    )
    assert (
        diagnose_container(inspect(), "lookup database: name or service not known")["class"]
        == "dependency_refused"
    )
    assert diagnose_container(inspect(), "no route to host")["class"] == "dependency_refused"


def test_port_in_use():
    assert (
        diagnose_container(inspect(), "listen tcp :8080: bind: address already in use")["class"]
        == "port_in_use"
    )


def test_permission_denied():
    assert (
        diagnose_container(inspect(), "open /data/file: permission denied")["class"]
        == "permission_denied"
    )


def test_config_error():
    assert diagnose_container(inspect(), "YAML parse error at startup")["class"] == "config_error"
    assert (
        diagnose_container(inspect(), "required environment variable missing")["class"]
        == "config_error"
    )


def test_disk_full():
    assert (
        diagnose_container(inspect(), "write failed: no space left on device")["class"]
        == "disk_full"
    )


def test_healthcheck_failing_without_crash():
    result = diagnose_container(
        inspect(exit_code=0, health="unhealthy", running=True), "healthcheck probe failed"
    )
    assert result["class"] == "healthcheck_failing_not_crashing"


def test_clean_exit_restart_loop():
    result = diagnose_container(inspect(exit_code=0, restart_count=4), "normal shutdown")
    assert result["class"] == "clean_exit_restart_loop"
    assert result["confidence"] == "medium"


def test_unknown():
    result = diagnose_container(inspect(), "ordinary output")
    assert result["class"] == "unknown"
    assert result["confidence"] == "low"
    assert result["needs_human"] is True


def test_precedence_and_also_matched():
    result = diagnose_container(inspect(exit_code=137, oom_killed=True, memory=512), METASPACE_LOG)
    assert result["class"] == "jvm_oom_metaspace"
    assert result["also_matched"] == ["oom_killed"]

    clean_exit = diagnose_container(inspect(exit_code=0, oom_killed=True), "normal shutdown")
    assert clean_exit["class"] == "oom_killed"
    assert "clean_exit_restart_loop" not in clean_exit.get("also_matched", [])

    killed_and_permission = diagnose_container(
        inspect(oom_killed=True), "permission denied while shutting down"
    )
    assert killed_and_permission["class"] == "oom_killed"


def test_evidence_redacts_credentials_and_is_bounded():
    line = "permission denied Authorization: Bearer fakeBearerToken987 password=hunter2 secret=fakeSecret token=fakeToken"
    result = diagnose_container(inspect(), line)
    evidence = "\n".join(result["evidence"])
    assert "[REDACTED]" in evidence
    for secret in ("fakeBearerToken987", "hunter2", "fakeSecret", "fakeToken"):
        assert secret not in evidence
    assert all(len(item) <= 300 for item in result["evidence"])
    many = diagnose_container(inspect(), "\n".join(["permission denied"] * 8))
    assert len(many["evidence"]) <= 5


def test_missing_or_partial_inspect_is_unknown_without_raising():
    for data in ({}, {"State": {}}, None, []):
        result = diagnose_container(data, "ordinary output")
        assert result["class"] == "unknown"
        assert result["confidence"] == "low"


def test_inspect_env_and_command_secrets_never_escape():
    data = inspect()
    data["Config"] = {
        "Env": ["TOKEN=inspect-secret-value"],
        "Cmd": ["--password", "inspect-secret-value"],
    }
    serialized = json.dumps(diagnose_container(data, "ordinary output"))
    assert "inspect-secret-value" not in serialized
    assert "TOKEN" not in serialized
    assert "--password" not in serialized
