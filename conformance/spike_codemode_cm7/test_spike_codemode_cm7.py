# SPDX-License-Identifier: Apache-2.0
"""The CM-7 spike harness: its statistics, the results file's shape, the arguments the adapters
build and the host-side path of a slot (run with a bare network namespace, not gVisor)."""

import json
import subprocess
from pathlib import Path

import pytest

from conformance.protocols.codemode_executor import (
    ExecutionError,
    ExecutionResult,
    PendingCall,
)
from conformance.spike_codemode_cm7 import measure, runsc_executor, systemd_executor, wire
from conformance.spike_codemode_cm7.slot_core import SlotPaths


def test_percentile_is_nearest_rank():
    twenty = list(range(1, 21))
    assert measure.percentile(twenty, 95) == 19
    assert measure.percentile(twenty, 50) == 10
    assert measure.percentile([5.0], 95) == 5.0
    assert measure.percentile([3, 1, 2], 100) == 3
    with pytest.raises(ValueError, match="no samples"):
        measure.percentile([], 95)


def test_summarize_carries_unit_sample_size_and_extras():
    s = measure.summarize([4.0, 1.0, 3.0, 2.0], "ms", program="x")
    assert s == {"unit": "ms", "n": 4, "median": 2.5, "p95": 4.0, "min": 1.0, "max": 4.0,
                 "program": "x"}  # fmt: skip


def test_ratio_handles_missing_reference():
    assert measure.ratio(30.0, 10.0) == 3.0
    assert measure.ratio(None, 10.0) is None
    assert measure.ratio(5.0, 0) is None


def test_ops_program_compiles_and_scales():
    small, big = measure.ops_program(40), measure.ops_program(5000)
    compile(small, "p", "exec")
    assert "range(10)" in small and "range(1250)" in big


def test_the_results_file_shape(tmp_path, monkeypatch):
    out = tmp_path / "r.json"
    code = measure.main(
        ["--out", str(out), "--arms", "none,gvisor", "--runsc", "no-such-runsc-binary",
         "--skip-conformance", "--warm-n", "5", "--ops-n", "40", "--ops-reps", "2"]
    )  # fmt: skip
    assert code == 0
    doc = json.loads(out.read_text())
    assert doc["schema"] == measure.SCHEMA
    assert {"uname", "kernel", "cpu_model", "runsc"} <= set(doc["machine"])
    assert doc["config"]["warm_n"] == 5
    none = doc["arms"]["none"]["measurements"]
    for key in ("warm_run", "small_ops", "idle_memory"):
        assert none[key]["unit"] in ("ms", "MB") and none[key]["n"] >= 1, key
    assert none["warm_run"]["n"] == 5 and "p95" in none["warm_run"]
    assert none["small_ops"]["ratio_to_no_sandbox"] == 1.0
    gv = doc["arms"]["gvisor"]
    assert gv["available"] is False and gv["reason"]


def test_arm_names_are_checked():
    with pytest.raises(SystemExit):
        measure.parse(["--out", "x", "--arms", "none,bogus"])


def test_result_wire_round_trip():
    res = ExecutionResult(
        "paused",
        value=None,
        output="hi",
        pending=(PendingCall(0, "hold", "req-1", "sha256:ab"),),
    )
    assert wire.result_from_dict(json.loads(json.dumps(wire.result_to_dict(res)))) == res
    err = ExecutionResult("error", error=ExecutionError("syntax", "bad"))
    assert wire.result_from_dict(wire.result_to_dict(err)) == err
    assert wire.result_from_dict({"nonsense": 1}).error.kind == "sandbox"


# ----------------------------------------------------------- what the gVisor adapter builds
def _spec():
    return runsc_executor.oci_config(stage=Path("/stage"), run_dir=Path("/socks"))


def test_oci_spec_is_the_sandbox_the_decision_asks_for():
    spec = _spec()
    proc = spec["process"]
    assert spec["root"] == {"path": "rootfs", "readonly": True}
    assert proc["user"]["uid"] != 0 and proc["user"]["gid"] != 0
    assert proc["noNewPrivileges"] is True
    assert all(caps == [] for caps in proc["capabilities"].values()) and proc["capabilities"]
    assert "network" in [n["type"] for n in spec["linux"]["namespaces"]]
    assert not any("path" in n for n in spec["linux"]["namespaces"])  # no joined host namespace
    mounts = {m["destination"]: m for m in spec["mounts"]}
    assert mounts["/tmp"]["type"] == "tmpfs"
    writable = [d for d, m in mounts.items() if m["type"] == "bind" and "ro" not in m["options"]]
    assert writable == []  # every bind is read-only; the only writable mount is the tmpfs
    assert set(mounts) == {"/proc", "/tmp", "/usr", "/opt/hnx", "/run/hnx"}
    res = spec["linux"]["resources"]
    assert res["memory"]["limit"] > 0 and res["pids"]["limit"] > 0 and res["cpu"]["quota"] > 0
    assert proc["env"] and not any("TOKEN" in e.upper() for e in proc["env"])


def test_oci_spec_is_json_and_names_the_server_with_sandbox_paths():
    spec = json.loads(json.dumps(_spec()))
    assert spec["process"]["args"][-3:] == [
        "/opt/hnx/sandbox_server.py", "/run/hnx/ctl.sock", "/run/hnx/broker.sock"
    ]  # fmt: skip


def test_runsc_arguments():
    flags = runsc_executor.runsc_args("/opt/runsc", "/state")
    assert flags[:2] == ["/opt/runsc", "--root=/state"]
    assert "--network=none" in flags and "--host-uds=open" in flags
    assert "--ignore-cgroups" not in flags
    assert "--ignore-cgroups" in runsc_executor.runsc_args("r", "/s", cgroups=False)
    assert runsc_executor.run_args(flags, "/b", "c1") == [
        *flags,
        "run",
        "--bundle=/b",
        "--detach",
        "c1",
    ]
    assert runsc_executor.kill_args(flags, "c1")[-3:] == ["kill", "c1", "KILL"]
    assert runsc_executor.delete_args(flags, "c1")[-3:] == ["delete", "--force", "c1"]


def test_systemd_arguments():
    paths = SlotPaths(Path("/r"), Path("/r/stage"), Path("/r/s/ctl.sock"), Path("/r/s/b.sock"))
    args = systemd_executor.systemd_run_args("unit-1", paths)
    props = {args[i + 1] for i, a in enumerate(args) if a == "--property"}
    for want in ("PrivateNetwork=yes", "PrivatePIDs=yes", "NoNewPrivileges=yes",
                 "SystemCallFilter=@system-service", "CapabilityBoundingSet=", "DynamicUser=yes",
                 "ProtectSystem=strict"):  # fmt: skip
        assert want in props, want
    assert "--unit=unit-1" in args and args[-1] == "/r/s/b.sock"


# ----------------------------------------------------------- the host side, end to end
def _unshare_works() -> bool:
    return (
        subprocess.run(["unshare", "-Urn", "true"], capture_output=True, check=False).returncode
        == 0
    )


@pytest.mark.skipif(not _unshare_works(), reason="no unprivileged namespaces here")
def test_three_checks_through_the_relay_in_a_network_namespace():
    from conformance.suites.codemode_executor import SUITE
    from homelabnext.conform.core import run_checks

    only = ["broker-call-roundtrip", "no-network-but-broker", "pending-pauses-the-run",
            "oversized-program-refused"]  # fmt: skip
    got = run_checks(SUITE, systemd_executor.make_unshare_executor, only=only)
    assert [(r.check, r.ok, r.evidence) for r in got] == [(c, True, "ok") for c in only]
