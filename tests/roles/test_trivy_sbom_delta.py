# SPDX-License-Identifier: Apache-2.0
"""The trivy role's package comparison: what is new, gone or changed since the last scan (synthetic
reports only), and the cases where it must not claim a removal."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest
from rolerun import logging_fake, run_role
from test_trivy_intake import role_vars

ROLE = Path(__file__).resolve().parents[2] / "ansible" / "roles" / "trivy"


def _load():
    loader = importlib.machinery.SourceFileLoader(
        "trivy_sbom_delta", str(ROLE / "files" / "trivy-sbom-delta.py")
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


delta = _load()


def report(artifact: str, **packages: str) -> dict:
    listed = [{"Name": name, "Version": version} for name, version in packages.items()]
    return {"ArtifactName": artifact, "Results": [{"Type": "debian", "Packages": listed}]}


def scan(state: Path, rootfs: dict | None, images: dict[str, dict] | None = None, failed=()):
    """One night's scan as the scan script leaves it."""
    (state / "images").mkdir(parents=True, exist_ok=True)
    for old in (state / "images").iterdir():
        old.unlink()
    if rootfs is not None:
        (state / "rootfs.json").write_text(json.dumps(rootfs))
    for name, doc in (images or {}).items():
        (state / "images" / f"{name}.json").write_text(json.dumps(doc))
    if failed:
        (state / "images" / "failed").write_text("".join(f"{x}\n" for x in failed))
    (state / "last-run").write_text("0\n")


def run(state: Path, capsys) -> list[dict]:
    assert delta.main(["--state", str(state), "--host", "host-01"]) == 0
    out = capsys.readouterr().out.splitlines()
    return [json.loads(x.removeprefix("sbom-delta ")) for x in out]


def test_the_first_scan_is_a_baseline_and_an_unchanged_one_says_it_compared(tmp_path, capsys):
    scan(tmp_path, report("/", a="1"))
    assert run(tmp_path, capsys) == [
        {
            "host": "host-01",
            "event": "target",
            "target": "rootfs",
            "state": "baseline",
            "packages": 1,
        }
    ]
    scan(tmp_path, report("/", a="1"))
    (only,) = run(tmp_path, capsys)
    assert (only["state"], only["new"], only["gone"], only["changed"]) == ("compared", 0, 0, 0)


def test_new_gone_and_changed_packages_are_one_line_each(tmp_path, capsys):
    scan(tmp_path, report("/", a="1", b="1"))
    run(tmp_path, capsys)
    scan(tmp_path, report("/", a="2", c="1"))
    head, *packages = run(tmp_path, capsys)
    assert (head["new"], head["gone"], head["changed"]) == (1, 1, 1)
    assert [(p["change"], p["package"], p["from"], p["to"]) for p in packages] == [
        ("changed", "a", ["1"], ["2"]),
        ("gone", "b", ["1"], []),
        ("new", "c", [], ["1"]),
    ]


def test_an_image_upgrade_reads_as_changed_packages_and_a_stopped_image_as_gone(tmp_path, capsys):
    old = "registry.example.com/app:1@sha256:" + "a" * 64
    scan(tmp_path, report("/"), {"app": report(old, lib="1"), "db": report("db:1", pg="1")})
    run(tmp_path, capsys)
    scan(tmp_path, report("/"), {"app2": report("registry.example.com/app:2", lib="2")})
    lines = run(tmp_path, capsys)
    by_target = {x["target"]: x for x in lines if x["event"] == "target"}
    assert by_target["registry.example.com/app"]["changed"] == 1
    assert by_target["db"]["state"] == "gone"


def test_what_the_scan_did_not_cover_is_never_reported_gone(tmp_path, capsys):
    scan(tmp_path, report("/", a="1"), {"app": report("app:1", lib="1")})
    run(tmp_path, capsys)
    # the root filesystem scan and the image both failed: the old rootfs.json is still on disk
    scan(tmp_path, None, failed=["rootfs", "app:1"])
    lines = run(tmp_path, capsys)
    assert {(x["target"], x["state"]) for x in lines} >= {
        ("rootfs", "not_scanned"),
        ("app", "not_scanned"),
    }
    assert not [x for x in lines if x["event"] == "package"]
    # the earlier list was kept: the next good scan compares with it
    scan(tmp_path, report("/", a="2"), {"app": report("app:1", lib="1")})
    assert [x["package"] for x in run(tmp_path, capsys) if x["event"] == "package"] == ["a"]


def test_a_report_without_a_package_list_is_not_scanned(tmp_path, capsys):
    scan(tmp_path, report("/", a="1"))
    run(tmp_path, capsys)
    scan(tmp_path, {"Results": []})
    (only,) = run(tmp_path, capsys)
    assert only["state"] == "not_scanned"


def test_many_changes_are_counted_and_all_kept_in_the_file(tmp_path, capsys):
    scan(tmp_path, report("/", a="1"))
    run(tmp_path, capsys)
    many = {f"p{n:04}": "1" for n in range(delta.MAX_LINES + 5)}
    scan(tmp_path, report("/", a="1", **many))
    head, *packages = run(tmp_path, capsys)
    assert (head["new"], head["not_listed"], len(packages)) == (205, 5, delta.MAX_LINES)
    kept = json.loads((tmp_path / "sbom-delta.json").read_text())
    assert len(kept["targets"][0]["changes"]) == 205


def test_a_scan_that_did_not_finish_writes_nothing_and_fails_nothing(tmp_path, capsys):
    assert delta.main(["--state", str(tmp_path)]) == 0
    assert "did not finish" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def test_the_role_installs_it_and_the_service_runs_it(tmp_path):
    r = run_role(tmp_path, "trivy", "config", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    script = tmp_path / "bin" / "sbom-delta"
    assert script.stat().st_mode & 0o777 == 0o750
    unit = (tmp_path / "units" / "hnx-trivy.service").read_text()
    assert f"ExecStartPost=-{script} --state {tmp_path / 'state'}" in unit


def test_an_engine_that_cannot_be_asked_or_a_broken_report_removes_no_image(tmp_path, capsys):
    both = {"app": report("registry.example.com/app:1", lib="1"), "db": report("db:1", pg="1")}
    scan(tmp_path, report("/", a="1"), both)
    run(tmp_path, capsys)
    scan(tmp_path, report("/", a="1"))
    (tmp_path / "images" / "unlisted").write_text("docker\n")
    states = {x["target"]: x["state"] for x in run(tmp_path, capsys)}
    assert states == {
        "db": "not_scanned",
        "registry.example.com/app": "not_scanned",
        "rootfs": "compared",
    }
    scan(tmp_path, report("/", a="1"), {"db": both["db"]})
    (tmp_path / "images" / "registry.example.com_app_1.json").write_text('{"Results": [')
    states = {x["target"]: x["state"] for x in run(tmp_path, capsys)}
    assert states == {
        "db": "compared",
        "registry.example.com/app": "not_scanned",
        "rootfs": "compared",
    }
    # both lists survived: the next good scan compares, it does not start again
    scan(tmp_path, report("/", a="1"), both)
    assert {x["state"] for x in run(tmp_path, capsys)} == {"compared"}


@pytest.mark.parametrize(("engine_rc", "listed"), [(1, False), (0, True)])
def test_the_scan_script_says_when_it_could_not_ask_the_engine(tmp_path, engine_rc, listed):
    v = role_vars(
        tmp_path,
        trivy_scan_containers=True,
        trivy_sbom=False,
        trivy_cli=logging_fake(tmp_path, "trivy"),
    )
    assert run_role(tmp_path, "trivy", "config", v).returncode == 0
    fakes = tmp_path / "path"
    fakes.mkdir()
    for engine in ("docker", "podman"):  # both: a machine may have a real one on /usr/bin
        (fakes / engine).write_text(f"#!/bin/sh\nexit {engine_rc}\n")
        (fakes / engine).chmod(0o755)
    env = {"PATH": f"{fakes}:/usr/bin:/bin"}
    done = subprocess.run(
        [str(tmp_path / "bin" / "scan")], env=env, check=True, capture_output=True, text=True
    )
    state = tmp_path / "state"
    assert (state / "images" / "unlisted").exists() is not listed
    # the service fails the job on a last-run that is not 0: images nobody looked at are no good scan
    assert (state / "last-run").read_text().strip() == ("0" if listed else "1")
    assert ("docker could not list its containers" in done.stderr) is not listed
