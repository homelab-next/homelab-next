# SPDX-License-Identifier: Apache-2.0
"""The trivy role's weekly scan of pinned images no container runs: off by default, written and removed by its
settings; the script against a fake scanner; and its snapshot as the sender makes it."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import subprocess
from pathlib import Path

from rolerun import calls, fake, last_run_vars, logging_fake, run_cases, run_role

ROLE = Path(__file__).resolve().parents[2] / "ansible" / "roles" / "trivy"
DIGEST = "a" * 64
GOOD = f"registry.example.test/team/tool:1.0@sha256:{DIGEST}"
SECRET = {"HNX_SECRET_TRIVY_KEY": "k-example-0123456789abcdef"}
REFUSED = f"registry.example.test/team/limited@sha256:{DIGEST}"
DROPPED = f"registry.example.test/team/dropped@sha256:{DIGEST}"
# writes a report, except for an image whose name says the registry refuses it or drops its first transfer
TRIVY = r"""
import json, sys
args = sys.argv[1:]
open(LOG, "a").write(" ".join(args) + "\n")
if "limited" in args[-1]:
    sys.exit("TOOMANYREQUESTS: 429")
if "dropped" in args[-1] and open(LOG).read().count(args[-1]) == 1:
    sys.exit("stream error: INTERNAL_ERROR; received from peer")
out = args[args.index("--output") + 1]
found = [{"VulnerabilityID": "CVE-2099-0001", "PkgName": "example-lib", "InstalledVersion": "1", "Severity": "HIGH"}]
json.dump({"ArtifactName": args[-1], "Results": [{"Vulnerabilities": found}]}, open(out, "w"))
"""


def _sender():
    path = ROLE / "files" / "trivy-intake-send.py"
    loader = importlib.machinery.SourceFileLoader("trivy_intake_send_pinned", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def role_vars(tmp_path: Path, **more) -> dict:
    (tmp_path / "units").mkdir(exist_ok=True)
    cli = fake(tmp_path / "trivy-cli", TRIVY.replace("LOG", repr(str(tmp_path / "trivy.log"))))
    return {
        "trivy_unit_dir": str(tmp_path / "units"),
        "trivy_script": str(tmp_path / "bin" / "scan"),
        "trivy_state_dir": str(tmp_path / "state"),
        "trivy_systemctl_cli": logging_fake(tmp_path, "systemctl"),
        "trivy_severity": "HIGH",
        "trivy_cli": cli,
        "trivy_intake_script": str(tmp_path / "bin" / "intake-send"),
        "trivy_intake_config": str(tmp_path / "etc" / "trivy-intake.conf"),
        **last_run_vars(tmp_path, "trivy"),
        **more,
    }


def config(tmp_path: Path, v: dict) -> None:
    r = run_role(tmp_path, "trivy", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr


def scan(tmp_path: Path) -> subprocess.CompletedProcess:
    script = tmp_path / "bin" / "trivy-scan-pinned"
    return subprocess.run(["sh", str(script)], capture_output=True, text=True)


def test_off_by_default_on_with_a_list_and_gone_again(tmp_path):
    v = role_vars(tmp_path)
    config(tmp_path, v)
    assert not list((tmp_path / "units").glob("hnx-trivy-pinned.*"))
    assert not any("pinned" in c for c in calls(tmp_path))

    config(tmp_path, {**v, "trivy_pinned_refs": [GOOD]})
    service = (tmp_path / "units" / "hnx-trivy-pinned.service").read_text()
    assert (
        "--job timer:trivy/pinned-images" in service and "--images-only" not in service
    )  # no intake: no sender
    assert (
        "OnCalendar=Sun *-*-* 10:40:00 UTC\n"
        in (tmp_path / "units" / "hnx-trivy-pinned.timer").read_text()
    )
    assert GOOD in (tmp_path / "state" / "pinned-images.list").read_text().splitlines()
    assert "systemctl enable --now hnx-trivy-pinned.timer" in calls(tmp_path)

    intake = {
        "trivy_intake_url": "https://intake.example.test/in",
        "trivy_intake_key_ref": "secret:trivy/key",
    }
    r = run_role(
        tmp_path, "trivy", "config", {**v, **intake, "trivy_pinned_refs": [GOOD]}, env=SECRET
    )
    assert r.returncode == 0, r.stdout + r.stderr
    service = (tmp_path / "units" / "hnx-trivy-pinned.service").read_text()
    assert (
        f"--state {tmp_path / 'state' / 'pinned'} --host pinned-images --images-only\n" in service
    )

    record = tmp_path / "last-run" / "timer%3Atrivy%2Fpinned-images.json"
    record.write_text("{}")
    config(tmp_path, v)
    assert not list((tmp_path / "units").glob("hnx-trivy-pinned.*")) and not record.exists()
    assert not (tmp_path / "bin" / "trivy-scan-pinned").exists()
    assert "systemctl disable --now hnx-trivy-pinned.timer" in calls(tmp_path)


def test_an_image_that_cannot_be_read_is_not_scanned_and_never_clean(tmp_path):
    images = tmp_path / "images.list"
    images.write_text(f"# kept by another job\n{REFUSED}\n--insecure\n{DROPPED}\n{GOOD}\n")
    config(tmp_path, role_vars(tmp_path, trivy_pinned_refs_file=str(images)))
    r = scan(tmp_path)
    assert r.returncode == 0 and "not an image reference by digest: --insecure" in r.stderr, (
        r.stderr
    )
    state = tmp_path / "state" / "pinned"
    assert (state / "last-run").read_text() == "1\n"
    assert (state / "images" / "failed").read_text() == f"{REFUSED}\n"
    runs = (tmp_path / "trivy.log").read_text().splitlines()
    assert all("--image-src remote --cache-backend memory" in run for run in runs)
    # what failed is tried once more, after all the others
    assert [run.split()[-1] for run in runs] == [REFUSED, DROPPED, GOOD, REFUSED, DROPPED]
    assert not (state / "again").exists()

    send = _sender()
    doc = send.snapshot(state, "pinned-images", images_only=True)
    # no root filesystem and no kernel: only the image that was not read is missing
    assert doc["not_scanned"] == [REFUSED] and doc["running_kernel"] == ""
    assert sorted(f["image"] for f in doc["findings"]) == sorted([DROPPED, GOOD])


def test_no_list_and_no_time_left_are_not_clean_scans(tmp_path):
    images = tmp_path / "images.list"
    v = role_vars(tmp_path, trivy_pinned_refs_file=str(images))
    config(tmp_path, v)
    state = tmp_path / "state" / "pinned"
    r = scan(tmp_path)
    assert r.returncode == 1 and not (state / "last-run").exists() and "cannot be read" in r.stderr

    images.write_text(f"{GOOD}\n")
    script = tmp_path / "bin" / "trivy-scan-pinned"
    script.write_text(script.read_text().replace("+ 7200))", "+ 0))"))
    scan(tmp_path)
    assert (state / "images" / "failed").read_text() == f"{GOOD}\n" and (
        state / "last-run"
    ).read_text() == "1\n"
    assert not (tmp_path / "trivy.log").exists()


def test_refused_settings(tmp_path):
    v = role_vars(tmp_path)
    cases = (
        {"trivy_pinned_refs": ["registry.example.test/team/tool:1.0"]},
        {"trivy_pinned_refs": [GOOD], "trivy_pinned_refs_file": "/etc/images.list"},
        {"trivy_pinned_refs_file": "images.list"},
        {"trivy_pinned_host": "host-01", "trivy_intake_host": "host-01"},
    )
    results = run_cases(tmp_path, "trivy", "config", v, [{**v, **c} for c in cases])
    assert all(failed and "Pinned images:" in message for failed, message in results), results
