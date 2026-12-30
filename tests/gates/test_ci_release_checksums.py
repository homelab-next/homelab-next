# SPDX-License-Identifier: Apache-2.0
"""A release page has no folders: its SHA256SUMS names bare files, so one `sha256sum -c` in the
folder of a download checks them."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
RELEASE = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())


@pytest.mark.requires_tool("bash", "sha256sum")
def test_the_published_checksums_check_a_flat_download(tmp_path):
    (step,) = [s for s in RELEASE["jobs"]["build"]["steps"] if s.get("name") == "checksums"]
    build, download = tmp_path / "build", tmp_path / "download"
    download.mkdir()
    for name in ("dist/pkg.whl", "dist/pkg.tar.gz", "sbom/pkg.cdx.json"):
        (build / name).parent.mkdir(parents=True, exist_ok=True)
        (build / name).write_text(name)
        shutil.copy(build / name, download)
    subprocess.run(["bash", "-c", step["run"]], cwd=build, check=True, capture_output=True)
    shutil.copy(build / "SHA256SUMS", download)

    def check() -> int:
        cmd = ["sha256sum", "--strict", "-c", "SHA256SUMS"]
        return subprocess.run(cmd, cwd=download, capture_output=True).returncode

    assert len((download / "SHA256SUMS").read_text().splitlines()) == 3
    assert check() == 0
    (download / "pkg.whl").write_text("changed")
    assert check() != 0
