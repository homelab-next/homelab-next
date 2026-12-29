# SPDX-License-Identifier: Apache-2.0
"""The media role's encoding.xml editor runs as root over a file the container controls: it must not
follow a link or block on a FIFO, and must not write through the path it read (CWE-59/367)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
VARS = ROOT / "modules/media/roles/media/vars/main.yml"
SCRIPT = yaml.safe_load(VARS.read_text())["media_encoding_script"]
XML = "<?xml version='1.0'?>\n<EncodingOptions>\n</EncodingOptions>"


def edit(path, mode="on", throttling="true", action="write"):
    args = [str(path), mode, "/tmp/tc", "180", "720", throttling, action]
    return subprocess.run(
        [sys.executable, "-I", "-c", SCRIPT, *args],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def test_a_symlinked_encoding_xml_is_refused_and_its_target_untouched(tmp_path):
    target = tmp_path / "ld.so.preload"
    target.write_text(XML)
    link = tmp_path / "encoding.xml"
    link.symlink_to(target)
    r = edit(link)
    assert r.returncode == 3, r.stderr
    assert target.read_text() == XML
    assert link.is_symlink()


def test_a_fifo_is_refused_without_blocking(tmp_path):
    fifo = tmp_path / "encoding.xml"
    os.mkfifo(fifo)
    assert edit(fifo).returncode == 3


def test_a_symlinked_directory_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "encoding.xml").write_text(XML)
    (tmp_path / "cfg").symlink_to(real)
    assert edit(tmp_path / "cfg" / "encoding.xml").returncode == 3
    assert (real / "encoding.xml").read_text() == XML


def test_a_normal_edit_replaces_the_file_atomically_and_keeps_its_mode(tmp_path):
    f = tmp_path / "encoding.xml"
    f.write_text(XML)
    f.chmod(0o640)
    before = f.stat().st_ino
    r = edit(f)
    assert r.returncode == 0 and r.stdout.strip() == "changed", r.stderr
    assert "<EnableThrottling>true</EnableThrottling>" in f.read_text()
    assert (f.stat().st_mode & 0o777) == 0o640
    assert f.stat().st_ino != before
    assert [p.name for p in tmp_path.iterdir()] == ["encoding.xml"]
    assert edit(f).stdout.strip() == "ok"


def test_throttling_false_writes_false_with_the_tmpfs_on_and_off(tmp_path):
    f = tmp_path / "encoding.xml"
    for mode in ("on", "off"):
        f.write_text(XML)
        assert edit(f, mode, "false").stdout.strip() == "changed"
        assert "<EnableThrottling>false</EnableThrottling>" in f.read_text()
        assert edit(f, mode, "false").stdout.strip() == "ok"
    f.write_text(XML)
    assert edit(f, "off", "true").stdout.strip() == "ok"  # off and true: the server's setting stays
    assert f.read_text() == XML


@pytest.mark.parametrize(
    ("mode", "throttling", "now", "want"),
    [
        ("on", "true", "true", "ok"),
        ("on", "true", "false", "restart"),
        ("on", "false", "true", "restart"),
        ("on", "false", None, "restart"),
        ("off", "false", "true", "restart"),
        ("off", "false", "false", "ok"),
        ("off", "true", "false", "ok"),
    ],
)
def test_check_says_when_the_value_changes_and_writes_nothing(
    tmp_path, mode, throttling, now, want
):
    f = tmp_path / "encoding.xml"
    element = f"  <EnableThrottling>{now}</EnableThrottling>\n" if now else ""
    body = XML.replace("</EncodingOptions>", element + "</EncodingOptions>")
    f.write_text(body)
    r = edit(f, mode, throttling, "check")
    assert r.returncode == 0 and r.stdout.strip() == want, r.stderr
    assert f.read_text() == body
