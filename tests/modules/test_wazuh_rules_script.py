# SPDX-License-Identifier: Apache-2.0
"""hnx_wazuh_rules.py runs as root over a directory the manager container writes: a planted link
or FIFO under etc/rules must never be read through (CWE-59)."""

from __future__ import annotations

import importlib.util
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules/wazuh/roles/wazuh/files/hnx_wazuh_rules.py"


def load():
    spec = importlib.util.spec_from_file_location("hnx_wazuh_rules", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tree(tmp_path):
    stage, etc, prev = tmp_path / "stage", tmp_path / "etc", tmp_path / "prev"
    for kind in ("rules", "decoders"):
        (stage / kind).mkdir(parents=True)
        (etc / kind).mkdir(parents=True)
    (stage / "rules" / "a.xml").write_text("<group name='a'/>\n")
    return stage, etc, prev


def test_planted_symlink_is_not_copied_or_restored(tmp_path, monkeypatch):
    mod = load()
    stage, etc, prev = _tree(tmp_path)
    secret = tmp_path / "root-ca.key"
    secret.write_text("TOP-SECRET-KEY-MATERIAL\n")
    (etc / "rules" / "hnx-loot.xml").symlink_to(secret)
    # the configuration test fails, which sends the previous set back through _restore
    monkeypatch.setattr(
        mod, "_exec", lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "refused")
    )
    code, _ = mod.sync(stage, etc, "/x/compose.yml", prev, False, wait=0)
    assert code == 1
    for root in (etc, prev):
        for f in root.rglob("*"):
            if f.is_file():
                assert b"TOP-SECRET" not in f.read_bytes(), f
    assert secret.read_text() == "TOP-SECRET-KEY-MATERIAL\n"


def test_fifo_under_etc_rules_does_not_hang(tmp_path, monkeypatch):
    mod = load()
    stage, etc, prev = _tree(tmp_path)
    os.mkfifo(etc / "rules" / "hnx-pipe.xml")
    monkeypatch.setattr(
        mod, "_exec", lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "refused")
    )
    code, _ = mod.sync(stage, etc, "/x/compose.yml", prev, False, wait=0)
    assert code == 1
    assert mod.installed(etc) == {} or "rules/hnx-pipe.xml" not in mod.installed(etc)


def test_symlinked_rules_directory_is_refused(tmp_path):
    mod = load()
    _, etc, _ = _tree(tmp_path)
    (etc / "rules").rmdir()
    (etc / "rules").symlink_to(tmp_path)
    with pytest.raises(mod.Refused):
        mod.installed(etc)


def test_the_manager_has_a_fixed_host_name():
    """Its own events carry the host name: a container id would be a new host after every new container."""
    root = Path(__file__).resolve().parents[2]
    text = (root / "modules/wazuh/roles/wazuh/tasks/app.yml").read_text(encoding="utf-8")
    assert "hostname: wazuh-manager\n" in text
