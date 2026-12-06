# SPDX-License-Identifier: Apache-2.0
"""hnx_misp.py `files` runs as root and extracts into a directory the misp-core container owns: a
link left at an intermediate component must be refused, never followed (CWE-59)."""

from __future__ import annotations

import importlib.util
import io
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules/misp/roles/misp/files/hnx_misp.py"


def load():
    spec = importlib.util.spec_from_file_location("hnx_misp", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_tar(path, members):
    with tarfile.open(path, "w:") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def test_extracts_event_directories_as_before(tmp_path):
    mod = load()
    dest = tmp_path / "files"
    dest.mkdir()
    make_tar(tmp_path / "f.tar", {"files/1234/5678": b"attachment"})
    out = mod.files({"tar": str(tmp_path / "f.tar"), "dest": str(dest)})
    assert out == {"listed": 1, "found": 1}
    assert (dest / "1234" / "5678").read_bytes() == b"attachment"


def test_a_planted_directory_symlink_is_not_followed(tmp_path):
    mod = load()
    dest = tmp_path / "files"
    dest.mkdir()
    outside = tmp_path / "cron.d"
    outside.mkdir()
    (dest / "1234").symlink_to(outside)
    make_tar(tmp_path / "f.tar", {"files/1234/5678": b"* * * * * root id\n"})
    with pytest.raises(OSError):
        mod.files({"tar": str(tmp_path / "f.tar"), "dest": str(dest)})
    assert list(outside.iterdir()) == []


def test_a_planted_symlink_below_the_event_directory_is_not_followed(tmp_path):
    mod = load()
    dest = tmp_path / "files"
    (dest / "1234").mkdir(parents=True)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (dest / "1234" / "sub").symlink_to(outside)
    make_tar(tmp_path / "f.tar", {"files/1234/sub/9": b"x"})
    with pytest.raises(OSError):
        mod.files({"tar": str(tmp_path / "f.tar"), "dest": str(dest)})
    assert list(outside.iterdir()) == []
