# SPDX-License-Identifier: Apache-2.0
"""What the Gitea restore writes is for the container's user alone, the database above all."""

from __future__ import annotations

import importlib.util
import io
import os
import zipfile
from pathlib import Path

HELPER = Path(__file__).resolve().parents[2] / "modules/gitea/roles/gitea/files/gitea_restore.py"


def _helper():
    spec = importlib.util.spec_from_file_location("gitea_restore_modes", HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_restored_files_are_readable_by_their_owner_only(tmp_path, monkeypatch):
    dump = io.BytesIO()
    with zipfile.ZipFile(dump, "w") as z:
        z.writestr("repos/alpha/one.git/HEAD", "ref: refs/heads/main\n")
        z.writestr("data/avatars/a", "x")
    dump.seek(0)
    old = tmp_path / "gitea.db"
    old.write_bytes(b"before")
    monkeypatch.chdir(tmp_path)
    before = os.umask(0)  # the mode asked for, not what a strict umask makes of it
    try:
        _helper().place(
            tmp_path,
            dump,
            io.BytesIO(b"after"),
            {"counts": {"repos": 1}},
            "20261001T000000Z",
            False,
        )
    finally:
        os.umask(before)
    assert old.read_bytes() == b"after"
    files = [old, tmp_path / "git/repositories/alpha/one.git/HEAD", tmp_path / "avatars/a"]
    assert {str(f.relative_to(tmp_path)): f.stat().st_mode & 0o777 for f in files} == {
        str(f.relative_to(tmp_path)): 0o600 for f in files
    }
