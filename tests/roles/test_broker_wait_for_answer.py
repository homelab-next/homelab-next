# SPDX-License-Identifier: Apache-2.0
"""The broker role waits for the broker's answer, not for its socket file (ADR-0044 step 4)."""

from __future__ import annotations

import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
TASKS = ROOT / "ansible" / "roles" / "broker" / "tasks" / "main.yml"


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="a Unix socket")
def test_a_socket_file_a_killed_broker_left_is_not_an_answer():
    tasks = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
    task = next(t for t in tasks if t["name"] == "Wait for the broker to answer on its socket")
    _python, flag, script, target = task["ansible.builtin.command"]["argv"]
    assert (flag, target) == ("-c", "{{ broker_socket }}")
    assert task["until"] == "ansible_check_mode or (broker_answer.rc == 0)"
    home = Path(tempfile.mkdtemp(prefix="hnx-s-"))  # a socket's path is limited
    try:
        path = str(home / "b.sock")

        def ask() -> int:
            argv = [sys.executable, "-c", script, path]
            return subprocess.run(argv, capture_output=True, timeout=30).returncode

        server = socket.socket(socket.AF_UNIX)
        server.bind(path)
        server.listen()
        server.close()
        assert Path(path).is_socket() and ask() != 0

        Path(path).unlink()
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(path)
            server.listen()

            def answer() -> None:
                conn, _ = server.accept()
                with conn:
                    conn.recv(1024)
                    conn.sendall(b'{"ok": false}\n')

            thread = threading.Thread(target=answer, daemon=True)
            thread.start()
            assert ask() == 0
            thread.join(5)
    finally:
        shutil.rmtree(home, ignore_errors=True)
