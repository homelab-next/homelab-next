# SPDX-License-Identifier: Apache-2.0
"""The files the role copies to a host are all the scanner needs there (role config_leak_scan).

The role's own list is laid out in an empty folder and the scanner run from it with the role's own
arguments, in an interpreter that sees no installed package and no checkout (``-I -S``)."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCAN = ROOT / "ansible" / "roles" / "config_leak_scan" / "tasks" / "scan.yml"
# built in parts: whole, it is a hit of the scanner itself
PEM = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nfake\n-----END OPENSSH " + "PRIVATE KEY-----\n"


def _tasks(tasks):
    for task in tasks:
        yield task
        yield from _tasks(task.get("block", []))


def _lay_out(tmp_path):
    """The host's copy of the scanner, and the command line the role runs it with."""
    tasks = list(_tasks(yaml.safe_load(SCAN.read_text())))
    [copy] = [t for t in tasks if "ansible.builtin.copy" in t and "scanner" in t["name"]]
    host = tmp_path / "host"
    for name in copy["loop"]:
        (host / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, host / name)
    [argv] = [
        t["ansible.builtin.command"]["argv"]
        for t in tasks
        if "leak_scan.py" in str(t.get("ansible.builtin.command", ""))
    ]
    flags = re.findall(r"'(--?[a-z-]+|secret)'", argv)
    assert flags[0] == "--groups" and "--walk" in flags, argv
    return host, [sys.executable, "-I", "-S", str(host / "tools" / "leak_scan.py"), *flags]


def _run(host, command, folder):
    return subprocess.run(
        [*command, str(folder)], cwd=host, capture_output=True, text=True, timeout=60
    )


def test_the_copied_files_run_the_scan(tmp_path):
    host, command = _lay_out(tmp_path)
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "app.conf").write_text("name = app\n")
    # a Go file takes the scanner through its Go lexer, which it imports only then
    (etc / "main.go").write_text('package main\n\nvar name = "app"\n')
    clean = _run(host, command, etc)
    assert clean.returncode == 0, clean.stderr

    (etc / "id").write_text(PEM)
    found = _run(host, command, etc)
    assert found.returncode == 1 and "hit(s)" in found.stderr, found.stderr
    assert f"{etc}/id:1: [private-key-block]" in found.stdout
