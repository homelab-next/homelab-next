# SPDX-License-Identifier: Apache-2.0
"""The package scan reads a machine that is in use: a scan of its file system that ends because
something vanished or changed while it was read is tried again, at most twice; any other failure
fails at once.  The rendered scan script runs with a stand-in scanner."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from rolerun import run_role
from test_trivy_intake import role_vars

#: fails its first FAILS calls of a kind with MESSAGE on stderr, then writes its report
SCANNER = """#!/bin/sh
kind=vuln
case "$*" in *cyclonedx*) kind=sbom ;; esac
echo "$kind" >> "HERE/calls"
out=""; while [ $# -gt 0 ]; do [ "$1" = --output ] && out="$2"; shift; done
if [ "$kind" = KIND ] && [ "$(grep -c KIND "HERE/calls")" -le FAILS ]; then
  rm -f "HERE/held/was-here"; touch -d 2020-01-01 "HERE/held"  # as a restore does
  cat "HERE/message" >&2; exit 1
fi
echo '{"new": true}' > "$out"
"""

WALK = "FATAL Fatal error: walk dir error: unknown error with var/lib/search/index/_0.tmp: x"
FILTER = "FATAL Fatal error: filesystem walk error: unable to filter filesystem: x"
GONE = "FATAL Fatal error: open HERE/held/was-here: no such file or directory"
SPACED = "FATAL Fatal error: scan of the open files: open HERE/held/was here/f 1: no such file or directory"
AGAIN = "trying again"


def scan(tmp_path: Path, message: str, fails: int, kind: str = "vuln"):
    for folder in ("held", "quiet"):  # held/was-here is what a failing call removes
        (tmp_path / folder).mkdir()
    (tmp_path / "held" / "was-here").touch()
    (tmp_path / "message").write_text(message.replace("HERE", str(tmp_path)) + "\n")
    cli = tmp_path / "trivy-cli"
    cli.write_text(
        SCANNER.replace("HERE", str(tmp_path)).replace("KIND", kind).replace("FAILS", str(fails))
    )
    cli.chmod(0o755)
    v = role_vars(tmp_path, trivy_cli=str(cli), trivy_skip_db_update=True)
    r = run_role(tmp_path, "trivy", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    done = subprocess.run(
        ["sh", str(tmp_path / "bin" / "scan")], check=True, capture_output=True, text=True
    )
    calls = (tmp_path / "calls").read_text().split()
    return done.stderr, calls, tmp_path / "state"


@pytest.mark.parametrize(
    "message", [WALK, FILTER, GONE, SPACED], ids=["walk", "filter", "gone", "name-with-spaces"]
)
def test_a_scan_that_lost_a_file_once_is_tried_again_and_says_so(tmp_path, message):
    journal, calls, state = scan(tmp_path, message, fails=1)
    assert calls == ["vuln", "vuln", "sbom"]
    assert (state / "last-run").read_text().strip() == "0"
    assert not (state / "images" / "failed").exists()
    assert (state / "rootfs.json").read_text().strip() == '{"new": true}'
    assert journal.count(AGAIN) == 1
    assert message.replace("HERE", str(tmp_path)) in journal
    assert not (state / "scan.err").exists()


def test_the_sbom_scan_is_tried_again_too(tmp_path):
    journal, calls, state = scan(tmp_path, WALK, fails=2, kind="sbom")
    assert calls == ["vuln", "sbom", "sbom", "sbom"]
    assert (state / "last-run").read_text().strip() == "0"
    assert journal.count(AGAIN) == 2


def test_a_third_failure_is_a_failed_scan(tmp_path):
    journal, calls, state = scan(tmp_path, WALK, fails=3)
    assert calls == ["vuln", "vuln", "vuln", "sbom"]
    assert (state / "last-run").read_text().strip() == "1"
    assert (state / "images" / "failed").read_text().split() == ["rootfs"]
    assert journal.count(AGAIN) == 2 and journal.count(WALK) == 3


@pytest.mark.parametrize(
    "message",
    [
        "FATAL Fatal error: failed to download vulnerability DB: connection refused",
        # the path it names is still there: nothing vanished
        "FATAL Fatal error: exec HERE/message: no such file or directory",
        # the walk's wrapper also carries the scanner's own time limit and a failing disk
        WALK + ": semaphore acquire: context deadline exceeded",
        WALK + ": read: input/output error",
    ],
    ids=["other", "path-still-there", "time-limit", "bad-disk"],
)
def test_another_error_fails_at_once(tmp_path, message):
    journal, calls, state = scan(tmp_path, message, fails=1)
    assert calls == ["vuln", "sbom"]
    assert (state / "last-run").read_text().strip() == "1"
    assert (state / "images" / "failed").read_text().split() == ["rootfs"]
    assert AGAIN not in journal and message.replace("HERE", str(tmp_path)) in journal


def test_the_journal_gets_the_error_s_lines_cut_short(tmp_path):
    journal, _, _ = scan(tmp_path, "FATAL " + "x" * 5000, fails=1)
    assert max(len(line) for line in journal.splitlines()) <= 500


@pytest.mark.parametrize(
    "named",
    ["HERE/quiet/never", "HERE/quiet/no/such/folder", "RELATIVE/quiet/never", "HERE/quiet/a b/c"],
    ids=["file", "folders", "from-the-root", "name-with-spaces"],
)
def test_a_path_that_was_never_there_fails_at_once_and_is_named(tmp_path, named):
    named = named.replace("RELATIVE", str(tmp_path).lstrip("/"))
    message = f"FATAL Fatal error: open {named}: no such file or directory"
    journal, calls, state = scan(tmp_path, message, fails=1)
    assert calls == ["vuln", "sbom"]
    assert (state / "last-run").read_text().strip() == "1"
    path = "/" + named.replace("HERE", str(tmp_path)).lstrip("/")
    assert f"trivy-scan: {path} was not there when the scan began" in journal
    assert AGAIN not in journal and not (state / "scan.start").exists()


def test_a_path_named_from_the_root_that_vanished_is_tried_again(tmp_path):
    relative = str(tmp_path).lstrip("/")
    message = f"FATAL Fatal error: open {relative}/held/was-here: no such file or directory"
    journal, calls, _ = scan(tmp_path, message, fails=1)
    assert calls == ["vuln", "vuln", "sbom"] and journal.count(AGAIN) == 1
