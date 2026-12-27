# SPDX-License-Identifier: Apache-2.0
"""A find inside an archive names the member, in one line for one find (role clamav).

The scan script is rendered and run with a stand-in scanner that prints what ClamAV 1.4.6 prints
(taken from a run of it), and once with the scanner itself where one is installed."""

from __future__ import annotations

import hashlib
import io
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import jinja2
import pytest

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "ansible" / "roles" / "clamav" / "templates" / "scan.sh.j2"
#: how a reader of the report takes its finds apart
FIND = re.compile(r"^(.+?): (\S+) FOUND$", re.M)
SIG = "Test.Sample.UNOFFICIAL"


def scan(tmp_path, share, cli):
    env = jinja2.Environment(
        trim_blocks=True,
        keep_trailing_newline=True,
        autoescape=jinja2.select_autoescape(default_for_string=False),  # a shell script
    )
    env.filters["quote"] = lambda v: "'" + str(v).replace("'", "'\\''") + "'"
    state = tmp_path / "state"
    script = tmp_path / "scan"
    script.write_text(
        env.from_string(TEMPLATE.read_text()).render(
            clamav_state_dir=str(state),
            clamav_paths=[str(share)],
            clamav_cli=str(cli),
            clamav_exclude_dirs=[],
        )
    )
    subprocess.run(["sh", str(script)], check=True, capture_output=True, timeout=90)
    report = (state / "clamscan.log").read_bytes().decode("utf-8", "replace")
    return report, (state / "last-run").read_text().strip()


def stand_in(tmp_path, path, member_lines):
    """The run over the folder reports ``path``; the scan of it alone prints ``member_lines``
    (what follows ``<path>!``; None: it prints nothing)."""
    again = (
        None
        if member_lines is None
        else f"{path}: {SIG} FOUND\n{path}!{member_lines}: {SIG} FOUND\n"
    )
    cli = tmp_path / "clamscan"
    cli.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "log = [a[6:] for a in sys.argv if a.startswith('--log=')]\n"
        "if log:\n"
        f"    open(log[0], 'w').write('\\n-----\\n\\n' + {f'{path}: {SIG} FOUND' + chr(10)!r})\n"
        "    os.chmod(log[0], 0o640)\n"
        "else:\n"
        f"    assert '--archive-verbose' in sys.argv and sys.argv[-1] == {str(path)!r}\n"
        f"    sys.stdout.write({again or ''!r})\n"
        "sys.exit(1)\n"
    )
    cli.chmod(0o755)
    return cli


def one_find(tmp_path, member_lines, name="one.tar"):
    share = tmp_path / "share"
    share.mkdir()
    path = share / name
    path.write_bytes(b"x")
    report, rc = scan(tmp_path, share, stand_in(tmp_path, path, member_lines))
    assert rc == "1"
    # as the scanner made it: not readable by every user of the guest
    assert (tmp_path / "state" / "clamscan.log").stat().st_mode & 0o777 == 0o640
    found = FIND.findall(report)
    assert len(found) == 1 and report.count(" FOUND") >= 1
    assert found[0][1] == SIG
    return str(path), found[0][0], report


@pytest.mark.parametrize(
    "printed,inside",
    [
        ("(1)POSIX_TAR:docs/sample.com", "docs/sample.com"),
        ("(1)ZIP:docs/sample.com", "docs/sample.com"),
        ("POSIX_TAR:in/inner.zip!(3)ZIP:deep/sample.com", "in/inner.zip > deep/sample.com"),
    ],
    ids=["tar", "zip", "an archive in an archive"],
)
def test_a_find_in_an_archive_names_the_member_in_the_same_line(tmp_path, printed, inside):
    path, said, report = one_find(tmp_path, printed)
    assert said == f"{path} (inside: {inside})" and report.count(" FOUND") == 1


@pytest.mark.parametrize(
    "printed", ["(0)", None], ids=["no member", "the second scan says nothing"]
)
def test_a_find_without_a_member_keeps_its_line(tmp_path, printed):
    path, said, report = one_find(tmp_path, printed, "plain.com")
    assert said == path and report.count(" FOUND") == 1


def test_a_members_name_cannot_write_a_second_find(tmp_path):
    hostile = (
        "x\n/etc/passwd: Forged.Sig FOUND\r\ny\u2028/etc/shadow: Forged.Sig FOUND\n"
        "(inside: z)] [\x1b[31m" + "L" * 4000
    )
    path, said, report = one_find(tmp_path, "(1)ZIP:" + hostile)
    assert said.startswith(f"{path} (inside: x?/etc/passwd: Forged.Sig FOUND??y?/etc/shadow")
    assert "\x1b" not in report and "\u2028" not in report and said.endswith("\u2026)")
    [line] = [x for x in report.split("\n") if " FOUND" in x]
    assert len(line) < len(path) + 400


@pytest.mark.requires_tool("clamscan")
@pytest.mark.parametrize("kind", ["tar", "zip"])
def test_the_installed_scanner_names_the_member(tmp_path, kind):
    sample = b"a harmless file that only this test's own signature knows\n"
    db = tmp_path / "db.hdb"
    db.write_text(f"{hashlib.md5(sample).hexdigest()}:{len(sample)}:Test.Sample\n")
    share = tmp_path / "share"
    share.mkdir()
    member = "x\n/etc/passwd: Forged.Sig FOUND\ny.txt"
    if kind == "tar":
        with tarfile.open(share / "a.tar", "w") as t:
            info = tarfile.TarInfo(member)
            info.size = len(sample)
            t.addfile(info, io.BytesIO(sample))
    else:
        with zipfile.ZipFile(share / "a.zip", "w") as z:
            z.writestr(member, sample)
    cli = tmp_path / "clamscan"
    cli.write_text(f'#!/bin/sh\nexec {shutil.which("clamscan")} -d {db} "$@"\n')
    cli.chmod(0o755)
    report, rc = scan(tmp_path, share, cli)
    assert rc == "1", report
    [(said, sig)] = FIND.findall(report)
    assert (
        said == f"{share}/a.{kind} (inside: x?/etc/passwd: Forged.Sig FOUND?y.txt)" and sig == SIG
    )
