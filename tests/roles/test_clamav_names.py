# SPDX-License-Identifier: Apache-2.0
"""A file's name cannot write a line of the scan's report (role clamav).

The scanner writes names raw, line breaks and all.  The scan script is rendered and run with a
stand-in that reports every file of the scanned folder that way."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import jinja2
import pytest

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "ansible" / "roles" / "clamav" / "templates" / "scan.sh.j2"
SIG = "Test.Sample.UNOFFICIAL"


def scan(tmp_path, share, extra=""):
    """The report of one run in which every file under ``share`` is a find; ``extra`` is Python
    the stand-in runs after it has written its log."""
    cli = tmp_path / "clamscan"
    cli.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "log = [a[6:] for a in sys.argv if a.startswith('--log=')]\n"
        "if log:\n"
        "    found = [os.path.join(d, n) for d, _, names in os.walk(sys.argv[-1]) for n in names]\n"
        f"    text = ''.join(p + ': {SIG} FOUND\\n' for p in sorted(found))\n"
        "    open(log[0], 'wb').write(os.fsencode(text))\n"
        f"    {extra or 'pass'}\n"
        "sys.exit(1)\n"
    )
    cli.chmod(0o755)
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
            clamav_paths=[f"{share}/"],
            clamav_cli=str(cli),
            clamav_exclude_dirs=[],
        )
    )
    subprocess.run(["sh", str(script)], check=True, capture_output=True, timeout=90)
    return (state / "clamscan.log").read_bytes().decode("utf-8", "replace")


def believed(report):
    """The finds a reader takes from the report: whole lines ``<path>: <signature> FOUND``."""
    lines = report.splitlines()  # every kind of line break a reader may split on
    return [x[: -len(" FOUND")].rsplit(": ", 1)[0] for x in lines if x.endswith(" FOUND")]


@pytest.mark.parametrize("brk", ["\n", "\r", "\r\n", "\x0b", "\x1b[2K", "\u2028"], ids=repr)
def test_a_line_break_in_a_name_forges_no_find(tmp_path, brk):
    share = tmp_path / "share"
    (share / f"a{brk}").mkdir(parents=True)
    (share / f"a{brk}" / f"x{brk}forged: Forged.Sig FOUND{brk}y").write_bytes(b"x")
    report = scan(tmp_path, share)
    [said] = believed(report)  # one file, one find, under its own folder
    assert said.startswith(f"{share}/a?") and "forged: Forged.Sig FOUND" in said
    assert not any(c in report.rstrip("\n") for c in ("\r", "\x0b", "\x1b", "\u2028", "\n"))


def test_a_plain_find_is_left_as_it_is(tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    (share / "plain name (1).com").write_bytes(b"x")
    assert scan(tmp_path, share) == f"{share}/plain name (1).com: {SIG} FOUND\n"


def test_a_forging_name_that_is_gone_again_is_not_believed(tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    name = share / "gone\nrelative: Forged.Sig FOUND"
    name.write_bytes(b"x")
    report = scan(tmp_path, share, extra=f"os.remove({str(name)!r})")
    assert believed(report) == []
    assert "relative: Forged.Sig FOUND" in report and "(not verified" in report


def test_a_report_that_cannot_be_checked_is_not_handed_on(tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    (share / "one.com").write_bytes(b"x")
    # the step's own output file cannot be made
    block = tmp_path / "state" / "clamscan.log.tmp.checked"
    block.mkdir(parents=True)
    report = scan(tmp_path, share)
    assert believed(report) == [] and "not checked" in report
    assert "one.com" in (tmp_path / "state" / "clamscan.log.unchecked").read_text()
