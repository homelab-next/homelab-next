# SPDX-License-Identifier: Apache-2.0
"""A file's name can write a line of the scan's report; the report then says so (role clamav).

The scanner writes names raw, line breaks and all.  The scan script is rendered and run with a
stand-in that reports every file of the scanned folder that way.  Nothing is taken out of the
report."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "ansible" / "roles" / "clamav" / "templates" / "scan.sh.j2"
SIG = "Test.Sample.UNOFFICIAL"


def scan(tmp_path, share, extra=""):
    """The report of one run in which every file under ``share`` is a find, and what the scanner
    itself wrote; ``extra`` is Python the stand-in runs after it has written its log."""
    cli = tmp_path / "clamscan"
    cli.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "log = [a[6:] for a in sys.argv if a.startswith('--log=')]\n"
        "if log:\n"
        "    found, folders = [], [sys.argv[-1].rstrip('/')]\n"
        "    while folders:\n"  # no recursion: os.walk has it before Python 3.12
        "        for e in os.scandir(folders.pop()):\n"
        "            (folders if e.is_dir() else found).append(e.path)\n"
        f"    text = ''.join(p + ': {SIG} FOUND\\n' for p in sorted(found))\n"
        "    open(log[0], 'wb').write(os.fsencode(text))\n"
        f"    open({str(tmp_path / 'raw')!r}, 'wb').write(os.fsencode(text))\n"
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
    return (state / "clamscan.log").read_bytes(), (tmp_path / "raw").read_bytes()


WARNING = b"WARNING: names in this report may be forged by a file's name"


SENTENCE = (
    WARNING + b" (a name under the scanned paths holds a control or line-breaking character);"
    b" check every find"
)


def test_the_warning_carries_nothing_a_name_says(tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    (share / "Failed to load Scanned files: 999999\n").write_bytes(b"x")
    report, raw = scan(tmp_path, share)
    assert added(report, raw) == [SENTENCE]


def added(report, raw):
    """The lines after the scanner's own, which must all still be there."""
    assert report.startswith(raw)
    return report[len(raw) :].splitlines()


@pytest.mark.parametrize(
    "brk",
    [b"\n", b"\r", b"\x0b", b"\x1b[2K", b"\xc2\x85", b"\xe2\x80\xa8", b"\xe2\x80\xa9"],
    ids=repr,
)
def test_a_name_that_can_break_a_line_is_warned_of(tmp_path, brk):
    share = tmp_path / "share"
    share.mkdir()
    name = b"x" + brk + b"forged: Forged.Sig FOUND"
    Path(os.fsdecode(os.fsencode(share) + b"/" + name)).write_bytes(b"x")
    report, raw = scan(tmp_path, share)
    [line] = added(report, raw)
    assert line == SENTENCE


@pytest.mark.parametrize(
    "name", [b"plain name (1).com", "caf\u00e9 \u2014 \u00a3".encode(), b"\xff\x85"]
)
def test_an_ordinary_name_gives_no_warning(tmp_path, name):
    share = tmp_path / "share"
    share.mkdir()
    Path(os.fsdecode(os.fsencode(share) + b"/" + name)).write_bytes(b"x")
    report, raw = scan(tmp_path, share)
    assert added(report, raw) == []


def test_a_find_whose_file_is_gone_is_still_a_find(tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    gone = share / "gone.com"
    gone.write_bytes(b"x")
    report, raw = scan(tmp_path, share, extra=f"os.remove({str(gone)!r})")
    assert report == f"{gone}: {SIG} FOUND\n".encode() == raw


def test_crafted_names_do_not_change_the_real_finds(tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    real = [share / "one.com", share / "two.com"]
    for path in [*real, share / "a\n", share / "b\n"]:
        path.write_bytes(b"x")
    report, raw = scan(tmp_path, share)
    lines = report.splitlines()
    assert all(lines.count(f"{p}: {SIG} FOUND".encode()) == 1 for p in real)
    [warning] = added(report, raw)  # one line, however many such names
    assert warning.startswith(WARNING)


def test_a_very_deep_tree_is_looked_through(tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    # deeper than Python's own recursion limit: made and left one step at a time
    at = os.open(share, os.O_RDONLY)
    try:
        for _ in range(1500):
            os.mkdir("d", dir_fd=at)
            at, above = os.open("d", os.O_RDONLY, dir_fd=at), at
            os.close(above)
        os.close(os.open("e\nnd", os.O_CREAT | os.O_WRONLY, dir_fd=at))
    finally:
        os.close(at)
    report, raw = scan(tmp_path, share)
    deepest = share.joinpath(*["d"] * 1500)
    os.remove(deepest / "e\nnd")
    for folder in [deepest, *deepest.parents][:1500]:  # here: a deeper tree than pytest removes
        os.rmdir(folder)
    [warning] = added(report, raw)
    assert warning.startswith(WARNING)
