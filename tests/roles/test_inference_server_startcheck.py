# SPDX-License-Identifier: Apache-2.0
"""The start-log check of the inference provider that runs a published image (the unit's ExecStartPost).

It is run as a subprocess against a fake ``journalctl`` that serves one file per invocation id, so
nothing here needs systemd, a container or a GPU.  The known-bad case is LL-642's: the language
model's load line says ``splits = 2`` beside the projector's ``splits = 1``, and the site requires
every such line to say ``splits = 1``.

* the known-bad start FAILS (also when the bad line arrives after a good one, and when it is the
  first line);
* a line that never appears fails after its timeout; the server exiting first fails;
* the good start passes, and ends as soon as the server says it is listening;
* only this start's journal counts (the invocation id), a previous start's lines never do;
* an unusable configuration or pattern is a usage error (2), a journal that cannot be read a failure.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from rolerun import fake

ROOT = Path(__file__).resolve().parents[2]
(SCRIPT,) = sorted(ROOT.glob("modules/*/roles/*/files/hnx-*-startcheck"))

GOOD = [
    "main: loading model",
    "llm_load: model loaded, splits = 1",
    "clip_load: projector loaded, splits = 1",
    "srv  server_on_li: listening on unix:///run/engine.sock",
]
# the known-bad case: the language model is loaded in two pieces, the projector in one
BAD = [
    "main: loading model",
    "llm_load: model loaded, splits = 2",
    "clip_load: projector loaded, splits = 1",
    "srv  server_on_li: listening on unix:///run/engine.sock",
]
CHECK = {"line": "splits = [0-9]+", "every_match": r"splits = 1\b", "timeout_s": 5}


def _lab(tmp_path: Path, journal=None, checks=None, until="listening on (http|unix)://") -> Path:
    """A fake journalctl (it serves ``journal-<invocation id>.txt`` and logs its arguments) and the
    check's configuration; returns the configuration path."""
    (tmp_path / "journal-now.txt").write_text(
        "\n".join(journal if journal is not None else GOOD) + "\n"
    )
    fake(
        tmp_path / "journalctl",
        "import sys, pathlib\n"
        f"tmp = pathlib.Path({str(tmp_path)!r})\n"
        "open(tmp / 'argv.log', 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "sel = [a for a in sys.argv if a.startswith('_SYSTEMD_INVOCATION_ID=')][0].split('=', 1)[1]\n"
        "f = tmp / ('journal-' + sel + '.txt')\n"
        "if sel == 'unreadable':\n    sys.stderr.write('no access'); sys.exit(1)\n"
        "sys.stdout.write(f.read_text() if f.exists() else '')\n",
    )
    cfg = tmp_path / "startcheck.json"
    cfg.write_text(
        json.dumps(
            {
                "checks": checks if checks is not None else [CHECK],
                "until": until,
                "journalctl": str(tmp_path / "journalctl"),
            }
        )
    )
    return cfg


def _run(cfg: Path, *extra: str, invocation="now", pid=None):
    cmd = [sys.executable, str(SCRIPT), "--config", str(cfg), "--poll", "0.1"]
    if invocation:
        cmd += ["--invocation-id", invocation]
    if pid is not None:
        cmd += ["--main-pid", str(pid)]
    return subprocess.run(cmd + list(extra), capture_output=True, text=True, timeout=60)


def test_the_good_start_passes_and_reads_only_this_invocations_journal(tmp_path):
    cfg = _lab(tmp_path)
    r = _run(cfg)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "2 occurrence(s)" in r.stdout
    assert "_SYSTEMD_INVOCATION_ID=now" in (tmp_path / "argv.log").read_text()


def test_the_known_bad_start_fails_two_splits_beside_one(tmp_path):
    cfg = _lab(tmp_path, journal=BAD)
    r = _run(cfg)
    assert r.returncode == 1
    assert "splits = 2" in r.stderr and "does not match every_match" in r.stderr


def test_a_bad_line_that_arrives_after_a_good_one_still_fails(tmp_path):
    cfg = _lab(
        tmp_path, journal=GOOD[:2]
    )  # the language model's line is fine; nothing is listening yet

    def later():
        time.sleep(0.5)
        with open(tmp_path / "journal-now.txt", "a") as f:
            f.write("clip_load: projector loaded, splits = 2\n")

    t = threading.Thread(target=later)
    t.start()
    r = _run(cfg)
    t.join()
    assert r.returncode == 1 and "splits = 2" in r.stderr


def test_a_line_that_never_appears_fails_after_its_timeout(tmp_path):
    cfg = _lab(tmp_path, journal=["main: loading model"], checks=[{**CHECK, "timeout_s": 1}])
    t0 = time.monotonic()
    r = _run(cfg)
    assert r.returncode == 1 and "did not appear within 1 s" in r.stderr
    assert time.monotonic() - t0 < 30


def test_a_line_that_appears_in_time_passes_even_when_it_is_late(tmp_path):
    cfg = _lab(tmp_path, journal=["main: loading model"], checks=[{**CHECK, "timeout_s": 10}])

    def later():
        time.sleep(0.5)
        with open(tmp_path / "journal-now.txt", "a") as f:
            f.write("\n".join(GOOD[1:]) + "\n")

    t = threading.Thread(target=later)
    t.start()
    r = _run(cfg)
    t.join()
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_server_exiting_before_the_lines_appear_fails(tmp_path):
    import subprocess as sp

    cfg = _lab(tmp_path, journal=["main: loading model"], checks=[{**CHECK, "timeout_s": 60}])
    p = sp.Popen(["sleep", "60"])
    p.kill()
    p.wait()  # gone and reaped: the main process of a server that crashed
    t0 = time.monotonic()
    r = _run(cfg, pid=p.pid)
    assert r.returncode == 1 and "the server exited" in r.stderr
    assert time.monotonic() - t0 < 30  # it did not wait out the 60 s


def test_a_running_server_is_not_an_exit(tmp_path):
    import subprocess as sp

    cfg = _lab(tmp_path)
    p = sp.Popen(["sleep", "60"])
    try:
        assert _run(cfg, pid=p.pid).returncode == 0
    finally:
        p.kill()
        p.wait()


def test_a_previous_starts_lines_never_count(tmp_path):
    cfg = _lab(tmp_path)  # this start is good
    (tmp_path / "journal-before.txt").write_text("\n".join(BAD) + "\n")  # the last start was not
    assert _run(cfg, invocation="now").returncode == 0
    assert _run(cfg, invocation="before").returncode == 1
    # and a start with no lines yet is not "good": the line must appear
    cfg = _lab(tmp_path, checks=[{**CHECK, "timeout_s": 1}])
    assert _run(cfg, invocation="empty").returncode == 1


def test_every_check_must_pass_each_with_its_own_pattern(tmp_path):
    checks = [CHECK, {"line": "projector", "every_match": "projector loaded", "timeout_s": 5}]
    assert _run(_lab(tmp_path, checks=checks)).returncode == 0
    checks = [CHECK, {"line": "projector", "every_match": "projector refused", "timeout_s": 5}]
    r = _run(_lab(tmp_path, checks=checks))
    assert r.returncode == 1 and "projector refused" in r.stderr


def test_without_an_until_line_the_wait_ends_at_the_longest_timeout(tmp_path):
    cfg = _lab(tmp_path, journal=GOOD[:3], checks=[{**CHECK, "timeout_s": 1}], until="never logged")
    t0 = time.monotonic()
    r = _run(cfg)
    assert r.returncode == 0, (
        r.stderr
    )  # the lines were seen and matched; the server only never announced itself
    assert 0.9 < time.monotonic() - t0 < 30


def test_an_unreadable_journal_fails(tmp_path):
    r = _run(_lab(tmp_path), invocation="unreadable")
    assert r.returncode == 1 and "cannot read the journal" in r.stderr


@pytest.mark.parametrize(
    "checks",
    [
        [{"line": "(", "every_match": "x", "timeout_s": 5}],
        [{"line": "x", "every_match": "[", "timeout_s": 5}],
        [],
        [{"line": "x"}],
    ],
    ids=["line-not-a-regex", "every-match-not-a-regex", "no-checks", "missing-keys"],
)
def test_an_unusable_configuration_is_a_usage_error_before_anything_is_read(tmp_path, checks):
    cfg = _lab(tmp_path, checks=checks)
    assert _run(cfg).returncode == 2
    assert _run(cfg, "--validate").returncode == 2
    assert not (tmp_path / "argv.log").exists()  # the journal was never asked


def test_validate_accepts_a_usable_configuration_without_reading_the_journal(tmp_path):
    cfg = _lab(tmp_path)
    assert _run(cfg, "--validate", invocation=None).returncode == 0
    assert not (tmp_path / "argv.log").exists()


def test_missing_configuration_or_invocation_id_is_a_usage_error(tmp_path):
    assert _run(tmp_path / "nope.json").returncode == 2
    cfg = _lab(tmp_path)
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--config", str(cfg)],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin"},
    )
    assert r.returncode == 2 and "invocation id" in r.stderr
