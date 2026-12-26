# SPDX-License-Identifier: Apache-2.0
"""The page "Files handed in": an untrusted file, checked line by line."""

from __future__ import annotations

import copy
import json
import os

import pytest
import yaml
from status_helpers import ROOT, Clock

from homelabnext.status.file_results_page import FILE, LIMITS, FileResultsSite, verdict_of
from homelabnext.status.model import parse_iso

NORMAL = json.loads((ROOT / "schemas/status/examples/file_results.normal-day.json").read_text())
NOW = parse_iso("2027-01-15T08:05:00Z")
LINE = NORMAL["lines"][1]


def body(tmp_path, doc=NORMAL, *, now=NOW, raw=None, delivered=NOW - 60):
    path = tmp_path / FILE
    path.write_text(json.dumps(doc) if raw is None else raw)
    os.utime(path, (delivered, delivered))
    return FileResultsSite(tmp_path, clock=Clock(now))._body()


def of(*lines):
    return {**NORMAL, "lines": list(lines)}


def test_the_limits_are_the_modules_defaults():
    role = ROOT / "modules/assemblyline/roles/assemblyline/defaults/main.yml"
    module = yaml.safe_load(role.read_text())
    for word, limit in (("malicious", "malicious"), ("highly suspicious", "highly_suspicious"),
                        ("suspicious", "suspicious")):  # fmt: skip
        assert {w: n for n, w in LIMITS}[word] == module[f"assemblyline_verdict_{limit}"]
    assert [verdict_of(s) for s in (1000, 999, 100, 0, -1)] == [
        "malicious", "highly suspicious", "suspicious", "informative", "safe"]  # fmt: skip


def test_newest_first_the_verdict_from_the_score_and_no_alarm(tmp_path):
    lie = {**LINE, "verdict": "safe"}
    html = body(tmp_path, of(NORMAL["lines"][3], lie))
    assert html.index("score 1500") < html.index("score -50")
    assert '<span class="s warn">malicious</span>' in html
    assert "hcard fail" not in html and 's fail"' not in html
    assert "took 11m" in html and "last delivered 08:04Z" in html
    assert "may never be seen as running" in html and "not the present" not in html


def test_running_is_replaced_by_finished(tmp_path):
    running = {**LINE, "running": True, "completed_utc": None, "score": 0}
    assert "no finish recorded" in body(tmp_path, of(running))
    html = body(tmp_path, of(LINE, running))
    assert html.count('class="hcard') == 1 and "no finish recorded" not in html


def test_at_most_fifty(tmp_path):
    html = body(tmp_path, of(*({**LINE, "sid": f"{n:022d}"} for n in range(60))))
    assert html.count('class="hcard') == 50 and "and 10 more, older." in html


@pytest.mark.parametrize(
    "patch",
    [
        {"sha12": "<script>x()</"},
        {"sid": "HOSTILE<b>000000000000"},
        {"sid": "HOSTILE" * 40},
        {"account": "hostile\n"},
        {"account": "Hostile Name"},
        {"score": "HOSTILE"},
        {"score": 1500.0},
        {"score": True},
        {"score": 10**30},
        {"submitted_utc": "2027-02-30T00:00:00Z"},
        {"completed_utc": "HOSTILE"},
        {"completed_utc": None},
        {"completed_utc": "2999-01-01T00:00:00Z"},
        {"submitted_utc": "2027-01-15T08:11:00Z"},
        {"running": "HOSTILE"},
        {"verdict": "HOSTILE"},
        {"name": "HOSTILE.exe"},
    ],
)
def test_a_bad_line_is_dropped_counted_and_never_shown(tmp_path, patch):
    good = {**LINE, "sid": "G" * 22}
    html = body(tmp_path, of(good, {**copy.deepcopy(LINE), **patch}))
    assert "1 line was dropped" in html and "G" * 22 in html
    assert html.count('class="hcard') == 1
    assert "2999" not in html and "<script" not in html and "hostile" not in html.lower()


def test_lines_that_are_no_object(tmp_path):
    html = body(tmp_path, of("HOSTILE", 3, None, []))
    assert "4 lines were dropped" in html and "HOSTILE" not in html
    assert "holds no submission" in html


@pytest.mark.parametrize(
    ("raw", "said"),
    [
        ("x" * (1100 * 1024), "larger than this page reads"),
        ("{not json", "cannot be read, or is not JSON"),
        ('{"schema": "other/1"}', "does not have the form"),
        (json.dumps({**NORMAL, "HOSTILE": 1}), "does not have the form"),
        (json.dumps(of(*[LINE] * 1001)), "does not have the form"),
    ],
    ids=["large", "json", "schema", "key", "many"],
)
def test_each_bad_file_has_its_own_sentence(tmp_path, raw, said):
    html = body(tmp_path, raw=raw)
    assert said in html and "cannot say what was handed in" in html and "HOSTILE" not in html


def test_missing_linked_old_and_future(tmp_path):
    site = FileResultsSite(tmp_path, clock=Clock(NOW))
    assert "No file has arrived." in site._body()
    real = tmp_path / "real.json"
    real.write_text(json.dumps(NORMAL))
    os.symlink(real, tmp_path / FILE)
    assert "not a plain file" in site._body()
    (tmp_path / FILE).unlink()
    old = body(tmp_path, now=NOW + 7200)
    assert "not the present" in old and "score 1500" in old
    assert "not the present" in body(tmp_path, delivered=NOW - 7200)
    assert "still to come" in body(tmp_path, now=NOW - 3600)
