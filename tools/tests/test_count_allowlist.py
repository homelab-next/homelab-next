# SPDX-License-Identifier: Apache-2.0
"""homelabnext.allowlist's per-file count helpers, shared by the yaml-loader and table-name gates."""

import pytest

from homelabnext.allowlist import count_entries, count_problems


class Bad(ValueError):
    pass


def test_counts_are_read(tmp_path):
    f = tmp_path / "a.yml"
    f.write_text("allow:\n  - {path: a.py, count: 2, reason: r}\n")
    assert count_entries(f, Bad) == {"a.py": 2}


@pytest.mark.parametrize("n", ["0", "true", "'2'"])
def test_a_bad_count_is_refused(tmp_path, n):
    f = tmp_path / "a.yml"
    f.write_text(f"allow:\n  - {{path: a.py, count: {n}, reason: r}}\n")
    with pytest.raises(Bad):
        count_entries(f, Bad)


def test_above_and_below_are_reported():
    out = count_problems({"a": 3, "b": 1}, {"a": 2, "b": 2, "c": 1}, "{have} vs {may}", "L.yml")
    assert out[0] == "a: 3 vs 2"
    assert "lower its count in L.yml (to 1" in out[1]
    assert "c: 0 use(s)" in out[2]
