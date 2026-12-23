# SPDX-License-Identifier: Apache-2.0
"""The loader of tools/schema_check.py."""

import pytest
import schema_check as sc
import yaml


def test_a_repeated_key_is_an_error_and_a_timestamp_stays_a_string(tmp_path):
    f = tmp_path / "x.yml"
    f.write_text("a: 1\na: 2\n", encoding="utf-8")
    with pytest.raises(yaml.YAMLError, match="duplicate key"):
        sc.load_instance(f)
    f.write_text("a: 2026-01-02\n", encoding="utf-8")
    assert sc.load_instance(f) == {"a": "2026-01-02"}
