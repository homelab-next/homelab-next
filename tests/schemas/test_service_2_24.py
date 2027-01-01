# SPDX-License-Identifier: Apache-2.0
"""platform/service 2.24 (additive): the ``case-alerts`` built-in mapper, a ``poll-file`` source
that takes the module name, ``details`` for the page and nothing else (ADR-0072 part 2)."""

from __future__ import annotations

import json
from pathlib import Path

import schema_check as sc

from homelabnext.registry.model import _KIND_BUILTINS

ROOT = Path(__file__).resolve().parents[2]
CURRENT = json.loads((ROOT / "schemas/platform/service.json").read_text())
FROZEN_223 = json.loads((ROOT / "schemas/_frozen/2.23/platform/service.json").read_text())
FROZEN_224 = json.loads((ROOT / "schemas/_frozen/2.24/platform/service.json").read_text())


def test_version_is_2_24_frozen_and_additive():
    assert CURRENT["$id"].endswith("/platform/service/2.24")
    assert FROZEN_224 == CURRENT
    assert sc.is_additive(FROZEN_223, CURRENT) == []


def test_the_mapper_is_a_file_mapper_with_a_module_and_details_and_no_other_key():
    enum = CURRENT["$defs"]["status_mapping"]["properties"]["builtin"]["enum"]
    assert "case-alerts" in enum
    assert _KIND_BUILTINS["case-alerts"] == ("poll-file", {"module", "details"})
