# SPDX-License-Identifier: Apache-2.0
"""The step of ci.yml that resolves every extra under constraints/ci.txt names the extras `make constraints` compiles: one that
is left out there is an extra no check installs, and a bump that breaks it is first seen on the machine that installs it."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_the_resolve_step_names_every_extra_of_the_constraints():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    recipe = makefile[
        makefile.index("uv pip compile pyproject.toml") : makefile.index("-o constraints/ci.txt")
    ]
    compiled = re.findall(r"--extra (\S+)", recipe)
    step = re.search(
        r"python - ([a-z ]+) > \"\$RUNNER_TEMP/every-extra\.txt\"",
        (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"),
    )
    assert step, "ci.yml has no step that resolves every extra"
    assert sorted(step.group(1).split()) == sorted(compiled)
    assert "speech" in compiled
