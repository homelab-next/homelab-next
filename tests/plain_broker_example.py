# SPDX-License-Identifier: Apache-2.0
"""The example broker without the records lifecycle: ``examples/broker`` as it is, less the
records lanes, their actions, the grants' ceilings and the ``requires`` marks.  For the tests of everything else."""

from __future__ import annotations

import atexit
import functools
import re
import shutil
import tempfile
from pathlib import Path

from homelabnext.codemode.cli import main as codemode_main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "broker"
_ACTIONS = "|".join(
    (
        *("task.file", "task.update", "task.close", "hold.place", "hold.release", "finding.file"),
        *("deconfliction.register", "deconfliction.close", "deconfliction.match"),
        *("records.read", "records.list", "recall.ack", "recall.status"),
    )
)


def _plain(text: str) -> str:
    text = re.sub(r"(?ms)^  # the records tree \(ADR-0044\).*?(?=^# risk:)", "", text)
    text = re.sub(
        r"(?m)^ +# (?:the reads of the records|the highest label of a record).*\n", "", text
    )
    text = re.sub(r"(?m)^ +tlp_ceiling: .*\n", "", text)
    text = re.sub(rf"(?m)^  - \{{action: (?:{_ACTIONS}),.*\n     risk:.*\n", "", text)
    text = re.sub(r"(?m)^ +requires: \{approved_record: true\},\n", "", text)
    return re.sub(rf"(?:{_ACTIONS}),\s+", "", text)


@functools.cache
def directory() -> Path:
    """A copy of the example broker, made once per test process and removed with it."""
    home = Path(tempfile.mkdtemp(prefix="hnx-plain-broker-"))
    atexit.register(shutil.rmtree, home, ignore_errors=True)
    out = home / "broker"
    shutil.copytree(EXAMPLES, out)
    for name in ("manifest.yml", "manifest.production.yml"):
        (out / name).write_text(_plain((out / name).read_text(encoding="utf-8")), "utf-8")
    return out


@functools.cache
def index() -> Path:
    """The Code Mode files of :func:`directory`, as ``examples/codemode`` are of the example."""
    out = directory().parent / "codemode"
    shutil.copytree(EXAMPLES.parent / "codemode", out)
    manifest = str(directory() / "manifest.yml")
    assert codemode_main(["gen", "--manifest", manifest, "--out", str(out)]) == 0
    return out
