# SPDX-License-Identifier: Apache-2.0
"""A two-UPS copy of the four-box example, and the recorded upsd transcripts as readings, for
the UPS plan and runner tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import yaml

from homelabnext.recovery import ups_cli, ups_run
from homelabnext.status import nut

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "four-box-lab"
RECORDED = ROOT / "tests" / "status" / "fixtures" / "nut"
DERIVED = ROOT / "tests" / "recovery" / "fixtures" / "ups-replay"
STOP = "/etc/hnx/fleet-stop/stop"


def lab(tmp: Path, *, power: dict[str, str] | None = None) -> Path:
    """The example with a second UPS. ``power``: host -> its ``power.ups`` (default: sensor-1
    and detonation-1 on ups-b, the rest on ups-a)."""
    d = tmp / "lab"
    shutil.copytree(EXAMPLE, d)
    site = yaml.safe_load((d / "site.yml").read_text())
    wanted = {"sensor-1": "ups-b", "detonation-1": "ups-b"} if power is None else power
    if any("ups-b" in v for v in wanted.values()):
        first = site["power"]["ups"][0]
        site["power"]["ups"].append({**first, "id": "ups-b", "nut_name": "ups-b", "serial": "EX-2"})
        (d / "site.yml").write_text(yaml.safe_dump(site, sort_keys=False))
    for host, ups in wanted.items():
        path = d / "guests" / f"{host}.yml"
        doc = yaml.safe_load(path.read_text())
        doc["power"] = (
            {"ups": "none", "reason": "runs from the wall by design"}
            if ups == "none"
            else {"ups": ups.split("+") if "+" in ups else ups}
        )
        path.write_text(yaml.safe_dump(doc, sort_keys=False))
    nodes = d / "guests" / "_nodes.yml"
    doc = yaml.safe_load(nodes.read_text())
    for host, spec in doc["nodes"].items():
        if host in wanted:
            spec.pop("power", None)
    nodes.write_text(yaml.safe_dump(doc, sort_keys=False))
    return d


def plan_args(d: Path, *extra: str) -> list[str]:
    return [
        "--registry", str(d / "services.yml"),
        "--guests", str(d / "guests"),
        "--site", str(d / "site.yml"),
        *extra,
    ]  # fmt: skip


def make_plan(d: Path, *extra: str) -> dict:
    import argparse

    ap = argparse.ArgumentParser()
    ups_cli.arguments(ap)
    return ups_cli.make(ap.parse_args(plan_args(d, *extra)))


def variables(path: Path, ups: str) -> dict[str, str]:
    """One UPS's ``LIST VAR`` in a transcript."""
    out = {}
    for line in path.read_text().splitlines():
        if line.startswith(f"S: VAR {ups} "):
            w = nut.split_words(line[3:])
            out[w[2]] = w[3]
    assert out, f"{path}: no variables of {ups}"
    return out


def recorded(name: str, ups: str = "ups-a", **change) -> ups_run.Reading:
    var = variables(RECORDED / f"{name}.txt", ups)
    var.update({k.replace("_", "."): v for k, v in change.items()})
    got = ups_run.reading(var)
    assert got is not None
    return got


class Recorder:
    """The commands of a runner: what it was told to do, and nothing done."""

    def __init__(self, fail: str | None = None):
        self.calls: list[str] = []
        self.fail = fail

    def stop_file(self, path: str) -> None:
        self._note(f"stop-file {path}")

    def guests(self) -> None:
        self._note("guests")

    def halt(self) -> None:
        self._note("halt")

    def _note(self, what: str) -> None:
        self.calls.append(what)
        if self.fail == what:
            raise OSError("refused")


class Rig:
    """A runner over a list of readings (the last one repeats), with a clock that only sleeping
    moves."""

    def __init__(self, entry, readings, *, commands=None, others=lambda: 0, **settings):
        self.readings = list(readings)
        self.now = 0.0
        self.log: list[str] = []
        self.commands = commands
        self.runner = ups_run.Runner(
            entry,
            ups_run.Settings(**settings),
            read=self._read,
            others=others,
            commands=commands,
            log=self.log.append,
            clock=lambda: self.now,
            sleep=self._sleep,
        )

    def _read(self):
        return self.readings.pop(0) if len(self.readings) > 1 else self.readings[0]

    def _sleep(self, seconds: float) -> None:
        assert seconds > 0
        self.now += seconds

    def polls(self, n: int) -> str | None:
        """Up to ``n`` polls, ``poll_s`` apart; the first outcome."""
        for _ in range(n):
            out = self.runner.step_once()
            if out:
                return out
            self.now += self.runner.s.poll_s
        return None
