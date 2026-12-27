# SPDX-License-Identifier: Apache-2.0
"""How many role tests' first runs ``rolerun`` starts at once."""

from __future__ import annotations

import os
import subprocess
import sys
import types
from pathlib import Path

import pytest
import rolerun
from rolerun import MAX_WORKERS, workers

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _not_under_xdist(monkeypatch):
    """These tests state the serial arithmetic whatever runs them (``-n`` sets the real figure)."""
    monkeypatch.setattr(rolerun, "XDIST_WORKERS", 1)
    monkeypatch.setattr(rolerun, "XDIST_WHOLE_FILES", True)


@pytest.mark.parametrize(
    ("cpus", "expected"),
    [(1, 1), (4, 4), (MAX_WORKERS, MAX_WORKERS), (64, MAX_WORKERS), (0, 1)],
)
def test_first_runs_start_one_per_cpu_up_to_the_cap(cpus, expected):
    assert workers(env={}, cpus=cpus) == expected


@pytest.mark.parametrize(("raw", "expected"), [("1", 1), ("3", 3), ("32", 32), (" 2 ", 2)])
def test_the_environment_sets_the_count(raw, expected):
    assert workers(env={"HNX_ROLERUN_WORKERS": raw}, cpus=64) == expected


@pytest.mark.parametrize("raw", ["0", "-1", "two", "", "1.5", "10000"])
def test_a_count_that_is_not_a_positive_integer_is_refused(raw):
    with pytest.raises(ValueError, match="HNX_ROLERUN_WORKERS is a positive integer"):
        workers(env={"HNX_ROLERUN_WORKERS": raw}, cpus=4)


def test_the_first_runs_are_started_by_as_many_workers_as_workers_says(
    monkeypatch, tmp_path_factory
):
    started = []

    class Pool(rolerun.ThreadPoolExecutor):
        def __init__(self, max_workers):
            started.append(max_workers)
            super().__init__(max_workers=max_workers)

    monkeypatch.setattr(rolerun, "ThreadPoolExecutor", Pool)
    monkeypatch.setattr(rolerun, "workers", lambda: 3)

    def case(tmp):
        return {"runner": lambda _tmp: "ran"}

    module = types.ModuleType("m")
    node = types.SimpleNamespace(
        nodeid="m::t", name="t", module=module, function=types.SimpleNamespace(hnx_first_run=case)
    )
    node.session = types.SimpleNamespace(items=[node])
    run = rolerun.prefetch_first_runs(types.SimpleNamespace(node=node), tmp_path_factory)
    assert started == [3]
    assert run[0] == "ran"


def test_a_very_large_explicit_count_is_allowed():
    # an override is the operator's call: only the default is capped at MAX_WORKERS
    assert workers(env={"HNX_ROLERUN_WORKERS": "9999"}, cpus=4) == 9999


def test_one_pool_starts_the_first_runs_of_every_module(monkeypatch, tmp_path_factory):
    """The first test to ask starts every module's marked first runs in one pool, not one pool per
    module: a module with one marked test used to run it alone, the other workers idle."""
    pools = []

    class Pool(rolerun.ThreadPoolExecutor):
        def __init__(self, max_workers):
            pools.append([])
            super().__init__(max_workers=max_workers)

        def map(self, fn, jobs):
            jobs = list(jobs)
            pools[-1].extend(nid for nid, _, _ in jobs)
            return super().map(fn, jobs)

    monkeypatch.setattr(rolerun, "ThreadPoolExecutor", Pool)
    monkeypatch.setattr(rolerun, "_FIRST_RUNS", {})

    def node(mod, name):
        def case(tmp):
            return {"runner": lambda _tmp: f"ran {mod.__name__}::{name}"}

        return types.SimpleNamespace(
            nodeid=f"{mod.__name__}::{name}", name=name, module=mod,
            function=types.SimpleNamespace(hnx_first_run=case),
            get_closest_marker=lambda _name: None, iter_markers=lambda _name: [],
        )  # fmt: skip

    a, b = types.ModuleType("a"), types.ModuleType("b")
    items = [node(a, "t1"), node(b, "t2"), node(b, "t3")]
    session = types.SimpleNamespace(items=items)
    for it in items:
        it.session = session
    got = [rolerun.prefetch_first_runs(types.SimpleNamespace(node=it), tmp_path_factory)[0]
           for it in items]  # fmt: skip
    assert pools == [["a::t1", "b::t2", "b::t3"]]
    assert got == ["ran a::t1", "ran b::t2", "ran b::t3"]


def test_parallel_cases_are_split_in_order_and_put_back_in_order(monkeypatch, tmp_path):
    chunks = []

    def chunk(tmp, tag, role, tasks_from, base_vars, overrides, env):
        chunks.append((tag, [o["i"] for o in overrides]))
        return [(o["i"] % 2 == 0, f"case {o['i']}") for o in overrides]

    monkeypatch.setattr(rolerun, "_run_case_chunk", chunk)
    monkeypatch.setattr(rolerun, "workers", lambda: 3)
    cases = [{"i": i} for i in range(7)]
    got = rolerun.run_cases(tmp_path, "r", "health", {}, cases, parallel=True)
    assert got == [(i % 2 == 0, f"case {i}") for i in range(7)]
    assert sorted(chunks) == [("-0", [0, 1, 2]), ("-1", [3, 4, 5]), ("-2", [6])]
    chunks.clear()
    assert rolerun.run_cases(tmp_path, "r", "health", {}, cases) == got  # one process by default
    assert chunks == [("", list(range(7)))]


def test_an_xdist_worker_takes_its_share_of_the_cpus(monkeypatch):
    monkeypatch.setattr(rolerun, "XDIST_WORKERS", 4)
    assert workers(env={}, cpus=16) == 4
    assert workers(env={}, cpus=8) == 2
    assert workers(env={}, cpus=2) == 1  # never none
    assert workers(env={"HNX_ROLERUN_WORKERS": "6"}, cpus=2) == 6  # the explicit count is whole


def test_an_xdist_worker_starts_only_its_own_modules_first_runs(monkeypatch, tmp_path_factory):
    """Every worker collects every test but runs only the files it is handed: a worker that
    prefetched the whole session would start each role run once per worker."""
    started = []
    monkeypatch.setattr(rolerun, "XDIST_WORKERS", 2)
    monkeypatch.setattr(rolerun, "_FIRST_RUNS", {})

    def node(path, name):
        def case(tmp):
            started.append(f"{path}::{name}")
            return {"runner": lambda _tmp: f"ran {path}::{name}"}

        return types.SimpleNamespace(
            nodeid=f"{path}::{name}", name=name, path=path,
            function=types.SimpleNamespace(hnx_first_run=case),
            get_closest_marker=lambda _name: None, iter_markers=lambda _name: [],
        )  # fmt: skip

    items = [node("a.py", "t1"), node("a.py", "t2"), node("b.py", "t3")]
    session = types.SimpleNamespace(items=items)
    for it in items:
        it.session = session
    run = rolerun.prefetch_first_runs(types.SimpleNamespace(node=items[0]), tmp_path_factory)
    assert run[0] == "ran a.py::t1" and sorted(started) == ["a.py::t1", "a.py::t2"]
    # a file spread over the workers: each test starts its own first run and no other
    started.clear()
    monkeypatch.setattr(rolerun, "_FIRST_RUNS", {})
    monkeypatch.setattr(rolerun, "XDIST_WHOLE_FILES", False)
    run = rolerun.prefetch_first_runs(types.SimpleNamespace(node=items[1]), tmp_path_factory)
    assert run[0] == "ran a.py::t2" and started == ["a.py::t2"]


@pytest.mark.parametrize(("dist", "whole"), [("loadfile", "True"), ("worksteal", "False")])
def test_a_worker_knows_whether_a_file_stays_whole(tmp_path, dist, whole):
    probe = tmp_path / "test_probe.py"
    probe.write_text(
        "import pytest, rolerun\n"
        "@pytest.mark.parametrize('n', range(2))\n"
        f"def test_probe(n):\n    assert rolerun.XDIST_WHOLE_FILES is {whole}\n"
    )
    pytest.importorskip("xdist")
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "2", "--dist", dist,
         "--confcutdir", str(ROOT), "-c", str(ROOT / "pyproject.toml"), "--rootdir", str(ROOT),
         "-p", "tests.suite_policy", "-p", "tests.roles.conftest", str(probe)],
        cwd=ROOT, capture_output=True, text=True, check=False,
        env={**os.environ, "PYTHONPATH": f"{ROOT}:{Path(__file__).parent}"},
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
