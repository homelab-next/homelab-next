# SPDX-License-Identifier: Apache-2.0
"""``hnx scripts run``, ``hnx invariants controls`` and the positive-control rule of
``runner-lint`` (ADR-0049 decision 7)."""

from __future__ import annotations

import pathlib

import pytest
import yaml

from homelabnext.invariants.__main__ import main as invariants_main
from homelabnext.invariants.api import Context
from homelabnext.invariants.controls import run_controls
from homelabnext.scripts.catalog import build, write
from homelabnext.scripts.cli import main
from homelabnext.scripts.header import validate
from homelabnext.scripts.run import parse_observable

ROOT = pathlib.Path(__file__).resolve().parents[2]

# a check that reads a count and fails when it is not zero; MODE makes it misbehave
CHECK = """#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: NAME
#   kind: KIND
#   purpose: Fail when the input holds anything but a zero.
#   owner: maintainers
#   trigger: [manual]
#   inputs: a file
#   outputs: nothing
#   exit:
#     "0": zero
#     "1": not zero
EXTRA
import argparse, sys

p = argparse.ArgumentParser()
p.add_argument("--input", default="live.txt")
p.add_argument("--code", type=int, default=1)
p.add_argument("rest", nargs="*")
a = p.parse_args()
text = open(a.input).read().strip()
if text == "crash":
    raise RuntimeError("boom")
if text == "args":
    sys.exit(40 + len(a.rest))
sys.exit(0 if text == "0" else a.code)
"""


def script(name: str, kind: str = "check", extra: str = "#   fixture_arg: --input") -> str:
    return CHECK.replace("NAME", name).replace("KIND", kind).replace("EXTRA", extra)


def put(root: pathlib.Path, files: dict[str, str]) -> pathlib.Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


@pytest.fixture
def root(tmp_path):
    return put(
        tmp_path,
        {
            "tools/count.py": script("count"),
            "tools/plain.py": script("plain", extra=""),
            "tools/helper.py": script("helper", kind="tool", extra=""),
            "modules/demo/scripts/own.py": script("own"),
            "live.txt": "0\n",
            "bad.txt": "3\n",
            "good.txt": "0\n",
            "crash.txt": "crash\n",
            "args.txt": "args\n",
        },
    )


def run(root, *argv) -> int:
    return main(["--root", str(root), "run", *argv])


# ---- hnx scripts run --------------------------------------------------------------------------


def test_run_returns_the_checks_own_exit_code_and_passes_arguments_as_they_are(root):
    assert run(root, "tools/count") == 0
    assert run(root, "tools/count", "--input", "bad.txt") == 1
    assert run(root, "tools/count", "--input", "bad.txt", "--code", "7") == 7
    # no shell: the metacharacters are two arguments of the script
    assert run(root, "tools/count", "--input", "args.txt", ";", "$(false)") == 42
    assert run(root, "demo/own", "--input", "bad.txt") == 1


@pytest.mark.parametrize(
    ("ref", "why"),
    [
        ("tools/helper", "not a check"),
        ("tools/nothing", "unknown script"),
        ("tools/own", "own is demo/own"),
        ("count", "<module or component>/<script id>"),
    ],
)
def test_run_refuses_by_name_with_could_not_measure(root, capsys, ref, why):
    assert run(root, ref, "--input", "bad.txt") == 100
    err = capsys.readouterr().err
    assert ref in err and why in err


def test_run_refuses_an_ambiguous_id(root, capsys):
    put(root, {"tools/twin.py": script("count")})
    assert run(root, "tools/count") == 100
    assert "ambiguous" in capsys.readouterr().err


@pytest.mark.parametrize(
    "text",
    [
        "hnx scripts run tools/count && true",
        "hnx scripts run tools/count | grep x",
        "hnx scripts run tools/count; true",
        "hnx scripts run tools/count > out",
        "true\nhnx scripts run tools/count",
        "python3 tools/count.py",
        "hnx scripts list",
    ],
)
def test_only_one_plain_scripts_run_command_is_that_form(text):
    assert parse_observable(text) is None


def test_the_installed_hnx_and_quoted_arguments_are_that_form():
    text = "/opt/hnx/bin/hnx scripts run demo/own --name 'a b'"
    assert parse_observable(text) == ("demo/own", ["--name", "a b"])


# ---- fixture_arg ------------------------------------------------------------------------------


def test_fixture_arg_is_an_option_of_a_check():
    head = yaml.safe_load((ROOT / "schemas/platform/examples/script_header.check.yml").read_text())
    assert validate(head) == []
    assert validate({**head, "fixture_arg": "PATH"})
    tool = {k: v for k, v in head.items() if k != "invariant"}
    assert validate({**tool, "kind": "tool"})


# ---- hnx invariants controls ------------------------------------------------------------------


def crit(cid="demo/x", ref="tools/count", control=None, observable=None, **extra):
    c = {
        "id": cid,
        "statement": "A statement that is long enough to pass.",
        "evidence": "auto",
        "observable": observable or f"hnx scripts run {ref}",
        "expected": "exit 0",
        "remediation": "A remediation that is long enough.",
        **extra,
    }
    if control:
        c["positive_control"] = control
    return c


def controls(root, *criteria):
    return run_controls(list(criteria), build(root), root)


def test_a_check_that_fails_on_its_fixture_is_caught(root):
    report = controls(root, crit(control={"fixture": "bad.txt"}))
    assert report.caught == ["demo/x"] and report.exit_code == 0


def test_a_check_that_passes_on_its_fixture_fails_controls(root):
    report = controls(root, crit(control={"fixture": "good.txt"}))
    assert report.passed == ["demo/x"] and report.exit_code == 1


@pytest.mark.parametrize(
    ("criterion", "why"),
    [
        (crit(control={"fixture": "absent.txt"}), "no such file"),
        (crit(control={"fixture": "../bad.txt"}), "no such file"),
        (crit(ref="tools/plain", control={"fixture": "bad.txt"}), "no fixture_arg"),
        (crit(ref="tools/helper", control={"fixture": "bad.txt"}), "not a check"),
        (crit(control={"fixture": "bad.txt"}, observable="false"), "not one `hnx scripts run`"),
        (crit(control={"fixture": "crash.txt"}), "a crash, exit 1"),
        (crit(control={"fixture": "bad.txt"}, ref="tools/count --nope"), "a usage error, exit 2"),
        (crit(control={"fixture": "bad.txt"}, ref="tools/count --code 100"), "no verdict"),
    ],
)
def test_a_control_that_cannot_run_is_its_own_failure_never_a_pass(root, criterion, why):
    report = controls(root, criterion)
    assert not report.caught and not report.passed
    assert why in report.cannot_run["demo/x"]
    assert report.exit_code == 100


def test_a_control_that_times_out_cannot_run(root):
    import subprocess

    def slow(argv, timeout):
        raise subprocess.TimeoutExpired(argv, timeout)

    c = crit(control={"fixture": "bad.txt"}, timeout=3)
    report = run_controls([c], build(root), Context(root, run=slow))
    assert report.cannot_run == {"demo/x": "timeout after 3s"}


def test_other_controls_are_counted_as_not_run(root, tmp_path, capsys):
    register = tmp_path / "register.yml"
    criteria = [
        crit("demo/seeded", control={"seeded": "a lab procedure"}),
        crit("demo/bad", control={"fixture": "good.txt"}),
        crit("demo/none"),
    ]
    register.write_text(yaml.safe_dump({"criteria": criteria}))
    assert invariants_main(["controls", str(register), "--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "PASSED      demo/bad" in out and "not-run     demo/seeded" in out
    assert "1 passed on the fixture, 0 could not run, 1 not run here" in out
    register.write_text("criteria: nope\n")
    assert invariants_main(["controls", str(register), "--root", str(root)]) == 2


# ---- runner-lint ------------------------------------------------------------------------------

HOURLY = "*-*-* *:07:00 UTC"


def lint(root, capsys, *criteria, allow=None):
    put(
        root,
        {
            "modules/demo/module.yml": "contributes:\n  invariants:\n    - file: c.yml\n",
            "modules/demo/c.yml": yaml.safe_dump({"criteria": list(criteria)}),
            "examples/registers/invariants.yml": "criteria: []\n",
        },
    )
    if allow is not None:
        put(root, {"tools/positive_control.allow.yml": yaml.safe_dump({"allow": allow})})
    write(root, build(root))
    code = main(["--root", str(root), "runner-lint"])
    out = capsys.readouterr()
    return code, out.out + out.err


def control_lines(out: str) -> list[str]:
    """The control rule's findings (the small tree has other, unrelated M-04 findings)."""
    return [ln for ln in out.splitlines() if "control" in ln]


ENTRY = {"id": "demo/x", "reason": "a reason that is long enough"}


def test_a_scheduled_criterion_without_a_control_fails_the_lint(root, capsys):
    code, out = lint(root, capsys, crit(cadence=HOURLY))
    assert code == 1
    assert any("demo/x has a cadence and no positive_control" in ln for ln in control_lines(out))
    # the reviewed list excuses it; an unscheduled criterion needs none
    assert control_lines(lint(root, capsys, crit(cadence=HOURLY), allow=[ENTRY])[1]) == []
    assert control_lines(lint(root, capsys, crit(), allow=[])[1]) == []


def test_an_entry_that_matches_nothing_is_stale(root, capsys):
    done = crit(cadence=HOURLY, control={"seeded": "a lab procedure"})
    code, out = lint(root, capsys, done, allow=[ENTRY])
    assert code == 1 and any("stale entry" in ln for ln in control_lines(out))


def test_the_list_needs_reasons(root, capsys):
    code, out = lint(root, capsys, crit(), allow=[{"id": "demo/x", "reason": "no"}])
    assert code == 2 and "positive_control.allow.yml" in out


@pytest.mark.parametrize(
    ("criterion", "why"),
    [
        (crit(ref="tools/plain", control={"fixture": "bad.txt"}), "declares no fixture_arg"),
        (
            crit(observable="python3 tools/plain.py", control={"fixture": "bad.txt"}),
            "not one `hnx scripts run`",
        ),
    ],
)
def test_a_fixture_control_needs_a_script_with_fixture_arg(root, capsys, criterion, why):
    code, out = lint(root, capsys, criterion)
    assert code == 1
    assert any("fixture control refused" in ln and why in ln for ln in control_lines(out))


def test_a_fixture_control_on_a_script_with_fixture_arg_is_accepted(root, capsys):
    out = lint(root, capsys, crit(cadence=HOURLY, control={"fixture": "bad.txt"}))[1]
    assert not any("fixture control refused" in ln for ln in control_lines(out))


def test_a_register_criterion_that_runs_a_check_by_id_is_seen_by_m04(root, capsys):
    put(root, {"examples/registers/invariants.yml": yaml.safe_dump({"criteria": [crit("A-01")]})})
    write(root, build(root))
    main(["--root", str(root), "runner-lint"])
    assert "criterion A-01 runs it, but its header's invariant list omits it" in (
        capsys.readouterr().out
    )


# ---- what must never read as a verdict --------------------------------------------------------

HEADER = (
    CHECK.split("import argparse")[0]
    .replace("KIND", "check")
    .replace("EXTRA", "#   fixture_arg: --input")
)
SHELL = HEADER.replace("#!/usr/bin/env python3", "#!/usr/bin/env bash")


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("tools/broken.py", HEADER.replace("NAME", "broken") + "def (:\n"),
        ("tools/broken.sh", SHELL.replace("NAME", "broken") + "if true; then\n"),
    ],
)
def test_a_check_that_does_not_parse_cannot_run(root, path, text):
    put(root, {path: text})
    report = controls(root, crit(ref="tools/broken", control={"fixture": "bad.txt"}))
    assert not report.caught
    assert "does not parse" in report.cannot_run["demo/x"]


def test_a_shell_check_that_parses_is_judged(root):
    put(root, {"tools/sh.sh": SHELL.replace("NAME", "sh") + "exit 1\n"})
    assert controls(root, crit(ref="tools/sh", control={"fixture": "bad.txt"})).caught


def test_output_that_is_not_utf8_cannot_run_and_the_rest_still_run(root):
    body = "import sys\nsys.stdout.buffer.write(b'\\xff')\nsys.exit(1)\n"
    put(root, {"tools/bytes.py": HEADER.replace("NAME", "bytes") + body})
    report = controls(
        root,
        crit("demo/a", ref="tools/bytes", control={"fixture": "bad.txt"}),
        crit("demo/b", control={"fixture": "bad.txt"}),
    )
    assert report.cannot_run == {"demo/a": "its output is not UTF-8"}
    assert report.caught == ["demo/b"] and report.exit_code == 100


def test_an_unexpected_error_is_that_controls_alone(root):
    def flaky(argv, timeout):
        if "--code" in argv:
            raise RuntimeError("boom")
        return 1, "finding"

    criteria = [
        crit("demo/a", ref="tools/count --code 1", control={"fixture": "bad.txt"}),
        crit("demo/b", control={"fixture": "bad.txt"}),
    ]
    report = run_controls(criteria, build(root), Context(root, run=flaky))
    assert report.cannot_run == {"demo/a": "RuntimeError: boom"} and report.caught == ["demo/b"]


def test_a_double_dash_in_the_observable_cannot_hide_the_fixture(root):
    put(root, {"live.txt": "3\n"})  # the live source fails; the fixture would pass
    report = controls(root, crit(ref="tools/count --", control={"fixture": "good.txt"}))
    assert not report.caught
    assert "`--`" in report.cannot_run["demo/x"]


def test_an_observable_that_gives_the_fixture_option_is_no_control(root):
    report = controls(
        root, crit(ref="tools/count --input bad.txt", control={"fixture": "good.txt"})
    )
    assert not report.passed and not report.caught
    assert "a recorded input" in report.cannot_run["demo/x"]


@pytest.mark.parametrize("args", [["--", "a"], ["a", "--", "b"]])
def test_run_passes_a_double_dash_on(root, args):
    body = "import sys\nsys.exit(10 * len(sys.argv[1:]) + sys.argv[1:].count('--'))\n"
    put(root, {"tools/argv.py": HEADER.replace("NAME", "argv") + body})
    assert run(root, "tools/argv", *args) == 10 * len(args) + 1


@pytest.mark.parametrize("ref", ["wrong/count", "tools/helper"])
def test_m04_reports_a_criterion_whose_command_would_be_refused(root, capsys, ref):
    register = yaml.safe_dump({"criteria": [crit("A-01", ref=ref)]})
    put(root, {"examples/registers/invariants.yml": register})
    write(root, build(root))
    assert main(["--root", str(root), "runner-lint"]) == 1
    out = capsys.readouterr().out
    assert "criterion A-01: `scripts run` refuses" in out
    assert "criterion A-01 runs it" not in out
