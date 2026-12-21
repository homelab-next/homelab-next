# SPDX-License-Identifier: Apache-2.0
"""The escape probe's record of its attempts, as the unit suite reads it (no systemd needed)."""

from conformance.suites.agent_runner_unit import UnmeasuredEscape, _attempts


def test_attempts_reads_each_exit_status_and_stderr_tail(tmp_path):
    mark = tmp_path / "escaped"
    mark.write_text(
        "user-run rc=1 err=Failed to connect to bus: No such file or directory\n"
        "scope rc=-1 err=TimeoutExpired: timed out\n"
        "tried\n"
    )
    assert _attempts(mark) == {
        "user-run": (1, "Failed to connect to bus: No such file or directory"),
        "scope": (-1, "TimeoutExpired: timed out"),
    }


def test_attempts_of_an_unrecorded_marker_is_empty(tmp_path):
    mark = tmp_path / "escaped"
    mark.write_text("tried\n")
    assert _attempts(mark) == {}


def test_unmeasured_escape_is_not_an_assertion():
    # an AssertionError would be a failure the mutant test reads as "caught"
    assert not issubclass(UnmeasuredEscape, AssertionError)
