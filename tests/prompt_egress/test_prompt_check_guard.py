# SPDX-License-Identifier: Apache-2.0
"""The CLI guard (``hnx prompt-check exec``): a refused prompt never starts the client, an allowed one
reaches it byte for byte, only the allowed argument shape is accepted, and each call leaves one
record line with no prompt text.

The client is a fake: a small script that stores what it was given and leaves a marker.
"""

import io
import json
import os
import stat
import sys
from datetime import UTC, datetime

import pytest

from homelabnext import cli
from homelabnext import prompt_egress as pe

CLEAN = b"Public article text about CVE-2025-12345.\n\xc3\xa9 caf\xc3\xa9\n"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def _token() -> str:
    return "ghp" + "_" + "Ab1Cd2Ef3Gh4" + "Ij5Kl6Mn7Op8" + "Qr9St0Uv1Wx2"


@pytest.fixture
def client(tmp_path):
    """A fake client named like the real one; marker, stdin and argv are written where it ran."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    path = bindir / "claude"
    out = tmp_path / "out"
    out.mkdir()
    path.write_text(
        f"#!{sys.executable}\n"
        "import sys, pathlib\n"
        f"d = pathlib.Path({str(out)!r})\n"
        "(d / 'stdin').write_bytes(sys.stdin.buffer.read())\n"
        "(d / 'argv').write_text(chr(10).join(sys.argv[1:]))\n"
        "(d / 'marker').write_text('started')\n"
        "sys.stdout.write('answer')\n"
        "sys.exit(7)\n"
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path, out


def _run(monkeypatch, capfd, stdin: bytes, argv: list[str]):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin)))
    code = cli.main(["prompt-check", "exec", *argv])
    return code, capfd.readouterr()


def _lines(path) -> list[dict]:
    return [json.loads(x) for x in path.read_text().splitlines()]


def test_a_refused_prompt_never_starts_the_client(client, tmp_path, monkeypatch, capfd):
    path, out = client
    rec = tmp_path / "rec.jsonl"
    prompt = f"summarise this\ntoken is {_token()}\n".encode()
    code, cap = _run(
        monkeypatch,
        capfd,
        prompt,
        ["--record-file", str(rec), "--", str(path), "-p", "--model", "sonnet"],
    )
    assert code == pe.EXIT_REFUSED
    assert not (out / "marker").exists()
    assert "answer" not in cap.out
    (line,) = _lines(rec)
    assert line["verdict"] == "refused" and "token" in line["classes"]
    assert _token().encode() not in rec.read_bytes() + cap.out.encode() + cap.err.encode()


def test_an_allowed_prompt_reaches_the_client_byte_for_byte(client, tmp_path, monkeypatch, capfd):
    path, out = client
    rec = tmp_path / "rec.jsonl"
    code, cap = _run(
        monkeypatch,
        capfd,
        CLEAN,
        ["--record-file", str(rec), "--", str(path), "-p", "--model", "sonnet"],
    )
    assert (out / "stdin").read_bytes() == CLEAN
    assert (out / "argv").read_text().split("\n") == ["-p", "--model", "sonnet"]
    assert (out / "marker").exists()
    assert code == 7  # the client's own exit code is passed through
    assert cap.out == "answer"


def test_one_record_line_per_call_with_provider_and_model_and_no_prompt_text(
    client, tmp_path, monkeypatch, capfd
):
    path, _out = client
    rec = tmp_path / "rec.jsonl"
    common = ["--record-file", str(rec), "--caller", "cti:daily", "--provider", "claude-cli"]
    _run(monkeypatch, capfd, CLEAN, [*common, "--", str(path), "-p", "--model=sonnet"])
    _run(monkeypatch, capfd, b"x " + _token().encode(), [*common, "--", str(path), "-p"])
    first, second = _lines(rec)
    assert first["verdict"] == "allowed" and second["verdict"] == "refused"
    assert first["destination"] == {"provider": "claude-cli", "model": "sonnet"}
    assert first["caller"] == "cti:daily"
    assert first["size"] == len(CLEAN)
    raw = rec.read_bytes()
    assert b"CVE-2025-12345" not in raw and _token().encode() not in raw


def test_without_a_record_file_the_line_goes_to_stderr_not_stdout(client, monkeypatch, capfd):
    path, _out = client
    _code, cap = _run(monkeypatch, capfd, CLEAN, ["--", str(path), "-p"])
    assert cap.out == "answer"
    assert json.loads(cap.err.strip().splitlines()[0])["verdict"] == "allowed"


@pytest.mark.parametrize(
    "args",
    [
        ["summarise the report"],  # a prompt given as an argument
        ["-p", "summarise the report"],
        ["-p", "--model", "sonnet", "extra words"],
        ["-p", "--system-prompt", "x"],  # a flag outside the shape
        ["--model", "sonnet"],  # not print mode: no stdin prompt
        ["-p", "--model"],  # a flag with no value
        ["-p", "--model", "two words"],
        ["-p", "--model", "-p"],
        ["-p", "-p"],
        ["-p", "--model", "a", "--model=b"],
        ["-p", "--tools"],  # only empty, and only in one word
        ["-p", "--tools", ""],
        ["-p", "--tools=Bash"],
        ["-p", "--tools=", "--tools="],
        ["-p", "--strict-mcp-config=x"],
        [],
    ],
)
def test_an_argument_shape_outside_the_allowed_one_is_refused(
    args, client, tmp_path, monkeypatch, capfd
):
    path, out = client
    rec = tmp_path / "rec.jsonl"
    code, _cap = _run(
        monkeypatch, capfd, CLEAN, ["--record-file", str(rec), "--", str(path), *args]
    )
    assert code == pe.EXIT_REFUSED
    assert not (out / "marker").exists()
    (line,) = _lines(rec)
    assert "call-shape" in line["classes"]
    for word in ("summarise", "extra words", "two words"):
        assert word.encode() not in rec.read_bytes()


def test_a_call_that_leaves_the_model_no_tools_is_allowed(client, monkeypatch, capfd):
    path, out = client
    args = ["-p", "--model", "sonnet", "--tools=", "--strict-mcp-config"]
    code, _ = _run(monkeypatch, capfd, CLEAN, ["--", str(path), *args])
    assert code == 7 and (out / "argv").read_text().split("\n") == args


def test_a_client_with_no_allowed_shape_is_refused(tmp_path, monkeypatch, capfd):
    other = tmp_path / "other"
    other.write_text("#!/bin/sh\ntouch " + str(tmp_path / "marker") + "\n")
    other.chmod(0o755)
    code, _ = _run(monkeypatch, capfd, CLEAN, ["--", str(other), "-p"])
    assert code == pe.EXIT_REFUSED and not (tmp_path / "marker").exists()


def test_observe_records_an_unknown_shape_and_runs_the_client(client, tmp_path, monkeypatch, capfd):
    # observe is the first days on real calls: a shape the table does not know is found there
    path, out = client
    settings = tmp_path / "s.json"
    settings.write_text(json.dumps({"mode": "observe"}))
    rec = tmp_path / "rec.jsonl"
    code, _ = _run(
        monkeypatch,
        capfd,
        CLEAN,
        ["--settings", str(settings), "--record-file", str(rec), "--", str(path), "--odd"],
    )
    assert code == 7 and (out / "marker").exists()
    (line,) = _lines(rec)
    assert line["verdict"] == "observed" and "call-shape" in line["classes"]


def test_enforce_refuses_an_unknown_shape(client, tmp_path, monkeypatch, capfd):
    path, out = client
    settings = tmp_path / "s.json"
    settings.write_text(json.dumps({"mode": "enforce"}))
    code, _ = _run(
        monkeypatch, capfd, CLEAN, ["--settings", str(settings), "--", str(path), "go on"]
    )
    assert code == pe.EXIT_REFUSED and not (out / "marker").exists()


def test_observe_starts_the_client_and_records_the_would_be_refusal(
    client, tmp_path, monkeypatch, capfd
):
    path, out = client
    settings = tmp_path / "s.json"
    settings.write_text(json.dumps({"mode": "observe"}))
    rec = tmp_path / "rec.jsonl"
    prompt = b"leak " + _token().encode()
    code, _cap = _run(
        monkeypatch,
        capfd,
        prompt,
        ["--settings", str(settings), "--record-file", str(rec), "--", str(path), "-p"],
    )
    assert code == 7 and (out / "marker").exists()
    assert (out / "stdin").read_bytes() == prompt
    (line,) = _lines(rec)
    assert line["verdict"] == "observed" and line["mode"] == "observe"
    assert "token" in line["classes"]
    assert _token().encode() not in rec.read_bytes()


def test_an_unreadable_settings_file_refuses_and_never_starts_the_client(
    client, tmp_path, monkeypatch, capfd
):
    path, out = client
    code, cap = _run(
        monkeypatch,
        capfd,
        CLEAN,
        ["--settings", str(tmp_path / "missing.json"), "--", str(path), "-p"],
    )
    assert code == pe.EXIT_REFUSED and not (out / "marker").exists()
    assert json.loads(cap.err.splitlines()[0])["classes"].keys() == {"error"}


def test_a_fault_inside_the_check_never_starts_the_client(client, monkeypatch, capfd):
    path, out = client

    def boom(*_a):
        raise RuntimeError("detector fault " + _token())

    monkeypatch.setattr(pe, "DETECTORS", (boom,))
    code, cap = _run(monkeypatch, capfd, CLEAN, ["--", str(path), "-p"])
    assert code == pe.EXIT_REFUSED and not (out / "marker").exists()
    assert _token() not in cap.err + cap.out


def test_a_client_that_cannot_start_is_reported_after_an_allowed_check(
    tmp_path, monkeypatch, capfd
):
    code, cap = _run(monkeypatch, capfd, CLEAN, ["--", str(tmp_path / "claude"), "-p"])
    assert code == pe.EXIT_NO_CLIENT
    assert "could not be started" in cap.err


def test_an_unwritable_record_file_falls_back_to_stderr(client, tmp_path, monkeypatch, capfd):
    path, _out = client
    code, cap = _run(
        monkeypatch,
        capfd,
        CLEAN,
        ["--record-file", str(tmp_path / "no" / "such" / "rec"), "--", str(path), "-p"],
    )
    assert code == 7
    assert json.loads(cap.err.splitlines()[0])["verdict"] == "allowed"


def test_the_record_time_is_the_callers_clock_not_the_real_one():
    res = pe.guard(
        "/x/claude",
        ["-p"],
        CLEAN,
        pe.Settings(),
        run=lambda *a, **k: type("R", (), {"returncode": 0})(),
        emit=lambda _l: None,
        now=NOW,
    )
    assert res.record["time"] == "2026-01-02T03:04:05+00:00"
    assert res.exit_code == 0 and res.started


def test_the_record_file_is_not_followed_through_a_link(tmp_path):
    target = tmp_path / "target"
    target.write_text("keep")
    link = tmp_path / "rec"
    os.symlink(target, link)
    assert pe.append_record(str(link), "{}") is False
    assert target.read_text() == "keep"


# ------------------------------------------------------------------ observe: record, never block
def _observe_settings(tmp_path, mode="observe"):
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"mode": mode}))
    return path


def test_observe_records_content_classes_of_an_unknown_shape_too(
    client, tmp_path, monkeypatch, capfd
):
    path, out = client
    rec = tmp_path / "rec.jsonl"
    prompt = b"leak " + _token().encode()
    code, _ = _run(
        monkeypatch,
        capfd,
        prompt,
        [
            "--settings",
            str(_observe_settings(tmp_path)),
            "--record-file",
            str(rec),
            "--",
            str(path),
            "--odd",
        ],
    )
    assert code == 7 and (out / "stdin").read_bytes() == prompt
    (line,) = _lines(rec)
    assert line["verdict"] == "observed" and line["checked"] is False  # an argument was unseen
    assert {"call-shape", "token"} <= set(line["classes"])
    assert _token().encode() not in rec.read_bytes()


def test_observe_an_unreadable_prompt_is_recorded_as_not_checked_and_the_call_goes(
    client, tmp_path, monkeypatch, capfd
):
    path, out = client
    rec = tmp_path / "rec.jsonl"
    code, _ = _run(
        monkeypatch,
        capfd,
        b"\xff\xfe\x00",
        [
            "--settings",
            str(_observe_settings(tmp_path)),
            "--record-file",
            str(rec),
            "--",
            str(path),
            "-p",
        ],
    )
    assert code == 7 and (out / "marker").exists()
    (line,) = _lines(rec)
    assert line["verdict"] == "observed" and line["checked"] is False
    assert set(line["classes"]) == {"unscannable"}


def test_observe_a_fault_in_the_check_is_not_checked_never_clean(
    client, tmp_path, monkeypatch, capfd
):
    path, out = client

    def boom(*_a):
        raise RuntimeError("detector fault " + _token())

    monkeypatch.setattr(pe, "DETECTORS", (boom,))
    rec = tmp_path / "rec.jsonl"
    code, cap = _run(
        monkeypatch,
        capfd,
        CLEAN,
        [
            "--settings",
            str(_observe_settings(tmp_path)),
            "--record-file",
            str(rec),
            "--",
            str(path),
            "-p",
        ],
    )
    assert code == 7 and (out / "marker").exists()
    (line,) = _lines(rec)
    assert line["verdict"] != "allowed" and line["checked"] is False
    assert set(line["classes"]) == {"error"}
    assert _token() not in cap.err + cap.out + rec.read_text()


def test_enforce_still_refuses_an_unreadable_prompt_and_says_not_checked(
    client, tmp_path, monkeypatch, capfd
):
    path, out = client
    rec = tmp_path / "rec.jsonl"
    code, _ = _run(
        monkeypatch,
        capfd,
        b"\xff\xfe",
        [
            "--settings",
            str(_observe_settings(tmp_path, "enforce")),
            "--record-file",
            str(rec),
            "--",
            str(path),
            "-p",
        ],
    )
    assert code == pe.EXIT_REFUSED and not (out / "marker").exists()
    (line,) = _lines(rec)
    assert line["verdict"] == "refused" and line["checked"] is False


# ------------------------------------------------------------------ the report-only door
def _observe(monkeypatch, capfd, stdin: bytes, argv: list[str]):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin)))
    code = cli.main(["prompt-check", "observe", *argv])
    return code, capfd.readouterr()


def test_the_observe_door_records_a_would_be_refusal_and_exits_zero_even_with_enforce_settings(
    tmp_path, monkeypatch, capfd
):
    rec = tmp_path / "rec.jsonl"
    prompt = b"leak " + _token().encode()
    code, cap = _observe(
        monkeypatch,
        capfd,
        prompt,
        [
            "--settings",
            str(_observe_settings(tmp_path, "enforce")),
            "--record-file",
            str(rec),
            "--caller",
            "builder:test",
            "--provider",
            "claude-cli",
            "--model",
            "m1",
        ],
    )
    assert code == 0
    (line,) = _lines(rec)
    assert line["verdict"] == "observed" and line["mode"] == "observe" and line["checked"] is True
    assert "token" in line["classes"] and line["caller"] == "builder:test"
    assert line["destination"] == {"provider": "claude-cli", "model": "m1"}
    assert _token().encode() not in rec.read_bytes() + cap.out.encode() + cap.err.encode()


def test_the_observe_door_clean_prompt_is_allowed_and_checked(tmp_path, monkeypatch, capfd):
    rec = tmp_path / "rec.jsonl"
    code, _ = _observe(monkeypatch, capfd, CLEAN, ["--record-file", str(rec)])
    assert code == 0
    (line,) = _lines(rec)
    assert line["verdict"] == "allowed" and line["checked"] is True


def test_the_observe_door_unreadable_settings_is_not_checked_and_does_not_refuse(
    tmp_path, monkeypatch, capfd
):
    rec = tmp_path / "rec.jsonl"
    code, _ = _observe(
        monkeypatch,
        capfd,
        CLEAN,
        ["--settings", str(tmp_path / "missing.json"), "--record-file", str(rec)],
    )
    assert code == 0
    (line,) = _lines(rec)
    assert line["verdict"] == "observed" and line["checked"] is False
    assert set(line["classes"]) == {"error"}


def test_the_observe_door_reports_a_record_it_could_not_write(tmp_path, monkeypatch, capfd):
    code, cap = _observe(
        monkeypatch, capfd, CLEAN, ["--record-file", str(tmp_path / "no-dir" / "rec.jsonl")]
    )
    assert code == 4
    assert json.loads(cap.err.splitlines()[0])["verdict"] == "allowed"  # the line went to stderr


def test_the_observe_door_prints_to_stderr_without_a_record_file(monkeypatch, capfd):
    code, cap = _observe(monkeypatch, capfd, b"\xff\xfe", [])
    assert code == 0
    line = json.loads(cap.err.splitlines()[0])
    assert line["verdict"] == "observed" and line["checked"] is False
