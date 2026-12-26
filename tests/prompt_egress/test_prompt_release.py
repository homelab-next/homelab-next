# SPDX-License-Identifier: Apache-2.0
"""The operator's release of a refused prompt (ADR-0061 decision 9): held by digest, released by an
operator, let through once, never for a call the check did not see, and nothing changes without the
settings.

Secret-shaped values are built here from pieces, so no such literal sits in the repository.
"""

import hashlib
import io
import json
import os
import stat
import sys
import threading

import pytest

from homelabnext import cli
from homelabnext import prompt_egress as pe
from homelabnext import prompt_release as pr

ME = os.getuid()


def _token() -> str:
    return "ghp" + "_" + "Ab1Cd2Ef3Gh4" + "Ij5Kl6Mn7Op8" + "Qr9St0Uv1Wx2"


PROMPT = f"summarise this\ntoken is {_token()}\n".encode()
SHA = hashlib.sha256(PROMPT).hexdigest()


class Site:
    """A hold and a release folder, the settings naming them, and a client that only counts."""

    def __init__(self, root, **over):
        self.hold = root / "held"
        self.releases = root / "releases"
        self.hold.mkdir()
        self.releases.mkdir()
        self.raw = {
            "hold_dir": str(self.hold),
            "release_dir": str(self.releases),
            "operator_uids": [ME],
            **over,
        }
        self.sent: list[bytes] = []

    def _run(self, _argv, *, input, check):
        self.sent.append(input)
        return type("R", (), {"returncode": 0})()

    def call(self, prompt=PROMPT, args=("-p",)):
        return pe.guard(
            "/x/claude",
            list(args),
            prompt,
            pe.Settings.from_mapping(self.raw),
            run=self._run,
            emit=lambda _line: None,
        )

    def file(self, sha=SHA):
        return self.releases / f"{sha}.json"


@pytest.fixture
def site(tmp_path):
    return Site(tmp_path)


def test_a_refused_prompt_is_held_for_the_operator(site):
    got = site.call()
    assert got.verdict.refused and not site.sent
    assert got.record["held"] is True and got.record["release_id"] is None
    path = site.hold / SHA
    assert path.read_bytes() == PROMPT
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    (item,) = pr.held(site.hold)
    assert item["sha256"] == SHA and item["size"] == len(PROMPT) and item["classes"] == ["token"]
    assert _token() not in json.dumps([item, got.record])


def test_a_release_lets_exactly_that_prompt_through_once(site):
    site.call()
    made = pr.release(SHA, "sam", site.releases)
    first = site.call()
    assert not first.verdict.refused and site.sent == [PROMPT]
    record = first.record
    assert record["verdict"] == "allowed" and "token" in record["classes"]
    assert record["release_id"] == made.release_id and record["released_by"] == "sam"
    assert _token() not in json.dumps(record)
    second = site.call()
    assert second.verdict.refused and site.sent == [PROMPT]
    assert second.record["release_ignored"] == "spent" and second.record["release_id"] is None


def test_releasing_again_allows_one_more(site):
    pr.release(SHA, "sam", site.releases)
    site.call()
    pr.release(SHA, "sam", site.releases)
    site.call()
    assert site.sent == [PROMPT, PROMPT]


def test_the_marker_is_there_before_the_client_starts(site):
    made = pr.release(SHA, "sam", site.releases)
    seen = []

    def run(_argv, *, input, check):
        seen.append((site.hold / pr.SPENT_DIR / made.release_id).is_file())
        return type("R", (), {"returncode": 0})()

    site._run = run
    site.call()
    assert seen == [True]


def test_no_marker_no_release(site):
    pr.release(SHA, "sam", site.releases)
    (site.hold / pr.SPENT_DIR).write_text("in the way")
    got = site.call()
    assert got.verdict.refused and not site.sent
    assert got.record["release_ignored"] == "no-marker"


def test_a_changed_prompt_is_refused_again(site):
    pr.release(SHA, "sam", site.releases)
    got = site.call(PROMPT + b"and more\n")
    assert got.verdict.refused and not site.sent


def test_a_release_file_naming_another_digest_is_ignored(site):
    pr.release("a" * 64, "sam", site.releases)
    site.file("a" * 64).rename(site.file())
    got = site.call()
    assert got.verdict.refused and got.record["release_ignored"] == "content"


def test_a_release_owned_by_another_user_is_ignored_and_recorded(tmp_path):
    site = Site(tmp_path, operator_uids=[ME + 1])
    pr.release(SHA, "sam", site.releases)
    got = site.call()
    assert got.verdict.refused and not site.sent
    assert got.record["release_ignored"] == "owner"


@pytest.mark.parametrize("mode", [0o664, 0o646])
def test_a_release_others_can_write_is_ignored(site, mode):
    pr.release(SHA, "sam", site.releases)
    site.file().chmod(mode)
    got = site.call()
    assert got.verdict.refused and got.record["release_ignored"] == "writable"


def test_a_link_in_place_of_a_release_is_ignored(site, tmp_path):
    pr.release(SHA, "sam", site.releases)
    real = tmp_path / "elsewhere.json"
    site.file().rename(real)
    site.file().symlink_to(real)
    got = site.call()
    assert got.verdict.refused and got.record["release_ignored"] == "not-a-file"


def test_a_pipe_in_place_of_a_release_does_not_hang(site):
    os.mkfifo(site.file())
    got = site.call()
    assert got.verdict.refused and got.record["release_ignored"] == "not-a-file"


@pytest.mark.parametrize("text", ["not json", "[]", "{}"])
def test_a_release_that_cannot_be_read_as_one_is_ignored(site, text):
    site.file().write_text(text)
    site.file().chmod(0o644)
    got = site.call()
    assert got.verdict.refused and got.record["release_ignored"] == "content"


def test_the_release_file_is_readable_by_the_lane_whatever_the_umask(site):
    old = os.umask(0o077)
    try:
        pr.release(SHA, "sam", site.releases)
    finally:
        os.umask(old)
    assert stat.S_IMODE(site.file().stat().st_mode) == 0o644


def test_a_wrong_call_shape_is_never_released_or_held(site):
    pr.release(SHA, "sam", site.releases)
    got = site.call(args=("-p", "extra words"))
    assert got.verdict.refused and not site.sent
    assert "held" not in got.record and not list(site.hold.iterdir())


def test_a_fault_in_the_check_is_never_released(site, monkeypatch):
    def boom(*_a):
        raise RuntimeError("detector fault")

    monkeypatch.setattr(pe, "DETECTORS", (boom,))
    pr.release(SHA, "sam", site.releases)
    got = site.call()
    assert set(got.verdict.classes) == {"error"}
    assert got.verdict.refused and not site.sent and "held" not in got.record


def test_an_unscannable_prompt_can_be_released(site):
    blob = b"\xff\xfe\x00"
    site.call(blob)
    pr.release(hashlib.sha256(blob).hexdigest(), "sam", site.releases)
    got = site.call(blob)
    assert site.sent == [blob] and got.record["checked"] is False
    assert got.record["verdict"] == "allowed" and set(got.record["classes"]) == {"unscannable"}


@pytest.mark.parametrize("missing", ["hold_dir", "release_dir", "operator_uids"])
def test_without_one_of_the_settings_nothing_is_released(site, missing):
    pr.release(SHA, "sam", site.releases)
    del site.raw[missing]
    assert site.call().verdict.refused and not site.sent


def test_with_no_release_settings_the_record_is_what_it_was(site):
    site.raw = {}
    got = site.call()
    assert set(got.record) == {
        "time", "caller", "destination", "sha256", "size", "verdict", "mode", "classes",
        "checked", "rule_version", "release_id",
    }  # fmt: skip
    assert got.verdict.refused and not list(site.hold.iterdir())


def test_observe_mode_holds_nothing(site):
    site.raw["mode"] = "observe"
    got = site.call()
    assert site.sent == [PROMPT] and "held" not in got.record and not list(site.hold.iterdir())


def test_a_failed_hold_changes_no_verdict(site):
    site.raw["hold_dir"] = str(site.hold / "not" / "there")
    got = site.call()
    assert got.verdict.refused and not site.sent and got.record["held"] is False


def test_the_hold_folder_never_passes_its_bound(site):
    site.raw["hold_max_items"] = 2
    prompts = [PROMPT + str(i).encode() for i in range(4)]
    for i, prompt in enumerate(prompts):
        assert site.call(prompt).record["held"] is True
        os.utime(site.hold / hashlib.sha256(prompt).hexdigest(), (1000 + i, 1000 + i))
    kept = {item["sha256"] for item in pr.held(site.hold)}
    assert kept == {hashlib.sha256(p).hexdigest() for p in prompts[2:]}
    assert pr.dropped(site.hold) == 2
    assert len(list(site.hold.glob("*.meta"))) == 2


def test_a_prompt_too_large_to_hold_is_refused_and_not_written(site, monkeypatch):
    monkeypatch.setattr(pr, "HOLD_MAX_BYTES", 10)
    got = site.call()
    assert got.verdict.refused and got.record["held"] is False and not list(site.hold.iterdir())


def test_a_link_where_a_prompt_would_be_held_is_replaced_not_written_through(site, tmp_path):
    target = tmp_path / "target"
    target.write_text("keep")
    (site.hold / SHA).symlink_to(target)
    got = site.call()
    assert got.record["held"] is True and target.read_text() == "keep"
    assert not (site.hold / SHA).is_symlink() and pr.show(SHA, site.hold) == PROMPT


def test_a_half_written_file_from_a_killed_process_is_repaired(site):
    (site.hold / SHA).write_bytes(PROMPT[:5])
    (site.hold / f"{SHA}.meta").write_text('{"clas')
    assert site.call().record["held"] is True
    assert pr.show(SHA, site.hold) == PROMPT
    assert pr.held(site.hold)[0]["classes"] == ["token"]


def test_leftover_temporary_files_are_not_prompts_and_are_removed(site):
    for i in range(3):
        (site.hold / f".tmp-{i}").write_bytes(b"half")
    assert pr.held(site.hold) == []
    site.call()
    assert not list(site.hold.glob(".tmp-*"))
    assert [item["sha256"] for item in pr.held(site.hold)] == [SHA]


def test_two_jobs_holding_at_once_do_not_remove_each_others_file(tmp_path, monkeypatch):
    real, others, started = os.replace, [], []

    def second():
        others.append(pr.hold(PROMPT, ["token"], tmp_path, 50))

    def replace(src, dst):
        if not started:  # the first job has written its temporary file and not yet renamed it
            started.append(threading.Thread(target=second))
            started[0].start()
            started[0].join(timeout=0.5)  # it has to wait for the first
        real(src, dst)

    monkeypatch.setattr(pr.os, "replace", replace)
    first = pr.hold(PROMPT, ["token"], tmp_path, 50)
    started[0].join(timeout=10)
    assert first is True and others == [True]


@pytest.mark.parametrize("call", ["lstat", "unlink"])
def test_an_old_prompt_another_job_removed_first_does_not_lose_the_new_one(site, monkeypatch, call):
    site.raw["hold_max_items"] = 1
    site.call(PROMPT + b"old")
    old = hashlib.sha256(PROMPT + b"old").hexdigest()
    real = getattr(os, call)

    def gone(path, *args, **kwargs):
        if str(path).endswith(old) and os.path.exists(path):
            os.remove(path)  # someone else got there
        return real(path, *args, **kwargs)

    monkeypatch.setattr(pr.os, call, gone)
    assert site.call().record["held"] is True
    assert pr.show(SHA, site.hold) == PROMPT


def test_show_refuses_a_link_and_a_file_with_other_bytes(site, tmp_path):
    other = tmp_path / "other"
    other.write_bytes(PROMPT)
    (site.hold / SHA).symlink_to(other)
    with pytest.raises(pr.ReleaseError):
        pr.show(SHA, site.hold)
    (site.hold / SHA).unlink()
    (site.hold / SHA).write_text("something else")
    with pytest.raises(pr.ReleaseError, match="not the prompt"):
        pr.show(SHA, site.hold)


def test_words_the_job_wrote_beside_a_held_prompt_do_not_reach_the_list(site):
    site.call()
    (site.hold / f"{SHA}.meta").write_text(json.dumps({"classes": ["token", "\x1b[2J", "A B"]}))
    assert pr.held(site.hold)[0]["classes"] == ["token"]


@pytest.mark.parametrize(
    "bad",
    [
        {"hold_dir": "relative"},
        {"release_dir": 3},
        {"operator_uids": [True]},
        {"operator_uids": "0"},
        {"hold_max_items": 0},
    ],
)
def test_a_bad_release_setting_is_refused(bad):
    with pytest.raises(pe.SettingsError):
        pe.Settings.from_mapping(bad)


# ------------------------------------------------------------------ the operator's commands
def _hnx(capfd, *argv):
    code = cli.main(["prompt-check", *argv])
    return code, capfd.readouterr()


@pytest.fixture
def settings_file(site, tmp_path):
    def write():
        path = tmp_path / "s.json"
        path.write_text(json.dumps(site.raw))
        return str(path)

    return write


def test_an_operator_lists_reads_releases_and_withdraws(site, settings_file, capfd):
    site.call()
    s = ["--settings", settings_file()]
    code, cap = _hnx(capfd, "held", *s)
    assert code == 0 and json.loads(cap.out)["sha256"] == SHA and _token() not in cap.out + cap.err
    code, cap = _hnx(capfd, "show", SHA, *s)
    assert code == 0 and cap.out == PROMPT.decode()
    code, cap = _hnx(capfd, "release", SHA, "--by", "sam", *s)
    assert code == 0 and json.loads(cap.out)["by"] == "sam" and site.file().is_file()
    assert _hnx(capfd, "withdraw", SHA, *s)[0] == 0 and not site.file().exists()
    assert _hnx(capfd, "withdraw", SHA, *s)[0] == 1
    assert site.call().verdict.refused and not site.sent


def test_only_an_operator_reads_or_releases(site, settings_file, capfd):
    site.call()
    site.raw["operator_uids"] = [ME + 1]
    s = ["--settings", settings_file()]
    code, cap = _hnx(capfd, "show", SHA, *s)
    assert code == 1 and not cap.out and "operator" in cap.err
    code, _ = _hnx(capfd, "release", SHA, "--by", "sam", *s)
    assert code == 1 and not site.file().exists()


def test_show_sends_no_control_characters_to_the_terminal(site, settings_file, capfd):
    prompt = PROMPT + b"\x1b]0;title\x07\n" + "\u202eabc\n".encode()
    site.call(prompt)
    code, cap = _hnx(
        capfd, "show", hashlib.sha256(prompt).hexdigest(), "--settings", settings_file()
    )
    assert code == 0 and "\x1b" not in cap.out and "\x07" not in cap.out and "\u202e" not in cap.out
    assert "\\u001b" in cap.out and "\\u202e" in cap.out


@pytest.mark.parametrize(
    "hidden",
    [
        "\U000e0041",
        "\u200b",
        "\u2060",
        "\u2064",
        "\ufeff",
        "\u061c",
        "\u00ad",
        "\u2028",
        "\ue000",
        "\ufe0f",
        "\U000e0101",
    ],
)
def test_show_writes_out_a_character_the_operator_would_not_see(hidden, site, settings_file, capfd):
    prompt = PROMPT + f"a{hidden}b\tc\n".encode()
    site.call(prompt)
    code, cap = _hnx(
        capfd, "show", hashlib.sha256(prompt).hexdigest(), "--settings", settings_file()
    )
    point = ord(hidden)
    written = f"\\u{point:04x}" if point <= 0xFFFF else f"\\U{point:08x}"
    assert code == 0 and hidden not in cap.out and f"a{written}b\tc\n" in cap.out


@pytest.mark.parametrize(
    "argv",
    [
        ["release", "abc", "--by", "sam"],
        ["release", "../" + "a" * 64, "--by", "sam"],
        ["release", SHA, "--by", "a\nb"],
        ["show", SHA],
    ],
)
def test_a_command_that_cannot_be_done_says_so_and_exits_one(argv, settings_file, capfd, site):
    code, cap = _hnx(capfd, *argv, "--settings", settings_file())
    assert code == 1 and cap.err.startswith("prompt-check: ") and not list(site.releases.iterdir())


def test_the_exec_door_names_the_digest_it_held(site, settings_file, tmp_path, monkeypatch, capfd):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(PROMPT)))
    code, cap = _hnx(
        capfd, "exec", "--settings", settings_file(), "--", str(tmp_path / "claude"), "-p"
    )
    assert code == pe.EXIT_REFUSED and f"held as {SHA}" in cap.err and _token() not in cap.err
