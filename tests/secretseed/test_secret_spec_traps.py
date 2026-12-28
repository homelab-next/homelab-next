# SPDX-License-Identifier: Apache-2.0
"""What a hostile or unusual spec, checkout or setting could do to ``hnx secrets plan`` (a
second reader's findings on ADR-0045 steps 3 to 5): git runs nothing, the 180 days follow the
file whatever it is called, a broken spec is not quoted, an expired exception covers nothing."""

from __future__ import annotations

import datetime
import os
import re
import subprocess
from pathlib import Path

import pytest

from homelabnext.secretseed import SeedError, load_spec, scan, standing
from homelabnext.secretseed.cli import main

ROOT = Path(__file__).resolve().parents[2]
TODAY = datetime.date(2026, 6, 1)
MARK = "-".join(["marked", "pasted", "value"])
S = "secret" + ":"
VERSION = "secrets_version: " + "1\n"


def day(n: int) -> datetime.date:
    return TODAY + datetime.timedelta(days=n)


def git(repo: Path, *args: str, on: datetime.date | None = None, data: bytes | None = None) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    if on:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = f"{on}T12:00:00+00:00"
    base = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    done = subprocess.run([*base, *args], check=True, capture_output=True, env=env, input=data)
    return done.stdout.decode()


def spec_text(expires: datetime.date, why: str = "w") -> str:
    return (
        VERSION + "exceptions:\n"
        f"  - {{match: a, why: {why}, expires: {expires}, replaced_by: certificates}}\n"
    )


def commit(repo: Path, name: str, text: str, on: datetime.date) -> Path:
    if not (repo / ".git").is_dir():
        repo.mkdir(parents=True, exist_ok=True)
        git(repo, "init", "-q", "-b", "main")
    path = repo / name
    path.write_text(text)
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "-q", "--allow-empty", "-m", "c", on=on)
    return path


def late(path: Path) -> list[str]:
    return standing.date_problems(path, load_spec(path).exceptions, TODAY)


# ------------------------------------------------------------------- the checkout runs nothing
def program(tmp_path: Path) -> tuple[Path, Path]:
    mark, script = tmp_path / "ran", tmp_path / "program.sh"
    script.write_text(f"#!/bin/sh\ntouch '{mark}'\nexit 1\n")
    script.chmod(0o755)
    return script, mark


def test_a_signed_commit_runs_no_program_of_the_checkout(tmp_path):
    repo = tmp_path / "r"
    path = commit(repo, "secrets.yml", spec_text(day(10)), day(-1))
    script, mark = program(tmp_path)
    head = git(repo, "cat-file", "commit", "HEAD")
    top, _, message = head.partition("\n\n")
    signature = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----"
    signed = git(
        repo, "hash-object", "-t", "commit", "-w", "--stdin",
        data=f"{top}\n{signature}\n\n{message}".encode(),
    ).strip()  # fmt: skip
    git(repo, "update-ref", "HEAD", signed)
    git(repo, "config", "log.showSignature", "true")
    git(repo, "config", "gpg.program", str(script))
    git(repo, "log")  # the control: this checkout does run it
    assert mark.exists()
    mark.unlink()
    assert late(path) == [] and not mark.exists()


def test_a_file_system_monitor_of_the_checkout_is_not_run(tmp_path):
    repo = tmp_path / "r"
    path = commit(repo, "secrets.yml", spec_text(day(10)), day(-1))
    script, mark = program(tmp_path)
    git(repo, "config", "core.fsmonitor", str(script))
    git(repo, "status")  # the control
    assert mark.exists()
    mark.unlink()
    assert late(path) == [] and not mark.exists()


def test_git_reads_no_other_configuration_and_may_not_fetch(tmp_path, monkeypatch):
    path = commit(tmp_path / "r", "secrets.yml", spec_text(day(10)), day(-1))
    real, calls = subprocess.run, []
    monkeypatch.setattr(
        standing.subprocess, "run", lambda a, **kw: calls.append((a, kw["env"])) or real(a, **kw)
    )
    assert late(path) == [] and calls
    for args, env in calls:
        assert env["GIT_CONFIG_GLOBAL"] == env["GIT_CONFIG_SYSTEM"] == os.devnull
        assert env["GIT_NO_LAZY_FETCH"] == "1"
        for setting in ("core.hooksPath=/dev/null", "diff.external=", "protocol.allow=never"):
            assert setting in args
        assert "--no-pager" in args and "log.showSignature=false" in args
    used = {a for args, _ in calls for a in args}
    assert {"rev-list", "cat-file"} <= used and not {"log", "show"} & used


# ------------------------------------------------------------------------ whatever it is called
@pytest.mark.parametrize(
    "name", ['a"b.yml', "a\\b.yml", "a\nb.yml", "\nb.yml", ":(x).yml", "s*.yml", "with space.yml"]
)
def test_the_180_days_follow_the_file_whatever_it_is_called(tmp_path, name):
    repo = tmp_path / "r"
    path = commit(repo, name, spec_text(day(100)), day(-100))
    commit(repo, name, spec_text(day(100), "reworded"), day(-2))
    (problem,) = late(path)
    assert f"the commit of {day(-100)}" in problem


def test_a_spec_git_ignores_is_refused(tmp_path):
    repo = tmp_path / "r"
    commit(repo, ".gitignore", "secrets.yml\n", day(-1))
    path = repo / "secrets.yml"
    path.write_text(spec_text(day(10)))
    with pytest.raises(standing.StandingError, match="git ignores this file"):
        late(path)


def test_a_commit_dated_ahead_counts_from_today_and_says_so(tmp_path):
    path = commit(tmp_path / "r", "secrets.yml", spec_text(day(181)), day(30))
    (problem,) = late(path)
    assert f"the commit that set it is dated {day(30)}, ahead of today" in problem


# ------------------------------------------------------------------------- what a spec may say
@pytest.mark.parametrize("key", ["exceptions", "drill", "probes"])
@pytest.mark.parametrize("value", ["false", "0", '""', "{}", "null"])
def test_only_an_absent_key_means_none(tmp_path, key, value):
    spec = tmp_path / "secrets.yml"
    spec.write_text(VERSION + f"{key}: {value}\n")
    with pytest.raises(SeedError, match=f"{key} is a list"):
        load_spec(spec)


@pytest.mark.parametrize(
    "body",
    [
        f"rules: [{MARK}\n",
        f"rules:\n\t- {MARK}\n",
        f"also: ['{MARK}]\n",
        f"a: {MARK}\na: {MARK}\n",
        f"? [{MARK}]\n: 1\n",
        f"a: *{MARK}\n",
    ],
)
def test_a_broken_spec_is_not_quoted(tmp_path, capsys, body):
    spec = tmp_path / "secrets.yml"
    spec.write_text(VERSION + body)
    with pytest.raises(SeedError, match="cannot read") as failed:
        load_spec(spec)
    held = failed.value
    while held is not None:
        assert MARK not in str(held) + repr(held.args)
        held = held.__context__ or held.__cause__
    assert main(["plan", str(spec), "--spec", str(spec)]) == 2
    assert MARK not in capsys.readouterr().err


@pytest.mark.parametrize(
    "body", ["1: a\nx: b\n", "rules: [{1: a, match: m, x: y}]\n", "default: {1: a}\n"]
)
def test_a_key_that_is_no_string_is_a_message_not_a_traceback(tmp_path, body):
    spec = tmp_path / "secrets.yml"
    spec.write_text(VERSION + body)
    with pytest.raises(SeedError):
        load_spec(spec)


def test_an_expired_exception_is_a_strict_finding_and_covers_nothing(tmp_path, capsys):
    lab = tmp_path / "lab"
    lab.mkdir()
    (lab / "site.yml").write_text(f"site_version: 1\na: {S}app/key\n")
    text = (
        VERSION + "default: {kind: token}\nrules:\n  - {match: app/key, kind: token, broad: true}\n"
    )
    text += f'exceptions:\n  - {{match: "app/*", why: w, expires: "{day(-1)}", replaced_by: r}}\n'
    spec = commit(tmp_path / "r", "secrets.yml", text, day(-60))
    argv = ["plan", str(lab), "--spec", str(spec)]
    assert main(argv, today=TODAY) == 0
    capsys.readouterr()
    assert main([*argv, "--strict"], today=TODAY) == 1
    said = capsys.readouterr().err
    assert f"expired on {day(-1)}" in said and "no standing exception covers it" in said
    # on its last day it still holds
    assert main([*argv, "--strict"], today=day(-1)) == 0


# -------------------------------------------------------------------------- names not written
def test_a_bare_name_a_role_prefixes_is_seen(tmp_path):
    conf, key = tmp_path / "site.yml", "ssh_key_" + "secret_name"
    conf.write_text(
        "backend: {url: x, api_token_secret_name: cape/api-token}\n"
        f"handoff:\n  {key}: 'handoff/key'  # a comment\n"
        f"other: {{{key}: {S}written/out}}\n"
    )
    assert sorted(scan([conf])) == ["cape/api-token", "handoff/key", "written/out"]


def test_every_default_in_the_package_no_file_names_is_listed_in_the_docs():
    """A credential that exists only as a default in code is one ``plan`` never sees."""
    defaults = set()
    for source in (ROOT / "homelabnext").rglob("*.py"):
        defaults |= set(re.findall(rf'= "{S}([a-z0-9/_.-]+)"', source.read_text()))
    defaults.discard("invalid")  # the gateway loader's placeholder, never a name
    seen = scan([ROOT / "ansible/roles", ROOT / "modules"])
    unseen = defaults - set(seen)
    assert {"exercise/lake-password", "blue/lake-password"} <= unseen
    docs = (ROOT / "docs/private-overlay.md").read_text()
    assert [n for n in sorted(unseen) if f"`{n}`" not in docs] == []


@pytest.mark.parametrize(
    "setting",
    [("log.showRoot", "false"), ("i18n.logOutputEncoding", "UTF-16"), ("include.path", "more")],
)
def test_no_setting_of_the_checkout_hides_the_commit_that_set_it(tmp_path, setting):
    repo = tmp_path / "r"
    path = commit(repo, "secrets.yml", spec_text(day(600)), day(-99))
    if setting[0] == "include.path":
        (repo / ".git/more").write_text("[log]\n\tshowRoot = false\n")
    git(repo, "config", *setting)
    (problem,) = late(path)
    assert f"the commit of {day(-99)}" in problem


def test_a_committed_spec_whose_history_says_nothing_is_refused(tmp_path, monkeypatch):
    path = commit(tmp_path / "r", "secrets.yml", spec_text(day(10)), day(-1))
    monkeypatch.setattr(standing, "_matches", lambda text: frozenset())
    with pytest.raises(standing.StandingError, match="yields no entry"):
        late(path)


def test_the_date_follows_the_file_through_a_rename(tmp_path):
    repo = tmp_path / "r"
    commit(repo, "old-name.yml", spec_text(day(100)), day(-100))
    git(repo, "mv", "old-name.yml", "secrets.yml")
    git(repo, "commit", "-q", "-m", "moved", on=day(-2))
    (problem,) = late(repo / "secrets.yml")
    assert f"the commit of {day(-100)}" in problem


def test_a_graft_does_not_shorten_the_history(tmp_path):
    repo = tmp_path / "r"
    path = commit(repo, "secrets.yml", spec_text(day(100)), day(-100))
    commit(repo, "secrets.yml", spec_text(day(100), "reworded"), day(-2))
    head = git(repo, "rev-parse", "HEAD").strip()
    (repo / ".git/info").mkdir(exist_ok=True)
    (repo / ".git/info/grafts").write_text(f"{head}\n")  # "HEAD has no parent"
    assert git(repo, "rev-list", "HEAD").split() == [head]  # the control
    (problem,) = late(path)
    assert f"the commit of {day(-100)}" in problem


@pytest.mark.parametrize("how", ["renamed and rewritten", "copied", "respelled", "reworded"])
def test_an_old_exception_stays_old_however_it_is_written_again(tmp_path, how):
    repo = tmp_path / "r"
    first = VERSION + (
        f'exceptions:\n  - {{match: "keys/a-*", why: w, expires: {day(600)}, replaced_by: r}}\n'
    )
    path = commit(repo, "secrets.yml", first, day(-100))
    git(repo, "config", "diff.renameLimit", "1")
    name, text = "secrets.yml", first
    if how in ("renamed and rewritten", "copied"):
        name = "new.yml"
        filler = "".join(f"# line {i}\n" for i in range(50))
        text = first + filler
        if how == "renamed and rewritten":
            path.unlink()
    elif how == "respelled":
        text = first.replace("keys/a-*", "keys/?-*")
    else:
        text = first.replace("why: w", "why: again")
    path = commit(repo, name, text, day(-1))
    (problem,) = late(path)
    assert f"the commit of {day(-100)}" in problem


def test_a_star_alone_is_no_exception(tmp_path):
    spec = tmp_path / "secrets.yml"
    spec.write_text(VERSION + 'exceptions:\n  - {match: "**", why: w, permanent: true}\n')
    with pytest.raises(SeedError, match="may not be"):
        load_spec(spec)
