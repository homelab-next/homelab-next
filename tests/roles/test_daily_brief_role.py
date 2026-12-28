# SPDX-License-Identifier: Apache-2.0
"""Role ``daily_brief`` (modules/daily-brief), run on localhost against fakes: the rendered settings
load into the command, the credential is a 0600 file and no value reaches the settings or the
output, and bad settings stop the deploy."""

from __future__ import annotations

import os
import pwd
import stat
from pathlib import Path

import pytest
from rolerun import run_role

from homelabnext.brief.settings import load_settings

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "daily-brief" / "roles" / "daily_brief")
USER = pwd.getpwuid(os.getuid()).pw_name
PASSWORD = "pw" * 4
ENV = {"HNX_SECRET_DAILY_BRIEF_READER_PASSWORD": PASSWORD}


def role_vars(tmp_path: Path, **kw) -> dict:
    return {
        "daily_brief_logical_id": "daily-brief",
        "daily_brief_lake_domain": "lab.example.internal",
        "daily_brief_lake_warehouse": "wh",
        "daily_brief_lake_catalog": "cat",
        "daily_brief_user": USER,
        "daily_brief_group": USER,
        "daily_brief_root": str(tmp_path / "var"),
        "daily_brief_config_dir": str(tmp_path / "etc"),
        "daily_brief_export_dir": str(tmp_path / "export"),
        "daily_brief_root_owner": USER,
        "daily_brief_hnx_bin": str(tmp_path / "bin" / "hnx"),
        "daily_brief_as_service_user": [],
        **kw,
    }


def converge(tmp_path: Path, **kw):
    """credentials and config (``dirs.yml`` makes a system user, which needs root)."""
    (tmp_path / "etc" / "credentials").mkdir(parents=True, exist_ok=True)
    (tmp_path / "bin").mkdir(exist_ok=True)
    hnx = tmp_path / "bin" / "hnx"
    hnx.write_text(
        f'#!/bin/sh\nexport PYTHONPATH="{ROOT}"\nexec "{os.sys.executable}" -m homelabnext.cli "$@"\n'
    )
    hnx.chmod(0o755)
    v = role_vars(tmp_path, **kw)
    first = run_role(tmp_path, ROLE, "credentials", v, env=ENV)
    if first.returncode:
        return first
    return run_role(tmp_path, ROLE, "config", v, env=ENV)


def test_the_rendered_settings_load_and_hold_no_secret(tmp_path):
    r = converge(
        tmp_path, daily_brief_not_covered=["Router logs are plain syslog."], daily_brief_bar=4
    )
    assert r.returncode == 0, r.stdout + r.stderr
    s = load_settings(tmp_path / "etc" / "brief.yml")  # the very loader the command uses
    assert s.fired.bar == 4 and s.window_end_hour == 12
    assert s.blind.not_covered == ("Router logs are plain syslog.",)
    assert s.briefs_dir == tmp_path / "var" / "briefs" and s.lake["user"] == "daily-brief"
    cred = tmp_path / "etc" / "credentials" / "reader-password"
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600
    assert PASSWORD not in (tmp_path / "etc" / "brief.yml").read_text() + r.stdout + r.stderr


NOTICE = {"name": "late", "query": 'late{kind="a"} > 0', "label": "job", "text": "Late jobs"}


def test_notices_are_off_until_an_address_is_set_and_a_second_run_changes_nothing(tmp_path):
    settings_file = tmp_path / "etc" / "brief.yml"
    assert converge(tmp_path).returncode == 0
    plain = settings_file.read_text()
    r = converge(tmp_path, daily_brief_notices=[NOTICE])
    assert r.returncode == 0 and settings_file.read_text() == plain
    on = {"daily_brief_notices": [NOTICE], "daily_brief_notices_url": "http://metrics.example.com"}
    r = converge(tmp_path, **on)
    assert r.returncode == 0, r.stdout + r.stderr
    found = load_settings(settings_file).notices
    assert found.url == "http://metrics.example.com" and found.items[0].query == NOTICE["query"]
    r = converge(tmp_path, **on)
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout


def test_a_setting_the_command_refuses_stops_the_deploy(tmp_path):
    r = converge(tmp_path, daily_brief_bar=9)
    assert r.returncode != 0 and not (tmp_path / "etc" / "brief.yml").exists()


@pytest.mark.parametrize(
    "over",
    [
        {"daily_brief_lake_catalog": "bad catalog"},
        {"daily_brief_reader_cred": "a-value-not-a-reference"},
        {"daily_brief_window_end_hour": 24},
        {"daily_brief_oncalendar": "*-*-* 12:30:00"},  # no UTC
        {"daily_brief_root": "/var/lib/../etc"},
        {"daily_brief_notices_url": "http://user@metrics.example.com"},
        {"daily_brief_notices": [{}] * 9},
    ],
)
def test_validate_refuses_what_cannot_be_honoured(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, **over))
    assert r.returncode != 0, r.stdout


def test_restore_keeps_a_date_that_is_written(tmp_path):
    briefs, source = tmp_path / "var" / "briefs", tmp_path / "from" / "briefs"
    briefs.mkdir(parents=True)
    source.mkdir(parents=True)
    (briefs / "2026-03-01.json").write_text("kept")
    (source / "2026-03-01.json").write_text("old")
    (source / "2026-03-02.json").write_text("restored")
    v = role_vars(tmp_path, daily_brief_restore_source=str(tmp_path / "from"))
    r = run_role(tmp_path, ROLE, "restore", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (briefs / "2026-03-01.json").read_text() == "kept"
    assert (briefs / "2026-03-02.json").read_text() == "restored"


def test_the_export_can_be_entered_and_holds_the_briefs(tmp_path):
    """The staging proof found the exported folder without its x bit."""
    (tmp_path / "var" / "briefs").mkdir(parents=True)
    (tmp_path / "var" / "briefs" / "2026-03-01.json").write_text("one")
    r = run_role(tmp_path, ROLE, "export", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    out = tmp_path / "export" / "briefs"
    assert stat.S_IMODE(out.stat().st_mode) == 0o750
    assert (out / "2026-03-01.json").read_text() == "one"


def test_the_export_takes_no_link_and_a_restore_of_nothing_fails(tmp_path):
    briefs = tmp_path / "var" / "briefs"
    briefs.mkdir(parents=True)
    (tmp_path / "other").write_text("not a brief")
    (briefs / "2026-03-02.json").symlink_to(tmp_path / "other")
    r = run_role(tmp_path, ROLE, "export", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert not list((tmp_path / "export" / "briefs").iterdir())
    v = role_vars(tmp_path, daily_brief_restore_source=str(tmp_path / "export" / "briefs"))
    r = run_role(tmp_path, ROLE, "restore", v)
    assert r.returncode != 0
