# SPDX-License-Identifier: Apache-2.0
"""The optional app lifecycle against the module's shared loopback admin API fake."""

from __future__ import annotations

import importlib.util
import json

import yaml

from tests.modules.dns_front import FakeDnsAdmin
from tests.modules.dns_module import CTL, MID, ROLE_DIR

PASSWORD = "admin-password-fake"
PW_ENV = "HNX_" + MID.upper() + "_PASSWORD"  # the variable the role sets for the control script
APP = "Query Logs (Sqlite)"
URL = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text())[MID + "_query_log_url"]

_spec = importlib.util.spec_from_file_location("query_log_ctl", CTL)
ctl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ctl)  # type: ignore[union-attr]


def _ensure(api: str, *, max_days: int = 14) -> tuple[int, dict, str]:
    import contextlib
    import io

    output = io.StringIO()
    errors = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
        result = ctl.main(
            [
                "apps-ensure",
                "--api",
                api,
                "--url",
                URL,
                "--max-days",
                str(max_days),
            ]
        )
    return result, json.loads(output.getvalue()), output.getvalue() + errors.getvalue()


def test_installs_configures_and_is_idempotent(monkeypatch):
    monkeypatch.setenv(PW_ENV, PASSWORD)
    with FakeDnsAdmin(password=PASSWORD) as server:
        result, doc, output = _ensure(server.url)
        assert result == 0 and doc["changed"] is True
        assert server.app_install_requests == [(APP, URL)]
        assert APP in server.apps
        config = server.apps[APP]
        assert config["enableLogging"] is True
        assert config["maxLogDays"] == 14
        assert config["useInMemoryDb"] is False
        assert config["sqliteDbPath"] == "querylogs.db"
        assert "sess-" not in output

        result, doc, output = _ensure(server.url)
        assert result == 0 and doc["changed"] is False
        assert "sess-" not in output


def test_skips_install_when_present_and_updates_config(monkeypatch):
    monkeypatch.setenv(PW_ENV, PASSWORD)
    with FakeDnsAdmin(password=PASSWORD) as server:
        server.apps[APP] = {"enableLogging": False, "maxLogDays": 0}
        result, doc, output = _ensure(server.url, max_days=7)
        assert result == 0 and doc["changed"] is True
        assert server.app_install_requests == []
        assert server.apps[APP]["enableLogging"] is True
        assert server.apps[APP]["maxLogDays"] == 7
        assert "sess-" not in output


def test_check_requires_the_app_to_be_installed(monkeypatch, capsys):
    monkeypatch.setenv(PW_ENV, PASSWORD)
    with FakeDnsAdmin(password=PASSWORD) as server:
        assert ctl.main(["apps-check", "--api", server.url]) == 1
        assert "not installed" in capsys.readouterr().err
        server.apps[APP] = {}
        assert ctl.main(["apps-check", "--api", server.url]) == 0
        assert json.loads(capsys.readouterr().out) == {"installed": True}


def test_defaults_specs_validation_and_role_task_wiring():
    defaults = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text())
    specs = yaml.safe_load((ROLE_DIR / "meta" / "argument_specs.yml").read_text())["argument_specs"]
    expected = {
        MID + "_query_log_enabled": False,
        MID + "_query_log_max_days": 14,
        MID + "_query_log_url": URL,
    }
    assert {key: defaults[key] for key in expected} == expected
    assert set(specs) == {
        "main",
        "health",
        "readiness",
        "backup",
        "export",
        "restore",
        "restore_archive",
        "upgrade",
    }
    for entry in specs.values():
        assert all(key in entry["options"] for key in expected)

    validate = (ROLE_DIR / "tasks" / "validate.yml").read_text()
    assert MID + "_query_log_enabled is boolean" in validate
    assert MID + "_query_log_max_days is integer" in validate
    assert MID + "_query_log_max_days | int >= 1" in validate
    assert MID + "_query_log_max_days | int <= 365" in validate
    assert MID + "_query_log_url is match('^https://" in validate
    task = (ROLE_DIR / "tasks" / "query_log.yml").read_text()
    assert "apps-ensure" in task and "no_log: true" in task
    assert f"changed_when: ({MID}_query_log_result.stdout | from_json).changed" in task
    assert f"when: {MID}_query_log_enabled | bool" in (ROLE_DIR / "tasks" / "main.yml").read_text()
    assert "apps-check" in (ROLE_DIR / "tasks" / "health.yml").read_text()
