# SPDX-License-Identifier: Apache-2.0
"""A small lake for the brief's tests (invented names only: host-a, example.com)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.brief.settings import BriefSettings, settings_from
from homelabnext.lake import FakeLake, load_schemas
from homelabnext.lake.cli import fixture_schema
from homelabnext.lake.errors import LakeError

H = timedelta(hours=1)
D = timedelta(days=1)
END = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
NOW = END + timedelta(minutes=30)
CAT = "lakecat"


class Lake:
    sql_dialect = "json-text"

    def __init__(self) -> None:
        self.fake = FakeLake(
            [
                load_schemas()["detection_finding"],
                fixture_schema("raw_archive", ("agent_name",), "time"),
            ]
        )
        self.n = 0
        self.fail: str = ""  # a table name whose reads fail
        self.statements: list[tuple[str, dict]] = []

    def query(self, sql: str, params: Any = None) -> list[dict[str, Any]]:
        self.statements.append((sql, dict(params or {})))
        if self.fail and self.fail in sql:
            raise LakeError("the engine at engine.example.com said no")
        return self.fake.query(sql.replace(f'"{CAT}"."soc".', ""), params)

    def finding(self, host, when, *, rule="rule-1", sev=3, title="a title", techs=("T1110",), n=1):
        for _ in range(n):
            self.n += 1
            self.fake.write_batch(
                "detection_finding",
                [
                    {
                        "uid": f"f{self.n}",
                        "tlp": "green",
                        "time": when,
                        "class_uid": 2004,
                        "category_uid": 2,
                        "activity_id": 1,
                        "severity_id": sev,
                        "finding_uid": rule,
                        "finding_title": title,
                        "detection_id": "d",
                        "attack_techniques": list(techs) if techs else None,
                        "host_name": host,
                        "metadata": {"version": "1.3.0", "product": "siem"},
                    }
                ],
                idempotency_key=f"f{self.n}",
            )

    def sent(self, name, when):
        self.n += 1
        self.fake.write_batch(
            "raw_archive",
            [{"uid": f"r{self.n}", "time": when, "agent_name": name}],
            idempotency_key=f"r{self.n}",
        )


def quiet_week() -> Lake:
    """Eight days of one rule on two hosts, both hosts still reporting."""
    lake = Lake()
    for i in range(8):
        for host in ("host-a", "host-b"):
            lake.finding(host, END - i * D - H)
            lake.sent(host, END - i * D - H)
    return lake


def settings(tmp_path, **extra: Any) -> BriefSettings:
    return settings_from(
        {
            "lake": {
                "domain": "lake.example.com",
                "warehouse": "house",
                "catalog": CAT,
                "credential_file": str(tmp_path / "password"),
            },
            "state_dir": str(tmp_path / "state"),
            **extra,
        }
    )
