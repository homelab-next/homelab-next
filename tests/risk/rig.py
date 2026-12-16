# SPDX-License-Identifier: Apache-2.0
"""A small lake for the run tests: findings, the raw archive, and the settings that read them.

Invented names only (host-a, example.com, 192.0.2.x).  The in-memory lake knows no catalog, so the
wrapper cuts the ``catalog.soc.`` prefix off every statement; the statements are otherwise unchanged.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from homelabnext.lake import FakeLake, load_schemas
from homelabnext.lake.cli import fixture_schema
from homelabnext.lake.errors import LakeError
from homelabnext.risk.coverage import Expected
from homelabnext.risk.settings import RiskSettings, settings_from

H = timedelta(hours=1)
DAY0 = datetime(2026, 3, 1, 11, 0, tzinfo=UTC)
DAY1 = DAY0 + timedelta(days=1)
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
        self.fail_findings = False
        self.statements: list[str] = []

    def query(self, sql: str, params: Any = None) -> list[dict[str, Any]]:
        self.statements.append(sql)
        if self.fail_findings and "detection_finding" in sql and "GROUP BY" in sql:
            raise LakeError("the engine said no")
        return self.fake.query(sql.replace(f'"{CAT}"."soc".', ""), params)

    def finding(self, host, when, *, rule="rule-1", techs=("T1110",), sev=3, title="a title"):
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

    def archive(self, host, when):
        self.n += 1
        self.fake.write_batch(
            "raw_archive",
            [{"uid": f"r{self.n}", "time": when, "agent_name": host}],
            idempotency_key=f"r{self.n}",
        )


def settings(tmp: Path, **extra: Any) -> RiskSettings:
    doc = {
        "lake": {
            "domain": "lake.example.com",
            "warehouse": "lakehouse",
            "catalog": CAT,
            "credential_file": str(tmp / "cred"),
        },
        "state_dir": str(tmp / "state"),
        "expected": str(tmp / "expected.yml"),
        "intake": {"history_hours": 48},
        **extra,
    }
    return settings_from(doc)


def settings_file(tmp: Path, **extra: Any) -> Path:
    s = settings(tmp, **extra)  # validates
    doc = {
        "lake": dict(s.lake),
        "state_dir": str(s.state_dir),
        "expected": str(s.expected),
        "intake": {"history_hours": 48},
        **extra,
    }
    path = tmp / "risk.yml"
    path.write_text(yaml.safe_dump(doc))
    return path


def expected(*names: str, no_sensor: tuple[str, ...] = ()) -> list[Expected]:
    return [Expected(n, True) for n in names] + [
        Expected(n, False, "no agent here") for n in no_sensor
    ]


def expected_file(tmp: Path, *names: str) -> None:
    (tmp / "expected.yml").write_text(yaml.safe_dump([{"name": n, "sensor": True} for n in names]))
