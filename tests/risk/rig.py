# SPDX-License-Identifier: Apache-2.0
"""A small lake for the run tests: findings, the raw archive, and the settings that read them.

Invented names only (host-a, example.com, 192.0.2.x).  The in-memory lake knows no catalog, so the
wrapper cuts the ``catalog.soc.`` prefix off every statement; the statements are otherwise unchanged.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from homelabnext.lake import FakeLake, load_schemas
from homelabnext.lake.cli import fixture_schema
from homelabnext.lake.errors import LakeError
from homelabnext.lake.tables import schema_from_json
from homelabnext.risk.coverage import Expected
from homelabnext.risk.settings import RiskSettings, settings_from

H = timedelta(hours=1)
DAY0 = datetime(2026, 3, 1, 11, 0, tzinfo=UTC)
DAY1 = DAY0 + timedelta(days=1)
CAT = "lakecat"
SHA = "a" * 64
ROOT = Path(__file__).resolve().parents[2]
FILE_ACTIVITY = ROOT / "modules/lake-writer/roles/lake_writer/files/schemas/file_activity.v1.json"


class Lake:
    sql_dialect = "json-text"

    def __init__(self) -> None:
        self.fake = FakeLake(
            [
                load_schemas()["detection_finding"],
                fixture_schema("raw_archive", ("agent_name", "decoder_name", "raw"), "time"),
                schema_from_json(json.loads(FILE_ACTIVITY.read_text())),
            ]
        )
        self.n = 0
        self.fail_findings = False
        self.fail_file_activity = False
        self.statements: list[str] = []

    def query(self, sql: str, params: Any = None) -> list[dict[str, Any]]:
        self.statements.append(sql)
        if self.fail_findings and "detection_finding" in sql and "GROUP BY" in sql:
            raise LakeError("the engine said no")
        if self.fail_file_activity and "file_activity" in sql and "GROUP BY" in sql:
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

    def change(
        self, host, when, *, path="/etc/app.conf", sha=SHA, act=3, rule="fim-1",
        title="File integrity: changed", sev=3, techs=("T1565",),
    ):  # fmt: skip
        """One file-integrity event: a finding and a file row with the same host, time and title."""
        self.finding(host, when, rule=rule, techs=techs, sev=sev, title=title)
        self.file_row(host, when, path=path, sha=sha, act=act, title=title, sev=sev)

    def file_row(self, host, when, *, path, sha=SHA, act=3, title="File integrity: changed", sev=3):
        """A file row alone (no finding)."""
        self.n += 1
        row = {
            "uid": f"c{self.n}",
            "tlp": "green",
            "time": when,
            "class_uid": 1001,
            "category_uid": 1,
            "activity_id": act,
            "severity_id": sev,
            "message": title,
            "file_path": path,
            "host_name": host,
            "metadata": {"version": "1.3.0", "product": "siem"},
        }
        if sha:
            row["file_hash_sha256"] = sha
        self.fake.write_batch("file_activity", [row], idempotency_key=f"c{self.n}")

    def noise(self, host, start, count, *, rule="noise"):
        """``count`` findings of one rule, each at its own second from ``start``."""
        rows = []
        for i in range(count):
            self.n += 1
            rows.append(
                {
                    "uid": f"n{self.n}",
                    "tlp": "green",
                    "time": start + timedelta(seconds=i),
                    "class_uid": 2004,
                    "category_uid": 2,
                    "activity_id": 1,
                    "severity_id": 3,
                    "finding_uid": rule,
                    "finding_title": f"noise {i}",
                    "detection_id": "d",
                    "attack_techniques": ["T1110"],
                    "host_name": host,
                    "metadata": {"version": "1.3.0", "product": "siem"},
                }
            )
        self.fake.write_batch("detection_finding", rows, idempotency_key=f"n{self.n}")

    def archive(self, host, when, raw=None, decoder="auditd"):
        self.n += 1
        self.fake.write_batch(
            "raw_archive",
            [
                {
                    "uid": f"r{self.n}",
                    "time": when,
                    "agent_name": host,
                    "decoder_name": decoder,
                    **({} if raw is None else {"raw": raw}),
                }
            ],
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
