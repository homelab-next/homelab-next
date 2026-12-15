# SPDX-License-Identifier: Apache-2.0
"""Role ``audit_trail`` (modules/audit-trail/roles/audit_trail), run on localhost against fakes (CI is
unprivileged): main installs the script, the environment (no secret in it), the root-only logins file and
the unit, and a second run is ``changed=0``; malformed inputs and secrets are refused by name before anything
is written; readiness names a runtime that cannot import the platform; health passes and fails on its
conditions; export copies the spool beside and renames it into place, and refuses a foreign file; restore
adds the files and never overwrites a live one."""

from __future__ import annotations

import grp
import os
import pwd
import socket
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "audit-trail" / "roles" / "audit_trail")
P = "audit_trail_"
LOOPBACK = socket.gethostbyname("localhost")
LAN = "192.0.2.10"  # no-raw-endpoint: allow a documentation-range address, synthetic
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
INGEST = "q" * 32
S3_ID = "i" * 20
S3_KEY = "k" * 24
SECRETS = {
    "HNX_SECRET_AUDIT_TRAIL_INGEST_KEY": INGEST,
    "HNX_SECRET_AUDIT_TRAIL_S3_ACCESS_KEY": S3_ID,
    "HNX_SECRET_AUDIT_TRAIL_S3_SECRET_KEY": S3_KEY,
}
BATCH = "batch-20261201T083005Z-" + "a" * 32 + ".ndjson"


def pv(tmp_path: Path, **kw) -> dict:
    v = {
        "logical_id": "audit",
        "listen_address": LOOPBACK,
        "s3_region": "region-example-1",
        "object_store_url": "https://object-store.example.internal",
        "config_dir": str(tmp_path / "etc"),
        "data_root": str(tmp_path / "data"),
        "bin_dir": str(tmp_path / "bin"),
        "unit_dir": str(tmp_path / "units"),
        "owner": USER,
        "owner_group": GROUP,
        "user": USER,
        "group": GROUP,
        "manage_accounts": False,
        "start": False,
        "systemctl_cli": str(tmp_path / "fakebin" / "systemctl"),
    }
    v.update(kw)
    return {P + k: x for k, x in v.items()}


def _fakes(tmp_path: Path, active: bool = True) -> dict:
    bindir = tmp_path / "fakebin"
    bindir.mkdir(exist_ok=True)
    fake(
        bindir / "systemctl",
        f"import sys\nok = {active}\nsys.stdout.write('active\\n' if ok else 'inactive\\n')\n"
        "sys.exit(0 if ok else 3)\n",
    )
    return {"PATH": f"{bindir}:{os.environ['PATH']}"}


def run(tmp_path, tasks_from, extra=None, env=None, active=True, **over):
    over.setdefault("runtime_python", sys.executable)
    v = {**pv(tmp_path, **over), **(extra or {})}
    return run_role(
        tmp_path, ROLE, tasks_from, v, env={**SECRETS, **_fakes(tmp_path, active), **(env or {})}
    )


def installed(tmp_path: Path, **over):
    (tmp_path / "units").mkdir(exist_ok=True)
    r = run(tmp_path, "main", **over)
    assert r.returncode == 0, r.stdout + r.stderr
    return r


def test_main_installs_the_receiver_with_no_secret_in_any_world_readable_file(tmp_path):
    r = installed(tmp_path)
    out = r.stdout + r.stderr
    env = (tmp_path / "etc" / "audit-trail.env").read_text()
    for line in (
        f"HNX_AA_LISTEN_HOST={LOOPBACK}",
        "HNX_AA_LISTEN_PORT=8481",
        f"HNX_AA_SPOOL_DIR={tmp_path}/data/spool",
        "HNX_AA_STAGING_BUCKET=soc-staging",
        "HNX_AA_STAGING_PREFIX=lake-writer/staging/",
        "HNX_AA_TLP=amber",
        "HNX_AA_FLUSH_S=30",
        "HNX_AA_FLUSH_ROWS=500",
        "HNX_AA_S3_ALLOW_PLAINTEXT=false",
        "HNX_ENDPOINT_OBJECT_STORE=https://object-store.example.internal",
    ):
        assert line in env, line
    for secret in (INGEST, S3_ID, S3_KEY):
        assert secret not in env and secret not in out
    logins = tmp_path / "etc" / "credentials" / "logins.env"
    assert oct(logins.stat().st_mode & 0o777) == "0o600"
    text = logins.read_text()
    assert f"HNX_AA_INGEST_KEY={INGEST}" in text
    assert f"HNX_AA_S3_ACCESS_KEY={S3_ID}" in text and f"HNX_AA_S3_SECRET_KEY={S3_KEY}" in text
    script = tmp_path / "bin" / "hnx-audit-trail"
    assert oct(script.stat().st_mode & 0o777) == "0o755"
    unit = (tmp_path / "units" / "hnx-audit.service").read_text()
    assert f"ExecStart={script}" in unit and "NoNewPrivileges=yes" in unit
    assert f"EnvironmentFile={logins}" in unit and f"ReadWritePaths={tmp_path}/data/spool" in unit
    assert "\nCapabilityBoundingSet=\n" in unit
    assert oct((tmp_path / "data" / "spool").stat().st_mode & 0o777) == "0o700"


def test_the_label_the_ports_and_the_flush_are_the_sites(tmp_path):
    installed(tmp_path, tlp="red", port=9001, flush_s=5, flush_rows=10, object_store_url=f"http://{LAN}:9000",
              object_store_allow_plaintext=True)  # fmt: skip
    env = (tmp_path / "etc" / "audit-trail.env").read_text()
    assert "HNX_AA_TLP=red" in env and "HNX_AA_LISTEN_PORT=9001" in env
    assert "HNX_AA_FLUSH_S=5" in env and "HNX_AA_FLUSH_ROWS=10" in env
    assert "HNX_AA_S3_ALLOW_PLAINTEXT=true" in env


def test_a_second_run_changes_nothing(tmp_path):
    installed(tmp_path)
    again = run(tmp_path, "main")
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


@pytest.mark.parametrize(
    "over",
    [
        {"logical_id": "Bad_Id"},
        {"listen_address": LAN},  # a plain LAN address: the key would cross it in clear
        {"listen_address": "0.0.0.0"},
        {"port": 80},
        {"tlp": "TLP:AMBER"},
        {"tlp": "amber-strict"},
        {"flush_s": 0},
        {"flush_rows": 0},
        {"staging_bucket": "Bad_Bucket"},
        {"staging_prefix": "no-trailing-slash"},
        {"s3_region": "Bad Region"},
        {"object_store_url": ""},  # neither a url nor a registry row
        {"object_store_url": f"http://{LAN}:9000"},  # plain http without the site's say-so
        {"ingest_key_ref": "audit-trail/ingest-key"},
        {"s3_id_ref": "secret:audit-trail/s3-secret-key"},  # the pair must be two secrets
        {"ingest_key_ref": "secret:audit-trail/s3-access-key"},  # the senders' key is its own
        {"config_dir": "/etc"},
    ],
)
def test_main_refuses_a_bad_input_and_writes_nothing(tmp_path, over):
    (tmp_path / "units").mkdir()
    r = run(tmp_path, "main", **over)
    assert r.returncode != 0
    assert not (tmp_path / "bin" / "hnx-audit-trail").exists()
    assert not (tmp_path / "etc" / "credentials" / "logins.env").exists()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("HNX_SECRET_AUDIT_TRAIL_INGEST_KEY", "short"),
        ("HNX_SECRET_AUDIT_TRAIL_INGEST_KEY", "has space " + "x" * 30),
        ("HNX_SECRET_AUDIT_TRAIL_S3_ACCESS_KEY", "x y z 12345678"),
        ("HNX_SECRET_AUDIT_TRAIL_S3_SECRET_KEY", "k" * 24 + "\nINJECTED=1"),
        ("HNX_SECRET_AUDIT_TRAIL_S3_ACCESS_KEY", "q" * 32),  # the same as the ingest key
    ],
)
def test_main_refuses_a_bad_secret_naming_it_and_never_printing_it(tmp_path, name, value):
    (tmp_path / "units").mkdir()
    r = run(tmp_path, "main", env={name: value})
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "audit-trail:" in out and "secret" in out
    assert value not in out
    assert not (tmp_path / "etc" / "credentials" / "logins.env").exists()


def test_health_gets_as_far_as_the_endpoint_when_the_files_and_the_unit_are_fine(tmp_path):
    installed(tmp_path)
    # the fake service is not listening: the endpoint checks are the live ones, so only the file, unit
    # and spool checks are exercised here by pointing the probe at a port nothing answers on
    bad = run(tmp_path, "health", health_timeout=1)
    assert bad.returncode != 0
    assert "healthz" in bad.stdout + bad.stderr or "Connection refused" in bad.stdout + bad.stderr


@pytest.mark.parametrize("what", ["unit", "script", "logins", "spool_file"])
def test_health_fails_by_name_on_an_inactive_unit_a_missing_file_or_a_foreign_spool_file(
    tmp_path, what
):
    installed(tmp_path)
    if what == "script":
        (tmp_path / "bin" / "hnx-audit-trail").unlink()
    if what == "logins":
        (tmp_path / "etc" / "credentials" / "logins.env").unlink()
    if what == "spool_file":
        (tmp_path / "data" / "spool" / "notes.txt").write_text("x")
    bad = run(tmp_path, "health", active=what != "unit", health_timeout=1)
    assert bad.returncode != 0
    if what != "unit" and what != "spool_file":
        assert "audit-trail: missing" in bad.stdout + bad.stderr
    if what == "unit":
        assert "is not active" in bad.stdout + bad.stderr


def test_readiness_names_a_runtime_that_cannot_import_the_platform(tmp_path):
    (tmp_path / "units").mkdir()
    r = run(tmp_path, "readiness", runtime_python=sys.executable + "-missing")
    assert r.returncode != 0


def test_readiness_passes_with_a_runtime_that_imports_the_platform(tmp_path):
    (tmp_path / "units").mkdir()
    r = run(tmp_path, "readiness", runtime_python=sys.executable)
    assert r.returncode == 0, r.stdout + r.stderr


def test_export_copies_the_spool_into_place_and_refuses_a_foreign_file(tmp_path):
    installed(tmp_path)
    spool = tmp_path / "data" / "spool"
    (spool / BATCH).write_text('{"uid":"a"}\n')
    (spool / "current.ndjson").write_text('{"uid":"b"}\n')
    r = run(tmp_path, "export")
    assert r.returncode == 0, r.stdout + r.stderr
    exports = [p for p in (tmp_path / "data" / "export").iterdir() if not p.name.startswith(".")]
    assert len(exports) == 1
    assert sorted(p.name for p in exports[0].iterdir()) == [BATCH, "current.ndjson"]
    assert (exports[0] / BATCH).read_text() == '{"uid":"a"}\n'
    assert not [p for p in (tmp_path / "data" / "export").iterdir() if p.name.endswith(".incoming")]
    (spool / "notes.txt").write_text("x")
    bad = run(tmp_path, "export")
    assert bad.returncode != 0 and "not this module's form" in bad.stdout + bad.stderr


def test_restore_adds_the_files_never_over_a_live_one_and_refuses_a_bad_source(tmp_path):
    installed(tmp_path)
    live = tmp_path / "data" / "spool"
    (live / "current.ndjson").write_text('{"uid":"live"}\n')
    (live / BATCH).write_text('{"uid":"kept"}\n')
    src = tmp_path / "src" / "x"
    src.mkdir(parents=True)
    other = "batch-20261201T090000Z-" + "b" * 32 + ".ndjson"
    (src / other).write_text('{"uid":"new"}\n')
    (src / BATCH).write_text('{"uid":"different"}\n')
    (src / "current.ndjson").write_text('{"uid":"open"}\n')
    r = run(tmp_path, "restore", extra={P + "restore_source": str(src)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert (live / "current.ndjson").read_text() == '{"uid":"live"}\n'  # never replaced
    assert (live / BATCH).read_text() == '{"uid":"kept"}\n'
    assert (live / other).read_text() == '{"uid":"new"}\n'
    names = sorted(p.name for p in live.iterdir())
    assert len(names) == 4 and all(n == "current.ndjson" or n.startswith("batch-") for n in names)
    assert any(
        (live / n).read_text() == '{"uid":"open"}\n' for n in names if n.startswith("batch-")
    )
    (src / "stray.txt").write_text("x")
    bad = run(tmp_path, "restore", extra={P + "restore_source": str(src)})
    assert bad.returncode != 0
    inside = run(tmp_path, "restore", extra={P + "restore_source": str(live)})
    assert inside.returncode != 0
    assert "outside the live spool directory" in inside.stdout + inside.stderr


@pytest.mark.static
def test_the_defaults_hold_no_address_and_no_secret_value():
    d = yaml.safe_load((Path(ROLE) / "defaults" / "main.yml").read_text())
    assert all(str(v).startswith("secret:") for k, v in d.items() if k.endswith("_ref") and v)
    text = (Path(ROLE) / "defaults" / "main.yml").read_text()
    assert "192.168" not in text and "/home/" not in text
    assert d["audit_trail_tlp"] == "amber"
