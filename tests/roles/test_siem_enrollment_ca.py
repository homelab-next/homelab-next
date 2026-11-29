# SPDX-License-Identifier: Apache-2.0
"""Role siem_enrollment_ca: the manager's enrolment CA reaches the guest from the secret store as
a PEM certificate, or the run stops before an agent enrols without verifying its manager."""

from pathlib import Path

import pytest
from rolerun import run_role

pytestmark = pytest.mark.requires_tool("ansible-playbook")
REF = "secret:siem/enrollment-ca"
PEM = "-----BEGIN CERTIFICATE-----\nTUlJQmZha2U=\n-----END CERTIFICATE-----"
ENV = {"HNX_SECRET_SIEM_ENROLLMENT_CA": PEM}
# built from parts so no scanner reads a key block in the source
NOT_A_CERT_PEM = "-----" + "BEGIN " + "KEY-----\nQUJD\n-----" + "END " + "KEY-----"


def _vars(tmp_path: Path, **kw):
    v = {"siem_enrollment_ca_ref": REF, "siem_enrollment_ca_file": str(tmp_path / "ca" / "ca.pem")}
    v.update(kw)
    return v


def test_the_ca_is_written_world_readable_and_only_as_a_certificate(tmp_path):
    r = run_role(tmp_path, "siem_enrollment_ca", "main", _vars(tmp_path), env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    f = tmp_path / "ca" / "ca.pem"
    assert f.read_text() == PEM + "\n" and oct(f.stat().st_mode & 0o777) == "0o644"


@pytest.mark.parametrize(
    "env",
    [
        {},  # no value in the secret store
        {"HNX_SECRET_SIEM_ENROLLMENT_CA": "not a certificate"},
        {"HNX_SECRET_SIEM_ENROLLMENT_CA": NOT_A_CERT_PEM},  # a PEM block, but not a certificate
    ],
)
def test_a_missing_or_malformed_ca_stops_the_run_and_writes_nothing(tmp_path, env):
    r = run_role(tmp_path, "siem_enrollment_ca", "main", _vars(tmp_path), env=env)
    assert r.returncode != 0
    assert not (tmp_path / "ca" / "ca.pem").exists()


@pytest.mark.parametrize(
    "over",
    [{"siem_enrollment_ca_ref": "plain"}, {"siem_enrollment_ca_file": "relative/ca.pem"}],
)
def test_bad_inputs_are_refused(tmp_path, over):
    r = run_role(tmp_path, "siem_enrollment_ca", "main", _vars(tmp_path, **over), env=ENV)
    assert r.returncode != 0 and "siem_enrollment_ca:" in r.stdout
