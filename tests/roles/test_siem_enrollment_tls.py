# SPDX-License-Identifier: Apache-2.0
"""The SIEM manager's enrolment service presents a certificate the agents can verify (audit
finding: agents enrolled without verifying the manager and sent the shared password to whoever
answered).  The module and the agent role are found by what they fill and include, so the test
names the slot, not the product."""

from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.static
ROOT = Path(__file__).resolve().parents[2]


def _module() -> Path:
    found = [
        m.parent
        for m in sorted((ROOT / "modules").glob("*/module.yml"))
        if "siem-source" in yaml.safe_load(m.read_text()).get("provides", {}).get("slots", {})
    ]
    assert len(found) == 1, found
    return found[0]


MODULE = _module()
P = MODULE.name + "_"
ROLE = MODULE / "roles" / MODULE.name


def test_the_manager_mounts_a_certificate_issued_by_the_stack_ca():
    certs = (ROLE / "tasks" / "certs.yml").read_text()
    assert "name: enrollment" in certs and f"{P}enrollment_san" in certs
    assert "root-ca.pem" in certs  # cert_one signs with the stack's CA
    app = (ROLE / "tasks" / "app.yml").read_text()
    assert "certs/enrollment.pem:/" in app and "etc/sslmanager.cert:ro" in app
    assert "enrollment-key.pem:" in app and "etc/sslmanager.key:ro" in app


def test_the_names_are_a_validated_nonempty_list_and_a_change_restarts_the_manager():
    assert f"{P}enrollment_cert_names | length > 0" in (ROLE / "tasks" / "validate.yml").read_text()
    assert f"{P}enrollment_san_file is changed" in (ROLE / "tasks" / "config.yml").read_text()
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert defaults[f"{P}enrollment_cert_names"] == [f"{{{{ {P}bind }}}}"]


def test_a_changed_configuration_recreates_the_container():
    """The image copies the mounted files on a container's first start only: on a `restart` its init
    stops before that copy and the old configuration stays in use."""
    main = (ROLE / "tasks" / "main.yml").read_text()
    argvs = [
        line
        for line in main.replace(",\n           ", ", ").splitlines()
        if "argv: [docker, compose" in line
    ]
    assert not [a for a in argvs if ", restart" in a]
    recreate = [a for a in argvs if "--force-recreate" in a]
    assert len(recreate) == 2 and all("--no-deps" in a for a in recreate)


def test_health_compares_what_the_manager_uses_with_what_the_role_wrote():
    health = (ROLE / "tasks" / "health.yml").read_text()
    for pair in (
        "certs/enrollment.pem",
        "manager/etc/sslmanager.cert",
        "config/authd.pass",
        "manager/etc/authd.pass",
    ):
        assert pair in health


def _agent_role_main() -> str:
    hits = [
        p
        for p in sorted((ROOT / "ansible" / "roles").glob("*/tasks/main.yml"))
        if "name: siem_enrollment_ca" in p.read_text()
    ]
    assert len(hits) == 1, hits
    return hits[0].read_text()


def test_the_agent_role_publishes_the_ca_before_it_installs_and_installs_against_it():
    main = _agent_role_main()
    install = main[main.index("Install the pinned agent") :]
    assert "_REGISTRATION_CA': siem_enrollment_ca_path" in install
    assert main.index("name: siem_enrollment_ca") < main.index("Install the pinned agent")


def test_the_rehome_enrolment_verifies_the_manager():
    rehome = yaml.safe_load((ROOT / "ansible/roles/agent_rehome/tasks/main.yml").read_text())
    tasks = rehome[0]["block"][2]["block"]
    enrol = next(t for t in tasks if t["name"] == "Enrol with the registry's manager")
    assert "-v" in enrol["ansible.builtin.command"]["argv"]
