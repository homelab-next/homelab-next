# SPDX-License-Identifier: Apache-2.0
"""The automation provider's coordination cache requires a password from the secret store (audit
finding: the cache ran with no password and protected mode off on a host-routable bridge).  The
module is found by the slot it fills, so the test names the slot, not the product."""

from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.static
ROOT = Path(__file__).resolve().parents[2]


def _module() -> Path:
    found = [
        m.parent
        for m in sorted((ROOT / "modules").glob("*/module.yml"))
        if "automation" in yaml.safe_load(m.read_text()).get("provides", {}).get("slots", {})
    ]
    assert len(found) == 1, found
    return found[0]


MODULE = _module()
P = MODULE.name + "_"
ROLE = MODULE / "roles" / MODULE.name
REF = f"{P}redis_login_ref"
PW = f"{P}redis_pw"


def _read(rel: str) -> str:
    return (ROLE / rel).read_text()


def test_redis_does_not_disable_protected_mode_and_takes_a_password_off_argv():
    app = _read("tasks/app.yml")
    assert '--protected-mode, "no"' not in app
    # the password reaches the server through the secret environment, never an argument
    assert "requirepass $REDIS_PASSWORD" in app
    assert "exec redis-server" in app  # signals reach the server
    assert PW not in app


def test_every_client_authenticates():
    (conf,) = (ROLE / "templates").glob("*.user.conf.j2")  # the engine's user configuration
    assert f"redis://:{{{{ {PW} }}}}@" in conf.read_text()
    main = _read("tasks/main.yml")
    assert "REDIS_PASSWORD" in main
    assert "REDISCLI_AUTH" in main  # the container's own health check
    assert PW in _read("tasks/conf.yml")


def test_reference_is_validated_distinct_and_documented():
    assert REF in _read("tasks/validate.yml")
    cred = _read("tasks/credentials.yml")
    assert REF in cred
    assert "length == 8" in cred
    defaults = yaml.safe_load(_read("defaults/main.yml"))
    assert defaults[REF].endswith("/redis-password")
    specs = yaml.safe_load(_read("meta/argument_specs.yml"))["argument_specs"]
    bus_ref = f"{P}rabbitmq_login_ref"
    assert all(REF in s["options"] for s in specs.values() if bus_ref in s["options"])


def test_seed_rule_creates_it_and_precedes_the_external_catch_all():
    rules = yaml.safe_load((ROOT / "examples/private-overlay/lab/secrets.yml").read_text())["rules"]
    names = [r["match"] for r in rules]
    mine = f"{MODULE.name}/redis-password"
    assert names.index(mine) < names.index(f"{MODULE.name}/*")
    assert rules[names.index(mine)]["kind"] != "external"


def test_the_seed_rule_loads_and_generates_a_value_the_role_accepts():
    import re

    from homelabnext.secretseed import load_spec

    spec = load_spec(ROOT / "examples/private-overlay/lab/secrets.yml")
    value = spec.rule(f"{MODULE.name}/redis-password").generate()
    assert re.fullmatch(r"[A-Za-z0-9._~-]{24,128}", value)
