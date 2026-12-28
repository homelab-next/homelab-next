# SPDX-License-Identifier: Apache-2.0
"""platform/service 2.23 (additive): ``credentials``, the secrets a row holds and verifies
(ADR-0045 decision 2), and what the registry refuses."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import schema_check as sc
import yaml

from homelabnext.modules import registry_rows
from homelabnext.registry.model import RegistryError, held_secrets, load, loads

ROOT = Path(__file__).resolve().parents[2]
REG = sc.build_registry(ROOT)
CURRENT = json.loads((ROOT / "schemas/platform/service.json").read_text())
FROZEN_222 = json.loads((ROOT / "schemas/_frozen/2.22/platform/service.json").read_text())
FROZEN_223 = json.loads((ROOT / "schemas/_frozen/2.23/platform/service.json").read_text())
DOC = yaml.safe_load((ROOT / "examples/services.yml").read_text())
ADMIN = "secret:llm-gateway/admin-key"
FRONT = "secret:status/front-door-secret"  # the example's status-hub front_door


def test_version_is_2_23_frozen_and_additive():
    assert CURRENT["$id"].endswith("/platform/service/2.23")
    assert FROZEN_223 == CURRENT
    assert sc.is_additive(FROZEN_222, CURRENT) == []


def _with(**rows: dict) -> str:
    doc = copy.deepcopy(DOC)
    for row, value in rows.items():
        doc["services"][row.replace("_", "-")]["credentials"] = value
    return yaml.safe_dump(doc)


def _problems(text: str) -> str:
    with pytest.raises(RegistryError) as exc:
        loads(text)
    return "\n".join(exc.value.problems)


def test_the_example_registry_counts_front_door_and_status_sources_as_held():
    reg = load(ROOT / "examples/services.yml")
    assert all(s.credentials is None for s in reg.services.values())
    held = held_secrets(DOC["services"])
    assert set(held[FRONT]) == {"status-hub"}
    assert set(held["secret:orchestrator/status-token"]) == {"orchestrator"}


def test_the_field_is_read_and_a_signer_and_a_verifier_may_share_a_key():
    text = _with(
        orchestrator={"holds": ["secret:orchestrator/run-token-key"]},
        llm_gateway={"verifies": ["secret:orchestrator/run-token-key", ADMIN]},
    )
    assert sc.errors_for(CURRENT, yaml.safe_load(text), REG) == []
    assert sc.errors_for(FROZEN_222, yaml.safe_load(text), REG)
    assert loads(text).services["llm-gateway"].credentials["verifies"][1] == ADMIN


def test_listing_the_row_s_own_front_door_secret_again_is_fine():
    assert loads(_with(status_hub={"holds": [FRONT]}))


def test_an_explicit_declaration_wins_over_the_implied_hold():
    """The row that checks a front door secret says so, and the one that presents it holds it."""
    doc = yaml.safe_load(_with(status_hub={"verifies": [FRONT]}, notify={"holds": [FRONT]}))
    assert held_secrets(doc["services"])[FRONT] == {"notify": ["credentials.holds"]}
    assert loads(yaml.safe_dump(doc))
    for rows in ({"status_hub": {"verifies": [FRONT]}}, {"notify": {"holds": [FRONT]}}):
        assert loads(_with(**rows))
    checked = yaml.safe_load(_with(status_hub={"verifies": [FRONT]}))
    assert FRONT not in held_secrets(checked["services"])


def test_an_idp_client_secret_listed_under_credentials_has_one_holder():
    ref = "secret:idp/clients/dashboards"
    said = _problems(_with(notify={"holds": [ref]}))
    assert "is service dashboards's IdP client secret, and also held by notify" in said
    said = _problems(_with(dashboards={"verifies": [ref]}))
    assert "service dashboards both holds (its IdP client) and verifies" in said
    assert loads(_with(dashboards={"holds": [ref]}, idp={"verifies": [ref]}))


@pytest.mark.parametrize(
    ("rows", "needles"),
    [
        (
            {"notify": {"holds": ["secret:a/b"]}, "events": {"holds": ["secret:a/b"]}},
            ("secret:a/b is held by services events and notify",),
        ),
        (
            {"notify": {"holds": ["secret:a/b"], "verifies": ["secret:a/b"]}},
            ("service notify both holds (credentials.holds) and verifies secret:a/b",),
        ),
        # the row that says both outright: the implication adds nothing to overrule
        (
            {"status_hub": {"holds": [FRONT], "verifies": [FRONT]}},
            ("service status-hub both holds (credentials.holds, front_door.secret) and verifies",),
        ),
        (
            {"notify": {"holds": [FRONT]}, "events": {"holds": [FRONT]}},
            ("held by services events and notify",),
        ),
        (
            {"notify": {"verifies": ["secret:a/b"]}, "events": {"verifies": ["secret:a/b"]}},
            ("secret:a/b is verified by services events and notify",),
        ),
        *[
            ({"notify": {"holds": [name]}}, ("is the gateway's admin key, held by service notify",))
            for name in (
                ADMIN,
                "secret:gateway/admin-key",
                "secret:llm-gateway/master-key",
                "secret:llm-gateway/admin_key",  # delivered in the admin key's variable
            )
        ],
        # two names delivered in one variable are one value
        (
            {"notify": {"holds": ["secret:a/b-c"]}, "events": {"verifies": ["secret:a/b_c"]}},
            ("are both delivered in HNX_SECRET_A_B_C",),
        ),
    ],
)  # fmt: skip
def test_the_registry_refuses(rows, needles):
    said = _problems(_with(**rows))
    for needle in needles:
        assert needle in said


def test_a_row_of_another_standing_is_a_second_holder():
    doc = copy.deepcopy(DOC)
    old = copy.deepcopy(doc["services"]["notify"])
    old.update(port=8081, standing={"tier": "retiring", "until": "2030-01-01", "why": "old one"})
    old.pop("status_sources")
    old["credentials"] = {"holds": ["secret:a/b"]}
    doc["services"]["notify-old"] = old
    doc["services"]["notify"]["credentials"] = {"holds": ["secret:a/b"]}
    assert "held by services notify and notify-old" in _problems(yaml.safe_dump(doc))


def test_a_registry_without_the_field_reads_as_before():
    """Two implicit holders, and an admin key behind a front door, are not newly refused."""
    doc = copy.deepcopy(DOC)
    sources = doc["services"]["dataflow"]["status_sources"]
    sources[0]["auth"]["secret"] = "secret:orchestrator/status-token"
    doc["services"]["status-hub"]["front_door"]["secret"] = ADMIN
    assert loads(yaml.safe_dump(doc))
    # an unrelated credentials entry does not change that
    doc["services"]["notify"]["credentials"] = {"holds": ["secret:notify/token"]}
    assert loads(yaml.safe_dump(doc))


@pytest.mark.parametrize("name", ["service.credentials-two-holders", "service.credentials-admin"])
def test_the_negative_fixtures_are_refused(name):
    with pytest.raises(RegistryError):
        load(ROOT / f"tests/registry/fixtures/{name}.yml")


def test_a_value_where_a_reference_belongs_is_not_echoed():
    marker = "sk-Zz9MARKEDvalue"
    said = _problems(_with(notify={"holds": [marker]}))
    assert marker not in said and "does not match" in said


def test_the_field_is_the_site_s_to_add_to_a_module_s_row():
    assert "credentials" in registry_rows.SITE_FIELDS
