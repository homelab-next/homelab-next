# SPDX-License-Identifier: Apache-2.0
"""Label carriers (ADR-0040 decision 3, plan step 9): every kind has one carrier, a key without a
carrier fails, generators stamp the module's id on what they render for it, and nothing authored
carries a label."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.generators import generate
from homelabnext.generators.safe import GeneratorRefusal
from homelabnext.modules import egress as eg
from homelabnext.modules import labels
from homelabnext.modules import loader as ld
from homelabnext.modules import rules as mr
from homelabnext.registry import load
from tests.modules.example_root import examples_with_publishing

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = examples_with_publishing()
REG = load(ROOT / "examples" / "services.yml")
SITES = {p.stem: ld.load_yaml(p) for p in sorted((EXAMPLES / "sites").glob("*.yml"))}
MODULES = {p.parent.name: ld.load_yaml(p) for p in sorted(EXAMPLES.glob("*/module.yml"))}


def realm(**opts) -> dict:
    return json.loads(generate(REG, ["idp_realm"], opts)["idp_realm"]["idp/realm.json"])


# ----------------------------------------------------------------------------- the table


def test_every_contribution_key_is_classified_and_every_kind_has_a_carrier():
    schema = json.loads((ROOT / "schemas/platform/module.schema.json").read_text())
    keys = set(schema["$defs"]["contributes"]["properties"])
    assert keys == set(labels.KEY_KINDS) | labels.NO_EXTERNAL_OBJECT_KEYS
    assert not set(labels.KEY_KINDS) & labels.NO_EXTERNAL_OBJECT_KEYS
    for key, kinds in labels.KEY_KINDS.items():
        assert kinds and set(kinds) <= set(labels.CARRIERS), key
    assert not set(labels.CARRIERS) & labels.DEFERRED_KINDS


def test_a_contribution_key_without_a_carrier_fails_the_table_check(monkeypatch):
    monkeypatch.setitem(labels.KEY_KINDS, "services", ("sso_clients", "a_kind_with_no_carrier"))
    kinds = {k for ks in labels.KEY_KINDS.values() for k in ks}
    assert kinds - set(labels.CARRIERS) == {"a_kind_with_no_carrier"}


def test_the_reserved_labels_are_distinct_from_any_module_id():
    for reserved in (labels.RESERVED_CORE, labels.RESERVED_SITE):
        assert reserved.startswith("hnx:")
        assert reserved.removeprefix("hnx:") in {"core", "site"}  # reserved module ids
    assert labels.comment_label("a-module") == "hnx:a-module"
    assert labels.comment_label(None) == labels.RESERVED_SITE
    assert labels.owner_value(None, labels.RESERVED_CORE) == labels.RESERVED_CORE
    assert labels.owner_value("a-module") == "a-module"


# ----------------------------------------------------------------------------- SSO clients


def test_every_client_carries_a_label_and_the_modules_rows_carry_their_id():
    dash = next(c for c in realm()["clients"] if c["clientId"] == "dashboards")
    assert dash["attributes"]["hnx.module"] == labels.RESERVED_SITE
    got = realm(module_rows={"dashboards": "example-lake"})["clients"]
    assert all("hnx.module" in c["attributes"] for c in got)
    by = {c["clientId"]: c["attributes"]["hnx.module"] for c in got}
    assert by["dashboards"] == "example-lake"
    assert {v for k, v in by.items() if k != "dashboards"} <= {
        labels.RESERVED_SITE,
        labels.RESERVED_CORE,
    }


def test_the_auth_proxy_client_is_the_cores():
    by = {c["clientId"]: c["attributes"]["hnx.module"] for c in realm()["clients"]}
    assert labels.RESERVED_CORE in by.values()


@pytest.mark.parametrize(
    "bad", ["dashboards", ["dashboards"], {"dashboards": ""}, {"no-such-row": "m"}]
)
def test_module_rows_that_name_no_row_or_no_module_are_refused(bad):
    with pytest.raises(GeneratorRefusal):
        realm(module_rows=bad)


# ----------------------------------------------------------------------------- firewall


@pytest.mark.parametrize("site", sorted(SITES))
def test_every_module_chain_is_entered_by_a_rule_that_carries_the_modules_id(site):
    sel = mr.selected(SITES[site], MODULES)
    hosts = SITES[site]["hosts"]
    placed = [p for p in mr._placed(SITES[site], sel) if hosts[p[4]]["kind"] != "external"]
    assert placed
    files = eg.render(
        SITES[site], MODULES, lambda m: mr._rows(MODULES[m], EXAMPLES / m, ld.load_yaml)
    )
    for mod, _inst, role, _h, host in placed:
        jump = f"jump {eg._chain(mod, role)}"
        line = next(ln for ln in files[f"{host}/hnx-egress.nft"].splitlines() if jump in ln)
        assert line.endswith(f'comment "hnx:{mod}"')


# ----------------------------------------------------------------------------- authored labels


@pytest.mark.parametrize(
    "doc",
    [
        {"attributes": {"hnx.module": "other"}},
        {"labels": {"hnx_module": "other"}},
        {"records": [{"hnx-module": "other"}]},
        {"comment": "allow hnx:other-module here"},
    ],
)
def test_an_authored_label_is_refused(doc):
    got = labels.authored_label_problems(doc, "module.yml")
    assert len(got) == 1 and "labels are stamped by generators only" in got[0]


@pytest.mark.parametrize(
    "doc", [{"description": "hnx: delete after retention"}, {"path": "/opt/hnx/bin/hnx"}, {}]
)
def test_text_that_only_mentions_the_product_is_not_a_label(doc):
    assert labels.authored_label_problems(doc) == []


def test_the_loader_refuses_a_manifest_and_a_rows_file_that_carry_a_label(tmp_path):
    root = tmp_path / "fixtures"
    shutil.copytree(EXAMPLES, root)
    d = root / "example-object-store"
    manifest = d / "module.yml"
    text = manifest.read_text()
    assert "\ndescription: " in text
    manifest.write_text(text.replace("\ndescription: ", "\ndescription: hnx:other-module ", 1))
    rows = d / "registry" / "services.yml"
    doc = yaml.safe_load(rows.read_text())
    doc["services"]["object-store"]["hnx.module"] = "other-module"
    rows.write_text(yaml.safe_dump(doc))
    tree, _ = ld.discover(fixtures=root)
    slots = ld.load_yaml(EXAMPLES / "slots.yml")["slots"]
    core, _ = ld.core_names(ld.load_yaml(ROOT / "examples" / "services.yml"))
    report = ld.check(tree, slots=slots, roles={}, in_tree_roots=(root,), core=core)
    got = [str(p) for p in report.problems if "generators only" in str(p)]
    assert len(got) == 2, [str(p) for p in report.problems]
    assert any("module.yml" in g for g in got) and any("services.yml" in g for g in got)


def test_the_examples_and_every_shipped_module_carry_no_authored_label():
    for path in [*EXAMPLES.glob("*/module.yml"), *(ROOT / "modules").glob("*/module.yml")]:
        assert labels.authored_label_problems(ld.load_yaml(path), path.parent.name) == []
