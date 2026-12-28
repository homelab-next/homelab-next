# SPDX-License-Identifier: Apache-2.0
"""``homelabnext.modules.lake_access`` and the selection's ``tlp_readers`` (ADR-0033 decision 6)."""

import json
import re

import pytest

from homelabnext.modules import lake_access, rules
from tests.modules.endpoint_forensics_module import MID, MODULE


def _site(*readers):
    return {"lake_catalog": "lake", "tlp_readers": list(readers)}


def _r(reader, ceiling, **extra):
    return {"reader": reader, "ceiling": ceiling, "why": "w", **extra}


def test_no_declaration_renders_nothing():
    assert lake_access.render({}) is None


def test_each_reader_gets_its_row_filter():
    doc = lake_access.render(
        _site(
            _r("profile:analyst", "green"),
            _r("group:soc", "red"),
            _r("module:pipe", "red", write=True),
            _r("user:alice", "amber+strict"),
            _r("analyzer:novelty", "amber"),
        )
    )
    every = {(r.get("user") or r.get("group")): r for r in doc["tables"] if r.get("table") == ".*"}
    assert every["^profile:analyst$"]["filter"] == "coalesce(tlp, 'red') IN ('clear', 'green')"
    assert every["^soc$"]["filter"] == "true" and "group" in every["^soc$"]
    assert "filter" not in every["^module:pipe$"]  # a writer (lake writer, maintenance) keeps none
    assert every["^module:pipe$"]["privileges"] == ["SELECT", "INSERT", "DELETE"]
    assert "'amber+strict'" in every["^user:alice$"]["filter"]
    assert "'red'" not in every["^user:alice$"]["filter"].split("IN")[1]
    # a platform analyzer (ADR-0036) signs in as the engine user named by its reader id
    assert "'amber+strict'" not in every["^analyzer:novelty$"]["filter"]
    assert every["^analyzer:novelty$"]["privileges"] == ["SELECT"]


def test_a_reader_name_is_matched_exactly():
    (_, rule) = lake_access.render(_site(_r("user:a.b", "clear")))["tables"]
    assert re.fullmatch(rule["user"], "user:a.b") and not re.fullmatch(rule["user"], "user:aXb")


@pytest.mark.parametrize(
    "entry, needle",
    [
        (_r("profile:x", "black"), "not a TLP label"),
        (_r("profile:x", "Red"), "not a TLP label"),
        (_r("profile:x", "green", write=True), "ceiling is red"),
        (_r("nobody", "green"), "not a reader id"),
        (_r("module:x", "red", writes=["novelty_finding"]), "only an analyzer"),
        (_r("analyzer:x", "red", write=True, writes=["t"]), "writes and write"),
        (_r("analyzer:x", "red", writes=["novelty_finding"]), "writes at a red ceiling"),
        (_r("analyzer:x", "amber", writes=[]), "distinct table names"),
        (
            _r("analyzer:x", "amber", writes=None),
            "distinct table names",
        ),  # null: refused, not absent
        (_r("analyzer:x", "amber", writes=["t", "t"]), "distinct table names"),
        (_r("analyzer:x", "amber", writes=["Bad Name"]), "distinct table names"),
        (_r("analyzer:x", "amber", writes="novelty_finding"), "distinct table names"),
        (_r("analyzer:x", "amber", writes=["authentication"]), "not an analyzer-output table"),
    ],
)
def test_render_refuses(entry, needle):
    with pytest.raises(lake_access.LakeAccessError, match=needle):
        lake_access.render(_site(entry))


MODS = {
    "collector": {
        "requires": {"capabilities": [{"cap": "cap:lake-query"}]},
        "contributes": {
            "agents": [
                {
                    "key": "collector-analyst",
                    "profile": "profile:collector-analyst",
                    "needs": [{"cap": "cap:lake-query", "access": "read", "scope": []}],
                }
            ]
        },
    },
    "other": {"requires": {"capabilities": [{"cap": "cap:notify"}]}},
}


def test_the_lake_readers_of_the_selection():
    assert rules.lake_readers(MODS) == {
        "module:collector": "module collector",
        "profile:collector-analyst": "collector's agent collector-analyst",
    }


def test_reader_problems():
    full = _site(_r("module:collector", "red"), _r("profile:collector-analyst", "green"))
    assert rules.tlp_reader_problems(full, MODS) == []
    assert rules.tlp_reader_problems({}, MODS) == []  # undeclared: not judged
    missing = rules.tlp_reader_problems(_site(_r("module:collector", "red")), MODS)
    assert missing == [
        "tlp_readers: profile:collector-analyst (collector's agent collector-analyst) reads the "
        "lake but has no ceiling: it would read nothing"
    ]
    twice = _site(*full["tlp_readers"], _r("module:collector", "red"))
    assert "tlp_readers: module:collector is listed twice" in rules.tlp_reader_problems(twice, MODS)
    writer = _site(*full["tlp_readers"], _r("module:pipe", "amber", write=True))
    assert "tlp_readers: module:pipe writes rows, so its ceiling is red" in (
        rules.tlp_reader_problems(writer, MODS)
    )


def _rules(*readers, catalog="lake"):
    return lake_access.render({"lake_catalog": catalog, "tlp_readers": list(readers)})


def test_the_most_restrictive_rule_comes_first_whatever_the_order_written():
    a = _rules(_r("group:soc", "red"), _r("user:alice", "clear"), _r("group:guests", "green"))
    b = _rules(_r("group:guests", "green"), _r("user:alice", "clear"), _r("group:soc", "red"))
    assert a == b
    who = [r.get("user") or r.get("group") for r in a["tables"] if r.get("table") == ".*"]
    # users before groups, each by ascending ceiling
    assert who == ["^user:alice$", "^guests$", "^soc$"]


def test_writers_insert_and_delete_but_never_update():
    (_, rule) = _rules(_r("module:pipe", "red", write=True))["tables"]
    assert rule["privileges"] == ["SELECT", "INSERT", "DELETE"]


def test_only_the_lake_catalog_is_reachable_and_nobody_owns_a_schema():
    doc = _rules(_r("profile:x", "green"), _r("module:w", "red", write=True))
    assert doc["catalogs"][-1] == {"catalog": ".*", "allow": "none"}
    assert {c["allow"] for c in doc["catalogs"][:-1]} == {"read-only", "all"}
    assert all(r["catalog"] == "^lake$" for r in doc["tables"] + doc["catalogs"][:-1])
    assert doc["schemas"] == [{"owner": False}] and doc["queries"] == [{"allow": ["execute"]}]
    info = [r for r in doc["tables"] if r.get("schema") == "^information_schema$"]
    assert len(info) == 2 and all("filter" not in r for r in info)


def test_an_empty_list_denies_everyone():
    doc = _rules()
    assert doc["tables"] == [] and doc["catalogs"] == [{"catalog": ".*", "allow": "none"}]


@pytest.mark.parametrize(
    "site, needle",
    [
        ({"tlp_readers": []}, "needs lake_catalog"),
        ({"tlp_readers": [], "lake_catalog": "Lake.x"}, "needs lake_catalog"),
        ({"tlp_readers": {}, "lake_catalog": "lake"}, "not a list"),
        (
            {"lake_catalog": "lake", "tlp_readers": [_r("user:a", "red"), _r("user:a", "red")]},
            "listed twice",
        ),
        ({"lake_catalog": "lake", "tlp_readers": [_r("foo:x", "red")]}, "not a reader id"),
        ({"lake_catalog": "lake", "tlp_readers": [_r("user:A", "red")]}, "not a reader id"),
        ({"lake_catalog": "lake", "tlp_readers": [_r("user:a", "TLP:RED")]}, "not a TLP label"),
        ({"lake_catalog": "lake", "tlp_readers": ["x"]}, "not a mapping"),
    ],
)
def test_render_refuses_what_the_loader_would(site, needle):
    with pytest.raises(lake_access.LakeAccessError, match=needle):
        lake_access.render(site)


def test_a_prefers_only_reader_and_a_profileless_agent_are_found():
    mods = {
        "m": {
            "requires": {},
            "prefers": {"capabilities": [{"cap": "cap:lake-query", "instance": "x"}]},
            "contributes": {
                "agents": [{"key": "m-a", "needs": [{"cap": "cap:lake-query", "access": "read"}]}]
            },
        }
    }
    assert set(rules.lake_readers(mods)) == {"module:m", "profile:m-a"}


def test_an_analyzer_appends_to_its_own_tables_only():
    doc = _rules(_r("analyzer:novelty", "amber", writes=["novelty_finding"]))
    (cat, _) = doc["catalogs"]
    assert cat["allow"] == "all"  # the engine refuses any insert into a read-only catalog
    _, own, every = doc["tables"]
    assert own["user"] == every["user"] == "^analyzer:novelty$"
    # its own table first (first match wins): append, never delete or update
    assert own["table"] == "^novelty_finding$" and own["privileges"] == ["SELECT", "INSERT"]
    assert own["schema"] == "^ocsf$"  # pinned to the core's namespace, where the table lives
    assert own["filter"] == every["filter"]
    assert "'red'" not in own["filter"].split("IN")[1]
    # every other table: read at the ceiling, no write
    assert every["table"] == ".*" and every["privileges"] == ["SELECT"]


def test_an_analyzer_without_writes_reads_only():
    doc = _rules(_r("analyzer:novelty", "amber"))
    assert doc["catalogs"][0]["allow"] == "read-only"
    assert [r["privileges"] for r in doc["tables"]] == [["SELECT"], ["SELECT"]]


def test_reader_problems_writes():
    base = _site(_r("module:collector", "red"), _r("profile:collector-analyst", "green"))
    ok = _site(*base["tlp_readers"], _r("analyzer:novelty", "amber", writes=["novelty_finding"]))
    assert rules.tlp_reader_problems(ok, MODS) == []
    bad = _site(*base["tlp_readers"], _r("module:pipe", "red", writes=["t"]))
    assert "tlp_readers: module:pipe: only an analyzer: reader has writes (ADR-0036)" in (
        rules.tlp_reader_problems(bad, MODS)
    )
    null = _site(*base["tlp_readers"], _r("analyzer:z", "amber", writes=None))
    assert "tlp_readers: analyzer:z: writes is a list of table names" in (
        rules.tlp_reader_problems(null, MODS)
    )
    red = _site(*base["tlp_readers"], _r("analyzer:r", "red", writes=["novelty_finding"]))
    assert "tlp_readers: analyzer:r: writes at a red ceiling (it must read below red)" in (
        rules.tlp_reader_problems(red, MODS)
    )
    both = _site(*base["tlp_readers"], _r("analyzer:a", "red", write=True, writes=["t"]))
    assert "tlp_readers: analyzer:a: writes and write: true together" in (
        rules.tlp_reader_problems(both, MODS)
    )


def test_no_one_may_run_a_procedure():
    """No CALL procedure for anyone; a table procedure (ALTER TABLE ... EXECUTE) is refused by
    the row filter every rule below red carries, an analyzer's own-table rule included."""
    doc = _rules(_r("analyzer:novelty", "amber", writes=["novelty_finding"]), _r("user:a", "red"))
    assert doc["procedures"] == [{"procedure": ".*", "privileges": []}]
    own = [r for r in doc["tables"] if r.get("table") == "^novelty_finding$"]
    assert own and all("filter" in r for r in own)


def test_no_one_may_act_as_another_user():
    """A signed-in reader cannot name another reader (a red one) as its session user."""
    doc = _rules(_r("analyzer:novelty", "amber", writes=["novelty_finding"]), _r("user:a", "red"))
    assert doc["impersonation"] == [{"original_user": ".*", "new_user": ".*", "allow": False}]
    assert _rules()["impersonation"] == doc["impersonation"]


def test_reader_problems_writes_only_analyzer_tables():
    base = _site(_r("module:collector", "red"), _r("profile:collector-analyst", "green"))
    bad = _site(*base["tlp_readers"], _r("analyzer:n", "amber", writes=["authentication"]))
    assert "tlp_readers: analyzer:n: writes ['authentication']: not an analyzer-output table" in (
        rules.tlp_reader_problems(bad, MODS)
    )


def test_no_read_only_reader_lacks_a_filter_so_table_procedures_are_refused():
    """F25: the engine refuses ALTER TABLE ... EXECUTE only on a table with a row filter, and file
    rules never see one. A read-only red reader used to have none; only a writer may."""
    doc = _rules(
        _r("group:soc", "red"), _r("profile:p", "green"), _r("module:w", "red", write=True)
    )
    for rule in doc["tables"]:
        if rule.get("schema") != ".*":
            continue
        writer = rule.get("user") == "^module:w$"
        assert ("filter" not in rule) == writer, rule


def test_the_readme_rules_grant_the_two_rights_on_the_one_table_and_no_more():
    """The hand-written rules of the README, read the way the engine reads them: first match wins."""
    text = (MODULE / "README.md").read_text(encoding="utf-8")
    (block,) = re.findall(r"```json\n(.*?)```", text[text.index("adds these rules") :], re.DOTALL)[
        :1
    ]
    rules = json.loads(block)
    login = f"module.{MID}"

    def first(kind, **asked):
        for rule in rules[kind]:
            if all(k not in rule or re.fullmatch(rule[k], v) for k, v in asked.items()):
                return rule
        return {}

    def granted(catalog, schema, table):
        rule = first("tables", user=login, catalog=catalog, schema=schema, table=table)
        return rule.get("privileges", [])

    assert set(rules) == {"catalogs", "schemas", "tables"}
    cat = rules["catalogs"][0]["catalog"].strip(
        "^$"
    )  # the lake catalog, by the README's name for it
    assert f"`{cat}` is the engine's" in text
    assert first("catalogs", user=login, catalog=cat)["allow"] == "all"
    assert first("catalogs", user=login, catalog="system") == {}
    assert first("schemas", user=login)["owner"] is False
    assert granted(cat, "endpoint_forensics", "hunts") == ["SELECT", "INSERT"]
    assert granted(cat, "endpoint_forensics", "other") == []
    assert granted(cat, "core", "hunts") == []
    assert granted("other", "endpoint_forensics", "hunts") == []
    # every rule is this login's, and the last one closes the tables for it
    assert all(re.fullmatch(r["user"], login) for kind in rules for r in rules[kind])
    assert set(rules["tables"][-1]) == {"user", "privileges"}
