# SPDX-License-Identifier: Apache-2.0
"""A run pack's dispatch text in named parts (ADR-0068 step 7): ``dispatch.parts`` of the request,
the items of the register part, and what a report and a retraction do with them."""

import json
import sys
from pathlib import Path

import pytest
from agent_support import inputs, manifest, uid
from memory_admin_support import operator
from memory_index_support import profile
from test_agent_run_pack import MARK, REPO, RUN, Site, request, run_go_test
from test_agent_run_report import Run, hand_in, marked, update

from homelabnext import cli
from homelabnext.agent import SpecError, assemble_pack, memory_index, resolve_input_uids
from homelabnext.agent.digest import sha256_text
from homelabnext.agent.knowledge import _file_digest
from homelabnext.agent.pack import rendered_identifiers
from homelabnext.agent.schemas import schema_errors
from homelabnext.memory_admin import MemoryAdmin

#: a lesson's uid and its file's digest, and the one of another record
LESSON, OTHER = uid(301), uid(302)
DIGEST, OTHER_DIGEST = sha256_text("one record"), sha256_text("another record")
#: the pack of a dispatch section with no items, as the code before the parts built it
DISPATCH_GOLDEN = "sha256:d5a1795ecae274c2d9c53d8bf633aa27c0ef807d02c01e3e38fb391e683fd53f"

BLOCKS = {
    "dispatch-1-task": "Look at the finding.\n\nMail ops@example.com. Åsa",
    "dispatch-2-registers": (
        "[dispatch-context]\n<<<BEGIN>>>\n"
        f"- lesson {LESSON} (score 5): Renew the certificate, ask ops@example.com\n<<<END>>>\n"
    ),
    "dispatch-3-facts": "[reference-facts] A fact.",
    "dispatch-4-state": "[own-state] seen\n\n[prior-cursor] here",
    "dispatch-5-live": "[deterministic-facts] up",
    "dispatch-6-rules": "[evidence-appendix] Cite.",
}
ITEMS = [{"uid": LESSON, "digest": DIGEST}]


@pytest.fixture(autouse=True)
def _trusted_from_the_test_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(memory_index, "_TRUST_ABOVE", tmp_path.parent)


def in_parts(blocks=BLOCKS, items=ITEMS, **over):
    """A request whose dispatch text is ``blocks`` in parts."""
    text = "\n\n".join(blocks.values())
    parts = [{"name": n, "bytes": len(t.encode())} for n, t in blocks.items()]
    for part in parts:
        if part["name"] == "dispatch-2-registers" and items:
            part["items"] = [dict(i) for i in items]
    req = request(text=text)
    req["dispatch"].update(parts=parts, **over)
    return req


def dispatch_sections(pack):
    return {s["name"]: s["text"] for s in pack["sections"] if s["name"].startswith("dispatch")}


def test_the_parts_become_the_sections_in_order_with_their_bytes(tmp_path):
    site = Site(tmp_path)
    result = site.pack(in_parts())
    assert result["status"] == "ready", result
    pack = site.stored()
    assert list(dispatch_sections(pack).items()) == list(BLOCKS.items())  # unscreened too
    assert not [n for n in pack["screen"]["sections"] if n.startswith("dispatch")]
    assert pack["provenance"]["inputs"] == [
        {"section": "dispatch-2-registers", "uid": LESSON, "digest": DIGEST, "tlp": "red"}
    ]
    assert {LESSON, DIGEST} <= set(rendered_identifiers(pack))
    labels = {s["name"]: s["tlp"] for s in pack["provenance"]["sections"]}
    assert {labels[n] for n in BLOCKS} == {"red"}
    again = site.pack(in_parts())
    assert again == result and site.stored() == pack


def test_a_request_without_parts_is_one_section(tmp_path):
    site = Site(tmp_path)
    site.pack()
    pack = site.stored()
    assert list(dispatch_sections(pack)) == ["dispatch"]
    assert pack["provenance"]["inputs"] == []


def test_a_dispatch_section_without_items_has_the_hash_it_had():
    doc, given = manifest(), inputs()
    doc["pregates"], given["pregates"] = [], {}  # a gate's age would move the hash
    doc["sections"].append(
        {"name": "dispatch", "tier": "session", "source": "dispatch",
         "required": True, "max_chars": 100}
    )  # fmt: skip
    given["sections"]["dispatch"] = "Look at ops@example.com."
    run = {"run_id": RUN, "lane": "real", "grants": {}, "report_mark": MARK}
    assert assemble_pack(doc, given, run=run)[1] == DISPATCH_GOLDEN


def test_an_item_of_a_static_section_is_refused():
    doc, given = manifest(), inputs()
    name = next(s["name"] for s in doc["sections"] if s["source"] == "static")
    given["items"] = {name: ITEMS}
    rows = resolve_input_uids(ITEMS, source="test")
    with pytest.raises(SpecError, match="not an input section"):
        assemble_pack(doc, given, resolved_uids=rows)


def test_an_actor_is_given_its_pack_in_parts(tmp_path):
    site = Site(tmp_path, profile(reads_untrusted=False, index={}))
    result = site.pack(in_parts())
    assert result["status"] == "ready", result
    assert list(dispatch_sections(site.stored())) == list(BLOCKS)


@pytest.mark.parametrize("name", [LESSON, DIGEST])
def test_a_report_may_cite_a_record_the_parts_name(tmp_path, name):
    run = Run(tmp_path)
    run.result = run.site.pack(in_parts())
    out = run.report(hand_in(update(sources=[name])))
    assert (out["state"], out["unsourced"]) == ("applied", 0)


def test_a_record_no_part_names_is_no_source(tmp_path):
    run = Run(tmp_path)
    run.result = run.site.pack(in_parts())
    run.answer.write_text(marked(hand_in(update(sources=[OTHER]))))
    out = run.report()
    assert (out["state"], out["class"]) == ("refused", "source")


def test_a_retracted_record_leaves_the_register_part_out_and_names_it(tmp_path):
    site = Site(tmp_path)
    admin = MemoryAdmin(site.backend)
    who = operator(tmp_path)
    plan = admin.dependents(LESSON, by=who)
    admin.retract(LESSON, "poisoned", by=who, confirm=plan["confirm"])
    result = site.pack(in_parts())
    assert result["status"] == "ready", result
    assert {"section": "dispatch-2-registers", "class": "retracted"} in result["left_out"]
    assert schema_errors("agent", "run_pack_result", result) == []
    pack = site.stored()
    assert list(dispatch_sections(pack)) == [n for n in BLOCKS if n != "dispatch-2-registers"]
    assert LESSON not in pack["text"] and pack["provenance"]["inputs"] == []
    assert pack["retracted"]["quarantined"] == []


def _lengths(delta, at=0):
    def change(dispatch):
        dispatch["parts"][at]["bytes"] += delta

    return change


def _without_blank_line(dispatch):
    dispatch["parts"][0]["bytes"] -= 1


def _inside_a_character(dispatch):
    dispatch["parts"][0]["bytes"] = len(dispatch["text"].split("Å")[0].encode()) + 1


def _swapped(dispatch):
    dispatch["parts"][4:] = reversed(dispatch["parts"][4:])


def _twice(dispatch):
    dispatch["parts"][3]["name"] = dispatch["parts"][2]["name"]


def _items(*items):
    def change(dispatch):
        dispatch["parts"][1]["items"] = [{"uid": u, "digest": d} for u, d in items]

    return change


@pytest.mark.parametrize(
    "change",
    [
        _lengths(-1, at=5),
        _lengths(1, at=5),
        _without_blank_line,
        _inside_a_character,
        _swapped,
        _twice,
        _items((OTHER, OTHER_DIGEST)),
        _items((LESSON, DIGEST), (LESSON, DIGEST)),
        _items((LESSON, DIGEST), (LESSON, OTHER_DIGEST)),
    ],
    ids=["short", "long", "no-blank-line", "cut-character", "order", "name-twice",
         "uid-not-in-part", "uid-twice", "uid-two-digests"],
)  # fmt: skip
def test_parts_that_do_not_fit_the_text_are_a_mismatch(tmp_path, change):
    site = Site(tmp_path)
    req = in_parts()
    change(req["dispatch"])
    result = site.pack(req)
    assert (result["status"], result["failure"]) == ("failed", "mismatch")


def test_one_digest_under_two_uids_is_a_mismatch(tmp_path):
    blocks = dict(BLOCKS)
    blocks["dispatch-2-registers"] += f"- runbook {OTHER} (score 4): Another\n"
    req = in_parts(blocks, [ITEMS[0], {"uid": OTHER, "digest": DIGEST}])
    result = Site(tmp_path).pack(req)
    assert (result["status"], result["failure"]) == ("failed", "mismatch")


def test_the_command_takes_a_request_in_parts(tmp_path):
    site = Site(tmp_path)
    assert schema_errors("agent", "run_pack_request", in_parts()) == []
    assert cli.main(site.argv(in_parts())) == 0
    assert list(dispatch_sections(site.stored())) == list(BLOCKS)


def test_the_record_digest_is_the_controllers():
    """The golden ``internal/lessons`` reads too."""
    register = Path(REPO) / "orchestrator" / "internal" / "lessons" / "testdata"
    name, want = (register / "record_digest.txt").read_text().split()
    assert _file_digest(register / "lessons" / f"{name}.md") == want


def test_the_helper_takes_the_parts_the_controller_cuts(tmp_path):
    """Both halves joined: the Go build cuts the parts, this command takes them."""
    site = Site(tmp_path)
    argv = site.argv(request())
    start = (
        "import sys; from homelabnext.agent import memory; memory._CHECK_DENY_WRITABLE = False; "
        "from homelabnext.cli import main; sys.exit(main(sys.argv[1:]))"
    )
    command = [sys.executable, "-c", start, *argv[:3], *argv[4:-2]]
    run_go_test(
        "TestRunPack_TheRealHelperTakesTheControllersParts",
        "./internal/runpack/",
        {
            "PYTHONPATH": str(REPO),
            "HNX_RUNPACK_HELPER": json.dumps({"command": command, "records": str(site.records)}),
        },
    )
    assert site.stored()["provenance"]["inputs"]
