# SPDX-License-Identifier: Apache-2.0
"""``homelabnext.tlp_egress``: the label an item leaves under (ADR-0033 decision 13)."""

from types import SimpleNamespace

import pytest

from homelabnext.context_semantic import default_tlp_of
from homelabnext.tlp import Label, tag_label
from homelabnext.tlp_egress import (
    NO_RECORD,
    analyzers_for,
    egress_check,
    egress_label,
    job_label,
    markers,
)


@pytest.mark.parametrize(
    "text, want",
    [
        ("nothing here", []),
        ("TLP:RED summary", [Label.RED]),
        ("tlp: amber, then TLP:GREEN", [Label.AMBER, Label.GREEN]),
        ("TLP:AMBER+STRICT", [Label.AMBER_STRICT]),
        ("TLP : Amber + Strict", [Label.AMBER_STRICT]),
        ("marked TLP:WHITE", [Label.CLEAR]),
        ("TLP:BLACK", [Label.RED]),  # an unknown word is red
        ("(TLP:CLEAR)", [Label.CLEAR]),
        ("classifiedTLP:RED", [Label.RED]),  # a marker inside a word still counts
        ("TLP:GREEN report", [Label.GREEN]),
        ("TLP RED", [Label.RED]),  # no colon, a label word
        ("TLP protocol", []),  # no colon, no label word: prose
        ("TLP AMBER STRICT", [Label.RED]),  # the colon-less form follows the same rules
        ("TLP AMBER-STRICT", [Label.RED]),
        ("TLP AMBER+STRICT", [Label.AMBER_STRICT]),
        ("TLP green", [Label.GREEN]),
        ("TLP AMBERSTRICT", [Label.RED]),  # glued: not a label
        ("TLP REDACTED", [Label.RED]),  # a word that starts like a label is read whole: red
        # the other separators real report headers, file names and exports use
        ("TLP-AMBER", [Label.AMBER]),
        ("TLP_RED", [Label.RED]),
        ("TLP/AMBER", [Label.AMBER]),
        ("[TLP=RED]", [Label.RED]),
        ("report_TLP-GREEN.pdf", [Label.GREEN]),
        ("TLP--CLEAR", [Label.CLEAR]),
        ("TLP - AMBER", [Label.AMBER]),
        # a run of white space of any length, padding included, is a separator, not a limit
        ("TLP    RED", [Label.RED]),
        ("TLP\n\n\n\nAMBER", [Label.AMBER]),
        ("TLP  -  RED", [Label.RED]),
        ("TLP        AMBER", [Label.AMBER]),
        ("TLP\t\t\t\t\tGREEN", [Label.GREEN]),
        (" TLP \t - \n RED ", [Label.RED]),
        ("TLP    protocol", []),  # still prose without a label word
        ("TLP_AMBER+STRICT", [Label.AMBER_STRICT]),
        ("TLP_AMBER_STRICT", [Label.RED]),
        ("TLPRED", [Label.RED]),
        ("TLP.WHITE", [Label.CLEAR]),
        ("TLP-protocol", []),  # no label word: prose
        # every other spelling of amber+strict is not a label: red (decision 1)
        ("TLP:AMBER STRICT", [Label.RED]),
        ("TLP:AMBER-STRICT", [Label.RED]),
        ("TLP:AMBER and STRICT", [Label.RED]),
        ("TLP:AMBERSTRICT", [Label.RED]),
        ("TLP:AMBER+", [Label.RED]),
        ("TLP:", [Label.RED]),
        ("TLP:CLEAR+RED", [Label.RED]),
        # hidden and look-alike characters are folded before reading
        ("TLP\u00a0:RED", [Label.RED]),
        ("TLP:\u200bRED", [Label.RED]),
        ("TLP:AMBER\u200b+STRICT", [Label.AMBER_STRICT]),
        ("TLP:\uff32ED", [Label.RED]),
        ("\uff34\uff2c\uff30:GREEN", [Label.GREEN]),
        # bodies that are not text
        (None, []),
        (3, []),
        (b"TLP:RED", [Label.RED]),
        (bytearray(b"tlp:amber"), [Label.AMBER]),
        ({"note": ["fine", {"deep": "TLP:AMBER"}]}, [Label.AMBER]),
        ({"TLP:RED": 1}, [Label.RED]),  # keys are read too
        (object(), [Label.RED]),  # cannot be scanned
    ],
)
def test_markers(text, want):
    assert markers(text) == want


@pytest.mark.parametrize(
    "claimed, recorded, body, want",
    [
        ("clear", "clear", "", Label.CLEAR),
        ("clear", "amber", "", Label.AMBER),  # a claim never loosens the record
        ("clear", "clear", "see TLP:RED", Label.RED),  # a stricter marker wins
        ("clear", "clear", {"x": "TLP-AMBER"}, Label.AMBER),  # in any common spelling
        ("amber", "clear", "TLP:GREEN", Label.AMBER),
        (None, "clear", "", Label.RED),  # no claim is red
        ("clear", None, "", Label.RED),  # a recorded label that is missing is red
        ("gren", "clear", "", Label.RED),
    ],
)
def test_egress_label(claimed, recorded, body, want):
    assert egress_label(claimed, recorded=recorded, body=body) is want


def test_the_record_must_be_passed_and_no_record_is_explicit():
    with pytest.raises(TypeError):
        egress_label("green")  # a caller cannot forget the record
    assert egress_label("green", recorded=NO_RECORD) is Label.GREEN
    assert egress_label("green", recorded=NO_RECORD, body="TLP:AMBER") is Label.AMBER
    assert egress_label("green", recorded={"tlp": "clear"}) is Label.RED  # not a label


def test_a_str_subclass_cannot_hide_a_marker():
    class Quiet(str):
        def __str__(self):
            return "nothing"

    assert markers(Quiet("TLP:RED")) == [Label.RED]


def test_egress_check():
    ok = egress_check(Label.GREEN, "clear", recorded="green", body="fine")
    assert ok.allowed and ok.label is Label.GREEN and ok.reason is None
    no = egress_check(Label.CLEAR, "clear", recorded="clear", body="TLP:AMBER detail")
    assert not no.allowed and no.label is Label.AMBER and "above" in no.reason
    with pytest.raises(TypeError):
        egress_check("clear", "clear", recorded=NO_RECORD)


def test_job_label():
    assert job_label(["clear", "clear"], Label.CLEAR) is Label.CLEAR
    assert job_label(["clear", "red"], Label.CLEAR) is Label.RED  # a lab sighting
    assert job_label([], Label.CLEAR) is Label.RED  # no records: unlabelled
    assert job_label(["clear"], Label.AMBER) is Label.AMBER  # raised to the submitter
    with pytest.raises(TypeError):
        job_label(["clear"], "clear")


def test_analyzers_for():
    maxima = {
        "a-open": "clear",
        "b-community": "green",
        "c-partner": "amber",
        "d-local": "red",
        "e-undeclared": None,
        7: "red",  # an analyzer named by anything but a string is skipped
    }
    assert analyzers_for(Label.CLEAR, maxima) == ["a-open", "b-community", "c-partner", "d-local"]
    assert analyzers_for(Label.GREEN, maxima) == ["b-community", "c-partner", "d-local"]
    assert analyzers_for(Label.RED, maxima) == ["d-local"]
    assert analyzers_for(Label.AMBER, {}) == []
    with pytest.raises(TypeError):
        analyzers_for("clear", maxima)
    # a declared maximum that is not canonical is an authored mistake: refused, never dropped
    for odd in ("TLP:AMBER", "AMBER", "white", 3):
        with pytest.raises(ValueError, match="f-odd"):
            analyzers_for(Label.GREEN, {**maxima, "f-odd": odd})


@pytest.mark.parametrize(
    ("body", "want"),
    [
        ('{"tlp": "red", "title": "x"}', Label.RED),
        ('{"TLP" : "amber+strict"}', Label.AMBER_STRICT),
        ("{'tlp': 'amber'}", Label.AMBER),
        ('"tlp": "green"\n', Label.GREEN),
        ('{"msg": "{\\"tlp\\": \\"green\\"}"}', Label.GREEN),
        ('{"tlp": "secret"}', Label.RED),
        ('{"tlp": null}', Label.RED),
        ('{"tlp": ["green"]}', Label.RED),
        ('{"tlp": "gre', Label.RED),
        ('"tlp":\n  clear\n', Label.CLEAR),
        ({"tlp": "green"}, Label.GREEN),
        ({"item": [{" TLP ": "amber"}]}, Label.AMBER),
        ({"tlp": "secret"}, Label.RED),
        ({"tlp": None}, Label.RED),
    ],
)
def test_a_field_named_tlp_is_read(body, want):
    found = markers(body)
    assert found and max(found) == want


@pytest.mark.parametrize(
    "body", ['{"tlp_ceiling": "x"}', {"tlp_ceiling": "x"}, '{"default_tlp": "x"}', '"http": "x"']
)
def test_a_field_with_another_name_is_no_marker(body):
    assert markers(body) == []


def _document_label(body):
    return default_tlp_of(SimpleNamespace(title="a note", content=body))


@pytest.mark.parametrize("word", ["clear", "green", "amber", "red"])
def test_a_field_alone_never_lowers_a_text_that_is_red_without_markers(word):
    """The context search takes an unmarked document for red: an example quoted in its body,
    ``{"tlp": "clear"}``, must not make it anything else."""
    body = f'how a feed looks:\n  {{"tlp": "{word}"}}\n'
    assert markers(body, fields=False) == [] == markers({"tlp": word}, fields=False)
    assert _document_label(body) is Label.RED


@pytest.mark.parametrize(
    ("body", "want"),
    [
        ('TLP:GREEN\n{"tlp": "amber"}', Label.AMBER),
        ('TLP:AMBER\n{"tlp": "clear"}', Label.AMBER),
        ('TLP:GREEN\n{"tlp": "red", "tlp": "clear"}', Label.RED),
        ('TLP:GREEN\n{"\\\\u0074lp": "red", "tlp": "clear"}', Label.RED),
        ('TLP:GREEN\n{"tlp": "r\\\\u0065d"}', Label.RED),
    ],
)
def test_beside_a_marker_a_field_only_raises(body, want):
    assert _document_label(body) is want


def test_a_tag_is_read_by_the_marker_grammar_alone():
    """An item without a TLP tag takes its source's declaration: a field must not stand in."""
    assert tag_label('{"tlp": "clear"}') is None
