# SPDX-License-Identifier: Apache-2.0
"""The engine's XML reader decodes no entity, so a pattern is written as the engine is to
read it. One golden file per shape, in a condition and in an exception."""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET

import pytest
from test_detections import golden

from homelabnext.detections.adapters import Target, UnsupportedConstruct, get_backend
from homelabnext.detections.runner import compiled_backends
from homelabnext.detections.sigma import load_rules

#: the backend that evaluates its own artefact, named by the registry, and its module
(STUB,) = compiled_backends()
BACKEND = sys.modules[type(get_backend(STUB)).__module__]

BINDING_FIELD = "win.eventdata.commandLine"

#: shape -> (modifier, the rule's value, an event's stored value that must match)
SHAPES = {
    "plain-backslash-quote": ("contains", 'a\\b "c"', r"a\\b \"c\""),
    "plain-lt-gt-amp": ("contains", "a <b> & c", "a <b> & c"),
    "plain-cdata-end": ("contains", "]]> x", "]]> x"),
    "re-cdata-end": ("re", r"a\]]> b\]\]\> c", "a]]> b]]> c"),
    "re-backslash": ("re", r"^C:\\Users\\[^\\]+\\x\.exe$", r"C:\\Users\\me\\x.exe"),
    "re-quote": ("re", r'^"?run"? now$', r"\"run\" now"),
    "re-backslash-class": ("re", r"a[\\/]b", r"a\\b"),
    "re-atomic": ("re", r"(?>ab|a)c", "abc"),
    "re-lt-gt-amp": ("re", r"2>&1 <\&x", "2>&1 <&x"),
    "re-quantified": ("re", r"a >{2} b&+ c<?d", "a >> b&& c<d"),
    "re-hex-written": ("re", r"a\x3eb\x26c", "a>b&c"),
}


def compiled(tmp_path, detection: str):
    (tmp_path / "sigma" / "execution").mkdir(parents=True)
    (tmp_path / "sigma" / "execution" / "planted.yml").write_text(
        "title: planted\nlogsource: {product: windows, category: process_creation}\n"
        f"level: low\ntags: [attack.execution, attack.t1059]\ndetection:\n{detection}",
        encoding="utf-8",
    )
    (rule,) = load_rules(tmp_path)
    tgt = Target(STUB, {"CommandLine": BINDING_FIELD}, {rule.det_id: 900001})
    return get_backend(STUB).compile(rule, tgt)


def selection(name: str, modifier: str, value: str) -> str:
    return f"  {name}:\n    CommandLine|{modifier}: {json.dumps(value)}\n"


@pytest.mark.parametrize("where", ["condition", "exception"])
@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_shape(tmp_path, shape, where):
    modifier, value, stored = SHAPES[shape]
    if where == "condition":
        detection = selection("sel", modifier, value) + "  condition: sel\n"
    else:
        detection = (
            selection("sel", "contains", "")
            + selection("flt", modifier, value)
            + "  condition: sel and not flt\n"
        )
    art = compiled(tmp_path, detection)
    golden(f"compiled-escapes/{shape}-{where}.xml", art.content)
    patterns = [f.text or "" for f in ET.fromstring(art.content).findall("field")]
    for pattern in patterns:
        # read by the engine as written: no entity, and no '<' or '&' for its reader to stop on
        assert not re.search(r"&[a-z]+;|<|&", pattern), pattern
    for line in art.content.splitlines():
        if "<field" in line:
            assert not re.search(r"&(?:lt|gt|amp|quot);", line), line
    # JSON and text sources hold the character, a Windows event channel holds the XML escape
    entity = stored.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for held in (stored, entity):
        event = {"win": {"eventdata": {"commandLine": held}}}
        assert get_backend(STUB).evaluate(art, event) is (where == "condition"), held


@pytest.mark.parametrize("value", ["(?<=a)b", "(?<!a)b", "(?P<n>a)"])
def test_what_needs_a_written_lt_is_refused_by_name(tmp_path, value):
    detection = selection("sel", "re", value) + "  condition: sel\n"
    with pytest.raises(UnsupportedConstruct, match=r"det:planted.*'<'"):
        compiled(tmp_path, detection)


@pytest.mark.parametrize("value", [r"[<>&]", r"[^>]*x", r"[a\&]", r"[\x3c]", r"[\074]"])
def test_a_class_that_holds_one_is_refused_by_name(tmp_path, value):
    detection = selection("sel", "re", value) + "  condition: sel\n"
    with pytest.raises(UnsupportedConstruct, match=r"det:planted.*character class"):
        compiled(tmp_path, detection)


@pytest.mark.skipif(BACKEND._pcre2() is None, reason="no libpcre2 on this host")
@pytest.mark.parametrize("where", ["sel", "not sel"])
def test_what_pcre2_refuses_is_refused_by_name(tmp_path, where):
    # Python's re takes \u0041, PCRE2 does not
    detection = selection("sel", "re", r"\u0041") + f"  condition: {where}\n"
    with pytest.raises(UnsupportedConstruct, match=r"det:planted.*PCRE2 refuses"):
        compiled(tmp_path, detection)


@pytest.mark.skipif(BACKEND._pcre2() is None, reason="no libpcre2 on this host")
def test_the_entity_form_of_an_atomic_group_is_what_pcre2_refuses():
    assert BACKEND._pcre2_error(r"(?&gt;\\{1,2})a")
    assert BACKEND._pcre2_error(r"(?>\\{1,2})a") is None


def test_an_ampersand_is_not_read_out_of_an_entity(tmp_path):
    for n, (value, held, hit) in enumerate(
        [
            (r"a&(?!b)", "a&amp;b", False),
            (r"a&[a-z]", "a&amp; z", False),
            (r"a&[a-z]", "a&amp;z", True),
            (r"a&", "a&lt;b", False),
            (r"a&lt", "a<", False),
        ]
    ):
        (tmp_path / str(n)).mkdir()
        art = compiled(tmp_path / str(n), selection("sel", "re", value) + "  condition: sel\n")
        event = {"win": {"eventdata": {"commandLine": held}}}
        assert get_backend(STUB).evaluate(art, event) is hit, (value, held)


@pytest.mark.parametrize("value", [r"a\074b", r"a\076b", r"a\046b"])
def test_another_number_for_one_is_refused_by_name(tmp_path, value):
    detection = selection("sel", "re", value) + "  condition: sel\n"
    with pytest.raises(UnsupportedConstruct, match=r"det:planted.*as themselves"):
        compiled(tmp_path, detection)


def test_a_raw_line_value_is_written_the_same_way():
    matcher = type("M", (), {"match_all": False, "values": ["a<b&c"], "op": "contains"})()
    out = BACKEND._raw_elem(matcher, '"q":"{}"', False)
    assert (
        out
        == r'<regex type="pcre2">"q":"(?i:[^"]*a(?:\x3c|\x26lt;)b(?>\x26(?:amp;|(?!lt;|gt;)))c[^"]*)"</regex>'
    )
