# SPDX-License-Identifier: Apache-2.0
"""``mdsafe.literal``, what a person approves: every character of the text stands on the page in
its order; markup only styles it."""

from __future__ import annotations

import html
import random
import re
import time

import pytest
from status_helpers import ROOT

from homelabnext.status import mdsafe

PIECES = [
    "*", "**", "***", "_", "__", "`", "``", "```", "~~~", "#", "##", "-", "- ", "* ", "+ ", "1. ",
    "12) ", ">", "> ", "|", "|---|", "---", "...", "[", "]", "(", ")", "![", "](", "<", "&", '"',
    "'", "\\", "/", "=", " ", "  ", "    ", "\t", "\n", "\r\n", "\n\n", "rm", "-rf", "/srv/*/old",
    "*.log", "C:\\x\\*", "&lt;", "<script>", "key: ", "http://a.example/x", "javascript:alert(1)",
    "é", "—", "😀",
]  # fmt: skip
HIDDEN = [chr(c) for c in (0x00, 0x0D, 0x1B, 0x7F, 0x85, 0x200B, 0x202E, 0x2066, 0x2028, 0xFEFF)]


def _read(rendered):
    """What a reader of the HTML gets as text: the break that opens a ``pre`` is dropped."""
    body = re.fullmatch(r'<pre class="md lit">(.*)</pre>', rendered, re.S)[1].removeprefix("\n")
    return html.unescape(re.sub(r"<[^>]*>", "", body))


def _codes(text):
    return "".join(f"[U+{ord(c):04X}]" if mdsafe.unseen(c) else c for c in text)


def _written(text):
    """``text`` as it must be read: the CR of a CRLF is part of the break, once."""
    return _codes(text.replace("\r\n", "\n"))


def _styled(text):
    """The same, and the styled drawing did it (not the plain fallback)."""
    src = text.replace("\r\n", "\n")
    body = mdsafe._lit_body(src)
    assert html.unescape(re.sub(r"<[^>]*>", "", body)) == _codes(src)
    assert _read(mdsafe.literal(text)) == _written(text)


def _inert(rendered):
    tags = set(re.findall(r"<\s*/?\s*([a-zA-Z0-9]+)", rendered))
    assert tags <= {"pre", "span", "b", "strong", "em", "code", "a"}, tags
    for attrs in re.findall(r"<[a-z]+ ([^>]*)>", rendered):
        assert re.fullmatch(
            r'class="(md lit|mk|hid|lh)"|href="https?://[^"]*" rel="noopener noreferrer nofollow"',
            attrs,
        ), attrs


@pytest.mark.parametrize("seed", range(600))
def test_any_mix_of_marks_stands_as_written(seed):
    rnd = random.Random(seed)
    pieces = PIECES + (HIDDEN if seed % 2 else [])
    text = "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, 120)))
    if seed % 5 == 0:
        text = "---\n" + text + "\n---\n" + text
    _styled(text)
    _inert(mdsafe.literal(text))


@pytest.mark.parametrize(
    "text",
    [
        "delete /srv/*/old and /srv/*/new now",
        "rm *.log tmp* now",
        ">file",
        "a | b\n---",
        "---\ntitle: echo 'a'\n---\n",
        "echo `date` and  two   blanks",
        "***x***",
        "\n\nopens with breaks\n\n",
        "* * * * * job",
        "7. seven\n3. three",
        "[t](http://a.example/p) ![i](http://a.example/i) [u](javascript:alert(1))",
        "```bash -x\nrm\n``` && more\n```",
        "| a |\n|---|\n| 1 | dropped |",
        "- a\n    - b\n        1. c\n> > d",
    ],
)
def test_paths_globs_and_marks_stand_as_written(text):
    _styled(text)
    _inert(mdsafe.literal(text))


DOCS = sorted([*(ROOT / "docs").rglob("*.md"), *(ROOT / "modules").glob("*/README.md")])


def test_every_document_of_the_repository_stands_as_written():
    assert len(DOCS) > 50
    for path in DOCS:
        text = path.read_text(encoding="utf-8")
        for start in range(0, len(text), 150_000):  # under the size cut, so it is styled
            _styled(text[start : start + 150_000])


def test_marks_only_style():
    got = mdsafe.literal("# Plan\n\n- **keep** `x`\n> q\n")
    assert '<b class="lh"><span class="mk">#</span> Plan</b>' in got
    assert '<span class="mk">**</span><strong>keep</strong><span class="mk">**</span>' in got
    assert '<span class="mk">`</span><code>x</code><span class="mk">`</span>' in got
    assert '<span class="mk">-</span> ' in got and '<span class="mk">&gt;</span> q' in got
    link = mdsafe.literal("[t](https://a.example/p)")
    assert '<a href="https://a.example/p" rel="noopener noreferrer nofollow">' in link
    hidden = mdsafe.literal("**b** [t](https://a.example/\u202ep)")
    assert "<a " not in hidden and "<strong>b</strong>" in hidden
    assert "<code>rm -rf</code>" in mdsafe.literal("```\nrm -rf\n```")


def test_a_drawing_that_loses_anything_is_replaced_by_the_whole_text(monkeypatch):
    real = mdsafe._lit_body
    monkeypatch.setattr(mdsafe, "_lit_body", lambda text: real(text).replace("lost", "los"))
    text = "a **lost** character\u202e <i>\r\r\n"
    mdsafe.literal.cache_clear()
    got = mdsafe.literal(text)
    mdsafe.literal.cache_clear()
    assert "<strong>" not in got and _read(got) == _written(text)
    assert '<span class="hid">[U+202E]</span>' in got and "<i>" not in got


def test_past_the_size_cut_the_text_is_whole_and_unstyled():
    text = "**a** \n" * (mdsafe.MAX_CHARS // 7 + 10) + "the end"
    got = mdsafe.literal(text)
    assert "<strong>" not in got and _read(got) == text


def test_the_raw_text_is_whole_and_draws_hidden_characters():
    got = mdsafe.literal_with_raw("\nfirst\u202e")
    assert '<summary>show raw</summary><pre>\n\nfirst<span class="hid">[U+202E]</span></pre>' in got


@pytest.mark.parametrize(
    "text",
    [
        "delete /srv/*/old and /srv/*/new now",
        r"C:\*.log \* x",
        "rm *.log,*.txt",
        "2*3*4",
        "**/*.py and **/*.js",
        "ls a**b**c",
        "x=*.log* y",
        "keep *.a, *.b",
        "`a`*not* and *not*`a`",
        "__init__.py and snake_case_name _x_",
    ],
)
def test_a_star_inside_a_command_or_path_is_not_styled(text):
    got = mdsafe.literal(text)
    assert "<em>" not in got and "<strong>" not in got and _read(got) == text


@pytest.mark.parametrize(
    "text, styled",
    [
        ("keep **not** this", ["<strong>not</strong>"]),
        ("(*see below*)", ["<em>see below</em>"]),
        ("*first* word", ["<em>first</em>"]),
        ("**end**.", ["<strong>end</strong>"]),
        ('say "*this*", then', ["<em>this</em>"]),
        ("*a* *b*", ["<em>a</em>", "<em>b</em>"]),
        ("**a *b* c**", ["<strong>a ", "<em>b</em>"]),
    ],
)
def test_ordinary_emphasis_is_styled(text, styled):
    got = mdsafe.literal(text)
    assert all(word in got for word in styled) and _read(got) == text


@pytest.mark.parametrize("text", ["a``b`", "x `` y", "``` z"])
def test_a_backtick_run_closes_only_at_one_as_long(text):
    assert "<code>" not in mdsafe.literal(text)
    assert "<code>a`b</code>" in mdsafe.literal("``a`b``")


def test_backticks_around_words_on_one_line_are_a_code_span_not_a_fence():
    got = mdsafe.literal("```rm x```\n**a**")
    assert "<code>rm x</code>" in got and "<strong>a</strong>" in got


def test_the_words_after_a_fences_marks_are_not_quiet():
    got = mdsafe.literal("```bash && rm -rf /x\necho\n```")
    assert '<span class="mk">```</span>bash &amp;&amp; rm -rf /x\n' in got


@pytest.mark.parametrize("code", [0xFE00, 0xFE0F, 0xE0100, 0xE01EF, 0x180B, 0x180D, 0x180F, 0x2065,
                                  0x2800, 0xFFF0, 0xFFF8, 0xE0000, 0xE0FFF, 0x00A0, 0x2003, 0x3000,
                                  0xE000, 0xF8FF, 0x10FFFD])  # fmt: skip
def test_blanks_selectors_and_private_use_are_marked(code):
    assert f'a<span class="hid">[U+{code:04X}]</span>' in mdsafe.literal(f"a{chr(code)}")


def test_the_selector_of_an_emoji_stays():
    assert "\u26a0\ufe0f" in mdsafe.literal("\u26a0\ufe0f careful")
    assert "[U+FE0F]" in mdsafe.literal("x\ufe0f")


def test_a_tab_is_marked_in_a_text_of_one_line_only():
    assert mdsafe.one_line("a\tb") == 'a<span class="hid">[U+0009]</span>b'
    assert mdsafe.one_line("a\tb\nc") == "a\tb\nc"


@pytest.mark.parametrize("length, styled", [(1000, True), (1001, False)])
def test_a_line_past_the_limit_is_not_styled(length, styled):
    line = "**a** " + "b" * (length - 6)
    assert ("<strong>" in mdsafe.literal(line)) == styled


@pytest.mark.parametrize(
    "line",
    [
        "|-" + " " * 199_000 + "x",
        " " * 199_000 + "|x",
        "- " * 99_000 + "x",
        "*" + " *a" * 66_000,
        "[x](" * 49_000,
        "` `` " * 39_000,
        "# " + " " * 199_000,
        "---\n" + "a" * 199_000,
        ("|-" + " " * 996 + "x\n") * 190,
        (" **a" * 249 + "\n") * 190,
    ],
    ids=range(10),
)
def test_no_pattern_takes_long_over_a_line_that_never_matches(line):
    began = time.monotonic()
    mdsafe.literal(line)
    mdsafe.split_frontmatter(line)
    assert time.monotonic() - began < 10  # generous


@pytest.mark.parametrize(
    "text, marks",
    [
        ("\u0301x", ["0301"]),
        ("a \u0301\u0302", ["0301", "0302"]),
        ("1\u20e3", ["20E3"]),
        ("e\u0301\u0302", []),
        ("\u0915\u094d\u0937\u093f", []),
        ("\u05d0\u05b7", []),
    ],
)
def test_a_combining_mark_with_no_letter_before_it_is_marked(text, marks):
    assert re.findall(r"\[U\+(\w+)\]", mdsafe.marked(text)) == marks


def test_a_long_run_of_marks_is_walked_once():
    began = time.monotonic()
    assert mdsafe.marked("a" + "\u0301" * 200_000).startswith("a\u0301")
    assert time.monotonic() - began < 10
