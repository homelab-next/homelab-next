# SPDX-License-Identifier: Apache-2.0
"""How the hub draws text an agent wrote, for a person to decide on it (Approvals).

The text may be attacker-influenced (prompt injection), so two rules are structural.  Every
character of the input reaches the output through :func:`html.escape`, and the only markup in the
output is what this module emits itself: no raw-HTML passthrough, no image, and a link is only an
``http``/``https`` URL.  And every character stands on the page in its order (:func:`literal`):
Markdown only styles it, the marks stay, and a hidden or direction character is drawn as its code.
:func:`literal` checks both of its own output's text and, where that differs, draws no styling.

No styling pattern meets a line longer than :data:`_STYLED_LINE`: several take time that grows
with the square of a line, and a slow page would take *Deny* away too.
"""

from __future__ import annotations

import functools
import html
import json
import re
import unicodedata
from collections.abc import Callable
from urllib.parse import urlsplit

MAX_CHARS = 200_000  # beyond this the rest is shown as one escaped block, not parsed

# a backtick fence's own line holds no other backtick: "```rm x```" is a code span
_FENCE = re.compile(r"^ {0,3}(?:(```)(?=[^`]*$)|(~~~))")
_HR = re.compile(r"^ {0,3}(?:-(?:\s*-){2,}|_(?:\s*_){2,}|\*{3,})\s*$")
# each blank has one place to go, so a line that does not match fails at once
_TABLE_SEP = re.compile(r"^\s*(?:\|\s*)?:?-+:?\s*(?:\|\s*:?-+:?\s*)*(?:\|\s*)?$")
_SPAN = re.compile(
    r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)|(!?)\[([^\[\]\n]{1,300})\]\(([^()\s]{1,2000})\)", re.S
)
# matched on escaped text.  An opening mark stands at the start or after white space, brackets and
# quotes between; a closing one before white space or the end, closing punctuation between
_OPEN = r"(?<!\S)((?:[(\[{\u201c\u2018]|&quot;|&#x27;)*)"
_CLOSE = r"(?=(?:[)\]}.,;:!?\u201d\u2019]|&quot;|&#x27;)*(?!\S))"
_STRONG = re.compile(_OPEN + r"\*\*(?=\S)(.+?)(?<=\S)\*\*" + _CLOSE)
_EM = re.compile(_OPEN + r"\*(?=[^\s*])(.+?)(?<=[^\s*])\*" + _CLOSE)
_FM_KEY = re.compile(r"^([A-Za-z0-9_.-]{1,64}):\s?(.*)$")
_REL = "noopener noreferrer nofollow"


def _e(text: str) -> str:
    return html.escape(text, quote=True)


def safe_url(url: str) -> str | None:
    """``url`` when it is a plain absolute http(s) URL, else ``None`` (so ``javascript:``,
    ``data:``, relative and scheme-less targets, and anything with a control character or
    whitespace, are never links)."""
    if not url or any(ord(c) < 0x21 or ord(c) == 0x7F for c in url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host or parts.username:
        return None
    return url


def split_frontmatter(text: str) -> tuple[dict[str, str] | None, str]:
    """``(fields, body)``: a leading ``---`` ... ``---`` block as flat ``key: value`` pairs (a
    list under a key is joined with ``, ``), or ``(None, text)`` when there is none."""
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or lines[0].strip() != "---":
        return None, text
    for end in range(1, min(len(lines), 200)):
        if lines[end].strip() in ("---", "..."):
            break
    else:
        return None, text
    fields: dict[str, str] = {}
    key = None
    for ln in lines[1:end]:
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        item = re.match(r"^\s+-\s+(.*)$", ln) or (re.match(r"^-\s+(.*)$", ln) if key else None)
        if item and key:
            fields[key] = (fields[key] + ", " if fields[key] else "") + item.group(1).strip()
            continue
        m = _FM_KEY.match(ln)
        if not m:
            return None, text  # not a simple mapping: show it as the body, whole
        key = m.group(1)
        fields[key] = m.group(2).strip().strip("\"'")
    return fields, "\n".join(lines[end + 1 :])


# ---------------------------------------------------------------- the literal drawing
#: a line longer than this is drawn without styling: the patterns above take time that grows
#: with the square of a line full of openers that never close
_STYLED_LINE = 1000
#: characters that draw as nothing, or move the text around them, though no category says so:
#: fillers, the blank braille cell, variation selectors and the code points set aside for them
_BLANK = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u2065\u2800\u3164\uffa0\u180f")
_BLANK_RANGES = ((0x180B, 0x180D), (0xFE00, 0xFE0F), (0xFFF0, 0xFFF8), (0xE0000, 0xE0FFF))
#: all but printable ASCII, tab and line break: only these can be unseen
_ODD = re.compile(r"[^\t\n -~]")
_LIT_HEADING = re.compile(r"^( {0,3}#{1,6})(\s.*)$")
_LIT_MARK = re.compile(r"^(\s{0,12}(?:[-*+]|\d{1,9}[.)])(?=\s)|\s{0,12}>+)(.*)$")
_FENCE_LINE = re.compile(r"^(\s*(?:`{3,}|~{3,}))(.*)$")
_TAB = '<span class="hid">[U+0009]</span>'


def unseen(ch: str) -> bool:
    """A hidden, control or direction character, or a blank that is not the plain space: tab and
    line break are not (a tab in a text of one line is marked, :func:`one_line`)."""
    if ch in "\t\n ":
        return False
    return (
        unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp", "Zs")
        or ch in _BLANK
        or any(low <= ord(ch) <= high for low, high in _BLANK_RANGES)
    )


def _coded(text: str, code: Callable[[int], str]) -> str:
    """``text`` with each unseen character, and each combining mark with no letter before it,
    replaced by ``code`` of its number.  The selector that makes an emoji of the symbol before
    it stays."""
    if text.isascii() and text.isprintable():
        return text  # nothing in it can be unseen: the usual line, not searched
    run = [-1, False]  # where the last combining mark ended, and whether a letter carries it

    def one(m: re.Match[str]) -> str:
        ch, at = m[0], m.start()
        before = m.string[at - 1] if at else ""
        if ch == "\ufe0f" and before >= "\u2600" and unicodedata.category(before) == "So":
            return ch
        if unseen(ch):
            return code(ord(ch))
        if unicodedata.category(ch)[0] != "M":
            return ch
        # a run of marks is walked once: each takes the answer of the one before it
        if run[0] != at:
            run[1] = bool(before) and unicodedata.category(before)[0] == "L"
        run[0] = at + 1
        return ch if run[1] else code(ord(ch))

    return _ODD.sub(one, text)


def _lf(text: str) -> str:
    return str(text).replace("\r\n", "\n")  # the CR of a CRLF is part of the break


def as_words(text: str) -> str:
    """``text`` with each unseen character written as its code, ``<U+202E>``: for a refusal."""
    return _coded(_lf(text), lambda n: f"<U+{n:04X}>")


def as_marks(text: str) -> str:
    """What the drawn page reads as: each unseen character as the words of its mark."""
    return _coded(text, lambda n: f"[U+{n:04X}]")


def _draw(text: str) -> str:
    return _coded(_e(text), lambda n: f'<span class="hid">[U+{n:04X}]</span>')


def marked(text: str) -> str:
    """``text`` escaped, with each unseen character drawn as a mark with its code."""
    return _draw(_lf(text))


def one_line(text: str) -> str:
    """:func:`marked` for a value or a name: in a text of one line a tab is marked too."""
    drawn = marked(text)
    return drawn if "\n" in text else drawn.replace("\t", _TAB)


def _name(name: str) -> str:
    """A name as it is, or as a quoted JSON text where it could pose as the page's own words or
    hide where it ends: a line break, a colon, quotes, blanks at an edge or in a row."""
    odd = not name or name != name.strip() or re.search(r"[\n\r:\t\"'`]|\s\s", name)
    return json.dumps(name, ensure_ascii=False) if odd else name


quoted_name = _name  # the same quoting where a name stands in words that are not HTML


def name_html(name: str) -> str:
    """How every parameter's name is written, wherever the card names one."""
    return f'parameter <code class="nm">{one_line(_name(name))}</code>'


def name_words(name: str, most: int = 64) -> str:
    """:func:`name_html` for a refusal: one line of plain text, and it says when it is cut."""
    said = as_words(_name(name))
    cut = f"... (name cut, {len(said)} characters)" if len(said) > most else ""
    return f"parameter {said[:most]}{cut}"


@functools.lru_cache(maxsize=256)  # the same few marks, thousands of times
def _mk(mark: str) -> str:
    return f'<span class="mk">{_draw(mark)}</span>' if mark else ""


def _lit_emphasis(text: str, after: bool, before: bool) -> str:
    """``text`` with ``**bold**`` and ``*emphasis*`` styled, the stars left standing."""
    if "*" not in text:
        return _draw(text)
    lead, tail = "x" if after else "", "x" if before else ""
    out = lead + _draw(text) + tail
    for pattern, mark, tag in ((_STRONG, "**", "strong"), (_EM, "*", "em")):
        quiet = f'<span class="mk">{mark}</span>'
        out = pattern.sub(rf"\1{quiet}<{tag}>\2</{tag}>{quiet}", out)
    return out[len(lead) : len(out) - len(tail)]


def _lit_inline(text: str) -> str:
    if "`" not in text and "[" not in text:
        return _lit_emphasis(text, False, False)
    out: list[str] = []
    pos = 0
    for m in _SPAN.finditer(text):
        out.append(_lit_emphasis(text[pos : m.start()], pos > 0, True))
        pos = m.end()
        if m.group(1):  # a code span
            ticks = m.group(1)
            out.append(f"{_mk(ticks)}<code>{_draw(m.group(2))}</code>{_mk(ticks)}")
            continue
        url = safe_url(m.group(5))
        if m.group(3) or url is None or any(map(unseen, url)):
            out.append(_draw(m.group(0)))
            continue
        out.append(
            f"{_mk('[')}{_draw(m.group(4))}{_mk('](')}"
            f'<a href="{_e(url)}" rel="{_REL}">{_e(url)}</a>{_mk(")")}'
        )
    out.append(_lit_emphasis(text[pos:], pos > 0, False))
    return "".join(out)


def _lit_line(line: str) -> str:
    if len(line) > _STYLED_LINE:
        return _draw(line)
    if _HR.match(line) or ("-" in line and "|" in line and _TABLE_SEP.match(line)):
        return _mk(line)
    if m := _LIT_HEADING.match(line):
        return f'<b class="lh">{_mk(m.group(1))}{_lit_inline(m.group(2))}</b>'
    if m := _LIT_MARK.match(line):
        return _mk(m.group(1)) + _lit_inline(m.group(2))
    if line.lstrip().startswith("|"):
        return _mk("|").join(map(_lit_inline, line.split("|")))
    return _lit_inline(line)


def _lit_body(text: str) -> str:
    """One piece of HTML per line of ``text`` (whose breaks are LF), joined by line breaks."""
    lines = text.split("\n")
    out: list[str] = []
    end = 0  # the lines of front matter, the closing rule included
    if lines[0].strip() == "---":
        end = next(
            (i + 1 for i in range(1, min(len(lines), 200)) if lines[i].strip() in ("---", "...")),
            0,
        )
    for line in lines[:end]:
        if len(line) <= _STYLED_LINE and (m := _FM_KEY.match(line)):
            key = line[: len(m.group(1)) + 1]
            out.append(f"<b>{_draw(key)}</b>{_draw(line[len(key) :])}")
        else:
            out.append(_mk(line) if line.strip() in ("---", "...") else _draw(line))
    fence = ""
    for line in lines[end:]:
        bare = line.strip()
        if fence:
            if bare.startswith(fence) and not bare.strip(fence[0]):
                fence = ""
                out.append(_mk(line))
            else:
                out.append(f"<code>{_draw(line)}</code>")
        elif len(line) <= _STYLED_LINE and (m := _FENCE.match(line)):
            fence = m.group(1) or m.group(2)
            marks, words = _FENCE_LINE.match(line).groups()  # only the marks are quiet
            out.append(_mk(marks) + _draw(words))
        else:
            out.append(_lit_line(line))
    return "\n".join(out)


def _pre(attrs: str, text: str, body: str) -> str:
    """A ``<pre>``: the reader of HTML drops a line break that opens one, so one more goes first."""
    return f"<pre{attrs}>" + ("\n" if text.startswith("\n") else "") + body + "</pre>"


@functools.lru_cache(maxsize=64)
def literal(text: str) -> str:
    """``text`` as it was written, styled: a ``<pre>``, so lines and blanks stand with or without
    a stylesheet.  The text of the HTML is compared with ``text`` (unseen characters as their
    codes); where they differ, or past :data:`MAX_CHARS`, it is drawn without any styling, whole.
    So nothing is ever cut or lost."""
    src = _lf(text)
    if len(src) <= MAX_CHARS:
        body = _lit_body(src)
        if html.unescape(re.sub(r"<[^>]*>", "", body)) == as_marks(src):
            return _pre(' class="md lit"', src, body)
    return _pre(' class="md lit"', src, _draw(src))


def literal_with_raw(text: str) -> str:
    """:func:`literal`, then a ``<details>`` with the text unstyled (no script needed)."""
    return (
        f'{literal(text)}<details class="raw"><summary>show raw</summary>'
        f"{_pre('', _lf(text), marked(text))}</details>"
    )
