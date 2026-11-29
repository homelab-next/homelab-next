# SPDX-License-Identifier: Apache-2.0
"""A small, escaping Markdown renderer for text an agent wrote (a proposal shown on Approvals).

The text may be attacker-influenced (prompt injection), so the rule is structural: every character
of the input reaches the output through :func:`html.escape`, and the only markup in the output is
what this module emits itself.  There is no raw-HTML passthrough, no image, and a link is only an
``http``/``https`` URL, rendered with ``rel="noopener noreferrer nofollow"`` and its URL shown.

Supported: a ``---`` frontmatter block (a key/value table), headings, paragraphs, ``*em*``,
``**strong**``, code spans, fenced code blocks, bullet and numbered lists, blockquotes, pipe
tables, horizontal rules.  Anything else is paragraph text.
"""

from __future__ import annotations

import html
import re
from urllib.parse import urlsplit

MAX_CHARS = 200_000  # beyond this the rest is shown as one escaped block, not parsed

_FENCE = re.compile(r"^ {0,3}(```|~~~)")
_HEADING = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
_BULLET = re.compile(r"^\s{0,12}[-*+]\s+(.*)$")
_NUMBERED = re.compile(r"^\s{0,12}\d{1,9}[.)]\s+(.*)$")
_HR = re.compile(r"^ {0,3}([-*_])(\s*\1){2,}\s*$")
_TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$")
_SPAN = re.compile(r"(`+)(.+?)\1|(!?)\[([^\[\]\n]{1,300})\]\(([^()\s]{1,2000})\)", re.S)
_STRONG = re.compile(r"\*\*(?=\S)(.+?)(?<=\S)\*\*")
_EM = re.compile(r"(?<![*\w])\*(?=[^\s*])(.+?)(?<=[^\s*])\*(?![*\w])")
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


def _emphasis(text: str) -> str:
    out = _e(text)
    out = _STRONG.sub(r"<strong>\1</strong>", out)
    return _EM.sub(r"<em>\1</em>", out)


def inline(text: str) -> str:
    """One run of text as inline HTML (code spans, safe links, strong, emphasis)."""
    out: list[str] = []
    pos = 0
    for m in _SPAN.finditer(text):
        out.append(_emphasis(text[pos : m.start()]))
        pos = m.end()
        if m.group(1):  # code span
            out.append(f"<code>{_e(m.group(2).strip())}</code>")
            continue
        url = safe_url(m.group(5))
        if m.group(3) or url is None:  # an image, or an unsafe/relative target: shown as text
            out.append(_e(m.group(0)))
            continue
        out.append(
            f'<a href="{_e(url)}" rel="{_REL}">{_e(m.group(4))}</a> (<code>{_e(url)}</code>)'
        )
    out.append(_emphasis(text[pos:]))
    return "".join(out)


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


def frontmatter_html(fields: dict[str, str]) -> str:
    rows = "".join(f"<tr><th>{_e(k)}</th><td>{inline(v)}</td></tr>" for k, v in fields.items())
    return f'<table class="fm"><tbody>{rows}</tbody></table>'


def _cells(row: str) -> list[str]:
    row = row.strip()
    row = row[1:] if row.startswith("|") else row
    row = row[:-1] if row.endswith("|") and not row.endswith("\\|") else row
    return [c.strip() for c in re.split(r"(?<!\\)\|", row)]


def body_html(text: str, _depth: int = 0) -> str:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    para: list[str] = []
    i = 0

    def flush() -> None:
        if para:
            out.append("<p>" + "<br>".join(inline(x) for x in para) + "</p>")
            para.clear()

    while i < len(lines):
        ln = lines[i]
        fence = _FENCE.match(ln)
        if fence:
            flush()
            marker, buf = fence.group(1), []
            i += 1
            while i < len(lines) and not lines[i].lstrip().startswith(marker):
                buf.append(lines[i])
                i += 1
            i += 1
            out.append(f"<pre><code>{_e(chr(10).join(buf))}</code></pre>")
            continue
        if not ln.strip():
            flush()
            i += 1
            continue
        m = _HEADING.match(ln)
        if m:
            flush()
            n = min(len(m.group(1)) + 1, 6)  # the page's own title is the h2: stay below it
            out.append(f"<h{n}>{inline(m.group(2))}</h{n}>")
            i += 1
            continue
        if _HR.match(ln):
            flush()
            out.append("<hr>")
            i += 1
            continue
        if ln.lstrip().startswith(">") and _depth < 4:
            flush()
            buf = []
            while i < len(lines) and lines[i].lstrip().startswith(">"):
                buf.append(lines[i].lstrip()[1:].lstrip())
                i += 1
            out.append("<blockquote>" + body_html("\n".join(buf), _depth + 1) + "</blockquote>")
            continue
        bullet, number = _BULLET.match(ln), _NUMBERED.match(ln)
        if bullet or number:
            flush()
            rx, tag = (_BULLET, "ul") if bullet else (_NUMBERED, "ol")
            items = []
            while i < len(lines) and (mm := rx.match(lines[i])):
                items.append(f"<li>{inline(mm.group(1))}</li>")
                i += 1
            out.append(f"<{tag}>{''.join(items)}</{tag}>")
            continue
        if (
            "|" in ln
            and i + 1 < len(lines)
            and _TABLE_SEP.match(lines[i + 1])
            and "-" in lines[i + 1]
        ):
            flush()
            head = _cells(ln)
            i += 2
            rows = []
            while i < len(lines) and lines[i].strip() and "|" in lines[i]:
                rows.append(_cells(lines[i]))
                i += 1
            th = "".join(f"<th>{inline(c)}</th>" for c in head)
            tb = "".join(
                "<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r[: len(head)]) + "</tr>"
                for r in rows
            )
            out.append(f"<table><thead><tr>{th}</tr></thead><tbody>{tb}</tbody></table>")
            continue
        para.append(ln.strip())
        i += 1
    flush()
    return "".join(out)


def render(text: str) -> str:
    """``text`` as safe HTML inside a ``<div class="md">``: the frontmatter table, then the body."""
    text = str(text)
    tail = ""
    if len(text) > MAX_CHARS:
        text, tail = text[:MAX_CHARS], '<p class="muted">(truncated; see the raw text)</p>'
    fields, body = split_frontmatter(text)
    head = frontmatter_html(fields) if fields else ""
    return f'<div class="md">{head}{body_html(body)}{tail}</div>'


def with_raw(text: str) -> str:
    """The rendering, then a ``<details>`` holding the exact raw text (no script needed)."""
    return (
        f'{render(text)}<details class="raw"><summary>show raw</summary>'
        f"<pre>{_e(str(text))}</pre></details>"
    )
