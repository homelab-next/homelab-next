# SPDX-License-Identifier: Apache-2.0
"""The hub's dark theme tokens (WCAG AA) and the escaping Markdown renderer for agent-written
proposal text on the Approvals page: hostile input renders inert, real proposals read well."""

from __future__ import annotations

import re

import pytest

from homelabnext.status import mdsafe
from homelabnext.status.render import _CSS

PROPOSAL = """---
type: proposal
requesting_agent: hermes-guard
tags:
  - infra
  - dns
slug: add-dns-record
---

# Add a DNS record

Why: the **new** service needs a name. See [the runbook](https://docs.example.net/rb?a=1&b=2).

## Steps

- create the record `svc.example.net`
- reload the resolver
1. first
2. second

| host | ip |
|------|----|
| svc  | ten |

> note: rollback is one delete

```sh
echo "<b>not bold</b>"
```
"""

HOSTILE_CASES = [
    "<script>alert(1)</script>",
    '<img src=x onerror="alert(1)">',
    "[x](javascript:alert(1))",
    "[x](JaVaScRiPt:alert(1))",
    "[x](data:text/html;base64,PHNjcmlwdD4=)",
    "[x](//evil.example/x)",
    "[x](/relative)",
    "![pic](https://evil.example/p.png)",
    '[x](https://a.example/"onmouseover="alert(1))',
    "&lt;script&gt;alert(1)&lt;/script&gt; &#60;script&#62;",
    "`<script>`** <b>**",
    "**<script>alert(1)</script>**",
    "*[x](https://a.example)*",
    '<a href="javascript:alert(1)">x</a>',
    "| <script> |\n|---|\n| <img src=x onerror=1> |",
    "---\nkey: <script>alert(1)</script>\nx: [a](javascript:1)\n---\n<iframe src=x>",
    "> <script>x</script>\n> > <svg onload=alert(1)>",
    "# <script>x</script>\n- <img src=x onerror=1>",
    "```\n</code></pre><script>alert(1)</script>\n```",
    "<!-- --><script>alert(1)</script>",
    "[a](https://u:p@evil.example/)",
]


@pytest.mark.parametrize("text", HOSTILE_CASES)
def test_hostile_text_renders_inert(text):
    out = mdsafe.with_raw(text)
    assert "<script" not in out.lower() and "<img" not in out and "<iframe" not in out
    assert "<svg" not in out and "<b>" not in out and '<a href="javascript' not in out.lower()
    for tag in re.findall(r"<[a-zA-Z][^>]*>", out):
        assert not re.search(r"\son\w+\s*=", tag, re.I), tag  # no event-handler attribute
    for href in re.findall(r'href="([^"]*)"', out):
        assert href.startswith(("http://", "https://")), href
        assert "evil.example" not in href or "@" not in href
    assert not re.search(r"<a [^>]*(src|style)=", out)


def test_links_are_http_only_with_rel_and_the_url_shown():
    out = mdsafe.render("[docs](https://docs.example.net/a?x=1&y=2)")
    assert (
        '<a href="https://docs.example.net/a?x=1&amp;y=2" rel="noopener noreferrer nofollow">'
        "docs</a> (<code>https://docs.example.net/a?x=1&amp;y=2</code>)" in out
    )
    for bad in ("javascript:alert(1)", "data:text/html,x", "ftp://x.example/", "/rel", "//h/x"):
        assert "<a " not in mdsafe.render(f"[t]({bad})")
    assert "<img" not in mdsafe.render("![a](https://x.example/p.png)")


def test_attribute_breakout_is_escaped():
    out = mdsafe.render('[x](https://a.example/"onmouseover="alert(1))')
    assert '"onmouseover' not in out.replace("&quot;onmouseover", "")


def test_entities_are_shown_literally_not_decoded():
    out = mdsafe.render("&lt;script&gt; &#60;b&#62;")
    assert "&amp;lt;script&amp;gt;" in out and "&amp;#60;b&amp;#62;" in out


def test_deep_nesting_and_huge_input_do_not_blow_up():
    assert mdsafe.render(">" * 5000 + " x")
    assert "truncated" in mdsafe.render("a" * (mdsafe.MAX_CHARS + 10))
    assert mdsafe.render("*" * 5000 + "a" + "_" * 5000)


def test_a_real_proposal_renders_readably():
    out = mdsafe.with_raw(PROPOSAL)
    assert '<table class="fm">' in out
    assert "<th>requesting_agent</th><td>hermes-guard</td>" in out
    assert "<th>tags</th><td>infra, dns</td>" in out
    assert "<h2>Add a DNS record</h2>" in out and "<h3>Steps</h3>" in out
    assert "<strong>new</strong>" in out
    assert "<ul><li>create the record <code>svc.example.net</code></li>" in out
    assert "<ol><li>first</li><li>second</li></ol>" in out
    assert "<th>host</th>" in out and "<td>ten</td>" in out
    assert "<blockquote>" in out
    assert "<pre><code>echo &quot;&lt;b&gt;not bold&lt;/b&gt;&quot;" in out
    assert "<details" in out and "show raw" in out
    assert "---\ntype: proposal" in out  # the raw text is there, escaped, in the toggle


def test_text_without_frontmatter_or_markdown_is_a_paragraph():
    assert mdsafe.render("just words") == '<div class="md"><p>just words</p></div>'
    assert "fm" not in mdsafe.render("---\nnot: closed\nbody")


# ---- the dark theme --------------------------------------------------------------------------


def _tokens() -> dict[str, str]:
    root = re.search(r":root\{([^}]*)\}", _CSS).group(1)
    return dict(re.findall(r"--([a-z]+):(#[0-9a-f]{6})", root))


def _lum(hex_: str) -> float:
    c = [int(hex_[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _ratio(a: str, b: str) -> float:
    hi, lo = sorted((_lum(a), _lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.static
def test_the_hub_is_dark_by_default_with_wcag_aa_text():
    t = _tokens()
    for name in ("bg", "panel", "ink", "mute", "line", "ok", "warn", "fail", "stale", "link"):
        assert name in t, name
    assert _lum(t["bg"]) < 0.02 and _lum(t["panel"]) < 0.02  # dark surfaces
    assert "color-scheme:dark" in _CSS.split("}")[0]
    assert "prefers-color-scheme:light" not in _CSS and "#fff" not in _CSS.lower()
    for fg in ("ink", "mute", "ok", "warn", "fail", "unknown", "stale", "link"):
        if fg not in t:
            continue
        for bg in ("bg", "panel"):
            assert _ratio(t[fg], t[bg]) >= 4.5, (fg, bg, _ratio(t[fg], t[bg]))
