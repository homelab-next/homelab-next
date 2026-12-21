#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: docs-site
#   kind: tool
#   purpose: Build the public docs site (static HTML) from the repository's Markdown, with each module's video inline, and check the media files against docs/site/videos.yml.
#   owner: maintainers
#   trigger: [make:docs-site, ci:pages/build]
#   inputs: OVERVIEW.md, docs/, modules/*/README.md, optional TRADEMARKS.md and modules/*/logo/, docs/site/videos.yml, optionally a folder of the release's MP4 files
#   outputs: the site folder (build/docs-site by default); one line per problem on stderr
#   exit:
#     "0": the site was built
#     "1": a broken link, a missing module README, a bad videos.yml entry, a media mismatch or a bad logo.yml
#     "2": bad usage
"""Static docs site: the repository's Markdown, each module's video and credit, one folder of HTML.

    python tools/docs_site.py build [--out DIR] [--media DIR]
    python tools/docs_site.py verify-media DIR

``build`` turns ``OVERVIEW.md`` (the home page), ``docs/**/*.md``, ``modules/<id>/README.md`` and,
when it exists, the root ``TRADEMARKS.md`` (the credits page) into HTML.  Every relative link must
resolve: to another page of the site, or to a file or folder of the repository, which becomes a
link to it on GitHub.  An Obsidian ``[[folder/page|label]]`` link becomes an ordinary link.  A
link to a file that does not exist, to a heading that is not on its page, or a wiki-link that
names no page fails the build, and every problem is listed before it exits.

``docs/site/videos.yml`` lists the videos (no video is in git).  A module page shows the player
for its entry, if it has one; a module with no entry gets no player.  An entry whose module has no
README fails the build.  With ``--media DIR`` every entry's file must be in DIR with the size and
sha256 the entry records, and is copied into the site; without it, each player is replaced by a
note, so a local build needs no download.

A module page opens with its logo, credit and disclaimer when ``modules/<id>/logo/logo.yml``
exists (and its README does not already open with them); with no such folder it shows none and is
no error.  A ``logo/`` folder without its ``logo.yml`` fails the build: a logo is never shown
without its credit.

Needs markdown-it-py, Jinja2, PyYAML and Pygments (the ``docs`` extra).
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from urllib.parse import quote, unquote

import jinja2
import yaml
from markdown_it import MarkdownIt
from markupsafe import Markup
from pygments import highlight as pyg_highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name
from pygments.util import ClassNotFound

ROOT = Path(__file__).resolve().parent.parent
THEME = Path(__file__).resolve().parent / "docs_site_theme"
REPO_URL = "https://github.com/homelab-next/homelab-next"
BRANCH = "main"
SITE_TITLE = "homelab-next"
VIDEOS_FILE = "docs/site/videos.yml"
IMAGE_SUFFIXES = {".png", ".svg", ".jpg", ".jpeg", ".gif", ".webp", ".ico"}
SKIP_DOC_DIRS = {"graph"}  # docs/graph is a local, ignored build of the knowledge graph
SEARCH_TEXT_CAP = 6000
SHA256 = re.compile(r"[0-9a-f]{64}")
CLOCK = re.compile(r"(?:(\d+):)?(\d{1,2}):(\d{2})")
LOGO_REQUIRED = ("project", "link", "credit", "disclaimer", "files")
#: the only raw HTML a page keeps; anything else is shown as text, comments are dropped
SAFE_TAG = re.compile(r"</?(?:details|summary|br|sup|sub|kbd)(?:\s+open)?\s*/?>", re.I)
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
WIKI = re.compile(r"(!?)\[\[([^\]\n]+?)\]\]")
#: a Markdown link followed by the same page as a wiki-link in parentheses: the repository's
#: generated pages write both, the first for GitHub and the second for Obsidian
PAIRED = re.compile(r"(\]\(<?([^()<>\s]+?)>?\))\s*\(\[\[([^\]\n]+?)\]\]\)")
INLINE_CODE = re.compile(r"(`+[^`\n]*`+)")
# a backtick fence's info string holds no backtick (else the line is an inline code span)
FENCE = re.compile(r"^\s{0,3}(`{3,}(?=[^`]*$)|~{3,})")


class BuildError(Exception):
    """One problem; the build collects them and exits 1 after listing all."""


# --- small helpers --------------------------------------------------------------------------------


def slugify(text: str) -> str:
    """GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens."""
    text = re.sub(r"[^\w\- ]", "", text.strip().lower())
    return text.replace(" ", "-")


def split_front(text: str) -> tuple[dict, str]:
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end != -1:
            try:
                meta = yaml.safe_load(text[4:end]) or {}
            except yaml.YAMLError:
                meta = {}
            return (meta if isinstance(meta, dict) else {}), text[end + 5 :]
    return {}, text


def clock_seconds(value: str) -> int:
    m = CLOCK.fullmatch(str(value))
    if not m:
        raise ValueError(value)
    h, mi, s = int(m[1] or 0), int(m[2]), int(m[3])
    return h * 3600 + mi * 60 + s


def clock(seconds: float) -> str:
    s = round(seconds)
    h, rest = divmod(s, 3600)
    m, s = divmod(rest, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def rel_href(from_out: str, to_out: str) -> str:
    """Relative URL from the page at ``from_out`` to the file at ``to_out`` (both site paths)."""
    start = PurePosixPath(from_out).parent
    a, b = start.parts, PurePosixPath(to_out).parts
    i = 0
    while i < len(a) and i < len(b) - 1 and a[i] == b[i]:
        i += 1
    return "/".join([".."] * (len(a) - i) + list(b[i:])) or "."


def site_root(out_path: str) -> str:
    depth = len(PurePosixPath(out_path).parts) - 1
    return "../" * depth


# --- videos and logos -----------------------------------------------------------------------------


@dataclass
class Video:
    id: str
    asset: str
    module: str | None
    title: str
    description: str
    credit: str
    seconds: float
    size: int
    sha256: str
    chapters: list[tuple[str, int, str]]  # label, seconds, title
    youtube: str


def load_videos(root: Path, errors: list[str]) -> tuple[str, list[Video]]:
    path = root / VIDEOS_FILE
    if not path.is_file():
        return "", []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        entries = data.get("videos") or []
    except (yaml.YAMLError, AttributeError) as exc:
        errors.append(f"{VIDEOS_FILE}: unreadable: {exc}")
        return "", []
    videos: list[Video] = []
    seen_id: set[str] = set()
    seen_asset: set[str] = set()
    for i, e in enumerate(entries):
        where = f"{VIDEOS_FILE}: entry {i + 1} ({e.get('id') if isinstance(e, dict) else '?'})"
        try:
            videos.append(_video(e, seen_id, seen_asset))
        except (BuildError, KeyError, TypeError, ValueError) as exc:
            errors.append(
                f"{where}: {exc if isinstance(exc, BuildError) else 'bad field ' + str(exc)}"
            )
    return str(data.get("release") or ""), videos


def _video(e: dict, seen_id: set[str], seen_asset: set[str]) -> Video:
    vid, asset = str(e["id"]), str(e["asset"])
    if vid in seen_id or asset in seen_asset:
        raise BuildError("id or asset name repeats")
    if "/" in asset or not asset.endswith(".mp4"):
        raise BuildError("asset must be a bare <name>.mp4")
    sha = str(e["sha256"])
    if not SHA256.fullmatch(sha):
        raise BuildError("sha256 is not 64 lower-case hex digits")
    seconds = float(e["seconds"])
    size = int(e["bytes"])
    chapters = []
    last = -1
    for c in e.get("chapters") or []:
        at = clock_seconds(c["at"])
        if at < last or at > seconds:
            raise BuildError(f"chapter {c['at']} is out of order or past the end")
        last = at
        chapters.append((str(c["at"]), at, str(c["title"])))
    youtube = str(e.get("youtube") or "").strip()
    if youtube and not re.match(r"https://(www\.)?(youtube\.com|youtu\.be)/", youtube):
        raise BuildError("youtube must be an https youtube.com or youtu.be link, or empty")
    module = e.get("module")
    seen_id.add(vid)
    seen_asset.add(asset)
    return Video(
        id=vid,
        asset=asset,
        module=str(module) if module else None,
        title=str(e["title"]),
        description=str(e.get("description") or ""),
        credit=str(e.get("credit") or ""),
        seconds=seconds,
        size=size,
        sha256=sha,
        chapters=chapters,
        youtube=youtube,
    )


def check_media(media: Path, videos: list[Video]) -> list[str]:
    """Every entry's file is in ``media`` with the recorded size and sha256."""
    problems = []
    for v in videos:
        f = media / v.asset
        if not f.is_file():
            problems.append(f"media: {v.asset} is missing")
        elif f.stat().st_size != v.size:
            problems.append(
                f"media: {v.asset} is {f.stat().st_size} bytes, videos.yml says {v.size}"
            )
        elif sha256_file(f) != v.sha256:
            problems.append(f"media: {v.asset} sha256 mismatch (not the file videos.yml records)")
    return problems


def load_logo(root: Path, mid: str, errors: list[str]) -> dict | None:
    folder = root / "modules" / mid / "logo"
    if not folder.exists():
        return None
    meta = folder / "logo.yml"
    where = f"modules/{mid}/logo"
    if not meta.is_file():
        errors.append(f"{where}: logo.yml is missing (a logo is never shown without its credit)")
        return None
    try:
        data = yaml.safe_load(meta.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        errors.append(f"{where}/logo.yml: unreadable: {exc}")
        return None
    missing = [k for k in LOGO_REQUIRED if not data.get(k)]
    if missing:
        errors.append(f"{where}/logo.yml: missing field(s) {', '.join(missing)}")
        return None
    if not str(data["link"]).startswith("https://"):
        errors.append(f"{where}/logo.yml: link must be an https URL")
        return None
    files = {}
    for f in data["files"]:
        name = str(f.get("file", "")) if isinstance(f, dict) else ""
        path = folder / name
        if not name or "/" in name or not path.is_file():
            errors.append(f"{where}/logo.yml: file {name!r} is not in the folder")
            return None
        if path.suffix.lower() not in IMAGE_SUFFIXES:
            continue
        if f.get("sha256") and sha256_file(path) != f["sha256"]:
            errors.append(f"{where}/{name}: sha256 differs from logo.yml")
            return None
        files[path.stem] = name
    pick, dark = pick_logo(files)
    return {
        "project": str(data["project"]),
        "link": str(data["link"]),
        "credit": str(data["credit"]),
        "disclaimer": str(data["disclaimer"]),
        "files": sorted({x for x in (pick, dark) if x}),
        "show": pick,
        "dark": dark,
    }


def pick_logo(files: dict[str, str]) -> tuple[str | None, str | None]:
    """The image to show and its dark-scheme twin, from the stems of a logo folder.

    ``logo`` / ``icon`` is shown as is; else ``logo-light`` (with ``logo-dark`` for a dark scheme),
    then the same for ``icon``.  White-only artwork (``-white``) or a dark-only file is never
    shown: nothing says what it would sit on, so the page keeps the credit and drops the image.
    """
    for base in ("logo", "icon"):
        if base in files:
            return files[base], None
        if f"{base}-light" in files:
            return files[f"{base}-light"], files.get(f"{base}-dark")
    return None, None


# --- Markdown -------------------------------------------------------------------------------------


def _highlight(code: str, lang: str, _attrs: str) -> str:
    try:
        lexer = get_lexer_by_name(lang.split()[0]) if lang else None
    except ClassNotFound:
        lexer = None
    if lexer is None:
        return ""
    body = pyg_highlight(code, lexer, HtmlFormatter(nowrap=True))
    return f'<pre class="highlight"><code>{body}</code></pre>\n'


def make_markdown() -> MarkdownIt:
    md = MarkdownIt("commonmark", {"html": True, "highlight": _highlight})
    md.enable(["table", "strikethrough"])
    return md


TAG = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9]*)((?:\s+[a-z-]+=\"[^\"<>]*\")*)\s*/?>")
ATTR = re.compile(r'([a-z-]+)="([^"<>]*)"')
LOGO_PATH = re.compile(r"modules/[^/]+/logo/[^/]+")
SCHEME_MEDIA = {"(prefers-color-scheme: dark)", "(prefers-color-scheme: light)"}


def sanitize_html(raw: str, logo_url=None) -> str:
    """Raw HTML in a page: comments dropped; a few harmless tags and the logo markup (a link to
    an https page around an image of a module's own ``logo/`` folder, as a README writes it) kept;
    everything else, with every other attribute, shown as text.

    ``logo_url(path)`` returns the site URL for a relative image path that is under a module's
    ``logo/`` folder, or ``None`` for any other path (the tag is then shown as text).
    """
    raw = HTML_COMMENT.sub("", raw)
    out = []
    for part in re.split(r"(<[^<>]*>)", raw):
        if not part.startswith("<"):
            out.append(html.escape(part, quote=False))
        elif SAFE_TAG.fullmatch(part):
            out.append(part)
        else:
            out.append(_logo_tag(part, logo_url) or html.escape(part, quote=False))
    return "".join(out)


def _logo_tag(tag: str, logo_url) -> str | None:
    m = TAG.fullmatch(tag)
    if not m:
        return None
    closing, name, attr_text = m[1], m[2].lower(), m[3]
    if name not in ("a", "img", "picture", "source"):
        return None
    if closing:
        return f"</{name}>" if name in ("a", "picture") and not attr_text.strip() else None
    attrs = dict(ATTR.findall(attr_text))
    if len(attrs) != len(re.findall(r"\s[a-z-]+=", attr_text)):
        return None  # a repeated attribute
    esc = html.escape
    if name == "picture":
        return "<picture>" if not attrs else None
    if name == "a":
        href = html.unescape(attrs.get("href", ""))
        if set(attrs) != {"href"} or not re.fullmatch(r"https://[^\s\"'<>]+", href):
            return None
        return f'<a href="{esc(href)}" rel="noopener">'
    if logo_url is None:
        return None
    if name == "source":
        if set(attrs) != {"media", "srcset"} or attrs["media"] not in SCHEME_MEDIA:
            return None
        url = logo_url(attrs["srcset"])
        return f'<source media="{attrs["media"]}" srcset="{esc(url)}">' if url else None
    if not set(attrs) <= {"src", "alt", "height", "width"} or "src" not in attrs:
        return None
    if any(
        not attrs[k].isdigit() or not 0 < int(attrs[k]) <= 400
        for k in ("height", "width")
        if k in attrs
    ):
        return None
    url = logo_url(attrs["src"])
    if not url:
        return None
    extra = "".join(f' {k}="{attrs[k]}"' for k in ("height", "width") if k in attrs)
    return f'<img src="{esc(url)}" alt="{esc(html.unescape(attrs.get("alt", "")))}"{extra}>'


def plain(inline) -> str:
    return "".join(
        c.content for c in (inline.children or []) if c.type in ("text", "code_inline")
    ).strip()


@dataclass
class Page:
    src: str  # repository path of the Markdown file
    out: str  # site path of the HTML file
    title: str = ""
    meta: dict = field(default_factory=dict)
    tokens: list = field(default_factory=list)
    ids: set = field(default_factory=set)
    links: list = field(default_factory=list)  # (target page out path, fragment) to check later
    text: str = ""
    headings: list = field(default_factory=list)
    kind: str = "doc"  # doc | module | overview | credits | docs-home
    module: str | None = None
    source_text: str = ""


class Site:
    def __init__(self, root: Path, out: Path, media: Path | None, repo_url: str = REPO_URL):
        self.root, self.out, self.media = root, out, media
        self.repo_url = repo_url.rstrip("/")
        self.errors: list[str] = []
        self.md = make_markdown()
        self.pages: dict[str, Page] = {}  # by repository path
        self.copied: dict[str, str] = {}  # repository path -> site path (images, logos)
        self._by_stem: dict[str, list[str]] | None = None

    # -- discovery

    def discover(self) -> None:
        root = self.root
        add = self._add
        if (root / "OVERVIEW.md").is_file():
            add("OVERVIEW.md", "index.html", "overview")
        if (root / "TRADEMARKS.md").is_file():
            add("TRADEMARKS.md", "credits.html", "credits")
        docs = root / "docs"
        for p in sorted(docs.rglob("*.md")) if docs.is_dir() else []:
            rel = p.relative_to(root).as_posix()
            parts = PurePosixPath(rel).parts
            if any(x.startswith(".") for x in parts) or (
                len(parts) > 2 and parts[1] in SKIP_DOC_DIRS
            ):
                continue
            out = rel[:-3] + ".html"
            kind = "doc"
            if parts[-1] == "README.md":
                out = str(PurePosixPath(*parts[:-1], "index.html"))
                kind = "docs-home" if rel == "docs/README.md" else "doc"
            add(rel, out, kind)
        mods = root / "modules"
        if (mods / "README.md").is_file():
            add("modules/README.md", "modules/index.html", "doc")
        for p in sorted(mods.glob("*/README.md")) if mods.is_dir() else []:
            mid = p.parent.name
            add(f"modules/{mid}/README.md", f"modules/{mid}/index.html", "module", mid)

    def _add(self, src: str, out: str, kind: str, module: str | None = None) -> None:
        for other in self.pages.values():
            if other.out == out:
                self.errors.append(f"{src} and {other.src} both build {out}")
        self.pages[src] = Page(src=src, out=out, kind=kind, module=module)

    @property
    def docs_files(self) -> set[str]:
        return {s for s in self.pages if s.startswith("docs/")}

    # -- wiki links

    def resolve_wiki(self, target: str, src: str) -> str | None:
        t = target.strip().removesuffix(".md")
        cands = [f"docs/{t}.md", f"docs/{t}/README.md"]
        srcdir = PurePosixPath(src).parent
        for base in (srcdir, PurePosixPath(".")):
            cands.append(str(PurePosixPath(base, f"{t}.md")))
        for c in cands:
            c = str(PurePosixPath(c)) if ".." not in c else _norm(c)
            if c in self.pages:
                return c
        if "/" not in t:
            same = [s for s in self.pages if PurePosixPath(s).stem == t and s.startswith("docs/")]
            if len(same) == 1:
                return same[0]
            # Obsidian finds a bare file name anywhere in the vault: a record named by its uid
            found = self._repo_markdown().get(t, [])
            if len(found) == 1:
                return found[0]
        return None

    def _repo_markdown(self) -> dict[str, list[str]]:
        if self._by_stem is None:
            self._by_stem = {}
            skip = {
                ".git",
                ".venv",
                ".venv-ci",
                "venv",
                "node_modules",
                "build",
                "dist",
                "__pycache__",
            }
            stack = [self.root]
            while stack:
                d = stack.pop()
                for e in sorted(d.iterdir()):
                    if e.is_dir():
                        if e.name not in skip:
                            stack.append(e)
                    elif e.suffix == ".md":
                        rel = e.relative_to(self.root).as_posix()
                        self._by_stem.setdefault(e.stem, []).append(rel)
        return self._by_stem

    def convert_wikilinks(self, text: str, src: str) -> str:
        out, fence = [], None
        for line in text.split("\n"):
            m = FENCE.match(line)
            if fence:
                if m and m[1][0] == fence[0] and len(m[1]) >= len(fence):
                    fence = None
                out.append(line)
                continue
            if m:
                fence = m[1]
                out.append(line)
                continue
            segs = INLINE_CODE.split(line)
            for i in range(0, len(segs), 2):
                segs[i] = PAIRED.sub(lambda mm: self._paired(mm, src), segs[i])
                segs[i] = WIKI.sub(lambda mm: self._wiki(mm, src), segs[i])
            out.append("".join(segs))
        return "\n".join(out)

    def _paired(self, m: re.Match, src: str) -> str:
        """``[x](a.md) ([[a|x]])``: the wiki-link repeats the Markdown link; keep the first."""
        target = _norm(str(PurePosixPath(src).parent / unquote(m[2].split("#", 1)[0])))
        wiki = self.resolve_wiki(m[3].replace("\\|", "|").partition("|")[0].partition("#")[0], src)
        return m[1] if wiki == target else m[0]

    def _wiki(self, m: re.Match, src: str) -> str:
        if m[1]:
            self.errors.append(f"{src}: embed {m[0]} is not supported")
            return m[0]
        inner = m[2].replace("\\|", "|")
        target, _, label = inner.partition("|")
        target, _, frag = target.partition("#")
        page = self.resolve_wiki(target, src)
        label = (label or target or frag).strip().replace("[", "\\[").replace("]", "\\]")
        if page is None:
            self.errors.append(f"{src}: wiki-link {m[0]} names no page")
            return label
        rel = _relpath(page, str(PurePosixPath(src).parent))
        frag = slugify(frag)  # Obsidian names a heading by its text
        return f"[{label}](<{rel}{'#' + frag if frag else ''}>)"

    # -- links

    def resolve(self, src: str, href: str, page: Page, image: bool = False) -> str:
        """The URL a link in ``src`` gets in the site; records anchors to check; raises BuildError."""
        if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:", href):
            if href.split(":", 1)[0].lower() not in ("http", "https", "mailto"):
                raise BuildError(f"link with scheme {href.split(':', 1)[0]!r}: {href}")
            return href
        path, _, frag = href.partition("#")
        path = unquote(path.split("?", 1)[0])
        if not path:
            page.links.append((page.out, frag)) if frag else None
            return "#" + frag if frag else ""
        if path.startswith("/"):
            raise BuildError(f"absolute path link {href} (use a relative link)")
        target = _norm(str(PurePosixPath(src).parent / path))
        if target.startswith("../") or target == "..":
            raise BuildError(f"link {href} leaves the repository")
        full = self.root / target
        if not full.exists():
            raise BuildError(f"broken link {href} (no {target})")
        if image:
            if full.suffix.lower() not in IMAGE_SUFFIXES or not full.is_file():
                raise BuildError(f"image {href} is not a png, svg, jpg, gif, webp or ico file")
            self.copied[target] = target
            return rel_href(page.out, target)
        if target in self.pages:
            if frag:
                page.links.append((self.pages[target].out, frag))
            return rel_href(page.out, self.pages[target].out) + ("#" + frag if frag else "")
        kind = "tree" if full.is_dir() else "blob"
        return f"{self.repo_url}/{kind}/{BRANCH}/{quote(target.rstrip('/'))}" + (
            "#" + frag if frag else ""
        )

    # -- render

    def render_pages(self) -> None:
        for src, page in self.pages.items():
            text = (self.root / src).read_text(encoding="utf-8")
            page.meta, body = split_front(text)
            page.source_text = body
            body = self.convert_wikilinks(body, src)
            env: dict = {}
            tokens = self.md.parse(body, env)
            self._walk(tokens, src, page)
            page.tokens = tokens

    def _walk(self, tokens: list, src: str, page: Page) -> None:
        used: dict[str, int] = {}
        text: list[str] = []
        for i, t in enumerate(tokens):
            if t.type == "heading_open":
                inline = tokens[i + 1]
                title = plain(inline)
                slug = slugify(title)
                n = used.get(slug, 0)
                used[slug] = n + 1
                hid = slug if n == 0 else f"{slug}-{n}"
                t.attrSet("id", hid)
                page.ids.add(hid.lower())
                if t.tag == "h1" and not page.title:
                    page.title = title
                elif t.tag in ("h2", "h3"):
                    page.headings.append(title)
            elif t.type == "html_block":
                try:
                    t.content = sanitize_html(t.content, self._logo_url(src, page))
                except BuildError as exc:
                    self.errors.append(f"{src}: {exc}")
            elif t.type == "inline":
                text.append(plain(t))
                for c in t.children or []:
                    self._inline(c, src, page)
        page.text = " ".join(x for x in text if x)[:SEARCH_TEXT_CAP]
        if not page.title:
            page.title = PurePosixPath(src).parent.name or PurePosixPath(src).stem

    def _inline(self, c, src: str, page: Page) -> None:
        try:
            if c.type == "link_open":
                c.attrSet("href", self.resolve(src, c.attrGet("href") or "", page))
            elif c.type == "image":
                c.attrSet("src", self.resolve(src, c.attrGet("src") or "", page, image=True))
            elif c.type == "html_inline":
                c.content = sanitize_html(c.content, self._logo_url(src, page))
        except BuildError as exc:
            self.errors.append(f"{src}: {exc}")

    def _logo_url(self, src: str, page: Page):
        """The URL resolver the sanitizer gets: a relative path to a file of a module's logo/
        folder, copied into the site; a missing file is a build error, any other path is None."""

        def url(path: str) -> str | None:
            if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:|/|#", path):
                return None
            target = _norm(str(PurePosixPath(src).parent / path))
            if (
                not LOGO_PATH.fullmatch(target)
                or PurePosixPath(target).suffix.lower() not in IMAGE_SUFFIXES
            ):
                return None
            if not (self.root / target).is_file():
                raise BuildError(f"image {path} is not there (no {target})")
            self.copied[target] = target
            return rel_href(page.out, target)

        return url

    def check_anchors(self) -> None:
        by_out = {p.out: p for p in self.pages.values()}
        for page in self.pages.values():
            for out, frag in page.links:
                target = by_out[out]
                if unquote(frag).lower() not in target.ids:
                    self.errors.append(
                        f"{page.src}: link to #{frag} but {target.src} has no such heading"
                    )

    def html_of(self, tokens: list) -> str:
        return self.md.renderer.render(tokens, self.md.options, {})


def _norm(path: str) -> str:
    parts: list[str] = []
    for p in PurePosixPath(path).parts:
        if p == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            else:
                parts.append("..")
        elif p != ".":
            parts.append(p)
    return "/".join(parts)


def _relpath(target: str, from_dir: str) -> str:
    a = [p for p in PurePosixPath(from_dir).parts if p != "."]
    b = list(PurePosixPath(target).parts)
    i = 0
    while i < len(a) and i < len(b) - 1 and a[i] == b[i]:
        i += 1
    return "/".join([".."] * (len(a) - i) + b[i:])


# --- assembling the pages -------------------------------------------------------------------------

MARKER = ".docs-site-output"


def module_groups(root: Path, ids: list[str]) -> list[tuple[str, list[str]]]:
    """The module groups of modules/README.md, in its order; unlisted modules go last."""
    groups: list[tuple[str, list[str]]] = []
    f = root / "modules" / "README.md"
    if f.is_file():
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.startswith("## "):
                groups.append((line[3:].strip(), []))
            elif groups:
                for mid in re.findall(r"\[[^\]]*\]\(([a-z0-9][a-z0-9-]*)/README\.md\)", line):
                    if mid in ids and all(mid not in g[1] for g in groups):
                        groups[-1][1].append(mid)
    listed = {m for g in groups for m in g[1]}
    rest = [m for m in ids if m not in listed]
    if rest:
        groups.append(("Other modules", rest))
    return [g for g in groups if g[1]]


def split_head(tokens: list, markers: list[str]) -> tuple[list, list]:
    """The tokens up to the title and the short opening (logo, credit) that follows it."""
    start = next(
        (i for i, t in enumerate(tokens) if t.type == "heading_open" and t.tag == "h1"), None
    )
    if start is None:
        return [], tokens
    end = start + 3  # heading_open, inline, heading_close
    for _ in range(4):
        if end >= len(tokens):
            break
        t = tokens[end]
        if t.type == "html_block" and "<img" in t.content:
            end += 1
        elif t.type == "paragraph_open":
            inline = tokens[end + 1]
            has_image = any(
                c.type == "image"
                or (c.type == "html_inline" and ("<img" in c.content or "<picture" in c.content))
                for c in inline.children or []
            )
            if has_image or any(m and m in inline.content for m in markers):
                end += 3
            else:
                break
        else:
            break
    return tokens[:end], tokens[end:]


class Builder:
    def __init__(self, site: Site):
        self.site = site
        self.env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(THEME)),
            autoescape=True,
            undefined=jinja2.StrictUndefined,
        )
        self.parts = self.env.get_template("parts.html.j2").module
        self.page_tpl = self.env.get_template("page.html.j2")
        self.release = ""
        self.videos: list[Video] = []
        self.logos: dict[str, dict] = {}

    # -- the module and overview extras

    def video_html(self, page: Page, v: Video, logo: dict | None) -> Markup:
        have = self.site.media is not None
        credit = v.credit or (f"{logo['credit']} {logo['disclaimer']}" if logo else "")
        return self.parts.video(
            v=v,
            src=rel_href(page.out, f"media/{v.asset}") if have else "",
            duration=clock(v.seconds),
            chapters=[(label, secs, title) for label, secs, title in v.chapters],
            credit=credit,
            size_mb=f"{v.size / 1e6:.1f}",
        )

    def brand_html(self, page: Page, logo: dict | None, credit: str) -> Markup:
        if logo:
            base = f"modules/{page.module}/logo/"
            src = rel_href(page.out, base + logo["show"]) if logo["show"] else ""
            dark = rel_href(page.out, base + logo["dark"]) if logo["dark"] else ""
            return self.parts.brand(
                project=logo["project"],
                link=logo["link"],
                src=src,
                dark=dark,
                credit=logo["credit"],
                disclaimer=logo["disclaimer"],
            )
        if credit:
            return self.parts.brand(
                project="", link="", src="", dark="", credit=credit, disclaimer=""
            )
        return Markup("")

    def content(self, page: Page) -> str:
        site = self.site
        render = site.html_of
        if page.kind == "module":
            mid = page.module or ""
            video = next((v for v in self.videos if v.module == mid), None)
            logo = self.logos.get(mid)
            credit = video.credit if video else ""
            first = credit.split(" Shown only", 1)[0] if credit else ""
            carried = bool(
                re.search(r"(?:\(\s*<?|src=\"|srcset=\")(?:\./)?logo/", page.source_text)
            ) or any(m and m in page.source_text for m in ((logo or {}).get("credit"), first))
            markers = [(logo or {}).get("credit", ""), first]
            head, rest = split_head(page.tokens, markers)
            parts = [render(head)]
            if not carried:
                parts.append(str(self.brand_html(page, logo, credit if not logo else "")))
            if video:
                parts.append(str(self.video_html(page, video, logo)))
            parts.append(render(rest))
            return "".join(parts)
        if page.kind == "overview":
            head, rest = split_head(page.tokens, [])
            mains = [v for v in self.videos if v.module is None]
            parts = [render(head)] + [str(self.video_html(page, v, None)) for v in mains]
            parts.append(render(rest))
            return "".join(parts)
        return render(page.tokens)

    # -- navigation

    def nav(self, current: Page, groups: list[tuple[str, list[str]]]) -> Markup:
        pages = self.site.pages

        def link(p: Page, label: str | None = None) -> str:
            cur = ' aria-current="page"' if p is current else ""
            href = html.escape(rel_href(current.out, p.out))
            return f'<a href="{href}"{cur}>{html.escape(label or p.title)}</a>'

        def mod_link(mid: str) -> str:
            return f"<li>{link(pages[f'modules/{mid}/README.md'], mid)}</li>"

        tree: dict = {}
        for src, p in pages.items():
            if not src.startswith("docs/"):
                continue
            parts = PurePosixPath(src).parts[1:]
            node = tree
            for d in parts[:-1]:
                node = node.setdefault(d, {})
            node["" if parts[-1] == "README.md" else parts[-1]] = p

        def render_tree(node: dict) -> tuple[str, bool]:
            items, has = [], False
            files = sorted((k, v) for k, v in node.items() if isinstance(v, Page) and k != "")
            for _, p in files:
                has = has or p is current
                items.append(f"<li>{link(p)}</li>")
            for k in sorted(k for k, v in node.items() if isinstance(v, dict)):
                inner, hit = render_tree(node[k])
                idx = node[k].get("")
                head = link(idx, k) if isinstance(idx, Page) else html.escape(k)
                has = has or hit or idx is current
                op = " open" if (hit or idx is current) else ""
                items.append(f"<li><details{op}><summary>{head}</summary>{inner}</details></li>")
            return "<ul>" + "".join(items) + "</ul>", has

        docs_html, docs_open = render_tree(tree)
        out = ["<ul class='top'>"]
        for src in ("OVERVIEW.md", "TRADEMARKS.md"):
            if src in pages:
                label = "Overview" if src == "OVERVIEW.md" else "Credits and trademarks"
                out.append(f"<li>{link(pages[src], label)}</li>")
        out.append("</ul>")
        op = " open" if docs_open else ""
        out.append(f"<details{op}><summary>Documentation</summary>{docs_html}</details>")
        if "modules/README.md" in pages:
            mod_open = current.kind == "module" or current.src == "modules/README.md"
            out.append(
                f"<details{' open' if mod_open else ''}><summary>"
                f"{link(pages['modules/README.md'], 'Modules')}</summary>"
            )
            for name, ids in groups:
                gop = " open" if current.module in ids else ""
                out.append(
                    f"<details class='group'{gop}><summary>{html.escape(name)}</summary><ul>"
                    + "".join(mod_link(m) for m in ids)
                    + "</ul></details>"
                )
            out.append("</details>")
        return Markup("".join(out))

    # -- the whole site

    def build(self) -> None:
        site = self.site
        errors = site.errors
        site.discover()
        self.release, self.videos = load_videos(site.root, errors)
        mids = [p.module for p in site.pages.values() if p.module]
        for v in self.videos:
            if v.module and v.module not in mids:
                errors.append(
                    f"{VIDEOS_FILE}: video {v.id} is for module {v.module}, which has no README.md"
                )
        for mid in mids:
            logo = load_logo(site.root, mid, errors)
            if logo:
                self.logos[mid] = logo
        if site.media is not None:
            errors.extend(check_media(site.media, self.videos))
        site.render_pages()
        site.check_anchors()
        if errors:
            return
        groups = module_groups(site.root, mids)
        out = site.out
        credits = site.pages.get("TRADEMARKS.md")
        index = []
        for page in site.pages.values():
            body = self.content(page)
            root_prefix = site_root(page.out)
            src_url = f"{site.repo_url}/blob/{BRANCH}/{quote(page.src)}"
            description = str(page.meta.get("summary") or "")
            html_out = self.page_tpl.render(
                title=page.title,
                site_title=SITE_TITLE,
                description=description,
                root=root_prefix,
                nav=self.nav(page, groups),
                content=Markup(body),
                source_url=src_url,
                repo_url=site.repo_url,
                credits_href=rel_href(page.out, credits.out) if credits else "",
                home_href=rel_href(page.out, "index.html"),
            )
            target = out / page.out
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(html_out, encoding="utf-8")
            index.append(
                {
                    "u": page.out,
                    "t": page.title,
                    "h": " | ".join(page.headings[:40]),
                    "x": (description + " " + page.text).strip(),
                }
            )
        (out / "search-index.json").write_text(
            json.dumps(index, separators=(",", ":"), ensure_ascii=False), encoding="utf-8"
        )
        assets = out / "assets"
        assets.mkdir(exist_ok=True)
        for name in ("style.css", "site.js"):
            shutil.copyfile(THEME / name, assets / name)
        (assets / "pygments.css").write_text(
            HtmlFormatter().get_style_defs(".highlight"), encoding="utf-8"
        )
        for repo_path in site.copied:
            self._copy(site.root / repo_path, out / repo_path)
        for mid, logo in self.logos.items():
            for name in logo["files"]:
                self._copy(
                    site.root / "modules" / mid / "logo" / name,
                    out / "modules" / mid / "logo" / name,
                )
        if site.media is not None:
            for v in self.videos:
                self._copy(site.media / v.asset, out / "media" / v.asset)
        (out / ".nojekyll").write_text("", encoding="utf-8")

    @staticmethod
    def _copy(src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)


def prepare_out(out: Path) -> None:
    """An empty folder, made fresh; a non-empty one is only replaced if an earlier build made it."""
    if out.exists():
        if any(out.iterdir()) and not (out / MARKER).is_file():
            raise SystemExit(
                f"docs-site: {out} is not empty and is not a docs-site output; not touching it"
            )
        shutil.rmtree(out)
    out.mkdir(parents=True)
    (out / MARKER).write_text("made by tools/docs_site.py\n", encoding="utf-8")


def build_site(
    root: Path, out: Path, media: Path | None = None, repo_url: str = REPO_URL
) -> list[str]:
    """Build the site; the problems found (empty when it was built)."""
    site = Site(root, out, media, repo_url)
    prepare_out(out)
    Builder(site).build()
    return site.errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the site")
    b.add_argument("--root", type=Path, default=ROOT)
    b.add_argument("--out", type=Path, default=None, help="default: <root>/build/docs-site")
    b.add_argument(
        "--media", type=Path, help="folder with the release's MP4 files, verified and copied"
    )
    v = sub.add_parser("verify-media", help="check a folder of MP4 files against videos.yml")
    v.add_argument("media", type=Path)
    v.add_argument("--root", type=Path, default=ROOT)
    args = ap.parse_args(argv)
    errors: list[str] = []
    if args.cmd == "verify-media":
        _, videos = load_videos(args.root, errors)
        errors.extend(check_media(args.media, videos))
        if not errors:
            print(f"docs-site: {len(videos)} media files match {VIDEOS_FILE}")
    else:
        out = args.out or args.root / "build" / "docs-site"
        errors = build_site(args.root, out, args.media)
        if not errors:
            print(f"docs-site: built {out}")
    for e in errors:
        print(f"docs-site: {e}", file=sys.stderr)
    if errors:
        print(f"docs-site: FAILED, {len(errors)} problem(s)", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
