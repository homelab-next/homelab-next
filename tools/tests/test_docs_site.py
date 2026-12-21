# SPDX-License-Identifier: Apache-2.0
"""tools/docs_site.py: the docs site builds from the repository's Markdown, fails on a broken link,
a video entry whose module README is gone or a media file that is not the one videos.yml records,
turns wiki-links into links, and shows a module's logo and credit only when its logo folder is
there, all on synthetic repositories (the last tests build this repository's own tree)."""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import docs_site as ds

MP4 = b"\x00\x00\x00\x18ftypmp42 synthetic bytes, not a video"
SHA = hashlib.sha256(MP4).hexdigest()
CREDIT = "Widget and its logo belong to Example Org. Shown only to identify the project. homelab-next is not affiliated with or endorsed by it."


def write(root: Path, rel: str, text: str | bytes) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text if isinstance(text, bytes) else text.encode())


def entry(vid, module=None, **kw):
    e = {
        "id": vid,
        "asset": f"{vid}.mp4",
        "module": module,
        "title": f"video {vid}",
        "description": "what it shows",
        "seconds": 74.9,
        "bytes": len(MP4),
        "sha256": SHA,
        "chapters": [{"at": "0:00", "title": "Start"}, {"at": "0:24", "title": "Middle"}],
        "youtube": "",
    }
    e.update(kw)
    return e


def videos(root: Path, *entries) -> None:
    write(
        root,
        "docs/site/videos.yml",
        yaml.safe_dump({"release": "media-test", "videos": list(entries)}),
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    write(r, "OVERVIEW.md", "# Overview\n\nWhat it is. See [the docs](docs/README.md).\n")
    write(
        r, "docs/README.md", "---\nsummary: Docs home.\n---\n# Docs home\n\n[a](a.md) and [[a]].\n"
    )
    write(r, "docs/a.md", "# Page A\n\nText. [home](README.md#docs-home)\n\n## Section\n")
    write(
        r,
        "modules/README.md",
        "# Modules\n\n## Data\n\n| m |\n|---|\n| [widget](widget/README.md) |\n| [gadget](gadget/README.md) |\n",
    )
    write(
        r,
        "modules/widget/README.md",
        "# Module `widget`\n\nThe widget module. [docs](../../docs/a.md)\n",
    )
    write(r, "modules/gadget/README.md", "# Module `gadget`\n\nThe gadget module.\n")
    write(r, "tools/thing.py", "x = 1\n")
    videos(r, entry("overview"), entry("widget", "widget", credit=CREDIT))
    return r


def build(repo: Path, tmp_path: Path, media: Path | None = None):
    out = tmp_path / "out"
    errors = ds.build_site(repo, out, media)
    return out, errors


def page(out: Path, rel: str) -> str:
    return (out / rel).read_text()


def media_dir(tmp_path: Path, *assets: str, data: bytes = MP4) -> Path:
    m = tmp_path / "media"
    for a in assets:
        write(m, a, data)
    return m


# --- the pages ------------------------------------------------------------------------------------


def test_the_site_builds_and_every_page_exists(repo, tmp_path):
    out, errors = build(repo, tmp_path)
    assert errors == []
    for rel in (
        "index.html",
        "docs/index.html",
        "docs/a.html",
        "modules/index.html",
        "modules/widget/index.html",
        "modules/gadget/index.html",
        "assets/style.css",
        "search-index.json",
    ):
        assert (out / rel).is_file(), rel
    assert "Page A" in page(out, "docs/a.html")
    assert '<meta name="description" content="Docs home.">' in page(out, "docs/index.html")
    # internal links between pages are relative links to the built pages
    assert 'href="../../docs/a.html"' in page(out, "modules/widget/index.html")
    assert 'href="docs/index.html"' in page(out, "index.html")


def test_a_link_to_a_file_or_folder_of_the_repository_points_at_github(repo, tmp_path):
    write(
        repo,
        "docs/a.md",
        "# A\n\n[code](../tools/thing.py#L1), [dir](../tools/), [readme](../modules/widget/README.md)\n",
    )
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "docs/a.html")
    assert f'href="{ds.REPO_URL}/blob/main/tools/thing.py#L1"' in html
    assert f'href="{ds.REPO_URL}/tree/main/tools"' in html
    assert 'href="../modules/widget/index.html"' in html


def test_a_broken_link_fails_the_build_and_all_problems_are_listed(repo, tmp_path):
    write(
        repo,
        "docs/a.md",
        "# A\n\n[x](missing.md) [y](a.md#no-such-heading) [z](../nowhere/file.py)\n",
    )
    _, errors = build(repo, tmp_path)
    text = "\n".join(errors)
    assert "broken link missing.md" in text
    assert "no such heading" in text
    assert "../nowhere/file.py" in text
    assert len(errors) == 3


def test_a_link_out_of_the_repository_or_with_an_odd_scheme_fails(repo, tmp_path):
    write(
        repo,
        "docs/a.md",
        "# A\n\n[x](../../outside.md) [y](ftp://host/file) [z](/abs.md) [j](javascript:alert(1))\n",
    )
    _out, errors = build(repo, tmp_path)
    assert len(errors) == 3


def test_headings_get_github_anchors_and_same_page_anchors_are_checked(repo, tmp_path):
    write(repo, "docs/a.md", "# A\n\n## The `x` step: 1\n\n[ok](#the-x-step-1) [bad](#nope)\n")
    _, errors = build(repo, tmp_path)
    assert len(errors) == 1 and "#nope" in errors[0]


def test_an_image_is_copied_into_the_site(repo, tmp_path):
    write(repo, "docs/img/p.svg", "<svg xmlns='http://www.w3.org/2000/svg'/>")
    write(repo, "docs/a.md", "# A\n\n![pic](img/p.svg)\n")
    out, errors = build(repo, tmp_path)
    assert errors == []
    assert 'src="img/p.svg"' in page(out, "docs/a.html")
    assert (out / "docs/img/p.svg").is_file()


def test_raw_html_keeps_details_and_drops_the_rest(repo, tmp_path):
    write(
        repo,
        "docs/a.md",
        "# A\n\n<!-- comment -->\n\n<details><summary>More</summary>\n\nbody\n\n</details>\n\n<script>alert(1)</script>\n",
    )
    out, errors = build(repo, tmp_path)
    html = page(out, "docs/a.html")
    assert errors == [] and "<details><summary>More</summary>" in html
    assert "<script>alert" not in html and "comment" not in html


def test_the_output_folder_is_only_replaced_when_an_earlier_build_made_it(repo, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "mine.txt").write_text("keep")
    with pytest.raises(SystemExit):
        ds.build_site(repo, out)
    assert (out / "mine.txt").read_text() == "keep"
    (out / "mine.txt").unlink()
    assert ds.build_site(repo, out) == []
    assert ds.build_site(repo, out) == []  # a second build replaces the first


# --- wiki-links -----------------------------------------------------------------------------------


def test_wiki_links_become_links_and_none_shows_raw(repo, tmp_path):
    write(
        repo,
        "docs/a.md",
        "# A\n\n## Section\n\n[[README]], [[README|home page]], [[a#Section|sec]], and in a table:\n\n| x |\n|---|\n| [[README\\|cell]] |\n\n`[[code]]` stays\n\n```\n[[fence]]\n```\n",
    )
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "docs/a.html")
    assert '<a href="index.html">home page</a>' in html
    assert '<a href="index.html">cell</a>' in html
    assert '<a href="a.html#section">sec</a>' in html
    assert "<code>[[code]]</code>" in html and "[[fence]]" in html
    assert not re.search(r"\[\[(README|a)", html)


def test_a_wiki_link_repeating_the_markdown_link_before_it_is_dropped(repo, tmp_path):
    write(
        repo,
        "docs/a.md",
        "# A\n\n- [home](README.md) ([[README|home]]) and [other](README.md) ([[a]])\n",
    )
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "docs/a.html")
    assert html.count(">home</a>") == 1
    assert "(<a" in html  # the second pair names another page, so it stays as a link


def test_a_wiki_link_to_no_page_fails_the_build(repo, tmp_path):
    write(repo, "docs/a.md", "# A\n\n[[no-such-page]] and ![[embed]]\n")
    _, errors = build(repo, tmp_path)
    assert any("no-such-page" in e and "names no page" in e for e in errors)
    assert any("embed" in e for e in errors)


def test_a_wiki_link_names_a_record_by_its_bare_file_name(repo, tmp_path):
    write(repo, "examples/rec/0192-aaaa.md", "# Record\n")
    write(repo, "docs/a.md", "# A\n\n[[0192-aaaa|the record]]\n")
    out, errors = build(repo, tmp_path)
    assert errors == []
    assert f"{ds.REPO_URL}/blob/main/examples/rec/0192-aaaa.md" in page(out, "docs/a.html")


# --- videos ---------------------------------------------------------------------------------------


def test_without_media_a_module_page_shows_a_note_not_a_player(repo, tmp_path):
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert "<video" not in html and "video-missing" in html
    assert "Start" in html and "0:24" in html  # the chapter list is there


def test_with_media_the_player_has_controls_and_metadata_preload(repo, tmp_path):
    out, errors = build(repo, tmp_path, media_dir(tmp_path, "overview.mp4", "widget.mp4"))
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert 'controls preload="metadata" src="../../media/widget.mp4"' in html
    assert 'data-seek="24"' in html
    assert (out / "media/widget.mp4").read_bytes() == MP4
    assert 'src="media/overview.mp4"' in page(out, "index.html")


def test_a_module_with_no_entry_gets_no_player_and_no_error(repo, tmp_path):
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/gadget/index.html")
    assert "<video" not in html and "video-missing" not in html and 'class="video"' not in html


def test_an_entry_whose_module_readme_is_gone_fails_the_build(repo, tmp_path):
    videos(repo, entry("overview"), entry("ghost", "ghost"))
    _, errors = build(repo, tmp_path)
    assert errors == [
        "docs/site/videos.yml: video ghost is for module ghost, which has no README.md"
    ]


def test_the_overview_page_plays_the_main_videos_before_the_text(repo, tmp_path):
    videos(repo, entry("overview"), entry("overview-sample", title="in one minute", chapters=[]))
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "index.html")
    assert html.index("video overview") < html.index("What it is.")
    assert "in one minute" in html


@pytest.mark.parametrize(
    ("widget", "needle"),
    [
        (None, "widget.mp4 is missing"),
        (MP4 + b"x", "bytes, videos.yml says"),
        (MP4[:-1] + b"!", "sha256 mismatch"),
    ],
)
def test_media_that_is_not_what_videos_yml_records_fails_the_build(repo, tmp_path, widget, needle):
    media = media_dir(tmp_path, "overview.mp4")
    if widget is not None:
        write(media, "widget.mp4", widget)
    _, errors = build(repo, tmp_path, media)
    assert any(needle in e for e in errors), errors


def test_a_sha256_mismatch_of_the_same_size_is_caught(repo, tmp_path):
    media = media_dir(tmp_path, "widget.mp4", data=MP4[:-1] + b"!")
    write(media, "overview.mp4", MP4)
    errors = ds.check_media(media, ds.load_videos(repo, [])[1])
    assert errors == ["media: widget.mp4 sha256 mismatch (not the file videos.yml records)"]


def test_the_youtube_link_shows_only_when_filled(repo, tmp_path):
    out, _ = build(repo, tmp_path)
    assert "Watch on YouTube" not in page(out, "modules/widget/index.html")
    videos(
        repo,
        entry("overview"),
        entry("widget", "widget", youtube="https://www.youtube.com/watch?v=abc123"),
    )
    out2, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out2, "modules/widget/index.html")
    assert html.count("Watch on YouTube") == 1
    assert 'href="https://www.youtube.com/watch?v=abc123"' in html


@pytest.mark.parametrize(
    "bad",
    [
        {"youtube": "http://evil.example/x"},
        {"sha256": "ABC"},
        {"asset": "../x.mp4"},
        {"chapters": [{"at": "0:30", "title": "a"}, {"at": "0:10", "title": "b"}]},
        {"chapters": [{"at": "9:00", "title": "past the end"}]},
    ],
)
def test_a_malformed_video_entry_fails_the_build(repo, tmp_path, bad):
    videos(repo, entry("overview"), entry("widget", "widget", **bad))
    _, errors = build(repo, tmp_path)
    assert len(errors) == 1 and errors[0].startswith("docs/site/videos.yml: entry 2 (widget)")


def test_a_repeated_id_or_asset_fails(repo, tmp_path):
    videos(repo, entry("widget", "widget"), entry("widget", "widget"))
    _, errors = build(repo, tmp_path)
    assert errors and "repeats" in errors[0]


# --- logos and credits ----------------------------------------------------------------------------

LOGO_SVG = b"<svg xmlns='http://www.w3.org/2000/svg' width='10' height='10'/>"


def add_logo(repo: Path, **over) -> None:
    sha = hashlib.sha256(LOGO_SVG).hexdigest()
    meta = {
        "project": "Widget",
        "link": "https://widget.example.com",
        "status": "credited",
        "credit": "Widget and its logo belong to Example Org.",
        "disclaimer": "Shown only to identify the project. No endorsement implied.",
        "files": [{"file": "logo.svg", "source": "https://example.com/logo.svg", "sha256": sha}],
    }
    meta.update(over)
    write(repo, "modules/widget/logo/logo.svg", LOGO_SVG)
    write(repo, "modules/widget/logo/logo.yml", yaml.safe_dump(meta))


def test_a_module_page_shows_its_logo_credit_and_disclaimer_when_the_logo_folder_exists(
    repo, tmp_path
):
    add_logo(repo)
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert '<a class="brand-logo" href="https://widget.example.com"' in html
    assert 'src="logo/logo.svg"' in html
    assert (
        "Widget and its logo belong to Example Org. Shown only to identify the project. No endorsement implied."
        in html
    )
    assert (out / "modules/widget/logo/logo.svg").read_bytes() == LOGO_SVG  # byte for byte
    # logo and credit sit under the title and before the video and the README text
    assert html.index("brand-logo") < html.index('class="video"') < html.index("The widget module")


def test_without_a_logo_folder_the_page_has_no_logo_and_is_no_error(repo, tmp_path):
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert "brand-logo" not in html and "<img" not in html
    # the name-only credit from the video entry is shown under the title
    assert html.count(CREDIT) == 2  # under the title and under the video
    assert "logo" not in page(out, "modules/gadget/index.html").replace("homelab-next", "")


def test_a_readme_that_already_opens_with_the_logo_and_credit_is_not_doubled(repo, tmp_path):
    add_logo(repo)
    write(
        repo,
        "modules/widget/README.md",
        "# Module `widget`\n\n[![Widget](logo/logo.svg)](https://widget.example.com)\n\n"
        "Widget and its logo belong to Example Org. Shown only to identify the project. No endorsement implied.\n\n"
        "The widget module body.\n",
    )
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert html.count("belong to Example Org") == 2  # the README's, then the credit under the video
    assert html.count("logo/logo.svg") == 1
    # the video comes after the README's own logo and credit, before its text
    assert (
        html.index("logo/logo.svg")
        < html.index('class="video"')
        < html.index("The widget module body")
    )


def test_a_logo_folder_without_logo_yml_fails_the_build(repo, tmp_path):
    write(repo, "modules/widget/logo/logo.svg", LOGO_SVG)
    _, errors = build(repo, tmp_path)
    assert errors == [
        "modules/widget/logo: logo.yml is missing (a logo is never shown without its credit)"
    ]


def test_a_logo_whose_sha256_differs_or_whose_fields_are_missing_fails(repo, tmp_path):
    add_logo(repo, files=[{"file": "logo.svg", "sha256": "0" * 64}])
    _, errors = build(repo, tmp_path)
    assert errors == ["modules/widget/logo/logo.svg: sha256 differs from logo.yml"]
    add_logo(repo, credit="")
    _, errors = build(repo, tmp_path)
    assert errors == ["modules/widget/logo/logo.yml: missing field(s) credit"]


# --- credits page and footer ----------------------------------------------------------------------


def test_trademarks_md_becomes_the_credits_page_and_the_footer_links_it(repo, tmp_path):
    write(
        repo,
        "TRADEMARKS.md",
        "# Third-party names and logos\n\n| m | credit |\n|---|---|\n| [widget](modules/widget/logo/logo.yml) | x |\n| [r](modules/widget/README.md) | y |\n",
    )
    write(repo, "modules/widget/logo/logo.yml", "project: x\n")  # a file to link to, not built here
    write(repo, "docs/a.md", "# A\n\nsee [credits](../TRADEMARKS.md)\n")
    # the folder holds an incomplete logo.yml, so only the page's own links are checked here
    (repo / "modules/widget/logo").rename(repo / "modules/widget/lg")
    write(
        repo,
        "TRADEMARKS.md",
        "# Third-party names and logos\n\n[r](modules/widget/README.md) [file](modules/widget/lg/logo.yml)\n",
    )
    out, errors = build(repo, tmp_path)
    assert errors == []
    assert "Third-party names and logos" in page(out, "credits.html")
    assert 'href="../credits.html"' in page(out, "docs/a.html")
    assert 'href="../credits.html">credits and trademarks</a>' in page(out, "docs/a.html")
    assert f"{ds.REPO_URL}/blob/main/modules/widget/lg/logo.yml" in page(out, "credits.html")


def test_without_trademarks_md_there_is_no_credits_page_footer_link_or_error(repo, tmp_path):
    out, errors = build(repo, tmp_path)
    assert errors == []
    assert not (out / "credits.html").exists()
    assert "credits and trademarks" not in page(out, "index.html")


def test_a_link_to_trademarks_md_when_it_does_not_exist_is_broken(repo, tmp_path):
    write(repo, "docs/a.md", "# A\n\n[credits](../TRADEMARKS.md)\n")
    _, errors = build(repo, tmp_path)
    assert len(errors) == 1 and "TRADEMARKS.md" in errors[0]


# --- navigation, search, command line -------------------------------------------------------------


def test_the_nav_groups_modules_as_modules_readme_does_and_marks_the_current_page(repo, tmp_path):
    out, _ = build(repo, tmp_path)
    html = page(out, "modules/widget/index.html")
    assert "<summary>Data</summary>" in html
    assert 'aria-current="page">widget</a>' in html


def test_the_search_index_lists_every_page(repo, tmp_path):
    import json

    out, _ = build(repo, tmp_path)
    urls = {p["u"] for p in json.loads(page(out, "search-index.json"))}
    assert {"index.html", "docs/a.html", "modules/widget/index.html"} <= urls


def test_main_exit_codes_and_verify_media(repo, tmp_path, capsys):
    out = tmp_path / "o"
    assert ds.main(["build", "--root", str(repo), "--out", str(out)]) == 0
    media = media_dir(tmp_path, "overview.mp4", "widget.mp4")
    assert ds.main(["verify-media", "--root", str(repo), str(media)]) == 0
    (media / "widget.mp4").write_bytes(b"other")
    assert ds.main(["verify-media", "--root", str(repo), str(media)]) == 1
    assert "docs-site: FAILED" in capsys.readouterr().err
    write(repo, "docs/a.md", "# A\n\n[x](missing.md)\n")
    assert ds.main(["build", "--root", str(repo), "--out", str(tmp_path / "o2")]) == 1


# --- this repository ------------------------------------------------------------------------------


@pytest.mark.static
def test_this_repositorys_videos_yml_is_well_formed():
    errors: list[str] = []
    release, vids = ds.load_videos(ROOT, errors)
    assert errors == [] and release
    assert len({v.asset for v in vids}) == len(vids)
    modules = {p.parent.name for p in (ROOT / "modules").glob("*/README.md")}
    assert all(v.module in modules for v in vids if v.module)
    assert [v.id for v in vids if v.module is None] == [
        "overview",
        "overview-sample",
        "loops",
        "defense-in-depth",
    ]
    assert all(v.credit == "" or "not affiliated with or endorsed by" in v.credit for v in vids)


@pytest.mark.static
def test_this_repository_builds_with_no_broken_link_and_no_raw_wiki_link(tmp_path):
    out = tmp_path / "site"
    assert ds.build_site(ROOT, out) == []
    raw = [
        p.relative_to(out).as_posix()
        for p in out.rglob("*.html")
        if re.search(
            r"\[\[[^\]]*\]\]", re.sub(r"<(pre|code)\b.*?</\1>", "", p.read_text(), flags=re.S)
        )
    ]
    assert raw == []
    assert not list(out.rglob("*.mp4"))  # no video, and none is ever in git


# --- the logo branch's READMEs: raw HTML, themed and white-only artwork ----------------------------

CREDIT_LINE = "Widget and its logo belong to Example Org."
DISCLAIMER = "Shown only to identify the project. No endorsement implied."


def logo_files(repo: Path, mid: str, names: list[str], **over) -> None:
    files = []
    for n in names:
        data = LOGO_SVG + n.encode()  # distinct bytes per file
        write(repo, f"modules/{mid}/logo/{n}", data)
        files.append({"file": n, "sha256": hashlib.sha256(data).hexdigest()})
    meta = {
        "project": "Widget",
        "link": "https://widget.example.com",
        "credit": CREDIT_LINE,
        "disclaimer": DISCLAIMER,
        "files": files,
    }
    meta.update(over)
    write(repo, f"modules/{mid}/logo/logo.yml", yaml.safe_dump(meta))


HTML_README = (
    "# widget: the provider\n\n"
    '<a href="https://widget.example.com"><img src="logo/logo.png" alt="Widget logo" height="48"></a>\n\n'
    f"<sub>{CREDIT_LINE} {DISCLAIMER}</sub>\n\n"
    "The widget module body.\n"
)


def test_a_readme_that_opens_with_raw_logo_html_shows_the_logo_and_credit_once(repo, tmp_path):
    logo_files(repo, "widget", ["logo.png"])
    write(repo, "modules/widget/README.md", HTML_README)
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert "&lt;" not in html  # no escaped tag is visible
    assert (
        '<a href="https://widget.example.com" rel="noopener"><img src="logo/logo.png" alt="Widget logo" height="48"></a>'
        in html
    )
    assert html.count("logo/logo.png") == 1 and html.count(DISCLAIMER) == 1
    assert html.count(f"{CREDIT_LINE} {DISCLAIMER}") == 1  # the video entry's own credit differs
    assert (out / "modules/widget/logo/logo.png").is_file()
    assert (
        html.index("logo/logo.png")
        < html.index('class="video"')
        < html.index("The widget module body")
    )


def test_a_picture_with_a_dark_source_is_kept(repo, tmp_path):
    logo_files(repo, "widget", ["logo-light.svg", "logo-dark.svg"])
    write(
        repo,
        "modules/widget/README.md",
        "# widget\n\n"
        '<a href="https://widget.example.com"><picture><source media="(prefers-color-scheme: dark)" srcset="logo/logo-dark.svg"><img src="logo/logo-light.svg" alt="Widget logo" height="48"></picture></a>\n\n'
        f"<sub>{CREDIT_LINE} {DISCLAIMER}</sub>\n\nBody.\n",
    )
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert '<source media="(prefers-color-scheme: dark)" srcset="logo/logo-dark.svg">' in html
    assert html.count("<img") == 1 and "&lt;" not in html
    assert (out / "modules/widget/logo/logo-dark.svg").is_file()


def test_themed_logo_files_get_a_light_image_and_a_dark_twin_on_the_site_block(repo, tmp_path):
    logo_files(
        repo, "widget", ["logo-light.svg", "logo-dark.svg", "icon-light.svg", "icon-dark.svg"]
    )
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert 'srcset="logo/logo-dark.svg"' in html and 'src="logo/logo-light.svg"' in html
    assert "icon-" not in html
    assert (out / "modules/widget/logo/logo-light.svg").read_bytes() == (
        repo / "modules/widget/logo/logo-light.svg"
    ).read_bytes()


def test_themed_logo_with_only_a_light_file_shows_it_without_a_picture(repo, tmp_path):
    logo_files(repo, "widget", ["icon-light.svg"])
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert 'src="logo/icon-light.svg"' in html and "<picture>" not in html


def test_white_only_artwork_shows_no_image_but_keeps_credit_and_disclaimer(repo, tmp_path):
    logo_files(repo, "widget", ["logo-white.png"], note="White artwork only.")
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/widget/index.html")
    assert "<img" not in html and "brand-logo" not in html
    assert f"{CREDIT_LINE} {DISCLAIMER}" in html
    assert not (out / "modules/widget/logo/logo-white.png").exists()


def test_the_modules_index_keeps_the_small_logos_in_its_table(repo, tmp_path):
    logo_files(repo, "widget", ["icon.svg"])
    write(
        repo,
        "modules/README.md",
        "# Modules\n\n## Data\n\n| Module | What |\n|---|---|\n"
        '| <a href="https://widget.example.com"><img src="widget/logo/icon.svg" alt="Widget logo" height="20"></a> [widget](widget/README.md) | x |\n'
        "| [gadget](gadget/README.md) | y |\n",
    )
    out, errors = build(repo, tmp_path)
    assert errors == []
    html = page(out, "modules/index.html")
    assert (
        '<img src="widget/logo/icon.svg" alt="Widget logo" height="20">' in html
        and "&lt;" not in html
    )


@pytest.mark.parametrize(
    "raw",
    [
        "<script>alert(1)</script>",
        '<img src="logo/logo.png" alt="x" onerror="alert(1)">',
        '<a href="javascript:alert(1)"><img src="logo/logo.png" alt="x"></a>',
        '<a href="https://widget.example.com" onclick="alert(1)">x</a>',
        '<img src="https://evil.example/x.png" alt="x">',
        '<img src="../../docs/a.md" alt="x">',
        '<img src="/etc/passwd" alt="x">',
        '<img src="logo/logo.png" alt="x" style="position:fixed">',
        '<source media="print" srcset="logo/logo.png">',
    ],
)
def test_raw_html_beyond_the_logo_markup_stays_inert(repo, tmp_path, raw):
    logo_files(repo, "widget", ["logo.png"])
    write(repo, "modules/widget/README.md", f"# widget\n\n{raw}\n\nBody. {raw}\n")
    out, _ = build(repo, tmp_path)
    html = page(out, "modules/widget/index.html")
    body = html[html.index("<article>") : html.index("</article>")]
    assert "<script" not in body and "onerror" not in re.sub(r"&lt;.*?&gt;", "", body)
    assert "onclick" not in re.sub(r"&lt;.*?&gt;", "", body)
    assert "javascript:" not in re.sub(r"&lt;.*?&gt;", "", body)
    assert not re.search(r"<(img|source)\b[^>]*(evil|passwd|style=|print)", body)
    assert not re.search(r"<a [^>]*javascript", body)


def test_a_logo_image_that_is_not_in_the_logo_folder_is_missing_is_an_error(repo, tmp_path):
    logo_files(repo, "widget", ["logo.png"])
    write(
        repo,
        "modules/widget/README.md",
        '# widget\n\n<img src="logo/absent.png" alt="x" height="20">\n',
    )
    _, errors = build(repo, tmp_path)
    assert any("absent.png" in e for e in errors)
