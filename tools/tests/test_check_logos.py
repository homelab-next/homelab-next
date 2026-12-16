# SPDX-License-Identifier: Apache-2.0
"""tools/check_logos.py: third-party logos are listed, unmodified, credited and named in TRADEMARKS.md.

The synthetic tree is one module with one logo (`widget`), one name-only module (`gadget`) and the
index README; each failing case changes one thing in it and expects exactly that finding.
"""

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_logos as cl

PNG = b"\x89PNG\r\n\x1a\n\x00 not really an image\r\n"  # CRLF and NUL: bytes a text filter would touch
CREDIT = "Widget and its logo belong to Example Widgets."
DISCLAIMER = "Shown only to identify the project. No endorsement implied."
GADGET_CREDIT = "The Gadget name belongs to Example Gadgets."


def logo_yml(sha: str, drop: str | None = None, extra_file: str = "") -> str:
    lines = {
        "project": 'project: "Widget"',
        "link": "link: https://widget.example",
        "status": "status: credited",
        "licence": 'licence: "none stated"',
        "terms": 'terms: "https://widget.example/brand"',
        "basis": 'basis: "Used to identify the project."',
        "credit": f'credit: "{CREDIT}"',
        "disclaimer": f'disclaimer: "{DISCLAIMER}"',
    }
    if drop:
        del lines[drop]
    files = (
        "files:\n  - file: logo.png\n    source: https://widget.example/logo.png\n"
        f"    sha256: {sha}\n" + extra_file
    )
    return "# SPDX-License-Identifier: Apache-2.0\n" + "\n".join(lines.values()) + "\n" + files


TRADEMARKS = f"""# Third-party names and logos

| Module | Product | Credit | Logo |
|---|---|---|---|
| widget | Widget | {CREDIT} | [modules/widget/logo/](modules/widget/logo/logo.yml) |
| gadget | Gadget | {GADGET_CREDIT} | name only |
"""
WIDGET_README = f"""<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `widget`

<a href="https://widget.example"><img src="logo/logo.png" alt="Widget logo" height="48"></a>

<sub>{CREDIT} {DISCLAIMER}</sub>
"""
GADGET_README = f"# Module `gadget`\n\n<sub>{GADGET_CREDIT}</sub>\n"
INDEX = f"""# Modules

| Module | What it does |
|---|---|
| <a href="https://widget.example"><img src="widget/logo/logo.png" alt="Widget logo" height="20"></a> [widget](widget/README.md) | a widget |
| [gadget](gadget/README.md) | a gadget |

{cl.INDEX_LINE}
"""


def make_tree(root: Path, **over) -> Path:
    sha = hashlib.sha256(PNG).hexdigest()
    files = {
        "TRADEMARKS.md": TRADEMARKS,
        "modules/README.md": INDEX,
        "modules/widget/README.md": WIDGET_README,
        "modules/gadget/README.md": GADGET_README,
        "modules/widget/logo/logo.yml": logo_yml(sha),
    }
    files.update(over)
    for rel, text in files.items():
        if text is None:
            continue
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="")
    (root / "modules/widget/logo/logo.png").write_bytes(PNG)
    return root


def findings(root: Path) -> list[str]:
    return cl.problems(root)[0]


def test_a_clean_tree_passes(tmp_path, capsys):
    root = make_tree(tmp_path)
    assert findings(root) == []
    assert cl.main(root) == 0
    assert "1 logo folder(s) clean" in capsys.readouterr().out


def test_the_trademark_table_is_read_by_module():
    rows = cl.trademark_rows(TRADEMARKS)
    assert set(rows) == {"widget", "gadget"} and rows["gadget"]["logo"] == "name only"


def test_a_changed_file_fails_with_both_hashes(tmp_path):
    root = make_tree(tmp_path)
    (root / "modules/widget/logo/logo.png").write_bytes(PNG.replace(b"\r\n", b"\n"))
    [line] = findings(root)
    assert "logo.png: sha256 is" in line and hashlib.sha256(PNG).hexdigest() in line


def test_a_wrong_listed_sha256_fails(tmp_path):
    root = make_tree(tmp_path, **{"modules/widget/logo/logo.yml": logo_yml("a" * 64)})
    [line] = findings(root)
    assert "logo.png: sha256 is" in line and "a" * 64 in line


def test_an_unlisted_file_fails(tmp_path):
    root = make_tree(tmp_path)
    (root / "modules/widget/logo/extra.svg").write_text("<svg/>")
    assert findings(root) == ["modules/widget/logo/extra.svg: not listed in logo.yml"]


def test_a_listed_file_that_is_missing_fails(tmp_path):
    root = make_tree(tmp_path)
    (root / "modules/widget/logo/logo.png").unlink()
    out = findings(root)
    assert "modules/widget/logo/logo.png: listed in logo.yml but missing" in out
    assert len(out) == 3  # and both READMEs show an image that is gone


@pytest.mark.parametrize(
    "field", ["project", "link", "status", "licence", "terms", "basis", "credit", "disclaimer"]
)
def test_a_missing_field_fails(tmp_path, field):
    sha = hashlib.sha256(PNG).hexdigest()
    root = make_tree(tmp_path, **{"modules/widget/logo/logo.yml": logo_yml(sha, drop=field)})
    assert f"modules/widget/logo/logo.yml: missing field {field!r}" in findings(root)


def test_a_missing_files_list_and_a_file_entry_without_a_source_fail(tmp_path):
    sha = hashlib.sha256(PNG).hexdigest()
    text = logo_yml(sha).replace("    source: https://widget.example/logo.png\n", "")
    root = make_tree(tmp_path, **{"modules/widget/logo/logo.yml": text})
    assert "modules/widget/logo/logo.yml: files[0] is missing 'source'" in findings(root)
    bare = "\n".join(ln for ln in logo_yml(sha).splitlines() if not ln.startswith(("files", " ")))
    root = make_tree(tmp_path / "b", **{"modules/widget/logo/logo.yml": bare + "\n"})
    assert "modules/widget/logo/logo.yml: missing field 'files'" in findings(root)


def test_an_unknown_status_and_a_logo_yml_that_is_not_a_mapping_fail(tmp_path):
    sha = hashlib.sha256(PNG).hexdigest()
    text = logo_yml(sha).replace("status: credited", "status: whatever")
    root = make_tree(tmp_path, **{"modules/widget/logo/logo.yml": text})
    assert any("status must be one of" in f for f in findings(root))
    root = make_tree(tmp_path / "b", **{"modules/widget/logo/logo.yml": "- a\n- b\n"})
    assert findings(root) == ["modules/widget/logo/logo.yml: not a YAML mapping"]


def test_a_logo_folder_without_a_logo_yml_fails(tmp_path):
    root = make_tree(tmp_path)
    (root / "modules/gadget/logo").mkdir()
    (root / "modules/gadget/logo/logo.svg").write_text("<svg/>")
    assert findings(root) == ["modules/gadget/logo: logo folder without a logo.yml"]


def test_a_module_missing_from_trademarks_fails(tmp_path):
    only_gadget = TRADEMARKS.replace(TRADEMARKS.splitlines()[4] + "\n", "")
    root = make_tree(tmp_path, **{"TRADEMARKS.md": only_gadget})
    assert "TRADEMARKS.md: no row for module 'widget', which has a logo.yml" in findings(root)


def test_a_trademarks_row_that_disagrees_with_logo_yml_fails(tmp_path):
    other = TRADEMARKS.replace("belong to Example Widgets", "belong to someone else")
    root = make_tree(tmp_path, **{"TRADEMARKS.md": other})
    assert "TRADEMARKS.md: row 'widget' credit differs from logo.yml's" in findings(root)
    other = TRADEMARKS.replace("| Widget |", "| Widgets |")
    root = make_tree(tmp_path / "b", **{"TRADEMARKS.md": other})
    assert "TRADEMARKS.md: row 'widget' product differs from logo.yml's project" in findings(root)


def test_a_name_only_row_with_a_logo_folder_fails(tmp_path):
    other = TRADEMARKS.replace("[modules/widget/logo/](modules/widget/logo/logo.yml)", "name only")
    root = make_tree(tmp_path, **{"TRADEMARKS.md": other})
    assert any("says name only but modules/widget/logo exists" in f for f in findings(root))


def test_a_logo_row_without_its_folder_fails(tmp_path):
    other = TRADEMARKS.replace(
        "| name only |", "| [modules/gadget/logo/](modules/gadget/logo/logo.yml) |"
    )
    root = make_tree(tmp_path, **{"TRADEMARKS.md": other})
    assert any(
        "links a logo but modules/gadget/logo/logo.yml is missing" in f for f in findings(root)
    )


def test_a_readme_that_shows_a_logo_without_its_credit_fails(tmp_path):
    bare = WIDGET_README.replace(f"<sub>{CREDIT} {DISCLAIMER}</sub>\n", "")
    root = make_tree(tmp_path, **{"modules/widget/README.md": bare})
    out = findings(root)
    assert any("does not show the credit line" in f for f in out)
    assert any("does not show the disclaimer" in f for f in out)


def test_a_readme_that_shows_a_logo_without_the_disclaimer_fails(tmp_path):
    readme = WIDGET_README.replace(" " + DISCLAIMER, "")
    root = make_tree(tmp_path, **{"modules/widget/README.md": readme})
    assert [f for f in findings(root) if "disclaimer" in f]


def test_a_name_only_module_readme_needs_its_credit_line(tmp_path):
    root = make_tree(tmp_path, **{"modules/gadget/README.md": "# Module `gadget`\n"})
    assert findings(root) == [
        f"modules/gadget/README.md: does not show the credit line: {GADGET_CREDIT}"
    ]


def test_a_missing_readme_fails(tmp_path):
    root = make_tree(tmp_path)
    (root / "modules/gadget/README.md").unlink()
    assert findings(root) == ["modules/gadget/README.md: missing (it must carry the credit line)"]


def test_a_readme_image_that_does_not_exist_fails(tmp_path):
    readme = WIDGET_README.replace("logo/logo.png", "logo/gone.png")
    root = make_tree(tmp_path, **{"modules/widget/README.md": readme})
    assert findings(root) == ["modules/widget/README.md: shows logo/gone.png, which does not exist"]


def test_the_index_that_shows_logos_needs_the_ownership_line(tmp_path):
    root = make_tree(tmp_path, **{"modules/README.md": INDEX.replace(cl.INDEX_LINE, "")})
    assert findings(root) == [f"modules/README.md: shows logos but not the line: {cl.INDEX_LINE}"]


def test_an_index_image_that_does_not_exist_fails(tmp_path):
    root = make_tree(
        tmp_path,
        **{"modules/README.md": INDEX.replace("widget/logo/logo.png", "widget/logo/x.png")},
    )
    assert findings(root) == ["modules/README.md: shows widget/logo/x.png, which does not exist"]


def test_main_exits_1_on_a_finding_and_2_when_the_tree_cannot_be_read(tmp_path, capsys):
    root = make_tree(tmp_path)
    (root / "modules/widget/logo/extra.svg").write_text("<svg/>")
    assert cl.main(root) == 1
    assert "not listed in logo.yml" in capsys.readouterr().out
    assert cl.main(tmp_path / "nowhere") == 2


def _git(repo: Path, *args: str, config: tuple[str, ...] = ()) -> bytes:
    import subprocess

    env = {
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "PATH": "/usr/bin:/bin",
    }
    cmd = ["git", "-C", str(repo)]
    for c in config:
        cmd += ["-c", c]
    return subprocess.run([*cmd, *args], capture_output=True, check=True, env=env).stdout


def test_git_stores_a_logo_byte_for_byte_whatever_the_line_ending_setting(tmp_path):
    """The repository's .gitattributes keeps CRLF and NUL bytes of a logo under modules/*/logo/."""
    root = Path(__file__).resolve().parents[2]
    (tmp_path / ".gitattributes").write_bytes((root / ".gitattributes").read_bytes())
    svg = b"<svg>\r\n</svg>\r\n"
    (tmp_path / "modules/widget/logo").mkdir(parents=True)
    (tmp_path / "modules/widget/logo/logo.svg").write_bytes(svg)
    (tmp_path / "modules/widget/logo/logo.png").write_bytes(PNG)
    (tmp_path / "other.svg").write_bytes(svg)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".", config=("core.autocrlf=true",))
    assert _git(tmp_path, "cat-file", "blob", ":modules/widget/logo/logo.svg") == svg
    assert _git(tmp_path, "cat-file", "blob", ":modules/widget/logo/logo.png") == PNG
    # the control: without the attribute, the same setting does rewrite a text file's line endings
    assert _git(tmp_path, "cat-file", "blob", ":other.svg") != svg


@pytest.mark.static
def test_the_repository_marks_logo_files_as_not_text():
    root = Path(__file__).resolve().parents[2]
    out = _git(root, "check-attr", "text", "--", "modules/media/logo/logo.svg").decode()
    assert out.strip().endswith("text: unset"), out


@pytest.mark.static
def test_the_repository_logos_pass_the_check():
    root = Path(__file__).resolve().parents[2]
    found, count = cl.problems(root)
    assert found == [] and count > 0
