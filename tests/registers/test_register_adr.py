# SPDX-License-Identifier: Apache-2.0
"""``hnx registers adr``: accepted and built are two questions, and an unanswered one stays open."""

import json
from pathlib import Path

import pytest
import yaml

from homelabnext.registers import RegisterError
from homelabnext.registers.__main__ import main
from homelabnext.registers.adr import adr_index, read_adr

ROOT = Path(__file__).resolve().parents[2]
TABLE = """
### Status of the build (2026-01-20)

| Step | State |
|---|---|
| 1 The door | Built |
| 2 The window | Built, with gaps: no glass |
| 3 The lamp | Built another way: a \\| b |
| 4 The bell | Not built |
| 5 The step | Built in part |
| 6 The rail | Built another way. Not built: its end |

Text after it.
"""


def page(
    root, number, front="", status="accepted (by the owner, 2026-01-05)", tail="", name="door"
):
    root.mkdir(exist_ok=True)
    path = root / f"{number:04d}-{name}.md"
    path.write_text(
        f"---\nsummary: What was decided.\n{front}---\n# ADR-{number:04d}: The `door`\n\n"
        f"- **Status:** {status}\n- **Date:** 2026-01-02\n"
        "- **Related:** ADR-0002 (the key),\n  ADR-0009\n- **Amends:** ADR-0004\n\n"
        f"## Context\n\n- **Status:** not this one\n{tail}",
        encoding="utf-8",
    )
    return path


def test_what_nobody_wrote_down_is_null_even_when_the_text_says_built(tmp_path):
    status = "accepted (by the owner, 2026-01-05; all of it\n  is built)"
    entry, problems = read_adr(page(tmp_path / "a", 1, status=status))
    assert (entry["build"], entry["build_done"], entry["build_total"]) == (None, None, None)
    assert entry["status"] == "accepted" and entry["date"] == "2026-01-05" and not problems
    assert entry["status_text"].endswith("all of it is built)") and entry["title"] == "The door"
    assert entry["related"] == [2, 4, 9] and entry["summary"] == "What was decided."


def test_the_two_numbers_are_the_rows_of_the_table(tmp_path):
    front = "build: partly\nbuild_done: 2\nbuild_total: 6\n"
    entry, problems = read_adr(page(tmp_path / "a", 1, front, tail=TABLE))
    assert not problems and entry["build_as_of"] == "2026-01-20"
    assert (entry["build"], entry["build_done"], entry["build_total"]) == ("partly", 2, 6)


def test_a_dropped_row_is_not_one_of_the_rows(tmp_path):
    tail = TABLE.replace("| 4 The bell | Not built |", "| 4 The bell | Dropped: not needed |")
    front = "build: partly\nbuild_done: 2\nbuild_total: 5\n"
    entry, problems = read_adr(page(tmp_path / "a", 1, front, tail=tail))
    assert not problems and (entry["build_done"], entry["build_total"]) == (2, 5)


def test_a_page_whose_other_rows_are_all_built_may_say_built(tmp_path):
    tail = (
        "\n### Status of the build\n\n| Step | State |\n|---|---|\n"
        "| 1 | Built |\n| 2 | Built; dropped: its second half |\n| 3 | Dropped (2026-01-20) |\n"
    )
    front = "build: built\nbuild_done: 2\nbuild_total: 2\n"
    entry, problems = read_adr(page(tmp_path / "a", 1, front, tail=tail))
    assert not problems and entry["build"] == "built"


def test_a_table_in_which_every_row_is_dropped_is_not_built(tmp_path):
    tail = "\n### Status of the build\n\n| Step | State |\n|---|---|\n| 1 | Dropped |\n"
    for front in ("build: built\n", "build: built\nbuild_done: 0\nbuild_total: 0\n", ""):
        entry, problems = read_adr(page(tmp_path / "a", 1, front, tail=tail))
        assert entry["build"] is None and len(problems) == 1, front
    front = "build: not_needed\n"
    assert "every row" in read_adr(page(tmp_path / "a", 1, front, tail=tail))[1][0]


@pytest.mark.parametrize(
    ("front", "tail", "says"),
    [
        ("build: partly\nbuild_done: 3\nbuild_total: 6\n", TABLE, "2 of 6 rows built"),
        ("", TABLE, "say nothing"),
        ("build: partly\nbuild_done: 1\nbuild_total: 1000\n", "", "up to 999"),
        ("build: built\nbuild: none\n", "", "front matter does not read"),
        ("build: done\n", "", "not one of none, partly"),
        ("build: true\n", "", "not one of none, partly"),
        ("build: partly\nbuild_done: 1\n", "", "two whole numbers"),
        ("build: partly\nbuild_done: yes\nbuild_total: 4\n", "", "two whole numbers"),
        ("build_done: 1\nbuild_total: 4\n", "", "needs a build"),
        ("build: partly\nbuild_done: 5\nbuild_total: 4\n", "", "at most build_total"),
        ("build: built\nbuild_done: 1\nbuild_total: 4\n", "", "'built' with 1 of 4"),
        ("build: partly\nbuild_done: 4\nbuild_total: 4\n", "", "'partly' with 4 of 4"),
        ("build: none\nbuild_done: 1\nbuild_total: 4\n", "", "'none' with 1 of 4"),
        ("build: none\n", "\n### Status of the build\n\nSoon.\n\n## Next\n", "has no table"),
    ],
)
def test_a_build_that_does_not_fit_is_a_problem(tmp_path, front, tail, says):
    entry, problems = read_adr(page(tmp_path / "a", 1, front, tail=tail))
    # what does not fit is not passed on either, not even where nobody runs the check
    assert [entry[k] for k in entry if k.startswith("build")] == [None] * 4
    assert len(problems) == 1 and says in problems[0] and problems[0].startswith("0001-door.md: ")


def test_a_page_of_an_open_pull_request_is_added_and_marked(tmp_path):
    page(tmp_path / "main", 1)
    page(tmp_path / "pull", 1, status="proposed")  # main has it: main's text counts
    page(tmp_path / "pull", 2, status="proposed", name="lamp")
    page(tmp_path / "other", 2, status="so so", name="bell")  # two of them took the same number
    document, problems = adr_index(
        tmp_path / "main", [(41, tmp_path / "pull"), (42, tmp_path / "other")]
    )
    got = [(e["number"], e["status"], e["pull_request"]) for e in document["decisions"]]
    assert got == [(1, "accepted", None), (2, "proposed", 41), (2, None, 42)]
    assert len(problems) == 1 and problems[0].startswith(
        "pull request 42: 0002-bell.md: its status"
    )


def test_nobody_has_read_the_pages_of_a_pull_request(tmp_path, capsys):
    """A stranger may open one: nothing in it is followed, trusted or able to stop main's list."""
    jsonschema = pytest.importorskip("jsonschema")
    main_dir, pull = tmp_path / "main", tmp_path / "pull"
    page(main_dir, 1)
    page(pull, 2, name="link")
    (tmp_path / "private.md").write_text("A private line.\n", encoding="utf-8")
    (pull / "0003-link.md").symlink_to(tmp_path / "private.md")
    (pull / "0004-latin.md").write_bytes(b"# ADR-0004: caf\xe9\n")
    (pull / "0005-huge.md").write_bytes(b"x" * ((1 << 20) + 1))
    (pull / "0006-folder.md").mkdir()
    page(pull, 7, front="build: partly\nbuild_done: 1\nbuild_total: 0x" + "f" * 5000 + "\n")
    page(pull, 8, status="proposed " + "[" * 200_000)
    page(pull, 9, status="accepted \u0662\u0660\u0662\u0666-\u0660\u0661-\u0660\u0661 2026-99-99")
    (pull / "0010-bare.md").write_text(
        "# ADR-0010: <<a>>\n\nA first paragraph.\n", encoding="utf-8"
    )
    (pull / "0011-zero.md").write_text(
        "---\nsummary: a\u202eb\n---\n# ADR-0011: x\n\n- **Status:**\n- **Related:** ADR-0000\n",
        encoding="utf-8",
    )
    page(pull, 0)
    (pull / "\u0660\u0660\u0660\u0662-b.md").write_text("# x\n", encoding="utf-8")
    assert main(["adr", str(main_dir), "--pull", f"9={pull}"]) == 0
    said = capsys.readouterr()
    document = json.loads(said.out)
    schema = json.loads((ROOT / "schemas/registers/adr_index.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(document)
    got = {e["number"]: e for e in document["decisions"]}
    assert sorted(got) == [1, 2, 7, 8, 9, 10, 11]
    assert "private" not in said.out + said.err and "paragraph" not in said.out
    for name in ("0003-link", "0004-latin", "0005-huge", "0006-folder"):
        assert f"pull request 9: {name}.md: left out" in said.err
    assert got[7]["build"] is None and got[9]["date"] == "2026-01-02"
    assert got[10]["title"] == "0010-bare" and got[10]["summary"] is None
    assert got[11]["related"] == [] and got[11]["summary"] is None and got[11]["status"] is None


def test_a_page_of_main_that_cannot_be_read_is_an_error(tmp_path, capsys):
    page(tmp_path / "a", 1)
    (tmp_path / "a" / "0002-latin.md").write_bytes(b"# ADR-0002: caf\xe9\n")
    assert main(["adr", str(tmp_path / "a")]) == 1
    said = capsys.readouterr()
    assert not said.out and "0002-latin.md: not UTF-8" in said.err


def test_problems_of_main_are_named_and_fail_the_check(tmp_path, capsys):
    root = tmp_path / "a"
    page(root, 1)
    assert main(["adr", str(root), "--check"]) == 0
    page(root, 1, name="second")
    page(root, 3, status="maybe").write_text("# Another title\n", encoding="utf-8")
    assert main(["adr", str(root), "--check"]) == 1
    said = capsys.readouterr()
    assert "two pages have this number" in said.err and "4 problem(s)" in said.out
    assert "its first heading" in said.err and "its status" in said.err and "a date" in said.err


def test_no_page_at_all_is_an_error_and_not_an_empty_list(tmp_path, capsys):
    with pytest.raises(RegisterError):
        adr_index(tmp_path)
    assert main(["adr", str(tmp_path / "gone")]) == 1 and not capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["adr", str(tmp_path), "--pull", "x=y"])


def test_our_own_decisions_read_and_fit_the_schema(capsys):
    jsonschema = pytest.importorskip("jsonschema")
    assert main(["adr", str(ROOT / "docs/adr"), "--check"]) == 0
    capsys.readouterr()
    assert main(["adr", str(ROOT / "docs/adr")]) == 0
    document = json.loads(capsys.readouterr().out)
    schema = json.loads((ROOT / "schemas/registers/adr_index.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(document)
    files = {p.name for p in (ROOT / "docs/adr").glob("[0-9]*.md")}
    assert {e["file"] for e in document["decisions"]} == files
    for e in document["decisions"]:  # nothing is called built that its page does not call so
        front = yaml.safe_load((ROOT / "docs/adr" / e["file"]).read_text().split("---\n")[1])
        assert e["build"] == front.get("build")
        if e["status"] == "accepted":
            assert e["build"], f"{e['file']} is accepted: say in its front matter what is built"
