# SPDX-License-Identifier: Apache-2.0
"""The build-versus-buy ledger's check (tools/in_house_check.py; ADR-0048 decision 5): a small
tree with a right ledger passes, and each way of being wrong is refused.  The repository's own
ledger and page pass too."""

from __future__ import annotations

import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import allowlist_ratchet
import in_house_check as check

TODAY = date(2030, 1, 10)
OWNER = "@owner"

FILES = {
    ".github/CODEOWNERS": "* @owner\n",
    "orchestrator/internal/alpha/alpha.go": "package alpha\n\nfunc Parse(s string) {}\n",
    "orchestrator/internal/alpha/alpha_test.go": (
        "package alpha\n\nfunc FuzzParse(f *testing.F) {}\n"
    ),
    "orchestrator/internal/beta/beta.go": "package beta\n",
    "lib/redirect.py": "def parse(text):\n    return text\n",
    "docs/adr/0001-first.md": "# One\n\nSomething Else lacks a thing.\n",
    "docs/in-house.md": f"# Page\n\n{check.BEGIN}\n{check.END}\n",
}


def row(ident: str, path: str, **changes) -> dict:
    base = {
        "id": ident,
        "paths": [path],
        "does": "Does a thing.",
        "owner": OWNER,
        "why": "It is ours.",
        "alternative": {"name": "none-known", "looked_at": "the standard library"},
        "entrypoints": [],
        "fuzz": [],
        "waived": [],
        "vectors": [],
        "adr": ["0001"],
        "revisit": "2030-06-01",
    }
    return {**base, **changes}


ALPHA_ENTRY = "orchestrator/internal/alpha/alpha.go:Parse"


def good_rows() -> list[dict]:
    return [
        row(
            "alpha",
            "orchestrator/internal/alpha",
            entrypoints=[ALPHA_ENTRY],
            fuzz=[{"target": "orchestrator/internal/alpha:FuzzParse", "covers": [ALPHA_ENTRY]}],
        ),
        row("beta", "orchestrator/internal/beta"),
    ]


def git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


def put(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def ledger(root: Path, rows: list[dict]) -> None:
    put(root, check.LEDGER, yaml.safe_dump({"rows": rows}, sort_keys=False))
    git(root, "add", "-A")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q")
    for name, text in FILES.items():
        put(tmp_path, name, text)
    ledger(tmp_path, good_rows())
    assert check.run(tmp_path, TODAY, None, write=True) == []
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def problems(root: Path, rows: list[dict], base: str | None = None) -> str:
    ledger(root, rows)
    return "\n".join(check.run(root, TODAY, base, write=False))


def test_a_right_ledger_passes(tree):
    assert problems(tree, good_rows()) == ""


def test_a_package_in_no_row_is_refused(tree):
    assert "orchestrator/internal/beta: in no row" in problems(tree, good_rows()[:1])


def test_a_new_package_is_refused(tree):
    put(tree, "orchestrator/cmd/new/main.go", "package main\n")
    assert "orchestrator/cmd/new: in no row" in problems(tree, good_rows())


def test_a_file_in_two_rows_is_refused(tree):
    extra = row("again", "orchestrator/internal/beta")
    assert "in 2 rows (beta, again)" in problems(tree, [*good_rows(), extra])


def test_an_unknown_owner_is_refused(tree):
    rows = good_rows()
    rows[1]["owner"] = "@nobody"
    assert "@nobody is no code owner of orchestrator/internal/beta/beta.go" in problems(tree, rows)


def test_the_owner_is_read_from_the_base(tree):
    put(tree, ".github/CODEOWNERS", "* @owner\n/orchestrator/internal/beta/ @new\n")
    rows = good_rows()
    rows[1]["owner"] = "@new"
    assert "@new is no code owner" in problems(tree, rows, base="HEAD")
    assert "@new is no code owner" not in problems(tree, rows)


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"paths": ["orchestrator/internal/gone"]}, "nothing tracked there"),
        ({"vectors": ["conformance/gone.json"]}, "no such file"),
        ({"adr": ["0009"]}, "no ADR 0009"),
        ({"entrypoints": ["orchestrator/internal/beta/beta.go:Gone"]}, "no such function"),
        ({"entrypoints": [ALPHA_ENTRY]}, "no such file under the row's paths"),
        (
            {"fuzz": [{"target": "orchestrator/internal/beta:FuzzGone", "covers": ["x"]}]},
            "no such target",
        ),
        ({"revisit": "2031-01-11"}, "more than twelve months ahead"),
        ({"revisit": "soon"}, "must be a date"),
        ({"why": ""}, "'why' must be text"),
        ({"alternative": {"name": "Unlisted Product", "lacks": "x"}}, "named in none of the row"),
        ({"alternative": {"name": "none-known"}}, "takes name and looked_at"),
        ({"alternative": {"name": "Something Else"}}, "takes name and lacks"),
    ],
)
def test_a_wrong_row_is_refused(tree, change, said):
    rows = good_rows()
    rows[1].update(change)
    assert said in problems(tree, rows)


def test_an_alternative_an_adr_names_passes(tree):
    rows = good_rows()
    rows[1]["alternative"] = {"name": "Something Else", "lacks": "a thing"}
    out = problems(tree, rows)
    assert "named in none" not in out


@pytest.mark.parametrize("field", check.FIELDS)
def test_a_missing_field_is_refused(tree, field):
    rows = good_rows()
    del rows[1][field]
    assert f"the field {field!r} is missing" in problems(tree, rows)


def test_a_page_out_of_date_is_refused(tree):
    rows = good_rows()
    rows[1]["why"] = "Another reason."
    assert "run tools/in_house_check.py --write" in problems(tree, rows)


def passed(tree: Path) -> list[dict]:
    """The base holds a ledger whose beta row is past its date."""
    rows = good_rows()
    rows[1]["revisit"] = "2029-12-31"
    ledger(tree, rows)
    assert check.run(tree, TODAY, None, write=True) == []
    git(tree, "add", "-A")
    git(tree, "commit", "-qm", "late")
    return rows


def test_a_passed_date_is_silent_on_an_untouched_path(tree):
    rows = passed(tree)
    put(tree, "lib/redirect.py", "def parse(text):\n    return text.strip()\n")
    assert problems(tree, rows, base="HEAD") == ""


@pytest.mark.parametrize("committed", [True, False])
def test_a_passed_date_fails_a_change_that_touches_the_rows_path(tree, committed):
    rows = passed(tree)
    base = git(tree, "rev-parse", "HEAD")
    put(tree, "orchestrator/internal/beta/beta.go", "package beta\n// changed\n")
    if committed:
        git(tree, "commit", "-qam", "change")
    assert "beta: revisit 2029-12-31 has passed" in problems(tree, rows, base=base)


def test_the_nightly_look_lists_every_passed_date(tree, capsys):
    passed(tree)
    args = [str(tree), "--expired", "--today"]
    assert check.main([*args, "2030-01-10"]) == 1
    assert "`beta`" in capsys.readouterr().out
    assert check.main([*args, "2029-12-31"]) == 0


def test_the_tier_paths_are_covered_when_the_tiers_file_exists(tree):
    classes = {n: {"paths": ["/lib/redirect.py"]} for n in check.TIER_CLASSES}
    put(tree, check.TIERS, yaml.safe_dump({"classes": classes}))
    assert "lib: in no row" in problems(tree, good_rows())
    assert "lib: in no row" not in problems(tree, [*good_rows(), row("lib", "lib")])


@pytest.mark.parametrize("text", ["[]\n", "classes: {egress: {paths: [/lib/]}}\n"])
def test_a_tiers_file_that_cannot_be_read_is_not_skipped(tree, text):
    put(tree, check.TIERS, text)
    ledger(tree, good_rows())
    with pytest.raises(check.Unreadable):
        check.run(tree, TODAY, None, write=False)


def test_a_waiver_a_removed_row_and_a_later_date_show_in_the_ratchet(tree):
    def held(rows):
        ledger(tree, rows)
        sums = allowlist_ratchet.ENTRY_LISTS
        return {n: sorted(sums[n](tree)) for n in ("in-house-waivers", "in-house-ledger")}

    before = held(good_rows())
    waived = good_rows()
    waived[0]["waived"] = [{"entrypoint": ALPHA_ENTRY, "reason": "later"}]
    assert len(held(waived)["in-house-waivers"]) == len(before["in-house-waivers"]) + 1
    later = good_rows()
    later[1]["revisit"] = "2030-07-01"
    shrunk = good_rows()
    shrunk[0]["paths"] = ["orchestrator/internal/alpha/alpha.go"]
    uncovered = good_rows()
    uncovered[0]["fuzz"] = []
    moved = good_rows()
    moved[0]["fuzz"][0]["target"] += "Other"
    unheld = good_rows()
    unheld[0]["vectors"] = [*unheld[0]["vectors"], "another.json"]
    for rows in (later, good_rows()[:1], shrunk, uncovered, moved, unheld):
        assert held(rows)["in-house-ledger"] != before["in-house-ledger"]
    # words that exempt nothing move neither list
    reworded = good_rows()
    reworded[1]["why"] = "Said otherwise."
    assert held(reworded) == before


def test_the_repository_ledger_and_page_are_right():
    # a fixed day, so the answer is the same every run: the latest revisit date itself
    today = max(date.fromisoformat(r["revisit"]) for r in check.load(ROOT))
    assert check.run(ROOT, today, None, write=False) == []


def test_the_nightly_job_reports_one_issue(tmp_path):
    """The step's own shell, with a gh that records what it is asked."""
    wf = yaml.safe_load((ROOT / ".github/workflows/nightly.yml").read_text(encoding="utf-8"))
    steps = wf["jobs"]["in-house-revisit"]["steps"]
    (step,) = [s for s in steps if s.get("name") == "update the tracking issue"]
    calls = tmp_path / "calls"
    fake = tmp_path / "gh"
    fake.write_text(
        '#!/bin/sh\necho "$1 $2" >>"$CALLS"\nif [ "$1" = api ]; then echo "$NUMBERS"; fi\n'
    )
    fake.chmod(0o755)
    (tmp_path / "expired.md").write_text("- `beta`: passed\n")

    def made(code: str, numbers: str = "") -> list[str]:
        calls.write_text("")
        env = {
            "PATH": f"{tmp_path}:/usr/bin:/bin",
            "REPO": "o/r",
            "CODE": code,
            "NUMBERS": numbers,
            "CALLS": str(calls),
            "RUNNER_TEMP": str(tmp_path),
        }
        subprocess.run(["bash", "-e", "-c", step["run"]], env=env, check=True)
        return [c for c in calls.read_text().splitlines() if not c.startswith("api")]

    assert made("1") == ["label create", "issue create"]
    assert made("1", "7") == ["issue edit"]
    assert made("0", "7") == ["issue close"]
    assert made("0") == []
    assert made("2", "7") == []
    # a program that broke also ends with 1, but it names no row: the issue stays as it is
    (tmp_path / "expired.md").write_text("")
    assert made("1", "7") == made("1") == []
    (tmp_path / "expired.md").write_text("- `beta`: passed\n")
    assert made("1") == ["label create", "issue create"]
    assert "`beta`" in (tmp_path / "issue.md").read_text()
