# SPDX-License-Identifier: Apache-2.0
"""The end-of-life table and its check (ADR-0042 decision 10)."""

from __future__ import annotations

import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.invariants.modules import cadence_name, load_module_criteria
from homelabnext.recovery import eol

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "core-recovery"
CHECK = MODULE / "checks" / "end-of-life.py"
TABLE = eol.load(MODULE / "data" / "end-of-life.yml")
END = datetime.date(2030, 1, 31)
TODAY = datetime.date(2026, 12, 27)
DB = "registry.example.com/example-db"
DIGEST = "@sha256:" + "a" * 64


def table(end="2030-01-31", looked_up="2026-12-01", not_engines=()):
    row = {"product": "example-db", "line": "17", "images": [DB], "end_of_support": end}
    row |= {"source": "https://example.com/support", "looked_up": looked_up}
    return {"version": 1, "engines": [row], "not_engines": list(not_engines)}


def one(doc, today, tags=("17.4",), image=DB):
    rows = eol.judge(doc, eol.Pins({image: set(tags)}), today, ROOT)
    assert len(rows) == 1, rows
    return rows[0][1], rows[0][2]


@pytest.mark.parametrize(
    ("days_left", "state"), [(91, "ok"), (90, "warn"), (0, "warn"), (-1, "fail")]
)
def test_it_warns_90_days_before_the_end_and_is_red_after_it(days_left, state):
    assert one(table(), END - datetime.timedelta(days=days_left))[0] == state


def test_a_missing_date_says_not_looked_up():
    state, why = one(table(end=None, looked_up=None), END)
    assert state == "unknown" and "not looked up" in why


def test_a_date_nobody_looked_up_never_passes_but_a_past_one_still_fails():
    doc = table(looked_up=None)
    assert one(doc, datetime.date(2027, 1, 1))[0] == "unknown"
    assert one(doc, END)[0] == "unknown"
    assert one(doc, END + datetime.timedelta(days=1))[0] == "fail"


def test_an_unnamed_image_or_version_line_fails():
    today = datetime.date(2027, 1, 1)
    assert one(table(), today, tags=("18.0",))[0] == "fail"
    assert one(table(), today, tags=("170.1",))[0] == "fail"
    assert one(table(), today, image="registry.example.com/new-db")[0] == "fail"
    web = {"r.example.com/web": {"1"}}
    assert eol.judge(table(not_engines=list(web)), eol.Pins(web), today, ROOT) == []


@pytest.mark.parametrize("tag", ["17", "17.4", "v17.4", "17-alpine"])
def test_the_tags_of_a_line(tag):
    assert one(table(), datetime.date(2027, 1, 1), tags=(tag,))[0] == "ok"


def test_pins_reads_digest_pins_and_tag_only_image_variables(tmp_path):
    folder = tmp_path / "ansible" / "roles" / "x" / "defaults"
    folder.mkdir(parents=True)
    (folder / "main.yml").write_text(
        f'x_image: "{DB}:17.4{DIGEST}"\n'
        'x_feed_image: "registry.example.com/feed:community"  # floating\n'
        f"images:\n  web: registry.example.com/web:2{DIGEST}\n"
        "# x_old_image: registry.example.com/old:1\n"
    )
    assert eol.pins(tmp_path).images == {
        DB: {"17.4"},
        "registry.example.com/feed": {"community"},
        "registry.example.com/web": {"2"},
    }


def test_an_archive_beside_an_image_is_no_image(tmp_path):
    folder = tmp_path / "ansible" / "roles" / "x"
    for sub, text in (
        ("defaults", f'x_image: "{DB}:17.4{DIGEST}"\nx_archive: ""\nx_tag: "9"\n'),
        ("vars", 'x_own_images:\n  - {image: "{{ x_image }}", archive: "{{ x_archive }}"}\n'),
    ):
        (folder / sub).mkdir(parents=True)
        (folder / sub / "main.yml").write_text(text)
    read = eol.pins(tmp_path)
    assert read.images == {DB: {"17.4"}} and not read.unread
    (folder / "vars" / "main.yml").write_text('x_own_images: ["r.example.com/db:{{ x_tag }}"]\n')
    assert [why for _, why in eol.pins(tmp_path).unread]


def test_every_pinned_image_of_this_tree_is_in_the_table_and_no_row_is_unused():
    pinned = eol.pins(ROOT)
    rows = eol.judge(TABLE, pinned, TODAY, ROOT)
    assert not [r for r in rows if "no row" in r[2]], rows
    for row in TABLE["engines"]:
        assert any(f"{row['product']} {row['line']}" == item for item, _, _ in rows), row
    named = {i for r in TABLE["engines"] for i in r["images"]} | set(TABLE["not_engines"])
    assert not pinned.unread, pinned.unread
    held = set(pinned.images) | (named & set(pinned.releases))
    assert named == held, "a row or not_engines names an image or a release nothing pins"


def test_the_secret_stores_release_is_held_to_the_roles_pin():
    """By address only (the names are the table's data): the one row that names a release."""
    [(row, release)] = [
        (r, i) for r in TABLE["engines"] for i in r["images"] if i.split("/", 1)[0] == "github.com"
    ]
    name = release.rsplit("/", 1)[1]
    role_defaults = ROOT / "ansible" / "roles" / name / "defaults" / "main.yml"
    version = yaml.safe_load(role_defaults.read_text())[f"{name}_version"]
    pinned = eol.pins(ROOT)
    assert pinned.releases[release] == {version}
    assert row["product"] == name
    pinned.releases[release] = {"99.0.0"}  # the role moved, the table did not
    rows = eol.judge(TABLE, pinned, TODAY, ROOT)
    assert [s for item, s, _ in rows if item == f"{release}:99.0.0"] == ["fail"]


def test_a_release_is_read_and_judged_only_when_a_row_names_it(tmp_path):
    role(
        tmp_path,
        'x_version: "17.4"\nx_release_repository: "https://example.com/db/releases/download"\n'
        'y_version: "1"\ny_release_repository: https://example.com/tool/releases/download\n'
        'z_release_repository: docker.io/suite\nz_version: "3"\n',
    )
    found = eol.pins(tmp_path)
    assert found.releases == {"example.com/db": {"17.4"}, "example.com/tool": {"1"}}
    assert not found.images
    doc = table()
    doc["engines"][0]["images"] = ["example.com/db"]
    [(item, state, _)] = eol.judge(doc, found, datetime.date(2027, 1, 1), ROOT)
    assert (item, state) == ("example-db 17", "ok")


def test_the_workflow_runs_the_criterion_at_its_cadence(tmp_path):
    [crit] = [
        c
        for c in load_module_criteria(ROOT / "modules", "core-recovery")
        if c["id"] == "core-recovery/engines-supported"
    ]
    assert crit["cadence"].startswith("Mon ") and cadence_name(crit["cadence"]) == "weekly"
    hour, minute = crit["cadence"].split()[2].split(":")[:2]
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "end-of-life.yml").read_text())
    assert workflow[True]["schedule"] == [{"cron": f"{int(minute)} {int(hour)} * * 1"}]
    [step] = [s for s in workflow["jobs"]["check"]["steps"] if s.get("id") == "check"]
    assert "--module core-recovery --cadence weekly" in step["run"]
    # the step as written, with hnx from this tree where the workflow links the installed one
    fake = tmp_path / "hnx"
    fake.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m homelabnext.cli "$@"\n')
    fake.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "PYTHONPATH": str(ROOT),
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "REPORT": str(tmp_path / "eol.md"),
    }
    point = f"sed -i 's#/opt/hnx/bin/hnx#{fake}#' \"$RUNNER_TEMP/register.yml\"\n"
    script = step["run"].replace("hnx invariants run", point + "hnx invariants run")
    done = subprocess.run(
        ["bash", "-e", "-c", script], cwd=ROOT, env=env, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stdout + done.stderr
    report = (tmp_path / "eol.md").read_text()
    assert report.startswith("<!-- hnx:end-of-life -->") and "end of life: " in report, report
    assert (tmp_path / "output").read_text().strip() in ("code=0", "code=1", "code=100")


def test_every_answer_of_this_tree_was_looked_up():
    for row in TABLE["engines"]:
        assert row["looked_up"] and row["end_of_support"], row["product"]


def test_the_lines_are_the_vendors_own_so_an_ended_one_cannot_hide():
    """By line only (the names are the table's data): the dated rows, none coarser than the vendor's."""
    dated = [r["line"] for r in TABLE["engines"] if r["end_of_support"] != "none-published"]
    assert sorted(dated) == [
        "10.11",
        "17",
        "18",
        "2.12",
        "3.13",
        "3.17",
        "5.0",
        "6.0",
        "7.0",
        "7.2",
        "7.2",
        "8.10",
    ]


def test_the_rows_that_fail_and_warn_today():
    rows = eol.judge(TABLE, eol.pins(ROOT), TODAY, ROOT)
    states = {
        state: {item.split()[-1] for item, s, _ in rows if s == state}
        for state in ("fail", "warn", "unknown")
    }
    assert states == {
        "fail": set(),
        "warn": {"8.10", "5.0", "6.0", "3.13", "2.12", "3.17"},
        "unknown": set(),
    }


@pytest.mark.parametrize(
    ("days_past", "state"), [(0, "warn"), (1, "warn"), (180, "warn"), (181, "fail")]
)
def test_a_rolling_line_warns_for_180_days_after_its_end(days_past, state):
    doc = table()
    doc["engines"][0]["rolling"] = True
    assert one(doc, END + datetime.timedelta(days=days_past))[0] == state


def test_an_unread_rolling_date_never_passes():
    doc = table(looked_up=None)
    doc["engines"][0]["rolling"] = True
    assert one(doc, END + datetime.timedelta(days=1))[0] == "unknown"
    assert one(doc, END + datetime.timedelta(days=181))[0] == "fail"


@pytest.mark.parametrize(("age", "state"), [(0, "ok"), (180, "ok"), (181, "unknown")])
def test_none_published_counts_for_180_days_after_it_was_read(age, state):
    read = datetime.date(2026, 12, 1)
    got, why = one(table(end="none-published"), read + datetime.timedelta(days=age))
    assert got == state and (state == "ok" or "look again" in why)


def test_none_published_that_nobody_read_is_unknown():
    assert one(table(end="none-published", looked_up=None), END)[0] == "unknown"


def accepted(root, text="We keep Example-DB 17.", until="2030-06-30", cited="decision.md"):
    (root / "decision.md").write_text(text)
    doc = table()
    doc["engines"][0]["accepted"] = {
        "until": until,
        "reason": "the application supports no newer one",
        "decided_in": cited,
    }
    return doc


def judged(doc, today, root):
    [(_, state, why)] = eol.judge(doc, eol.Pins({DB: {"17.4"}}), today, root)
    return state, why


def test_an_accepted_end_is_a_warning_until_its_day(tmp_path):
    doc = accepted(tmp_path)
    state, why = judged(doc, datetime.date(2030, 6, 30), tmp_path)
    assert state == "warn" and "accepted until 2030-06-30" in why
    state, why = judged(doc, datetime.date(2030, 7, 1), tmp_path)
    assert state == "fail" and "ran out" in why


def test_an_acceptance_changes_nothing_before_the_end(tmp_path):
    assert judged(accepted(tmp_path), datetime.date(2027, 1, 1), tmp_path)[0] == "ok"


@pytest.mark.parametrize(
    ("kwargs", "why"),
    [
        ({"cited": "none.md"}, "is no file of the tree"),
        ({"cited": "../decision.md"}, "is no file of the tree"),
        ({"text": "We keep the old database."}, "does not name example-db"),
    ],
)
def test_an_acceptance_with_no_written_decision_is_refused(tmp_path, kwargs, why):
    root = tmp_path / "tree"
    root.mkdir()
    doc = accepted(root, **kwargs)
    (tmp_path / "decision.md").write_text("example-db")  # outside the tree
    for today in (datetime.date(2027, 1, 1), datetime.date(2030, 3, 1)):
        state, said = judged(doc, today, root)
        assert state == "fail" and why in said


@pytest.mark.parametrize(
    "broken", ["engines: []", "version: 1", "not: [", "version: 2\nengines: []\nnot_engines: []"]
)
def test_a_broken_table_is_refused(tmp_path, broken):
    path = tmp_path / "t.yml"
    path.write_text(broken)
    with pytest.raises((ValueError, yaml.YAMLError)):
        eol.load(path)


def test_a_line_listed_twice_or_an_impossible_date_is_refused(tmp_path):
    path = tmp_path / "t.yml"
    twice = table()
    twice["engines"] *= 2
    for doc in (twice, table(end="2030-02-31"), table(not_engines=[DB])):
        path.write_text(yaml.safe_dump(doc))
        with pytest.raises(ValueError):
            eol.load(path)


def check(*args):
    done = subprocess.run(
        [sys.executable, str(CHECK), *map(str, args)],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT)},  # this tree's package, not an installed one
    )
    return done.returncode, done.stdout + done.stderr


def test_the_check_fails_on_its_control():
    rc, out = check("--fixture", ROOT / "tests" / "recovery" / "fixtures" / "end-of-life")
    assert rc == 1 and "support ended 2025-01-31" in out, out


def report(root, made="2027-01-01T05:41:00Z", status="current", **change):
    pin = {"id": "role:x/x_version", "path": "a.yml", "line": 1, "pinned": "1.0.0"}
    pin |= {"status": status, "newest_on_line": "v1.0.1", "newest": "v1.0.1"}
    doc = {"schema_version": "1.0", "made": made, "pins": [pin]} | change
    (root / "build").mkdir(parents=True, exist_ok=True)
    path = root / "build" / "pin-freshness.json"
    path.write_text(json.dumps(doc))
    return path


@pytest.mark.parametrize(
    ("made", "change", "why"),
    [
        (None, {}, "No such file"),
        ("2026-12-17T05:41:00Z", {}, "15 d ago"),
        ("2027-01-02T05:41:00Z", {}, "still to come"),
        ("2027-01-01T05:41:00Z", {"pins": []}, "does not fit the schema"),
        ("2027-01-01T05:41:00Z", {"schema_version": "2.0"}, "does not fit the schema"),
    ],
)
def test_without_a_current_report_it_could_not_measure(tmp_path, made, change, why):
    role(tmp_path, f'x_image: "{DB}:17.4{DIGEST}"\n')
    path = tmp_path / "t.yml"
    path.write_text(yaml.safe_dump(table()))
    if made:
        report(tmp_path, made, **change)
    args = ("--pins", tmp_path, "--table", path, "--today", "2027-01-01")
    rc, out = check(*args)
    assert rc == 100 and why in out and "report was not read" in out, out
    # what is past its end stays red
    path.write_text(yaml.safe_dump(table(end="2026-01-01")))
    assert check(*args)[0] == 1


def test_a_newer_release_is_information_and_fails_nothing(tmp_path):
    role(tmp_path, f'x_image: "{DB}:17.4{DIGEST}"\n')
    path = tmp_path / "t.yml"
    path.write_text(yaml.safe_dump(table()))
    made = report(tmp_path, "2026-12-18T05:41:00Z", status="behind (patch)")
    args = ("--pins", tmp_path, "--table", path, "--today", "2027-01-01", "--freshness", made)
    rc, out = check(*args)
    assert rc == 0 and "INFO     newer release: role:x/x_version: pinned 1.0.0" in out, out


def test_the_report_the_tool_writes_is_the_one_the_check_reads(tmp_path):
    sys.path.insert(0, str(ROOT / "tools"))
    import pin_freshness as pf

    now = datetime.datetime(2027, 1, 1, 5, 41, tzinfo=datetime.UTC)
    pin = pf.Pin("role:x/x_version", "a.yml", 1, "1.0.0", "version")
    path = tmp_path / "r.json"
    found = pf.build([pin], lambda _url: [], now, sources={pin.id: ("github", "o/r")})
    path.write_text(json.dumps(pf.document(found, now)))
    [row] = eol.load_freshness(path, now.date())
    assert row["id"] == "role:x/x_version" and row["status"] == "current"


def test_the_checks_exit_codes(tmp_path):
    report(tmp_path)
    folder = tmp_path / "ansible" / "roles" / "x" / "defaults"
    folder.mkdir(parents=True)
    (folder / "main.yml").write_text(f'x_image: "{DB}:17.4{DIGEST}"\n')
    path = tmp_path / "t.yml"
    args = ("--pins", tmp_path, "--table", path, "--today", "2027-01-01")
    for doc, rc in ((table(), 0), (table(looked_up=None), 100), (table(end="2026-01-01"), 1)):
        path.write_text(yaml.safe_dump(doc))
        assert check(*args)[0] == rc
    assert check("--pins", tmp_path / "empty", "--table", path)[0] == 100
    assert check("--pins", tmp_path, "--table", tmp_path / "none.yml")[0] == 100


def role(root, text, where="ansible/roles/x"):
    folder = root / where / "defaults"
    folder.mkdir(parents=True)
    (folder / "main.yml").write_text(text)


def test_an_image_split_over_variables_is_put_together_or_said_to_be_unread(tmp_path):
    repo = "registry.example.com/suite"
    digest = DIGEST[1:]
    role(
        tmp_path,
        f'x_tag: "3.9"\nx_digests:\n  api: "{digest}"\n  web: "{digest}"\nx_repository: {repo}\n'
        f'y_repository: {repo}/one\ny_tag: "1"\ny_digest: "{digest}"\n'
        f'z_repository: {repo}/lost\nz_digest: "{digest}"\n'
        'w_image: "{{ w_registry }}/{{ w_name }}"\n'
        "m_model_repo: someone/model\nm_model_digest: abc\n",
    )
    found = eol.pins(tmp_path)
    assert found.images == {f"{repo}/api": {"3.9"}, f"{repo}/web": {"3.9"}, f"{repo}/one": {"1"}}
    assert sorted(w.split(": ")[1] for w, _ in found.unread) == ["w_image", "z_repository"]
    states = {s for i, s, _ in eol.judge(table(), found, TODAY, ROOT) if "ansible/roles" in i}
    assert states == {"unknown"}


def test_a_repository_without_a_folder_or_with_a_template_is_not_dropped(tmp_path):
    digest = DIGEST[1:]
    role(
        tmp_path,
        f'a_repository: nats\na_tag: "2.15"\na_digest: "{digest}"\n'
        f'b_repository: "{{{{ reg }}}}/library/redis"\nb_tag: "7"\nb_digest: "{digest}"\n'
        f'c_repository: "{{{{ reg }}}}/suite"\nc_tag: "3"\nc_digests:\n  api: "{digest}"\n'
        'd_repository: main\nd_tag: "1"\n'  # a package repository
        "e_repository: \"{{ f_image.split(':')[0] }}\"\ne_tag: \"{{ f_image.split(':')[1] }}\"\n",
    )
    found = eol.pins(tmp_path)
    assert found.images == {"docker.io/library/nats": {"2.15"}}
    assert sorted(w.split(": ")[1] for w, _ in found.unread) == ["b_repository", "c_repository"]


def test_compose_files_are_read(tmp_path):
    folder = tmp_path / "compose" / "stack"
    folder.mkdir(parents=True)
    (folder / "docker-compose.yml").write_text(
        f"services:\n  a:\n    image: {DB}:17.4{DIGEST}\n  b:\n    image: web:2\n"
        "  c:\n    image: built-here:local\n"
    )
    assert eol.pins(tmp_path).images == {
        DB: {"17.4"},
        "docker.io/library/web": {"2"},
    }


def test_the_split_and_compose_pins_of_this_tree_are_judged():
    images = eol.pins(ROOT).images
    assert len([i for i, tags in images.items() if tags == {"3.9.0"}]) == 11  # split over variables
    lab = (ROOT / "compose" / "lab-in-a-box" / "docker-compose.yml").read_text()
    assert "18.6-alpine" in lab
    assert any("18.6-alpine" in tags for tags in images.values())


@pytest.mark.parametrize("end", ["2030-01-31", "none-published"])
def test_a_day_still_to_come_was_read_by_nobody(end):
    state, why = one(table(end=end, looked_up="2027-02-01"), datetime.date(2027, 1, 1))
    assert state == "unknown" and "not looked up" in why


def test_a_rolling_warning_says_the_day_it_fails():
    doc = table()
    doc["engines"][0]["rolling"] = True
    state, why = one(doc, END + datetime.timedelta(days=1))
    assert state == "warn" and why.endswith("fails from 2030-07-31"), why
    assert one(doc, datetime.date(2030, 7, 30))[0] == "warn"
    assert one(doc, datetime.date(2030, 7, 31))[0] == "fail"


def test_a_site_is_judged_by_the_modules_it_selects(tmp_path):
    other = "registry.example.com/other"
    for name, image, kind in (("used", DB, "provider"), ("unused", other, "provider")):
        role(tmp_path, f'x_image: "{image}:17.4{DIGEST}"\n', f"modules/{name}/roles/{name}")
        (tmp_path / "modules" / name / "module.yml").write_text(f"kind: {kind}\n")
    role(tmp_path, f'x_image: "registry.example.com/base:1{DIGEST}"\n', "modules/core-x/roles/r")
    (tmp_path / "modules" / "core-x" / "module.yml").write_text("kind: core\n")
    site = tmp_path / "site.yml"
    site.write_text(
        "profile: small\nhosts: {}\nslots:\n  lake:\n    - {provider: used, instance: a}\n"
    )
    path = tmp_path / "t.yml"
    path.write_text(yaml.safe_dump(table(not_engines=["registry.example.com/base"])))
    report(tmp_path)
    args = ("--pins", tmp_path, "--table", path, "--today", "2027-01-01")
    rc, out = check(*args)
    assert rc == 1 and "judging the whole tree" in out.splitlines()[0] and other in out, out
    rc, out = check(*args, "--site", site)
    assert rc == 0 and str(site) in out.splitlines()[0] and other not in out, out
    site.write_text(
        "profile: small\nhosts: {}\nslots:\n  lake:\n    - {provider: elsewhere, instance: a}\n"
    )
    rc, out = check(*args, "--site", site)
    assert rc == 100 and "module elsewhere" in out, out
    site.write_text("slots: {}\n")
    assert check(*args, "--site", site)[0] == 100


def test_a_report_in_which_nothing_was_compared_is_not_current(tmp_path):
    role(tmp_path, f'x_image: "{DB}:17.4{DIGEST}"\n')
    path = tmp_path / "t.yml"
    path.write_text(yaml.safe_dump(table()))
    report(tmp_path, status="not checked")
    rc, out = check("--pins", tmp_path, "--table", path, "--today", "2027-01-01")
    assert rc == 100 and "no pin in it was compared" in out, out


def test_a_deeply_nested_report_does_not_hide_a_row_past_its_end(tmp_path):
    role(tmp_path, f'x_image: "{DB}:17.4{DIGEST}"\n')
    path = tmp_path / "t.yml"
    path.write_text(yaml.safe_dump(table(end="2026-01-01")))
    report(tmp_path).write_text("[" * 100000 + "]" * 100000)
    rc, out = check("--pins", tmp_path, "--table", path, "--today", "2027-01-01")
    assert rc == 1 and "nested too deeply" in out, out


def test_the_readme_says_how_a_site_writes_the_report():
    text = (MODULE / "README.md").read_text()
    assert "python tools/pin_freshness.py report --json build/pin-freshness.json\n```" in text


@pytest.mark.requires_tool("jq")
def test_only_this_repositorys_scheduled_or_manual_runs_supply_the_report(tmp_path):
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "end-of-life.yml").read_text())
    [step] = [
        s for s in workflow["jobs"]["check"]["steps"] if "pin-freshness report" in s.get("name", "")
    ]
    ours, fork = {"full_name": "o/r"}, {"full_name": "someone/r"}
    runs = [
        {"id": 1, "event": "schedule", "head_repository": fork},
        {"id": 2, "event": "pull_request", "head_repository": ours},
        {"id": 3, "event": "workflow_dispatch", "head_repository": ours},
        {"id": 4, "event": "schedule", "head_repository": ours},
    ]
    (tmp_path / "runs.json").write_text(json.dumps({"workflow_runs": runs}))
    gh = tmp_path / "gh"
    gh.write_text(
        f'#!/bin/sh\nif [ "$1" = api ]; then cat "{tmp_path}/runs.json"; exit; fi\n'
        f'if [ "$2" = list ]; then echo 1; exit; fi\necho "$3" >"{tmp_path}/took"\n'
    )
    gh.chmod(0o755)
    env = {"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "REPO": "o/r", "BRANCH": "main"}
    subprocess.run(["bash", "-c", step["run"]], cwd=tmp_path, env=env, check=True, timeout=30)
    assert (tmp_path / "took").read_text().strip() == "3"
