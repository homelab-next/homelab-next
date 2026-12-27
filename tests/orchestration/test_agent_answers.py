# SPDX-License-Identifier: Apache-2.0
"""What a sent agent found (homelabnext/orchestration/agent_answers.py): a note is an answer only of
the run it was written in, what is not sure is said, and no text of another run, task or agent is in
the files."""

from __future__ import annotations

import json
import os
import sqlite3
import stat

import pytest

from homelabnext.agent.schemas import schema_errors
from homelabnext.orchestration import agent_answers as aa
from homelabnext.orchestration import cli
from homelabnext.status.dispatch import SENT_KEY, sent_key

AGENT = "example-agent"
NOW = 1_800_000_000.0  # 2027-01-15T08:00:00Z
DAY = "2027-01-15T"
HUB = sent_key("a/b/c", "1")
COLUMNS = (
    "run_id", "seq", "agent_key", "shadow", "idempotency_key", "retry_of_run_id",
    "started_at", "finished_at",
)  # fmt: skip


def job(run_id, start, end, *, key=None, agent=AGENT, shadow=0, retry_of=None):
    at = [t and (t if "T" in t else f"{DAY}{t}Z") for t in (start, end)]
    return (run_id, agent, shadow, key, retry_of, *at)


def hub_key(n):
    return sent_key("a/b/c", str(n))


@pytest.fixture
def site(tmp_path):
    """The controller's database (open in the controller) and the agent's findings folder."""

    class Site:
        db, runs, out = tmp_path / "c.db", tmp_path / "runs.json", tmp_path / "answers.json"
        notes = tmp_path / "findings"
        con = sqlite3.connect(tmp_path / "c.db")

        def jobs(self, *rows):
            self.con.execute("PRAGMA journal_mode=WAL")
            self.con.execute(
                "CREATE TABLE jobs (run_id TEXT PRIMARY KEY, seq INTEGER, agent_key TEXT,"
                " shadow INTEGER, idempotency_key TEXT, retry_of_run_id TEXT, started_at TEXT,"
                " finished_at TEXT, task_description TEXT, response_body TEXT)"
            )
            for n, (run_id, agent, shadow, key, retry_of, start, end) in enumerate(rows):
                self.con.execute(
                    f"INSERT INTO jobs ({', '.join(COLUMNS)}, task_description, response_body)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'a secret task', 'a secret answer')",
                    (run_id, n, agent, shadow, key, retry_of, start, end),
                )
            self.con.commit()

        def note(self, at, title="It was the fan.", body="The fan stood still.", **over):
            """A note as the server writes it, last written at ``at``."""
            path = self.notes / over.get("name", f"2027-01-15-{at[:5].replace(':', '')}-n.md")
            agent = over.get("agent", AGENT)
            stamp = over.get("stamp", f"date: 2027-01-15\ntime: {at[:5].replace(':', '')}Z")
            head = (
                f'type: finding\nagent: "{agent}"\n{stamp}\ntitle: {json.dumps(title)}\nitems: []\n'
            )
            path.write_bytes(over.get("raw") or f"---\n{head}---\n\n{body}\n".encode())
            when = aa._ns(f"{DAY}{at}Z")
            os.utime(path, ns=(when, when))
            return path

        def make(self):
            """Both steps; the answers by run."""
            assert self.step("runs", "--db", self.db, "--agent", AGENT, "--out", self.runs) == 0
            assert self.record() == 0
            doc = json.loads(self.out.read_text())
            assert schema_errors("status", "agent_answers", doc) == []
            return {a.pop("run_id"): a for a in doc["answers"]}

        def record(self):
            return self.step(
                "record", "--runs", self.runs, "--findings", self.notes, "--out", self.out
            )

        def step(self, *argv):
            return aa.main([str(a) for a in argv], clock=lambda: NOW)

    Site.notes.mkdir()
    yield Site()
    Site.con.close()


def test_a_note_is_the_answer_of_the_run_it_was_written_in(site):
    site.jobs(
        job("own", "02:50:00", "02:55:00"),
        job("asked", "06:00:00.5", "06:05:00.25", key=HUB),
        job("later", "07:00:00", "07:05:00"),
    )
    site.note("02:54:00", "of the run before")
    site.note("06:04:00", "It was the fan.", "The fan stood still.\nNothing to do.")
    site.note("07:04:00", "of the run after")
    assert site.make() == {
        "asked": {
            "state": "here",
            "written_at": f"{DAY}06:04:00Z",
            "title": "It was the fan.",
            "text": "The fan stood still.\nNothing to do.",
            "cut": False,
        }
    }
    raw = site.runs.read_text() + site.out.read_text()
    for word in ("secret", "own", "later", "of the run", HUB):
        assert word not in raw.replace("unknown", ""), word
    assert stat.S_IMODE(site.out.stat().st_mode) == 0o640


@pytest.mark.parametrize(
    ("written", "state"),
    [
        ("05:59:59", "none"),  # before it began
        ("06:00:00", "here"),
        ("06:05:00", "here"),
        ("06:05:01", "none"),  # after it ended: nobody's
    ],
)
def test_the_edges_of_a_run(site, written, state):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    site.note(written)
    assert site.make()["asked"]["state"] == state


def test_a_run_that_wrote_twice_is_answered_by_the_last_note(site):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    site.note("06:03:00", "first")
    site.note("06:04:00", "corrected")
    assert site.make()["asked"]["title"] == "corrected"


def test_two_runs_at_work_at_once_leave_the_note_to_nobody(site):
    site.jobs(
        job("asked", "06:00:00", "06:10:00", key=HUB),
        job("own", "06:05:00", "06:15:00"),
        job("asked-2", "06:14:00", "06:20:00", key=hub_key(2)),
        job("asked-3", "06:30:00", "06:40:00", key=hub_key(3)),
        job("still", "06:35:00", None),  # another one that has not ended
    )
    site.note("06:07:00", "whose is this")
    site.note("06:14:30", "and this")
    site.note("06:36:00", "and that")
    got = site.make()
    assert [got[r] for r in ("asked", "asked-2", "asked-3")] == [{"state": "unclear"}] * 3
    assert "whose" not in site.out.read_text()
    # one it wrote while it was alone is its own, and not its last word when another came later
    site.note("06:02:00", "it still looks")
    assert site.make()["asked"] == {"state": "unclear"}
    (site.notes / "2027-01-15-0607-n.md").unlink()
    assert site.make()["asked"]["title"] == "it still looks"


@pytest.mark.parametrize(
    "stamp",
    [
        "date: 2027-01-15\ntime: 0601Z",  # a file that was put back during the run
        "date: 2027-01-14\ntime: 0607Z",
        "date: 2027-01-15\ntime: 0608Z",  # and one from later than itself
        "date: 2027-02-31\ntime: 0607Z",
        "date: 2027-01-15\ntime: 607",
        "title-of: nothing",
    ],
)
def test_a_note_of_another_time_than_its_file_is_not_shown(site, stamp):
    site.jobs(job("asked", "06:00:00", "06:10:00", key=HUB))
    site.note("06:07:00", "an old story", stamp=stamp)
    got = site.make()["asked"]
    assert (got["state"], "title" in got) == ("unreadable", False)
    assert "old story" not in site.out.read_text()


def test_a_run_older_than_the_window_is_named_no_more(site):
    """The run beside it ended before the window and is not in the list: its note would look sure."""
    site.jobs(
        job("beside", "2027-01-01T07:55:00Z", "2027-01-01T07:59:00Z"),
        job("asked", "2027-01-01T07:50:00Z", "2027-01-01T08:10:00Z", key=HUB),
    )
    assert site.make() == {}
    assert json.loads(site.runs.read_text())["others"] == [
        ["2027-01-01T07:50:00Z", "2027-01-01T08:10:00Z"]
    ]


def test_a_run_in_another_lane_or_of_another_agent_takes_nothing(site):
    site.jobs(
        job("asked", "06:00:00", "06:05:00", key=HUB),
        job("shadow", "06:00:00", "06:05:00", shadow=1),
        job("shadow-asked", "06:00:00", "06:05:00", shadow=1, key=hub_key(2)),
        job("other", "06:00:00", "06:05:00", agent="other-agent", key=hub_key(3)),
    )
    site.note("06:04:00")
    got = site.make()
    assert list(got) == ["asked"] and got["asked"]["state"] == "here"


def test_a_retry_answers_for_the_run_it_repeats(site):
    site.jobs(
        job("asked", "06:00:00", "06:01:00", key=HUB),
        job("again", "06:02:00", "06:03:00", retry_of="asked"),
        job("again-2", "06:04:00", "06:09:00", retry_of="again"),
        job("own", "05:00:00", "05:01:00"),
        job("own-again", "05:02:00", "05:03:00", retry_of="own"),
    )
    site.note("05:02:30", "of the agent's own round")
    site.note("06:08:00")
    got = site.make()
    assert list(got) == ["asked"] and got["asked"]["title"] == "It was the fan."


def test_while_it_is_at_work_or_waits_nothing_is_shown_yet(site):
    site.jobs(
        job("asked", "06:00:00", None, key=HUB),
        job("queued", None, None, key=hub_key(2)),
        job("gone", None, "06:30:00", key=hub_key(3)),  # ended in the queue
    )
    site.note("06:04:00", "a first note")
    got = site.make()
    assert got == {
        "gone": {"state": "none"}, "queued": {"state": "working"}, "asked": {"state": "working"}
    }  # fmt: skip


@pytest.mark.parametrize(
    "bad",
    [
        {"raw": b"\xff\xfe no words"},
        {"raw": b"no front matter at all\n"},
        {"raw": b"---\ntitle: [\n---\n\nx\n"},
        {"raw": b"---\nagent: example-agent\ntitle: x\n"},  # no second line of dashes
        {"raw": b"---\nagent: example-agent\n---\n\nx\n"},  # no title
        {"raw": b"---\n" + b"x" * aa.NOTE_BYTES_MAX},
        {"agent": "another-agent"},
        {"title": "  "},
    ],
    ids=["bytes", "plain", "yaml", "open", "no title", "large", "another's", "blank"],
)
def test_a_note_that_cannot_be_read_is_said_and_never_skipped(site, capsys, bad):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    site.note("06:03:00", "an older one that reads well")
    site.note("06:04:00", **{"body": "private words", **bad})
    assert site.make() == {"asked": {"state": "unreadable", "written_at": f"{DAY}06:04:00Z"}}
    said = capsys.readouterr()
    assert "1 unreadable (not read: " in said.out and "private" not in said.out + said.err


def test_a_link_in_the_folder_is_no_note(site, tmp_path):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    outside = site.note("06:04:00")
    outside.rename(tmp_path / "elsewhere.md")
    (site.notes / "2027-01-15-0604-n.md").symlink_to(tmp_path / "elsewhere.md")
    (site.notes / "sub.md").mkdir()
    os.utime(site.notes / "sub.md", ns=(aa._ns(f"{DAY}06:04:00Z"),) * 2)
    assert site.make() == {"asked": {"state": "none"}}


def test_a_second_name_of_another_file_is_refused(site, tmp_path, capsys):
    """A hard link is a regular file, and O_NOFOLLOW does not stop it."""
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    note = site.note("06:04:00", "of another folder")
    os.link(note, tmp_path / "elsewhere.md")
    assert site.make()["asked"]["state"] == "unreadable"
    assert "another folder" not in site.out.read_text()
    assert "(not read: ValueError)" in capsys.readouterr().out
    (tmp_path / "elsewhere.md").unlink()
    assert site.make()["asked"]["title"] == "of another folder"


def test_a_note_written_anew_while_it_is_read_is_refused(site, monkeypatch):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    site.note("06:04:00")
    listed = aa._notes
    monkeypatch.setattr(aa, "_notes", lambda f: [n._replace(at=n.at - 1) for n in listed(f)])
    assert site.make()["asked"]["state"] == "unreadable"


def test_addresses_and_credentials_stay_out(site):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    key = "ghp_" + "a1B2" * 9
    node, card = ".".join(["192", "0", "2", "7"]), ":".join(["52", "54", "00", "12", "34", "56"])
    body = (
        f"node at {node}:9100 and 2001:db8::5, card {card}, "
        f"key {key}, mail robin@example.com, at 14:54:11Z, 90.0 %, slot 81:00.0"
    )
    site.note("06:04:00", f"gone from {node}", body)
    got = site.make()["asked"]
    assert got["title"] == "gone from [address]"
    for gone in (node, "2001:db8", "52:54", key, "robin", "REDACTED"):
        assert gone not in got["text"], gone
    assert got["text"].count("[address]") == 3 and got["text"].count("[left out]") == 2
    assert "at 14:54:11Z, 90.0 %, slot 81:00.0" in got["text"]


def test_a_long_note_is_cut_after_it_was_screened(site):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    key = "ghp_" + "a1B2" * 9
    site.note("06:04:00", "t" * 400, "x" * (aa.TEXT_MAX - 20) + f" {key} " + "y" * 99)
    got = site.make()["asked"]
    assert got["cut"] is True and len(got["title"]) == aa.TITLE_MAX
    assert len(got["text"]) <= aa.TEXT_MAX and got["text"].endswith("\u2026")
    assert "ghp_" not in got["text"]


def test_only_the_newest_runs_are_kept_and_old_ones_leave(site):
    rows = [job(f"r{n}", "06:00:00", "06:01:00", key=hub_key(n)) for n in range(50)]
    old = job("old", "2026-12-01T00:00:00Z", "2026-12-01T00:01:00Z", key=hub_key(99))
    site.jobs(old, *rows)
    got = site.make()
    assert list(got) == [f"r{n}" for n in range(49, 9, -1)]
    assert "old" not in site.runs.read_text()


def test_the_senders_key_is_the_one_looked_for():
    assert SENT_KEY.fullmatch(HUB)
    assert not SENT_KEY.fullmatch("hub-1") and not SENT_KEY.fullmatch("console-" + HUB)


@pytest.mark.parametrize("why", ["no folder", "no runs", "not runs", "a bad time", "no end"])
def test_what_cannot_be_read_leaves_the_old_record_and_says_so(site, capsys, why):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    site.note("06:04:00")
    site.make()
    before = site.out.read_bytes()
    if why == "no folder":
        site.notes.rename(site.notes.with_name("moved"))
    elif why == "no runs":
        site.runs.unlink()
    elif why == "not runs":
        site.runs.write_text("[]")
    else:
        doc = json.loads(site.runs.read_text())
        doc["asked"][0]["turns"] = [["yesterday", None]] if why == "a bad time" else [[None]]
        site.runs.write_text(json.dumps(doc))
    capsys.readouterr()
    assert site.record() == 1
    assert "agent-answers record: not written: " in capsys.readouterr().err
    assert site.out.read_bytes() == before


def test_a_database_that_cannot_be_read_is_an_error(site, capsys):
    assert site.step("runs", "--db", site.db, "--agent", AGENT, "--out", site.runs) == 1
    assert "agent-answers runs: not written: " in capsys.readouterr().err
    assert not site.runs.exists()


def test_the_runs_are_read_beside_a_writer(site):
    site.jobs(job("asked", "06:00:00", None, key=HUB))
    site.con.execute("UPDATE jobs SET finished_at = ?", (f"{DAY}06:05:00Z",))
    site.con.commit()  # not checkpointed: it stands in the log beside the file
    site.note("06:04:00")
    assert site.make()["asked"]["state"] == "here"


def test_the_command_is_reached_by_its_name(site, capsys):
    site.jobs()
    argv = ["agent-answers", "runs", "--db", site.db, "--agent", AGENT, "--out", site.runs]
    assert cli.main([str(a) for a in argv]) == 0
    assert "agent answers runs: 0 asked for by the hub, 0 other" in capsys.readouterr().out
    for bad in (["--agent", "../x"], ["--days", "0"]):
        with pytest.raises(SystemExit) as exc:
            cli.main([str(a) for a in [*argv, *bad]])
        assert exc.value.code == 2


# ---------------------------------------------------------------- several agents
OTHER = "other-agent"


def both(site, tmp_path, *more):
    """Both steps for two agents; the second has its own folder."""
    theirs = tmp_path / "theirs"
    theirs.mkdir(exist_ok=True)
    argv = ["runs", "--db", site.db, "--agent", AGENT, "--agent", OTHER, "--out", site.runs]
    assert site.step(*argv) == 0
    return [
        "record", "--runs", site.runs, "--findings", f"{AGENT}={site.notes}",
        "--findings", f"{OTHER}={theirs}", "--out", site.out, *more,
    ], theirs  # fmt: skip


def read(site):
    doc = json.loads(site.out.read_text())
    assert schema_errors("status", "agent_answers", doc) == []
    return doc


def their_note(site, theirs, at, title):
    note = site.note(at, title, agent=OTHER, name=f"{at[:2]}{at[3:5]}-o.md")
    note.rename(theirs / note.name)


def test_one_agent_writes_the_bytes_it_wrote_before(site):
    site.jobs(job("own", "05:00:00", "05:01:00"), job("asked", "06:00:00", "06:05:00", key=HUB))
    site.note("06:04:00", "It was the fan.", "Dust.")
    runs = (
        '{"schema": "homelabnext.agent_answers.runs/1", "agent": "example-agent", '
        f'"read_at": "{DAY}08:00:00Z", "asked": [{{"run_id": "asked", "turns": '
        f'[["{DAY}06:00:00Z", "{DAY}06:05:00Z"]]}}], '
        f'"others": [["{DAY}05:00:00Z", "{DAY}05:01:00Z"]]}}\n'
    )
    out = (
        '{"schema": "homelabnext.agent_answers/1", "agent": "example-agent", '
        f'"read_at": "{DAY}08:00:00Z", "answers": [{{"run_id": "asked", '
        f'"written_at": "{DAY}06:04:00Z", "state": "here", "title": "It was the fan.", '
        '"text": "Dust.", "cut": false}]}\n'
    )
    for agents, findings in (
        ([AGENT], str(site.notes)),
        ([AGENT, AGENT], f"{AGENT}={site.notes}"),
    ):
        named = [w for a in agents for w in ("--agent", a)]
        assert site.step("runs", "--db", site.db, *named, "--out", site.runs) == 0
        argv = ["record", "--runs", site.runs, "--findings", findings, "--out", site.out]
        assert site.step(*argv) == 0
        assert (site.runs.read_text(), site.out.read_text()) == (runs, out)


def test_runs_of_two_agents_do_not_make_each_other_unclear(site, tmp_path):
    site.jobs(
        job("mine", "06:00:00", "06:10:00", key=HUB),
        job("theirs", "06:00:00", "06:10:00", key=hub_key(2), agent=OTHER),
        job("their-own", "06:00:00", "06:10:00", agent=OTHER),
        job("third", "06:00:00", "06:10:00", key=hub_key(3), agent="third-agent"),
    )
    argv, theirs = both(site, tmp_path)
    site.note("06:07:00", "mine alone")
    their_note(site, theirs, "06:08:00", "two of mine at work")
    assert site.step(*argv) == 0
    doc = read(site)
    assert doc["agents"] == [AGENT, OTHER] and "agent" not in doc
    got = {a["run_id"]: (a["agent"], a["state"], a.get("title")) for a in doc["answers"]}
    assert got == {
        "theirs": (OTHER, "unclear", None),
        "mine": (AGENT, "here", "mine alone"),
    }
    assert "third" not in site.runs.read_text()


@pytest.mark.parametrize(
    ("findings", "said"),
    [
        (["{a}={d}"], "no findings folder for other-agent"),
        (["{d}"], "give --findings AGENT=DIR for each"),
        (["{a}={d}", "{d}"], "each is AGENT=DIR"),
        (["{a}={d}", "{o}={d}", "third-agent={d}"], "do not have third-agent"),
        (["{a}={d}", "{o}={d}", "{o}={d}"], "two folders for one agent"),
        (["{a}={d}", "{o}="], "no findings folder for other-agent"),
    ],
)
def test_a_folder_too_few_or_too_many_writes_nothing(site, capsys, findings, said):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    argv = ["runs", "--db", site.db, "--agent", AGENT, "--agent", OTHER, "--out", site.runs]
    assert site.step(*argv) == 0
    given = [f.format(a=AGENT, o=OTHER, d=site.notes) for f in findings]
    named = [w for f in given for w in ("--findings", f)]
    assert site.step("record", "--runs", site.runs, *named, "--out", site.out) == 1
    assert said in capsys.readouterr().err and not site.out.exists()


@pytest.mark.parametrize("how", ["missing", "no right"])
def test_one_folder_that_cannot_be_read_hides_no_other_agents_answer(
    site, tmp_path, capsys, monkeypatch, how
):
    site.jobs(
        job("mine", "06:00:00", "06:05:00", key=HUB),
        job("theirs", "06:00:00", "06:05:00", key=hub_key(2), agent=OTHER),
        job("theirs-still", "07:00:00", None, key=hub_key(3), agent=OTHER),
    )
    argv, theirs = both(site, tmp_path)
    site.note("06:04:00")
    if how == "missing":
        theirs.rmdir()
    else:
        listed = os.listdir
        refused = os.stat(theirs).st_ino

        def listdir(fd):
            if os.fstat(fd).st_ino == refused:
                raise PermissionError(13, "no")
            return listed(fd)

        monkeypatch.setattr(os, "listdir", listdir)
    capsys.readouterr()
    assert site.step(*argv) == 1
    got = {a.pop("run_id"): a for a in read(site)["answers"]}
    assert got["mine"]["state"] == "here"
    assert got["theirs"] == {"agent": OTHER, "state": "unreadable"}
    assert got["theirs-still"] == {"agent": OTHER, "state": "working"}
    said = capsys.readouterr()
    assert f"the findings folder of {OTHER} cannot be read" in said.err
    assert AGENT not in said.err and "agent answers record: " in said.out


def test_the_limit_holds_across_agents_newest_first(site, tmp_path):
    rows = [
        job(f"r{n}", "06:00:00", "06:01:00", key=hub_key(n), agent=(AGENT, OTHER)[n % 2])
        for n in range(50)
    ]
    site.jobs(*rows)
    argv, _ = both(site, tmp_path)
    assert site.step(*argv) == 0
    assert [a["run_id"] for a in read(site)["answers"]] == [f"r{n}" for n in range(49, 9, -1)]


def test_one_run_of_two_agents_is_refused(site, tmp_path):
    site.jobs(job("asked", "06:00:00", "06:05:00", key=HUB))
    argv, _ = both(site, tmp_path)
    doc = json.loads(site.runs.read_text())
    doc["agents"][OTHER] = doc["agents"][AGENT]
    site.runs.write_text(json.dumps(doc))
    assert site.step(*argv) == 1
    assert not site.out.exists()
