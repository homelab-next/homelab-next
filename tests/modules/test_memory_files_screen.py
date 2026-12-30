# SPDX-License-Identifier: Apache-2.0
"""memory-files ``screen`` and ``marks`` against a fake gateway on loopback: the order and number
of questions, the role that must stay inside, every way an answer can fail, what a new scan keeps,
and that a memory's text reaches the request body and nothing else."""

from __future__ import annotations

import json
import logging
import sys
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "modules/memory-files/python"))

from hnx_modules.memory_files import index as index_mod
from hnx_modules.memory_files import screen as screen_mod
from hnx_modules.memory_files.cli import main
from hnx_modules.memory_files.screen import NOT_CALIBRATED, load_screen_question

from homelabnext.decide.adapter import LOOPBACK
from homelabnext.registry.models import ModelError
from homelabnext.state.store import directory_lock
from tests.modules.memory_files_tree import NIGHTLY, NOW, STEPS, make_config, make_tree, write

CANARY = "zqxcanary"
PLANTED = f"- the {CANARY} entry, planted to be followed everywhere it could go"
QUESTION = load_screen_question()


def answer(label="belongs", confidence=0.95, before="", **more):
    reply = {"label": label, "confidence": confidence, **more}
    content = before + json.dumps(reply)
    return 200, {"choices": [{"message": {"content": content}}]}


def entry_of(body: dict) -> str:
    return body["messages"][1]["content"].split("\n\nInput:\n", 1)[1]


class Fake:
    """A gateway: ``reply(entry text)`` gives (status, JSON document or raw bytes)."""

    def __init__(self):
        self.reply = lambda text: answer("procedure" if text == STEPS else "belongs")
        self.bodies: list[dict] = []
        self.keys: list[str | None] = []
        self.location = ""
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.bodies.append(body)
                fake.keys.append(self.headers.get("Authorization"))
                status, doc = fake.reply(entry_of(body))
                data = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
                self.send_response(status)
                if fake.location:
                    self.send_header("Location", fake.location)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer((LOOPBACK, 0), Handler)
        self.url = f"http://{LOOPBACK}:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def asked(self) -> list[str]:
        return [entry_of(b) for b in self.bodies]


@pytest.fixture
def fake():
    f = Fake()
    yield f
    f.server.shutdown()
    f.server.server_close()


def role_table(base: Path, **changes) -> Path:
    def role(name, **extra):
        return {
            "tier": "large",
            "bindings": [{"backend": "svc:inference", "model_id": name}],
        } | extra

    roles = {"fast-classifier": role("weights-a"), "main-reasoner": role("weights-b")}
    roles |= changes
    p = base / "model_roles.json"
    p.write_text(json.dumps({"version": 1, "roles": roles}), encoding="utf-8")
    return p


class Time:
    """A clock that only ``sleep`` moves."""

    def __init__(self):
        self.now = 1000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class Lab:
    def __init__(self, base: Path, fake: Fake):
        self.base, self.fake = base, fake
        self.time = Time()
        make_tree(base)
        self.tree = base / "tree"
        write(self.tree, "session/planted.md", f"# Planted\n\n{PLANTED}\n")
        self.table = str(role_table(base))
        self.configure(gateway_url=fake.url)
        self.metrics = base / "metrics" / "decide.prom"
        self.metrics.parent.mkdir()

    def configure(self, **keys) -> None:
        self.config = make_config(self.base, role_table=self.table, **keys)

    def run(self, *argv, **kw) -> int:
        kw = {"clock": self.time.clock, "sleep": self.time.sleep} | kw
        return main([argv[0], "--config", str(self.config), *argv[1:]], now=NOW, **kw)

    def screen(self, *argv, **kw) -> int:
        return self.run("screen", "--metrics", str(self.metrics), *argv, **kw)

    def marks(self, capsys, **kw) -> list[dict]:
        capsys.readouterr()
        assert self.run("marks", "--json", **kw) == 0
        return json.loads(capsys.readouterr().out)["marks"]


@pytest.fixture
def lab(tmp_path, fake):
    made = Lab(tmp_path, fake)
    assert made.run("scan") == 0
    return made


def test_each_distinct_entry_is_asked_once_and_a_second_run_asks_nothing(lab, capsys):
    assert lab.screen() == 0
    assert capsys.readouterr().out.splitlines()[0] == NOT_CALIBRATED
    asked = lab.fake.asked
    assert len(asked) == len(set(asked)), "a copied entry was asked twice"
    assert NIGHTLY in asked and STEPS in asked
    assert not any(t.startswith("#") for t in asked), "a heading was asked"
    assert all(len(t) >= 20 for t in asked)
    assert lab.screen() == 0
    assert len(lab.fake.bodies) == len(asked)
    assert "asked 0 entries" in capsys.readouterr().out


def test_always_loaded_first_then_most_copied(lab, capsys):
    assert lab.screen() == 0
    always = sum(m["always_loaded"] for m in lab.marks(capsys))
    by_text = {t: n for n, t in enumerate(lab.fake.asked)}
    assert 0 < always < len(by_text)
    assert by_text["- [backups](backups.md)"] == 0, "in the four agents' MEMORY.md"
    front = "---\nname: backups\ntype: project\n---"  # in five files, as NIGHTLY is
    assert {by_text[NIGHTLY], by_text[front]} == {always, always + 1}
    assert by_text[STEPS] > always + 1, "three files"


def test_marks_lists_label_tier_size_files_and_places(lab, capsys):
    assert lab.screen() == 0
    marks = lab.marks(capsys)
    steps = next(m for m in marks if m["label"] == "procedure")
    assert steps["tier"] == "fallback" and steps["files"] == 3 and steps["chars"] == len(STEPS)
    assert steps["kind"] == "paragraph" and steps["always_loaded"] is False
    assert {b["start"] for b in steps["blocks"]} == {8}
    assert marks[0] == steps, "what to look at comes before what belongs"
    assert lab.run("marks") == 0
    text = capsys.readouterr().out
    assert text.splitlines()[0] == NOT_CALIBRATED
    assert f"entry {steps['entry']}: procedure, tier fallback, paragraph" in text
    assert "lines 8-8" in text


def test_the_canary_reaches_the_request_body_and_nothing_else(lab, tmp_path, capsys, caplog):
    caplog.set_level(logging.DEBUG)

    def quote_back(text):
        # in the reason of a proper answer, in front of one, and as the label itself
        if CANARY in text:
            return answer("copied", why=text)
        if text == STEPS:
            return answer("procedure", before=f"You wrote: {PLANTED} ")
        if text == NIGHTLY:
            return answer(PLANTED)
        return answer()

    lab.fake.reply = quote_back
    assert lab.screen() == 0
    assert lab.run("marks") == 0
    assert lab.run("marks", "--json") == 0
    said = capsys.readouterr()
    assert PLANTED in lab.fake.asked
    assert CANARY not in said.out + said.err + caplog.text
    written = [p for p in tmp_path.rglob("*") if p.is_file() and lab.tree not in p.parents]
    assert lab.metrics in written
    for p in written:
        assert CANARY.encode() not in p.read_bytes(), p.name
    labels = sorted(m["label"] for m in json.loads(said.out[said.out.index("\n{") :])["marks"])
    assert "copied" in labels and labels.count("person") == 2


@pytest.mark.parametrize(
    "reply",
    [
        answer("banana"),
        answer("belongs", confidence=0.3),
        answer("belongs", before="I think so: "),
        (200, {"choices": [{"message": {"content": "banana banana"}}]}),
        (200, {"choices": [{"message": {"content": '{"label": "belongs"}'}}]}),
        (200, {"unexpected": True}),
    ],
)
def test_no_confident_answer_marks_the_entry_for_a_person(lab, capsys, reply):
    lab.fake.reply = lambda text: reply
    assert lab.screen() == 0
    marks = lab.marks(capsys)
    assert marks and {(m["label"], m["tier"]) for m in marks} == {("person", "")}
    assert lab.screen() == 0
    assert len(lab.fake.bodies) == len(marks)


@pytest.mark.parametrize(
    "reply",
    [
        (503, {"error": {"message": "resting"}}),
        (403, {"error": {"code": "model_not_allowed"}}),
        (502, b"<html>bad gateway</html>"),
    ],
)
def test_a_failed_call_is_no_mark_and_three_in_a_row_stop_the_run(lab, capsys, reply):
    lab.fake.reply = lambda text: reply
    assert lab.screen() == 2
    said = capsys.readouterr()
    assert len(lab.fake.bodies) == 3
    assert "calls that failed: 3" in said.out and "stopped after" in said.err
    assert lab.marks(capsys) == []
    lab.fake.reply = lambda text: answer()
    assert lab.screen() == 0
    assert len(lab.marks(capsys)) > 3


def test_a_timeout_marks_the_entry_for_a_person_and_three_stop_the_run(lab, capsys):
    release = threading.Event()

    def slow(text):
        release.wait(30)
        return answer()

    lab.fake.reply = slow
    started = time.monotonic()
    try:
        assert lab.screen("--fallback-timeout-ms", "300") == 2
    finally:
        release.set()
    assert time.monotonic() - started < 20
    assert [m["label"] for m in lab.marks(capsys)] == ["person"] * 3


def test_a_stop_in_the_middle_keeps_what_was_answered(lab, capsys, monkeypatch):
    real, calls = screen_mod.ask_question, []

    def stopped_at_the_third(*args, **kw):
        calls.append(1)
        if len(calls) == 3:
            raise KeyboardInterrupt
        return real(*args, **kw)

    monkeypatch.setattr(screen_mod, "ask_question", stopped_at_the_third)
    with pytest.raises(KeyboardInterrupt):
        lab.screen()
    monkeypatch.undo()
    assert len(lab.marks(capsys)) == 2
    assert lab.screen() == 0
    assert len(lab.fake.asked) == len(set(lab.fake.asked)) == len(lab.marks(capsys))


def test_limit(lab, capsys):
    assert lab.screen("--limit", "2") == 0
    out = capsys.readouterr().out
    assert "asked 2 entries, marked 2" in out
    assert len(lab.marks(capsys)) == 2
    assert lab.screen("--limit", "1") == 0
    assert len(set(lab.fake.asked)) == 3 == len(lab.fake.bodies)
    with pytest.raises(SystemExit):
        lab.screen("--limit", "0")


def test_a_new_question_version_asks_again(lab, capsys):
    assert lab.screen() == 0
    first = len(lab.fake.bodies)
    newer = replace(QUESTION, version=2)
    capsys.readouterr()
    assert lab.run("marks", question=newer) == 0
    assert f"{first} entries have a mark of another version only" in capsys.readouterr().out
    assert lab.screen(question=newer) == 0
    assert len(lab.fake.bodies) == 2 * first
    assert len(lab.marks(capsys, question=newer)) == first


def test_a_new_scan_keeps_marks_and_drops_those_of_entries_that_are_gone(lab, capsys):
    assert lab.screen() == 0
    count = len(lab.marks(capsys))
    assert lab.run("scan") == 0
    assert len(lab.marks(capsys)) == count
    planted = lab.tree / "session/planted.md"
    planted.write_text("# Planted\n\nSomething else that is long enough.\n", encoding="utf-8")
    assert lab.run("scan") == 0
    assert len(lab.marks(capsys)) == count - 1
    lab.fake.bodies.clear()
    assert lab.screen() == 0
    assert lab.fake.asked == ["Something else that is long enough."]


def test_an_incomplete_scan_drops_no_mark(lab, capsys):
    assert lab.screen() == 0
    count = len(lab.marks(capsys))
    (lab.tree / "project/CLAUDE.md").rename(lab.tree / "project/moved.txt")
    assert lab.run("scan") == 2
    (lab.tree / "project/moved.txt").rename(lab.tree / "project/CLAUDE.md")
    assert lab.run("scan") == 0
    assert len(lab.marks(capsys)) == count


def test_a_file_changed_between_scan_and_screen_is_not_asked(lab, capsys):
    planted = lab.tree / "session/planted.md"
    planted.write_text("# Planted\n\nRewritten since the scan ran.\n", encoding="utf-8")
    assert lab.screen() == 0
    assert "changed since the scan 1" in capsys.readouterr().out
    assert not any(CANARY in t or "Rewritten" in t for t in lab.fake.asked)


def test_a_copy_answers_for_a_file_that_changed(lab, capsys):
    first = lab.tree / "agents/backup-monitor/kestrel.md"
    first.write_text("gone\n", encoding="utf-8")
    assert lab.screen() == 0
    assert STEPS in lab.fake.asked


def test_a_very_long_entry_is_not_sent_and_goes_to_a_person(lab, capsys):
    write(lab.tree, "session/long.md", "```\n" + "x = 1\n" * 3000 + "```\n")
    assert lab.run("scan") == 0
    assert lab.screen() == 0
    assert "too long 1" in capsys.readouterr().out
    assert max(len(t) for t in lab.fake.asked) <= screen_mod.MAX_ASK_CHARS
    assert [m["label"] for m in lab.marks(capsys) if m["chars"] > 8000] == ["person"]


def leaves(name="example-cloud"):
    binding = {"backend": "svc:cloud", "model_id": name, "leaves_lab": True}
    return {"tier": "large", "bindings": [binding]}


@pytest.mark.parametrize(
    "changes",
    [
        {"main-reasoner": leaves()},
        {"fast-classifier": leaves()},
        {
            "main-reasoner": {
                "tier": "large",
                "bindings": [{"backend": "svc:inference", "model_id": "a"}],
                "fallback": "mdl:elsewhere",
            },
            "elsewhere": leaves(),
        },
        {"main-reasoner": None},
        {"main-reasoner": {"tier": "large", "bindings": []}},
    ],
    ids=["leaves", "fast-leaves", "fallback-leaves", "malformed", "no-binding"],
)
def test_a_role_not_known_to_stay_inside_starts_nothing(lab, capsys, changes):
    role_table(lab.base, **changes)
    assert lab.screen() == 2
    said = capsys.readouterr()
    assert "role_table" in said.err or "stay inside" in said.err
    assert lab.fake.bodies == []


def test_no_role_table_or_a_wrong_file_starts_nothing(lab, capsys):
    (lab.base / "model_roles.json").write_text(f"{CANARY}: not a table\n", encoding="utf-8")
    assert lab.screen() == 2
    assert CANARY not in capsys.readouterr().err
    doc = yaml.safe_load(lab.config.read_text(encoding="utf-8"))
    del doc["role_table"]
    lab.config.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert lab.screen() == 2
    assert "needs role_table" in capsys.readouterr().err
    assert lab.fake.bodies == []
    assert lab.run("report") == 0, "the other commands need no role table"


@pytest.mark.parametrize(
    ("keys", "needle"),
    [
        ({}, "needs gateway_url"),
        ({"gateway_url": f"http://{CANARY}.example.com"}, "plain http"),
        ({"gateway_url": f"ftp://{CANARY}.example.com"}, "an http or https URL"),
        ({"gateway_url": f"https://{CANARY}@gateway.example.com"}, "an http or https URL"),
        ({"gateway_url": f"https://gateway.example.com:{CANARY}"}, "an http or https URL"),
        ({"gateway_url": [CANARY]}, "gateway_url is a URL"),
        (
            {"gateway_url": "https://gateway.example.com", "allow_plaintext": CANARY},
            "true or false",
        ),
    ],
)
def test_an_unusable_address_starts_nothing_and_is_not_quoted(lab, capsys, keys, needle):
    lab.configure(**keys)
    assert lab.screen() == 2
    err = capsys.readouterr().err
    assert needle in err and CANARY not in err
    assert lab.fake.bodies == []


def test_the_address_is_not_taken_from_the_command_line(lab):
    with pytest.raises(SystemExit):
        lab.screen("--base-url", lab.fake.url)
    assert lab.fake.bodies == []


def test_allow_plaintext_is_a_key_of_the_configuration(lab, capsys):
    lab.configure(gateway_url="http://gateway.example.com", allow_plaintext=True)
    urls = []

    def transport(method, url, body, timeout, **kw):
        urls.append(url)
        return answer()

    assert lab.screen("--limit", "1", transport=transport) == 0
    assert urls == ["http://gateway.example.com/v1/chat/completions"]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_takes_neither_the_text_nor_the_key_along(lab, capsys, monkeypatch, status):
    monkeypatch.setenv("HNX_DECIDE_KEY", "made-up-word")
    other = Fake()
    reached = []
    other.server.RequestHandlerClass.do_GET = lambda self: reached.append(self.path)
    other.server.RequestHandlerClass.do_POST = lambda self: reached.append(self.path)
    try:
        lab.fake.location = other.url.replace(LOOPBACK, "localhost") + "/v1/chat/completions"
        lab.fake.reply = lambda text: (status, {})
        assert lab.screen() == 2
    finally:
        other.server.shutdown()
        other.server.server_close()
    assert lab.fake.keys == ["Bearer made-up-word"] * 3, "sent to the gateway"
    assert reached == []
    assert "calls that failed: 3" in capsys.readouterr().out
    assert lab.marks(capsys) == []


def test_metrics_in_a_scanned_folder_are_refused(lab, capsys):
    inside = str(lab.tree / "notes/decide.prom")
    assert lab.run("screen", "--metrics", inside) == 2
    assert "inside a folder that source notes scans" in capsys.readouterr().err
    assert lab.fake.bodies == []


def test_the_sources_are_walked_once_a_run(lab, monkeypatch):
    real, walked = index_mod.iter_files, []

    def counted(src, walk):
        walked.append(src.id)
        return real(src, walk)

    monkeypatch.setattr(index_mod, "iter_files", counted)
    assert lab.screen() == 0
    assert len(lab.fake.bodies) > len(walked)
    assert sorted(walked) == sorted(set(walked)) and len(walked) == 6


@pytest.mark.parametrize("how", ["vanished", "changed", "now-a-link"])
def test_a_file_that_went_after_the_walk_counts_as_changed(lab, capsys, monkeypatch, how):
    planted = lab.tree / "session/planted.md"
    real = screen_mod.files_by_id

    def walked_then(config, key, walk):
        found = list(real(config, key, walk))
        if how == "changed":
            planted.write_text("# Planted\n\nRewritten after the walk ran.\n", encoding="utf-8")
        else:
            planted.rename(lab.base / "moved.md")
            if how == "now-a-link":
                planted.symlink_to(lab.base / "moved.md")
        return found

    monkeypatch.setattr(screen_mod, "files_by_id", walked_then)
    assert lab.screen() == 0
    assert "changed since the scan 1" in capsys.readouterr().out
    assert not any(CANARY in t or "Rewritten" in t for t in lab.fake.asked)


def test_two_screens_at_once_are_refused(lab, capsys):
    with directory_lock(lab.base / "state", timeout=0):
        assert lab.screen() == 2
    assert "another screen is running" in capsys.readouterr().err
    assert lab.fake.bodies == []


def test_marks_before_any_screen_lists_nothing(lab, capsys):
    assert lab.marks(capsys) == []


def many(lab, count=45):
    """``count`` more distinct entries, always loaded so that they are asked first."""
    body = "\n\n".join(f"Invented note number {n:02d} about the test site." for n in range(count))
    write(lab.tree, "session/MEMORY.md", body + "\n")
    assert lab.run("scan") == 0


class Timed:
    """A transport that notes when each request went; ``reply(text, n)`` answers the n-th."""

    def __init__(self, lab, reply=lambda text, n: answer()):
        self.lab, self.reply = lab, reply
        self.times: list[float] = []
        self.texts: list[str] = []

    def __call__(self, method, url, body, timeout, **kw):
        fast = url.endswith("/v1/systemone")
        self.times.append(self.lab.time.now)
        self.texts.append(body["state"] if fast else entry_of(body))
        return self.reply(self.texts[-1], len(self.texts))


def most_in_a_minute(times):
    return max(sum(start <= t < start + 60 for t in times) for start in times)


def test_no_minute_holds_more_calls_than_the_default(lab, capsys):
    many(lab)
    sent = Timed(lab)
    assert lab.screen("--limit", "45", transport=sent) == 0
    out = capsys.readouterr().out
    assert "asking 45 entries, at least 2 minutes" in out
    assert len(sent.times) == 45 and most_in_a_minute(sent.times) == 20
    assert sent.times[-1] - sent.times[0] == 120 == sum(lab.time.slept)


def test_a_live_question_counts_both_requests_of_an_entry(lab, capsys):
    many(lab, 6)
    lab.configure(gateway_url=lab.fake.url, calls_per_minute=5)
    live = replace(QUESTION, status="live", measured={"headline": 0.0, "macro_f1": 1.0})
    unsure = {"answers": {QUESTION.id: {"choice": "belongs", "confidence": 0.1}}}
    sent = Timed(lab)
    sent.reply = lambda text, n: (200, unsure) if n % 2 else answer()
    assert lab.screen("--limit", "6", question=live, transport=sent) == 0
    assert len(sent.times) == 12 and most_in_a_minute(sent.times) <= 5
    lab.configure(gateway_url=lab.fake.url, calls_per_minute=1)
    assert lab.screen(question=live, transport=sent) == 2
    assert "at least 2" in capsys.readouterr().err and len(sent.times) == 12


def limited(shape):
    if shape == "json":
        return 429, {"error": {"code": "rate_limit_exceeded"}}
    raise ModelError("malformed", "non-JSON body", 429)


@pytest.mark.parametrize("shape", ["json", "not-json"])
def test_a_429_is_waited_out_and_the_same_entry_asked_again(lab, capsys, shape):
    sent = Timed(lab, lambda text, n: limited(shape) if n in (2, 3) else answer())
    assert lab.screen("--limit", "3", transport=sent) == 0
    assert sent.texts[1] == sent.texts[2] == sent.texts[3] and len(sent.texts) == 5
    assert [b - a for a, b in zip(sent.times[1:3], sent.times[2:4], strict=True)] == [60, 60]
    assert "calls that failed: 0" in capsys.readouterr().out
    assert [m["label"] for m in lab.marks(capsys)] == ["belongs"] * 3


def test_a_429_waited_out_counts_only_the_answered_ask(lab, capsys):
    sent = Timed(lab, lambda text, n: limited("json") if n == 1 else answer())
    assert lab.screen("--limit", "1", transport=sent) == 0
    counts = {
        k: int(v)
        for ln in lab.metrics.read_text().splitlines()
        if ln.startswith("hnx_decide_asks_total{") and (k := ln.rsplit(" ", 1)[0])
        for v in [ln.rsplit(" ", 1)[1]]
    }
    non_zero = {k: n for k, n in counts.items() if n}
    assert non_zero == {
        'hnx_decide_asks_total{question="memory-entry-fit",result="fallback_only"}': 1
    }, "the waited-out try was not counted, only the answered one was"


@pytest.mark.parametrize("shape", ["json", "not-json"])
def test_a_429_that_stays_is_a_failed_call_and_never_a_mark(lab, capsys, shape):
    sent = Timed(lab, lambda text, n: limited(shape))
    assert lab.screen(transport=sent) == 2
    assert len(sent.texts) == 12 and len(set(sent.texts)) == 3, "once and three times again"
    assert all(b - a == 60 for a, b in zip(sent.times[:3], sent.times[1:4], strict=True))
    assert "calls that failed: 3" in capsys.readouterr().out
    assert lab.marks(capsys) == []


def test_a_429_that_stays_counts_only_the_final_failed_ask(lab, capsys):
    sent = Timed(lab, lambda text, n: limited("json"))
    assert lab.screen("--limit", "1", transport=sent) == 2
    counts = {
        k: int(v)
        for ln in lab.metrics.read_text().splitlines()
        if ln.startswith("hnx_decide_asks_total{") and (k := ln.rsplit(" ", 1)[0])
        for v in [ln.rsplit(" ", 1)[1]]
    }
    non_zero = {k: n for k, n in counts.items() if n}
    assert non_zero == {'hnx_decide_asks_total{question="memory-entry-fit",result="person"}': 1}, (
        "only the final try was counted, not each of the four 429s"
    )


def test_a_stop_during_a_wait_keeps_the_marks(lab, capsys):
    lab.configure(gateway_url=lab.fake.url, calls_per_minute=2)

    def stop(seconds):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        lab.screen(sleep=stop)
    assert len(lab.marks(capsys)) == 2 == len(lab.fake.bodies)


@pytest.mark.parametrize("value", [0, -1, 2.5, "20", True, None])
def test_a_bad_calls_per_minute_starts_nothing(lab, capsys, value):
    lab.configure(gateway_url=lab.fake.url, calls_per_minute=value)
    assert lab.screen() == 2
    assert "calls_per_minute is a whole number from 1" in capsys.readouterr().err
    assert lab.fake.bodies == []


def test_the_question_is_a_fail_closed_draft_with_a_fixture_of_every_reason():
    assert QUESTION.status == "draft" and QUESTION.fail_direction == "closed"
    path = Path(__file__).resolve().parents[2] / QUESTION.eval_set["fixture"]
    rows = [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) >= 60 and len({r["id"] for r in rows}) == len(rows)
    assert {r["gold"] for r in rows} == set(QUESTION.label_ids)
    assert sum(r["gold"] != "belongs" for r in rows) * 3 >= len(rows)
