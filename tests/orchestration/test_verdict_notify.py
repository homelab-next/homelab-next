# SPDX-License-Identifier: Apache-2.0
"""``hnx orchestration verdict notify``: an agent's PAGE reaches the operator once, a recovery once.

The controller is a loopback fake serving the job API's two reads; the channel is a loopback fake
of the notify service (real HTTP end to end in the last tests), or the notifier's own fake sender.
"""

from __future__ import annotations

import ipaddress
import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import parse_qs, urlsplit

import pytest

from homelabnext.notify import FakeSender, Notifier
from homelabnext.notify.core_pairs import AGENT_UNMEASURED, AGENT_VERDICT_PAGE, CORE_PAIRS
from homelabnext.orchestration import cli as orch_cli
from homelabnext.orchestration import verdict as v

LOOP = str(ipaddress.IPv4Address(0x7F000001))
NOW = 1_800_000_000.0
ISO = "2027-01-15T08:00:00Z"  # 1_800_000_000 is 2027-01-15T08:00:00Z


def job(
    run_id,
    state="done",
    *,
    shadow=False,
    age=60,
    retried=False,
    failure=None,
    agent="example-agent",
):
    from datetime import UTC, datetime

    fin = datetime.fromtimestamp(NOW - age, UTC).isoformat().replace("+00:00", "Z")
    out = {"run_id": run_id, "agent_key": agent, "state": state, "shadow": shadow,
           "created_at": fin, "finished_at": fin}  # fmt: skip
    if failure:
        out["failure_class"] = failure
    if retried:
        out["retried_by_run_id"] = "x"
    return out


class FakeController(BaseHTTPRequestHandler):
    jobs: ClassVar[dict[str, list[dict]]] = {}
    answers: ClassVar[dict[str, str]] = {}
    auth: ClassVar[list[str | None]] = []
    queries: ClassVar[list[dict]] = []

    def log_message(self, *_a):
        pass

    def do_GET(self):
        type(self).auth.append(self.headers.get("Authorization"))
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/jobs":
            type(self).queries.append(q)
            body = {"jobs": type(self).jobs.get(q.get("agent", ""), []), "limit": 20}
        elif u.path.startswith("/jobs/"):
            rid = u.path.rsplit("/", 1)[1]
            body = {"run_id": rid, "response_body": type(self).answers.get(rid, "")}
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class FakeNotify(BaseHTTPRequestHandler):
    posts: ClassVar[list[tuple[str, dict, str]]] = []

    def log_message(self, *_a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        type(self).posts.append((self.path, dict(self.headers), self.rfile.read(n).decode()))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


@pytest.fixture
def servers():
    FakeController.jobs, FakeController.answers = {}, {}
    FakeController.auth, FakeController.queries = [], []
    FakeNotify.posts = []
    ctl = HTTPServer((LOOP, 0), FakeController)
    chan = HTTPServer((LOOP, 0), FakeNotify)
    for s in (ctl, chan):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://{LOOP}:{ctl.server_port}", f"http://{LOOP}:{chan.server_port}"
    for s in (ctl, chan):
        s.shutdown()
        s.server_close()


def secret(path: Path, value="tok-1234567890"):
    path.write_text(value + "\n")
    path.chmod(0o600)
    return str(path)


# fake placeholders, built at runtime so no key-shaped literal sits in the source
NOTIFY_TOPIC = "-".join(["verdict", "test"])
NOTIFY_TOKEN = "t" * 12


def config(tmp_path, url, *, agents=None, notify=None):
    cfg = {
        "controller_url": url,
        "token_file": secret(tmp_path / "ctl-token"),
        "state": str(tmp_path / "state" / "notify.json"),
        "agents": agents or [{"agent_key": "example-agent"}],
    }
    if notify is not False:
        cfg["notify"] = notify or {
            "topic": NOTIFY_TOPIC,
            "token_file": secret(tmp_path / "notify-token", NOTIFY_TOKEN),
            "ceiling": "red",
            "allow_plaintext": True,
        }
    p = tmp_path / "settings.json"
    p.write_text(json.dumps(cfg))
    return str(p)


# ---------------------------------------------------------------- the verdict line


@pytest.mark.parametrize(
    "answer, want",
    [
        ("all fine\nVERDICT: NO PAGE", "NO PAGE"),
        ("VERDICT: PAGE", "PAGE"),
        ("**VERDICT: PAGE**", "PAGE"),
        ("## VERDICT: COULD NOT MEASURE.", "COULD NOT MEASURE"),
        ("> `VERDICT: NO PAGE`\n", "NO PAGE"),
        ("VERDICT: PAGE\nmore\nVERDICT: NO PAGE", "NO PAGE"),  # the last line counts
        ("I would not write VERDICT: PAGE here, it is a sentence", None),
        ("verdict: page", None),  # case-sensitive: the contract is exact
        ("VERDICT: MAYBE", None),
        ("VERDICT: PAGE and then some words", None),
        ("", None),
        (None, None),
        (42, None),
    ],
)
def test_parse_verdict(answer, want):
    assert v.parse_verdict(answer) == want


def test_the_two_problem_pairs_are_core_pairs_with_stable_titles():
    for pair in (AGENT_VERDICT_PAGE, AGENT_UNMEASURED):
        assert CORE_PAIRS[pair[0]] == pair[1]
        assert not any(c.isdigit() for c in pair[0] + pair[1])  # no volatile counts (LL-208)


# ---------------------------------------------------------------- judging


def run_judge(servers, tmp_path, jobs, answers=None, **agent):
    url, _ = servers
    FakeController.jobs["example-agent"] = jobs
    FakeController.answers.update(answers or {})
    settings = v.load_settings(config(tmp_path, url, notify=False))
    return v.judge(v.AgentSetting("example-agent", **agent), v.Controller(settings), NOW)


def test_done_page_is_a_page_and_carries_the_answer(servers, tmp_path):
    j = run_judge(servers, tmp_path, [job("r2")], {"r2": "UPS pm: on battery\nVERDICT: PAGE"})
    assert (j.state, j.verdict, j.run_id) == ("page", "PAGE", "r2")
    assert "on battery" in j.answer
    assert FakeController.auth[0] == "Bearer tok-1234567890"
    assert FakeController.queries[0] == {"agent": "example-agent", "limit": "100"}


def test_done_no_page_is_ok(servers, tmp_path):
    j = run_judge(servers, tmp_path, [job("r2")], {"r2": "fine\nVERDICT: NO PAGE"})
    assert j.state == "ok"


def test_the_agents_own_could_not_measure_is_unmeasured(servers, tmp_path):
    j = run_judge(servers, tmp_path, [job("r2")], {"r2": "VERDICT: COULD NOT MEASURE"})
    assert (j.state, j.verdict) == ("unmeasured", "COULD NOT MEASURE")


def test_an_answer_without_a_verdict_is_never_read_as_clean(servers, tmp_path):
    j = run_judge(servers, tmp_path, [job("r2")], {"r2": "everything looks fine to me"})
    assert (j.state, j.verdict) == ("unmeasured", "no verdict")


@pytest.mark.parametrize("state", ["failed", "budget_killed"])
def test_a_failed_run_is_unmeasured_not_ok(servers, tmp_path, state):
    j = run_judge(servers, tmp_path, [job("r2", state, failure="timeout")])
    assert (j.state, j.verdict) == ("unmeasured", "failed run")
    assert "timeout" in j.detail


def test_a_run_in_flight_is_not_judged(servers, tmp_path):
    assert (
        run_judge(servers, tmp_path, [job("r3", "running"), job("r2")], {"r2": "VERDICT: PAGE"})
        is None
    )
    assert run_judge(servers, tmp_path, [job("r3", "queued"), job("r2", "failed")]) is None


def test_shadow_and_cancelled_jobs_are_looked_past(servers, tmp_path):
    jobs = [job("r4", shadow=True), job("r3", "cancelled"), job("r2")]
    j = run_judge(servers, tmp_path, jobs, {"r4": "VERDICT: PAGE", "r2": "VERDICT: NO PAGE"})
    assert (j.state, j.run_id) == ("ok", "r2")


@pytest.mark.parametrize("state", ["running", "done", "failed"])
def test_a_newer_memory_pass_leaves_the_last_judgement(servers, tmp_path, state):
    jobs = [{**job("p1", state), "purpose": "consolidate"}, job("r2")]
    j = run_judge(servers, tmp_path, jobs, {"p1": "VERDICT: NO PAGE", "r2": "VERDICT: PAGE"})
    assert (j.state, j.run_id) == ("page", "r2")


def test_no_run_at_all_is_unmeasured(servers, tmp_path):
    assert run_judge(servers, tmp_path, []).state == "unmeasured"
    assert run_judge(servers, tmp_path, [job("r1", shadow=True)]).state == "unmeasured"


def test_max_age_makes_a_silent_agent_unmeasured(servers, tmp_path):
    jobs = [job("r2", age=7200)]
    answers = {"r2": "VERDICT: NO PAGE"}
    assert run_judge(servers, tmp_path, jobs, answers).state == "ok"
    stale = run_judge(servers, tmp_path, jobs, answers, max_age_s=3600)
    assert (stale.state, stale.verdict) == ("unmeasured", "stale")


# ---------------------------------------------------------------- the notifier path


def notifier():
    sender = FakeSender()
    return Notifier(sender, _Mem()), sender


class _Mem:
    def __init__(self):
        self.d = {}

    def get(self, k, default=None):
        return self.d.get(k, default)

    def put(self, k, val):
        self.d[k] = val

    def delete(self, k):
        self.d.pop(k, None)


def J(state, verdict="x", run="r1", answer=""):
    return v.Judgement("example-agent", state, verdict, run, f"run {run}", answer)


def test_a_standing_page_is_one_page_and_the_recovery_is_one_message():
    n, sender = notifier()
    assert v.notify([J("page", "PAGE", answer="UPS on battery\nVERDICT: PAGE")], n) == [
        "agent-verdict/example-agent"
    ]
    for run in ("r2", "r3", "r4"):  # the same verdict on later runs: nothing more
        assert v.notify([J("page", "PAGE", run)], n) == []
    assert sender.titles == [AGENT_VERDICT_PAGE[0]]
    page = sender.sent[0]
    assert (page.level, page.effective_priority) == ("crit", 5)
    assert page.body.startswith("example-agent: run r1")
    assert "UPS on battery" in page.body  # the agent's own words are in the page
    assert v.notify([J("ok", "NO PAGE", "r5")], n) == ["agent-verdict/example-agent"]
    assert v.notify([J("ok", "NO PAGE", "r6")], n) == []  # a clean run after the recovery is silent
    assert sender.titles == [AGENT_VERDICT_PAGE[0], AGENT_VERDICT_PAGE[1]]
    assert sender.sent[1].effective_priority == 2  # good news is shown, without a sound


def test_a_clean_agent_never_pages():
    n, sender = notifier()
    assert v.notify([J("ok", "NO PAGE")], n) == []
    assert sender.sent == []


def test_unmeasured_is_its_own_pair_and_page_to_unmeasured_is_a_new_page():
    n, sender = notifier()
    v.notify([J("page", "PAGE")], n)
    v.notify([J("unmeasured", "failed run")], n)
    v.notify([J("ok", "NO PAGE")], n)
    assert sender.titles == [AGENT_VERDICT_PAGE[0], AGENT_UNMEASURED[0], AGENT_UNMEASURED[1]]


def test_a_failed_delivery_is_retried_on_the_next_pass():
    n, sender = notifier()
    sender.fail_next = 1
    with pytest.raises(Exception, match="fake sender"):
        v.notify([J("page", "PAGE")], n)
    assert v.notify([J("page", "PAGE")], n) == ["agent-verdict/example-agent"]
    assert sender.titles == [AGENT_VERDICT_PAGE[0]]


def test_two_agents_are_two_keys():
    n, sender = notifier()
    a = J("page", "PAGE")
    b = v.Judgement("other-agent", "page", "PAGE", "r9", "run r9")
    assert len(v.notify([a, b], n)) == 2
    assert len(sender.sent) == 2


# ---------------------------------------------------------------- the command, end to end


def test_dry_run_prints_the_judgement_and_sends_nothing(servers, tmp_path, capsys):
    url, _ = servers
    FakeController.jobs["example-agent"] = [job("r2")]
    FakeController.answers["r2"] = "UPS on battery\nVERDICT: PAGE"
    cfg = config(tmp_path, url, notify=False)
    assert v.main(["notify", "--config", cfg, "--no-notify", "--now", ISO]) == 0
    out = capsys.readouterr().out
    assert "example-agent: page (PAGE)" in out
    assert FakeNotify.posts == []
    assert not (tmp_path / "state").exists()  # a dry run keeps no state


def test_end_to_end_one_page_one_recovery_over_real_http(servers, tmp_path, monkeypatch):
    url, notify_url = servers
    monkeypatch.setenv("HNX_ENDPOINT_NOTIFY", notify_url)
    cfg = config(tmp_path, url)
    FakeController.jobs["example-agent"] = [job("r2")]
    FakeController.answers["r2"] = "UPS on battery\nVERDICT: PAGE"
    for _ in range(3):  # the timer fires again and again on the same newest run
        assert v.main(["notify", "--config", cfg, "--now", ISO]) == 0
    assert len(FakeNotify.posts) == 1
    path, headers, body = FakeNotify.posts[0]
    assert path == "/" + NOTIFY_TOPIC
    assert headers["Title"] == AGENT_VERDICT_PAGE[0]
    assert headers["Priority"] == "5"
    assert headers["Authorization"] == "Bearer " + NOTIFY_TOKEN
    assert "UPS on battery" in body
    # the next run is clean: exactly one recovery, then silence
    FakeController.jobs["example-agent"] = [job("r3"), job("r2")]
    FakeController.answers["r3"] = "VERDICT: NO PAGE"
    for _ in range(2):
        assert v.main(["notify", "--config", cfg, "--now", ISO]) == 0
    assert [p[1]["Title"] for p in FakeNotify.posts] == [
        AGENT_VERDICT_PAGE[0],
        AGENT_VERDICT_PAGE[1],
    ]


def test_the_state_survives_a_restart(servers, tmp_path, monkeypatch):
    url, notify_url = servers
    monkeypatch.setenv("HNX_ENDPOINT_NOTIFY", notify_url)
    cfg = config(tmp_path, url)
    FakeController.jobs["example-agent"] = [job("r2")]
    FakeController.answers["r2"] = "VERDICT: PAGE"
    v.main(["notify", "--config", cfg, "--now", ISO])
    assert json.loads((tmp_path / "state" / "notify.json").read_text())  # on disk
    v.main(["notify", "--config", cfg, "--now", ISO])  # a new process: the same state file
    assert len(FakeNotify.posts) == 1


def test_an_unreadable_controller_is_exit_100_and_judges_nothing(tmp_path, monkeypatch, capsys):
    s = HTTPServer((LOOP, 0), FakeController)
    port = s.server_port
    s.server_close()  # nothing listens
    cfg = config(tmp_path, f"http://{LOOP}:{port}", notify=False)
    assert v.main(["notify", "--config", cfg, "--no-notify"]) == 100
    assert "could not be reached" in capsys.readouterr().err


def test_a_dead_channel_is_exit_100_and_the_page_is_retried(servers, tmp_path, monkeypatch):
    url, notify_url = servers
    dead = HTTPServer((LOOP, 0), FakeNotify)
    dead_url = f"http://{LOOP}:{dead.server_port}"
    dead.server_close()
    monkeypatch.setenv("HNX_ENDPOINT_NOTIFY", dead_url)
    cfg = config(tmp_path, url)
    FakeController.jobs["example-agent"] = [job("r2")]
    FakeController.answers["r2"] = "VERDICT: PAGE"
    assert v.main(["notify", "--config", cfg, "--now", ISO]) == 100
    monkeypatch.setenv("HNX_ENDPOINT_NOTIFY", notify_url)
    assert v.main(["notify", "--config", cfg, "--now", ISO]) == 0
    assert len(FakeNotify.posts) == 1


def test_orchestration_cli_routes_verdict_before_it_opens_a_store(servers, tmp_path, capsys):
    url, _ = servers
    FakeController.jobs["example-agent"] = [job("r2")]
    FakeController.answers["r2"] = "VERDICT: NO PAGE"
    cfg = config(tmp_path, url, notify=False)
    assert orch_cli.main(["verdict", "notify", "--config", cfg, "--no-notify", "--now", ISO]) == 0
    assert "example-agent: ok (NO PAGE)" in capsys.readouterr().out


# ---------------------------------------------------------------- the settings


def bad(tmp_path, **over):
    cfg = json.loads(Path(config(tmp_path, f"http://{LOOP}:9", notify=False)).read_text())
    cfg.update(over)
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(cfg))
    return str(p)


@pytest.mark.parametrize(
    "over, msg",
    [
        ({"controller_url": f"ftp://{LOOP}:1"}, "controller_url"),
        ({"controller_url": f"http://u:p@{LOOP}:1"}, "controller_url"),
        ({"controller_url": f"http://{LOOP}:1/jobs"}, "controller_url"),
        ({"agents": [{"agent_key": "Bad Key"}]}, "agent_key"),
        ({"agents": [{"agent_key": "a"}, {"agent_key": "a"}]}, "twice"),
        ({"agents": [{"agent_key": "a", "max_age_s": 5}]}, "max_age_s"),
        ({"agents": [{"agent_key": "a", "extra": 1}]}, "an agent is"),
        ({"allow_plaintext": "false"}, "allow_plaintext"),
        ({"surprise": 1}, "unknown setting"),
    ],
)
def test_settings_refuse(tmp_path, over, msg):
    with pytest.raises(v.SettingsError, match=msg):
        v.load_settings(bad(tmp_path, **over))


def test_a_token_over_plain_http_to_another_host_is_refused(tmp_path):
    other = str(ipaddress.IPv4Address(0xC000020A))  # documentation range
    settings = v.load_settings(bad(tmp_path, controller_url=f"http://{other}:9"))
    with pytest.raises(v.SettingsError):
        v.Controller(settings)


def test_a_group_readable_token_file_is_refused(servers, tmp_path, capsys, monkeypatch):
    url, _ = servers
    cfg = config(tmp_path, url, notify=False)
    real = Path.stat

    def looser(self, *a, **k):  # the file reports a group-readable mode (nothing is chmod-ed)
        st = real(self, *a, **k)
        mode = st.st_mode | stat.S_IRGRP if self.name == "ctl-token" else st.st_mode
        return os.stat_result((mode, *tuple(st)[1:]))

    monkeypatch.setattr(Path, "stat", looser)
    assert v.main(["notify", "--config", cfg, "--no-notify"]) == 100  # read at call time: blind
    # and the secret itself never appears in a message
    assert "tok-1234567890" not in capsys.readouterr().err
