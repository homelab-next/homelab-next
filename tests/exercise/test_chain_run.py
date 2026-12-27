# SPDX-License-Identifier: Apache-2.0
"""``hnx exercise run`` against a fake emulation server: what it refuses, that nothing starts
then, and that cleanup and the record come out whatever happens.  Nothing here opens a socket;
guests are invented, with documentation addresses."""

from __future__ import annotations

import copy
import inspect
import os
import signal
import time

import pytest
import yaml
from test_chain import defined, doc
from test_guard import GOOD, guest_doc, site, write_inventory

import homelabnext.notify
from homelabnext.exercise import caldera, chain, guard, run
from homelabnext.exercise import cli as xcli
from homelabnext.exercise.record import load_record

KEY = "k3y-that-must-never-be-shown"


NEAR = "192.0.2."  # documentation addresses (RFC 5737); nothing here is dialled but localhost
ELSEWHERE = "198.51.100." + "9"
PORT, CLOSED = 8888, 1


def near(n):
    return f"{NEAR}{n}"


def agent(paw="p1", host="range-1", ip=f"{NEAR}50", **kw):
    return {
        "paw": paw,
        "host": host,
        "host_ip_addrs": [ip],
        "group": "range",
        "platform": "linux",
        "executors": ["sh"],
        "trusted": True,
    } | kw


class Fake:
    """Enough of the server: a paused operation that queues the adversary's abilities in order
    once running, and queues their cleanups when it is finished."""

    def __init__(self):
        self.agents = [agent()]
        self.abilities = {
            i: {
                "ability_id": i,
                "technique_id": a.technique,
                "executors": [{"name": "sh", "platform": "linux", "command": a.command}],
            }
            for i, a in chain.ALLOWED.items()
        }
        self.adversaries: dict = {}
        self.op = None
        self.links: list = []
        self.calls: list = []
        self.started = False
        self.fail = None  # a command that reports status 1
        self.hang = None  # a command that never finishes
        self.cleanup_status = 0
        self.hooks: dict = {}  # "METHOD path-prefix" -> callable(fake)
        self.broken: set = set()  # "METHOD path-prefix" answered with an error holding the key

    def __call__(self, method, path, body):
        self.calls.append(f"{method} {path}")
        for key, hook in list(self.hooks.items()):
            if f"{method} {path}".startswith(key):
                del self.hooks[key]
                hook(self)
        if any(f"{method} {path}".startswith(b) for b in self.broken):
            raise RuntimeError(f"boom KEY: {KEY}")
        parts = path.removeprefix("/api/v2/").split("/")
        return 200, copy.deepcopy(self._answer(method, parts, body))

    def _answer(self, method, parts, body):
        kind = parts[0]
        if kind == "health":
            return {"application": "Caldera", "version": chain.RELEASE}
        if kind == "agents":
            return self.agents
        if kind == "abilities":
            if method == "POST":
                self.abilities[body["ability_id"]] = body
            elif method == "DELETE":
                del self.abilities[parts[1]]
            else:
                return self.abilities[parts[1]]
        elif kind == "adversaries":
            if method == "POST":
                self.adversaries[body["adversary_id"]] = body
            else:
                del self.adversaries[parts[1]]
        elif len(parts) == 1:
            assert body["state"] == "paused"
            adversary = self.adversaries[body["adversary"]["adversary_id"]]
            held = [a for a in self.agents if a["group"] == body["group"]]
            self.queue_for = held  # the server's own list, whatever an answer says
            self.op = body | {"id": "op-1", "host_group": list(held), "adversary": adversary}
            return self.op
        elif len(parts) == 2:
            if method == "DELETE":
                self.op = None
                return None
            if method == "PATCH":
                self._set_state(body["state"])
            else:
                self._tick()
            return self.op
        elif method == "PATCH":
            next(x for x in self.links if x["id"] == parts[3])["status"] = body["status"]
        else:
            return self.links
        return {}

    def _set_state(self, state):
        self.op["state"] = state
        if state == "running":
            self.started = True
        if state == "finished" and self.started:
            self._queue_cleanups()

    def _tick(self):
        """One look of the client: queue the next step, or finish the open one."""
        if not self.op or self.op["state"] != "running":
            return
        open_ = [x for x in self.links if not x["finish"]]
        if open_:
            for x in open_:
                if x["command"] != self.hang:
                    x.update(finish="2026-01-01T00:00:02Z", status=int(x["command"] == self.fail))
            return
        done = {(x["paw"], x["ability"]["ability_id"]) for x in self.links}
        for ident in self.op["adversary"]["atomic_ordering"]:
            todo = [a for a in self.queue_for if (a["paw"], ident) not in done]
            if todo:
                command = self.abilities[ident]["executors"][0]["command"]
                for a in todo:
                    self._link(a["paw"], ident, command, status=-3)
                return
        self.op["state"] = "finished"
        self._queue_cleanups()

    def _link(self, paw, ident, command, **kw):
        self.links.append(
            {
                "id": f"link-{len(self.links)}",
                "paw": paw,
                "ability": {"ability_id": ident},
                "command": command,
                "cleanup": 0,
                "plaintext_command": command,
                "collect": "2026-01-01T00:00:01Z",
                "finish": None,
            }
            | kw
        )

    def _queue_cleanups(self):
        queued = set()
        for x in reversed([x for x in self.links if not x["cleanup"]]):
            ident = x["ability"]["ability_id"]
            for command in self.abilities[ident]["executors"][0].get("cleanup") or []:
                if (x["paw"], command) in queued:
                    continue
                queued.add((x["paw"], command))
                done = self.cleanup_status is not None
                self._link(
                    x["paw"],
                    ident,
                    command,
                    cleanup=1,
                    status=self.cleanup_status if done else -3,
                    finish="2026-01-01T00:00:03Z" if done else None,
                )

    def cleaned(self):
        return [x["command"] for x in self.links if x["cleanup"]]


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


@pytest.fixture(autouse=True)
def lock(tmp_path, monkeypatch):
    path = str(tmp_path / "run.lock")
    monkeypatch.setattr(run, "LOCK_PATH", path)
    return path


def inventory(tmp_path, guests=GOOD, exclude=(), age=0.0):
    d = tmp_path / "inv"
    d.mkdir()
    g = write_inventory(d, guests)
    then = time.time() - age  # hermetic: allow the age of a file is judged by the real clock
    for p in g.iterdir():
        os.utime(p, (then, then))
    s = d / "site.yml"
    s.write_text(yaml.safe_dump(site(*exclude)))
    return g, s


def the_chain(tmp_path, **kw):
    p = tmp_path / "chain.yml"
    p.write_text(yaml.safe_dump(doc(**kw)))
    return chain.load_chain(p)


def go(tmp_path, fake, targets=("range-1",), inv=None, clock=None, steps=None, **inv_kw):
    if inv is None:
        inv = guard.load_inventory(*inventory(tmp_path, **inv_kw))
    clock = clock or Clock()
    return run.run_chain(
        the_chain(tmp_path, **({"steps": steps} if steps else {})),
        list(targets),
        "range",
        inv,
        caldera.Caldera(fake),
        tmp_path / "state",
        started_by="tester",
        clock=clock,
        sleep=clock.sleep,
    )


def assert_nothing_started(fake, result, *words):
    assert result.exit_code == 2 and not fake.started
    assert fake.op is None and not fake.links and not fake.adversaries
    assert set(fake.abilities) == set(chain.ALLOWED)
    saved = load_record(result.record_path)
    assert (saved.status, saved.guard, saved.steps) == ("refused", "refused", ())
    text = " ".join(saved.guard_reasons)
    for word in words:
        assert word in text, text


def test_a_whole_run(tmp_path):
    fake = Fake()
    result = go(tmp_path, fake)
    assert result.exit_code == 0, result.messages
    saved = load_record(result.record_path)
    assert (saved.status, saved.guard, saved.cleanup) == ("finished", "passed", ())
    assert [(s.target, s.exec_status, s.ran) for s in saved.steps] == [
        ("range-1", "success", True)
    ] * 2
    assert fake.cleaned() == ["rm -f /tmp/marker"]
    assert set(fake.abilities) == set(chain.ALLOWED) and not fake.adversaries


def test_created_paused_checked_again_then_started(tmp_path):
    fake = Fake()
    go(tmp_path, fake)
    calls = fake.calls
    create = calls.index("POST /api/v2/operations")
    start = calls.index("PATCH /api/v2/operations/op-1")
    assert calls.index("GET /api/v2/agents") < create
    assert "GET /api/v2/agents" in calls[create:start]


BAD_GUESTS = {
    "bare": guest_doc("bare", near(60), tags=()),
    "prod-1": guest_doc("prod-1", near(61), tags=("range-target", "prod")),
    "planned": guest_doc("planned", near(62), status="planned"),
    "open-1": guest_doc("open-1", near(63), zone="lab"),
}


@pytest.mark.parametrize(
    ("targets", "inv_kw", "word"),
    [
        ((), {}, "rule 1"),
        (("no-such",), {}, "rule 2: guest:no-such"),
        (("bare",), {}, "rule 3: guest:bare"),
        (("prod-1",), {}, "rule 4: guest:prod-1"),
        (("planned",), {}, "rule 5: guest:planned"),
        (("open-1",), {}, "rule 5: guest:open-1"),
        (("range-1",), {"exclude": (f"{NEAR}0/24",)}, "rule 6: guest:range-1"),
        (("range-1", "siem-1"), {}, "guest:siem-1"),
    ],
)
def test_a_refused_target_touches_nothing(tmp_path, targets, inv_kw, word):
    fake = Fake()
    result = go(tmp_path, fake, targets, guests=GOOD | BAD_GUESTS, **inv_kw)
    assert_nothing_started(fake, result, word)
    assert fake.calls == []  # the server was not even asked


def test_a_stale_inventory_is_exit_2(tmp_path, capsys, monkeypatch):
    fake = Fake()
    code = cli_run(tmp_path, monkeypatch, fake, age=guard.INVENTORY_MAX_AGE + 100)
    assert code == 2 and fake.calls == [] and "rule 9" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("agents", "word"),
    [
        ([], "no agent"),
        ([agent(host="stranger", ip=near(99))], "maps to 0 targets"),
        ([agent(ip=near(51))], "maps to 0 targets"),
        ([agent(host_ip_addrs=[])], "maps to 0 targets"),
        ([agent(host_ip_addrs=[near(50), ELSEWHERE])], "maps to 0 targets"),
        ([agent(), agent("p9", "siem-1", near(10), group="other")], "rule 8"),
        ([agent(trusted=False)], "does not trust"),
        ([agent(platform="windows")], "cannot run every step"),
        ([agent(), agent()], "without its own id"),
    ],
)
def test_a_refused_agent_creates_nothing(tmp_path, agents, word):
    fake = Fake()
    fake.agents = agents
    result = go(tmp_path, fake)
    assert_nothing_started(fake, result, word)
    assert not any(c.startswith("POST") for c in fake.calls)


def test_an_agent_that_maps_to_two_targets(tmp_path):
    fake = Fake()  # the same guest named twice in the set
    result = go(tmp_path, fake, ("range-1", "guest:range-1"))
    assert_nothing_started(fake, result, "maps to 2 targets")


def test_a_target_without_an_agent(tmp_path):
    fake = Fake()
    assert_nothing_started(
        fake, go(tmp_path, fake, ("range-1", "range-2")), "guest:range-2", "no agent"
    )


@pytest.mark.parametrize(
    "joiner",
    [agent("p2", "stranger", near(99)), agent("p2", "range-1", near(50))],
    ids=["a stranger", "a second agent on the target"],
)
def test_an_agent_joins_before_the_paused_operation(tmp_path, joiner):
    fake = Fake()
    fake.hooks["POST /api/v2/operations"] = lambda f: f.agents.append(joiner)
    result = go(tmp_path, fake)
    assert_nothing_started(fake, result, "rule 7")
    assert "DELETE /api/v2/operations/op-1" in fake.calls
    assert "PATCH /api/v2/operations/op-1" not in fake.calls


def test_an_agent_joins_while_it_runs(tmp_path):
    fake = Fake()
    fake.hooks["PATCH /api/v2/operations/op-1"] = lambda f: f.agents.append(
        agent("p2", "stranger", near(99))
    )
    result = go(tmp_path, fake)
    assert result.exit_code == 1 and load_record(result.record_path).status == "failed"
    assert fake.op["state"] == "finished"


def test_a_changed_stock_ability_is_refused(tmp_path):
    fake = Fake()
    fake.abilities["bd527b63-9f9e-46e0-9816-b8434d2b8989"]["executors"][0]["command"] = "id"
    result = go(tmp_path, fake)
    assert result.exit_code == 2 and fake.op is None and "reviewed" in result.messages[0]


def test_another_release_is_refused(tmp_path, monkeypatch):
    fake = Fake()
    monkeypatch.setattr(run, "RELEASE", "9.9.9")
    assert_nothing_started(fake, go(tmp_path, fake), "release")


def test_a_hanging_step_hits_its_limit_is_cleaned_up_and_recorded(tmp_path):
    fake, clock = Fake(), Clock()
    fake.hang = "touch /tmp/marker"
    result = go(tmp_path, fake, clock=clock)
    assert result.exit_code == 1 and 60 < clock.now < 200, result.messages
    saved = load_record(result.record_path)
    assert saved.status == "timed_out" and saved.cleanup == ()
    assert [s.exec_status for s in saved.steps] == ["success", "unfinished"]
    assert fake.cleaned() == ["rm -f /tmp/marker"]
    assert fake.links[1]["status"] == -2  # dropped, so the server does not wait on it


def test_the_run_limit(tmp_path, monkeypatch):
    fake, clock = Fake(), Clock()
    monkeypatch.setattr(run, "POLL_SECONDS", 700)
    result = go(tmp_path, fake, clock=clock)
    assert load_record(result.record_path).status == "timed_out"
    assert any("run limit" in m for m in result.messages)


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_an_interrupt_cleans_up_and_records(tmp_path, signum):
    fake = Fake()
    fake.hang = "touch /tmp/marker"

    class Interrupting(Clock):
        def sleep(self, seconds):
            super().sleep(seconds)
            if len(fake.links) == 2:
                os.kill(os.getpid(), signum)

    before = signal.getsignal(signum)
    result = go(tmp_path, fake, clock=Interrupting())
    assert signal.getsignal(signum) is before
    assert result.exit_code == 1 and load_record(result.record_path).status == "stopped"
    assert fake.cleaned() == ["rm -f /tmp/marker"]


def test_an_interrupt_before_the_start_starts_nothing(tmp_path):
    fake = Fake()
    fake.hooks["POST /api/v2/operations"] = lambda f: os.kill(os.getpid(), signal.SIGINT)
    result = go(tmp_path, fake)
    assert result.exit_code == 2 and not fake.started and fake.op is None


@pytest.mark.parametrize("status", [1, None], ids=["it failed", "it never reported"])
def test_a_cleanup_that_is_not_confirmed_names_machine_and_step(tmp_path, status):
    fake = Fake()
    fake.cleanup_status = status
    result = go(tmp_path, fake)
    assert result.exit_code == 3
    (line,) = result.needs_hand
    assert "range-1: step 2 (T1053.003)" in line and "rm -f /tmp/marker" in line
    saved = load_record(result.record_path)
    assert saved.status == "failed" and saved.cleanup == (line,)
    assert fake.adversaries  # kept for the person to look at


def test_a_server_lost_after_the_start(tmp_path):
    fake = Fake()
    fake.hooks["PATCH /api/v2/operations/op-1"] = lambda f: f.broken.update({"GET", "PATCH"})
    result = go(tmp_path, fake)
    assert result.exit_code == 3 and any("step 2" in x for x in result.needs_hand)
    assert load_record(result.record_path).status == "failed"


def test_a_second_run_while_one_is_active_is_refused(tmp_path):
    inv = guard.load_inventory(*inventory(tmp_path))
    second = Fake()
    seen = []

    def try_second(_):
        with pytest.raises(run.RunRefused, match="another exercise run") as exc:
            go(tmp_path, second, inv=inv)
        seen.append(exc.value)

    fake = Fake()
    fake.hooks["POST /api/v2/operations"] = try_second
    assert go(tmp_path, fake, inv=inv).exit_code == 0
    assert seen and second.calls == []
    assert go(tmp_path, Fake(), inv=inv).exit_code == 0  # the lock is let go


def test_an_empty_group_is_every_agent_and_is_refused(tmp_path):
    with pytest.raises(run.RunRefused, match="group"):
        run.run_chain(
            the_chain(tmp_path),
            ["range-1"],
            " ",
            guard.Inventory((), ()),
            caldera.Caldera(Fake()),
            tmp_path,
            started_by="t",
        )


def no_waiting(monkeypatch):
    """The command calls the runner with the real clock: give it one that does not wait."""
    clock, real = Clock(), run.run_chain
    monkeypatch.setattr(
        run, "run_chain", lambda *a, **kw: real(*a, **kw, clock=clock, sleep=clock.sleep)
    )


def cli_args(tmp_path, g, s):
    the_chain(tmp_path)
    return [
        "run",
        "--chain",
        str(tmp_path / "chain.yml"),
        "--guests",
        str(g),
        "--site",
        str(s),
        "--state",
        str(tmp_path / "state"),
        "--server",
        f"http://emulation.example.com:{PORT}",
        "--group",
        "range",
        "--target",
        "range-1",
    ]


def cli_run(tmp_path, monkeypatch, fake, *more, **inv_kw):
    monkeypatch.setenv(caldera.KEY_ENV, KEY)
    monkeypatch.setattr(caldera, "http_transport", lambda server, key: fake)
    no_waiting(monkeypatch)
    return xcli.main([*cli_args(tmp_path, *inventory(tmp_path, **inv_kw)), *more])


@pytest.mark.parametrize("broken", [None, "GET /api/v2/health", "PATCH", "POST /api/v2/adv"])
def test_the_key_appears_nowhere(tmp_path, capsys, monkeypatch, broken):
    fake = Fake()
    if broken:
        fake.broken.add(broken)
    code = cli_run(tmp_path, monkeypatch, fake)
    assert (code == 0) is (broken is None)
    out = capsys.readouterr()
    records = [p.read_text() for p in (tmp_path / "state").glob("*.json")]
    assert records and KEY not in out.out + out.err + "".join(records)


def test_a_key_that_cannot_be_sent_is_not_echoed(tmp_path):
    for bad in ("", "two words", f"{KEY}\nX: 1"):
        with pytest.raises(caldera.ServerError) as exc:
            caldera.check_key(bad)
        assert KEY not in str(exc.value)


def test_a_transport_error_text_is_not_repeated():
    def bad(method, path, body):
        raise ValueError(f"Invalid header value {KEY!r}")

    with pytest.raises(caldera.ServerError) as exc:
        caldera.Caldera(bad).version()
    assert KEY not in str(exc.value) and exc.value.__suppress_context__


def test_the_key_can_come_from_a_file(tmp_path, monkeypatch):
    seen = []
    fake = Fake()
    monkeypatch.delenv(caldera.KEY_ENV, raising=False)
    monkeypatch.setattr(caldera, "http_transport", lambda s, key: seen.append(key) or fake)
    no_waiting(monkeypatch)
    (tmp_path / "key").write_text(KEY + "\n")
    args = cli_args(tmp_path, *inventory(tmp_path))
    assert xcli.main([*args, "--key-file", str(tmp_path / "key")]) == 0 and seen == [KEY]


def test_the_server_is_an_address_without_login_or_path():
    for bad in ("ftp://x", "http://u:p@host", "http://host/api", "host:8888"):
        with pytest.raises(caldera.ServerError):
            caldera.http_transport(bad, KEY)


def test_no_parameter_skips_a_check():
    assert list(inspect.signature(run.run_chain).parameters) == [
        "chain",
        "targets",
        "group",
        "inventory",
        "client",
        "state",
        "started_by",
        "clock",
        "sleep",
        "now",
        "report",
    ]
    sub = xcli._parser()._subparsers._group_actions[0].choices["run"]
    options = {o for a in sub._actions for o in a.option_strings}
    assert options == {"-h", "--help", "--chain", "--guests", "--site", "--state", "--server",
                       "--group", "--target", "--key-file", "--protect-tag", "--notify"}  # fmt: skip


def test_cleanups_sharing_a_command_all_have_to_succeed(tmp_path):
    two = [defined(), defined(command="touch /tmp/marker2")]
    two[1]["technique"] = "T1074.001"
    fake = Fake()

    def one_fails_one_passes(f):  # a server that queued one link per step
        base = {"paw": "p1", "cleanup": 1, "command": "rm -f /tmp/marker", "finish": "x"}
        f.links += [base | {"id": "c1", "status": 1}, base | {"id": "c2", "status": 0}]
        for x in f.links[-2:]:
            x["ability"] = f.links[0]["ability"]

    fake._queue_cleanups = lambda: one_fails_one_passes(fake)
    result = go(tmp_path, fake, steps=two)
    assert result.exit_code == 3, result.needs_hand
    assert any("step 1" in x for x in result.needs_hand)
    assert any("step 2" in x for x in result.needs_hand)


def test_a_failed_cleanup_is_still_owed_when_the_server_stops_answering(tmp_path):
    fake = Fake()
    fake.cleanup_status = 1

    class Losing(Clock):
        def sleep(self, seconds):
            super().sleep(seconds)
            if fake.cleaned():
                fake.broken.add("GET")

    result = go(tmp_path, fake, clock=Losing())
    assert result.exit_code == 3
    assert any("range-1: step 2" in x and "rm -f /tmp/marker" in x for x in result.needs_hand)


def test_a_server_that_never_answers_after_the_start_owes_every_cleanup(tmp_path):
    fake = Fake()
    fake.hooks["PATCH /api/v2/operations/op-1"] = lambda f: f.broken.update({"GET", "PATCH"})
    result = go(tmp_path, fake)
    assert result.exit_code == 3
    assert any("range-1: step 2" in x and "rm -f /tmp/marker" in x for x in result.needs_hand)


def test_no_link_at_all_after_the_start_needs_a_hand(tmp_path):
    fake = Fake()
    fake._tick = lambda: fake.op.update(state="finished") if fake.started else None
    result = go(tmp_path, fake)
    assert result.exit_code == 3
    assert any("range-1: step 2" in x for x in result.needs_hand)


def moved(f, **kw):
    """The approved agent changes, in the server's list and nowhere in the operation's answer."""
    f.agents[0] = f.agents[0] | kw


@pytest.mark.parametrize(
    "change",
    [
        lambda f: (moved(f, group="other", host_ip_addrs=[ELSEWHERE]), f.op.pop("host_group")),
        lambda f: moved(f, group="other", host_ip_addrs=[ELSEWHERE]),
        lambda f: f.op.pop("host_group"),
        lambda f: f.op.update(host_group=[]),
        lambda f: f.agents.clear(),
    ],
    ids=["moved, no host_group", "moved", "no host_group", "not held", "not listed"],
)
def test_an_approved_agent_that_moves_or_goes_stops_the_run(tmp_path, change):
    fake = Fake()
    fake.hang = "whoami"

    def after_start(f):
        f.hooks["GET /api/v2/operations/op-1"] = change

    fake.hooks["PATCH /api/v2/operations/op-1"] = after_start
    result = go(tmp_path, fake)
    assert load_record(result.record_path).status == "failed", result.messages
    assert any("agent" in m and "stopping" in m for m in result.messages)


def test_an_address_that_changes_mid_run_stops_it(tmp_path):
    fake = Fake()
    fake.hang = "whoami"

    def after_start(f):
        f.hooks["GET /api/v2/operations/op-1"] = lambda f: f.agents[0].update(
            host_ip_addrs=[ELSEWHERE]
        )

    fake.hooks["PATCH /api/v2/operations/op-1"] = after_start
    result = go(tmp_path, fake)
    assert load_record(result.record_path).status == "failed"
    assert any("an agent changed" in m for m in result.messages)


def test_the_agents_the_operation_holds_are_guarded(tmp_path):
    fake = Fake()

    def wrong_held(f):
        f.op["host_group"] = [f.agents[0] | {"host_ip_addrs": [ELSEWHERE]}]

    fake.hooks["GET /api/v2/operations/op-1"] = wrong_held
    assert_nothing_started(fake, go(tmp_path, fake), "maps to 0 targets")


def test_a_step_that_fails_is_never_finished(tmp_path):
    fake = Fake()
    fake.fail = "whoami"
    result = go(tmp_path, fake)
    assert result.exit_code == 1 and load_record(result.record_path).status == "failed"


@pytest.mark.parametrize(
    ("state", "code"),
    [("running", 1), ("run_one_link", 3)],  # the second shows no step: nothing confirms it
)
def test_an_operation_that_is_not_paused_is_not_started_and_is_checked(tmp_path, state, code):
    fake = Fake()
    fake.hooks["GET /api/v2/operations/op-1"] = lambda f: f.op.update(state=state)
    result = go(tmp_path, fake)
    assert result.exit_code == code and any("paused" in m for m in result.messages)
    assert fake.op["state"] == "finished"  # stopped and looked at, not started, not deleted
    assert not fake.started


def test_lines_are_reported_as_they_arise(tmp_path, capsys, monkeypatch):
    fake = Fake()
    fake.cleanup_status = 1
    lines: list[str] = []
    before_end = []
    fake.hooks["DELETE"] = lambda f: None
    inv = guard.load_inventory(*inventory(tmp_path))

    class Watching(Clock):
        def sleep(self, seconds):
            super().sleep(seconds)
            before_end.append(list(lines))

    clock = Watching()
    result = run.run_chain(
        the_chain(tmp_path),
        ["range-1"],
        "range",
        inv,
        caldera.Caldera(fake),
        tmp_path / "state",
        started_by="t",
        clock=clock,
        sleep=clock.sleep,
        report=lines.append,
    )
    assert any("started" in x for x in before_end[0])
    assert any("cleanup failed" in x for x in before_end[-1])
    assert f"NEEDS A HAND: {result.needs_hand[0]}" in lines


def test_a_report_that_cannot_be_written_does_not_cut_cleanup(tmp_path):
    fake = Fake()

    def gone(text):
        raise BrokenPipeError

    clock = Clock()
    result = run.run_chain(
        the_chain(tmp_path),
        ["range-1"],
        "range",
        guard.load_inventory(*inventory(tmp_path)),
        caldera.Caldera(fake),
        tmp_path / "state",
        started_by="t",
        clock=clock,
        sleep=clock.sleep,
        report=gone,
    )
    assert result.exit_code == 0 and fake.cleaned()


@pytest.mark.parametrize(
    "call",
    [
        "GET /api/v2/health",
        "GET /api/v2/abilities",
        "POST /api/v2/operations",
        "GET /api/v2/operations/op-1",
    ],
)
def test_an_interrupt_is_seen_after_the_call_that_was_under_way(tmp_path, call):
    fake = Fake()
    fake.hooks[call] = lambda f: os.kill(os.getpid(), signal.SIGINT)
    result = go(tmp_path, fake)
    after = fake.calls[next(n for n, c in enumerate(fake.calls) if c.startswith(call)) + 1 :]
    assert all(c.startswith("DELETE") for c in after), after  # only the tidying up
    assert not fake.started and result.exit_code == 2


class Answer:
    status = 200

    def __init__(self, chunks, delay=0.0):
        self.chunks, self.delay = iter(chunks), delay

    def read1(self, n=-1):
        time.sleep(self.delay)
        return next(self.chunks, b"")

    def read(self, n=-1):
        return b"".join(iter(self.read1, b""))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def opener(monkeypatch, answer):
    class Opener:
        def open(self, req, timeout):
            return answer

    monkeypatch.setattr(caldera.urllib.request, "build_opener", lambda *a: Opener())


def test_an_answer_has_a_size_limit(monkeypatch):
    monkeypatch.setattr(caldera, "MAX_ANSWER", 100, raising=False)
    opener(monkeypatch, Answer([b"[" + b"1," * 100 + b"1]"]))
    client = caldera.Caldera(caldera.http_transport(f"http://localhost:{CLOSED}", KEY))
    with pytest.raises(caldera.ServerError):
        client.agents()


def test_a_call_has_a_total_time_limit(monkeypatch):
    monkeypatch.setattr(caldera, "CALL_LIMIT", 0.3, raising=False)
    opener(monkeypatch, Answer([b"[", *[b" "] * 100, b"]"], delay=0.05))
    client = caldera.Caldera(caldera.http_transport(f"http://localhost:{CLOSED}", KEY))
    began = time.monotonic()
    with pytest.raises(caldera.ServerError, match="TimeoutError"):
        client.agents()
    assert time.monotonic() - began < 2


@pytest.mark.parametrize(
    ("server", "warns"),
    [
        (f"http://emulation.example.com:{PORT}", True),
        (f"https://emulation.example.com:{PORT}", False),
        (f"http://localhost:{PORT}", False),
        (f"http://[::1]:{PORT}", False),
    ],
)
def test_plain_http_off_this_machine_is_warned_about(tmp_path, capsys, monkeypatch, server, warns):
    monkeypatch.setenv(caldera.KEY_ENV, KEY)
    monkeypatch.setattr(caldera, "http_transport", lambda s, key: Fake())
    no_waiting(monkeypatch)
    args = cli_args(tmp_path, *inventory(tmp_path))
    args[args.index("--server") + 1] = server
    assert xcli.main(args) == 0
    assert ("unencrypted" in capsys.readouterr().err) is warns


# --- the start and end notice ---------------------------------------------------------------


def notices(monkeypatch, fail_on=None):
    sent = []

    def notice(title, body):
        if title == fail_on:
            raise OSError("no route")
        sent.append((title, body))

    monkeypatch.setattr(xcli, "_notifier", lambda path: notice)
    return sent


def test_a_run_posts_a_notice_at_start_and_end(tmp_path, monkeypatch):
    sent = notices(monkeypatch)
    assert cli_run(tmp_path, monkeypatch, Fake(), "--notify", "n.yml") == 0
    assert [t for t, _ in sent] == ["exercise run starting", "exercise run ended"]
    assert "range-1" in sent[0][1] and "finished, run " in sent[1][1]


def test_no_start_notice_means_no_run(tmp_path, monkeypatch, capsys):
    notices(monkeypatch, fail_on="exercise run starting")
    fake = Fake()
    assert cli_run(tmp_path, monkeypatch, fake, "--notify", "n.yml") == 2
    assert not fake.calls and "nothing was run" in capsys.readouterr().err


def test_a_lost_end_notice_keeps_the_runs_exit_code(tmp_path, monkeypatch, capsys):
    notices(monkeypatch, fail_on="exercise run ended")
    assert cli_run(tmp_path, monkeypatch, Fake(), "--notify", "n.yml") == 0
    assert "end notice was not sent" in capsys.readouterr().err


def test_an_empty_notify_value_is_an_error_and_nothing_runs(tmp_path, monkeypatch, capsys):
    fake = Fake()
    assert cli_run(tmp_path, monkeypatch, fake, "--notify", "") == 2
    assert not fake.calls and "notice settings" in capsys.readouterr().err


@pytest.mark.parametrize("escaping", [OSError("disk"), KeyboardInterrupt()])
def test_an_escaping_error_ends_with_state_unknown(tmp_path, monkeypatch, escaping):
    sent = notices(monkeypatch)

    def boom(*args, **kw):
        raise escaping

    monkeypatch.setattr(run, "run_chain", boom)
    with pytest.raises(type(escaping)):
        cli_run(tmp_path, monkeypatch, Fake(), "--notify", "n.yml")
    assert "state unknown, and steps may have run" in sent[-1][1]


def real_channel(tmp_path, monkeypatch, ceiling):
    """The real notifier, its requests caught where they would leave."""
    posts = []

    class Answer:
        status = 200

    def opener(request, timeout):
        posts.append((request.get_header("Title"), request.data.decode()))
        return Answer()

    real = homelabnext.notify.default_sender
    monkeypatch.setattr(
        homelabnext.notify,
        "default_sender",
        lambda **kw: real(endpoint="https://notify.example.com", opener=opener, **kw),
    )
    token = tmp_path / "token"
    token.write_text("t0ken\n")
    token.chmod(0o600)
    settings = tmp_path / "notify.yml"
    settings.write_text(
        yaml.safe_dump(
            {"domain": "example.com", "topic": "lab", "token_file": str(token), "ceiling": ceiling}
        )
    )
    return str(settings), posts


def test_the_real_notifier_posts_the_start_and_end(tmp_path, monkeypatch):
    path, posts = real_channel(tmp_path, monkeypatch, "amber")
    assert cli_run(tmp_path, monkeypatch, Fake(), "--notify", path) == 0
    assert [t for t, _ in posts] == ["exercise run starting", "exercise run ended"]


def test_a_ceiling_that_withholds_the_start_notice_refuses_the_run(tmp_path, monkeypatch, capsys):
    path, posts = real_channel(tmp_path, monkeypatch, "green")
    fake = Fake()
    assert cli_run(tmp_path, monkeypatch, fake, "--notify", path) == 2
    assert not fake.calls and "ceiling" in capsys.readouterr().err
    assert [t for t, _ in posts] == ["Notification withheld (TLP)"]
