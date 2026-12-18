# SPDX-License-Identifier: Apache-2.0
"""The Caldera client and the runner, against a fake server (an in-process HTTP server that keeps
the calls it gets).  Nothing here contacts a real server.  Guests, agents and addresses are
invented (documentation ranges)."""

from __future__ import annotations

import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from homelabnext.exercise import chain as chain_mod
from homelabnext.exercise import cli as xcli
from homelabnext.exercise import guard, runner
from homelabnext.exercise.caldera import CalderaClient, CalderaError
from homelabnext.exercise.record import load_record
from homelabnext.state import file_lock

KEY = "test-key-not-a-secret-7f3a"
RUN_GROUP_PREFIX = "hnx-exercise-"


# -- the fake server ----------------------------------------------------------------------------


class Fake:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, object]] = []
        self.keys: set[str] = set()
        self.version = "5.3.0"
        self.mode = "complete"  # or "hang": links never finish
        self.agents: dict[str, dict] = {}
        self.abilities: dict[str, dict] = {}
        self.adversaries: dict[str, dict] = {}
        self.ops: dict[str, dict] = {}
        self.next_op = 1  # operation ids are fixed and in order
        self.fail: set[tuple[str, str]] = set()  # (method, path prefix) answered with a 500
        self.on_operation_created = None  # callback(fake) to change the server's state

    def add_agent(self, paw, host, ip, group="red", platform="linux"):
        self.agents[paw] = {
            "paw": paw,
            "host": host,
            "host_ip_addrs": [ip],
            "group": group,
            "platform": platform,
        }

    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]

    def started(self):
        return [c for c in self.calls if c[0] == "PATCH" and c[2] == {"state": "running"}]

    def _links(self, op):
        out = []
        n = 0
        for paw, a in self.agents.items():
            if a["group"] != op["group"]:
                continue
            for ab in op["adversary"]["atomic_ordering"]:
                n += 1
                done = self.mode == "complete"
                out.append(
                    {
                        "paw": paw,
                        "cleanup": 0,
                        "ability": {"ability_id": ab},
                        "status": 0 if done else -3,
                        "plaintext_command": f"run {ab[:8]}",
                        "decide": f"2026-12-18T10:00:{n:02d}Z",
                        "collect": f"2026-12-18T10:00:{n:02d}Z" if done else None,
                        "finish": f"2026-12-18T10:01:{n:02d}Z" if done else None,
                    }
                )
        return out

    def handle(self, method, path, body):
        """Return (status, doc)."""
        for m, prefix in self.fail:
            if m == method and path.startswith(prefix):
                return 500, {"error": "boom"}
        parts = path.strip("/").split("/")
        head = parts[0]
        if method == "GET" and head == "health":
            return 200, {"application": "caldera", "version": self.version}
        if head == "agents":
            if method == "GET":
                return 200, list(self.agents.values())
            if method == "PATCH" and parts[1] in self.agents:
                self.agents[parts[1]].update(body)
                return 200, self.agents[parts[1]]
            return 404, {}
        if head == "abilities":
            if method == "PUT":
                self.abilities[parts[1]] = body
                return 200, body
            if method == "DELETE":
                return (200, {}) if self.abilities.pop(parts[1], None) else (404, {})
        if head == "adversaries":
            if method == "POST":
                self.adversaries[body["adversary_id"]] = body
                return 200, body
            if method == "DELETE":
                return (200, {}) if self.adversaries.pop(parts[1], None) else (404, {})
        if head == "operations":
            if method == "POST":
                oid = str(uuid.UUID(int=self.next_op))
                self.next_op += 1
                adv = self.adversaries[body["adversary"]["adversary_id"]]
                op = {
                    "id": oid,
                    "name": body["name"],
                    "group": body["group"],
                    "state": body["state"],
                    "adversary": {
                        "adversary_id": adv["adversary_id"],
                        "atomic_ordering": adv["atomic_ordering"],
                    },
                    "links": [],
                }
                self.ops[oid] = op
                if self.on_operation_created:
                    self.on_operation_created(self)
                return 200, op
            op = self.ops.get(parts[1])
            if op is None:
                return 404, {}
            if method == "GET" and len(parts) == 2:
                return 200, op
            if method == "GET" and parts[2] == "links":
                return 200, op["links"]
            if method == "DELETE":
                del self.ops[parts[1]]
                return 200, {}
            if method == "PATCH":
                state = body["state"]
                if state == "running":
                    op["links"] = self._links(op)
                    op["state"] = "finished" if self.mode == "complete" else "running"
                else:
                    op["state"] = state
                return 200, op
        return 404, {}


@pytest.fixture
def fake():
    f = Fake()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _do(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n)) if n else None
            path = self.path.removeprefix("/api/v2")
            f.keys.add(self.headers.get("KEY", ""))
            f.calls.append((self.command, path, body))
            if self.headers.get("KEY") != KEY:
                status, doc = 401, {}
            else:
                status, doc = f.handle(self.command, path, body)
            data = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _do

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    f.url = f"http://127.0.0.1:{srv.server_address[1]}"
    yield f
    srv.shutdown()
    srv.server_close()


# -- the lab ------------------------------------------------------------------------------------


def guest_doc(name, ip, *, tags=("range-target",), zone="isolated"):
    return {
        "id": f"guest:{name}",
        "kind": "vm",
        "provisioning": "terraform",
        "placement": {"node": "hv-a", "vmid": 300},
        "resources": {
            "cpu": {"cores": 1},
            "memory": {"size_mb": 1024},
            "disks": [{"name": "rootfs", "size_gb": 8, "pool": "fast"}],
        },
        "image": {"logical": "debian-12-cloudinit", "kind": "template-clone", "os_type": "linux-6"},
        "cloudinit": {"user": "ansible", "ssh_authorized_keys": ["operator"]},
        "network": {"zone": zone, "ip": ip, "firewall": "enabled"},
        "capability": "cap:orchestration",
        "tags": list(tags),
        "backup": {"policy": "none"},
        "owners": {"primary": "platform-team"},
        "status": "live",
    }


@pytest.fixture
def lab(tmp_path, fake):
    d = tmp_path / "guests"
    d.mkdir()
    docs = {
        "range-1": guest_doc("range-1", "192.0.2.50"),
        "siem-1": guest_doc("siem-1", "192.0.2.10", tags=("siem", "prod"), zone="mgmt"),
    }
    for name, doc in docs.items():
        (d / f"{name}.yml").write_text(yaml.safe_dump(doc))
    site = tmp_path / "site.yml"
    site.write_text(yaml.safe_dump({"scope": {"exclude": {"offensive": ["198.51.100.0/24"]}}}))
    key = tmp_path / "key"
    key.write_text(KEY + "\n")
    key.chmod(0o600)
    fake.add_agent("pawr1", "range-1", "192.0.2.50", group="red")
    fake.add_agent(
        "pawsiem", "other-host", "203.0.113.9", group="red"
    )  # not a target, not protected

    class Lab:
        guests, site_file, key_file, root = d, site, key, tmp_path

        def inventory(self):
            return guard.load_inventory(self.guests, self.site_file)

        def client(self):
            return CalderaClient(fake.url, self.key_file)

    return Lab()


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0
        self.hook = None

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s
        if self.hook:
            self.hook()


START = runner.StartCommand("alex")


def go(lab, fake, clock=None, targets=("range-1",), **kw):
    clock = clock or Clock()
    return runner.run(
        chain_mod.load_shipped("linux-first"),
        list(targets),
        start=kw.pop("start", START),
        inventory=lab.inventory,
        client=lab.client(),
        state_dir=lab.root / "state",
        clock=clock.now,
        sleep=clock.sleep,
        **kw,
    )


def assert_clean(lab, fake, groups):
    assert {p: a["group"] for p, a in fake.agents.items() if p in groups} == groups
    assert fake.abilities == {} and fake.adversaries == {}
    assert not (lab.root / "state" / "current.json").exists()


# -- the guard first ----------------------------------------------------------------------------


def test_a_guard_refusal_creates_and_starts_nothing(lab, fake):
    fake.add_agent("pawx", "siem-1", "192.0.2.10")  # an agent on a protected guest: rule 8
    res = go(lab, fake)
    assert res.record.guard == "refused" and res.record.status == "refused"
    assert any("rule 8" in r for r in res.record.guard_reasons)
    assert fake.writes() == []  # the fake server saw no call that creates or changes anything
    on_disk = load_record(res.record_path)  # a refused run still leaves a record
    assert on_disk.guard == "refused" and on_disk.steps == ()


def test_an_untagged_target_is_refused_before_anything_is_sent(lab, fake, tmp_path):
    (lab.guests / "range-1.yml").write_text(
        yaml.safe_dump(guest_doc("range-1", "192.0.2.50", tags=("lab",)))
    )
    res = go(lab, fake)
    assert res.record.status == "refused" and fake.writes() == []


def test_an_unreadable_server_means_a_refused_guard(lab, fake):
    fake.fail.add(("GET", "/agents"))
    res = go(lab, fake)
    assert res.record.guard == "refused" and res.record.status == "failed"
    assert fake.writes() == []


def test_the_run_needs_a_persons_start_command(lab, fake):
    with pytest.raises(runner.RunRefused):
        go(lab, fake, start=None)
    with pytest.raises(runner.RunRefused):
        runner.StartCommand("  ")
    assert fake.calls == []


def test_without_start_the_cli_only_plans(lab, fake, capsys):
    argv = [
        "run", "--chain", "linux-first", "--target", "range-1", "--guests", str(lab.guests),
        "--site", str(lab.site_file), "--by", "alex", "--url", fake.url,
        "--key-file", str(lab.key_file), "--state-dir", str(lab.root / "state"),
    ]  # fmt: skip
    assert xcli.main(argv) == 0
    assert "nothing was created" in capsys.readouterr().out
    assert fake.writes() == []
    assert xcli.main([*argv, "--start"]) == 0
    assert fake.started()


def test_a_chain_for_another_release_is_not_run(lab, fake):
    fake.version = "5.4.0"
    res = go(lab, fake)
    assert res.record.status == "failed" and fake.writes() == []


# -- a whole run --------------------------------------------------------------------------------


def test_a_run_goes_in_order_and_cleans_up(lab, fake):
    res = go(lab, fake)
    rec = res.record
    assert rec.status == "finished" and rec.guard == "passed" and res.cleanup_errors == ()
    assert rec.started_by == "alex" and rec.targets == ("range-1",)
    chain = chain_mod.load_shipped("linux-first")
    assert [s.technique for s in rec.steps] == [s.technique for s in chain.steps]
    assert all(s.ran and s.target == "range-1" for s in rec.steps)
    assert rec.steps[0].command  # the command as the server ran it
    assert rec.caldera_version == "5.3.0" and rec.caldera_operation_id
    # the order of what changed the server
    kinds = [(m, p.split("/")[1], b) for m, p, b in fake.writes()]
    heads = [(m, h) for m, h, _ in kinds]
    assert heads[0] == ("PATCH", "agents")  # into the run's group
    assert heads.index(("POST", "operations")) < heads.index(("PATCH", "operations"))
    create = next(b for m, h, b in kinds if (m, h) == ("POST", "operations"))
    assert create["state"] == "paused" and create["group"].startswith(RUN_GROUP_PREFIX)
    # the second look at the agents comes after the operation exists and before the start
    idx = [i for i, c in enumerate(fake.calls)]
    create_i = next(i for i in idx if fake.calls[i][:2] == ("POST", "/operations"))
    start_i = next(i for i in idx if fake.calls[i][2] == {"state": "running"})
    assert any(fake.calls[i][:2] == ("GET", "/agents") for i in range(create_i, start_i))
    assert_clean(lab, fake, {"pawr1": "red", "pawsiem": "red"})
    # the operation is kept (its results), finished
    assert [o["state"] for o in fake.ops.values()] == ["finished"]


def test_the_key_goes_in_the_header_and_nowhere_else(lab, fake):
    res = go(lab, fake)
    assert fake.keys == {KEY}
    assert KEY not in res.record_path.read_text()
    assert KEY not in repr(lab.client())
    paths = [c[1] for c in fake.calls]
    assert not any(KEY in p for p in paths)


def test_the_record_is_written_whole(lab, fake):
    res = go(lab, fake)
    leftovers = [p for p in res.record_path.parent.iterdir() if p != res.record_path]
    assert leftovers == []
    assert load_record(res.record_path).run_id == res.record.run_id


def test_the_chain_s_own_ability_is_created_and_removed(lab, fake):
    seen = {}

    def peek(f):
        seen.update(f.abilities)

    fake.on_operation_created = peek
    go(lab, fake)
    own = chain_mod.load_shipped("linux-first").abilities[0]
    assert own.id in seen and seen[own.id]["executors"][0]["cleanup"] == [own.cleanup]
    assert fake.abilities == {}


# -- the second guard ---------------------------------------------------------------------------


def test_the_second_guard_refusal_never_starts_and_removes_the_operation(lab, fake):
    def intruder(f):  # after the operation exists, an agent appears on a protected guest
        f.add_agent("pawsiem", "siem-1", "192.0.2.10", group="red")

    fake.on_operation_created = intruder
    res = go(lab, fake)
    assert res.record.guard == "refused" and res.record.status == "refused"
    assert any("rule 8" in r for r in res.record.guard_reasons)
    assert fake.started() == []
    assert fake.ops == {}  # removed
    assert_clean(lab, fake, {"pawr1": "red"})


def test_a_different_set_of_agents_in_the_group_aborts(lab, fake):
    def joiner(f):  # a second agent is moved into the run's group behind the runner's back
        group = f.ops[next(iter(f.ops))]["group"]
        f.agents["pawsiem"]["group"] = group

    fake.on_operation_created = joiner
    res = go(lab, fake)
    assert res.record.status == "refused" and res.record.guard == "refused"
    assert fake.started() == [] and fake.ops == {}
    assert_clean(lab, fake, {"pawr1": "red"})


def test_an_operation_that_is_not_paused_aborts(lab, fake):
    def running(f):
        f.ops[next(iter(f.ops))]["state"] = "running"

    fake.on_operation_created = running
    res = go(lab, fake)
    assert res.record.status == "refused" and fake.started() == []


def test_the_guest_records_are_read_again_before_the_start(lab, fake):
    def retag(f):  # the guest's record changes while the operation waits, paused
        (lab.guests / "range-1.yml").write_text(
            yaml.safe_dump(guest_doc("range-1", "192.0.2.50", tags=("range-target", "prod")))
        )

    fake.on_operation_created = retag
    res = go(lab, fake)
    assert res.record.status == "refused" and any("rule 4" in r for r in res.record.guard_reasons)
    assert fake.started() == []


# -- limits, locks, stops -----------------------------------------------------------------------


def test_the_time_limit_stops_the_operation(lab, fake):
    fake.mode = "hang"
    clock = Clock()
    res = go(lab, fake, clock, limits=runner.Limits(max_minutes=2, poll_seconds=30))
    assert res.record.status == "timed_out"
    assert ("PATCH", f"/operations/{next(iter(fake.ops))}", {"state": "finished"}) in fake.calls
    assert all(not s.ran for s in res.record.steps)
    assert_clean(lab, fake, {"pawr1": "red"})


def test_a_second_run_under_the_lock_does_nothing(lab, fake):
    state = lab.root / "state"
    state.mkdir()
    with file_lock(state / "run.lock"), pytest.raises(runner.RunBusy):
        go(lab, fake)
    assert fake.calls == []


def test_stop_reaches_a_run_in_progress(lab, fake):
    fake.mode = "hang"
    clock = Clock()
    seen = []

    def ask():
        if not seen:
            seen.append(runner.stop(lab.root / "state", lab.client()))

    clock.hook = ask
    # the run holds the lock while it polls; the stop from "another process" finds it busy
    res = go(lab, fake, clock)
    assert seen[0].outcome == "requested"
    assert res.record.status == "stopped"
    assert_clean(lab, fake, {"pawr1": "red"})
    assert not (lab.root / "state" / "stop.request").exists()


def test_the_step_limit_stops_the_run(lab, fake):
    fake.mode = "hang"
    clock = Clock()

    def extra_links():
        op = next(iter(fake.ops.values()))
        if len(op["links"]) <= 7:  # the chain has seven steps
            op["links"].append(dict(op["links"][0]))

    clock.hook = extra_links
    res = go(lab, fake, clock, limits=runner.Limits(max_steps=7, poll_seconds=1))
    assert res.record.status == "stopped"
    assert any("step limit" in r for r in res.record.guard_reasons)


def test_a_chain_longer_than_the_limit_is_not_started(lab, fake):
    res = go(lab, fake, limits=runner.Limits(max_steps=3))
    assert res.record.status == "failed" and fake.writes() == []


def test_an_ability_outside_the_chain_stops_the_run(lab, fake):
    fake.mode = "hang"
    clock = Clock()

    def odd():
        op = next(iter(fake.ops.values()))
        if op["links"] and not any(link.get("odd") for link in op["links"]):
            op["links"].append(
                {"paw": "pawr1", "cleanup": 0, "ability": {"ability_id": "x-other"}, "odd": 1,
                 "status": -3}
            )  # fmt: skip

    clock.hook = odd
    res = go(lab, fake, clock)
    assert res.record.status == "failed"
    assert any("not in the chain" in r for r in res.record.guard_reasons)


# -- cleanup on every path ----------------------------------------------------------------------


def test_a_failure_halfway_still_cleans_up(lab, fake):
    fake.fail.add(("POST", "/operations"))
    res = go(lab, fake)
    assert res.record.status == "failed" and res.record.guard == "passed"
    assert_clean(lab, fake, {"pawr1": "red"})


def test_an_interrupt_cleans_up_and_is_recorded(lab, fake):
    fake.mode = "hang"
    clock = Clock()

    hits = []

    def boom():
        if not hits:  # one interrupt, during the run; the cleanup that follows is not interrupted
            hits.append(1)
            raise KeyboardInterrupt

    clock.hook = boom
    with pytest.raises(KeyboardInterrupt):
        go(lab, fake, clock)
    assert_clean(lab, fake, {"pawr1": "red"})
    recs = list((lab.root / "state" / "records").glob("*.json"))
    assert len(recs) == 1 and load_record(recs[0]).status == "stopped"


def test_a_notice_that_fails_does_not_stop_the_run(lab, fake):
    def bad(text):
        raise RuntimeError("no channel")

    res = go(lab, fake, notice=bad)
    assert res.record.status == "finished" and res.warnings


def test_notices_name_who_and_where(lab, fake):
    texts = []
    go(lab, fake, notice=texts.append)
    assert len(texts) == 2 and "alex" in texts[0] and "range-1" in texts[0]


def test_what_could_not_be_undone_is_kept_for_stop(lab, fake):
    fake.fail.add(("DELETE", "/abilities"))
    res = go(lab, fake)
    assert res.cleanup_errors
    journal = lab.root / "state" / "current.json"
    assert journal.exists()
    with pytest.raises(runner.RunRefused):  # no new run until it is cleaned
        go(lab, fake)
    fake.fail.clear()
    out = runner.stop(lab.root / "state", lab.client())
    assert out.outcome == "cleaned" and out.errors == ()
    assert not journal.exists() and fake.abilities == {}
    assert runner.stop(lab.root / "state", lab.client()).outcome == "nothing"


# -- the client ---------------------------------------------------------------------------------


def test_the_client_refuses_plain_http_off_loopback(tmp_path):
    key = tmp_path / "k"
    key.write_text(KEY)
    key.chmod(0o600)
    with pytest.raises(CalderaError):
        CalderaClient("http://caldera.example.com:8888", key)
    with pytest.raises(CalderaError):
        CalderaClient("http://198.51.100.7:8888", key)
    CalderaClient("https://caldera.example.com:8443", key)
    CalderaClient("http://127.0.0.1:8888", key)
    CalderaClient("http://localhost:8888", key)


def test_the_client_refuses_odd_urls_and_loose_key_files(tmp_path):
    key = tmp_path / "k"
    key.write_text(KEY)
    key.chmod(0o640)
    with pytest.raises(CalderaError, match="0600"):
        CalderaClient("http://127.0.0.1:8888", key)
    key.chmod(0o600)
    for url in ("ftp://127.0.0.1", "http://u:p@127.0.0.1:8888", "http://127.0.0.1:8888/x?a=1"):
        with pytest.raises(CalderaError):
            CalderaClient(url, key)
    empty = tmp_path / "e"
    empty.write_text("\n")
    empty.chmod(0o600)
    with pytest.raises(CalderaError):
        CalderaClient("http://127.0.0.1:8888", empty)
    with pytest.raises(CalderaError):
        CalderaClient("http://127.0.0.1:8888", tmp_path / "missing")


def test_the_client_does_not_retry_and_never_shows_the_key(lab, fake):
    c = lab.client()
    fake.fail.add(("GET", "/health"))
    n = len(fake.calls)
    with pytest.raises(CalderaError) as exc:
        c.health()
    assert len(fake.calls) == n + 1 and KEY not in str(exc.value) and exc.value.status == 500


def test_the_client_refuses_ids_that_could_change_the_path(lab):
    c = lab.client()
    for bad in ("../x", "a/b", "", "a b"):
        with pytest.raises(CalderaError):
            c.delete_operation(bad)


def test_the_client_sends_the_wrong_key_nowhere_useful(tmp_path, fake):
    key = tmp_path / "k"
    key.write_text("wrong-key")
    key.chmod(0o600)
    with pytest.raises(CalderaError) as exc:
        CalderaClient(fake.url, key).health()
    assert exc.value.status == 401


# -- no override --------------------------------------------------------------------------------


def test_the_new_commands_add_no_way_past_the_guard():
    parser = xcli._parser()
    sub = next(a for a in parser._actions if hasattr(a, "choices") and a.choices)
    words = ("force", "override", "skip", "allow", "unsafe", "ignore")
    for name, p in sub.choices.items():
        for act in p._actions:
            for opt in act.option_strings:
                assert not any(w in opt for w in words), (name, opt)


def test_the_runner_reads_no_environment_variable():
    for mod in (runner, __import__("homelabnext.exercise.caldera", fromlist=["x"])):
        text = Path(mod.__file__).read_text()
        assert "os.environ" not in text and "getenv" not in text
    assert "environ" not in os.path.basename(runner.__file__)
