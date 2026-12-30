# SPDX-License-Identifier: Apache-2.0
"""``hnx status memory-reader``, ``propose`` (ADR-0070 step 10a).  In ssh's place stands a
program that runs the real command ``page`` on a made-up tree, or says what a test wrote for it.
The broker is a stand-in object, or a real broker over a manifest made here."""

from __future__ import annotations

import copy
import json
import logging
import os
import sys
from pathlib import Path

import pytest

from conformance.protocols.broker import BrokerError, Denied, InvalidArguments
from homelabnext.broker.server import BrokerServer, supported
from homelabnext.broker.service import BrokerService
from homelabnext.status import memory_reader as mr
from tests.modules.test_memory_files_send import SendLab
from tests.modules.test_memory_files_takeout import CANARY, PLANTED
from tests.status.test_memory_reader import Served

pytestmark = pytest.mark.skipif(not supported(), reason="needs SO_PEERCRED and pidfd (Linux)")

ROOT = Path(__file__).resolve().parents[2]

STAND_IN = """#!{python}
import os, sys
from pathlib import Path
here = Path(__file__).resolve().parent
line = sys.stdin.readline()
with (here / "asked").open("a") as f:
    f.write(line)
if (here / "answer").exists():
    sys.stdout.write((here / "answer").read_text())
    sys.exit(0)
os.environ["PYTHONPATH"] = {path!r}
read, write = os.pipe()
os.write(write, line.encode())
os.close(write)
os.dup2(read, 0)
os.execv({python!r}, [{python!r}, "-m", "hnx_modules.memory_files", "page", "--config", {config!r}])
"""


class Machine:
    def __init__(self, tmp_path: Path, lab: SendLab) -> None:
        self.dir = tmp_path / "far"
        self.dir.mkdir()
        self.ssh = self.dir / "ssh"
        path = os.pathsep.join([str(ROOT), str(ROOT / "modules/memory-files/python")])
        said = STAND_IN.format(python=sys.executable, path=path, config=str(lab.config))
        self.ssh.write_text(said)
        self.ssh.chmod(0o700)

    def says(self, doc: object) -> None:
        text = doc if isinstance(doc, str) else json.dumps(doc) + "\n"
        (self.dir / "answer").write_text(text)

    def asked(self) -> list[dict]:
        log = self.dir / "asked"
        return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []


class Broker:
    def __init__(self) -> None:
        self.filed: list[tuple[str, dict]] = []
        self.answer: object = {"path": "records/inbox/2026-09-21-memory-reader-x-0a1b2c3d.md"}

    def call(self, action, params):
        self.filed.append((action, params))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


NAME = "2026-09-21-memory-reader-x-0a1b2c3d.md"


@pytest.fixture
def lab(tmp_path, capsys):
    lab = SendLab(tmp_path, capsys)
    lab.file("session/m.md", f"# T\n\n{PLANTED}\n\nanother paragraph here\n")
    return lab


@pytest.fixture
def ids(lab):
    """The ids of the planted entry and of the paragraph after it."""
    return [
        lab.propose(text)["note"]["memory_take_out"]["entries"][0]["entry"]
        for text in (PLANTED, "another paragraph here")
    ]


@pytest.fixture
def machine(tmp_path, lab):
    return Machine(tmp_path, lab)


CONFIG = mr.Config("far.example.com", 22, "keeper", "/etc/x/id_memory", "/etc/x/known_hosts")


def reader(machine, broker, **kw):
    return mr.MemoryReader(CONFIG, ssh=str(machine.ssh), total_s=60.0, broker=broker, **kw)


def request(ids, action="take-out", to=None) -> bytes:
    target = {} if to is None else {"to": to}
    return json.dumps({"want": "propose", "action": action, **target, "entries": ids}).encode()


def no(code: str) -> dict:
    return {"ok": False, "code": code}


def test_a_take_out_is_filed_with_no_text(machine, ids, caplog):
    caplog.set_level(logging.DEBUG)
    broker = Broker()
    reply = reader(machine, broker).handle(request(ids))
    assert reply == {"ok": True, "name": NAME}
    ((action, made),) = broker.filed
    assert action == "proposal.file"
    data = made["note"]["memory_take_out"]
    assert data["reason"] == "picked" and [e["entry"] for e in data["entries"]] == ids
    assert machine.asked() == [{"want": "note", "action": "take-out", "entries": ids}]
    assert CANARY not in json.dumps([reply, broker.filed, machine.asked()]) + caplog.text
    assert "propose: ok, 2 entries in " in caplog.text
    assert not any(i in caplog.text for i in ids) and "memory entries out" not in caplog.text


def test_a_send_is_filed(machine, ids):
    broker = Broker()
    assert reader(machine, broker).handle(request(ids, "send", "notes"))["ok"]
    assert broker.filed[0][1]["note"]["memory_send"]["to"]["source"] == "notes"


@pytest.mark.parametrize(
    "action, to, text, code",
    [
        ("take-out", None, "0" * 16, "changed"),
        ("send", "session", None, "not_received"),
    ],
)
def test_the_other_machines_refusal_is_the_code(machine, ids, action, to, text, code):
    broker = Broker()
    wanted = [text] if text else ids
    assert reader(machine, broker).handle(request(wanted, action, to)) == no(code)
    assert not broker.filed


@pytest.mark.parametrize(
    "code", ["changed", "at_source", "not_received", "front_matter", "already_there", "other"]
)
def test_every_refusal_is_handed_on(machine, ids, code):
    machine.says({"want": "note", "refused": code})
    broker = Broker()
    assert reader(machine, broker).handle(request(ids)) == no(code)
    assert not broker.filed


def data_for(machine, ids, action="take-out", to=None) -> dict:
    """What the real command answers."""
    broker = Broker()
    assert reader(machine, broker).handle(request(ids, action, to))["ok"]
    made = broker.filed[0][1]["note"]
    return {"want": "note", "data": made["memory_take_out" if to is None else "memory_send"]}


def another_id(d):
    e = d["data"]["entries"][0]
    old, e["entry"] = e["entry"], "f" * 16
    for p in [*e["out"], *e["stays"], *e["at_source"]]:
        p["block"] = p["block"].replace(old[:12], "f" * 12)


@pytest.mark.parametrize(
    "change",
    [
        another_id,
        lambda d: d["data"]["entries"].pop(),
        lambda d: d["data"]["entries"].append(copy.deepcopy(d["data"]["entries"][0])),
        lambda d: d["data"].update(reason="other"),
        lambda d: d["data"].update(extra="x"),
        lambda d: d["data"]["entries"][0].update(text=PLANTED),
        lambda d: d.update(body=PLANTED),
        lambda d: d.update(want="all"),
        lambda d: d.update(refused="changed"),
        lambda d: d["data"]["entries"][0].update(copies=7),
    ],
)
def test_an_answer_that_is_not_the_one_asked_for_files_nothing(machine, ids, change, caplog):
    caplog.set_level(logging.DEBUG)
    doc = data_for(machine, ids)
    change(doc)
    machine.says(doc)
    broker = Broker()
    reply = reader(machine, broker).handle(request(ids))
    assert reply == no("bad_answer") and not broker.filed
    assert CANARY not in caplog.text + json.dumps(reply)


def test_another_action_or_target_is_a_bad_answer(machine, ids):
    take, send = data_for(machine, ids), data_for(machine, ids, "send", "notes")
    for said, asked in (
        (send, request(ids)),
        (take, request(ids, "send", "notes")),
        (send, request(ids, "send", "session")),
    ):
        machine.says(said)
        broker = Broker()
        assert reader(machine, broker).handle(asked) == no("bad_answer")
        assert not broker.filed


@pytest.mark.parametrize("said", ["", "words of " + CANARY, '{"want": "note"}', "[" * 100_000])
def test_what_is_no_answer_is_a_bad_answer(machine, ids, said, caplog):
    machine.says(said)
    assert reader(machine, Broker()).handle(request(ids)) == no("bad_answer")
    assert CANARY not in caplog.text


@pytest.mark.parametrize(
    "answer, code",
    [
        (Denied("no " + CANARY, reason="not-granted"), "denied"),
        (InvalidArguments("no " + CANARY), "denied"),
        (BrokerError("broker socket: timed out " + CANARY), "unconfirmed"),
        (KeyError("result"), "unconfirmed"),
        ({}, "unconfirmed"),
        ({"path": "records/inbox/" + CANARY + " x.md"}, "unconfirmed"),
    ],
)
def test_the_broker_saying_no_or_nothing(machine, ids, answer, code, caplog):
    caplog.set_level(logging.DEBUG)
    broker = Broker()
    broker.answer = answer
    reply = reader(machine, broker).handle(request(ids))
    assert reply == no(code)
    assert CANARY not in caplog.text + json.dumps(reply)


def test_without_a_broker_it_is_off_and_asks_nothing(machine, ids):
    assert reader(machine, None).handle(request(ids)) == no("off")
    assert machine.asked() == []


def test_a_broker_that_is_away_is_unconfirmed(machine, ids, tmp_path):
    config = mr.Config(**{**CONFIG.__dict__, "broker_socket": str(tmp_path / "none.sock")})
    r = mr.MemoryReader(config, ssh=str(machine.ssh), total_s=60.0)
    assert r.handle(request(ids)) == no("unconfirmed")


def test_six_notes_an_hour(machine, ids):
    now = [1000.0]
    broker = Broker()
    r = reader(machine, broker, monotonic=lambda: now[0])
    broker.answer = Denied("no", reason="not-granted")
    assert r.handle(request(ids)) == no("denied")  # no note: not counted
    broker.answer = {"path": NAME}
    for _ in range(mr.MAX_NOTES_PER_HOUR):
        assert r.handle(request(ids))["ok"]
    asked = len(machine.asked())
    assert r.handle(request(ids)) == no("too_many")
    assert len(machine.asked()) == asked and len(broker.filed) == 7
    now[0] += 3601
    assert r.handle(request(ids))["ok"]


@pytest.mark.parametrize(
    "raw",
    [
        b'{"want": "propose"}',
        request([]),
        request(["0" * 16] * 2),
        request([f"{n:016x}" for n in range(51)]),
        request(["x"]),
        request(["0" * 16], "put-back"),
        request(["0" * 16], "send"),
        request(["0" * 16], "take-out", "notes"),
        request(["0" * 16], "send", "a b"),
        b'{"want": "propose", "want": "propose", "action": "take-out", "entries": []}',
    ],
)
def test_a_proposal_that_is_not_one_asks_nothing(machine, raw):
    broker = Broker()
    assert reader(machine, broker).handle(raw) == no("bad_request")
    assert machine.asked() == [] and not broker.filed


def test_a_long_request_is_read_from_the_socket(machine, ids, short_sock_dir):
    served = Served(reader(machine, Broker()), short_sock_dir / "r.sock", os.getuid())
    try:
        fifty = request([f"{n:016x}" for n in range(50)])
        got = served.read(served.connect(fifty + b"\n"))
        assert json.loads(got) == no("changed")
    finally:
        served.close()


def test_only_this_request_may_be_long(machine, ids):
    r = reader(machine, Broker())
    fifty = request([f"{n:016x}" for n in range(50)])
    assert len(fifty) > mr.MAX_REQUEST_BYTES
    assert r.handle(fifty) == no("changed")  # none of them is in the index
    long = b'{"want": "all"}' + b" " * 300
    assert r.handle(long)["code"] == "bad_request"


def test_the_configuration_may_name_a_broker(tmp_path):
    doc = {k: v for k, v in CONFIG.__dict__.items() if v is not None}
    path = tmp_path / "reader.json"
    path.write_text(json.dumps(doc))
    assert mr.load_config(path).broker_socket is None
    path.write_text(json.dumps({**doc, "broker_socket": "/run/x/b.sock"}))
    assert mr.load_config(path).broker_socket == "/run/x/b.sock"
    for bad in ("b.sock", "/a b", None, 3):
        path.write_text(json.dumps({**doc, "broker_socket": bad}))
        with pytest.raises(ValueError, match="broker_socket"):
            mr.load_config(path)


def _manifest(tmp: Path, granted: list[str]) -> Path:
    actions = [
        {
            "action": name,
            "tier": "write",
            "handler": "builtin/lane",
            "lane": lane,
            "requires_approval": False,
        }
        for name, lane in (("proposal.file", "proposals"), ("finding.file", "findings"))
    ]
    doc = {
        "manifest_id": "memory-reader-test",
        "default": "deny",
        "mode": "enforce",
        "dev_identity": False,
        "lanes": [
            {"name": name, "kind": "records-inbox", "root": root, "max_bytes": 65536}
            for name, root in (("proposals", "records"), ("findings", "findings"))
        ],
        "actions": actions,
        "handler_docs": [],
        "grants": [{"profile": "profile:memory-reader", "actions": granted, "max_tier": "write"}],
        "callers": [{"uid": os.getuid(), "profile": "profile:memory-reader"}],
    }
    path = tmp / "manifest.json"
    path.write_text(json.dumps(doc))
    return path


@pytest.mark.parametrize("granted, ok", [(["proposal.file"], True), (["finding.file"], False)])
def test_a_real_broker_files_a_note_that_take_out_accepts(
    machine, ids, lab, short_sock_dir, granted, ok
):
    tmp = short_sock_dir
    svc = BrokerService.from_manifest(_manifest(tmp, granted), tmp / "s", data_root=tmp / "d")
    server = BrokerServer(svc, tmp / "r" / "b.sock").start()
    try:
        config = mr.Config(**{**CONFIG.__dict__, "broker_socket": str(tmp / "r" / "b.sock")})
        r = mr.MemoryReader(config, ssh=str(machine.ssh), total_s=60.0)
        reply = r.handle(request(ids))
    finally:
        server.close()
    if not ok:
        assert reply == no("denied")
        return
    assert reply["ok"], reply
    filed = tmp / "d" / "records" / "inbox" / reply["name"]
    assert CANARY not in filed.read_text()
    approved = lab.decided / "approved" / reply["name"]
    approved.write_bytes(filed.read_bytes())
    approved.chmod(0o640)
    code, _, err = lab.run("take-out", "--note", reply["name"])
    assert code == 0, err
    assert CANARY not in (lab.tree / "session/m.md").read_text()
