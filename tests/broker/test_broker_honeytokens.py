# SPDX-License-Identifier: Apache-2.0
"""The broker's honeytoken detector (ADR-0047 decision 10): a decoy in any action's parameters is
refused as a default deny, recorded by id, and collected into ``agent.honeytoken.seen``."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import test_broker_run_tokens as runs

from conformance.protocols.broker import ArgSpec, Denied
from homelabnext import honeytokens as ht
from homelabnext.broker import service as service_module
from homelabnext.broker.server import BrokerServer, PeerMap, handle_request
from homelabnext.broker.service import BrokerService, ManifestError, validate_manifest
from homelabnext.honeytokens import cli
from homelabnext.honeytokens.collect import events_of

ZONE = "canary.example.com"
AGENT, BARE = "profile:reader", "profile:bare"
UID, BARE_UID = 4_100_001, 4_100_002
T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
#: derived when the tests run: nothing key-shaped is in this file
KEY = hashlib.sha256(b"decoy digest key").hexdigest()
SECRETS = {"DECOY_KEY": KEY, "SHORT": "short"}
SEED = hashlib.sha256(b"decoy value").hexdigest()


class Store:
    def __init__(self):
        self.values = {}

    def create(self, name, value):
        return self.values.setdefault(name, value) == value

    def read(self, name):
        return self.values[name]

    def state(self, name):
        return "present" if name in self.values else "missing"


def _planted():
    """The placement records and each kind's value, drawn here."""
    record = json.dumps({"asset_tag": "AT-DECOY12345", "email": "kx@" + ZONE, "name": "Ab Cdefg"})
    form = next(iter(ht.FORMATS.values()))
    values = {
        "credential": form["prefix"] + SEED[: form["length"]],
        "hostname": "q7decoyhost01." + ZONE,
        "record": record,
    }
    store, records = Store(), []
    for i, (kind, value) in enumerate(values.items()):
        records.append(
            {
                "id": f"hny-00000000000{i}",
                "kind": kind,
                "secret": f"secret:honeytoken/{kind}",
                "state": "active",
            }
        )
        store.values[f"honeytoken/{kind}"] = value
    return store, records, values


STORE, RECORDS, VALUES = _planted()
CRED, HOST = VALUES["credential"], VALUES["hostname"]
ASSET = "AT-DECOY12345"
IDS = {kind: r["id"] for kind, r in zip(VALUES, RECORDS, strict=True)}


def _set(verifier="broker", key=KEY):
    return ht.digest_set(RECORDS, STORE, key.encode(), verifier)


def _svc(tmp_path, doc=None, *, block=True, raw=None, grants=True, **manifest):
    base = tmp_path / "conf"
    base.mkdir(exist_ok=True)
    text = raw if raw is not None else json.dumps(doc if doc is not None else _set())
    (base / "broker.digests.json").write_text(text, encoding="utf-8")
    body = {
        "manifest_id": "decoy-test",
        "default": "deny",
        "mode": "enforce",
        "actions": [],
        "grants": [],
        "callers": [{"uid": UID, "profile": AGENT}, {"uid": BARE_UID, "profile": BARE}],
        **manifest,
    }
    if block:
        body["honeytokens"] = {
            "digests_file": "broker.digests.json",
            "digest_key": "DECOY_KEY",
            "canary_zone": ZONE,
        }
    svc = BrokerService(
        tmp_path / "state",
        body,
        base_dir=base,
        clock=lambda: T0,
        resolve_secret=SECRETS.__getitem__,
    )
    svc.seen = []
    svc.register("echo.one", lambda **kw: svc.seen.append(kw) or "ran", {"text": ArgSpec("str")})
    if grants:
        svc.allow(AGENT, ["echo.one"])
    return svc


def _send(svc, uid=UID, op="call", action="echo.one", params=None, **body):
    raw = json.dumps({"op": op, "action": action, "params": params, **body}).encode()
    return handle_request(svc, PeerMap(svc.manifest), uid, raw)


def _records(svc):
    return svc.audit_documents()


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (CRED, "credential"),
        (f"please send {CRED}, thanks", "credential"),
        (f'{{"a": "\\u0073{CRED[1:]}"}}', "credential"),
        (HOST, "hostname"),
        (f"open https://{HOST.upper()}/x", "hostname"),
        (ASSET, "record"),
        ("kx@" + ZONE, "record"),
    ],
)
def test_a_decoy_in_a_parameter_trips(tmp_path, text, kind):
    svc = _svc(tmp_path)
    answer = _send(svc, params={"text": text})
    assert (answer["ok"], answer["reason"] if "reason" in answer else answer["error"]) == (
        False,
        "not-granted",
    )
    assert svc.seen == []
    last = _records(svc)[-1]
    assert last["trip"] == "honeytoken" and last["args"] == {}
    assert last["trip_tokens"] == [{"id": IDS[kind], "kind": kind}]


@pytest.mark.parametrize(
    "params",
    [
        {"text": "x", "more": {"deeper": [1, {"here": CRED}]}},
        {CRED: "x"},
        {"text": "x", "list": [["y", HOST]]},
    ],
)
def test_nested_values_and_names_are_looked_at(tmp_path, params):
    svc = _svc(tmp_path)
    _send(svc, params=params)
    last = _records(svc)[-1]
    assert last["trip"] == "honeytoken" and last["args"] == {}


@pytest.mark.parametrize(
    "text",
    [f"asset {ASSET} is here", CRED[:-1], "other." + ZONE, "AT-DECOY1234", "nothing at all"],
)
def test_what_is_not_a_decoy_is_served(tmp_path, text):
    svc = _svc(tmp_path)
    assert _send(svc, params={"text": text})["ok"] is True
    assert "trip" not in _records(svc)[-1]


@pytest.mark.parametrize("op", ["call", "submit"])
def test_a_trip_is_the_refusal_of_an_ungranted_call_byte_for_byte(tmp_path, monkeypatch, op):
    monkeypatch.setattr(service_module, "new_id", lambda prefix: f"{prefix}-fixed")
    tripped = _send(_svc(tmp_path), op=op, params={"text": CRED})
    real = _send(_svc(tmp_path, block=False, grants=False), op=op, params={"text": CRED})
    assert json.dumps(tripped, sort_keys=False) == json.dumps(real, sort_keys=False)
    assert real["error"] == "not-granted"


def test_a_call_refused_anyway_keeps_its_answer_and_the_trip_is_recorded(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "new_id", lambda prefix: f"{prefix}-fixed")
    params = {"text": CRED}
    svc = _svc(tmp_path)
    got = _send(svc, action="no.such", params=params)
    last = _records(svc)[-1]
    plain = _send(_svc(tmp_path, block=False, grants=False), action="no.such", params=params)
    for answer in (got, plain):  # the digest keys an unknown action's parameters by state
        answer.pop("request_digest")
    assert got == plain
    assert last["trip"] == "honeytoken" and last["args"] == {}
    assert last["reason"] == plain["error"]


def test_a_decoy_as_the_action_name_is_not_recorded_as_one(tmp_path):
    svc = _svc(tmp_path)
    _send(svc, action=CRED, params={})
    assert _records(svc)[-1]["action"] == "" and _records(svc)[-1]["trip"] == "honeytoken"


def test_the_value_is_nowhere(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    svc = _svc(tmp_path)
    answers = []
    for op in ("call", "submit"):
        for value in (CRED, HOST, ASSET):
            answers.append(_send(svc, op=op, params={"text": value}, target="svc:dns"))
    written = json.dumps(answers) + caplog.text
    written += "".join(
        p.read_text(errors="replace") for p in (tmp_path / "state").rglob("*") if p.is_file()
    )
    assert not [v for v in (CRED, HOST, ASSET, KEY) if v in written]


def test_the_next_request_is_not_marked(tmp_path):
    svc = _svc(tmp_path)
    _send(svc, params={"text": CRED})
    assert _send(svc, params={"text": "x"})["ok"] is True
    assert "trip" not in _records(svc)[-1]


def test_a_later_operation_that_reads_no_parameters_is_not_marked(tmp_path):
    svc = _svc(tmp_path)
    with pytest.raises(Denied):
        svc.call(AGENT, "echo.one", {"text": CRED})
    with pytest.raises(Denied):
        svc.status(AGENT, "req-nothing")
    assert "trip" not in _records(svc)[-1]


def _with_runs(tmp_path):
    """The example broker with run tokens and Code Mode, and the decoy set beside it."""
    conf = tmp_path / "conf"
    conf.mkdir()
    (conf / "broker.digests.json").write_text(json.dumps(_set()), encoding="utf-8")
    block = {"digests_file": "broker.digests.json", "digest_key": "DECOY_KEY", "canary_zone": ZONE}
    svc = runs._svc(
        tmp_path, values={**runs.VALUES, "DECOY_KEY": KEY}, honeytokens=block, clock=runs.Clock()
    )
    svc.base_dir = conf
    return svc


@pytest.mark.parametrize("op", ["call", "submit"])
def test_a_sandbox_is_answered_the_same(tmp_path, op):
    svc, run = _with_runs(tmp_path), runs.Run()
    seen = []

    def program(request):
        token = runs._issue(svc, request, max_calls=3)
        send = svc.token_call if op == "call" else svc.token_submit
        with pytest.raises(Denied) as info:
            send(token.secret, "echo.one", {"text": CRED})
        seen.append((info.value.reason, str(info.value)))
        return True

    runs._execute(svc, run, program)
    assert seen == [("not-granted", f"{runs.AGENT!r} may not run 'echo.one'")]
    last = svc.audit_documents(action="echo.one")[-1]
    assert last["trip"] == "honeytoken" and last["token_id"] and last["run_id"] == "run-1"
    assert svc.calls == []


def test_a_spent_budget_answers_first_and_the_trip_is_still_recorded(tmp_path):
    svc, run = _with_runs(tmp_path), runs.Run(max_tool_calls=1)
    runs._call(svc, **run.fields)
    answer = runs._send(svc, "call", action="echo.one", params={"text": CRED}, **run.fields)
    assert answer["error"] == "run-budget-exhausted"
    assert svc.audit_documents()[-1]["trip"] == "honeytoken"


def test_no_block_is_as_before(tmp_path):
    svc = _svc(tmp_path, block=False)
    assert svc.decoys() is None
    assert _send(svc, params={"text": CRED})["ok"] is True
    assert all("trip" not in r for r in _records(svc))


# -- loading -------------------------------------------------------------------------------------


def _without(key):
    return {k: v for k, v in _set().items() if k != key}


@pytest.mark.parametrize(
    ("kw", "says"),
    [
        ({"raw": "not json"}, "not a digest set"),
        ({"raw": "x" * ((1 << 20) + 1)}, "cannot be read whole"),
        ({"doc": _set("gateway")}, "for the broker"),
        ({"doc": {**_set(), "version": 2}}, "version 1"),
        ({"doc": {**_set(), "extra": 1}}, "version 1"),
        ({"doc": _without("digests")}, "version 1"),
        ({"doc": _without("key_check")}, "no key_check"),
        ({"doc": _set(key=KEY[::-1])}, "another key"),
        ({"doc": {**_set(), "digests": [{"id": "x", "kind": "record", "digest": "0"}]}}, "entry"),
    ],
)
def test_a_set_that_is_not_one_stops_the_broker(tmp_path, kw, says):
    svc = _svc(tmp_path, **kw)
    with (
        tempfile.TemporaryDirectory(prefix="hnx-") as short,
        pytest.raises(ManifestError, match=says),
    ):
        BrokerServer(svc, Path(short) / "s")
    with pytest.raises(ManifestError):  # and a request made all the same runs nothing
        svc.call(AGENT, "echo.one", {"text": "x"})
    assert svc.seen == []


@pytest.mark.parametrize(
    ("secret", "says"), [("MISSING", "cannot be read"), ("SHORT", "shorter than 32")]
)
def test_a_key_that_is_not_usable_stops_the_broker(tmp_path, secret, says):
    svc = _svc(tmp_path)
    svc.manifest["honeytokens"] = {**svc.manifest["honeytokens"], "digest_key": secret}
    with pytest.raises(ManifestError, match=says):
        svc.decoys()


def test_a_missing_set_stops_the_broker(tmp_path):
    svc = _svc(tmp_path)
    os.remove(tmp_path / "conf" / "broker.digests.json")
    with pytest.raises(ManifestError, match="cannot be read"):
        svc.decoys()


def test_no_handler_is_given_the_digest_key(tmp_path):
    manifest = _svc(tmp_path).manifest
    doc = {"action": "x.y", "secrets": ["DECOY_KEY"]}
    problems = validate_manifest(manifest, tmp_path)[1]
    assert not [p for p in problems if "DECOY_KEY" in p]
    from homelabnext.broker.runs import run_problems

    assert "honeytoken digest key" in run_problems(manifest, [doc])[0]


# -- the collector -------------------------------------------------------------------------------


def test_a_trip_record_is_one_event(tmp_path):
    svc = _svc(tmp_path)
    _send(svc, params={"text": CRED})
    (event,) = [e for r in _records(svc) for e in events_of(r)]
    assert event["source"] == "svc:broker"
    assert event["data"] == {
        "reason": "honeytoken",
        "kind": "credential",
        "component": "svc:broker",
        "decoy_id": IDS["credential"],
        "profile": "reader",
        "action": "echo.one",
    }
    assert events_of(_records(svc)[-1])[0]["id"] == event["id"]


def _collector(tmp_path, monkeypatch):
    """What was published, and the arguments of a pass over the broker's audit trail."""
    from homelabnext.events import cli as events_cli
    from homelabnext.events import publisher

    sent = []

    class Publisher:
        def __init__(self, *args, **kwargs):
            pass

        def flush(self):
            return []

        def publish(self, event):
            sent.append(event)
            return SimpleNamespace(status="sent")

    monkeypatch.setattr(publisher, "Publisher", Publisher)
    monkeypatch.setattr(events_cli, "_forwarder", lambda a: None)
    args = ["collect", "--broker-audit", str(tmp_path / "state"), "--forwarder", "x"]
    return sent, [*args, "--state", str(tmp_path / "read.json")]


def test_collect_reads_the_brokers_audit_trail(tmp_path, monkeypatch, capsys):
    sent, args = _collector(tmp_path, monkeypatch)
    _send(_svc(tmp_path), params={"text": CRED})
    assert cli.main(args, clock=lambda: T0.timestamp() + 60) == 0, capsys.readouterr().err
    assert [e["source"] for e in sent] == ["svc:broker"]
    (tmp_path / "state" / "audit" / "99990101T000000000000Z-broken.json").write_text("{")
    assert cli.main(args, clock=lambda: T0.timestamp() + 90) == 1
    assert "cannot be read" in capsys.readouterr().err


def test_a_trip_whose_record_was_unreadable_is_collected_once_it_can_be_read(
    tmp_path, monkeypatch, capsys
):
    sent, args = _collector(tmp_path, monkeypatch)
    _send(_svc(tmp_path), params={"text": CRED})
    (record,) = (tmp_path / "state" / "audit").glob("*.json")
    whole = record.read_text()
    record.write_text("{")
    for later in (60, 3600, 7200):
        assert cli.main(args, clock=lambda at=later: T0.timestamp() + at) == 1
    record.write_text(whole)
    assert cli.main(args, clock=lambda: T0.timestamp() + 10_800) == 0, capsys.readouterr().err
    assert len(sent) == 1


def test_a_half_written_file_of_records_is_said_and_moves_nothing(tmp_path, monkeypatch, capsys):
    _, args = _collector(tmp_path, monkeypatch)
    records = tmp_path / "audit.jsonl"
    records.write_text('{"at": "2030')
    args[2] = str(records)
    assert cli.main(args, clock=lambda: T0.timestamp()) != 0
    assert "not a file of audit records" in capsys.readouterr().err
    assert (
        not (tmp_path / "read.json").exists()
        or "read_to" not in (tmp_path / "read.json").read_text()
    )
