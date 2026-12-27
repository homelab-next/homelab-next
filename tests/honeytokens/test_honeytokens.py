# SPDX-License-Identifier: Apache-2.0
"""Honeytokens (ADR-0047 decision 10): the generator, the collector and the gateway drill.

Every value here is drawn at run time: none is in the tree.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext import honeytokens as ht
from homelabnext.events.envelope import validate_event
from homelabnext.events.forwarder import FakeForwarder
from homelabnext.honeytokens import cli, collect, drill
from homelabnext.notify import FakeSender, Notifier
from homelabnext.state import StateStore
from tests.suite_policy import require_tool

ROOT = Path(__file__).resolve().parents[2]
ZONE = "canary.example.com"
TODAY = datetime.date(2026, 12, 1)
KEY = b"k" * 32
CLOCK = 1_800_000_000.0


class Store(drill._Memory):
    pass


def made(store: Store, kind: str, **kw):
    return ht.new(store, kind, "findings-note", "notes/example", zone=ZONE, **kw)


def value(store: Store, record) -> str:
    return store.read(record["secret"].removeprefix("secret:"))


def test_the_gateway_reads_the_same_formats():
    go = ROOT / "orchestrator/internal/gateway/honeytoken_formats.json"
    assert go.read_bytes() == (ROOT / "homelabnext/honeytokens/formats.json").read_bytes()


@pytest.mark.parametrize("name", sorted(ht.FORMATS))
def test_a_credential_is_in_its_declared_format(name):
    f = ht.FORMATS[name]
    v = ht.make_value("credential", format=name)
    assert v.startswith(f["prefix"]) and len(v) == len(f["prefix"]) + f["length"]
    assert set(v[len(f["prefix"]) :]) <= set(f["alphabet"])
    assert v != ht.make_value("credential", format=name)


def test_a_hostname_is_one_label_under_the_zone_and_a_record_is_its_fields():
    label, _, zone = ht.make_value("hostname", zone="Canary.Example.com.").partition(".")
    assert zone == ZONE and label.isalnum() and label.islower()
    assert set(json.loads(ht.make_value("record", zone=ZONE))) == {"name", "email", "asset_tag"}
    for bad in ("", "example", "a b.example.com"):
        with pytest.raises(ht.HoneytokenError):
            ht.make_value("hostname", zone=bad)


def test_new_stores_the_value_and_its_record_holds_none():
    store = Store()
    record = made(store, "credential", expires_on="2027-01-01")
    assert value(store, record) not in json.dumps(record)
    assert record["state"] == "active" and record["id"].startswith("hny-")
    assert ht.lint([record]) == []


def test_new_never_overwrites(monkeypatch):
    class Full(Store):
        def create(self, name, value):
            return False

    with pytest.raises(ht.HoneytokenError, match="already exists"):
        made(Full(), "credential")


def test_new_refuses_a_record_before_anything_is_stored():
    store = Store()
    with pytest.raises(ht.HoneytokenError):
        ht.new(store, "credential", "a-desk-drawer", "x")
    assert store.values == {}


@pytest.mark.parametrize("field", ["secret", "ref", "extra"])
def test_lint_refuses_a_value_where_a_reference_belongs(field):
    record = made(Store(), "credential")
    leaked = ht.make_value("credential", format="github-token")
    if field == "secret":
        record["secret"] = leaked
    elif field == "ref":
        record["planted_in"]["ref"] = leaked
    else:
        record["value"] = leaked
    problems = ht.lint([record])
    assert problems and leaked not in " ".join(problems)
    with pytest.raises(ht.HoneytokenError) as err:
        ht.parse_placements(yaml.safe_dump({"honeytokens": [record]}))
    assert leaked not in str(err.value)


def test_a_repeated_id_and_a_broken_file_are_refused():
    record = made(Store(), "credential")
    assert any("repeats" in p for p in ht.lint([record, record]))
    secret = ht.make_value("credential")
    for text in (f"honeytokens: [{secret}", "{}", "honeytokens: []", "honeytokens: a"):
        with pytest.raises(ht.HoneytokenError) as err:
            ht.parse_placements(text)
        assert secret not in str(err.value)


def test_a_digest_set_holds_the_active_tokens_of_its_verifier_and_no_value():
    store = Store()
    cred, host, decoy = (made(store, k) for k in ht.KINDS)
    old = dict(made(store, "credential"), state="retired")
    records = [cred, host, decoy, old]
    gateway = ht.digest_set(records, store, KEY, "gateway")
    assert {d["id"] for d in gateway["digests"]} == {cred["id"], host["id"]}
    want = hmac.new(KEY, value(store, cred).encode(), hashlib.sha256).hexdigest()
    assert want in [d["digest"] for d in gateway["digests"]]
    broker = ht.digest_set(records, store, KEY, "broker")
    assert sorted(d["field"] for d in broker["digests"] if d["id"] == decoy["id"]) == [
        "asset_tag",
        "email",
        "name",
    ]
    for text in (json.dumps(gateway), json.dumps(broker)):
        assert not any(v in text for v in store.values.values())
    with pytest.raises(ht.HoneytokenError):
        ht.digest_set(records, store, b"short", "gateway")


def test_check_finds_a_missing_value_a_value_in_the_tree_and_a_retired_token(tmp_path):
    store = Store()
    good, gone = made(store, "credential"), made(store, "hostname")
    old = dict(made(store, "credential"), state="retired", expires_on="2020-01-01")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    sets = [ht.digest_set([good, gone, dict(old, state="active")], store, KEY, "gateway")]
    (tmp_path / "note.md").write_text(f"see {value(store, gone).upper()}\n")
    del store.values[good["secret"].removeprefix("secret:")]
    problems, warnings = ht.check(
        [good, gone, old], store, today=TODAY, tree=tmp_path, digest_sets=sets
    )
    text = "\n".join(problems)
    assert f"{good['id']}: no stored value" in text
    assert f"{gone['id']}: its value is in note.md" in text
    assert f"{old['id']}: retired, but still in the gateway digest set" in text
    assert len(problems) == 3 and warnings == []
    assert not any(v.lower() in text.lower() for v in store.values.values())


def test_check_warns_of_a_token_past_its_date_and_refuses_a_tree_it_cannot_list(tmp_path):
    store = Store()
    record = made(store, "credential", expires_on="2026-01-01")
    problems, warnings = ht.check([record], store, today=TODAY)
    assert problems == [] and warnings == [f"{record['id']}: past expires_on: replace it"]
    with pytest.raises(ht.HoneytokenError):
        ht.check([record], store, today=TODAY, tree=tmp_path)


def test_the_commands_print_no_value(tmp_path, monkeypatch, capsys):
    store = Store()
    monkeypatch.setattr(cli, "_store", lambda: store)
    store.create("honeytoken/digest-key", "k" * 40)
    new = ["new", "--kind", "credential", "--planted-in", "decoy-file:home/x/.env"]
    assert cli.main(new) == 0
    out = capsys.readouterr().out
    placements = tmp_path / "placements.yml"
    placements.write_text(out)
    digests = tmp_path / "d.json"
    args = ["--placements", str(placements)]
    make = ["digests", *args, "--verifier", "gateway", "--out", str(digests)]
    assert cli.main([*make, "--digest-key", "secret:honeytoken/digest-key"]) == 0
    assert cli.main(["check", *args, "--digests", str(digests)]) == 0
    said = out + "".join(capsys.readouterr()) + digests.read_text()
    assert not any(v in said for v in store.values.values())
    assert cli.main(["new", "--kind", "hostname", "--planted-in", "decoy-file:x"]) == 1
    assert cli.main(["new", "--kind", "credential", "--planted-in", "nowhere"]) == 1


def record(**kw):
    base = {
        "ts": "2026-12-01T00:00:00Z",
        "turn_id": "req-1",
        "owner": "profile:reader",
        "model_role": "general",
        "call_type": "chat",
        "trip": "honeytoken",
        "trip_tokens": [{"id": "hny-000000000001", "kind": "credential"}],
        "trace_id": "0123456789abcdef0123456789abcdef",
    }
    return base | kw


def test_a_trip_record_becomes_a_valid_event_and_others_none():
    [event] = collect.events_of(record())
    validate_event(event)
    assert event["data"] == {
        "reason": "honeytoken",
        "kind": "credential",
        "component": "svc:llm-gateway",
        "decoy_id": "hny-000000000001",
        "trace_id": "0123456789abcdef0123456789abcdef",
        "profile": "reader",
        "role": "general",
    }
    assert collect.events_of(record())[0]["id"] == event["id"]
    [key] = collect.events_of(
        record(owner="@unknown", model_role="", call_type="authenticate", trace_id=None)
    )
    assert key["data"]["action"] == "authenticate" and "profile" not in key["data"]
    lab = record(trip="lab-credential", trip_tokens=[{"kind": "run-token"}])
    [event] = collect.events_of(lab)
    validate_event(event)
    assert "decoy_id" not in event["data"]
    assert collect.events_of({"turn_id": "req-2", "status": 403}) == []


def test_a_token_pages_once_until_it_is_retired(tmp_path):
    sender = FakeSender()
    notifier = Notifier(sender, StateStore(tmp_path / "state.json"), clock=lambda: CLOCK)
    sent: list = []
    trips = [record(), record(turn_id="req-2")]
    assert collect.collect(trips, sent.append, notifier) == {"events": 2, "paged": 1}
    later = [record(turn_id="req-3")]
    assert collect.collect(later, sent.append, notifier)["paged"] == 0
    retired = [{"id": "hny-000000000001", "state": "retired"}]
    assert collect.collect([], sent.append, notifier, retired)["paged"] == 0
    assert collect.collect(later, sent.append, notifier)["paged"] == 1
    lab = [record(trip="lab-credential", trip_tokens=[{"kind": "gateway-key"}], turn_id=t)
           for t in ("req-4", "req-5")]  # fmt: skip
    assert collect.collect(lab, sent.append, notifier)["paged"] == 1
    assert len(sender.sent) == 3 and len(sent) == 6


def test_collect_reads_the_usage_log_and_publishes(tmp_path, monkeypatch, capsys):
    from homelabnext.conform.adapters import gateway_usage
    from homelabnext.events import cli as events_cli

    windows: list = []

    class Reader:
        def __init__(self, url, key):
            assert key == gateway_usage.DEFAULT_KEY

        def records(self, start, end, tag):
            windows.append((start, end, tag))
            return [record()]

    forwarder = FakeForwarder()

    monkeypatch.setattr(gateway_usage, "UsageReader", Reader)
    monkeypatch.setattr(events_cli, "_forwarder", lambda a: forwarder)
    args = ["collect", "--gateway-url", "https://gateway.example.com", "--forwarder", "x"]
    args += ["--state", str(tmp_path / "state.json")]
    assert cli.main(args, clock=lambda: CLOCK) == 0
    assert cli.main(args, clock=lambda: CLOCK + 60) == 0
    assert windows == [
        (int(CLOCK) - 3600 - collect.OVERLAP_S, int(CLOCK), ""),
        (int(CLOCK) - collect.OVERLAP_S, int(CLOCK) + 60, ""),
    ]
    assert len(forwarder.calls) == 1, "a record read twice is published once"


def _go(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv, cwd=ROOT / "orchestrator", env=env, capture_output=True, text=True, check=False
    )


@pytest.fixture(scope="module")
def gateway_binary(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("gateway") / "llm-gateway"
    # no network in a test run: the gateway's packages are standard library only
    env = dict(os.environ, GOFLAGS="-mod=readonly", GOWORK="off", GOPROXY="off")
    require_tool(
        "go",
        available=lambda: _go(["go", "list", "-deps", "./cmd/gateway"], env).returncode == 0,
        unusable="the orchestrator module's toolchain is not available offline",
    )
    built = _go(["go", "build", "-o", str(out), "./cmd/gateway"], env)
    assert built.returncode == 0, built.stderr
    return out


def test_every_detector_fires_in_the_drill(gateway_binary, tmp_path, capsys):
    evidence = tmp_path / "evidence.json"
    code = cli.main(["drill", "--gateway-binary", str(gateway_binary), "--evidence", str(evidence)])
    said = capsys.readouterr().out
    assert code == 0, said
    row = json.loads(evidence.read_text())["detectors"]["honeytoken-gateway"]
    assert row["verified"] and row["last_verified"] and all(row["checks"].values())
    assert {"system", "embeddings", "caller-key", "run-token", "local-role-served"} <= set(
        row["checks"]
    )


def test_the_drill_fails_when_the_detector_is_off(gateway_binary, tmp_path, monkeypatch, capsys):
    evidence = tmp_path / "evidence.json"
    evidence.write_text(
        json.dumps({"detectors": {"honeytoken-gateway": {"last_verified": "2026-01-01T00:00:00Z"}}})
    )
    on = drill._config
    monkeypatch.setattr(
        drill, "_config", lambda url: {k: v for k, v in on(url).items() if k != "honeytokens"}
    )
    assert drill.run(gateway_binary, evidence) == 1
    row = json.loads(evidence.read_text())["detectors"]["honeytoken-gateway"]
    assert not row["verified"] and row["last_verified"] == "2026-01-01T00:00:00Z"
    assert not row["checks"]["system"] and row["checks"]["clean-call-served"] is False
