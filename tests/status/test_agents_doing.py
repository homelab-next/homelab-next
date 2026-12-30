# SPDX-License-Identifier: Apache-2.0
"""``doing``, the one text a ``detail: doing`` sender may send: refused with anything else, screened
and cut before it is stored, read by one method and shown by no page, log, status.json or bus."""

from __future__ import annotations

import importlib.util
import json
import logging
import subprocess
import threading

import pytest
from agent_helpers import AUTHORIZED, detail, front_door, post_json, request, summary
from status_helpers import ROOT, VIEWS
from test_status_tls import _ca, _leaf

from homelabnext.status import build_status, load_views
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.config import IngestSettings, Sender, build_config
from homelabnext.status.agents.ingest import make_ingest_server
from homelabnext.status.agents.model import bus_event, summary_problems
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.agents.store import Redactor
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.tls import ServerTLSSettings

PLUGIN = ROOT / "modules/agent-runtime-hermes/runtime/plugin/hnx-usage"
_spec = importlib.util.spec_from_file_location("hnx_activity_doing_test", PLUGIN / "activity.py")
activity = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(activity)

TOKEN = "fake-ingest-token-words"
SETTINGS = IngestSettings(senders=(Sender("runner", TOKEN, "doing"),), rate_per_min=1000)
# made up, and built here so that no scanner takes them for real ones
WORDS = ("Zebra9", "quilt", "Falcon")
PASSWORD = "-".join(WORDS)
KEY = "AKIA" + "Z7QWERTY" + "12345678"
LONG = "abcdefghij" + "0123456789"


@pytest.fixture
def listen(tmp_path, clock):
    servers = []

    def start(tls=None, settings=SETTINGS):
        published: list = []
        store = ActivityStore(tmp_path / "activity.db", clock=clock)
        srv = make_ingest_server(store, settings, clock=clock, tls=tls, publish=published.extend)
        threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
        servers.append(srv)
        return srv, store, published

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def _base(srv, scheme="http"):
    return f"{scheme}://localhost:{srv.server_address[1]}"


def _words(n, text, **kw):
    return detail(n, doing=text, **kw)


@pytest.mark.parametrize(
    "extra",
    [
        {"prompt": "p"},
        {"command": "c"},
        {"tool_input": "i"},
        {"tool_output": "o"},
        {"error": "e"},
        {"approval": {"decision": "allow"}},
        {"truncated": []},
        {"redactions": {}},
        {"anything": 1},
    ],
    ids=lambda e: next(iter(e)),
)
def test_a_record_with_anything_beside_the_words_is_refused_whole_and_counted(
    listen, extra, caplog
):
    srv, store, published = listen()
    batch = {
        "summary": [summary(1), summary(2)],
        "detail": [_words(1, "fine"), _words(2, "also fine", **extra)],
    }
    with caplog.at_level("WARNING", logger="homelabnext.status.agents.ingest"):
        code, _, body = post_json(_base(srv), batch, TOKEN)
    assert code == 422 and b"doing only" in body
    assert srv.detail_refused == 1
    assert store.events() == [] and store.doing(["s-1"]) == {} and published == []
    assert "fine" not in caplog.text and "1 detail record(s)" in caplog.text


def test_a_record_without_the_words_is_refused_too(listen):
    srv, store, _ = listen()
    batch = {"summary": [summary(1)], "detail": [detail(1)]}
    assert post_json(_base(srv), batch, TOKEN)[0] == 422 and store.events() == []


@pytest.mark.parametrize("text", ["x" * 81, "two\nlines", "bell\x07", ""])
def test_the_schema_holds_the_words_to_one_short_line(listen, text):
    srv, store, _ = listen()
    batch = {"summary": [summary(1)], "detail": [_words(1, text)]}
    assert post_json(_base(srv), batch, TOKEN)[0] == 422 and store.events() == []


def test_a_sender_without_detail_has_the_words_dropped(listen):
    srv, store, _ = listen(settings=IngestSettings(senders=(Sender("runner", TOKEN, False),)))
    code, _, body = post_json(
        _base(srv), {"summary": [summary(1)], "detail": [_words(1, "w")]}, TOKEN
    )
    assert code == 200 and json.loads(body)["detail_dropped"] == 1 and store.doing(["s-1"]) == {}


def test_the_words_are_read_by_their_own_method_and_marked_nowhere_else(listen):
    srv, store, published = listen()
    batch = {
        "summary": [summary(1, has_detail=True), summary(2)],
        "detail": [_words(1, "Reading HostDown")],
    }
    assert post_json(_base(srv), batch, TOKEN)[0] == 200
    assert store.doing(["s-1"]) == {"ev-s-1-1": "Reading HostDown"}
    assert store.doing(["other"]) == {} and store.doing([]) == {}
    assert store.doing([f"s-{i}" for i in range(2000)]) == {"ev-s-1-1": "Reading HostDown"}
    assert all("has_detail" not in e or e["has_detail"] is False for e in store.events())
    assert "HostDown" not in json.dumps([store.events(), published])


def test_the_words_are_a_detail_field_no_summary_or_bus_event_may_hold():
    doc = summary(1, doing="w")
    assert any("doing" in p for p in summary_problems(doc))
    with pytest.raises(ValueError, match="doing"):
        bus_event(doc, "svc:status-hub")


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("Logging in with password=" + PASSWORD + " now", PASSWORD),
        ("Logging in with password " + PASSWORD + " now", PASSWORD),
        ("The password is " + PASSWORD, PASSWORD),
        ("calling with Bearer " + LONG + "ABCDEF", LONG),
        ("token " + LONG + "ABCDEFGHIJ for the hub", LONG),
        ("checking key " + KEY, KEY),
        ("cloud secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "K7MDENG"),
        ("comparing 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b", "9f86d081884c7d65"),
        ("fetching https://admin:" + PASSWORD + "@db.example.com/x", PASSWORD),
        ("run mysql -u root -p" + PASSWORD, PASSWORD),
        ("run sshpass -p " + PASSWORD + " ssh host", PASSWORD),
        ("curl " + "-u admin:" + PASSWORD + " https://example.com", PASSWORD),
        ("login as admin/" + PASSWORD, PASSWORD),
        ("pass\u200bword=" + PASSWORD, PASSWORD),
    ],
)
def test_the_screen_takes_passwords_and_keys_out_of_a_short_line(text, secret):
    out = Redactor().detail(_words(1, text))
    assert secret not in out["doing"] and "REDACTED" in out["doing"]
    assert sum(out["redactions"].values()) >= 1 and len(out["doing"]) <= 80


@pytest.mark.parametrize(
    "text",
    [
        "Checking GatewayTokenBudgetExhausted on the gateway",
        "reading token usage for alert-triage",
        "checking key rotation before the token expiry",
        "listing /var/lib/tsdb/data for NodeExporterDown",
        "Querying node-a.example.internal for HostHighCpuLoad",
    ],
)
def test_the_screen_leaves_alert_names_and_plain_reasons(text):
    assert Redactor().detail(_words(1, text))["doing"] == text


def test_a_screened_line_longer_than_the_limit_is_cut_after_the_screen():
    out = Redactor().detail(_words(1, "z" * 60 + " pw: Zx9!qqpass"))
    assert len(out["doing"]) == 80 and "Zx9" not in out["doing"] and out["truncated"] == ["doing"]


@pytest.mark.requires_tool("openssl")
def test_from_the_runners_spool_to_the_store_a_made_up_secret_is_nowhere(
    listen, tmp_path, clock, registry, caplog, capfd
):
    pki = tmp_path / "pki"
    pki.mkdir()
    try:
        ca = _ca(pki, "lab-ca")
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - the marker checks
        pytest.fail(f"openssl could not mint the test CA: {exc}")
    leaf = _leaf(pki, "server", ca, san="DNS:localhost", eku="serverAuth")
    srv, store, published = listen(tls=ServerTLSSettings(*leaf))
    run = tmp_path / "run"
    run.mkdir()
    records = [
        {"kind": "tool_start", "tool": "mcp__a__one", "doing": f"log in with password={PASSWORD}"},
        {"kind": "tool_start", "tool": "mcp__a__two", "doing": f"use the key {KEY} to list"},
        {"kind": "tool_start", "tool": "mcp__a__three"},
        {"kind": "tool_start", "tool": "mcp__a__four", "doing": "Reading HostDown"},
    ]
    (run / activity.SPOOL_FILE).write_text("".join(json.dumps(r) + "\n" for r in records))
    s = activity.Sender(
        _base(srv, "https") + "/ingest/agent-activity",
        TOKEN,
        str(run),
        {"session_id": "s-9", "agent": "triage"},
        ca_file=str(ca[0]),
        clock=clock,
    )
    with caplog.at_level(logging.DEBUG):
        s.close()
    assert (s.sent, s.failed_posts) == (4, 0)
    tool_of = {e["event_id"]: e["tool"] for e in store.events()}
    words = {tool_of[k]: v for k, v in store.doing(["s-9"]).items()}
    assert set(words) == {"mcp__a__one", "mcp__a__two", "mcp__a__four"}
    assert words["mcp__a__four"] == "Reading HostDown"
    assert "log in with password" in words["mcp__a__one"]

    # the store's files, the console's pages and status.json, the bus and every log
    site = AgentSite(store, front_door=front_door(tmp_path), clock=clock)

    def document():
        snap = {"now": "2026-09-21T13:33:20Z", "observations": [], "sources": []}
        views = load_views(VIEWS)
        return build_status(snap, views, registry, [], agents=site.summary())

    console = make_server(document, agents=site)
    threading.Thread(target=console.serve_forever, args=(0.005,), daemon=True).start()
    try:
        base = f"http://{LOOPBACK}:{console.server_address[1]}"
        paths = ["/", "/status.json", "/agents", "/agents/session?id=s-9", "/activity",
                 "/activity.csv", "/activity.jsonl", "/private/sessions",
                 "/private/session?id=s-9", "/private/access-log"]  # fmt: skip
        paths += [f"/private/event?id={e}" for e in tool_of]
        paths += [f"/activity?event={e}" for e in tool_of]
        pages = [request(base, p, headers=AUTHORIZED) for p in paths]
    finally:
        console.shutdown()
        console.server_close()
    assert any(code == 200 for code, _, _ in pages)
    shown = b"".join(body for _, _, body in pages)
    stored = b"".join(p.read_bytes() for p in tmp_path.glob("activity.db*"))
    out, err = capfd.readouterr()
    logged = caplog.text + out + err + json.dumps(published)
    for secret in (PASSWORD, KEY):
        assert secret.encode() not in stored and secret.encode() not in shown
        assert secret not in logged
    for text in ("log in with", "Reading HostDown", "to list"):  # the words reach no page
        assert text.encode() not in shown and text not in logged


def test_a_sender_of_the_config_keeps_doing_as_it_is(registry, tmp_path):
    cfg = build_config(
        {
            "agents_version": 1,
            "store": "a.db",
            "ingest": {
                "senders": [{"name": "r", "token": "secret:status/ingest/r", "detail": "doing"}]
            },
        },
        registry,
        lambda _ref: TOKEN,
        base=tmp_path,
    )
    assert [s.detail for s in cfg.ingest.senders] == ["doing"]
