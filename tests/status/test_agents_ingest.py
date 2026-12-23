# SPDX-License-Identifier: Apache-2.0
"""The push ingest (``POST /ingest/agent-activity``): tokens, limits, schemas, redaction."""

from __future__ import annotations

import http.client
import json
import threading
import urllib.parse

import pytest
from agent_helpers import FAKE_BEARER, detail, post_json, request, summary

from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.config import IngestSettings, Sender
from homelabnext.status.agents.ingest import RateLimiter, make_ingest_server, sender_for

DOC_ADDR = ".".join(["192", "0", "2", "10"])  # a documentation address, built so no gate trips

TOKEN = "fake-ingest-token-cloud"
SETTINGS = IngestSettings(
    senders=(Sender("cloud", TOKEN), Sender("fleet", "fake-ingest-token-fleet", detail=False)),
    max_body_bytes=4096,
    max_events=5,
    rate_per_min=3,
)


@pytest.fixture
def ingest(tmp_path, clock):
    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    published = []
    srv = make_ingest_server(store, SETTINGS, clock=clock, publish=published.extend)
    th = threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True)
    th.start()
    host, port = srv.server_address[:2]
    yield f"http://{host}:{port}", store, published, clock
    srv.shutdown()
    srv.server_close()


def test_accepts_both_tiers_and_redacts_before_storage(ingest, tmp_path):
    base, store, published, _ = ingest
    cmd = f"curl -H 'Authorization: Bearer {FAKE_BEARER}' x"
    code, _, body = post_json(
        base, {"summary": [summary(has_detail=True)], "detail": [detail(command=cmd)]}, TOKEN
    )
    assert code == 200, body
    assert json.loads(body) == {"added": 1, "duplicates": 0, "details": 1, "detail_dropped": 0}
    assert store.events()[0]["event_id"] == "ev-s-1-1"
    assert FAKE_BEARER not in store.detail("ev-s-1-1")["command"]
    assert all(FAKE_BEARER.encode() not in p.read_bytes() for p in tmp_path.glob("activity.db*"))
    assert published == [summary(has_detail=True)]  # the bus gets the summary tier only
    assert post_json(base, {"summary": [summary(has_detail=True)]}, TOKEN)[0] == 200  # duplicate


@pytest.mark.parametrize("length", ["\u00b2", "\uff11\uff12", "1_0", "+5"])
def test_a_content_length_that_is_not_ascii_digits_is_411_and_logged(ingest, length, caplog):
    import socket

    base, store, *_ = ingest
    u = urllib.parse.urlsplit(base)
    head = (
        f"POST /ingest/agent-activity HTTP/1.1\r\nHost: {u.hostname}\r\n"
        f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n"
        f"Content-Length: {length}\r\n\r\n"
    )
    with (
        caplog.at_level("WARNING", logger="homelabnext.status.agents.ingest"),
        socket.create_connection((u.hostname, u.port), timeout=5) as s,
    ):
        s.sendall(head.encode("utf-8"))
        answer = s.recv(65536)
    assert answer.startswith(b"HTTP/1.0 411 ") or answer.startswith(b"HTTP/1.1 411 "), answer
    assert store.events() == []
    assert any("Content-Length" in r.getMessage() for r in caplog.records)


def test_content_length_takes_ascii_digits_only():
    from homelabnext._http import content_length

    assert [content_length(v) for v in ("0", "12", " 7 ", "007")] == [0, 12, 7, 7]
    assert all(
        content_length(v) is None for v in (None, "", "\u00b2", "\uff11", "1e3", "-1", "1 2")
    )


@pytest.mark.parametrize("token", [None, "", "fake-wrong-token", TOKEN + "x", TOKEN[:-1]])
def test_missing_or_invalid_token_is_401(ingest, token):
    base, store, *_ = ingest
    code, headers, _ = post_json(base, {"summary": [summary()]}, token)
    assert code == 401 and headers["WWW-Authenticate"].startswith("Bearer")
    assert store.events() == []


def test_basic_auth_is_not_a_bearer_token():
    assert sender_for(f"Basic {TOKEN}", SETTINGS.senders) is None
    assert sender_for(f"Bearer {TOKEN}", SETTINGS.senders).name == "cloud"
    assert sender_for("Bearer ", (Sender("empty", ""),)) is None


def test_oversize_body_and_too_many_events_are_413(ingest):
    base, store, *_ = ingest
    big = {"summary": [summary()], "detail": [detail(prompt="x" * 5000)]}
    assert post_json(base, big, TOKEN)[0] == 413
    many = {"summary": [summary(i) for i in range(6)]}
    assert post_json(base, many, TOKEN)[0] == 413
    assert store.events() == []


def test_missing_length_is_411_and_wrong_type_is_415(ingest):
    base, *_ = ingest
    u = urllib.parse.urlsplit(base)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    conn.putrequest("POST", "/ingest/agent-activity")
    conn.putheader("Authorization", f"Bearer {TOKEN}")
    conn.endheaders()
    assert conn.getresponse().status == 411
    conn.close()
    code, *_ = post_json(base, b"{}", TOKEN, headers={"Content-Type": "text/plain"})
    assert code == 415


@pytest.mark.parametrize(
    "body, code",
    [
        (b"not json", 400),
        (b"[]", 400),
        ({"summary": [summary()], "extra": 1}, 400),
        ({"summary": {"a": 1}}, 400),
        ({"summary": [summary(kind="thinking")]}, 422),
        ({"summary": [summary(prompt="leaks into the summary tier")]}, 422),
        ({"summary": [summary()], "detail": [{"session_id": "s-1"}]}, 422),
        ({"detail": [detail(99, prompt="orphan")]}, 422),
    ],
)
def test_invalid_batches_are_refused_whole(ingest, body, code):
    base, store, *_ = ingest
    got, _, out = post_json(base, body, TOKEN)
    assert got == code, out
    assert store.events() == [] and store.detail("ev-s-1-99") is None


def test_detail_for_a_stored_event_is_accepted(ingest):
    base, store, *_ = ingest
    assert post_json(base, {"summary": [summary()]}, TOKEN)[0] == 200
    assert post_json(base, {"detail": [detail(prompt="later")]}, TOKEN)[0] == 200
    assert store.detail("ev-s-1-1")["prompt"] == "later"


def test_a_sender_without_detail_has_it_dropped(ingest):
    base, store, *_ = ingest
    code, _, body = post_json(
        base, {"summary": [summary()], "detail": [detail(prompt="p")]}, "fake-ingest-token-fleet"
    )
    assert code == 200 and json.loads(body)["detail_dropped"] == 1
    assert store.detail("ev-s-1-1") is None
    assert store.events(via="push")[0]["event_id"] == "ev-s-1-1"
    with_flag = {"summary": [summary(2, has_detail=True)], "detail": [detail(2, prompt="p")]}
    assert post_json(base, with_flag, "fake-ingest-token-fleet")[0] == 200
    assert store.event("ev-s-1-2")["has_detail"] is False  # regression: it kept True


def test_publish_gets_the_stored_redacted_summaries_only(ingest):
    """Regression: the publish hook got the raw request summaries -- unredacted, and again on
    every batch that added anything, duplicates included."""
    base, store, published, _ = ingest
    token = "gh" + "p_" + "fake0123456789abcdefghijklmnopqrstuv"  # built: no literal token shape
    assert post_json(base, {"summary": [summary(1, project=token)]}, TOKEN)[0] == 200
    assert post_json(base, {"summary": [summary(1, project=token), summary(2)]}, TOKEN)[0] == 200
    assert [p["event_id"] for p in published] == ["ev-s-1-1", "ev-s-1-2"]
    assert published[0]["project"] == "redacted" and token not in json.dumps(published)
    assert published == store.events(oldest_first=True)


def test_rate_limit_per_sender_with_an_injected_clock(ingest):
    base, _, _, clock = ingest
    for i in range(3):
        assert post_json(base, {"summary": [summary(i)]}, TOKEN)[0] == 200
    code, headers, _ = post_json(base, {"summary": [summary(9)]}, TOKEN)
    assert code == 429 and headers["Retry-After"] == "60"
    assert (
        post_json(base, {"summary": [summary(8, session="f")]}, "fake-ingest-token-fleet")[0] == 200
    )
    clock.advance(20)  # one request a 20 s at 3/min
    assert post_json(base, {"summary": [summary(9)]}, TOKEN)[0] == 200


def test_rate_limiter_refills():
    t = [0.0]
    rl = RateLimiter(60, lambda: t[0])
    assert all(rl.allow("a") for _ in range(60)) and not rl.allow("a")
    t[0] += 1
    assert rl.allow("a") and not rl.allow("a")


def test_only_post_on_the_one_path_and_hosts_are_guarded(ingest):
    base, *_ = ingest
    assert post_json(base, {"summary": []}, TOKEN, path="/elsewhere")[0] == 404
    code, headers, _ = request(base, "/ingest/agent-activity")
    assert code == 405 and headers["Allow"] == "POST"
    code, *_ = post_json(base, {"summary": []}, TOKEN, headers={"Host": "evil.example"})
    assert code == 403
    code, *_ = post_json(base, {"summary": []}, TOKEN, headers={"Origin": "https://evil.example"})
    assert code == 403


def test_binding_beyond_loopback_needs_allow_remote_and_hosts(tmp_path, clock):
    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    with pytest.raises(ValueError, match="loopback-only"):
        make_ingest_server(store, SETTINGS, host=DOC_ADDR)
    with pytest.raises(ValueError, match="allowed_hosts"):
        make_ingest_server(store, SETTINGS, allow_remote=True)


def test_plain_http_off_loopback_needs_the_explicit_opt_in(tmp_path, clock):
    """F28: the ingest carries sender bearer tokens and the unscreened detail tier and has no TLS;
    off loopback it used to serve them in clear on allow_remote alone."""
    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    kw = {"host": DOC_ADDR, "allow_remote": True, "allowed_hosts": ["ingest.lab.example"]}
    with pytest.raises(ValueError, match="plain HTTP"):
        make_ingest_server(store, SETTINGS, **kw)
    # loopback behind a TLS proxy needs no opt-in (the opt-in refusal is about the bind address)
    make_ingest_server(
        store, SETTINGS, allow_remote=True, allowed_hosts=["ingest.lab.example"]
    ).server_close()


# ---------------------------------------------------------------- the sender must own the source
OWNED = IngestSettings(
    senders=(
        Sender("cloud", TOKEN, runtimes=("claude-code",)),
        Sender("fleet", "fake-ingest-token-fleet", runtimes=("hermes",)),
    ),
    rate_per_min=100,
)


@pytest.fixture
def owned(tmp_path, clock):
    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    srv = make_ingest_server(store, OWNED, clock=clock)
    threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
    host, port = srv.server_address[:2]
    yield f"http://{host}:{port}", store
    srv.shutdown()
    srv.server_close()


def test_a_sender_reports_only_its_runtimes(owned):
    base, _ = owned
    code, _, body = post_json(base, {"summary": [summary(runtime="hermes")]}, TOKEN)
    assert code == 403 and b"may not report" in body
    assert post_json(base, {"summary": [summary()]}, TOKEN)[0] == 200


def test_a_sender_cannot_write_into_another_senders_or_a_local_session(owned):
    # regression: any valid token could append events and details to any session
    base, store = owned
    assert post_json(base, {"summary": [summary(1, has_detail=True)]}, TOKEN)[0] == 200
    hijack = {"summary": [summary(2, runtime="hermes")]}  # same session s-1, other sender
    assert post_json(base, hijack, "fake-ingest-token-fleet")[0] == 403
    late = {"detail": [detail(1, prompt="planted")]}
    assert post_json(base, late, "fake-ingest-token-fleet")[0] == 403
    assert store.detail("ev-s-1-1") is None
    store.add([summary(1, session="local")], via="agent-spool")
    assert post_json(base, {"summary": [summary(2, session="local")]}, TOKEN)[0] == 403
    assert [e["event_id"] for e in store.events(session="s-1")] == ["ev-s-1-1"]
    assert post_json(base, {"detail": [detail(1, prompt="mine")]}, TOKEN)[0] == 200  # the owner


def test_ownership_is_checked_again_inside_the_write(owned, monkeypatch):
    """Regression: the ownership check ran in its own read, before the write.  A batch from
    another sender that lands between the two took the new session for both senders."""
    from homelabnext.status.agents import ingest as ingest_mod

    base, store = owned
    real = ingest_mod.check_batch

    def racing(body, st, settings, sender=None):
        out = real(body, st, settings, sender)  # passes: session "race" is new
        st.add([summary(1, session="race", runtime="hermes")], via="push:fleet")  # the race
        return out

    monkeypatch.setattr(ingest_mod, "check_batch", racing)
    code, _, body = post_json(base, {"summary": [summary(2, session="race")]}, TOKEN)
    assert code == 403 and b"belongs to another sender" in body
    assert store.owners(["race"]) == {"race": {"push:fleet"}}


def test_the_store_refuses_a_batch_its_writer_does_not_own(tmp_path, clock):
    from homelabnext.status.agents.store import ActivityOwnershipError

    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    store.add([summary(1, session="local")], via="agent-spool")
    with pytest.raises(ActivityOwnershipError, match="another sender or source"):
        store.add([summary(2, session="local")], via="push:cloud", owner=True)
    with pytest.raises(ActivityOwnershipError, match="another session or sender"):
        store.add([summary(1, session="local")], via="push:cloud", owner=True)
    assert len(store.events(session="local")) == 1  # nothing of either batch was stored
    assert store.add([summary(1, session="mine")], via="push:cloud", owner=True).added == 1
    assert store.add([summary(2, session="mine")], via="push:cloud", owner=True).added == 1


def test_a_refused_sender_is_logged_on_one_line(owned, caplog):
    """The refusal log quotes sender-supplied values; it must stay one line (no log forging)."""
    base, _ = owned
    with caplog.at_level("WARNING", logger="homelabnext.status.agents.ingest"):
        code, *_ = post_json(base, {"summary": [summary(runtime="hermes")]}, TOKEN)
    assert code == 403
    lines = [r.getMessage() for r in caplog.records if "refused sender" in r.getMessage()]
    assert lines and all("\n" not in m and "\r" not in m for m in lines)


def test_a_duplicate_summary_does_not_carry_a_forged_detail(owned):
    """Regression: re-sending another sender's (visible) event id as a duplicate summary in a
    session of one's own let a detail ride along; the duplicate was ignored, the detail stored.
    An event belongs to the session and sender that stored it."""
    base, store = owned
    assert post_json(base, {"summary": [summary(1, has_detail=True)]}, TOKEN)[0] == 200
    forged = {
        "summary": [summary(1, session="mine", runtime="hermes")],  # ev-s-1-1 again, own session
        "detail": [detail(1, session="mine", prompt="planted")],
    }
    forged["summary"][0]["event_id"] = forged["detail"][0]["event_id"] = "ev-s-1-1"
    code, _, body = post_json(base, forged, "fake-ingest-token-fleet")
    assert code == 403 and b"another session or sender" in body
    assert store.detail("ev-s-1-1") is None
    same_session = {"summary": [summary(1, runtime="hermes")], "detail": [detail(1, prompt="x")]}
    assert post_json(base, same_session, "fake-ingest-token-fleet")[0] == 403
    assert store.detail("ev-s-1-1") is None
    assert post_json(base, {"detail": [detail(1, prompt="mine")]}, TOKEN)[0] == 200  # the owner


def test_a_detail_is_written_once(owned):
    """A second, different detail for an event is refused with a reason (INSERT OR IGNORE used
    to drop it silently); re-sending the same detail is an idempotent retry."""
    base, store = owned
    first = {"summary": [summary(1, has_detail=True)], "detail": [detail(1, prompt="one")]}
    assert post_json(base, first, TOKEN)[0] == 200
    assert post_json(base, first, TOKEN)[0] == 200  # a retry of the same batch
    code, _, body = post_json(base, {"detail": [detail(1, prompt="two")]}, TOKEN)
    assert code == 409 and b"already has a detail" in body
    assert store.detail("ev-s-1-1")["prompt"] == "one"
    twice = {"summary": [summary(2)], "detail": [detail(2, prompt="a"), detail(2, prompt="b")]}
    assert post_json(base, twice, TOKEN)[0] == 422
    assert store.detail("ev-s-1-2") is None


def test_hnx_status_ingest_publish_to_puts_stored_summaries_on_the_bus(tmp_path, clock):
    """``--publish-to`` wires the hook to a forwarder: each stored summary becomes one
    ``homelabnext.agent.activity`` event; a re-sent batch publishes nothing new."""
    import argparse

    from homelabnext.events.forwarder import FakeForwarderServer
    from homelabnext.status.agents.config import AgentsConfig
    from homelabnext.status.cli import _publisher

    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    cfg = AgentsConfig(store=tmp_path / "activity.db")
    with FakeForwarderServer() as fwd:
        args = argparse.Namespace(
            publish_to=fwd.url, publish_state=None, publish_source="svc:status-hub"
        )
        srv = make_ingest_server(store, SETTINGS, clock=clock, publish=_publisher(args, cfg))
        threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
        host, port = srv.server_address[:2]
        base = f"http://{host}:{port}"
        try:
            assert post_json(base, {"summary": [summary(1), summary(2)]}, TOKEN)[0] == 200
            assert post_json(base, {"summary": [summary(1)]}, TOKEN)[0] == 200  # duplicate
        finally:
            srv.shutdown()
            srv.server_close()
        events = list(fwd.fake.accepted.values())
    assert [e["type"] for e in events] == ["homelabnext.agent.activity"] * 2
    assert sorted(e["data"]["event_id"] for e in events) == ["ev-s-1-1", "ev-s-1-2"]
    assert (tmp_path / "activity.db.publish.json").is_file()
    none = argparse.Namespace(publish_to=None)
    assert _publisher(none, cfg) is None


# -- the listener's own bounds: idle connections time out, and only so many are served at once ---


def _serving(srv):
    th = threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True)
    th.start()
    return srv.server_address[:2]


def _closed_within(sock, seconds: float) -> bool:
    import time

    sock.settimeout(seconds)
    deadline = time.monotonic() + seconds
    try:
        while time.monotonic() < deadline:
            if not sock.recv(65536):
                return True
    except TimeoutError:
        return False
    except OSError:
        return True
    return False


def test_an_idle_or_half_sent_request_times_out(tmp_path, clock):
    """The ingest is the listener cloud senders reach, and its handler had no timeout: a client
    that connected and sent nothing (or headers and half a body) held a thread forever, before
    any token check."""
    import socket

    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    srv = make_ingest_server(store, SETTINGS, clock=clock, timeout_s=0.5)
    host, port = _serving(srv)
    try:
        with (
            socket.create_connection((host, port)) as idle,
            socket.create_connection((host, port)) as half,
        ):
            half.sendall(
                f"POST /ingest/agent-activity HTTP/1.1\r\nHost: {host}\r\n"
                f"Authorization: Bearer {TOKEN}\r\nContent-Length: 100\r\n"
                "Content-Type: application/json\r\n\r\n{".encode()
            )
            assert _closed_within(idle, 5) and _closed_within(half, 5)
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_listener_serves_a_bounded_number_of_connections(tmp_path, clock):
    import socket

    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    srv = make_ingest_server(store, SETTINGS, clock=clock, max_connections=2, timeout_s=5)
    host, port = _serving(srv)
    try:
        held = [socket.create_connection((host, port)) for _ in range(2)]
        with socket.create_connection((host, port)) as extra:
            extra.settimeout(5)
            answer = extra.recv(65536)
        assert answer.startswith(b"HTTP/1.1 503 "), answer
        for s in held:
            s.close()
        base = f"http://{host}:{port}"
        for _ in range(200):  # the held slots are released once their handlers see the close
            try:
                if post_json(base, {"summary": [summary()]}, TOKEN)[0] == 200:
                    break
            except OSError:  # answered 503 and closed while the request was still being sent
                pass
            threading.Event().wait(0.05)
        else:
            raise AssertionError("never served again")
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_slow_drip_cannot_hold_a_connection_past_the_deadline(tmp_path, clock):
    """The timeout bounded each read, not the request: a peer sending one header line just
    inside the timeout kept its connection (and its slot) for as long as it liked."""
    import socket
    import time

    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    srv = make_ingest_server(store, SETTINGS, clock=clock, timeout_s=1.0)
    host, port = _serving(srv)
    try:
        with socket.create_connection((host, port)) as drip:
            drip.sendall(b"POST /ingest/agent-activity HTTP/1.1\r\n")
            drip.settimeout(0.2)
            started, closed = time.monotonic(), False
            while time.monotonic() - started < 8 and not closed:
                try:
                    drip.sendall(b"X-A: b\r\n")  # every 0.6 s: inside the per-read timeout
                    closed = drip.recv(65536) == b""
                except TimeoutError:
                    time.sleep(0.4)
                except OSError:
                    closed = True
            assert closed and time.monotonic() - started < 4, "held past the deadline"
    finally:
        srv.shutdown()
        srv.server_close()


def test_one_client_address_holds_at_most_so_many_connections(tmp_path, clock):
    import socket

    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    srv = make_ingest_server(store, SETTINGS, clock=clock, max_connections=8, max_per_client=2)
    host, port = _serving(srv)
    try:
        held = [socket.create_connection((host, port)) for _ in range(2)]
        with socket.create_connection((host, port)) as extra:
            extra.settimeout(5)
            assert extra.recv(65536).startswith(b"HTTP/1.1 503 ")
        assert srv.per_client == {host: 2}, "the third was never given a slot"
        for s in held:
            s.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_listeners_have_a_listen_backlog_for_a_burst(tmp_path, clock):
    """socketserver's backlog is 5: under a burst of connects the kernel dropped connects while
    the accept loop was still fast, and each sender waited out its SYN retries."""
    import socket

    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    srv = make_ingest_server(store, SETTINGS, clock=clock)
    try:
        assert srv.request_queue_size == 128
        # nothing accepts yet: the backlog alone holds a burst well past socketserver's 5
        burst = [socket.create_connection(srv.server_address[:2], timeout=2) for _ in range(40)]
        for s in burst:
            s.close()
    finally:
        srv.server_close()


@pytest.mark.parametrize("value", ["0", "-1", "four"])
def test_the_ingest_cli_refuses_a_per_client_cap_below_one(value, capsys):
    """--max-per-client 0 silently fell back to the default of 4."""
    from pathlib import Path

    from homelabnext.status.cli import main

    root = Path(__file__).resolve().parents[2]
    rc = main(["ingest", "--registry", str(root / "examples/services.yml"),
               "--agents", str(root / "examples/status/agents.yml"),
               "--max-per-client", value])  # fmt: skip
    assert rc == 2 and "--max-per-client" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("cmd", "says"),
    [
        ("serve", ["private tier disabled", "approvals page disabled", "ingest sender"]),
        ("ingest", ["ingest sender"]),
        ("collect", []),
    ],
)
def test_a_command_reports_a_missing_secret_of_its_own_part_only(
    cmd, says, tmp_path, monkeypatch, capsys
):
    """Its unit is given those secrets alone: the rest is not missing."""
    from pathlib import Path
    from types import SimpleNamespace

    from homelabnext.registry.model import load
    from homelabnext.status.cli import _agents

    root = Path(__file__).resolve().parents[2]
    monkeypatch.chdir(tmp_path)  # the example's store is a relative path
    config = str(root / "examples/status/agents.yml")
    args = SimpleNamespace(cmd=cmd, agents=config, secrets_dir=str(tmp_path))
    _agents(args, load(root / "examples/services.yml"), lambda: 0.0)
    said = capsys.readouterr().err.splitlines()
    parts = ["private tier disabled", "approvals page disabled", "ingest sender"]
    assert [p for p in parts if any(p in line for line in said)] == says


def test_the_default_bounds():
    from homelabnext.status.agents.ingest import DEFAULT_INGEST_CONNECTIONS, DEFAULT_TIMEOUT_S

    assert DEFAULT_TIMEOUT_S == 30 and DEFAULT_INGEST_CONNECTIONS >= 1
    from homelabnext.status.agents.ingest import DEFAULT_INGEST_PER_CLIENT

    assert DEFAULT_INGEST_PER_CLIENT == 4
