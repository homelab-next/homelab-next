# SPDX-License-Identifier: Apache-2.0
"""PARLEY behind the edge (ADR-0059 step 5): the page's own origin comes from the settings
(``public_url``, scheme included), the upgrade is refused without the sign-on identity or from any
other origin or scheme, the record's ``user`` is the header's name, and the speech-to-text loader
reads the model store's directory with local files only."""

from __future__ import annotations

import copy
import dataclasses
import ipaddress
import json
import sys
import threading
import types

import pytest
from parley_fakes import LOOP, Rig, WsClient, text_round
from test_parley_settings import GOOD, good, write

from homelabnext.edge_identity import IDENTITY_HEADERS
from homelabnext.parley import page
from homelabnext.parley.settings import SettingsError, Stt, load_settings
from homelabnext.parley.stt import FasterWhisperTranscriber

GUEST = str(ipaddress.IPv4Address(0xC000020A))  # documentation range: built, not written
NAME = "parley.example.internal"
PUBLIC = f"https://{NAME}"
WHO = {IDENTITY_HEADERS.username: "alice"}


def edge_headers(**over):
    """What the edge forwards for a browser on the public page (the Host is the public name)."""
    return {"Host": NAME, "Origin": PUBLIC, **over}


@pytest.fixture
def behind_the_edge(tmp_path):
    made = []

    def start(script):
        rig = Rig(tmp_path, script)
        st = dataclasses.replace(rig.settings, public_url=PUBLIC)
        srv = page.make_server(st, rig.parley)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        t.start()
        made.append((rig, srv, t))
        return rig, srv.server_address[1]

    yield start
    for rig, srv, t in made:
        srv.shutdown()
        srv.server_close()
        t.join(5)
        rig.stop()


# ------------------------------------------------------------------------------- the settings
def test_public_url_is_the_one_origin_and_lets_the_page_bind_the_guest_address(tmp_path):
    doc = good(tmp_path)
    doc["public_url"] = PUBLIC + "/"
    doc["listen_host"] = GUEST  # the documentation range: the guest's own address
    s = load_settings(write(tmp_path, doc))
    assert s.public_url == PUBLIC and s.listen_host == GUEST
    assert load_settings(write(tmp_path, {**doc, "public_url": PUBLIC + ":8443"})).public_url == (
        PUBLIC + ":8443"
    )


@pytest.mark.parametrize(
    "url",
    [
        f"http://{NAME}",  # the scheme mismatch the edge would never produce
        NAME,
        f"{PUBLIC}/page",
        f"{PUBLIC}?x=1",
        f"https://user@{NAME}",
        f"https://{GUEST}",
        "https://",
        f"{PUBLIC}:0",
        f"{PUBLIC}:99999",
        5,
    ],
)
def test_public_url_that_is_not_a_plain_https_name_is_refused(tmp_path, url):
    doc = good(tmp_path)
    doc["public_url"] = url
    with pytest.raises(SettingsError, match="public_url"):
        load_settings(write(tmp_path, doc))


def test_only_a_page_with_a_public_url_may_leave_loopback_and_never_all_interfaces(tmp_path):
    doc = good(tmp_path)
    doc["listen_host"] = GUEST
    with pytest.raises(SettingsError, match="loopback"):
        load_settings(write(tmp_path, doc))
    doc["public_url"] = PUBLIC
    for wild in ("0.0.0.0", "::"):
        with pytest.raises(SettingsError, match="plain address"):
            load_settings(write(tmp_path, {**doc, "listen_host": wild}))
    assert "public_url" not in GOOD and load_settings(write(tmp_path, copy.deepcopy(doc)))


# ------------------------------------------------------------------------------- the upgrade
def test_the_upgrade_behind_the_edge_wants_the_https_origin_and_the_identity(behind_the_edge):
    rig, port = behind_the_edge([text_round("Three jobs are queued.")])
    cases = {
        "no identity": ({**edge_headers()}, 401),
        "empty identity": ({**edge_headers(), IDENTITY_HEADERS.username: ""}, 401),
        "the scheme is http": ({**WHO, **edge_headers(Origin=f"http://{NAME}")}, 403),
        "another name": ({**WHO, **edge_headers(Origin="https://attacker.example.internal")}, 403),
        "the loopback origin": ({**WHO, **edge_headers(Origin=f"http://{LOOP}:{port}")}, 403),
        "the origin has a port": ({**WHO, **edge_headers(Origin=f"{PUBLIC}:8443")}, 403),
        "no origin": ({**WHO, **edge_headers(Origin=None)}, 403),
        "a Host that is not the public name": ({**WHO, **edge_headers(Host=f"{LOOP}:{port}")}, 403),
        "the right origin, another Host": (
            {**WHO, **edge_headers(Host="attacker.example.internal")},
            403,
        ),
    }
    for name, (headers, status) in cases.items():
        client = WsClient(port, headers)
        assert client.status == status, name
        client.close()
    assert rig.model_cls.requests == [] and rig.records == []  # nothing ran for any of them


def test_the_record_user_is_the_header_username_over_https(behind_the_edge):
    rig, port = behind_the_edge([text_round("Three jobs are queued.")])
    c = WsClient(port, {**WHO, **edge_headers()})
    assert c.status == 101
    assert c.receive()[1]["user"] == "alice"
    c.send(json.dumps({"type": "ask", "question": "what is in the queue"}))
    c.until("answer")
    c.close()
    # the settings' ``user`` is "operator"; no record of this connection may carry it
    assert rig.settings.user == "operator"
    assert {json.loads(r)["user"] for r in rig.records} <= {"alice"}


def test_the_typed_post_and_the_assets_follow_the_same_origin_rule(behind_the_edge):
    import http.client

    _rig, port = behind_the_edge([])

    def get(path, **h):
        conn = http.client.HTTPConnection(LOOP, port)
        conn.request("POST" if path == "/ask" else "GET", path, "{}" if path == "/ask" else None, h)
        r = conn.getresponse()
        r.read()
        conn.close()
        return r.status

    ctype = {"Content-Type": "application/json"}
    assert get("/", Host=NAME) == 200
    assert get("/", Host=f"{LOOP}:{port}") == 403
    assert get("/ask", Host=NAME, Origin=f"http://{NAME}", **ctype) == 403  # the scheme mismatch
    assert get("/ask", Host=NAME, Origin="https://attacker.example.internal", **ctype) == 403
    assert (
        get("/ask", Host=NAME, Origin=PUBLIC, **ctype) == 400
    )  # allowed in, then "not understood"


# ------------------------------------------------------------------------------- the loader
def test_the_loader_reads_the_stores_directory_with_local_files_only(monkeypatch):
    calls: list[tuple[tuple, dict]] = []

    class Model:
        def __init__(self, *a, **kw):
            calls.append((a, kw))

    fake = types.ModuleType("faster_whisper")
    fake.WhisperModel = Model  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "faster_whisper", fake)
    cfg = Stt("/srv/models/hf/hub/models--org--name/snapshots/" + "a" * 40, "a" * 40, "cpu", "int8")
    engine = FasterWhisperTranscriber(cfg)
    engine._load()
    engine._load()  # once
    assert len(calls) == 1
    (args, kwargs) = calls[0]
    assert args == (cfg.model_dir,)
    assert kwargs == {"device": "cpu", "compute_type": "int8", "local_files_only": True}


# ------------------------------------------------------------------------------- the probe
def test_health_answers_any_host_without_a_sign_in_and_the_shared_probe_reads_it(
    behind_the_edge, monkeypatch
):
    import http.client

    from homelabnext.conform.adapters import voice

    rig, port = behind_the_edge([])
    conn = http.client.HTTPConnection(LOOP, port)
    conn.request("GET", "/health", headers={"Host": f"{LOOP}:{port}"})  # by address, as the monitor
    r = conn.getresponse()
    assert (r.status, json.loads(r.read())) == (200, {"status": "ok"})
    conn.close()
    monkeypatch.setenv("HNX_ENDPOINT_VOICE", f"http://{LOOP}:{port}")
    probe = voice.make()
    assert probe.health() is True
    probe.close()
    assert rig.model_cls.requests == [] and rig.records == []  # a probe runs nothing
