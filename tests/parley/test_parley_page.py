# SPDX-License-Identifier: Apache-2.0
"""The loopback page: a typed question reaches the real read-only servers' wiring (D1 and D2 offline),
text only, loopback only, no credential on it."""

from __future__ import annotations

import http.client
import json
import threading

import pytest
from parley_fakes import (
    HOST,
    KEY,
    LOOP,
    fake_model,
    key_file,
    reducers_for,
    resolver,
    text_round,
    tool_json,
    tool_round,
    writer,
)

from homelabnext import cases_mcp, orchestration_mcp
from homelabnext.parley import page
from homelabnext.parley.service import build
from homelabnext.parley.settings import (
    Limits,
    Llm,
    ServerGrant,
    Settings,
    SettingsError,
    load_settings,
)

HOSTILE = "<img src=x onerror=alert(1)><script>alert(2)</script> [link](http://attacker.example.internal/x)"


class FakeCases:
    def iris_list_cases(self, args):
        return {"cases": [{"id": 15, "name": HOSTILE, "state": "Open"}]}

    def iris_list_case_timeline(self, args):
        return {"events": [{"title": "opened"}]}

    def __getattr__(self, name):
        if name.startswith("iris_"):
            return lambda args: {}
        raise AttributeError(name)


class FakeOrch:
    def orch_queue_now(self, args):
        return {"now": {"queued": 3, "admitted": 0, "running": 2, "awaiting_inference": 0}}

    def orch_running(self, args):
        return {"running": []}

    def orch_recent_failures(self, args):
        return {"total": 0}


def serve(server):
    t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    t.start()
    return server, t


@pytest.fixture
def stack(tmp_path):
    """The real case and status servers over fake stores, a scripted model, and the page."""
    stop: list = []

    def start(script, ceiling="red"):
        cs = cases_mcp.Settings(url="https://cases.example.internal", token_file="unused",
                                listen_host=LOOP, listen_port=0)  # fmt: skip
        os_ = orchestration_mcp.Settings(listen_host=LOOP, listen_port=0, token_file="unused",
                                         url="http://controller.example.internal")  # fmt: skip
        cases, ct = serve(cases_mcp.make_server(cs, FakeCases()))
        orch, ot = serve(orchestration_mcp.make_server(os_, FakeOrch()))
        model, mcls = fake_model(script)
        st = Settings(
            listen_host=LOOP, listen_port=0, user="operator",
            llm=Llm("engine-a", "model-a", key_file(tmp_path), ceiling),
            servers=(
                ServerGrant("cases", f"http://{LOOP}:{cases.server_address[1]}/mcp", ("iris_list_cases",), True),
                ServerGrant("orchestration", f"http://{LOOP}:{orch.server_address[1]}/mcp", ("orch_queue_now",)),
            ),
            limits=Limits(tool_timeout_s=1.0, model_first_token_s=1.0, model_turn_s=5.0),
        )  # fmt: skip
        sink: list[str] = []
        parley = build(st, resolver(**{"engine-a": model.url}), writer(sink),
                       reducers=reducers_for("iris_list_cases", "orch_queue_now"))  # fmt: skip
        srv, pt = serve(page.make_server(st, parley))
        stop.extend([(cases, ct), (orch, ot), (srv, pt)])
        stop.append((None, model))
        return srv.server_address[1], sink, mcls, parley

    yield start
    for srv, t in stop:
        if srv is None:
            t.stop()
        else:
            srv.shutdown()
            srv.server_close()
            t.join(5)


def request(port, method, path, body=None, headers=None, host=None):
    conn = http.client.HTTPConnection(LOOP, port)
    h = {"Host": host or f"{LOOP}:{port}", **(headers or {})}
    if body is not None and "Content-Type" not in h:
        h["Content-Type"] = "application/json"
    conn.request(
        method,
        path,
        body if isinstance(body, (bytes, str)) or body is None else json.dumps(body),
        h,
    )
    r = conn.getresponse()
    out = r.status, dict(r.getheaders()), r.read()
    conn.close()
    return out


def ask(port, question, **kw):
    status, headers, raw = request(port, "POST", "/ask", {"question": question}, **kw)
    return status, headers, json.loads(raw)


def test_a_typed_question_about_the_queue_is_answered_from_the_status_server(stack):
    port, sink, mcls, _ = stack(
        [tool_round("orch_queue_now", {}), text_round("Three jobs are queued.")]
    )
    status, headers, doc = ask(port, "what is in the queue right now")
    assert status == 200 and doc == {"answer": "Three jobs are queued.", "notes": []}
    assert headers["Content-Type"] == "application/json"
    told = mcls.requests[1]["body"]["messages"][-1]["content"]
    assert tool_json(told)["now"] == {
        "queued": 3,
        "admitted": 0,
        "running": 2,
        "awaiting_inference": 0,
    }
    (rec,) = [json.loads(x) for x in sink]
    assert (rec["server"], rec["tool"], rec["status"]) == ("orchestration", "orch_queue_now", "ok")


def test_a_typed_question_about_a_case_goes_through_the_case_server(stack):
    port, sink, mcls, _ = stack(
        [tool_round("iris_list_cases", {"limit": 5}), text_round("Case fifteen is open.")]
    )
    status, _, doc = ask(port, "what is open on case 15")
    # the case's name holds a link (an indicator): the details are on the screen, not in speech
    assert (
        status == 200 and doc["answer"] == "Case fifteen is open. The details are on your screen."
    )
    assert "attacker.example.internal" in doc["details"]
    told = tool_json(mcls.requests[1]["body"]["messages"][-1]["content"])
    assert told["cases"][0]["id"] == 15
    assert (
        json.loads(sink[0])["arguments"] == {"limit": 5}
        and json.loads(sink[0])["server"] == "cases"
    )


def test_every_string_is_text_the_page_script_never_builds_markup(stack):
    port, *_ = stack([text_round(HOSTILE)])
    status, _, doc = ask(port, "x")
    # carried as a JSON string, rendered by the script as text; the gate took the link out
    assert doc["answer"].startswith("<img src=x onerror=alert(1)><script>alert(2)</script> [link](")
    assert "attacker" not in doc["answer"]
    status, headers, js = request(port, "GET", "/page.js")
    text = js.decode()
    assert status == 200 and "textContent" in text
    for banned in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "srcdoc",
    ):
        assert banned not in text
    _, _, html = request(port, "GET", "/")
    assert b"<script>" not in html and b"onclick" not in html and b' src="/page.js"' in html
    csp = headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe" not in csp
    assert "img-src" not in csp and "frame-ancestors 'none'" in csp
    assert headers["X-Content-Type-Options"] == "nosniff" and headers["Cache-Control"] == "no-store"


def test_the_page_binds_loopback_only_and_the_settings_cannot_say_otherwise(stack, tmp_path):
    port, *_ = stack([])
    # a listener on a non-loopback address is refused at the settings
    import yaml

    doc = {"listen_host": HOST, "listen_port": 8765,
           "llm": {"service": "g", "model": "m", "api_key_file": key_file(tmp_path)},
           "servers": {"orch": {"url": f"http://{LOOP}:9202/mcp", "tools": ["orch_queue_now"]}}}  # fmt: skip
    (tmp_path / "s.yml").write_text(yaml.safe_dump(doc))
    with pytest.raises(SettingsError, match="loopback"):
        load_settings(tmp_path / "s.yml")
    assert request(port, "GET", "/")[0] == 200


@pytest.mark.parametrize(
    ("kw", "status"),
    [
        ({"host": "attacker.example.internal"}, 403),  # a name that resolves to loopback elsewhere
        ({"host": f"{LOOP}:1"}, 403),
        ({"headers": {"Origin": "http://attacker.example.internal"}}, 403),  # another site's page
        ({"headers": {"Origin": "null"}}, 403),
        ({"headers": {"Content-Type": "text/plain"}}, 415),
    ],
)
def test_a_post_from_another_origin_host_or_type_is_refused_before_the_model(stack, kw, status):
    port, sink, mcls, _ = stack([text_round("never")])
    got, _, doc = ask(port, "x", **kw)
    assert got == status and "answer" not in doc and mcls.requests == [] and sink == []


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b'{"question": 5}',
        b'{"question": "  "}',
        b'{"question": "x", "extra": 1}',
        b'{"q": "x"}',
        b'{"question": "' + b"a" * 600 + b'"}',  # over question_chars
    ],
)
def test_only_a_plain_question_is_taken(stack, body):
    port, _sink, mcls, _ = stack([text_round("never")])
    status, _, raw = request(port, "POST", "/ask", body)
    assert status == 400 and mcls.requests == []
    assert b"never" not in raw and b"not json" not in raw


def test_other_methods_paths_and_large_bodies_are_refused(stack):
    port, _, mcls, _ = stack([text_round("never")])
    assert request(port, "GET", "/ask")[0] == 404
    assert request(port, "PUT", "/ask", b"{}")[0] == 405
    assert request(port, "POST", "/other", b"{}")[0] == 404
    assert request(port, "POST", "/ask", b"x" * (page.MAX_BODY + 1))[0] == 413
    assert request(port, "GET", "/", host="attacker.example.internal")[0] == 403
    assert mcls.requests == []


def test_a_question_with_control_characters_reaches_the_model_as_plain_text(stack):
    port, _, mcls, _ = stack([text_round("fine")])
    ask(port, "what\x00 is\x1b[2J up")
    assert "\x00" not in mcls.requests[0]["body"]["messages"][1]["content"]


def test_the_key_is_not_on_the_page_in_an_answer_or_in_any_response(stack):
    port, sink, _mcls, _ = stack([text_round("ok")])
    seen = []
    for path in ("/", "/page.js", "/page.css"):
        seen.append(request(port, "GET", path))
    seen.append(request(port, "POST", "/ask", {"question": "x"}))
    seen.append(request(port, "POST", "/ask", b"nope"))
    assert KEY not in json.dumps([(s, h, b.decode()) for s, h, b in seen]) and KEY not in "".join(
        sink
    )


def test_a_failed_model_is_a_plain_answer_on_the_page(stack):
    port, *_ = stack([503])
    status, _, doc = ask(port, "x")
    assert status == 200 and doc["answer"] == "The model is not answering."


def test_the_case_notice_is_shown_when_the_endpoint_is_not_red(stack):
    port, *_ = stack([text_round("ok")], ceiling="amber")
    _, _, doc = ask(port, "x")
    assert doc["notes"] and "Case tools are off" in doc["notes"][0]
