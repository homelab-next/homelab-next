# SPDX-License-Identifier: Apache-2.0
"""The brief's notices, against a fake metrics service on loopback (invented names only)."""

from __future__ import annotations

import json
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from brief_rig import END, NOW, quiet_week, settings
from test_brief_page import DOC

from homelabnext.brief import cli, notices, store
from homelabnext.brief.settings import Notice, NoticeConfig, SettingsError
from homelabnext.status.brief import BriefSite

TEXT = "Episodes still missing"


def vector(*values, label="episode", **extra):
    result = [{"metric": {label: v}, "value": [0, "1"]} for v in values]
    return {"status": "success", "data": {"resultType": "vector", "result": result}, **extra}


@pytest.fixture
def service():
    """``service.answers[query]``: a document, bytes, or (status, headers)."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(url.query).get("query", [""])[0]
            server.asked.append((url.path, query))
            answer = server.answers.get(query, vector())
            status, headers = 200, {}
            if isinstance(answer, tuple):
                (status, headers), answer = answer, b""
            body = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("localhost", 0), Handler)
    server.answers, server.asked = {}, []
    server.url = f"http://localhost:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def item(name="episodes", query="q", text=TEXT, **extra):
    return {"name": name, "query": query, "label": "episode", "text": text, **extra}


def read(service, **kw):
    one = Notice("episodes", "q", "episode", TEXT)
    return notices.read_notices(NoticeConfig(service.url, (one,)), **kw)


def test_no_items_is_the_same_document(tmp_path, service):
    plain = cli.make_document(quiet_week(), settings(tmp_path), END, NOW)
    off = settings(tmp_path, notices={"url": service.url, "items": []})
    assert json.dumps(cli.make_document(quiet_week(), off, END, NOW)) == json.dumps(plain)
    assert service.asked == [] and plain["needs_you"] == []


def test_names_are_sorted_once_and_episodes_of_a_show_are_joined(service):
    service.answers["q"] = vector(
        "Example Show S01E03", "Other Show", "Example Show S01E02", "Example Show S01E02",
        "Example Movie",
    )  # fmt: skip
    assert read(service) == [f"{TEXT}: Example Movie, Example Show S01E02, S01E03, Other Show"]
    assert service.asked == [("/api/v1/query", "q")]


@pytest.mark.parametrize(("count", "tail"), [(20, "n-19"), (23, "n-19 and 3 more")])
def test_at_most_twenty_names(service, count, tail):
    service.answers["q"] = vector(*(f"n-{i:02}" for i in range(count)))
    (said,) = read(service)
    assert said.endswith(tail) and said.count("n-") == 20


def test_long_names_stay_within_the_documents_limit(service):
    service.answers["q"] = vector(*(f"{i:02}" + "x" * 500 for i in range(30)))
    (said,) = read(service)
    assert len(said) <= 300 and said.endswith(" more") and "\u2026" in said


def test_the_document_and_the_page_show_a_name_cleaned_and_escaped(tmp_path, service):
    service.answers["q"] = vector("<b>bad</b>\n\x1b[31m\u202ename")
    conf = settings(tmp_path, notices={"url": service.url, "items": [item()]})
    doc = cli.make_document(quiet_week(), conf, END, NOW)
    assert doc["needs_you"] == [
        {"kind": "notice", "text": f"{TEXT}: <b>bad</b> [31mname", "page": ""}
    ]
    store.write(conf.briefs_dir, doc)
    page = BriefSite(conf.briefs_dir, clock=lambda: NOW.timestamp())
    html = page.handle("/brief", "", DOC)[2].decode()
    assert "&lt;b&gt;bad&lt;/b&gt;" in html and "<b>bad" not in html
    assert f"- {TEXT}: <b>bad</b>" in cli._text(doc)


def test_an_empty_result_adds_nothing(service):
    assert read(service) == []


@pytest.mark.parametrize(
    "answer",
    [
        (500, {}),
        {**vector("a"), "status": "error", "error": "bad query"},
        vector("a", warnings=["one store did not answer"]),
        vector("a", isPartial=True),
        vector("a", label="other"),
        {"status": "success", "data": {"resultType": "matrix", "result": []}},
        b"not json",
        b" " * (1024 * 1024) + json.dumps(vector("a")).encode(),
    ],
)
def test_what_cannot_be_read_is_said(service, answer, capsys):
    service.answers["q"] = answer
    assert read(service) == [f"{TEXT}: could not be read."]
    assert "localhost" not in capsys.readouterr().err


def test_a_redirect_is_not_followed(service):
    service.answers["q"] = (302, {"Location": "/api/v1/query?query=elsewhere"})
    service.answers["elsewhere"] = vector("a")
    assert read(service) == [f"{TEXT}: could not be read."]
    assert [q for _, q in service.asked] == ["q"]


def test_no_proxy_from_the_environment(service, monkeypatch):
    for key in ("http_proxy", "HTTP_PROXY"):
        monkeypatch.setenv(key, f"http://localhost:{1}")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    service.answers["q"] = vector("a")
    assert read(service) == [f"{TEXT}: a"]


def test_a_slow_answer_is_given_up(service):
    service.answers["q"] = vector("a")
    ticks = iter([0.0, 11.0])
    assert read(service, clock=lambda: next(ticks)) == [f"{TEXT}: could not be read."]


def test_a_silent_service_is_given_up(service, monkeypatch):
    with socket.socket() as silent:  # accepts, never answers
        silent.bind(("localhost", 0))
        silent.listen()
        monkeypatch.setattr(notices, "TIMEOUT_S", 0.2)
        service.url = f"http://localhost:{silent.getsockname()[1]}"
        assert read(service) == [f"{TEXT}: could not be read."]


def test_a_failed_notice_does_not_fail_the_run(tmp_path, service):
    service.answers["bad"] = (503, {})
    service.answers["q"] = vector("a")
    two = [item("first", "bad", "First"), item("second", "q", "Second")]
    path = tmp_path / "brief.json"
    path.write_text(
        json.dumps(
            {
                "lake": {"domain": "lake.example.com", "warehouse": "house", "catalog": "lakecat",
                         "credential_file": str(tmp_path / "password")},
                "state_dir": str(tmp_path / "state"),
                "notices": {"url": service.url, "items": two},
            }
        )
    )  # fmt: skip
    lake = quiet_week()
    args = ["write", "--config", str(path)]
    assert cli.main(args, open_lake=lambda _s: lake, clock=lambda: NOW) == 0
    doc = store.read(tmp_path / "state/briefs", "2026-03-10")
    assert [i["text"] for i in doc["needs_you"]] == ["First: could not be read.", "Second: a"]
    assert doc["sections"]["fired"]["status"] == "ok"


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"extra": 1}, "extra"),
        ({"items": [item(extra=1)]}, "extra"),
        ({"items": [item(str(i)) for i in range(9)]}, "at most 8"),
        ({"items": [item(), item()]}, "twice"),
        ({"items": [item(label="a b")]}, "label"),
        ({"items": [item(text="")]}, "text"),
        ({"url": "ftp://metrics.example.com"}, "url"),
        ({"url": "http://user@metrics.example.com"}, "url"),
        ({"url": "http://metrics.example.com:x"}, "url"),
        ({"url": None}, "url"),
    ],
)
def test_the_settings_are_strict(tmp_path, change, said):
    doc = {"url": "https://metrics.example.com", "items": [item()], **change}
    with pytest.raises(SettingsError, match=said):
        settings(tmp_path, notices=doc)
