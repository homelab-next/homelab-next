# SPDX-License-Identifier: Apache-2.0
"""The page reader of cti-research: what it refuses, what it keeps, and the text it makes. The only
server is on 127.0.0.1; the reader is given a resolver and an allow rule that let the test reach it."""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules/cti-research/roles/cti_research/files/hnx_cti_research_pages.py"
spec = importlib.util.spec_from_file_location("hnx_cti_research_pages", SCRIPT)
pages = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pages)  # type: ignore[union-attr]
_spec = importlib.util.spec_from_file_location(
    "hnx_cti_research", SCRIPT.with_name("hnx_cti_research.py")
)
driver = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(driver)  # type: ignore[union-attr]

LONG = "The example agency reported that the group copied mail from two servers in March. " * 4
# what the reader must refuse, and what it may reach
PRIVATE = "10.0.0.7"  # scrub-allow: an invented private address the reader refuses
PUBLIC = "8.8.8.8"  # scrub-allow: a public resolver, never dialled
PUBLIC_NET = "8.8.8.0/24"  # scrub-allow: its range, as a sites own range
ARTICLE = f"<html><head><title>T</title></head><body><nav>Home</nav><p>{LONG}</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    seen: ClassVar[list[dict]] = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.seen.append(dict(self.headers))
        kind, body, extra, status = "text/html; charset=utf-8", ARTICLE.encode(), {}, 200
        if self.path == "/away":
            status, extra = 302, {"Location": f"http://{PRIVATE}/admin"}
        elif self.path == "/round":
            status, extra = 302, {"Location": "/round"}
        elif self.path == "/moved":
            status, extra = 301, {"Location": "/page"}
        elif self.path == "/big":
            body = b"x" * 4096
        elif self.path == "/bomb":
            body, extra = gzip.compress(b"x" * 100_000), {"Content-Encoding": "gzip"}
        elif self.path == "/scripts":
            body = b"<html><script>var a = '" + b"y" * 900 + b"';</script><p>Accept?</p></html>"
        elif self.path == "/pdf":
            kind, body = "application/pdf", b"%PDF-1.7"
        elif self.path == "/summary-only":
            body = b'<meta name="description" content="' + b"word " * 90 + b'"><p>Loading</p>'
        elif self.path == "/wall":
            body = b"<p>Request access</p><p>Due to automated scraping, access is limited.</p>" * 6
        elif self.path == "/no":
            status = 403
        elif self.path == "/gone":
            status = 404
        self.send_response(status)
        self.send_header("Content-Type", kind)
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        if self.path == "/slow":
            for _ in range(40):
                try:
                    self.wfile.write(b"z")
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.05)
            return
        self.wfile.write(body)


@pytest.fixture
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Handler.seen = []
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def reader(port, **kw):
    """The test's name resolves to the local server; every other rule is the real one."""

    def resolve(host, p):
        return ["127.0.0.1"] if host == "news.example.com" else pages._resolve(host, p)

    return pages.Reader(
        resolve=resolve,
        allowed=lambda a: a == "127.0.0.1" or pages.global_address(a),
        ports=(port,),
        pause=0,
        **kw,
    )


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168." + "1.1", "169.254.169.254",  # scrub-allow: refused test inputs
     "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1%eth0", "fc00::1",  # scrub-allow: refused test inputs
     "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1", "192.0.2.7", "not-an-address"],  # scrub-allow: refused test inputs
)  # fmt: skip
def test_an_address_that_is_not_global_is_refused(address):
    assert not pages.global_address(address)


def test_a_public_address_is_global():
    assert pages.global_address(PUBLIC)
    assert pages.global_address("2606:4700:4700::1111")  # scrub-allow: a public resolver


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1/", "http://[::1]/", f"http://{PRIVATE}/x"],
)  # fmt: skip
def test_private_and_loopback_addresses_are_refused_without_a_connection(url):
    found = pages.Reader(resolve=lambda h, p: [h.strip("[]")], pause=0).fetch(url)
    assert found["status"] == "refused-address" and not found["text"]


@pytest.mark.parametrize(
    ("url", "why"),
    [("ftp://news.example.com/x", "not a plain http(s) address"),
     ("file:///etc/passwd", "not a plain http(s) address"),
     ("http://user@news.example.com/", "not a plain http(s) address"),
     ("http:///x", "not a plain http(s) address"),
     ("http://news.example.com:8080/", "port not allowed"),
     ("http://news.example.com:x/", "not an address")],
)  # fmt: skip
def test_an_odd_address_is_refused_before_its_name_is_looked_up(url, why):
    def resolve(host, port):
        raise AssertionError("looked up")

    found = pages.Reader(resolve=resolve, pause=0).fetch(url)
    assert (found["status"], found["why"], found["text"]) == ("refused-address", why, "")


def test_a_sites_own_range_is_refused_in_its_mapped_form_too():
    r = pages.Reader([], [PUBLIC_NET], resolve=lambda h, p: [f"::ffff:{PUBLIC}"], pause=0)
    assert r.fetch("https://news.example.com/")["why"] == "a refused network"
    assert not driver.fetchable(f"http://[::ffff:{PUBLIC}]/x", private_networks=[PUBLIC_NET])


@pytest.mark.parametrize(
    "charset", ["punycode", "idna", "unicode_escape", "rot13", "x" * 99, "../a"]
)
def test_a_page_cannot_choose_a_codec_that_is_no_page_text(charset):
    assert pages.decode("Caf\u00e9 -a".encode(), charset) == "Caf\u00e9 -a"
    assert pages.decode(b"<meta charset=punycode>-a", "") == "<meta charset=punycode>-a"


def test_an_ordinary_codec_is_used():
    assert pages.decode("\u0434\u0430".encode("koi8-r"), "KOI8-R") == "\u0434\u0430"
    assert pages.decode("caf\u00e9".encode("cp1252"), "windows-1252") == "caf\u00e9"


def test_a_page_that_takes_long_to_read_is_ended_and_its_summaries_are_few():
    with pytest.raises(pages.Refused, match="page time limit"), pages.limited(0.05):
        time.sleep(30)
    many = "".join(f'<meta name="description" content="s{i}">' for i in range(40_000))
    assert len(pages.html_text(many)[0].splitlines()) == 9


def test_a_list_whose_reading_was_killed_goes_last_and_is_given_up(tmp_path, monkeypatch, capsys):
    root = tmp_path / "shadow"
    (root / "in").mkdir(parents=True)
    (root / "got").mkdir()
    for run_id in ("a1", "b1"):
        doc = {"schema": pages.LIST_SCHEMA, "run_id": run_id, "pages": [{"url": f"https://{run_id}.example.com/"}]}  # fmt: skip
        (root / "in" / f"{run_id}.json").write_text(json.dumps(doc))
    asked = []

    def fetch(self, url):
        asked.append(url)
        if "a1" in url:
            raise KeyboardInterrupt  # what a killed run looks like from here
        return {"status": "empty", "why": "", "text": "", "made": ""}

    monkeypatch.setattr(pages.Reader, "fetch", fetch)
    argv = ["--pages-root", str(tmp_path), "--lane", "shadow"]
    for _ in range(pages.LIST_TRIES):
        with pytest.raises(KeyboardInterrupt):
            pages.main(argv)
    assert (root / "got/b1.json").exists() and not (root / "got/a1.json").exists()
    count = len(asked)
    assert pages.main(argv) == 1 and len(asked) == count and "given up" in capsys.readouterr().err
    assert json.loads((root / "got/a1.json").read_text())["pages"][0]["why"] == "run time limit"
    assert not list((root / "got").glob("*.tries")) and pages.main(argv) == 0


def test_a_name_that_resolves_to_a_private_address_is_refused_even_beside_a_public_one():
    for answers in ([PRIVATE], [PUBLIC, "127.0.0.1"], []):
        r = pages.Reader(resolve=lambda h, p, a=answers: a, pause=0)
        assert r.fetch("https://news.example.com/")["status"] == "refused-address"


def test_a_sites_own_domain_and_range_are_refused():
    r = pages.Reader(["own.example.org"], [PUBLIC_NET], resolve=lambda h, p: [PUBLIC], pause=0)
    assert r.fetch("https://wiki.own.example.org/")["why"] == "a refused domain"
    assert r.fetch("https://news.example.com/")["why"] == "a refused network"


def test_the_driver_never_lists_an_address_in_one_of_the_sites_ranges():
    assert driver.fetchable(f"http://{PUBLIC}/x")
    assert not driver.fetchable(f"http://{PUBLIC}/x", private_networks=[PUBLIC_NET])


def test_a_page_is_kept_as_text_with_an_honest_agent_and_no_cookie(site):
    found = reader(site).fetch(f"http://news.example.com:{site}/moved")
    assert found["status"] == "ok" and found["final"].endswith("/page")
    assert found["text"] == "T\n" + " ".join(LONG.split()) and "Home" not in found["text"]
    sent = Handler.seen[-1]
    assert sent["User-Agent"] == pages.USER_AGENT and "Cookie" not in sent
    assert sent["Host"] == f"news.example.com:{site}"


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("/away", "refused-address"),
        ("/round", "http-error"),
        ("/scripts", "empty"),
        ("/pdf", "not-text"),
        ("/no", "blocked"),
        ("/wall", "blocked"),
        ("/gone", "http-error"),
    ],
)
def test_each_page_that_is_not_kept_says_why(site, path, status):
    found = reader(site).fetch(f"http://news.example.com:{site}{path}")
    assert found["status"] == status and found["why"] and not found["text"]


def test_a_redirect_is_followed_at_most_five_times(site):
    reader(site).fetch(f"http://news.example.com:{site}/round")
    assert len(Handler.seen) == pages.MAX_REDIRECTS + 1


@pytest.mark.parametrize("path", ["/big", "/bomb"])
def test_an_oversized_page_is_not_kept(site, path):
    found = reader(site, max_bytes=2048).fetch(f"http://news.example.com:{site}{path}")
    assert found["status"] == "too-large"


def test_a_page_that_trickles_is_cut_at_the_page_time_limit(site):
    started = time.monotonic()
    found = reader(site, page_timeout=0.3).fetch(f"http://news.example.com:{site}/slow")
    assert found["status"] == "http-error" and time.monotonic() - started < 1.5


@pytest.mark.requires_tool("openssl")
def test_the_page_time_limit_holds_on_an_encrypted_page_too(site, tmp_path, monkeypatch):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    name = "news.example.com"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
         f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}", "-keyout", key, "-out", cert],
        check=True,
        capture_output=True,
        timeout=60,
    )  # fmt: skip
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    trusting = ssl.create_default_context(cafile=str(cert))
    monkeypatch.setattr(pages.ssl, "create_default_context", lambda: trusting)
    try:
        port = server.server_port
        assert reader(port).fetch(f"https://{name}:{port}/page")["status"] == "ok"
        started = time.monotonic()
        found = reader(port, page_timeout=0.5).fetch(f"https://{name}:{port}/slow")
        assert found["why"] == "page time limit" and time.monotonic() - started < 1.5
    finally:
        server.shutdown()
        server.server_close()


def test_requests_to_one_host_are_paused(site):
    r = reader(site)
    r.pause = 0.2
    started = time.monotonic()
    for _ in range(2):
        r.fetch(f"http://news.example.com:{site}/page")
    assert time.monotonic() - started >= 0.2


def test_html_text_drops_the_furniture_and_keeps_the_blocks():
    html = (
        "<title>Title | Site</title><header><a>Menu</a><nav><h2>More</h2></nav><h1>Title</h1></header>"
        "<main><p>One\n two<br>three</p><aside>ad</aside><form><p>kept</p><button>Go</button></form>"
        "<style>p{}</style><p>fo<b>ur</b></p></main><footer><h2>Legal</h2></footer>"
    )
    assert pages.html_text(html) == ("", "Title | Site\nTitle\nOne two\nthree\nkept\nfour")


def test_the_publishers_summary_is_kept_once_and_is_no_page_by_itself(site):
    said = "A summary the page itself does not repeat. " * 8
    html = (
        f'<meta name="description" content="{said}"/><meta property="og:description" content="{said}">'
        '<meta name="author" content="Nobody"><p>Text</p>'
    )
    assert pages.html_text(html) == (said.strip(), "Text")
    found = reader(site).fetch(f"http://news.example.com:{site}/summary-only")
    assert found["status"] == "empty" and not found["text"]


def test_a_codec_the_page_names_cannot_stop_the_read():
    assert pages.decode(b"abc", "rot13") == "abc" and pages.decode(b"abc", "nope") == "abc"


def test_a_list_is_read_once_into_texts_and_a_manifest(tmp_path, site, monkeypatch, capsys):
    root = tmp_path / "pages" / "shadow"
    (root / "in").mkdir(parents=True)
    (root / "got").mkdir()
    urls = [f"http://news.example.com:{site}/page", f"http://news.example.com:{site}/gone"]
    doc = {"schema": pages.LIST_SCHEMA, "run_id": "r1", "tlp": "green",
           "pages": [{"numbers": [i + 1], "url": u} for i, u in enumerate(urls)]}  # fmt: skip
    (root / "in" / "r1.json").write_text(json.dumps(doc))
    (root / "in" / "bad.json").write_text("{}")
    monkeypatch.setattr(pages, "Reader", lambda *a, _new=pages.Reader: _local(_new, site))
    argv = ["--pages-root", str(tmp_path / "pages"), "--lane", "shadow", "--lane", "real"]
    assert pages.main(argv) == 1  # the list that is not one
    manifest = json.loads((root / "got" / "r1.json").read_text())
    assert [p["status"] for p in manifest["pages"]] == ["ok", "http-error"]
    text = (root / "got" / "r1" / "0.txt").read_bytes()
    assert manifest["pages"][0]["sha256"] == hashlib.sha256(text).hexdigest()
    assert manifest["tlp"] == "green" and (root / "got" / "r1" / "0.txt").stat().st_mode & 0o040
    out = capsys.readouterr()
    assert "example.com" not in out.out + out.err  # counts and ids only
    before = len(Handler.seen)
    pages.main(argv)
    assert len(Handler.seen) == before


def _local(new, port):
    return new(
        resolve=lambda h, p: ["127.0.0.1"],
        allowed=lambda a: a == "127.0.0.1",
        ports=(port,),
        pause=0,
    )


def test_the_run_time_limit_leaves_the_rest_unread(tmp_path):
    (tmp_path / "got").mkdir()
    doc = {"run_id": "r", "pages": [{"url": "https://news.example.com/"}]}
    counts = pages.read_pages(doc, str(tmp_path / "got"), time.monotonic() - 1)
    assert counts == {"http-error": 1}
    assert "run time limit" in (tmp_path / "got" / "r.json").read_text()
