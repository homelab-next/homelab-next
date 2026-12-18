# SPDX-License-Identifier: Apache-2.0
"""The threat-intel reader (slice R3): a fake HTTPS server on loopback, a throwaway CA.

The server holds a list of attributes, answers ``/attributes/restSearch`` newest id first and
records every request body.  The certificate is made in the test (a fixed validity window); the
reader trusts only that file.  Invented values; documentation addresses only.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from homelabnext.retro import intel
from homelabnext.retro.indicators import Ignore
from homelabnext.retro.intel import (
    INTEL_TYPES,
    IntelClient,
    IntelError,
    commit,
    ingest,
    load_state,
    read_key,
    read_new,
)

x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
NOW = dt.datetime(2026, 12, 18, 12, 0, tzinfo=dt.UTC)
KEY = "k" * 40
PUBLIC_IP = "203.0.113.9"  # documentation range: skipped by the indicator rules
PUBLIC_HOST = "bad.example.net"


def _make_pki(folder: Path, name: str) -> tuple[Path, Path, Path]:
    """A self-signed certificate for 127.0.0.1 that is its own trust anchor."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1000 + len(name))
        .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.UTC))
        .not_valid_after(dt.datetime(2030, 1, 1, tzinfo=dt.UTC))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, False, False, False),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    crt, pem = folder / f"{name}.crt", folder / f"{name}.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return crt, pem, crt


class Fake:
    """The platform: attributes by id, a request log, and optional scripted failures."""

    def __init__(self, tmp_path: Path):
        self.attrs: list[dict] = []
        self.requests: list[dict] = []
        self.auth: list[str] = []
        self.script: list[int] = []  # status codes to answer before behaving
        crt, key, ca = _make_pki(tmp_path, "server")
        self.ca = ca
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # silence
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append(body)
                outer.auth.append(self.headers.get("Authorization", ""))
                if outer.script:
                    code = outer.script.pop(0)
                    self.send_response(code)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                rows = sorted(
                    (a for a in outer.attrs if a["type"] == body["type"]),
                    key=lambda a: -int(a["id"]),
                )
                lim, page = body["limit"], body["page"]
                out = json.dumps({"response": {"Attribute": rows[(page - 1) * lim : page * lim]}})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out.encode())))
                self.end_headers()
                self.wfile.write(out.encode())

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)  # loopback only
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(crt), str(key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def add(self, aid: int, typ: str, value: str, event: int = 7) -> None:
        self.attrs.append({"id": str(aid), "type": typ, "value": value, "event_id": str(event)})

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


@pytest.fixture
def fake(tmp_path):
    f = Fake(tmp_path)
    yield f
    f.stop()


def client(fake: Fake, **kw) -> IntelClient:
    sleeps = kw.setdefault("sleeps", [])
    kw["sleep"] = sleeps.append
    del kw["sleeps"]
    return IntelClient(fake.url, KEY, fake.ca, **kw)


class FakeStore:
    """Takes what ``enqueue`` writes; can be made to fail."""

    def __init__(self, fail: bool = False):
        self.rows: list[dict] = []
        self.fail = fail

    def known_indicator_ids(self, ids):
        return set()

    def insert(self, name, rows):
        if self.fail:
            raise RuntimeError("store down")
        self.rows += list(rows)
        return len(rows)


def seed_state(path: Path, **marks: int) -> None:
    path.write_text(json.dumps({"version": 1, "types": marks}))


STATE_ALL = dict.fromkeys(INTEL_TYPES, 10)


def test_only_ids_above_the_watermark_are_returned(fake, tmp_path):
    st = tmp_path / "state.json"
    seed_state(st, **STATE_ALL)
    for i in (8, 10, 11, 12):
        fake.add(i, "domain", f"d{i}.example.org")
    b = read_new(client(fake), st)
    assert sorted(i.intel_attribute_id for i in b.indicators) == ["11", "12"]
    assert b.marks["domain"] == 12 and b.marks["url"] == 10
    ind = next(i for i in b.indicators if i.intel_attribute_id == "12")
    assert (ind.kind, ind.value, ind.source, ind.intel_event_id) == (
        "domain",
        "d12.example.org",
        "domain",
        "7",
    )


def test_request_is_lean_and_enforces_the_warning_lists(fake, tmp_path):
    st = tmp_path / "state.json"
    seed_state(st, **STATE_ALL)
    read_new(client(fake), st)
    assert len(fake.requests) == len(INTEL_TYPES)  # one page per type, nothing more
    body = fake.requests[0]
    assert body["enforceWarninglist"] == 1 and body["to_ids"] == 1
    assert body["includeTag"] == 0 and body["includeCorrelations"] == 0
    assert body["sort"] == "id" and body["direction"] == "desc"
    assert set(fake.auth) == {KEY}


def test_watermark_moves_only_after_the_batch_is_stored(fake, tmp_path):
    st = tmp_path / "state.json"
    seed_state(st, **STATE_ALL)
    fake.add(11, "domain", "a.example.org")
    with pytest.raises(RuntimeError):
        ingest(client(fake), FakeStore(fail=True), st, now=NOW)
    assert load_state(st)["domain"] == 10  # unchanged: the store failed
    store = FakeStore()
    out = ingest(client(fake), store, st, now=NOW)
    assert load_state(st)["domain"] == 11
    assert out["queued"] == 1 and store.rows[0]["intel_attribute_id"] == "11"
    assert store.rows[0]["intel_type"] == "domain" and store.rows[0]["intel_event_id"] == "7"
    # a read alone never saves
    fake.add(12, "domain", "b.example.org")
    b = read_new(client(fake), st)
    assert load_state(st)["domain"] == 11 and b.marks["domain"] == 12
    commit(st, b)
    assert load_state(st)["domain"] == 12


def test_first_run_reads_no_history_and_starts_at_the_highest_id(fake, tmp_path):
    st = tmp_path / "state.json"
    for i in (3, 4, 5):
        fake.add(i, "domain", f"d{i}.example.org")
    fake.add(9, "url", "http://u.example.org/x")
    store = FakeStore()
    out = ingest(client(fake), store, st, now=NOW)
    assert store.rows == [] and out["indicators"] == 0
    assert sorted(out["first_run"]) == sorted(INTEL_TYPES)
    assert load_state(st)["domain"] == 5 and load_state(st)["url"] == 9
    assert load_state(st)["sha256"] == 0  # nothing yet: later arrivals are read
    assert all(r["limit"] == 1 for r in fake.requests)
    fake.add(6, "domain", "new.example.org")
    out = ingest(client(fake), store, st, now=NOW)
    assert out["queued"] == 1 and out["first_run"] == []


def test_a_missing_or_unusable_ca_file_is_refused_before_any_request(fake, tmp_path):
    with pytest.raises(IntelError, match="CA file not found"):
        IntelClient(fake.url, KEY, tmp_path / "nope.crt")
    with pytest.raises(IntelError, match="no CA file"):
        IntelClient(fake.url, KEY, "")
    bad = tmp_path / "bad.crt"
    bad.write_text("not a certificate")
    with pytest.raises(IntelError, match="unusable"):
        IntelClient(fake.url, KEY, bad)
    assert fake.requests == []


def test_plain_http_and_a_wrong_ca_are_refused(fake, tmp_path):
    with pytest.raises(IntelError, match="https"):
        IntelClient("http://127.0.0.1:1", KEY, fake.ca)
    other = tmp_path / "other"
    other.mkdir()
    _, _, wrong_ca = _make_pki(other, "other")
    sleeps: list[float] = []
    c = IntelClient(fake.url, KEY, wrong_ca, sleep=sleeps.append)
    with pytest.raises(IntelError, match="TLS verification"):
        c.fetch_page("domain", 1)
    assert sleeps == [] and fake.requests == []  # not retried, nothing sent


def test_a_4xx_is_not_retried_and_a_5xx_is(fake, tmp_path):
    sleeps: list[float] = []
    fake.script = [403]
    c = client(fake, sleeps=sleeps)
    with pytest.raises(IntelError, match="HTTP 403"):
        c.fetch_page("domain", 1)
    assert len(fake.requests) == 1 and sleeps == []
    fake.requests.clear()
    fake.script = [502, 503]
    assert c.fetch_page("domain", 1) == []
    assert len(fake.requests) == 3 and sleeps == [2.0, 6.0]
    fake.requests.clear()
    fake.script = [500, 500, 500]
    with pytest.raises(IntelError, match="unreachable after 3 tries"):
        c.fetch_page("domain", 1)
    assert len(fake.requests) == 3


def test_a_redirect_is_not_followed(fake):
    fake.script = [302]
    c = client(fake)
    with pytest.raises(IntelError, match="HTTP 302"):
        c.fetch_page("domain", 1)
    assert len(fake.requests) == 1


def test_an_unknown_type_is_ignored_and_counted(fake, tmp_path):
    st = tmp_path / "state.json"
    seed_state(st, **STATE_ALL)
    fake.add(11, "md5", "d" * 32)
    fake.add(12, "email-src", "x@example.org")
    fake.add(13, "md5", "e" * 32)
    fake.add(14, "domain", "ok.example.org")
    b = read_new(_AllTypes(fake), st)
    assert b.unknown_types == {"md5": 2, "email-src": 1}
    assert [i.value for i in b.indicators] == ["ok.example.org"]


class _AllTypes(IntelClient):
    """The platform ignoring the type filter: every page holds every attribute."""

    def __init__(self, fake: Fake):
        super().__init__(fake.url, KEY, fake.ca, sleep=lambda s: None)
        self._fake = fake

    def fetch_page(self, intel_type, page, limit=None):
        rows = sorted(self._fake.attrs, key=lambda a: -int(a["id"]))
        lim = limit or self.page_size
        out = [
            {k: v for k, v in a.items() if k != "_x"} for a in rows[(page - 1) * lim : page * lim]
        ]
        return out if intel_type == "domain" else []


def test_values_that_must_not_be_searched_are_skipped_with_a_reason(fake, tmp_path):
    st = tmp_path / "state.json"
    seed_state(st, **STATE_ALL)
    fake.add(11, "ip-dst", ".".join(["10", "0", "0", "5"]))
    fake.add(12, "ip-dst", PUBLIC_IP)
    fake.add(13, "hostname", "lab.internal-test.example.com")
    fake.add(14, "hostname", PUBLIC_HOST)
    b = read_new(client(fake), st, ignore=Ignore(domains=["example.com"]))
    assert [i.value for i in b.indicators] == [PUBLIC_HOST]
    assert len(b.skipped) == 3 and all(s.reason for s in b.skipped)
    assert b.marks["ip-dst"] == 12 and b.marks["hostname"] == 14


def test_paging_reaches_the_watermark_across_pages(fake, tmp_path):
    st = tmp_path / "state.json"
    seed_state(st, **STATE_ALL)
    for i in range(11, 18):
        fake.add(i, "domain", f"d{i}.example.org")
    b = read_new(client(fake, page_size=3), st)
    assert len(b.indicators) == 7 and b.gaps == [] and b.marks["domain"] == 17
    assert [r["page"] for r in fake.requests if r["type"] == "domain"] == [1, 2, 3]


def test_a_gap_is_counted_not_silent(fake, tmp_path):
    st = tmp_path / "state.json"
    seed_state(st, **STATE_ALL)
    for i in range(11, 21):
        fake.add(i, "domain", f"d{i}.example.org")
    b = read_new(client(fake, page_size=3), st, max_pages=2)
    assert b.gaps == ["domain"] and len(b.indicators) == 6
    assert b.as_dict()["gaps"] == ["domain"]


def test_a_damaged_state_file_is_refused_and_the_key_never_shows(fake, tmp_path):
    st = tmp_path / "state.json"
    st.write_text("{broken")
    with pytest.raises(IntelError, match="damaged"):
        read_new(client(fake), st)
    st.write_text(json.dumps({"version": 1, "types": {"domain": "x"}}))
    with pytest.raises(IntelError, match="damaged"):
        load_state(st)
    c = client(fake)
    assert KEY not in repr(c)
    fake.script = [403]
    with pytest.raises(IntelError) as e:
        c.fetch_page("domain", 1)
    assert KEY not in str(e.value)
    kf = tmp_path / "key"
    kf.write_text(KEY + "\n")
    assert read_key(kf) == KEY
    with pytest.raises(IntelError) as e2:
        read_key(tmp_path / "missing")
    assert KEY not in str(e2.value)


def test_state_is_written_with_the_shared_atomic_writer():
    src = (ROOT / "homelabnext/retro/intel.py").read_text()
    assert "atomic_write_text" in src and "write_text(" not in src.replace("atomic_write_text(", "")
    assert "CERT_NONE" not in src and "_create_unverified" not in src
    assert intel.INTEL_TYPES == ("domain", "hostname", "ip-dst", "ip-src", "sha256", "url")
