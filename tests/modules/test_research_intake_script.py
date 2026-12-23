# SPDX-License-Identifier: Apache-2.0
"""The intake service (``modules/research-intake``), over real TLS on loopback with invented files.

What it must hold: a file is kept once, under its hash and nothing else; an upload that does not come to
its end leaves nothing; a key works from its own address between its two dates; what the sender writes is
text; a full disk is said before the file is sent; every connection leaves a line that names no key;
who sends slowly holds the door for seconds, not for as long as they like."""

from __future__ import annotations

import contextlib
import errno
import functools
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from research_intake_module import SCRIPT

SPEC = importlib.util.spec_from_file_location("hnx_research_intake", SCRIPT)
ri = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ri  # dataclasses look their module up
SPEC.loader.exec_module(ri)

pytestmark = pytest.mark.requires_tool("openssl")

HERE = socket.gethostbyname("localhost")
# still this machine, more addresses of it: another sender's, and two that nobody listed
ELSEWHERE, NOBODYS, NOR_THIS = (str(ipaddress.ip_address(HERE) + n) for n in (1, 2, 3))
NOW = datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
KEY_A, KEY_B, KEY_OLD = ("a" * 43, "b" * 43, "c" * 43)
FILE = b"an invented, harmless file\r\n--not-the-boundary\r\n" * 3
ORIGIN = {
    "source": "invented for a test",
    "operator_note": "nothing to do",
    "hostname": "desk-01",
    "ts": "2026-05-01T11:59:00Z",
}


def key(
    sender, value, address, begin="2026-04-01T00:00:00Z", end="2026-07-01T00:00:00Z", name="k1"
):
    digest = hashlib.sha256(value.encode()).hexdigest()
    return {
        "sender": sender,
        "key": name,
        "address": address,
        "sha256": digest,
        "valid_from": begin,
        "valid_until": end,
    }


SENDERS = [
    key("desk", KEY_A, HERE),
    key("bench", KEY_B, ELSEWHERE),
    key("desk", KEY_OLD, HERE, end="2026-05-01T12:00:00Z", name="k0"),
]


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj",
         "/CN=intake", "-addext", f"subjectAltName=IP:{HERE}", "-keyout", "key.pem", "-out",
         "cert.pem"],
        check=True, capture_output=True, cwd=d,
    )  # fmt: skip
    return d


@pytest.fixture
def make(tmp_path, cert):
    """Start a service on loopback: ``make(**settings)``; ``.at`` moves its clock."""
    running = []

    def start(mount=lambda _folder: "", senders=SENDERS, **over):
        incoming = tmp_path / "incoming"
        incoming.mkdir(exist_ok=True)
        cfg = {
            "incoming": str(incoming),
            "index": str(tmp_path / "requests.jsonl"),
            "max_file_bytes": 4_000_000,
            "max_total_bytes": 50_000_000,
            "min_free_bytes": 1,
            "requests_per_hour": 50,
            "upload_seconds": 60,
            "retention_days": 90,
            "retention_delete": False,
            **over,
        }
        (tmp_path / "intake.json").write_text(json.dumps(cfg))
        (tmp_path / "senders.json").write_text(json.dumps(senders))
        s = SimpleNamespace(at=NOW, tick=0.0, incoming=incoming, tmp=tmp_path)
        s.intake = ri.Intake(
            ri.load_config(tmp_path / "intake.json"),
            ri.load_senders(tmp_path / "senders.json"),
            now=lambda: s.at,
            clock=lambda: s.tick + time.monotonic(),
            mount=mount,
        )
        sock = socket.create_server((HERE, 0))
        server = ri.Server(sock, ri.tls_context(cert / "cert.pem", cert / "key.pem"), s.intake)
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        s.port = server.server_port
        s.tls = ssl.create_default_context(cafile=str(cert / "cert.pem"))
        s.lines = lambda: [
            json.loads(x) for x in (tmp_path / "requests.jsonl").read_text().splitlines()
        ]
        s.left = lambda: sorted(p.name for p in incoming.iterdir())
        running.append((server, sock))
        return s

    yield start
    for server, sock in running:
        server.shutdown()
        sock.close()


@pytest.fixture
def service(make):
    return make()


def form(file=FILE, name="notes.txt", origin=ORIGIN, mark="xYzBoundary"):
    doc = origin if isinstance(origin, bytes) else json.dumps(origin).encode()
    return (
        f'--{mark}\r\nContent-Disposition: form-data; name="provenance"\r\n\r\n'.encode()
        + doc
        + f'\r\n--{mark}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n".encode()
        + file
        + f"\r\n--{mark}--\r\n".encode()
    )


def ask(s, body=None, value=KEY_A, source=HERE, method="POST", path="/sample", **headers):
    """One request; ``(status, answer)``.  A header set to None is not sent."""
    body = form() if body is None else body
    c = http.client.HTTPSConnection(
        HERE, s.port, timeout=20, context=s.tls, source_address=(source, 0)
    )
    send = {
        "Authorization": f"Bearer {value}",
        "Content-Type": "multipart/form-data; boundary=xYzBoundary",
        **{k.replace("_", "-"): v for k, v in headers.items()},
    }
    try:
        c.request(method, path, body, {k: v for k, v in send.items() if v is not None})
        r = c.getresponse()
        return r.status, json.loads(r.read())
    finally:
        c.close()


def wait_for(what):
    """The service writes its line a moment after a client is gone."""
    ends = time.monotonic() + 10
    while not (got := what()) and time.monotonic() < ends:
        time.sleep(0.01)
    return got


# -- taking a file ------------------------------------------------------------------------------


def test_a_file_is_kept_under_its_hash_read_only_with_its_origin(service):
    status, answer = ask(service)
    sha = hashlib.sha256(FILE).hexdigest()
    assert (status, answer) == (201, {"result": "taken", "sha256": sha, "size": len(FILE)})
    folder = service.incoming / sha
    assert service.left() == [sha] and sorted(os.listdir(folder)) == ["provenance.json", "sample"]
    assert (folder / "sample").read_bytes() == FILE
    assert (folder / "sample").stat().st_mode & 0o7777 == 0o400
    doc = json.loads((folder / "provenance.json").read_text())
    assert doc["sender"] == "desk" and doc["sender_address"] == HERE
    assert doc["received_at"] == "2026-05-01T12:00:00Z" and doc["size"] == len(FILE)
    assert doc["stated_by_the_sender"] == {**ORIGIN, "file_name": "notes.txt"}


def test_the_same_file_twice_is_one_folder_and_two_lines(service):
    assert ask(service)[0] == 201
    status, answer = ask(service, form(name="other.txt", origin={**ORIGIN, "source": "again"}))
    assert status == 208 and answer["result"] == "known"
    assert len(service.left()) == 1
    one, two = service.lines()
    assert (one["result"], one["status"], one["n"]) == ("taken", 201, 1)
    assert (two["result"], two["status"], two["n"]) == ("known", 208, 2)
    assert one["sha256"] == two["sha256"] and two["stated_source"] == "again"
    doc = json.loads((service.incoming / one["sha256"] / "provenance.json").read_text())
    assert doc["stated_by_the_sender"]["file_name"] == "notes.txt"  # the first origin stays


def test_two_uploads_of_one_file_at_the_same_moment(service, monkeypatch):
    both = threading.Barrier(2, timeout=10)
    commit = service.intake.commit

    def together(*a):
        both.wait()  # both files are complete on the disk, neither has its place
        return commit(*a)

    monkeypatch.setattr(service.intake, "commit", together)
    rename = os.rename

    def slowly(src, dst):
        time.sleep(0.3)  # long enough for the other one to look, if nothing holds it back
        rename(src, dst)

    monkeypatch.setattr(ri.os, "rename", slowly)
    with ThreadPoolExecutor(2) as pool:
        got = sorted(r[0] for r in pool.map(lambda _: ask(service), range(2)))
    assert got == [201, 208]
    assert service.left() == [hashlib.sha256(FILE).hexdigest()]
    assert sorted(x["result"] for x in service.lines()) == ["known", "taken"]


@pytest.mark.parametrize("cut", [40, 400, -30])
def test_a_cut_off_upload_leaves_nothing_but_its_line(service, cut):
    body = form(os.fsencode("x" * 300_000))
    raw = (
        f"POST /sample HTTP/1.1\r\nAuthorization: Bearer {KEY_A}\r\n"
        f"Content-Type: multipart/form-data; boundary=xYzBoundary\r\nContent-Length: {len(body)}\r\n\r\n"
    ).encode() + body[:cut]
    with socket.create_connection((HERE, service.port), timeout=10) as sock:
        service.tls.wrap_socket(sock, server_hostname=HERE).sendall(raw)
    (line,) = wait_for(service.lines)
    assert (line["status"], line["reason"], line["sha256"]) == (400, "cut-off", None)
    assert service.left() == []


def test_an_upload_may_not_take_for_ever(service):
    ends = {"at": 0.0}
    body = ri.Body(SimpleNamespace(read1=lambda n: b"x"), 10, 5.0, lambda: ends["at"])
    assert body.read() == b"x"
    ends["at"] = 5.1
    with pytest.raises(ri.Refused, match="too long"):
        body.read()


def test_what_a_stop_left_is_removed_at_the_next_start_and_nothing_else(service):
    (service.incoming / (".partial-" + "0" * 32)).mkdir()
    (service.incoming / (".partial-" + "0" * 32) / "sample").write_text("half")
    (service.incoming / "somebody-elses").mkdir()
    assert service.intake.clear_partials() == 1 and service.left() == ["somebody-elses"]


@pytest.mark.parametrize("size", [ri.CHUNK - 20, ri.CHUNK, 3 * ri.CHUNK + 7])
def test_a_file_full_of_almost_boundaries_arrives_whole(service, size):
    near = b"\r\n--xYzBoundar\r\n--xYzBoundar-\r\r\n--"
    data = (near * (size // len(near) + 1))[:size]
    status, answer = ask(service, form(data))
    assert status == 201 and answer["sha256"] == hashlib.sha256(data).hexdigest()


# -- what the sender writes is text ---------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["../../../etc/cron.d/x", "..\\..\\start.bat", "/etc/passwd", "a\r\n b.txt", "x" * 2000],
)
def test_a_file_name_is_only_text(service, name):
    status, answer = ask(service, form(name=name))
    assert status == 201 and service.left() == [answer["sha256"]]
    assert sorted(p.name for p in service.tmp.iterdir()) == [
        "incoming", "intake.json", "requests.jsonl", "senders.json",
    ]  # fmt: skip
    raw = (service.tmp / "requests.jsonl").read_text()
    assert raw.count("\n") == 1  # a line break in a name is not one in the index
    kept = json.loads(raw)["file_name"]
    assert kept and len(kept) <= ri.CLIP
    if "\n" not in name:
        assert name.replace("\\", "").startswith(kept.replace("\\", "")[:200])


@pytest.mark.parametrize(
    ("part", "name"),
    [
        ("form-data; name=file; filename=notes.txt; filename*=utf-8''notes.txt", "notes.txt"),
        ("form-data; name=file; filename*=utf-8''%C3%A4.txt", "\u00e4.txt"),
        ('form-data; name="file"; filename="\u00e4.txt"', "\u00e4.txt"),
        ("form-data; name=file", None),
    ],
)
def test_the_forms_other_clients_write_are_understood(service, part, name):
    """A Windows client quotes the boundary and not the names, and may give the file name twice."""
    body = form().replace(b'form-data; name="file"; filename="notes.txt"', part.encode())
    status, _ = ask(service, body, Content_Type='multipart/form-data; boundary="xYzBoundary"')
    assert status == 201 and service.lines()[0]["file_name"] == name


def test_control_characters_and_line_breaks_in_the_origin_cannot_leave_their_line(service):
    evil = {
        **ORIGIN,
        "source": 'a\n{"n": 99, "result": "taken"}',
        "operator_note": "\x1b[2J\u2028\ud800",
    }
    assert ask(service, form(origin=evil))[0] == 201
    raw = (service.tmp / "requests.jsonl").read_bytes()
    assert raw.count(b"\n") == 1 and raw.isascii() and b"\x1b" not in raw


@pytest.mark.parametrize(
    "origin",
    [
        b"not json",
        b"[]",
        b"[" * 9000,
        {k: v for k, v in ORIGIN.items() if k != "source"},
        {**ORIGIN, "source": "  "},
        {**ORIGIN, "sender": "desk"},
        {**ORIGIN, "ts": "yesterday"},
        {**ORIGIN, "ts": "2026-05-01T11:59:00"},
        {**ORIGIN, "ts": "1999-12-31T23:59:59Z"},
        {**ORIGIN, "ts": "2099-12-31T23:59:59-01:00"},
        {**ORIGIN, "ts": "0001-01-01T00:00:00+14:00"},
        {**ORIGIN, "operator_note": 7},
        {**ORIGIN, "source": "x" * 501},
    ],
)
def test_a_bad_origin_is_refused_and_nothing_is_kept(service, origin):
    status, answer = ask(service, form(origin=origin))
    assert (status, answer["error"]) == (400, "bad-provenance") and service.left() == []


@pytest.mark.parametrize("ts", ["2000-01-01T00:00:00Z", "2099-12-31T23:59:59Z"])
def test_the_first_and_the_last_time_that_are_taken(ts):
    assert ri.provenance(json.dumps({**ORIGIN, "ts": ts}).encode())["ts"] == ts


def test_the_time_a_windows_shell_writes_is_understood():
    for text in ("2026-05-01T13:59:00.1234567+02:00", "2026-05-01T11:59:00.1234567Z"):
        got = ri.provenance(b"\xef\xbb\xbf" + json.dumps({**ORIGIN, "ts": text}).encode())
        assert got["ts"] == "2026-05-01T11:59:00Z"


# -- who may ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "source", "status", "reason", "sender"),
    [
        (KEY_A, ELSEWHERE, 403, "wrong-address", "desk"),
        (KEY_B, HERE, 403, "wrong-address", "bench"),
        (KEY_OLD, HERE, 401, "key-ended", "desk"),
        ("z" * 43, HERE, 401, "unknown-key", None),
        ("short", HERE, 401, "no-key", None),
    ],
)
def test_a_key_works_from_its_own_address_and_until_its_end(
    service, value, source, status, reason, sender
):
    got, answer = ask(service, value=value, source=source)
    assert (got, answer["error"]) == (status, reason) and service.left() == []
    (line,) = service.lines()
    assert (line["result"], line["reason"], line["sender"]) == ("refused", reason, sender)
    assert line["address"] == source
    text = (service.tmp / "requests.jsonl").read_text()
    assert value not in text and hashlib.sha256(value.encode()).hexdigest() not in text


def test_every_key_is_compared_in_constant_time(service, monkeypatch):
    seen, compare = [], ri.hmac.compare_digest
    monkeypatch.setattr(
        ri.hmac, "compare_digest", lambda a, b: seen.append((a, b)) or compare(a, b)
    )
    assert service.intake.identify(f"Bearer {KEY_A}", HERE).key == "k1"
    given = hashlib.sha256(KEY_A.encode()).hexdigest()
    assert seen == [(k["sha256"], given) for k in SENDERS]  # all of them, also after the match


def test_no_authorization_at_all(service):
    assert ask(service, Authorization=None)[0] == 401


def test_the_old_key_is_valid_beside_the_new_one_until_its_end(service):
    service.at = NOW - timedelta(seconds=1)
    assert ask(service, value=KEY_OLD)[0] == 201 and ask(service, value=KEY_A)[0] == 208
    assert [x["sender_key"] for x in service.lines()] == ["k0", "k1"]


def test_a_wrong_clock_refuses_and_says_what_it_reads(service):
    service.at = datetime(1970, 1, 1, tzinfo=UTC)  # behind: a key that ended must not live again
    status, answer = ask(service)
    assert (status, answer["error"]) == (401, "key-not-yet-valid")
    assert "1970-01-01" in answer["message"] and answer["server_time"].startswith("1970")
    service.at = datetime(2031, 1, 1, tzinfo=UTC)
    assert ask(service)[1]["error"] == "key-ended"


def test_the_senders_own_host_name_decides_nothing(service):
    status, _ = ask(service, form(origin={**ORIGIN, "hostname": "somebody-else"}))
    assert status == 201 and service.lines()[0]["stated_hostname"] == "somebody-else"


# -- how much --------------------------------------------------------------------------------------


def expect_continue(s, length):
    """The headers of an upload that waits to be asked for its body; the first line that comes back."""
    raw = (
        f"POST /sample HTTP/1.1\r\nAuthorization: Bearer {KEY_A}\r\nExpect: 100-continue\r\n"
        f"Content-Type: multipart/form-data; boundary=xYzBoundary\r\nContent-Length: {length}\r\n\r\n"
    )
    with (
        socket.create_connection((HERE, s.port), timeout=10) as plain,
        s.tls.wrap_socket(plain, server_hostname=HERE) as sock,
    ):
        sock.sendall(raw.encode())
        return sock.makefile("rb").readline()


def test_a_full_disk_is_said_before_the_file_is_sent(make):
    full = make(min_free_bytes=1 << 60)
    assert b" 507 " in expect_continue(full, 1000)
    status, answer = ask(full)
    assert (status, answer["error"]) == (507, "disk-full") and full.left() == []


def test_room_enough_asks_for_the_body(service):
    assert b" 100 " in expect_continue(service, 1000)


def test_a_disk_that_fills_during_the_upload_keeps_nothing(service, monkeypatch):
    class Full:
        def __init__(self, f):
            self._f, self._room = f, 100

        def write(self, data):
            if not self._room:
                raise OSError(errno.ENOSPC, "No space left on device")
            n = self._f.write(data[: self._room])
            self._room -= n
            return n

        def __getattr__(self, name):
            return getattr(self._f, name)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self._f.close()

    fdopen = os.fdopen
    monkeypatch.setattr(ri.os, "fdopen", lambda *a, **k: Full(fdopen(*a, **k)))
    status, answer = ask(service)
    assert (status, answer["error"]) == (507, "disk-full") and service.left() == []
    assert service.lines()[-1]["reason"] == "disk-full"


def test_the_space_for_samples_is_bounded_and_counts_uploads_under_way(make):
    s = make(max_total_bytes=3000)
    assert ask(s, form(b"1" * 1000))[0] == 201
    assert ask(s, form(b"2" * 1800))[1]["error"] == "total-reached"
    s.intake.reserve(1500)  # another upload holds this much
    assert ask(s, form(b"3" * 500))[1]["error"] == "total-reached"
    s.intake.release(1500)
    assert ask(s, form(b"3" * 500))[0] == 201


def test_a_file_over_the_limit_is_refused_by_its_length_and_by_its_bytes(make):
    s = make(max_file_bytes=1000)
    assert b" 413 " in expect_continue(s, 1000 + ri.FORM_OVERHEAD + 1)
    status, answer = ask(s, form(b"x" * 1001))
    assert (status, answer["error"]) == (413, "too-large") and s.left() == []
    assert ask(s, form(b"x" * 1000))[0] == 201


def test_too_many_requests_wait_and_do_not_flood_the_index(make):
    s = make(requests_per_hour=2)
    assert [ask(s)[0] for _ in range(5)] == [201, 208, 429, 429, 429]
    assert ask(s, value=KEY_B, source=ELSEWHERE)[0] == 208  # another sender's hour is its own
    s.tick += 61
    assert ask(s)[0] == 429
    assert [(x["status"], x["repeats"]) for x in s.lines()] == [
        (201, 1), (208, 1), (429, 1), (208, 1), (429, 3),
    ]  # fmt: skip
    s.tick += 3600
    assert ask(s)[0] == 208


def test_the_last_requests_of_a_burst_have_their_line_when_the_minute_ends(make):
    s = make(requests_per_hour=1)
    assert [ask(s)[0] for _ in range(4)] == [201, 429, 429, 429]
    s.intake.tell_held()
    assert len(s.lines()) == 2  # the minute is not over: two are held
    s.tick += 61
    s.intake.tell_held()
    last = s.lines()[-1]
    assert (last["status"], last["repeats"], last["address"]) == (429, 2, HERE)
    assert last["sender"] == "desk"
    s.tick += 61
    s.intake.tell_held()
    assert len(s.lines()) == 3  # nothing was held any more


def test_a_line_for_many_speaks_for_one_listed_address_and_all_others_are_one(make):
    s = make(requests_per_hour=1)
    for source in (HERE, HERE, HERE, ELSEWHERE, ELSEWHERE, NOBODYS, NOR_THIS, NOR_THIS):
        ask(s, value="z" * 43, source=source)
    s.tick += 61
    s.intake.tell_held()
    told = [(x["address"], x["repeats"]) for x in s.lines() if x["status"] == 429]
    at_once, later = told[:3], told[3:]
    assert at_once == [(HERE, 1), (ELSEWHERE, 1), (NOBODYS, 1)]
    assert later == [(HERE, 1), (ELSEWHERE, 1), (NOR_THIS, 2)]


# -- forms and requests that are none -------------------------------------------------------------


def two_files():
    part = form().split(b"--xYzBoundary")
    return b"--xYzBoundary".join([part[0], part[1], part[2], part[2], part[3]])


@pytest.mark.parametrize(
    ("body", "headers", "status"),
    [
        (b"", {}, 400),
        (b"garbage" * 50, {}, 400),
        (form()[:-9] + b"xxxxxxxxx", {}, 400),
        (form().replace(b'name="file"', b'name="other"'), {}, 400),
        (form(file=b""), {}, 400),
        (two_files(), {}, 400),
        (form().replace(b"octet-stream\r\n", b"octet-stream\r\nContent-Transfer-Encoding: base64\r\n"), {}, 400),
        (form(), {"Content_Type": "application/json"}, 400),
        (form(), {"Content_Type": "multipart/form-data"}, 400),
        (iter([form()]), {"Transfer_Encoding": "chunked"}, 400),
        (form(), {"Content_Length": "\u00b2".encode()}, 400),
        (form(), {"Content-Length": str(len(form())), "content-length": str(len(form()))}, 400),
    ],
)  # fmt: skip
def test_a_form_that_is_none_is_refused_and_leaves_nothing(service, body, headers, status):
    assert ask(service, body, **headers)[0] == status and service.left() == []
    assert service.lines()[-1]["result"] == "refused"


def test_only_one_address_and_one_method_are_there(service):
    assert ask(service, path="/other")[0] == 404
    assert ask(service, method="GET", body=b"")[0] == 404
    assert ask(service, method="DELETE", body=b"")[0] == 501
    assert [x["reason"] for x in service.lines()] == ["not-here", "not-here", "bad-request"]


def test_a_connection_that_asks_for_nothing_leaves_a_line_too(service):
    with socket.create_connection((HERE, service.port), timeout=10) as sock:
        sock.sendall(b"not tls at all\r\n\r\n")
        sock.recv(100)
    wait_for(service.lines)
    with socket.create_connection((HERE, service.port), timeout=10) as sock:
        service.tls.wrap_socket(sock, server_hostname=HERE).close()
    wait_for(lambda: len(service.lines()) > 1)
    assert [x["reason"] for x in service.lines()] == ["tls-failed", "no-request"]


# -- who holds the door --------------------------------------------------------------------------------


@contextlib.contextmanager
def connected(s, tls=True):
    sock = socket.create_connection((HERE, s.port), timeout=10)
    if tls:
        sock = s.tls.wrap_socket(sock, server_hostname=HERE)
    try:  # held by a name: a socket nobody holds closes itself
        yield sock
    finally:
        sock.close()


def client_hello(s) -> bytes:
    into, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    with contextlib.suppress(ssl.SSLWantReadError):
        s.tls.wrap_bio(into, out, server_hostname=HERE).do_handshake()
    return out.read()


def test_eight_slow_clients_without_a_key_hold_the_door_for_seconds_only(service, monkeypatch):
    monkeypatch.setattr(ri, "OPENING_S", 1.5)
    done, there = threading.Event(), threading.Barrier(ri.SLOTS + 1, timeout=10)

    def drip(i):
        """One byte now and then: half of them of the handshake, half of a header."""
        with connected(service, tls=i % 2) as sock:
            text = b"POST /sample HTTP/1.1\r\nX-Slow: " + b"x" * 500
            there.wait()
            with contextlib.suppress(OSError):
                for n in text if i % 2 else client_hello(service):
                    sock.sendall(bytes([n]))
                    if done.wait(0.1):
                        return

    with ThreadPoolExecutor(ri.SLOTS) as pool:
        slow = [pool.submit(drip, i) for i in range(ri.SLOTS)]
        try:
            there.wait()
            began = time.monotonic()
            status, _ = ask(service)
            took = time.monotonic() - began
            wait_for(lambda: len(service.lines()) > ri.SLOTS)  # each is cut off, none gives up
        finally:
            done.set()
        for f in slow:
            f.result()
    assert status == 201 and took < 8
    reasons = [x["reason"] for x in service.lines()]
    assert reasons.count("too-slow") == ri.SLOTS and None in reasons


@pytest.mark.parametrize("tls", [True, False])
def test_a_client_that_says_nothing_is_cut_off(service, monkeypatch, tls):
    monkeypatch.setattr(ri, "OPENING_S", 0.5)
    with connected(service, tls):
        (line,) = wait_for(service.lines)
    assert (line["reason"], line["status"], line["address"]) == ("too-slow", 400, HERE)


def begin_upload(sock, body, sent):
    sock.sendall(
        f"POST /sample HTTP/1.1\r\nAuthorization: Bearer {KEY_A}\r\nContent-Length: {len(body)}\r\n"
        "Content-Type: multipart/form-data; boundary=xYzBoundary\r\n\r\n".encode()
        + body[:sent]
    )


def test_an_upload_that_falls_silent_is_cut_off(service, monkeypatch):
    monkeypatch.setattr(ri, "IDLE_S", 0.5)
    with connected(service) as sock:
        begin_upload(sock, form(), 200)
        (line,) = wait_for(service.lines)
    assert (line["reason"], line["sender"]) == ("cut-off", "desk") and service.left() == []


def test_the_limit_of_the_headers_is_not_the_uploads(service, monkeypatch):
    monkeypatch.setattr(ri, "OPENING_S", 0.6)
    with connected(service) as sock:
        begin_upload(sock, form(), 200)
        time.sleep(0.9)
        sock.sendall(form()[200:])
        assert b" 201 " in sock.makefile("rb").readline()


def test_no_more_connections_are_served_at_once_than_there_are_slots(make, monkeypatch):
    monkeypatch.setattr(ri, "SLOTS", 2)
    s = make()
    with ThreadPoolExecutor(1) as pool, connected(s), connected(s) as second:
        third = pool.submit(ask, s)
        time.sleep(0.7)
        assert not third.done() and s.lines() == []
        second.close()
        assert third.result(timeout=10)[0] == 201


def test_a_connection_that_gets_no_thread_gives_its_slot_back(make, monkeypatch):
    monkeypatch.setattr(ri, "SLOTS", 1)
    s = make()
    monkeypatch.setattr(ri.Server, "handle_error", lambda *_: None)
    begin = ri.http.server.ThreadingHTTPServer.process_request
    left = [1]

    def no_thread(*a):
        if left:
            left.pop()
            raise RuntimeError("can't start new thread")
        begin(*a)

    monkeypatch.setattr(ri.http.server.ThreadingHTTPServer, "process_request", no_thread)
    with pytest.raises(OSError):
        ask(s)
    assert ask(s)[0] == 201


def test_nothing_older_than_tls_1_2_is_spoken(cert):
    ctx = ri.tls_context(cert / "cert.pem", cert / "key.pem")
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


# -- nothing is taken without its line or its disk ------------------------------------------------


def test_a_file_whose_place_cannot_be_synced_is_not_kept(service, monkeypatch):
    """The sender hears that nothing was stored: then the folder just put in place goes away again."""
    real = os.fsync

    def failing(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "Input/output error")
        real(fd)

    monkeypatch.setattr(ri.os, "fsync", failing)
    status, answer = ask(service)
    assert (status, answer["error"]) == (500, "no-index-line") and service.left() == []
    monkeypatch.setattr(ri.os, "fsync", real)
    assert ask(service)[0] == 201


def test_a_file_whose_line_cannot_be_written_is_not_kept(service, monkeypatch):
    def broken(_row):
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr(service.intake.index, "append", broken)
    status, answer = ask(service)
    assert (status, answer["error"]) == (500, "no-index-line") and service.left() == []


def rewrite(s, *rows):
    (s.tmp / "requests.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def test_a_file_that_a_stop_left_without_its_line_gets_it_at_the_next_start(service):
    ask(service, form(name="a\u00e4.txt"))
    (whole,) = service.lines()
    before = {**whole, "result": "refused", "status": 400, "time": "2026-05-01T12:00:30Z"}
    rewrite(service, before)  # an earlier refusal that names the same hash, and no line of the file
    assert service.intake.lines_after_a_stop() == 1
    late = service.lines()[-1]
    assert late == {**whole, "n": late["n"], "reason": "line-after-a-stop"}
    assert service.intake.lines_after_a_stop() == 0 and len(service.lines()) == 2


def test_a_file_whose_line_was_rotated_away_gets_no_second_one(service):
    ask(service)
    (whole,) = service.lines()
    other = {**whole, "sha256": "0" * 64}
    late = {**other, "n": 899, "time": "2026-05-01T09:00:00Z", "reason": "line-after-a-stop"}
    rewrite(service, late, {**other, "n": 900, "time": "2026-05-01T12:01:30Z"})
    assert service.intake.lines_after_a_stop() == 0


@pytest.mark.parametrize("oldest", [1, 900], ids=["never rotated", "rotated"])
def test_an_owed_line_still_comes_when_newer_lines_are_there(service, oldest):
    ask(service)
    (whole,) = service.lines()
    other = {**whole, "sha256": "0" * 64}
    newer = {**other, "n": oldest + 1, "time": "2026-05-01T18:00:00Z"}
    older = {**other, "n": oldest, "time": "2026-05-01T11:00:00Z"}
    rewrite(service, *([{**newer, "n": 1}] if oldest == 1 else [older, newer]))
    assert service.intake.lines_after_a_stop() == 1
    assert service.lines()[-1]["sha256"] == whole["sha256"]
    assert service.intake.lines_after_a_stop() == 0


def test_an_origin_that_cannot_be_read_is_said_and_holds_nothing_up(service, caplog):
    shas = [ask(service, form(b"%d" % i))[1]["sha256"] for i in range(2)]
    rewrite(service)
    (service.incoming / shas[0] / "provenance.json").chmod(0o600)
    (service.incoming / shas[0] / "provenance.json").write_text("damaged")
    with caplog.at_level("ERROR"):
        assert service.intake.lines_after_a_stop() == 1
    assert service.lines()[0]["sha256"] == shas[1] and "cannot be read: 1" in caplog.text


@pytest.fixture
def life(make, cert, monkeypatch):
    """The command `serve` itself, from its start to its stop, beside the files of ``make``."""
    s, stops = make(requests_per_hour=1), []
    s.first = s.port
    sock = socket.create_server((HERE, 0))
    s.port = sock.getsockname()[1]
    monkeypatch.setattr(ri, "inherited_socket", lambda: sock)
    ready = functools.partial(ri.Intake, mount=lambda _f: "", now=lambda: NOW)
    monkeypatch.setattr(ri, "Intake", ready)
    monkeypatch.setattr(ri.signal, "signal", lambda _n, stop: stops.append(stop))
    args = SimpleNamespace(
        config=s.tmp / "intake.json", senders=s.tmp / "senders.json",
        tls_cert=cert / "cert.pem", tls_key=cert / "key.pem",
    )  # fmt: skip
    running = threading.Thread(target=ri.serve, args=(args,), daemon=True)

    def stop():
        while stops:
            stops.pop()()
        running.join(10)
        sock.close()

    s.begin = lambda: running.start() or wait_for(lambda: stops)
    s.stop = stop
    yield s
    if running.is_alive():
        stop()


def test_a_start_clears_up_after_a_stop_and_looks_what_is_due(life):
    here, life.port = life.port, life.first
    sha = ask(life)[1]["sha256"]  # taken in the life before
    life.port = here
    rewrite(life)
    (life.incoming / (".partial-" + "0" * 32)).mkdir()
    life.begin()
    assert wait_for(lambda: len(life.lines()) == 2) and life.left() == [sha]
    assert [(x["kind"], x.get("reason")) for x in life.lines()] == [
        ("request", "line-after-a-stop"), ("retention", None),
    ]  # fmt: skip


def test_a_start_that_cannot_write_an_owed_line_still_answers(life, monkeypatch, caplog):
    here, life.port = life.port, life.first
    sha = ask(life)[1]["sha256"]  # taken in the life before
    life.port = here
    rewrite(life)
    write, full = ri.Index.append, [True]

    def append(index, row):
        if full:
            raise OSError(errno.ENOSPC, "full")
        write(index, row)

    monkeypatch.setattr(ri.Index, "append", append)
    with caplog.at_level("ERROR"):
        life.begin()
        status, answer = ask(life, form(b"another harmless text"))
    assert (status, answer["error"]) == (500, "no-index-line") and life.left() == [sha]
    assert "still without its index line: OSError" in caplog.text
    full.clear()  # the index works again, another request has its line, and then comes the next start
    assert ask(life)[0] == 429 and wait_for(
        lambda: [x.get("status") for x in life.lines()] == [429]
    )
    life.stop()
    assert life.intake.lines_after_a_stop() == 1
    assert (life.lines()[-1]["sha256"], life.lines()[-1]["reason"]) == (sha, "line-after-a-stop")


@pytest.mark.parametrize("by", ["the minute's end", "the stop"])
def test_what_is_held_is_told_without_another_request(life, monkeypatch, by):
    monkeypatch.setattr(ri, "MINUTE_S", 0.6 if by == "the minute's end" else 600)
    life.begin()
    for _ in range(4):
        ask(life, value="z" * 43)
    if by == "the stop":
        life.stop()
    told = lambda: sum(x.get("repeats", 0) for x in life.lines())  # noqa: E731
    assert wait_for(lambda: told() == 4)


def test_without_the_samples_own_disk_nothing_is_taken(make):
    s = make(mount=ri.mount_problem)  # a test's folder is no noexec disk
    assert ri.mount_problem(str(s.incoming))
    status, answer = ask(s)
    assert (status, answer["error"]) == (503, "no-sample-disk") and s.left() == []


@pytest.mark.parametrize(
    ("flags", "device", "says"),
    [(os.ST_NOEXEC, 2, ""), (0, 2, "not mounted noexec"), (os.ST_NOEXEC, 1, "system disk")],
)
def test_the_disk_must_be_its_own_and_noexec(monkeypatch, flags, device, says):
    fake = SimpleNamespace(
        ST_NOEXEC=os.ST_NOEXEC,
        statvfs=lambda _p: SimpleNamespace(f_flag=flags),
        stat=lambda p: SimpleNamespace(st_dev=1 if p == "/" else device),
    )
    monkeypatch.setattr(ri, "os", fake)
    got = ri.mount_problem("/srv/samples")
    assert says in got and bool(got) == bool(says)


# -- the index --------------------------------------------------------------------------------------


def test_the_index_goes_on_after_a_rotation_a_restart_and_half_a_line(tmp_path, capfdbinary):
    path = tmp_path / "requests.jsonl"
    index = ri.Index(str(path), limit=100)
    for _ in range(5):
        index.append({"kind": "request"})
    assert path.with_suffix(".jsonl.1").exists()
    with path.open("ab") as f:
        f.write(b'{"v": 1, "n": 6, "ki')  # the power went
    again = ri.Index(str(path), limit=10_000)
    again.append({"kind": "request"})
    last = path.read_text().splitlines()
    assert json.loads(last[-1])["n"] == 6 and last[-2].endswith('"ki')
    assert ri.main(["print-index", "--index", str(path)]) == 0
    out = capfdbinary.readouterr().out
    assert out == path.with_suffix(".jsonl.1").read_bytes() + path.read_bytes()


def test_a_line_that_does_not_fit_is_taken_back(tmp_path, monkeypatch):
    index = ri.Index(str(tmp_path / "requests.jsonl"))
    index.append({"kind": "request"})
    before = index.path.read_bytes()

    def full(_fd):
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr(ri.os, "fsync", full)
    with pytest.raises(OSError):
        index.append({"kind": "request"})
    assert index.path.read_bytes() == before and index.n == 1


# -- retention ---------------------------------------------------------------------------------------


def three_old_files(s):
    shas = [ask(s, form(bytes([65 + i]) * 10))[1]["sha256"] for i in range(3)]
    (s.incoming / shas[1] / "KEEP").touch()
    (s.incoming / shas[2] / "provenance.json").chmod(0o600)
    (s.incoming / shas[2] / "provenance.json").write_text("damaged")
    s.at = NOW + timedelta(days=60)
    return shas


def test_the_retention_reports_and_deletes_nothing_unless_told(make):
    s = make(retention_days=59)
    shas = three_old_files(s)
    row = s.intake.sweep()
    assert (row["due"], row["kept"], row["unreadable"], row["deleted"]) == (1, 1, 1, 0)
    assert s.left() == sorted(shas) and s.lines()[-1]["kind"] == "retention"


def test_switched_on_it_deletes_what_is_due_and_keeps_the_rest(make):
    s = make(retention_days=59, retention_delete=True)
    shas = three_old_files(s)
    assert s.intake.sweep()["deleted"] == 1 and s.left() == sorted(shas[1:])


def test_a_clock_years_ahead_deletes_nothing(make):
    s = make(retention_days=59, retention_delete=True)
    shas = three_old_files(s)
    s.at = datetime(2040, 1, 1, tzinfo=UTC)
    row = s.intake.sweep()
    assert (row["due"], row["deleted"]) == (1, 0) and s.left() == sorted(shas)


def test_a_missing_disk_is_not_nothing_due(make):
    s = make(mount=lambda _f: "gone")
    with pytest.raises(OSError):
        s.intake.sweep()
    assert s.lines() == []


# -- health and the settings ------------------------------------------------------------------------


def test_health_is_for_this_machine_alone_and_unknown_is_not_well(service):
    status, doc = ask(service, method="GET", path="/healthz", body=b"")
    assert status == 503 and doc["retention"] is None  # nobody has looked yet
    service.intake.sweep()
    status, doc = ask(service, method="GET", path="/healthz", body=b"")
    assert (status, doc["status"], doc["problems"]) == (200, "ok", [])
    assert doc["keys_end"] == {"bench": "2026-07-01T00:00:00Z", "desk": "2026-07-01T00:00:00Z"}
    lines = len(service.lines())
    assert ask(service, method="GET", path="/healthz", body=b"", source=ELSEWHERE)[0] == 404
    assert len(service.lines()) == lines + 1  # a stranger's look has a line, our own has none
    service.at = datetime(2027, 1, 1, tzinfo=UTC)
    status, doc = ask(service, method="GET", path="/healthz", body=b"")
    assert status == 503 and "no key of desk is valid now" in doc["problems"]


@pytest.mark.parametrize(
    "senders",
    [
        [],
        [{**SENDERS[0], "extra": 1}],
        [{**SENDERS[0], "sha256": KEY_A}],
        [{**SENDERS[0], "address": "somewhere"}],
        [{**SENDERS[0], "valid_until": "2026-07-01T00:00:00"}],
        [{**SENDERS[0], "valid_until": "2026-03-01T00:00:00Z"}],
        [SENDERS[0], {**SENDERS[1], "sha256": SENDERS[0]["sha256"]}],
    ],
)
def test_unusable_senders_are_refused_without_quoting_them(tmp_path, senders, caplog):
    p = tmp_path / "senders.json"
    p.write_text(json.dumps(senders))
    assert ri.main(["check", "--senders", str(p)]) == 2
    assert KEY_A not in caplog.text
    p.write_text(json.dumps(SENDERS))
    assert ri.main(["check", "--senders", str(p)]) == 0


LAUNCH = """
import os, socket, sys
s = socket.create_server(("localhost", 0))
print(s.getsockname()[1], flush=True)
os.dup2(s.fileno(), 3)
os.set_inheritable(3, True)
os.environ.update(LISTEN_FDS="1", LISTEN_PID=str(os.getpid()))
os.execv(sys.executable, [sys.executable, "-I", *sys.argv[1:]])
"""


def test_the_command_serves_the_socket_it_is_handed_and_opens_none(make, cert):
    s = make()
    args = [str(SCRIPT), "serve", "--config", str(s.tmp / "intake.json"),
            "--senders", str(s.tmp / "senders.json"),
            "--tls-cert", str(cert / "cert.pem"), "--tls-key", str(cert / "key.pem")]  # fmt: skip
    alone = subprocess.run(
        [sys.executable, *args], capture_output=True, text=True, timeout=30, check=False
    )
    assert alone.returncode == 2 and "start the socket unit" in alone.stderr
    p = subprocess.Popen(
        [sys.executable, "-c", LAUNCH, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )  # fmt: skip
    try:
        s.port = int(p.stdout.readline())
        status, answer = ask(s, value="z" * 43)
        assert (status, answer["error"]) == (401, "unknown-key")
    finally:
        p.terminate()
        err = p.communicate(timeout=20)[1]
    assert p.returncode == 0 and "listening on" in err and "z" * 43 not in err
