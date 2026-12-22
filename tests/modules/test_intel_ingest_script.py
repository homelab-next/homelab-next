# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the intel-ingest script (modules/intel-ingest/roles/intel_ingest/files).

Ported from the old lab's job's own tests (the walk's state machine is unchanged), plus the module's
TLS rules: a pin per host or a CA file, never unverified.

The tests put a fake MISP (FakeMisp) behind `http_json` and inject a fake Cortex (FakeCortex) via the
`cortex_ingest_fn` / `save_state_fn` seams on walk_type, so
there is no network, no filesystem, and the real STATE_FILE path is never
touched. The point of these tests is the state machine: watermark advancement,
in_progress checkpointing, resume-from-saved-page, and that Cortex sees the
right (type, value) pairs.
"""

from __future__ import annotations

import importlib.util
import pathlib
import socket
import ssl
import subprocess
import sys
import threading

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "intel_ingest"
SCRIPT = (
    ROOT / "modules" / "intel-ingest" / "roles" / "intel_ingest" / "files" / "hnx_intel_ingest.py"
)
SPEC = importlib.util.spec_from_file_location("hnx_intel_ingest", SCRIPT)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Fakes.
# ---------------------------------------------------------------------------
class FakeMisp:
    """The platform behind ``http_json``, so the real ``fetch_page`` builds the request and reads
    the reply.  It answers as the platform's attribute search does: ordered by ``order`` alone
    (ascending id without it; ``sort`` and ``direction`` mean nothing)."""

    def __init__(self, monkeypatch, per_type: dict[str, list[tuple[int, str]]]):
        self.per_type = per_type
        self.calls: list[tuple[str, int]] = []  # pages
        self.probes: list[tuple[str, int]] = []  # one-row requests
        self.ignore_order = None  # or "asc" / "desc": what it answers whatever is asked
        self.hidden: set[int] = set()  # ids the one-row request shows and the pages do not
        monkeypatch.setattr(mod, "http_json", self.http_json)

    def http_json(self, url, headers, body):
        misp_type, limit, page = body["type"], body["limit"], body["page"]
        (self.probes if limit == 1 else self.calls).append((misp_type, page))
        order = self.ignore_order or body.get("order", "").rpartition(" ")[2]
        rows = sorted(self.per_type.get(misp_type, []), reverse=order == "desc")
        if limit != 1:
            rows = [r for r in rows if r[0] not in self.hidden]
        rows = rows[(page - 1) * limit : page * limit]
        return {"response": {"Attribute": [{"id": str(i), "value": v} for i, v in rows]}}

    def add(self, misp_type: str, *ids: int) -> None:
        self.per_type.setdefault(misp_type, []).extend((i, f"d{i}.example.com") for i in ids)

    def delete(self, misp_type: str, *ids: int) -> None:
        self.per_type[misp_type] = [r for r in self.per_type[misp_type] if r[0] not in ids]


class FakeCortex:
    """Records every Storm query that would have been sent; no SSL, no handshake."""

    def __init__(self):
        self.queries: list[str] = []
        self.fail_next = 0

    def ingest(self, cortex_url, user, password, query: str):
        if self.fail_next > 0:
            self.fail_next -= 1
            raise RuntimeError("simulated Cortex transient")
        self.queries.append(query)

    def all_values(self) -> list[str]:
        """Return every `[inet:... = "value" +#rep.misp]` value seen, in call order."""
        out = []
        for q in self.queries:
            for line in q.split("\n"):
                # [inet:fqdn="example.com" +#rep.misp]
                if '="' in line:
                    val = line.split('="', 1)[1].rsplit('"', 1)[0]
                    out.append(val)
        return out


def _in_memory_saver(dest: dict) -> callable:
    def _save(state: dict) -> None:
        dest.clear()
        dest.update({k: dict(v) if isinstance(v, dict) else v for k, v in state.items()})

    return _save


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------
def test_cold_walk_ingests_all_and_advances_watermark(monkeypatch):
    monkeypatch.setattr(mod, "PAGE_SIZE", 5)
    monkeypatch.setattr(mod, "BATCH_SIZE", 3)
    FakeMisp(
        monkeypatch,
        {"domain": [(i, f"d{i}.example.com") for i in range(1, 13)]},  # 12 rows, pages of 5
    )
    cortex = FakeCortex()
    state = {}
    saved: dict = {}
    n, complete = mod.walk_type(
        "https://misp",
        "k",
        "domain",
        "https://cortex",
        "u",
        "p",
        state,
        cortex_ingest_fn=cortex.ingest,
        save_state_fn=_in_memory_saver(saved),
    )
    assert complete is True
    assert n == 12
    assert state["domain"]["watermark_id"] == 12
    assert state["domain"]["in_progress"] is None
    # Every (type, value) pair was sent to Cortex. We don't care about order here, just completeness.
    assert sorted(cortex.all_values()) == sorted(f"d{i}.example.com" for i in range(1, 13))


def test_warm_walk_fetches_only_one_page(monkeypatch):
    monkeypatch.setattr(mod, "PAGE_SIZE", 5)
    monkeypatch.setattr(mod, "BATCH_SIZE", 3)
    misp = FakeMisp(monkeypatch, {"domain": [(i, f"d{i}.example.com") for i in range(1, 13)]})
    cortex = FakeCortex()
    state = {"domain": {"watermark_id": 12, "in_progress": None}}
    saved: dict = {}
    n, complete = mod.walk_type(
        "https://misp",
        "k",
        "domain",
        "https://cortex",
        "u",
        "p",
        state,
        cortex_ingest_fn=cortex.ingest,
        save_state_fn=_in_memory_saver(saved),
    )
    assert complete is True
    assert n == 0
    assert cortex.queries == []
    # One page fetched, immediately hit_known_territory on id=12.
    assert misp.calls == [("domain", 1)]
    assert state["domain"]["watermark_id"] == 12


def test_resume_from_saved_page(monkeypatch):
    monkeypatch.setattr(mod, "PAGE_SIZE", 5)
    monkeypatch.setattr(mod, "BATCH_SIZE", 3)
    misp = FakeMisp(monkeypatch, {"domain": [(i, f"d{i}.example.com") for i in range(1, 13)]})
    cortex = FakeCortex()
    # Pretend pages 1 (ids 1..5) and 2 (ids 6..10) were already done last run.
    state = {"domain": {"watermark_id": 0, "in_progress": {"page": 3, "newest_id": 10}}}
    saved: dict = {}
    n, complete = mod.walk_type(
        "https://misp",
        "k",
        "domain",
        "https://cortex",
        "u",
        "p",
        state,
        cortex_ingest_fn=cortex.ingest,
        save_state_fn=_in_memory_saver(saved),
    )
    assert complete is True
    # Resumed at page 3, which has ids 11 and 12 (the last two). So n == 2, not 12.
    assert n == 2
    assert misp.calls == [("domain", 3)]
    assert state["domain"]["watermark_id"] == 12
    assert state["domain"]["in_progress"] is None


def test_deadline_pauses_walk_and_saves_state(monkeypatch):
    """A deadline that fires mid-walk pauses cleanly and saves in_progress."""
    monkeypatch.setattr(mod, "PAGE_SIZE", 5)
    monkeypatch.setattr(mod, "BATCH_SIZE", 3)
    FakeMisp(monkeypatch, {"domain": [(i, f"d{i}.example.com") for i in range(1, 13)]})
    cortex = FakeCortex()
    state = {}
    saved: dict = {}

    # Fire the "shutdown requested" flag after one page's ingest completes.
    original_ingest = cortex.ingest
    call_count = {"n": 0}

    def ingest_then_signal(*a, **k):
        original_ingest(*a, **k)
        call_count["n"] += 1
        if call_count["n"] >= 2:  # after 2 batches (page 1 ingested)
            mod._exit_requested = True

    try:
        mod._exit_requested = False
        n, complete = mod.walk_type(
            "https://misp",
            "k",
            "domain",
            "https://cortex",
            "u",
            "p",
            state,
            cortex_ingest_fn=ingest_then_signal,
            save_state_fn=_in_memory_saver(saved),
        )
    finally:
        mod._exit_requested = False

    assert complete is False
    # Page 1 was ingested (5 pairs), then paused BEFORE page 2's fetch.
    assert n == 5
    # State recorded in_progress so next run resumes at page 2.
    assert state["domain"]["watermark_id"] == 0
    assert state["domain"]["in_progress"] is not None
    assert state["domain"]["in_progress"]["page"] == 2


def test_normalise_state_migrates_legacy_flat_schema():
    legacy = {"ip-src": 6051196, "domain": 999, "url": {"watermark_id": 42, "in_progress": None}}
    out = mod._normalise_state(legacy)
    assert out["ip-src"] == {"watermark_id": 6051196, "in_progress": None}
    assert out["domain"] == {"watermark_id": 999, "in_progress": None}
    assert out["url"] == {"watermark_id": 42, "in_progress": None}


def test_normalise_state_preserves_in_progress():
    nested = {"domain": {"watermark_id": 5, "in_progress": {"page": 7, "newest_id": 99}}}
    out = mod._normalise_state(nested)
    assert out["domain"]["in_progress"] == {"page": 7, "newest_id": 99}


def test_lean_params_present_in_fetch_page_body(monkeypatch):
    """Guard against a future refactor dropping the lean MISP params -- without them
    the DB-side cost of each page regresses. We verify by inspecting the body http_json
    would be given."""
    captured_body = {}

    def _fake_http_json(url, headers, body):
        captured_body.update(body)
        return {"response": {"Attribute": []}}

    monkeypatch.setattr(mod, "http_json", _fake_http_json)
    mod.fetch_page("https://misp", "k", "domain", 1, descending=True)
    for key in mod.MISP_LEAN_PARAMS:
        assert key in captured_body, f"lean param {key!r} missing from restSearch body"
        assert captured_body[key] == 0, (
            f"lean param {key!r} should be 0, got {captured_body[key]!r}"
        )


def test_storm_quote_escapes_double_quotes_and_backslashes():
    assert mod.storm_quote(r'a\b"c') == r'"a\\b\"c"'


@pytest.mark.static
def test_attribute_to_storm_line_v4_vs_v6_vs_cidr():
    """ip-src and ip-dst values from the platform's feeds are a mixed bag: bare v4, bare v6 and CIDR
    ranges all show up. The v4 form rejects anything non-dotted-quad, and a reject inside a chained
    batch poisons the whole batch (LL-504), so attribute_to_storm_line routes each shape to its form."""
    cases = yaml.safe_load((FIXTURES / "ip_forms.yml").read_text())["cases"]
    for c in cases:
        assert mod.attribute_to_storm_line(c["type"], c["value"]).startswith(f"[{c['form']}="), c
    # Non-ip types untouched -- domain stays inet:fqdn even with weird input, hash stays hash:md5
    assert mod.attribute_to_storm_line("domain", "example.com").startswith("[inet:fqdn=")
    assert mod.attribute_to_storm_line("md5", "d41d8cd98f00b204e9800998ecf8427e").startswith(
        "[hash:md5="
    )


def test_storm_quote_escapes_newlines_too():
    """A raw \\n in a value would split a chained [stmt1][stmt2] batch across lines
    and corrupt it; collapse CR/LF to a space so the batch stays one Storm pipeline."""
    assert "\n" not in mod.storm_quote("a\nb")
    assert "\r" not in mod.storm_quote("a\rb")


def test_full_resync_flag_deletes_state_before_run(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "STATE_FILE", tmp_path / "state.json")
    mod.STATE_FILE.write_text('{"domain": 999}')
    assert mod.STATE_FILE.exists()
    # Bypass env-var and the actual MISP/Cortex calls: patch main to short-circuit
    # once state is cleared.
    monkeypatch.setenv("INGEST_SOURCE_URL", "https://misp")
    monkeypatch.setenv("INGEST_SOURCE_KEY", "k")
    monkeypatch.setenv("INGEST_GRAPH_URL", "https://cortex")
    monkeypatch.setenv("INGEST_GRAPH_USER", "u")
    monkeypatch.setenv("INGEST_GRAPH_PASSWORD", "p")
    monkeypatch.setattr(mod, "TYPE_MAP", {})  # no types -> main exits cleanly
    rc = mod.main(["--full-resync"])
    assert rc == 0
    assert not mod.STATE_FILE.exists()


# ---------------------------------------------------------------------------
# TLS: ordinary verification against a CA file, hostname checking on, never unverified.
# ---------------------------------------------------------------------------
sys.path.insert(0, str(ROOT / "tests" / "roles"))
from forge_front import LOOPBACK, make_pki


def _selfsigned(directory, name):
    """A self-signed certificate (no CA flag) for ``name`` and its key: what a service that makes its own has."""
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={name}",
         "-addext", f"subjectAltName=DNS:{name}", "-keyout", "ss.key", "-out", "ss.pem"],
        check=True, capture_output=True, cwd=directory,
    )  # fmt: skip
    return (directory / "ss.pem").read_text(), (directory / "ss.key").read_text()


def _serve(tmp_path, chain, key):
    (tmp_path / "chain.pem").write_text(chain)
    (tmp_path / "key.pem").write_text(key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tmp_path / "chain.pem"), str(tmp_path / "key.pem"))
    srv = socket.socket()
    srv.bind((LOOPBACK, 0))
    srv.listen(5)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    return srv, stop


def _handshake(ctx, port, name):
    with (
        socket.create_connection((LOOPBACK, port), timeout=5) as sock,
        ctx.wrap_socket(sock, server_hostname=name),
    ):
        return True


@pytest.fixture(autouse=True)
def _fresh_tls_cache(monkeypatch):
    monkeypatch.setattr(mod, "_PINNED_CTX_CACHE", {})
    monkeypatch.delenv("INGEST_CA_FILE", raising=False)


def test_a_host_with_no_ca_file_is_refused():
    with pytest.raises(RuntimeError, match="without verifying"):
        mod._pinned_ctx_for("https://graph.example.internal")


def test_the_context_verifies_the_certificate_and_the_host_name(monkeypatch, tmp_path):
    chain, key, ca = make_pki(tmp_path, "svc.example.internal")
    (tmp_path / "ca.pem").write_text(ca)
    monkeypatch.setenv("INGEST_CA_FILE", str(tmp_path / "ca.pem"))
    ctx = mod._pinned_ctx_for("https://svc.example.internal")
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    srv, stop = _serve(tmp_path, chain, key)
    try:
        port = srv.getsockname()[1]
        assert _handshake(ctx, port, "svc.example.internal")
        with pytest.raises(ssl.SSLCertVerificationError):  # right certificate, wrong name
            _handshake(ctx, port, "other.example.internal")
    finally:
        stop.set()
        srv.close()


def test_a_certificate_from_another_ca_is_rejected(monkeypatch, tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    chain, key, _ca = make_pki(tmp_path / "a", "svc.example.internal")
    _c, _k, other_ca = make_pki(tmp_path / "b", "svc.example.internal")
    (tmp_path / "other-ca.pem").write_text(other_ca)
    monkeypatch.setenv("INGEST_CA_FILE", str(tmp_path / "other-ca.pem"))
    ctx = mod._pinned_ctx_for("https://svc.example.internal")
    srv, stop = _serve(tmp_path, chain, key)
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            _handshake(ctx, srv.getsockname()[1], "svc.example.internal")
    finally:
        stop.set()
        srv.close()


def test_a_self_signed_certificate_is_trusted_only_as_that_exact_certificate(monkeypatch, tmp_path):
    (tmp_path / "x").mkdir()
    (tmp_path / "y").mkdir()
    cert, key = _selfsigned(tmp_path / "x", "graph")
    other_cert, _ = _selfsigned(tmp_path / "y", "graph")  # same name, a different certificate
    (tmp_path / "trust.pem").write_text(cert)
    monkeypatch.setenv("INGEST_CA_FILE", str(tmp_path / "trust.pem"))
    ctx = mod._pinned_ctx_for("https://graph")
    srv, stop = _serve(tmp_path, cert, key)
    try:
        assert _handshake(ctx, srv.getsockname()[1], "graph")
    finally:
        stop.set()
        srv.close()
    # the service now presents another certificate with the same name: rejected
    other_key = (tmp_path / "y" / "ss.key").read_text()
    srv, stop = _serve(tmp_path, other_cert, other_key)
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            _handshake(ctx, srv.getsockname()[1], "graph")
    finally:
        stop.set()
        srv.close()


def test_a_value_that_cannot_be_a_node_is_skipped_not_batched():
    """F50: a NUL byte, an inet:url with no scheme or an inet:email with no @ made the whole chained
    batch fail, and the walk never reached its checkpoint again."""
    assert mod.attribute_to_storm_line("domain", "a\x00b.example") is None
    assert mod.attribute_to_storm_line("url", "not a url") is None
    assert mod.attribute_to_storm_line("email-src", "nobody") is None
    assert mod.attribute_to_storm_line("url", "https://x.example/p").startswith("[inet:url=")
    assert mod.attribute_to_storm_line("email-src", "a@x.example").startswith("[inet:email=")


def test_a_value_the_store_refuses_fails_only_itself_and_the_page_still_checkpoints(monkeypatch):
    monkeypatch.setattr(mod, "PAGE_SIZE", 5)
    monkeypatch.setattr(mod, "BATCH_SIZE", 10)
    FakeMisp(monkeypatch, {"domain": [(i, f"d{i}.example.com") for i in range(1, 6)]})

    class Picky(FakeCortex):
        def ingest(self, cortex_url, user, password, query):
            if "d3.example.com" in query:
                raise RuntimeError("Cortex storm ingest failed: BadTypeValu")
            super().ingest(cortex_url, user, password, query)

    cortex, saved = Picky(), {}
    _n, complete = mod.walk_type(
        "https://misp", "k", "domain", "https://cortex", "u", "p", {},
        cortex_ingest_fn=cortex.ingest,
        save_state_fn=_in_memory_saver(saved),
    )  # fmt: skip
    assert complete is True and saved["domain"]["watermark_id"] == 5
    assert sorted(cortex.all_values()) == sorted(f"d{i}.example.com" for i in (1, 2, 4, 5))


# ---------------------------------------------------------------------------
# Order, deletions and arrivals under the walk, and the backlog gauges.
# ---------------------------------------------------------------------------
def _walk(state, cortex, ingest=None, misp_type="domain"):
    return mod.walk_type(
        "https://misp", "k", misp_type, "https://cortex", "u", "p", state,
        cortex_ingest_fn=ingest or cortex.ingest, save_state_fn=_in_memory_saver({}),
    )  # fmt: skip


def _pause_after(monkeypatch, state, cortex, batches=1):
    """Walk until ``batches`` batches are written, then stop as on a signal."""
    seen = []

    def ingest(*a):
        cortex.ingest(*a)
        seen.append(1)
        if len(seen) >= batches:
            monkeypatch.setattr(mod, "_exit_requested", True)

    monkeypatch.setattr(mod, "_exit_requested", False)
    _n, complete = _walk(state, cortex, ingest)
    monkeypatch.setattr(mod, "_exit_requested", False)
    assert complete is False


def _ids(cortex):
    return {int(v.split(".")[0][1:]) for v in cortex.all_values()}


@pytest.fixture
def small(monkeypatch):
    monkeypatch.setattr(mod, "PAGE_SIZE", 5)
    monkeypatch.setattr(mod, "BATCH_SIZE", 10)
    return monkeypatch


def test_a_later_run_takes_only_the_new_rows(small):
    misp, cortex, state = FakeMisp(small, {}), FakeCortex(), {}
    misp.add("domain", *range(1, 13))
    _walk(state, cortex)
    misp.add("domain", *range(13, 20))
    cortex.queries.clear()
    assert _walk(state, cortex) == (7, True)
    assert _ids(cortex) == set(range(13, 20))
    assert state["domain"] == {"watermark_id": 19, "in_progress": None}


def test_the_first_walk_resumes_at_its_saved_page_in_ascending_order(small):
    misp, cortex = FakeMisp(small, {}), FakeCortex()
    misp.add("sha256", *range(1, 18))
    state = {"sha256": {"watermark_id": 0, "in_progress": {"page": 3, "newest_id": 10}}}
    assert _walk(state, cortex, misp_type="sha256") == (7, True)
    assert _ids(cortex) == set(range(11, 18))
    assert misp.calls == [("sha256", 3), ("sha256", 4)]
    assert state["sha256"]["watermark_id"] == 17


def test_rows_that_arrive_during_a_later_walk_are_taken_by_the_next_one(small):
    misp, cortex, state = FakeMisp(small, {}), FakeCortex(), {"domain": {"watermark_id": 2}}
    misp.add("domain", *range(1, 21))
    _pause_after(small, state, cortex)
    assert state["domain"]["in_progress"] == {"page": 2, "newest_id": 20, "low_id": 16}
    misp.add("domain", *range(21, 33))  # more than two pages of them
    _walk(state, cortex)
    assert set(range(3, 21)) <= _ids(cortex)
    assert state["domain"] == {"watermark_id": 20, "in_progress": None}
    _walk(state, cortex)
    assert set(range(3, 33)) == _ids(cortex)
    assert state["domain"]["watermark_id"] == 32


@pytest.mark.parametrize("gone", [(20,), (20, 19, 18), tuple(range(9, 21))])
def test_no_row_is_skipped_when_read_rows_are_deleted_under_a_later_walk(small, gone):
    misp, cortex, state = FakeMisp(small, {}), FakeCortex(), {"domain": {"watermark_id": 2}}
    misp.add("domain", *range(1, 21))
    _pause_after(small, state, cortex, batches=2)  # ids 20..11 read
    misp.delete("domain", *gone)
    assert _walk(state, cortex)[1] is True
    assert set(range(3, 21)) - set(gone) <= _ids(cortex)
    assert state["domain"] == {"watermark_id": 20, "in_progress": None}


@pytest.mark.parametrize("gone", [(1,), (1, 2, 3), tuple(range(1, 10))])
def test_no_row_is_skipped_when_read_rows_are_deleted_under_the_first_walk(small, gone):
    misp, cortex, state = FakeMisp(small, {}), FakeCortex(), {}
    misp.add("domain", *range(1, 13))
    _pause_after(small, state, cortex, batches=2)  # ids 1..10 read
    misp.delete("domain", *gone)  # the last case leaves the saved page empty
    assert _walk(state, cortex)[1] is True
    assert set(range(1, 13)) - set(gone) <= _ids(cortex)
    assert state["domain"] == {"watermark_id": 12, "in_progress": None}


def test_a_saved_later_walk_with_nothing_to_check_it_against_starts_over(small):
    misp, cortex = FakeMisp(small, {}), FakeCortex()
    misp.add("domain", *range(1, 13))
    state = {"domain": {"watermark_id": 2, "in_progress": {"page": 2, "newest_id": 2}}}
    _walk(state, cortex)
    assert _ids(cortex) == set(range(3, 13)) and state["domain"]["watermark_id"] == 12


@pytest.mark.parametrize(
    ("watermark", "answers"), [(2, "asc"), (0, "desc")], ids=["later walk", "first walk"]
)
def test_a_platform_that_ignores_the_order_is_refused_and_the_state_stays(
    small, watermark, answers
):
    misp, cortex = FakeMisp(small, {}), FakeCortex()
    misp.add("domain", *range(1, 13))
    misp.ignore_order = answers
    state = {"domain": {"watermark_id": watermark, "in_progress": None}}
    with pytest.raises(
        RuntimeError, match=r"domain: asked for Attribute.id (asc|desc), but page 1 has id"
    ):
        _walk(state, cortex)
    assert state == {"domain": {"watermark_id": watermark, "in_progress": None}}
    assert cortex.queries == []


def test_an_id_twice_in_a_page_is_refused(small):
    misp = FakeMisp(small, {"domain": [(4, "a.example.com"), (4, "b.example.com")]})
    with pytest.raises(RuntimeError, match="id 4 followed by id 4"):
        mod.fetch_page("https://misp", "k", "domain", 1, descending=True)
    assert misp.calls


@pytest.mark.parametrize("watermark", [0, 5])
@pytest.mark.parametrize("rows", [[], [7]])
def test_a_type_with_zero_or_one_row(small, watermark, rows):
    misp, cortex = FakeMisp(small, {}), FakeCortex()
    misp.add("domain", *rows)
    state = {"domain": {"watermark_id": watermark, "in_progress": None}}
    assert _walk(state, cortex) == (len(rows), True)
    assert state["domain"] == {"watermark_id": max([watermark, *rows]), "in_progress": None}


def test_the_small_types_are_walked_before_the_big_hash_types():
    assert list(mod.TYPE_MAP) == [
        "ip-src", "ip-dst", "domain", "hostname", "url", "email-src", "email-dst",
        "md5", "sha1", "sha256",
    ]  # fmt: skip


def _job(tmp_path, monkeypatch):
    """The whole job over the fake platform, with its state under ``tmp_path``."""
    monkeypatch.setattr(mod, "STATE_FILE", tmp_path / "state.json")
    monkeypatch.setattr(mod, "PAGE_SIZE", 5)
    monkeypatch.setattr(mod, "_exit_requested", False)
    monkeypatch.setattr(mod.signal, "signal", lambda *a: None)
    cortex = FakeCortex()
    monkeypatch.setitem(mod.walk_type.__kwdefaults__, "cortex_ingest_fn", cortex.ingest)
    for name in ("SOURCE_URL", "SOURCE_KEY", "GRAPH_URL", "GRAPH_USER", "GRAPH_PASSWORD"):
        monkeypatch.setenv(f"INGEST_{name}", "https://x.example")
    return FakeMisp(monkeypatch, {}), cortex


def _gauges(tmp_path, misp_type="domain"):
    out = {}
    for line in (tmp_path / "metrics.prom").read_text().splitlines():
        if f'{{type="{misp_type}"}}' in line and not line.startswith("#"):
            name, value = line.split(" ")
            out[name.split("{")[0].removeprefix("hnx_intel_ingest_")] = int(value)
    return out


def test_a_run_publishes_what_it_knows_per_type(tmp_path, monkeypatch):
    misp, _cortex = _job(tmp_path, monkeypatch)
    misp.add("domain", *range(1, 8))
    assert mod.main([]) == 0
    assert _gauges(tmp_path) == {
        "rows_last_run": 7, "watermark_id": 7, "newest_id": 7,
        "walk_unfinished": 0, "behind_runs": 0,
    }  # fmt: skip
    assert _gauges(tmp_path, "sha256")["newest_id"] == 0


def test_runs_that_end_with_newer_rows_left_behind_are_counted(tmp_path, monkeypatch):
    misp, _cortex = _job(tmp_path, monkeypatch)
    misp.add("domain", *range(1, 8))
    mod.main([])
    misp.add("domain", 8, 9)
    misp.hidden = {8, 9}  # the walk ends green and never sees them
    mod.main([])
    assert _gauges(tmp_path)["behind_runs"] == 1
    mod.main([])
    assert _gauges(tmp_path)["behind_runs"] == 2
    misp.hidden = set()
    mod.main([])
    assert _gauges(tmp_path)["behind_runs"] == 0


def test_an_unfinished_walk_keeps_the_time_it_was_first_left(tmp_path, monkeypatch):
    misp, cortex = _job(tmp_path, monkeypatch)
    misp.add("ip-src", *range(1, 13))
    monkeypatch.setitem(
        mod.walk_type.__kwdefaults__,
        "cortex_ingest_fn",
        lambda *a: monkeypatch.setattr(mod, "_exit_requested", True),
    )
    since = []
    for now in (1000, 2000):
        monkeypatch.setattr(mod, "_exit_requested", False)
        monkeypatch.setattr(mod.time, "time", lambda now=now: now)
        assert mod.main([]) == 2
        since.append(_gauges(tmp_path, "ip-src")["walk_unfinished_since_timestamp_seconds"])
        assert _gauges(tmp_path, "ip-src")["walk_unfinished"] == 1
    assert since == [1000, 1000]
    monkeypatch.setitem(mod.walk_type.__kwdefaults__, "cortex_ingest_fn", cortex.ingest)
    monkeypatch.setattr(mod, "_exit_requested", False)
    assert mod.main([]) == 0
    assert "walk_unfinished_since_timestamp_seconds" not in _gauges(tmp_path, "ip-src")


def test_a_refused_type_fails_the_run_and_the_other_types_still_run(tmp_path, monkeypatch):
    misp, cortex = _job(tmp_path, monkeypatch)
    misp.add("ip-src", 1, 2)
    misp.add("domain", 3)
    real = misp.http_json

    def ignores_order_for_ip_src(url, headers, body):
        misp.ignore_order = "desc" if body["type"] == "ip-src" else None
        return real(url, headers, body)

    monkeypatch.setattr(mod, "http_json", ignores_order_for_ip_src)
    with pytest.raises(RuntimeError, match="first: ip-src"):
        mod.main([])
    assert _ids(cortex) == {3}
    assert "ip-src" not in mod.load_state()
    assert "rows_last_run" not in _gauges(tmp_path, "ip-src")


def test_publishing_copies_the_metrics_and_refuses_a_link(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "STATE_FILE", tmp_path / "state.json")
    out = tmp_path / "textfile" / "hnx_intel_ingest.prom"
    out.parent.mkdir()
    assert mod.main(["--publish-metrics", str(out)]) == 0 and not out.exists()  # no run yet
    (tmp_path / "metrics.prom").write_text("a 1\n")
    assert mod.main(["--publish-metrics", str(out)]) == 0
    assert out.read_text() == "a 1\n" and out.stat().st_mode & 0o777 == 0o644
    (tmp_path / "secret").write_text("not for the exporter\n")
    (tmp_path / "metrics.prom").unlink()
    (tmp_path / "metrics.prom").symlink_to(tmp_path / "secret")
    with pytest.raises(OSError):
        mod.main(["--publish-metrics", str(out)])
    assert out.read_text() == "a 1\n"
