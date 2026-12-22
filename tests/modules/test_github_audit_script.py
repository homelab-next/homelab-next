# SPDX-License-Identifier: Apache-2.0
"""The GitHub audit log puller: the closed list of fields, the kept position (no event twice, none skipped), a
cut connection, a rate limit, a missing or refused token, and that the lake writer takes what it stages."""

from __future__ import annotations

import gzip
import importlib.util
import io
import json
import urllib.error
import urllib.parse
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ga = _load(
    "hnx_github_audit", ROOT / "modules/github-audit/roles/github_audit/files/hnx_github_audit.py"
)
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
T0 = int(datetime(2026, 12, 1, 11, 0, tzinfo=UTC).timestamp() * 1000)
TOKEN = "ghp_" + "x" * 36


def ev(n, ms=None, **more):
    return {
        "_document_id": f"doc-{n}",
        "@timestamp": T0 + n * 1000 if ms is None else ms,
        "action": "git.clone",
        **more,
    }


class Store:
    def __init__(self, down=False):
        self.objects, self.down = {}, down

    def put(self, bucket, key, body):
        if self.down:
            raise OSError("the store is away")
        self.objects[key] = body

    def rows(self):
        return [
            json.loads(line)
            for _, body in sorted(self.objects.items())
            for line in gzip.decompress(body).decode().splitlines()
        ]


class Pages:
    """A scripted API: each entry is a page's events, or an exception to raise for that request."""

    def __init__(self, *script, left=1000):
        self.script, self.urls, self.left = list(script), [], left

    def __call__(self, url):
        self.urls.append(url)
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item, (f"{ga.API}next/{len(self.urls)}" if self.script else None), self.left


def config(tmp_path, **env):
    creds = tmp_path / "creds"
    creds.mkdir(exist_ok=True)
    (creds / "github-token").write_text(TOKEN + "\n")
    (tmp_path / "state").mkdir(exist_ok=True)
    base = {
        "HNX_GHA_ORG": "example-org",
        "HNX_GHA_STATE_DIR": str(tmp_path / "state"),
        "HNX_GHA_STAGING_BUCKET": "soc-staging",
        "HNX_GHA_STAGING_PREFIX": "lake-writer/staging/",
        "HNX_GHA_TLP": "amber",
        "HNX_GHA_METRICS_FILE": str(tmp_path / "state" / "metrics.prom"),
        "CREDENTIALS_DIRECTORY": str(creds),
    }
    return ga.Config({**base, **env})


def run(cfg, store, fetch):
    return ga.run_once(cfg, store, fetch=fetch, clock=lambda: NOW)


def state(cfg):
    return json.loads((cfg.state_dir / "state.json").read_text())


def metrics(cfg):
    lines = Path(cfg.metrics_file).read_text().splitlines()
    return {line.split()[0]: float(line.split()[1]) for line in lines if not line.startswith("#")}


def test_a_first_run_reads_the_lookback_oldest_first_and_stages_every_page(tmp_path):
    cfg, store = config(tmp_path), Store()
    fetch = Pages([ev(1), ev(2)], [ev(3)])
    assert run(cfg, store, fetch) == 0
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(fetch.urls[0]).query)
    assert fetch.urls[0].startswith("https://api.github.com/orgs/example-org/audit-log?")
    assert query == {
        "include": ["all"], "order": ["asc"], "per_page": ["100"],
        "phrase": ["created:>=2026-11-24T12:00:00+00:00"],
    }  # fmt: skip
    assert [r["uid"] for r in store.rows()] == ["doc-1", "doc-2", "doc-3"]
    assert all(r["labels"] == {"hnx_tlp": "amber"} for r in store.rows())
    m = metrics(cfg)
    assert m["hnx_github_audit_last_run_ok"] == 1 and m["hnx_github_audit_lag_seconds"] == 0
    assert m["hnx_github_audit_last_success_timestamp_seconds"] == int(NOW.timestamp())
    assert m["hnx_github_audit_events_total"] == 3


def test_the_next_run_starts_at_the_overlap_and_writes_no_event_twice_but_takes_a_late_one(
    tmp_path,
):
    cfg, store = config(tmp_path, HNX_GHA_OVERLAP_S="600"), Store()
    assert run(cfg, store, Pages([ev(1), ev(2)])) == 0
    fetch = Pages([ev(1), ev(0), ev(2), ev(3)])  # ev(0) was listed late
    assert run(cfg, store, fetch) == 0
    assert "2026-12-01T10%3A50%3A02" in fetch.urls[0]  # 600 s before ev(2)
    assert sorted(r["uid"] for r in store.rows()) == ["doc-0", "doc-1", "doc-2", "doc-3"]


def test_a_cut_connection_keeps_what_was_read_and_the_next_run_completes_it_without_a_duplicate(
    tmp_path,
):
    cfg, store = config(tmp_path), Store()
    assert run(cfg, store, Pages([ev(1)], ga.Failed("GitHub unreachable"), [])) == 1
    assert [r["uid"] for r in store.rows()] == ["doc-1"] and state(cfg)["last_success"] is None
    assert metrics(cfg)["hnx_github_audit_last_run_ok"] == 0
    assert run(cfg, store, Pages([ev(1), ev(2)])) == 0
    assert [r["uid"] for r in store.rows()].count("doc-1") == 1 and len(store.rows()) == 2


@pytest.mark.parametrize("how", ["refusal", "reserve"])
def test_a_rate_limit_ends_the_run_cleanly_with_its_position_and_no_success(tmp_path, how):
    cfg, store = config(tmp_path), Store()
    if how == "refusal":
        fetch = Pages([ev(1)], ga.RateLimited("HTTP 429"), [ev(2)])
    else:
        fetch = Pages([ev(1)], [ev(2)], left=ga.RATE_RESERVE)
    assert run(cfg, store, fetch) == 0
    m = metrics(cfg)
    assert m["hnx_github_audit_rate_limited"] == 1 and m["hnx_github_audit_lag_seconds"] > 0
    assert "hnx_github_audit_last_success_timestamp_seconds" not in m
    assert state(cfg)["watermark_ms"] == T0 + 1000


def test_the_page_budget_stops_a_run_and_a_run_that_cannot_advance_fails(tmp_path):
    cfg, store = config(tmp_path, HNX_GHA_MAX_PAGES="1"), Store()
    assert run(cfg, store, Pages([ev(1)], [ev(2)])) == 0
    assert "hnx_github_audit_last_success_timestamp_seconds" not in metrics(cfg)
    assert run(cfg, store, Pages([ev(1)], [ev(2)])) == 1  # the one page holds nothing new


@pytest.mark.parametrize("content", [None, "", "not a token"])
def test_a_missing_or_malformed_token_fails_visibly_without_a_request(tmp_path, content, caplog):
    cfg = config(tmp_path)
    token = Path(cfg.credentials_dir) / "github-token"
    token.unlink() if content is None else token.write_text(content)
    assert ga.run_once(cfg, Store(), clock=lambda: NOW) == 1
    assert metrics(cfg)["hnx_github_audit_token_refused"] == 1
    assert "no token" in caplog.text


def test_a_refused_token_fails_the_run_and_keeps_the_last_success(tmp_path):
    cfg, store = config(tmp_path), Store()
    assert run(cfg, store, Pages([ev(1)])) == 0
    assert run(cfg, store, Pages(ga.TokenRefused("GitHub refused the token: HTTP 401"))) == 1
    m = metrics(cfg)
    assert m["hnx_github_audit_token_refused"] == 1 and m["hnx_github_audit_last_run_ok"] == 0
    assert m["hnx_github_audit_last_success_timestamp_seconds"] == int(NOW.timestamp())


def test_a_store_that_is_away_fails_the_run_and_the_position_does_not_move(tmp_path):
    cfg, store = config(tmp_path), Store(down=True)
    assert run(cfg, store, Pages([ev(1)])) == 1
    assert (
        not (cfg.state_dir / "state.json").exists()
        and metrics(cfg)["hnx_github_audit_events_total"] == 0
    )
    store.down = False
    assert run(cfg, store, Pages([ev(1)])) == 0
    assert [r["uid"] for r in store.rows()] == ["doc-1"]


def test_rows_are_staged_in_chunks_and_the_position_follows_each(tmp_path, monkeypatch):
    monkeypatch.setattr(ga, "CHUNK_ROWS", 2)
    cfg, store = config(tmp_path), Store()
    saved = []

    class Watch(Pages):
        def __call__(self, url):
            saved.append(len(store.objects))
            return super().__call__(url)

    assert run(cfg, store, Watch([ev(1), ev(2)], [ev(3)])) == 0
    assert saved == [0, 1] and len(store.objects) == 2 and state(cfg)["events_total"] == 3


def test_a_damaged_position_fails_instead_of_starting_over(tmp_path):
    cfg = config(tmp_path)
    (cfg.state_dir / "state.json").write_text("{half")
    fetch = Pages([ev(1)])
    assert run(cfg, Store(), fetch) == 1 and fetch.urls == []


def test_only_the_named_fields_are_stored_and_no_address_token_or_agent_string():
    event = ev(
        1, action="repo.update_actions_variable", actor="someone", key="HNX_CI_POOL", org="o", repo="o/r",
        actor_ip="192.0.2.7", actor_location={"country_code": "XX"}, user_agent="curl/1", hashed_token="abc=",
        token_id=7, token_scopes="repo", external_identity_nameid="a@example.com", pull_request_title="t",
        value="secret-value", request_id="r",
    )  # fmt: skip
    row = ga.row_from_event(event, event["@timestamp"])
    assert set(row) == {"uid", "time", "action", "actor", "org", "repo", "variable_name"}
    assert set(ga.row_from_event(ev(2, key="ssh-ed25519 AAAA"), T0)) == {"uid", "time", "action"}


@pytest.mark.parametrize(
    "value",
    [
        "a@example.com",
        "192.0.2.7",
        "host 192.0.2.7:443",
        "2001:db8::1",
        "from [2001:db8::2]",
        "::1",
    ],
)
def test_an_email_or_address_in_a_stored_field_is_removed(value):
    assert ga.row_from_event(ev(1, ruleset_name=value), T0)["ruleset_name"] == "[removed]"


@pytest.mark.parametrize(
    "value", ["main", "release/v1.2.3", "Main: checks must pass", "dependabot[bot]", "cafe:latest"]
)
def test_an_ordinary_value_is_kept(value):
    assert ga.row_from_event(ev(1, branch=value), T0)["branch"] == value


def test_every_column_the_rows_can_hold_is_in_the_table_and_the_lake_writer_takes_the_staged_lines(
    tmp_path,
):
    lw = _load(
        "hnx_lake_writer", ROOT / "modules/lake-writer/roles/lake_writer/files/hnx_lake_writer.py"
    )
    schema_dir = ROOT / "modules/lake-writer/roles/lake_writer/files/schemas"
    declared = json.loads((schema_dir / "github_audit.v1.json").read_text())["properties"]
    assert set(declared) == {*ga.COLUMNS, "tlp"}
    cfg, store = config(tmp_path), Store()
    ruleset = ev(
        2, action="repository_ruleset.update", ruleset_id=5, ruleset_bypass_actors_added=[{"id": 1}],
        actor_is_bot=False, overridden_codes=["a", "b"],
    )  # fmt: skip
    git = ev(3, action="integration_installation.create", name="an-app")
    assert run(cfg, store, Pages([ev(1, actor="x"), ruleset, git])) == 0
    schema = lw.table_schemas(schema_dir)["github_audit"]
    (body,) = store.objects.values()
    rows, rejects = lw.prepare(schema, body)
    assert rejects == [] and len(rows) == 3
    by = {r["uid"]: r for r in store.rows()}
    assert (
        by["doc-2"]["ruleset_bypass_changed"] is True and by["doc-2"]["overridden_codes"] == "a,b"
    )
    assert by["doc-3"]["integration"] == "an-app"


# ----------------------------------------------------------------------------- the HTTP side


class Resp(io.BytesIO):
    def __init__(self, body, headers):
        super().__init__(body)
        self.headers = headers


class Opener:
    def __init__(self, *script):
        self.script, self.requests = list(script), []

    def open(self, req, timeout):
        self.requests.append(req)
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def reply(events, link="", left="10"):
    return Resp(json.dumps(events).encode(), {"Link": link, "X-RateLimit-Remaining": left})


def http_error(code, body=b"", **headers):
    msg = Message()
    for key, value in headers.items():
        msg[key.replace("_", "-")] = value
    return urllib.error.HTTPError(ga.API, code, "no", msg, io.BytesIO(body))


def test_a_cut_connection_and_a_server_error_are_tried_again_and_the_token_is_in_the_header_only():
    waits = []
    nxt = f"{ga.API}organizations/1/audit-log?after=abc"
    opener = Opener(ConnectionResetError(), http_error(502), reply([ev(1)], f'<{nxt}>; rel="next"'))
    events, url, left = ga.github_fetch(TOKEN, opener, waits.append)(ga.API + "x")
    assert len(events) == 1 and url == nxt and left == 10 and waits == [2, 4]
    assert opener.requests[0].get_header("Authorization") == f"Bearer {TOKEN}"
    assert TOKEN not in opener.requests[0].full_url


def test_a_connection_that_stays_down_fails():
    opener = Opener(*[TimeoutError()] * ga.ATTEMPTS)
    with pytest.raises(ga.Failed, match="unreachable"):
        ga.github_fetch(TOKEN, opener, lambda s: None)(ga.API + "x")


@pytest.mark.parametrize(
    "error,kind",
    [
        (http_error(429), ga.RateLimited),
        (http_error(403, X_RateLimit_Remaining="0"), ga.RateLimited),
        (http_error(403, Retry_After="60"), ga.RateLimited),
        (
            http_error(403, b'{"message": "You have exceeded a secondary rate limit"}'),
            ga.RateLimited,
        ),
        (http_error(401), ga.TokenRefused),
        (http_error(403, X_RateLimit_Remaining="50"), ga.TokenRefused),
        (http_error(404), ga.TokenRefused),
        (http_error(422), ga.Failed),
    ],
)
def test_github_refusals_are_told_apart_and_not_retried(error, kind):
    opener = Opener(error)
    with pytest.raises(kind) as caught:
        ga.github_fetch(TOKEN, opener, lambda s: None)(ga.API + "x")
    assert len(opener.requests) == 1 and TOKEN not in str(caught.value)


def test_a_next_page_on_another_host_is_refused():
    opener = Opener(reply([], '<https://example.com/x>; rel="next"'))
    with pytest.raises(ga.Failed, match="not on the API host"):
        ga.github_fetch(TOKEN, opener, lambda s: None)(ga.API + "x")


def test_an_event_without_a_time_fails_the_run_and_keeps_what_came_before(tmp_path):
    cfg, store = config(tmp_path), Store()
    assert run(cfg, store, Pages([ev(1), {"_document_id": "doc-x", "action": "a"}])) == 1
    assert [r["uid"] for r in store.rows()] == ["doc-1"]
    assert metrics(cfg)["hnx_github_audit_last_run_ok"] == 0


def test_an_unexpected_error_is_still_said_in_the_metrics(tmp_path):
    cfg = config(tmp_path)
    assert run(cfg, Store(), Pages(KeyError("x"))) == 1
    assert metrics(cfg)["hnx_github_audit_last_run_ok"] == 0


def test_publish_copies_the_metrics_and_refuses_a_link(tmp_path):
    source, target = tmp_path / "metrics.prom", tmp_path / "out.prom"
    source.write_text("a 1\n")
    assert ga.publish(source, target) == 0 and target.read_text() == "a 1\n"
    assert target.stat().st_mode & 0o777 == 0o644
    secret = tmp_path / "secret"
    secret.write_text("s")
    source.unlink()
    source.symlink_to(secret)
    target.unlink()
    assert ga.publish(source, target) == 1 and not target.exists()


def test_the_service_refuses_to_start_without_a_setting(caplog):
    assert ga.main({}, store=Store()) == 2 and "HNX_GHA_ORG" in caplog.text
