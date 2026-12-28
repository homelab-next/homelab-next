# SPDX-License-Identifier: Apache-2.0
"""The nightly missed-episode search, run for real against a fake library manager on loopback: which
episodes it searches, when it starts nothing, and what it writes. Show titles are invented."""

from __future__ import annotations

import importlib.util
import json
import os
import pwd
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "modules/media-automation/roles/media_automation/files/gap-search.py"
)
NOW = datetime(2030, 6, 15, 12, tzinfo=UTC).timestamp()
KEY = "k" * 32
USER = pwd.getpwuid(os.getuid()).pw_name
P = "hnx_media_gap_search_"


@pytest.fixture
def gs():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("gap_search", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def iso(days_ago: float) -> str:
    return datetime.fromtimestamp(NOW - days_ago * 86400, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def episode(n, days_ago, searched=None, title="Example Show", **over):
    e = {
        "id": n,
        "seasonNumber": 1,
        "episodeNumber": n,
        "monitored": True,
        "airDateUtc": iso(days_ago),
        "series": {"title": title},
    }
    if searched is not None:
        e["lastSearchTime"] = iso(searched).replace("Z", ".1234567Z")
    e.update(over)
    return e


class App:
    def __init__(self):
        self.missing: list = []
        self.queue: list = []
        self.commands: list = []
        self.posted: list = []
        self.page_cap = 2  # small pages: every list is paged
        self.extra_total = 0
        self.status = 200
        app = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, body):
                self.send_response(app.status)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def do_GET(self):
                assert self.headers["X-Api-Key"] == KEY
                url = urlsplit(self.path)
                if url.path == "/api/v3/command":
                    return self.reply(app.commands)
                items = {"/api/v3/wanted/missing": app.missing, "/api/v3/queue": app.queue}[
                    url.path
                ]
                page = int(parse_qs(url.query)["page"][0])
                part = items[(page - 1) * app.page_cap : page * app.page_cap]
                self.reply({"totalRecords": len(items) + app.extra_total, "records": part})

            def do_POST(self):
                assert self.headers["X-Api-Key"] == KEY and self.path == "/api/v3/command"
                app.posted.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.reply({"id": 1})

        self.server = ThreadingHTTPServer(("localhost", 0), Handler)
        self.url = f"http://localhost:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def app():
    a = App()
    yield a
    a.server.shutdown()
    a.server.server_close()


@pytest.fixture
def go(gs, app, tmp_path, monkeypatch):
    """One run; returns (exit code, metric name -> value, the whole metrics text)."""
    (tmp_path / "sonarr").mkdir()
    (tmp_path / "sonarr" / "config.xml").write_text(f"<Config><ApiKey>{KEY}</ApiKey></Config>")

    def run(*argv, **env):
        for k in [k for k in os.environ if k.startswith("GAP_SEARCH_")]:
            monkeypatch.delenv(k)
        monkeypatch.setenv("APP_CONFIG_ROOT", str(tmp_path))
        monkeypatch.setenv("SONARR_URL", env.pop("url", app.url))
        for k, v in env.items():
            monkeypatch.setenv("GAP_SEARCH_" + k.upper(), str(v))
        out = tmp_path / "out.prom"
        code = gs.main(["--out", str(out), "--owner", USER, *argv], now=NOW)
        text = out.read_text()
        values = dict(
            line.removeprefix(P).split(" ")
            for line in text.splitlines()
            if line.startswith(P) and "{" not in line
        )
        return code, {k: int(v) for k, v in values.items()}, text

    return run


def searched(app):
    assert all(p["name"] == "EpisodeSearch" for p in app.posted)
    return [p["episodeIds"] for p in app.posted]


def test_only_the_window_is_searched_newest_first_over_all_pages(go, app):
    app.missing = [
        episode(1, 30),
        episode(2, 61),  # before the window
        episode(3, 2),
        episode(4, 0.5),  # inside the grace hours
        episode(5, 59),
        episode(6, -3),  # not aired yet
        episode(7, 10, monitored=False),
        episode(8, 5, airDateUtc=None),
    ]
    code, values, _ = go()
    assert code == 0 and searched(app) == [[3, 1, 5]]
    assert values["checked"] == 8 and values["missing"] == 3 and values["searched"] == 3
    assert values["measured"] == 1 and values["long_missing"] == 2
    assert values["timestamp_seconds"] == int(NOW)


def test_the_window_and_grace_are_settings(go, app):
    app.missing = [episode(1, 30), episode(2, 0.5)]
    go(days=20, grace_hours=6)
    assert searched(app) == [[2]]


def test_queued_and_lately_searched_episodes_are_left_alone(go, app):
    app.missing = [
        episode(1, 10),
        episode(2, 11, searched=2),
        episode(3, 12, searched=4),
        episode(4, 13),
        episode(5, 14),
        episode(6, 15),
    ]
    app.queue = [{"id": 100 + n, "episodeId": n} for n in (4, 5, 6)]  # two pages
    code, values, _ = go()
    assert code == 0 and searched(app) == [[1, 3]] and values["missing"] == 6
    app.posted.clear()
    go(again_days=1)
    assert searched(app) == [[1, 2, 3]]


def test_at_most_max_a_night(go, app):
    app.missing = [episode(n, n + 1) for n in range(1, 26)]
    _, values, _ = go()
    assert searched(app) == [list(range(1, 21))] and values["searched"] == 20
    app.posted.clear()
    go(max=3)
    assert searched(app) == [[1, 2, 3]]


@pytest.mark.parametrize(
    "name, status, starts",
    [
        ("EpisodeSearch", "started", False),
        ("MissingEpisodeSearch", "queued", False),
        ("EpisodeSearch", "completed", True),
        ("RssSync", "started", True),
    ],
)
def test_a_running_search_means_nothing_is_started(go, app, name, status, starts):
    app.missing = [episode(1, 10)]
    app.commands = [{"name": name, "status": status}]
    code, values, _ = go()
    assert code == 0 and values["measured"] == 1 and values["missing"] == 1
    assert bool(app.posted) is starts and values["searched"] == int(starts)


def _unmeasured(result, app):
    code, values, _ = result
    assert code == 2 and app.posted == []
    assert values == {"measured": 0, "timestamp_seconds": int(NOW)}


def test_an_unreachable_app_is_not_a_zero(go, app, capsys):
    _unmeasured(go(url=app.url.rsplit(":", 1)[0] + ":1"), app)
    assert "could not measure" in capsys.readouterr().out


@pytest.mark.parametrize(
    "broken",
    [
        {"extra_total": 1},  # the list ends before its total
        {"status": 500},
        {"status": 302},
        {"commands": {"message": "no"}},
        {"queue": [{"nothing": 1}]},
        {"missing": [episode(1, 10, airDateUtc="soon")]},
    ],
)
def test_a_bad_or_cut_off_answer_starts_nothing(go, app, broken):
    app.missing = [episode(1, 10), episode(2, 11), episode(3, 12)]
    for k, v in broken.items():
        setattr(app, k, v)
    _unmeasured(go(), app)


def test_the_key_is_in_no_log_or_metrics(go, app, capsys, tmp_path):
    (tmp_path / "sonarr" / "config.xml").write_text(f"<ApiKey>{KEY}\n</ApiKey>")
    _unmeasured(go(), app)
    assert KEY not in capsys.readouterr().out


def test_names_are_off_unless_asked_and_no_title_is_logged(go, app, capsys):
    app.missing = [episode(1, 10, title="Invented Harbour")]
    _, _, text = go()
    assert "episode{" not in text and "Invented" not in text + capsys.readouterr().out
    _, _, text = go(name_episodes=1)
    assert f'{P}episode{{episode="Invented Harbour S01E01"}} 1\n' in text
    assert "Invented" not in capsys.readouterr().out


def test_only_long_missing_episodes_are_named_at_most_twenty_with_clean_labels(go, app, gs):
    nasty = 'A "Quoted"\\ Show\n} 9 ' + "x" * 200
    app.missing = [episode(99, 3, title="Too New")]
    app.missing += [episode(n, 8 + n, title=nasty) for n in range(1, 26)]
    _, values, text = go(name_episodes=1)
    rows = [x for x in text.splitlines() if x.startswith(P + "episode{")]
    assert len(rows) == 20 and values["long_missing"] == 25 and "Too New" not in text
    assert all(gs.METRIC_LINE.fullmatch(x) for x in text.splitlines())
    assert rows[0].startswith(P + 'episode{episode="A Quoted Show 9 xxx')
    assert rows[0].endswith(' S01E01"} 1')


def test_a_dry_run_measures_and_starts_nothing(go, app):
    app.missing = [episode(1, 10)]
    for result in (go("--dry-run"), go(dry_run=1)):
        code, values, _ = result
        assert code == 0 and values["searched"] == 0 and values["missing"] == 1
    assert app.posted == []


# ----------------------------------------------------------------------------- publishing (root)


def test_publish_puts_only_the_script_s_own_lines_in_the_exporter_s_folder(gs, tmp_path):
    left, out = tmp_path / "left.prom", tmp_path / "out.prom"
    good = gs.metrics({"measured": 1, "missing": 2}, ["Example Show S01E01"])
    left.write_text(good)
    assert gs.publish(left, out, USER) == 0 and out.read_text() == good
    assert out.stat().st_mode & 0o777 == 0o600
    secret = tmp_path / "secret"
    secret.write_text("private words\n")
    link = tmp_path / "link"
    link.symlink_to(left)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    big = tmp_path / "big"
    big.write_text(good * 1000)
    other = tmp_path / "other"
    other.write_text(good + "node_up 0\n")
    for source in (secret, link, fifo, big, other, tmp_path / "none"):
        out.write_text(good)
        assert gs.publish(source, out, USER) == 2, source
        assert f"{P}measured 0\n" in out.read_text() and "missing" not in out.read_text()
    assert sorted(p.name for p in tmp_path.glob(".*")) == []
