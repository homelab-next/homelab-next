# SPDX-License-Identifier: Apache-2.0
"""The pages "Agent runs": the run file drawn, what they must not claim, and who may see them."""

from __future__ import annotations

import copy
import json
import os
import re
import threading

import pytest
from agent_helpers import AUTHORIZED, front_door, request
from status_helpers import ROOT, VIEWS, Clock

from homelabnext.registry.model import load
from homelabnext.status import build_status, cli, load_views
from homelabnext.status.agent_runs import CSP, AgentRunsSite
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.model import iso, parse_iso
from homelabnext.status.render import _CSS as hub_css
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.views import public_status

EXAMPLE = json.loads((ROOT / "examples" / "status" / "agent-runs.json").read_text())
NOW = parse_iso("2026-12-30T10:05:00Z")
DRAWN = "run-0004"


def doc(on=True):
    return build_status(
        {"now": iso(NOW), "observations": [], "sources": []},
        load_views(VIEWS),
        load(ROOT / "examples" / "services.yml"),
        [],
        capability_pages=set(),
        agent_runs=on,
    )


def write(tmp_path, data):
    path = tmp_path / "runs.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return path


def site(tmp_path, data=EXAMPLE, now=NOW):
    return AgentRunsSite(write(tmp_path, data), clock=Clock(now))


def get(s, route="/agent-runs", query=""):
    code, _, body, headers = s.handle(route, query, doc())
    assert headers["Content-Security-Policy"] == CSP
    return code, body.decode()


def run_page(tmp_path, data=EXAMPLE, rid=DRAWN):
    code, html = get(site(tmp_path, data), "/agent-runs/run", f"id={rid}")
    assert code == 200
    return html


def one(**changed):
    """The example with the drawn run alone, changed."""
    data = copy.deepcopy(EXAMPLE)
    data["runs"] = [r for r in data["runs"] if r["run_id"] == DRAWN]
    data["runs"][0].update(changed)
    return data


def bars(html):
    return [
        (int(x), int(w)) for x, w in re.findall(r'<rect class="\w+" x="(\d+)" width="(\d+)"', html)
    ]


def text(html):
    return re.sub(r"<[^>]+>", " ", html)


def test_the_drawn_run(tmp_path):
    html = run_page(tmp_path)
    assert (
        "Finished. 19 steps in 5 min 43 s. Two of them did not work: one tool call was stopped, "
        "one request was not allowed."
    ) in html
    assert "<h2>example-hunt-agent, 09:50Z (15m ago)</h2>" in html
    for part in (
        "35,600",
        "of 400,000",
        "Not used",
        "9 times, 3 min 35 s",
        "9 times, 2 min 3 s",
        "1 time, 0.2 s",
        "! Stopped (timeout)",
        "! Not allowed (not-granted)",
        "vault / list_vault_files",
        "broker / checks.run",
        "1,900 tokens",
        "Finished",
    ):
        assert part in html, part
    assert len(bars(html)) == 19
    assert all(w >= 4 and x + w <= 1000 for x, w in bars(html))
    assert "left out" not in html and "Nothing new since" not in html


def test_the_list(tmp_path):
    code, html = get(site(tmp_path))
    assert code == 200
    ids = re.findall(r"/agent-runs/run\?id=(run-\d+)", html)
    assert ids == ["run-0005", "run-0004", "run-0003", "run-0002", "run-0001"]
    assert "Failed (tool-error)" in html and "Refused (budget)" in html


def test_the_words_of_other_outcomes(tmp_path):
    refused = run_page(tmp_path, rid="run-0002")
    assert "one model call was refused" in refused and "! Refused (run_budget_exhausted)" in refused
    failed = run_page(tmp_path, rid="run-0001")
    assert "! Failed" in failed and "unknown tool" in failed


def test_every_value_is_escaped(tmp_path):
    bad = '<b x="1">&\'</b>'
    data = one(run_id=bad, agent=bad, code=bad)
    for s in data["runs"][0]["steps"]:
        s.update(component=bad, name=bad, code=bad, status="error")
    s = site(tmp_path, data)
    pages = [get(s), get(s, "/agent-runs/run", "id=" + "%3Cb%20x%3D%221%22%3E%26%27%3C%2Fb%3E")]
    for code, html in pages:
        assert code == 200 and bad not in html and "<b x=" not in html
        assert "&lt;b x=&quot;1&quot;&gt;" in html


def test_no_style_attribute_and_the_policy_names_the_stylesheet(tmp_path):
    s = site(tmp_path)
    for html in (get(s)[1], get(s, "/agent-runs/run", f"id={DRAWN}")[1]):
        assert not re.search(r"<[^>]*\sstyle=", html)
        assert "<script" not in html and "<form" not in html
    assert "script-src" not in CSP and "unsafe" not in CSP


def test_no_class_of_the_page_is_styled_by_the_hub_too(tmp_path):
    """A class the hub's stylesheet also styles takes its box and margins with it."""
    s = site(tmp_path)
    for html in (get(s)[1], get(s, "/agent-runs/run", f"id={DRAWN}")[1]):
        main = html.split("<main>")[1]
        used = {c for said in re.findall(r'class="([^"]+)"', main) for c in said.split()}
        shared = {c for c in used if re.search(rf"\.{c}(?![\w-])", hub_css)}
        assert shared <= {"muted", "tblwrap"}, shared


def test_a_step_past_the_end_of_its_run_stays_in_its_track(tmp_path):
    data = one(duration_ms=1000)
    data["runs"][0]["steps"][0]["duration_ms"] = 10_000_000  # overlaps every later step
    data["runs"][0]["steps"][-1]["started_at"] = "2026-12-30T11:00:00Z"
    found = bars(run_page(tmp_path, data))
    assert len(found) == 19 and all(x >= 0 and w >= 4 and x + w <= 1000 for x, w in found)
    assert found[1][0] < 10  # the scale ends with the longest step, not with the run
    data = one()
    data["runs"][0]["steps"][-1].update(started_at="2026-12-30T09:55:43.500Z", duration_ms=0)
    assert bars(run_page(tmp_path, data))[-1] == (996, 4)  # at the very end, still inside


def test_unknown_numbers_are_not_zero(tmp_path):
    html = run_page(tmp_path, rid="run-0005")
    said = text(html)
    assert "2 steps, time taken not known." in html
    assert "tokens not known" in said and "Not known" in said
    assert "time not known" in said
    assert (
        re.search(r"Tokens used\s+not known", said) and "rmeter" not in html.split("</style>")[-1]
    )
    assert len(bars(html)) == 1  # no bar for a time the file does not have


def test_without_a_budget_there_is_no_of_and_no_meter(tmp_path):
    body = run_page(tmp_path, one(token_budget=None)).split("</style>")[-1]
    assert "35,600" in body and "of 400,000" not in body and "rmeter" not in body


def test_steps_left_out_are_counted(tmp_path):
    html = run_page(tmp_path, one(steps_left_out=7))
    assert "7 more steps left out" in html and "26 steps in" in html
    assert "Two of the steps shown did not work" in html


def test_an_old_file_is_said(tmp_path):
    s = site(tmp_path, now=parse_iso("2026-12-30T11:00:01Z"))
    for route, query in (("/agent-runs", ""), ("/agent-runs/run", f"id={DRAWN}")):
        assert "Nothing new since 10:00Z (1h 0m ago)." in get(s, route, query)[1]
    s.clock = Clock(parse_iso("2026-12-30T11:00:00Z"))
    assert "Nothing new since" not in get(s)[1]


def test_a_changed_file_is_read_again(tmp_path):
    s = site(tmp_path)
    assert "example-report-agent" in get(s)[1]
    os.replace(write(tmp_path, one()), s.path)
    assert "example-report-agent" not in get(s)[1]


def test_filters_and_the_next_hundred(tmp_path):
    s = site(tmp_path)
    ids = lambda q: re.findall(r"run\?id=([\w-]+)", get(s, query=q)[1])  # noqa: E731
    assert ids("agent=example-report-agent") == ["run-0003", "run-0001"]
    assert ids("problems=1") == ["run-0004", "run-0002", "run-0001"]
    assert ids("agent=example-report-agent&problems=1") == ["run-0001"]
    data = one()
    first = data["runs"][0]
    data["runs"] = [
        {**first, "run_id": f"r{n:03d}", "started_at": iso(NOW - n)} for n in range(150)
    ]
    data["left_out"] = 4
    s = site(tmp_path, data)
    html = get(s)[1]
    assert len(ids("")) == 100 and "/agent-runs?before=r099" in html
    assert "4 older runs are not in the file." in html
    assert ids("before=r099") == [f"r{n:03d}" for n in range(100, 150)]
    assert "no longer in the file" in get(s, query="before=gone")[1]


def test_a_run_that_is_gone_is_404(tmp_path):
    code, html = get(site(tmp_path), "/agent-runs/run", "id=gone")
    assert code == 404 and "aged out" in html


def broken(change):
    data = one()
    change(data)
    return data


@pytest.mark.parametrize(
    "data",
    [
        "not json",
        broken(lambda d: d.update(schema="homelabnext.agent_ops.runs/2")),
        broken(lambda d: d.pop("left_out")),
        broken(lambda d: d["runs"][0].pop("token_budget")),
        broken(lambda d: d["runs"][0].update(duration_ms="5")),
        broken(lambda d: d["runs"][0].update(cloud_fallback=0)),
        broken(lambda d: d["runs"][0]["steps"][0].pop("name")),
        broken(lambda d: d["runs"][0]["steps"][0].update(kind="other")),
        broken(lambda d: d["runs"][0]["steps"][0].update(status=[])),
        broken(lambda d: d["runs"][0]["steps"][0].update(input_tokens=True)),
        broken(lambda d: d["runs"][0]["steps"][0].update(started_at="today")),
    ],
)
def test_a_file_not_of_the_form_is_refused(tmp_path, data):
    s = site(tmp_path)  # read once while it was right: no old answer afterwards
    write(tmp_path, data)  # the same path
    code, html = get(s)
    assert code == 500 and "(RunFileError)" in html and "example-hunt-agent" not in html


def test_a_file_that_goes_away_is_named(tmp_path):
    s = site(tmp_path)
    s.path.unlink()
    code, html = get(s)
    assert code == 500 and "(FileNotFoundError)" in html


@pytest.mark.parametrize("content", [None, "{}"])
def test_a_bad_file_never_keeps_the_hub_from_starting(tmp_path, monkeypatch, content):
    path = tmp_path / "runs.json"
    if content is not None:
        path.write_text(content)
    started = []

    class Server:
        server_address = (LOOPBACK, 0)

        def __init__(self, *_, agent_runs, **__):
            started.append(agent_runs)

        def serve_forever(self, *_):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    monkeypatch.setattr("homelabnext.status.serve.make_server", Server)
    examples = ROOT / "examples"
    argv = ["serve", "--registry", str(examples / "services.yml"), "--views", str(VIEWS)]
    argv += ["--state", str(tmp_path / "state.json"), "--port", "0", "--agent-runs", str(path)]
    assert cli.main(argv, clock=Clock(NOW)) == 0
    assert get(started[0])[0] == 500  # the page says it
    write(tmp_path, one())  # the file comes later: the same hub shows it
    assert get(started[0])[0] == 200


def test_400_steps_are_under_300_kb(tmp_path):
    data = one()
    steps = data["runs"][0]["steps"]
    data["runs"][0]["steps"] = (steps * 22)[:400]
    assert len(run_page(tmp_path, data).encode()) < 300 * 1024


@pytest.fixture
def served(tmp_path):
    servers = []

    def start(on=True):
        clock = Clock(NOW)
        agents = AgentSite(
            ActivityStore(tmp_path / "activity.db", clock=clock),
            front_door=front_door(tmp_path),
            clock=clock,
        )
        srv = make_server(
            lambda: doc(on),
            agents=agents,
            agent_runs=site(tmp_path) if on else None,
            allow_remote=True,
            host=LOOPBACK,
            allowed_hosts=["status.lab.example"],
        )
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        servers.append(srv)
        host, port = srv.server_address[:2]
        return f"http://{host}:{port}"

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


ROUTES = ("/agent-runs", f"/agent-runs/run?id={DRAWN}")


def test_served_only_through_the_front_door(served, tmp_path):
    base = served()
    viewer = dict(AUTHORIZED, **{"X-Auth-Request-Groups": "staff"})
    for path in ROUTES:
        for headers in ({}, viewer):
            code, _, body = request(base, path, headers=headers)
            assert code == 403 and b"example-hunt-agent" not in body
        code, headers, body = request(base, path, headers=AUTHORIZED)
        assert code == 200 and b"example-hunt-agent" in body
        assert headers["Content-Security-Policy"].startswith(CSP)
        assert b'<a href="/agent-runs">Agent runs</a>' in body
    assert "agent-runs" in (tmp_path / "access.jsonl").read_text()
    for path in ("/", "/status.json", "/index.html"):
        code, _, body = request(base, path)
        assert code == 200 and b"agent-runs" not in body and b"Agent runs" not in body
    assert "agent-runs" not in json.dumps(public_status(doc(), contract=True))


def test_without_the_flag_there_is_no_page_and_no_menu_entry(served):
    base = served(on=False)
    for path in ROUTES:
        assert request(base, path)[0] == 403
        assert request(base, path, headers=AUTHORIZED)[0] == 404
    assert b"Agent runs" not in request(base, "/index.html", headers=AUTHORIZED)[2]
