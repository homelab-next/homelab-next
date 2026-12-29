# SPDX-License-Identifier: Apache-2.0
"""The endpoint-forensics server role against the REAL pinned image and a real container engine.

Marked ``live``: it needs docker and the image (pulled from the registry), so the default CI job
(``-m "not live"``) never runs it, and it only runs when ``HNX_LIVE_IMAGE=1``. It is what the
unit-level tests stand in for, run by hand before a change to the role or an image bump:

* the role converges on a real server (first start generates the configuration, the principal is
  made, the server restarted once) and ``health`` passes, which runs the host script's probes in
  the real container: both ports verified against the server's own authority, the principal's
  effective policy equal to the allow-list, ``execve`` and ``artifact_set`` refused;
* the ``endpoint-forensics`` adapter drives the installed program's calls, first with no client and
  then with one, and passes the suite's checks that need no seeding hook;
* the cycle reads a real client's hunt, sources included (the unit-level stand-in answered ``source=``
  with rows; the real server gives none): each source's rows are the count the server's flows state;
  a hunt left without them is read again;
* a container restart and a recreate keep the configuration's sha256 (the start guard, LL-087);
* the image's own entrypoint, run the way the guard prevents, DOES rotate it (the control).
"""

from __future__ import annotations

import grp
import hashlib
import json
import os
import pwd
import socket
import subprocess
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

from conformance.protocols.endpoint_forensics import (
    Artifact,
    Client,
    Fleet,
    Hunt,
    HuntState,
    KeyConflict,
    NotAllowed,
    NotInHunt,
    Page,
    TooMany,
    UnknownHunt,
)
from conformance.suites.endpoint_forensics import SUITE
from homelabnext.conform.adapters.endpoint_forensics import ProgramEndpointForensics, make
from tests.modules.endpoint_forensics_module import MID, SERVER, SP, env_for, ref, server_defaults
from tests.modules.endpoint_forensics_script import CYCLE, catalog_doc, load

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get("HNX_LIVE_IMAGE") != "1",
        reason="the real image is not available (set HNX_LIVE_IMAGE=1 with docker)",
    ),
]

PASSWORD = "fake-pw-live-run"
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("localhost", 0))
        return s.getsockname()[1]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compose(app: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", "-f", str(app / "docker-compose.yml"), *args],
        capture_output=True, text=True, check=False,
    )  # fmt: skip


def wait_healthy(app: Path, seconds: int = 120) -> None:
    for _ in range(seconds // 3):
        out = compose(app, "ps", "--all", "--format", "json").stdout
        if '"Health":"healthy"' in out.replace(" ", ""):
            return
        time.sleep(3)
    raise AssertionError("the container did not become healthy: " + out[-500:])


def server_query(app: Path, text: str, *flags: str) -> subprocess.CompletedProcess:
    """One query on the real server, as the module asks it (the hunt principal)."""
    return compose(app, "exec", "-T", MID, f"/bin/{MID}", *flags, "--api_config",
                   f"/etc/{MID}/hunt.api.config.yaml", "query", text, "--format", "jsonl")  # fmt: skip


def errors_in(log: str) -> list[str]:
    rule = load("live_rule", CYCLE).QUERY_ERROR
    return [x for x in log.splitlines() if rule.match(x.strip())]


def check_the_log(app: Path) -> None:
    """What the program says of good and faulty queries: the rule in the script rests on it."""
    version = compose(app, "exec", "-T", MID, f"/bin/{MID}", "version").stdout
    print(version)
    for good in ("SELECT * FROM hunts()", "SELECT * FROM clients()"):
        p = server_query(app, good, "-v")
        assert p.returncode == 0 and "Starting query execution" in p.stderr
        assert errors_in(p.stderr) == []
    for bad in (
        "SELECT * FROM nosuchplugin()",
        "SELEC 1",
        "SELECT * FROM hunts(nosucharg=1)",
        "SELECT * FROM execve(argv=['id'])",
    ):
        quiet, loud = server_query(app, bad), server_query(app, bad, "-v")
        assert (quiet.returncode, quiet.stdout, quiet.stderr) == (0, "", ""), bad
        assert loud.returncode == 0 and errors_in(loud.stderr), bad + loud.stderr
        print(f"FAULTY {bad}: {errors_in(loud.stderr)}")


def wait_for(what, seconds: int = 180):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if got := what():
            return got
        time.sleep(3)
    raise AssertionError("not seen in time")


def adapter(tmp_path: Path) -> ProgramEndpointForensics:
    """The contract's adapter on the installed program and its config."""
    return make(
        program=str(tmp_path / "libexec" / "cycle"),
        config=str(tmp_path / "etc" / "config.json"),
    )


#: the suite's checks that need no seeding hook (the rest seed clients, rows or a fault)
SUITE_CHECKS = (
    "the-catalogue-is-stated",
    "an-unknown-hunt-is-an-error",
    "not-in-the-hunt-is-an-error",
)


def walk(forensics: ProgramEndpointForensics, hunt: str, artifact: str, **kw) -> list[Page]:
    """Every page of one source, two rows at a time."""
    pages, offset = [], 0
    while offset is not None:
        pages.append(forensics.results(hunt, artifact, offset=offset, limit=2, **kw))
        offset = pages[-1].next_offset
    return pages


def contract_calls(tmp_path: Path) -> None:
    """The five calls of the endpoint-forensics contract against the real server, through the
    adapter, first with no client, then with one: the image's own program, inside the server's
    container."""
    app, config = tmp_path / "app", tmp_path / "etc" / "config.json"
    record = tmp_path / "data" / "state" / "hunt-keys.json"
    forensics = adapter(tmp_path)

    def rows_of(text: str) -> list[dict]:
        out = server_query(app, text).stdout
        return [json.loads(x) for x in out.splitlines() if x.startswith("{")]

    def hunts() -> list[dict]:
        return rows_of("SELECT * FROM hunts()")

    users, cron, groups = "Linux.Sys.Users", "Linux.Sys.Crontab", "Linux.Sys.Groups"
    shell = "Linux.Sys.BashShell"  # the server has it, the catalogue does not
    both = (cron, users)  # the catalogue's order, whatever the caller's
    assert forensics.clients(limit=10) == Fleet((), 0, False)
    assert forensics.catalogue() == tuple(
        Artifact(a["name"], a["category"], tuple(a["sources"])) for a in catalog_doc()["artifacts"]
    )
    first = forensics.start_hunt([users, cron], key="live-1")
    hunt = first.hunt_id
    assert first == Hunt(hunt, both, True)
    row = next(h for h in hunts() if h["hunt_id"] == hunt)
    assert {"state", "artifacts", "artifact_sources", "hunt_description", "stats"} <= set(row)
    assert row["state"] == "RUNNING" and users in row["artifact_sources"]
    assert f"{cron}/CronTabs" in row["artifact_sources"]
    wrong = server_query(
        app, f"SELECT * FROM hunt_results(hunt_id='{hunt}', artifact='{groups}')", "-v"
    )
    assert wrong.stdout == "" and errors_in(wrong.stderr), wrong.stderr
    count = len(hunts())
    assert forensics.start_hunt([cron, users], key="live-1") == Hunt(hunt, both, False)
    with pytest.raises(KeyConflict):
        forensics.start_hunt([users], key="live-1")
    for refused in (
        lambda: forensics.start_hunt([shell], key="live-shell"),
        lambda: forensics.start_hunt([users, shell], key="live-shell"),
        lambda: forensics.results(hunt, shell),
        lambda: forensics.results(hunt, cron, source="NoSuchSource"),
    ):
        with pytest.raises(NotAllowed):
            refused()
    assert len(hunts()) == count
    # the server's own stats of a hunt no client has
    assert forensics.hunt_state(hunt) == HuntState(hunt, "running", both, 0, 0, 0)
    assert forensics.results(hunt, cron, source="CronTabs") == Page((), 0, None, False, False)
    with pytest.raises(NotInHunt):
        forensics.results(hunt, groups)
    with pytest.raises(UnknownHunt):
        forensics.results("H.NOBODY00", users)
    with pytest.raises(UnknownHunt):
        forensics.hunt_state("H.NOBODY00")
    # a hunt the server has and the module did not start (paused: no client gets it)
    (made,) = rows_of(
        f"SELECT hunt(description='by hand', artifacts=['{users}'], pause=TRUE) AS r FROM scope()"
    )
    with pytest.raises(UnknownHunt):
        forensics.hunt_state(made["r"]["HuntId"])
    with pytest.raises(UnknownHunt):
        forensics.results(made["r"]["HuntId"], users)
    for check in SUITE_CHECKS:  # one of them starts a hunt of the catalogue's first artifact
        result = SUITE.bind(check)(forensics)
        print("SUITE", result)
        assert result.status == "pass", result
    count = len(hunts())
    record.unlink()
    assert forensics.start_hunt([users, cron], key="live-1") == Hunt(hunt, both, False)
    assert len(hunts()) == count
    settings = json.loads(config.read_text())
    for per_day in (1, 0):
        config.write_text(json.dumps({**settings, "api_hunts_per_day": per_day}))
        with pytest.raises(TooMany):
            forensics.start_hunt([users], key="live-2")
        assert forensics.start_hunt([users, cron], key="live-1") == Hunt(hunt, both, False)
    assert len(hunts()) == count
    config.write_text(json.dumps(settings))

    server_vars = yaml.safe_load((SERVER / "vars" / "main.yml").read_text())
    # one client, from the same image, in the server's own container (it goes with it)
    exec_ = ("exec", "-T", MID)
    client = compose(app, *exec_, f"/bin/{MID}", "--config", f"/etc/{MID}/server.config.yaml",
                     "config", "client").stdout  # fmt: skip
    doc = yaml.safe_load(client)
    inside = server_vars[f"{SP}container_frontend_port"]
    doc["Client"]["server_urls"] = [f"https://localhost:{inside}/"]
    doc["Client"]["writeback_linux"] = "/tmp/live-client.writeback.yaml"
    doc["Client"]["tempdir_linux"] = "/tmp"
    local = tmp_path / "data" / "etc" / "live-client.yaml"
    local.write_text(yaml.safe_dump(doc))
    before = int(time.time())  # hermetic: allow the real server states last_seen by the real clock
    ran = compose(app, "exec", "-d", "-T", MID, f"/bin/{MID}", "--config",
                  f"/etc/{MID}/live-client.yaml", "client")  # fmt: skip
    assert ran.returncode == 0, ran.stderr
    fleet = wait_for(lambda: (f := forensics.clients(limit=10)).clients and f)
    (seen,) = fleet.clients
    (listed,) = rows_of("SELECT client_id FROM clients()")
    assert fleet == Fleet((Client(listed["client_id"], seen.last_seen),), 1, False)
    now = time.time()  # hermetic: allow the real clock, as above
    assert type(seen.last_seen) is int and before <= seen.last_seen <= now + 1, seen
    assert forensics.clients(limit=1).cut is False

    page = wait_for(lambda: (p := forensics.results(hunt, users, limit=2)).rows and p)
    assert page == Page(page.rows, 0, 2, False, False), page
    assert [(r.client_id, r.source) for r in page.rows] == [(seen.client_id, "")] * 2
    assert "User" in page.rows[0].data
    wait_for(lambda: forensics.hunt_state(hunt) == HuntState(hunt, "running", both, 1, 1, 0), 60)
    # the contract has no stop; the hunt principal's START_HUNT permits it all the same. (A query
    # with the server's own --config answered, and did not stop the running hunt.)
    stop = server_query(app, f"SELECT hunt_update(hunt_id='{hunt}', stop=TRUE) FROM scope()")
    assert stop.returncode == 0 and hunt in stop.stdout, stop.stderr
    wait_for(lambda: forensics.hunt_state(hunt).state == "stopped", 60)

    pages = walk(forensics, hunt, users)
    whole = forensics.results(hunt, users, limit=500)
    assert whole == Page(whole.rows, 0, None, True, False, 0, "source"), whole
    assert tuple(r for p in pages for r in p.rows) == whole.rows and len(pages) > 1
    assert "root" in [r.data["User"] for r in whole.rows]
    assert all(p.settled and not p.cut and not p.too_large for p in pages)
    assert [p.counted for p in pages] == [None] * (len(pages) - 1) + ["source"]
    past = forensics.results(hunt, users, offset=len(whole.rows), limit=2)
    assert past == Page((), len(whole.rows), None, True, False, 0, "source"), past
    # the contract's hunt is none of the cycle's
    state = tmp_path / "data" / "state"
    assert hunt not in (state / "hunts.json").read_text()
    assert not (state / "marks" / f"{hunt}.json").exists()


#: our scripts in the client's container, harmless text; one longer than the artifact reads and one
#: that is not UTF-8
CRON_SCRIPTS = {
    "/etc/cron.daily/hnx-live-daily": b"#!/bin/sh\necho daily one\n",
    "/etc/cron.weekly/hnx-live-weekly": b"#!/bin/sh\necho weekly\n",
    "/etc/cron.monthly/hnx-live-long": b"#!/bin/sh\n" + b"# long line\n" * 1200,
    "/etc/cron.hourly/hnx-live-bytes": b"#!/bin/sh\n# \xff\xfe not UTF-8\n",
}


def as_root(app: Path, command: str, data: bytes = b"") -> None:
    """A command as root in the client's (the server's) container."""
    done = subprocess.run(
        ["docker", "compose", "-f", str(app / "docker-compose.yml"), "exec", "-T", "-u", "0", MID,
         "/bin/sh", "-c", command],
        input=data, capture_output=True, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr


def put_script(app: Path, path: str, data: bytes) -> None:
    folder = path.rsplit("/", 1)[0]
    as_root(app, f"mkdir -p {folder} && cat > {path} && chmod 755 {path}", data)


def cron_scripts(results: Path) -> dict[str, dict]:
    """The rows of the cron scripts in a results file that are ours, by path."""
    rows = [json.loads(x)["row"] for x in results.read_text().splitlines()
            if json.loads(x)["source"] == "CronScripts"]  # fmt: skip
    return {r["OSPath"]: r for r in rows if r.get("OSPath") in CRON_SCRIPTS}


def a_second_hunt(tmp_path: Path, cycle: list[str], first: str) -> None:
    """The cron scripts of the first hunt's file, then one script changed and another only
    touched: the sender's rows of the two files differ in the changed one alone."""
    app, config = tmp_path / "app", tmp_path / "etc" / "config.json"
    hunts = tmp_path / "data" / "results" / "hunts"
    got = cron_scripts(hunts / f"hunts-{first}.jsonl")
    print("CRON ROWS", json.dumps({p: {**r, "Content": r.get("Content", "")[:60]}
                                   for p, r in got.items()}, indent=1))  # fmt: skip
    print("LENGTHS", {p: (len(CRON_SCRIPTS[p]), len(got[p]["Content"])) for p in got})
    assert set(got) == set(CRON_SCRIPTS)
    daily, weekly, long, odd = CRON_SCRIPTS
    print("ODD", ascii(got[odd]["Content"]))
    assert got[daily]["Content"] == CRON_SCRIPTS[daily].decode()
    assert got[long]["Content"] == CRON_SCRIPTS[long][:10_000].decode()

    # one query reads CronScripts and Uploaded, so the server counts them together only
    def of_source(name: str) -> list[dict]:
        out = server_query(app, f"SELECT * FROM hunt_results(hunt_id='{first}', "
                           f"artifact='Linux.Sys.Crontab/{name}')")  # fmt: skip
        return [json.loads(x) for x in out.stdout.splitlines() if x.startswith("{")]

    counted = server_query(app, f"SELECT Flow.query_stats AS stats FROM "
                           f"hunt_flows(hunt_id='{first}')")  # fmt: skip
    (both,) = [q["result_rows"] for q in json.loads(counted.stdout)["stats"]
               if "Linux.Sys.Crontab/CronScripts" in q["names_with_response"]]  # fmt: skip
    scripts, uploaded = of_source("CronScripts"), of_source("Uploaded")
    print("CRON COUNT", both, len(scripts), len(uploaded), uploaded[:1] and sorted(uploaded[0]))
    assert len(scripts) + len(uploaded) == both
    page = adapter(tmp_path).results(first, "Linux.Sys.Crontab", source="CronScripts", limit=500)
    assert (len(page.rows), page.counted) == (len(scripts), "some"), page

    put_script(app, daily, b"#!/bin/sh\necho daily two\n")
    as_root(app, f"sleep 1 && touch {weekly}")
    settings = json.loads(config.read_text())

    def run(**changed) -> None:
        config.write_text(json.dumps({**settings, **changed}))
        done = subprocess.run(cycle, capture_output=True, text=True, check=False, timeout=300)
        assert done.returncode == 0, done.stderr

    run(hunt_interval_hours=0, collect_after_minutes=1440)
    state = json.loads((tmp_path / "data" / "state" / "hunts.json").read_text())
    (second,) = [h["hunt_id"] for h in state["hunts"] if h["hunt_id"] != first]

    def finished() -> bool:
        out = server_query(app, f"SELECT Flow.state AS state FROM hunt_flows(hunt_id='{second}')")
        return "FINISHED" in out.stdout

    wait_for(finished)
    run(collect_after_minutes=0)
    status = json.loads((tmp_path / "data" / "status" / "fleet.json").read_text())
    assert status["problems"] == [] and status["reading"] is None, status
    assert status["repair"] == {"to_read": 0, "given_up": {}}
    mark = json.loads((tmp_path / "data" / "state" / "marks" / f"{second}.json").read_text())
    assert mark["done"] is True and mark["missing"] == [] and mark["proves"] is True, mark
    print("MARK", mark)
    stats = server_query(
        app, f"SELECT Flow.artifacts_with_results AS names, Flow.query_stats AS stats FROM "
        f"hunt_flows(hunt_id='{second}')")  # fmt: skip
    for flow in map(json.loads, stats.stdout.splitlines()):
        print("NAMES", flow["names"])
        print("STATS", [(q["names_with_response"], q["result_rows"]) for q in flow["stats"]])

    sender = load("live_sender", CYCLE.with_name(f"{CYCLE.stem}_lake.py"))

    def items(hunt: str) -> Counter:
        data = (hunts / f"hunts-{hunt}.jsonl").read_bytes()
        rows, bad = sender.rows_of(hunt, data, lambda: bytes(32))
        assert bad == 0
        return Counter((r["artifact"], r["source"], r["path"], r["item"]) for r in rows)

    one, two = items(first), items(second)
    print("ROWS", sum(one.values()), sum(two.values()))
    new, gone = sorted(two - one), sorted(one - two)
    print("NEW", new)
    print("GONE", gone)
    assert [x[1:3] for x in new] == [("CronScripts", daily)] == [x[1:3] for x in gone]
    after = cron_scripts(hunts / f"hunts-{second}.jsonl")
    assert after[weekly]["Mtime"] != got[weekly]["Mtime"]


def read_a_real_hunt(tmp_path: Path, cycle: list[str], hunt: str) -> None:
    """The client of the contract's calls joined the cycle's hunt too; the cycle reads it."""
    app, config = tmp_path / "app", tmp_path / "etc" / "config.json"

    def flows() -> list[dict]:
        out = compose(app, "exec", "-T", MID, f"/bin/{MID}", "--api_config",
                      f"/etc/{MID}/hunt.api.config.yaml", "query",
                      f"SELECT Flow FROM hunt_flows(hunt_id='{hunt}')", "--format", "jsonl")  # fmt: skip
        return [json.loads(x)["Flow"] for x in out.stdout.splitlines() if x.startswith("{")]

    (flow,) = wait_for(lambda: [f for f in flows() if f.get("state") == "FINISHED"])
    listing = compose(app, "exec", "-T", MID, f"/bin/{MID}", "--api_config",
                      f"/etc/{MID}/hunt.api.config.yaml", "query",
                      f"SELECT create_time FROM hunts(hunt_id='{hunt}')", "--format", "jsonl")  # fmt: skip
    made = json.loads(listing.stdout.splitlines()[0])["create_time"] / 1e6
    started = datetime.fromtimestamp(made, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    said: dict[str, int] = {}
    for q in flow["query_stats"]:
        if len(q["names_with_response"]) == 1:
            name = q["names_with_response"][0]
            said[name] = said.get(name, 0) + q["result_rows"]
    listed = {
        f"{a['name']}/{s}" if s else a["name"]
        for a in catalog_doc()["artifacts"]
        for s in a.get("sources") or [""]
    }
    said = {k: v for k, v in said.items() if k in listed and v}
    print("NAMES", flow["artifacts_with_results"])
    print("STATS", [(q["names_with_response"], q["result_rows"]) for q in flow["query_stats"]])
    # the sources of a query that names several have no count of their own
    shared = {n for q in flow["query_stats"] if len(q["names_with_response"]) > 1
              for n in q["names_with_response"]}  # fmt: skip
    assert any("/" in k for k in said), flow["artifacts_with_results"]  # a source with rows
    print("SERVER SAYS", said)

    config.write_text(json.dumps({**json.loads(config.read_text()), "collect_after_minutes": 0}))
    out = tmp_path / "data" / "results" / "hunts" / f"hunts-{hunt}.jsonl"
    mark = tmp_path / "data" / "state" / "marks" / f"{hunt}.json"

    def read() -> dict[str, int]:
        done = subprocess.run(cycle, capture_output=True, text=True, check=False, timeout=300)
        assert done.returncode == 0, done.stderr
        status = json.loads((tmp_path / "data" / "status" / "fleet.json").read_text())
        assert status["problems"] == [] and status["reading"] is None
        assert status["repair"] == {"to_read": 0, "given_up": {}}
        clients = status["hunt_clients"][hunt]
        assert (clients["finished"], clients["error"], clients["unfinished"]) == (1, 0, 0)
        assert json.loads(mark.read_text())["missing"] == []
        got: dict[str, int] = {}
        for r in map(json.loads, out.read_text().splitlines()):
            assert r["hunt_started"] == started, r
            name = f"{r['artifact']}/{r['source']}" if r["source"] else r["artifact"]
            got[name] = got.get(name, 0) + 1
        print("READ", got)
        assert set(got) - set(said) <= shared, got
        return {k: v for k, v in got.items() if k in said}

    assert read() == said
    # the contract reads the sources of the same hunt through the same function
    for name, n in said.items():
        if "/" in name:
            artifact, source = name.split("/")
            page = adapter(tmp_path).results(hunt, artifact, source=source, limit=500)
            print(f"API {name} of {n}: {page.rows[:1]}")
            assert {r.source for r in page.rows} == {source}, page
            assert len(page.rows) == n or page.next_offset == len(page.rows)
    # as the earlier code left it: the sources' rows gone, no mark: read again, and only once
    kept = [x for x in out.read_text().splitlines() if not json.loads(x)["source"]]
    out.write_text("".join(x + "\n" for x in kept))
    mark.unlink()
    assert read() == said
    assert out.read_text().splitlines()[: len(kept)] == kept
    inode = out.stat().st_ino
    mark.unlink()
    assert read() == said and out.stat().st_ino == inode


def test_the_role_converges_on_the_real_image_and_the_start_guard_keeps_the_authority(tmp_path):
    bind = socket.gethostbyname("localhost")
    (tmp_path / "bin").mkdir()
    sc = fake(
        tmp_path / "bin" / "systemctl",
        "import sys\nsys.exit(0 if sys.argv[1] != 'is-enabled' else 3)\n",
    )
    (tmp_path / "units").mkdir()
    v = {
        f"{SP}logical_id": "endpoint-forensics",
        f"{SP}frontend_hostname": "localhost",
        "ansible_host": bind,
        f"{SP}dir": str(tmp_path / "app"),
        f"{SP}data_root": str(tmp_path / "data"),
        f"{SP}owner": USER,
        f"{SP}group": GROUP,
        f"{SP}uid": os.getuid(),
        f"{SP}gid": os.getgid(),
        f"{SP}client_config_group": GROUP,
        f"{SP}results_group": GROUP,
        f"{SP}frontend_port": free_port(),
        f"{SP}gui_port": free_port(),
        f"{SP}unit_dir": str(tmp_path / "units"),
        f"{SP}systemctl_cli": sc,
        f"{SP}last_run_dir": str(tmp_path / "last-run"),
        f"{SP}last_run_group": GROUP,
        f"{SP}last_run_writer": str(tmp_path / "libexec" / "hnx-last-run"),
        f"{SP}script": str(tmp_path / "libexec" / "cycle"),
        f"{SP}check_script": str(tmp_path / "libexec" / "check"),
        f"{SP}config_dir": str(tmp_path / "etc"),
        f"{SP}config_file": str(tmp_path / "etc" / "config.json"),
        f"{SP}catalog_file": str(tmp_path / "etc" / "catalog.yml"),
    }
    env = {env_for(ref("admin-password")): PASSWORD}
    try:
        r = run_role(tmp_path, str(SERVER), "main", v, env=env)
        assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1000:]
        etc = tmp_path / "data" / "etc"
        before = sha(etc / "server.config.yaml")
        h = run_role(tmp_path, str(SERVER), "health", v, env=env)
        assert h.returncode == 0, h.stdout[-3000:] + h.stderr[-1000:]
        # the cycle, on the real server: the fleet is read, one hunt over the allow-list is started
        cycle = [
            str(tmp_path / "libexec" / "cycle"),
            "--config",
            str(tmp_path / "etc" / "config.json"),
            "cycle",
        ]
        done = subprocess.run(cycle, capture_output=True, text=True, check=False, timeout=300)
        assert done.returncode == 0, done.stderr
        status = json.loads((tmp_path / "data" / "status" / "fleet.json").read_text())
        assert (
            status["service_up"] is True
            and status["problems"] == []
            and status["clients_total"] == 0
        )
        (hunt,) = json.loads((tmp_path / "data" / "state" / "hunts.json").read_text())["hunts"]
        assert hunt["hunt_id"].startswith("H.") and hunt["collected"] is False
        assert (
            subprocess.run(
                cycle, capture_output=True, text=True, check=False, timeout=300
            ).returncode
            == 0
        )
        assert (
            len(json.loads((tmp_path / "data" / "state" / "hunts.json").read_text())["hunts"]) == 1
        )
        # the principal holds exactly the allow-list's permissions, in the real server
        want = {p.lower() for p in catalog_doc()["principal"]["permissions"]}
        out = compose(tmp_path / "app", "exec", "-T", MID, f"/bin/{MID}", "--config",
                      f"/etc/{MID}/server.config.yaml", "acl", "show", "hnx-hunt")  # fmt: skip
        assert {
            k for k, x in json.loads(out.stdout.strip().splitlines()[-1]).items() if x is True
        } == want
        for path, data in CRON_SCRIPTS.items():
            put_script(tmp_path / "app", path, data)  # before the client runs its first hunt
        check_the_log(tmp_path / "app")
        contract_calls(tmp_path)
        read_a_real_hunt(tmp_path, cycle, hunt["hunt_id"])
        a_second_hunt(tmp_path, cycle, hunt["hunt_id"])
        # restart and recreate: the guard keeps the configuration and its authority
        assert compose(tmp_path / "app", "restart", MID).returncode == 0
        assert compose(tmp_path / "app", "up", "-d", "--force-recreate").returncode == 0
        wait_healthy(tmp_path / "app")
        again = run_role(tmp_path, str(SERVER), "health", v, env=env)
        assert again.returncode == 0, again.stdout[-3000:]
        assert sha(etc / "server.config.yaml") == before
        # the control: the image's own entrypoint on the same volume rotates the authority
        image = server_defaults()[f"{SP}image"]
        stock = subprocess.run(
            ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL",
             "-e", f"{MID.upper()}_NO_INITIALIZE=1", "-e", f"{MID.upper()}_HOSTNAME=localhost",
             "-v", f"{etc}:/etc/{MID}", "-v", f"{tmp_path / 'data' / 'datastore'}:/datastore",
             "--entrypoint", "/bin/sh", image, "-c",
             f"/bin/{MID} query -f /bin/init.vql >/dev/null 2>&1; echo done"],
            capture_output=True, text=True, check=False, timeout=120,
        )  # fmt: skip
        assert stock.returncode == 0
        assert (
            sha(etc / "server.config.yaml") != before
        )  # which is what the guard exists to prevent
    finally:
        compose(tmp_path / "app", "down", "-v")
