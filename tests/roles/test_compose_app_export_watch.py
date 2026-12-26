# SPDX-License-Identifier: Apache-2.0
"""The export watch of compose_app (ADR-0008 decision 2): the age report and the load into a throwaway
database, against a fake ``docker``, and the role's task on localhost."""

from __future__ import annotations

import collections
import grp
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest
from rolerun import calls, fake, logging_fake, run_role

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible/roles/compose_app/files/hnx-export-watch.py"
REF = "example.com/postgres:17.1@sha256:" + "0" * 64
NOW = 1_800_000_000.0


Usage = collections.namedtuple("Usage", "total used free")


def load():
    spec = importlib.util.spec_from_file_location("hnx_export_watch", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # a roomy disk, whatever this machine has
    mod.disk = lambda path: Usage(1 << 40, 0, 1 << 39)
    return mod


# A fake docker: MODE names what goes wrong; every call is logged.
DOCKER = r"""
import json, os, sys
a = sys.argv[1:]
open(LOG, "a").write(json.dumps(a) + "\n")
mode = open(MODE).read() if os.path.exists(MODE) else ""
cmd = " ".join(a)
if a[:2] == ["image", "inspect"]:
    sys.exit(1 if mode == "noimage" else 0)
if "--entrypoint id" in cmd:
    print(0 if mode == "rootuser" else os.getuid() if a[-2] == "-u" else os.getgid()); sys.exit(0)
if "pg_isready" in a:
    sys.exit(1 if mode == "dead" else 0)
if a[0] == "run" and "awk" in cmd:
    sys.stdin.buffer.read()
    if mode == "readcut":
        sys.stderr.write("pg_restore: error: could not read from input file: end of file\n"); print("end"); sys.exit(1)
    if mode == "readkilled":
        sys.exit(137)
    o = "%d\tCOPY public.orders (id) FROM stdin;"; u = "%d\tCOPY public.users (id) FROM stdin;"
    lines = {"readnoawk": [], "readawkdies": [], "readopen": ["open"], "readmissing": [u % 40], "readfew": [o % 50, u % 30]}.get(mode, [o % 51, u % 40])
    print("\n".join(lines + ([] if mode in ("readnoawk", "readawkdies") else ["end"]))); sys.exit(141 if mode == "readawkdies" else 0)
if "awk" in cmd:
    sys.stdin.buffer.read()
    print({"queue": "none", "askfails": ""}.get(mode, "data")); sys.exit(0)
if a[0] == "ps":
    print("abc123" if mode == "leftcontainer" else ""); sys.exit(0)
if "pg_restore" in a and mode in ("nospace", "killed", "restart", "dead", "locks"):
    sys.stderr.write({"nospace": "pg_restore: error: could not write: No space left on device\n",
                      "killed": "", "restart": "Error response from daemon: container is not running\n",
                      "dead": "pg_restore: error: something\n", "locks": "ERROR: out of shared memory\n"}[mode])
    sys.exit(137 if mode == "killed" else 1)
if "pg_restore" in a and mode == "slowfill":
    import time
    time.sleep(5)
if a[0] == "run" and mode == "norun":
    sys.stderr.write("docker: error: cannot start\n"); sys.exit(125)
if "initdb" in cmd and mode == "noinit":
    sys.stderr.write("initdb: error: no\n"); sys.exit(1)
if "pg_restore" in a:
    sys.stdin.buffer.read()
    if mode == "badrestore":
        sys.stderr.write('pg_restore: error: could not read\nCONTEXT: a row with words\n'); sys.exit(1)
if "psql" in a:
    answers = {"queue": "public.orders|0\npublic.users|40", "askfails": "public.orders|0\npublic.users|40", "empty": "", "emptied": "public.orders|0\npublic.users|40", "short": "public.users|40", "lost": "public.orders|50\npublic.users|30"}
    print(answers.get(mode, "public.orders|51\npublic.users|40"))
if a[0] == "rm":
    if mode == "stuck":
        sys.stderr.write("Error: cannot remove\n"); sys.exit(1)
"""

RECORDED = {"public.orders": 51, "public.users": 40}


def export(tmp_path, created="2027-01-15T08:00:00Z", fingerprint=RECORDED, engine="postgres"):
    out = tmp_path / "exports" / "app"
    (out / "db").mkdir(parents=True)
    (out / "db" / "appdb.dump").write_bytes(b"PGDMP" + b"x" * 10)
    (out / "db" / "postgres.dump").write_bytes(b"PGDMP")
    dumps = {
        "appdb.dump": {"engine_version": "17.1 (Debian)", "fingerprint": fingerprint},
        "postgres.dump": {"engine_version": "17.1", "fingerprint": {}},
        "globals.sql": {"engine_version": "17.1"},
    }
    doc = {
        "created": created,
        "images": {"db": REF},
        "jobs": {
            "db": {"engine": engine, "files": ["appdb.dump", "postgres.dump"], "dumps": dumps}
        },
    }
    (out / "manifest.json").write_text(json.dumps(doc))
    jobs = tmp_path / "job-list.json"
    jobs.write_text(
        json.dumps({"jobs": [{"service": "db", "engine": engine}], "images": {"db": REF}})
    )
    jobs.chmod(0o600)
    return out


@pytest.fixture
def env(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    body = DOCKER.replace("LOG", repr(str(tmp_path / "docker.log")))
    fake(bindir / "docker", body.replace("MODE", repr(str(tmp_path / "mode"))))
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    return tmp_path


def config(tmp_path, *items):
    doc = {
        "guest": "g1",
        "exports": list(items),
        "textfile": str(tmp_path / "textfile" / "hnx_exports.prom"),
        "state": str(tmp_path / "state" / "state.json"),
        "scratch": str(tmp_path / "state" / "scratch"),
    }
    path = tmp_path / "config.json"
    path.write_text(json.dumps(doc))
    return path


def watched(out, name="app"):
    return {"name": name, "dir": str(out), "job_list": str(out.parents[1] / "job-list.json")}


def item(out, name="app", **limits):
    return {**watched(out, name), "load": limits or True}


def run_load(mod, env, cfg, at=NOW):
    return mod.load(mod.load_config(str(cfg)), at)


def state(env):
    return json.loads((env / "state" / "state.json").read_text())


def samples(env):
    text = (env / "textfile" / "hnx_exports.prom").read_text()
    return dict(line.rsplit(" ", 1) for line in text.splitlines())


def docker_calls(env):
    return [json.loads(line) for line in (env / "docker.log").read_text().splitlines()]


def test_a_load_counts_tables_and_rows_in_a_container_with_no_network(env):
    mod = load()
    cfg = config(env, item(export(env), memory="1g", cpus=1))
    assert run_load(mod, env, cfg) == 0
    got = state(env)["app"]
    assert (got["result"], got["tables"], got["rows"], got["recorded_rows"]) == ("ok", 2, 91, 91)
    run = next(c for c in docker_calls(env) if c[0] == "run" and "-d" in c)
    for flag, value in (
        ("--network", "none"),
        ("--pull", "never"),
        ("--memory", "1g"),
        ("--cap-drop", "ALL"),
    ):
        assert run[run.index(flag) + 1] == value
    assert "--read-only" in run and REF in run
    # the empty maintenance database is not loaded; the dump of the application is, once
    assert sum("pg_restore" in c for c in docker_calls(env)) == 1
    assert docker_calls(env)[-1][0] == "rm" and not (env / "state" / "scratch").exists()


@pytest.mark.parametrize(
    "mode,reason",
    [
        ("badrestore", "pg_restore exit 1: pg_restore: error: could not read"),
        ("empty", "no table after the load"),
        ("emptied", "1 table(s) empty after the load, first public.orders"),
        ("lost", "80 rows after the load, 91 recorded"),
        ("short", "1 recorded table(s) missing, first public.orders"),
        ("stuck", ""),
    ],
)
def test_a_load_that_does_not_come_back_is_a_failure_with_its_reason(env, mode, reason):
    mod = load()
    cfg = config(env, item(export(env)))
    (env / "mode").write_text(mode)
    code = run_load(mod, env, cfg)
    got = state(env)["app"]
    if (
        mode == "stuck"
    ):  # the load verified; the leftover is said on stderr, not turned into a verdict
        assert got["result"] == "ok"
        return
    assert code == 4 and got["result"] == "failed" and reason in got["reason"]
    assert "a row with words" not in got["reason"]
    assert not (env / "state" / "scratch").exists()


@pytest.mark.parametrize("mode", ["noimage", "norun", "noinit", "rootuser"])
def test_a_load_that_cannot_be_tried_is_not_measured_and_never_ok(env, mode):
    mod = load()
    cfg = config(env, item(export(env)))
    (env / "mode").write_text(mode)
    assert run_load(mod, env, cfg) == 3
    assert state(env)["app"]["result"] == "unmeasured"
    mod.report(mod.load_config(str(cfg)), NOW)
    assert samples(env)['hnx_export_load_result{guest="g1",export="app"}'] == "-1"


def test_a_failure_stands_until_a_load_verifies(env):
    mod = load()
    cfg = config(env, item(export(env)))
    (env / "mode").write_text("badrestore")
    run_load(mod, env, cfg)
    (env / "mode").write_text("noimage")
    run_load(mod, env, cfg, NOW + 86400)
    mod.report(mod.load_config(str(cfg)), NOW + 86400)
    assert samples(env)['hnx_export_load_result{guest="g1",export="app"}'] == "0"
    (env / "mode").write_text("")
    assert run_load(mod, env, cfg, NOW + 2 * 86400) == 0
    mod.report(mod.load_config(str(cfg)), NOW + 2 * 86400)
    assert samples(env)['hnx_export_load_result{guest="g1",export="app"}'] == "1"
    # an ok verdict older than the rhythm allows is no longer a measurement
    mod.report(mod.load_config(str(cfg)), NOW + 6 * 86400)
    assert samples(env)['hnx_export_load_result{guest="g1",export="app"}'] == "-1"


def test_the_longest_untried_export_is_next_and_each_has_its_own_rhythm(env):
    mod = load()
    out = export(env)
    cfg = mod.load_config(
        str(config(env, item(out, "a"), item(out, "b", every_days=7), watched(out, "c")))
    )
    assert mod.due(cfg, {}, NOW)["name"] == "a"
    ok = {"result": "ok", "at": NOW}
    assert mod.due(cfg, {"a": ok}, NOW + 100)["name"] == "b"
    both = {"a": ok, "b": ok}
    assert mod.due(cfg, both, NOW + 100) is None
    assert (
        mod.due(cfg, both, NOW + 86400 - 600)["name"] == "a"
    )  # the timer's random delay loses no day
    assert (
        mod.due(cfg, {"a": {"result": "ok", "at": NOW + 7 * 86400}, "b": ok}, NOW + 7 * 86400)[
            "name"
        ]
        == "b"
    )


def test_the_report_says_an_old_export_is_old_and_a_missing_one_is_not_there(env):
    mod = load()
    old = export(env, created="2026-01-01T00:00:00Z")
    cfg = config(env, watched(old), {**watched(old, "gone"), "dir": str(env / "nowhere")})
    assert mod.main(["--config", str(cfg), "report"]) == 0
    got = samples(env)
    assert got['hnx_export_present{guest="g1",export="app"}'] == "1"
    assert got['hnx_export_created_timestamp_seconds{guest="g1",export="app"}'] == "1767225600"
    assert got['hnx_export_present{guest="g1",export="gone"}'] == "0"
    assert 'hnx_export_created_timestamp_seconds{guest="g1",export="gone"}' not in got
    assert (env / "textfile" / "hnx_exports.prom").stat().st_mode & 0o777 == 0o644


def test_an_export_with_no_database_table_recorded_fails(env):
    mod = load()
    cfg = config(env, item(export(env, fingerprint={})))
    assert run_load(mod, env, cfg) == 4
    assert "held no table" in state(env)["app"]["reason"]


@pytest.mark.parametrize(
    "bad",
    [
        {"name": "a b", "dir": "/x/y", "job_list": "/x/j"},
        {"name": "a", "dir": "relative", "job_list": "/x/j"},
        {"name": "a", "dir": "/x"},
        {"name": "a", "dir": "/x", "job_list": "/x/j", "load": {"memory": "lots"}},
        {"name": "a", "dir": "/x", "job_list": "/x/j", "load": {"every_days": 0}},
    ],
)
def test_a_config_the_script_does_not_understand_is_refused(env, bad):
    assert load().main(["--config", str(config(env, bad)), "report"]) == 2


def present(env, cfg, at=NOW):
    mod = load()
    mod.report(mod.load_config(str(cfg)), at)
    got = samples(env)
    key = '{guest="g1",export="app"}'
    return got.get("hnx_export_present" + key), got.get(
        "hnx_export_created_timestamp_seconds" + key
    )


def rewrite(out, change):
    doc = json.loads((out / "manifest.json").read_text())
    change(doc)
    (out / "manifest.json").write_text(json.dumps(doc))


def test_a_job_the_last_run_could_not_take_makes_the_export_as_old_as_its_last_copy(env):
    out = export(env)
    cfg = config(env, watched(out))
    rewrite(out, lambda d: d["jobs"]["db"].update(stale=True))
    os.utime(out / "db", (1000, 1000))
    assert present(env, cfg) == ("1", "1000")


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["jobs"].pop("db"),  # never taken: a new manifest without it
        lambda d: d.update(created="2999-01-01T00:00:00Z"),  # ahead of the clock
    ],
)
def test_an_export_that_misses_a_job_or_comes_from_the_future_is_not_there(env, change):
    out = export(env)
    rewrite(out, change)
    assert present(env, config(env, watched(out))) == ("0", None)


def waits(env, cfg, at):
    """What the report says of the export's first copy; it is never counted as there."""
    assert present(env, cfg, at)[0] == "0"
    return samples(env).get('hnx_export_waits_for_first_copy{guest="g1",export="app"}')


def list_changed(env, at, *more):
    """The job list with these parts beside ``db``, last written at ``at``."""
    path = env / "job-list.json"
    doc = json.loads(path.read_text())
    doc["jobs"] += [{"service": name, "engine": "tree"} for name in more]
    path.write_text(json.dumps(doc))
    os.utime(path, (at, at))


def test_a_part_added_after_the_last_run_waits_for_the_next_one_and_no_longer(env):
    out = export(env)  # made at NOW
    cfg = config(env, watched(out))
    list_changed(env, NOW + 3600, "files")
    assert waits(env, cfg, NOW + 7200) == "1"
    assert waits(env, cfg, NOW + 3600 + 26 * 3600) == "1"
    assert waits(env, cfg, NOW + 3601 + 26 * 3600) is None  # the daily run did not bring it
    assert waits(env, cfg, NOW - 7200) is None  # a list dated ahead of the clock


@pytest.mark.parametrize(
    "fault",
    [
        lambda out: rewrite(out, lambda d: d.update(created="2027-01-15T09:30:00Z")),
        lambda out: (out / "db" / "appdb.dump").write_bytes(b""),
        lambda out: (out / "manifest.json").write_text("[]"),
        lambda out: (out / "manifest.json").unlink(),
    ],
    ids=["a later run missed it", "another part is damaged", "no manifest", "manifest gone"],
)
def test_any_other_fault_beside_a_new_part_does_not_wait(env, fault):
    out = export(env)
    list_changed(env, NOW + 3600, "files")
    fault(out)
    assert waits(env, config(env, watched(out)), NOW + 7200) is None


def test_a_changed_list_without_a_new_part_excuses_nothing(env):
    out = export(env)
    list_changed(env, NOW + 3600)
    (out / "db" / "appdb.dump").unlink()
    assert waits(env, config(env, watched(out)), NOW + 7200) is None


@pytest.mark.parametrize("folder", [False, True])
def test_an_export_that_is_itself_new_waits_for_its_first_run(env, folder):
    out = export(env)
    list_changed(env, NOW + 3600)
    new = env / "exports" / "new"
    if folder:
        new.mkdir()
    cfg = config(env, {**watched(out), "dir": str(new)})
    assert waits(env, cfg, NOW + 7200) == "1"
    assert waits(env, cfg, NOW + 3601 + 26 * 3600) is None


def test_without_its_own_job_list_an_export_is_not_reported_at_all(env):
    out = export(env)
    (env / "job-list.json").chmod(0o666)  # anybody could write it: not root's word
    assert present(env, config(env, watched(out))) == (None, None)


def test_the_export_s_own_manifest_chooses_no_path_no_image_and_no_link_is_followed(env):
    mod = load()
    out = export(env)
    cfg = config(env, item(out))
    rewrite(out, lambda d: d.update(images={"db": "evil@sha256:" + "1" * 64}))
    assert run_load(mod, env, cfg) == 0
    assert not any("evil" in word for call in docker_calls(env) for word in call)
    (out / "db" / "appdb.dump").unlink()
    (out / "db" / "appdb.dump").symlink_to("/etc/hostname")
    assert run_load(mod, env, cfg, NOW + 86400) == 4
    assert "not a readable file" in state(env)["app"]["reason"]
    (out / "manifest.json").unlink()
    os.mkfifo(out / "manifest.json")  # must not hang the report
    assert present(env, cfg) == ("0", None)


def test_counts_that_were_never_recorded_are_not_measured_and_an_empty_side_table_is_fine(env):
    mod = load()
    out = export(env)
    cfg = config(env, item(out))
    rewrite(out, lambda d: d["jobs"]["db"]["dumps"]["appdb.dump"].pop("fingerprint"))
    assert run_load(mod, env, cfg) == 3
    mod.compare("q", {"public.t": 0}, {"public.t": 0})


def test_something_unforeseen_is_not_measured_and_does_not_leave_the_old_ok_standing(env):
    mod = load()
    out = export(env)
    cfg = config(env, item(out))
    assert run_load(mod, env, cfg) == 0
    rewrite(out, lambda d: d["jobs"]["db"]["dumps"].update({"a.dump": None}))
    assert run_load(mod, env, cfg, NOW + 86400) == 3
    mod.report(mod.load_config(str(cfg)), NOW + 86400)
    assert samples(env)['hnx_export_load_result{guest="g1",export="app"}'] == "-1"


def role_vars(tmp_path, items):
    group = grp.getgrgid(os.getgid()).gr_name
    (tmp_path / "textfile").mkdir(exist_ok=True)
    (tmp_path / "units").mkdir(exist_ok=True)
    return {
        "compose_app_name": "watch",
        "compose_app_export_watch_list": items,
        "compose_app_export_watch_guest": "g1",
        "compose_app_export_watch_script": str(tmp_path / "libexec" / "hnx-export-watch"),
        "compose_app_export_watch_config": str(tmp_path / "etc" / "export-watch.json"),
        "compose_app_export_watch_state_dir": str(tmp_path / "watch-state"),
        "compose_app_export_watch_textfile_dir": str(tmp_path / "textfile"),
        "compose_app_root_owner": os.getenv("USER") or "root",
        "compose_app_root_group": group,
        "compose_app_unit_dir": str(tmp_path / "units"),
        "compose_app_systemctl_cli": logging_fake(tmp_path, "systemctl", out="disabled\n"),
        "compose_app_export_last_run_dir": str(tmp_path / "last-run"),
        "compose_app_export_last_run_group": group,
        "compose_app_export_last_run_writer": str(tmp_path / "libexec" / "hnx-last-run"),
    }


def test_the_role_installs_the_report_and_the_load_only_where_a_load_is_wanted(tmp_path):
    both = [
        {"name": "app", "dir": "/var/lib/x/export/db", "job_list": "/opt/x/jobs.json", "load": True}
    ]
    r = run_role(tmp_path, "compose_app", "export_watch", role_vars(tmp_path, both))
    assert r.returncode == 0, r.stdout + r.stderr
    units = sorted(p.name for p in (tmp_path / "units").iterdir())
    assert units == [
        f"hnx-export-watch-{j}.{k}" for j in ("load", "report") for k in ("service", "timer")
    ]
    assert any("enable --now hnx-export-watch-load.timer" in c for c in calls(tmp_path))
    written = json.loads((tmp_path / "etc" / "export-watch.json").read_text())
    assert written["textfile"].endswith("/hnx_exports.prom") and written["exports"] == both
    assert load().load_config(str(tmp_path / "etc" / "export-watch.json"))


def test_the_role_refuses_a_host_whose_textfile_directory_is_not_there(tmp_path):
    v = role_vars(
        tmp_path, [{"name": "app", "dir": "/var/lib/x/export/db", "job_list": "/opt/x/jobs.json"}]
    )
    v["compose_app_export_watch_textfile_dir"] = str(tmp_path / "absent")
    r = run_role(tmp_path, "compose_app", "export_watch", v)
    assert r.returncode != 0 and "textfile collector" in r.stdout


@pytest.mark.parametrize("mode", ["nospace", "killed", "restart", "dead", "askfails", "locks"])
def test_a_load_the_machine_broke_is_not_tried_and_leaves_no_failure(env, mode):
    mod = load()
    cfg = config(env, item(export(env)))
    (env / "mode").write_text(mode)
    assert run_load(mod, env, cfg) == 3
    got = state(env)["app"]
    assert got["result"] == "unmeasured" and "verdict" not in got


def test_room_is_wanted_above_the_floor_and_a_filling_disk_stops_the_load(env):
    mod = load()
    cfg = config(env, item(export(env)))
    # 8 GiB free of 100: the dump fits, the fifth that stays free does not
    mod.disk = lambda path: Usage(100 << 30, 92 << 30, 8 << 30)
    assert run_load(mod, env, cfg) == 3
    assert "not enough room" in state(env)["app"]["reason"]
    looks = []

    def filling(path):
        looks.append(path)
        return Usage(100 << 30, 0, (50 << 30) if len(looks) == 1 else (1 << 30))

    mod.disk, mod.DISK_EVERY_S = filling, 0.2
    (env / "mode").write_text("slowfill")
    assert run_load(mod, env, cfg, NOW + 86400) == 3
    assert "the load was stopped" in state(env)["app"]["reason"]
    assert any(c[:2] == ["rm", "-f"] for c in docker_calls(env))


def test_a_leftover_is_removed_even_when_no_load_is_due_and_the_report_says_it(env):
    mod = load()
    cfg = config(env, item(export(env)))
    assert run_load(mod, env, cfg) == 0
    scratch = env / "state" / "scratch"
    scratch.mkdir()
    (env / "docker.log").unlink()
    mod.report(mod.load_config(str(cfg)), NOW)
    assert samples(env)['hnx_export_load_leftover{guest="g1"}'] == "1"
    assert run_load(mod, env, cfg, NOW + 60) == 0  # nothing due
    assert not scratch.exists() and docker_calls(env)[-1][0] == "rm"
    mod.report(mod.load_config(str(cfg)), NOW)
    assert samples(env)['hnx_export_load_leftover{guest="g1"}'] == "0"
    (env / "mode").write_text("leftcontainer")
    mod.report(mod.load_config(str(cfg)), NOW)
    assert samples(env)['hnx_export_load_leftover{guest="g1"}'] == "1"


def test_the_throwaway_server_is_started_small_and_without_durability(env):
    mod = load()
    cfg = config(env, item(export(env)))
    assert run_load(mod, env, cfg) == 0
    text = " ".join(word for call in docker_calls(env) for word in call)
    for setting in (
        "fsync=off", "synchronous_commit=off", "full_page_writes=off", "wal_level=minimal",
        "max_wal_senders=0", "max_wal_size=256MB", "shared_buffers=128MB", "work_mem=4MB",
        "maintenance_work_mem=64MB", "max_parallel_maintenance_workers=0",
        "max_parallel_workers_per_gather=0", "max_parallel_workers=0", "autovacuum=off", "jit=off",
        "max_connections=10", "max_locks_per_transaction=1024",
    ):  # fmt: skip
        assert f"-c {setting}" in text
    assert "--tmpfs /tmp:rw,size=64m" in text


def test_one_table_that_the_dump_itself_holds_empty_is_not_held_against_the_load(env):
    mod = load()
    cfg = config(env, item(export(env)))
    (env / "mode").write_text("queue")
    assert run_load(mod, env, cfg) == 0
    two = {"public.a": 20, "public.b": 20, "public.c": 500}
    with pytest.raises(mod.Failed, match="2 table"):
        mod.compare("q", {"public.a": 0, "public.b": 0, "public.c": 500}, two, lambda t: False)


def test_a_time_ahead_of_the_clock_is_never_believed(env):
    mod = load()
    cfg = config(env, item(export(env)))
    assert run_load(mod, env, cfg, NOW + 10 * 86400) == 0
    mod.report(mod.load_config(str(cfg)), NOW)
    assert samples(env)['hnx_export_load_result{guest="g1",export="app"}'] == "-1"
    assert mod.due(mod.load_config(str(cfg)), state(env), NOW)["name"] == "app"


@pytest.mark.parametrize("damage", ["unlink", "truncate", "directory", "nofiles"])
def test_a_file_the_manifest_names_has_to_be_there(env, damage):
    out = export(env)
    cfg = config(env, watched(out))
    target = out / "db" / "appdb.dump"
    if damage == "unlink":
        target.unlink()
    elif damage == "truncate":
        target.write_bytes(b"")
    elif damage == "directory":
        target.unlink()
        target.mkdir()
    else:
        rewrite(out, lambda d: d["jobs"]["db"].update(files=[]))
    assert present(env, cfg) == ("0", None)


def test_a_job_that_says_its_folder_was_empty_is_there(env):
    out = export(env)
    rewrite(out, lambda d: d["jobs"]["db"].update(files=[], note="holds no file"))
    assert present(env, config(env, watched(out)))[0] == "1"


def test_a_file_is_private_until_it_is_whole(tmp_path, monkeypatch):
    mod = load()
    seen = []
    real = mod.os.fchmod

    def fchmod(fd, mode):
        st = os.fstat(fd)
        seen.append((st.st_mode & 0o777, st.st_size, mode))
        real(fd, mode)

    monkeypatch.setattr(mod.os, "fchmod", fchmod)
    old = os.umask(0)
    try:
        mod.write_atomic(str(tmp_path / "x.prom"), "abc\n", 0o644)
    finally:
        os.umask(old)
    assert seen == [(0o600, 4, 0o644)]
    assert (tmp_path / "x.prom").stat().st_mode & 0o777 == 0o644


def test_two_writers_never_share_a_temporary_file(tmp_path, monkeypatch):
    mod = load()
    seen = []
    real = mod.os.replace
    monkeypatch.setattr(mod.os, "replace", lambda a, b: (seen.append(a), real(a, b)))
    mod.write_atomic(str(tmp_path / "x.prom"), "a\n", 0o644)
    assert seen == [str(tmp_path / f"x.prom.{os.getpid()}.tmp")]


def read_item(out):
    return item(out, mode="read")


def test_reading_an_archive_through_writes_nothing_and_says_it_was_not_loaded(env):
    mod = load()
    cfg = config(env, read_item(export(env)))
    mod.disk = lambda path: Usage(100 << 30, 99 << 30, 1 << 30)  # no room is needed
    assert run_load(mod, env, cfg) == 0
    got = state(env)["app"]
    assert (got["result"], got["tables"], got["rows"]) == ("ok", 2, 91)
    (run,) = [c for c in docker_calls(env) if c[0] == "run" and "--name" in c]
    for flag, value in (("--network", "none"), ("--log-driver", "none"), ("--memory", "2g")):
        assert run[run.index(flag) + 1] == value
    assert "--read-only" in run and "-d" not in run
    assert not {"-v", "--volume", "--mount", "--tmpfs"} & set(run)
    assert not any("initdb" in word for call in docker_calls(env) for word in call)
    assert not (env / "state" / "scratch").exists()
    mod.report(mod.load_config(str(cfg)), NOW)
    assert samples(env)['hnx_export_read_through_not_loaded{guest="g1",export="app"}'] == "1"


@pytest.mark.parametrize(
    "mode,code,reason",
    [
        ("readcut", 4, "could not read from input file"),
        ("readopen", 4, "ends inside a table"),
        ("readmissing", 4, "1 recorded table(s) missing, first public.orders"),
        ("readfew", 4, "80 rows after the load, 91 recorded"),
        ("readkilled", 3, "exit 137"),
    ],
)
def test_an_archive_that_is_not_whole_fails_and_a_killed_reader_is_not_measured(
    env, mode, code, reason
):
    mod = load()
    cfg = config(env, read_item(export(env)))
    (env / "mode").write_text(mode)
    assert run_load(mod, env, cfg) == code
    assert reason in state(env)["app"]["reason"]


@pytest.mark.parametrize(
    "stream,rc,want",
    [
        ('COPY public."Odd ""Name" (a, "b (c)") FROM stdin;\nCOPY x FROM stdin;\n2\n\\.\nCOPY s.e  FROM stdin;\n\\.\n',
         0, {'public.Odd "Name': 2, "s.e": 0}),
        ("COPY a.b (x) FROM stdin;\n1\n\\.\nCOPY a.b (x) FROM stdin;\n2\n\\.\n", 0, {"a.b": 2}),
        ("COPY public.t (a) FROM stdin;\n1\n", 1, None),
    ],
)  # fmt: skip
def test_the_row_counter_counts_blocks_and_keeps_pg_restore_s_exit_code(tmp_path, stream, rc, want):
    mod = load()
    (tmp_path / "stream").write_text(stream)
    fake(
        tmp_path / "pg_restore",
        f"import sys\nsys.stdout.write(open({str(tmp_path / 'stream')!r}).read())\nsys.exit({rc})",
    )
    env_ = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    proc = subprocess.run(
        ["sh", "-c", mod.READ], capture_output=True, text=True, env=env_, check=False
    )
    assert proc.returncode == rc
    assert proc.stdout.endswith("end\n")
    assert mod.parse_read(proc.stdout.removesuffix("end\n")) == want


def test_a_mode_that_is_not_known_is_refused(env):
    assert (
        load().main(["--config", str(config(env, item(export(env), mode="peek"))), "report"]) == 2
    )


@pytest.mark.parametrize("mode", ["readawkdies", "readnoawk"])
def test_a_row_counter_that_dies_is_not_the_dump_s_fault(env, mode):
    mod = load()
    cfg = config(env, read_item(export(env)))
    (env / "mode").write_text(mode)
    assert run_load(mod, env, cfg) == 3
    assert "the row counter did not finish" in state(env)["app"]["reason"]


def test_the_other_mode_s_verdict_is_no_proof_after_a_change(env):
    mod = load()
    out = export(env)
    assert run_load(mod, env, config(env, read_item(out))) == 0
    changed = mod.load_config(str(config(env, item(out, every_days=7))))
    mod.report(changed, NOW + 60)
    assert samples(env)['hnx_export_load_result{guest="g1",export="app"}'] == "-1"
    assert mod.due(changed, state(env), NOW + 60)["name"] == "app"
