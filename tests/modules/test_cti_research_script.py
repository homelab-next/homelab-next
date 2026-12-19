# SPDX-License-Identifier: Apache-2.0
"""The cti-research driver (modules/cti-research/roles/cti_research/files/hnx_cti_research.py)
against a local stand-in of the research service (tests/modules/cti_research_front.py): the
sign-in (once, a refusal never retried), the bounded run, each status and floor, the tags (by form,
no model), the query (public inputs only), the atomic record and last-run summary, the alert floor
(LL-676) and the ``validate`` and ``status`` commands."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from tests.modules.cti_research_front import Front

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "modules" / "cti-research" / "roles" / "cti_research"
SCRIPT = ROLE / "files" / "hnx_cti_research.py"
spec = importlib.util.spec_from_file_location("hnx_cti_research", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)  # type: ignore[union-attr]

URLS = "\n".join(f"- https://source{i}.example.com/post" for i in range(4))
GOOD = (
    "## Summary\n" + "Activity was reported against example networks. " * 40 + "\n"
    "## Who\nA group tracked as Example Group exploited CVE-2026-12345 and cve-2025-0001.\n"
    "Techniques: T1566, T1059.001 and the lookalike XT1566 or T12345 which are not ids.\n"
    "## Sources\n" + URLS + "\n"
)
COUNTRY = (
    "## Diplomatic\n" + "Talks were held and reported by several outlets. " * 3 + "\n"
    "## Information\nNot found.\n"
    "## Military\n### Posture\nExercises were reported in the region this month, per sources.\n"
    "## Economic\n\n"
    "## Financial\nnot found in the sources checked\n"
    "## Intelligence\n" + "A public assessment describes collection priorities. " * 2 + "\n"
    "## Law enforcement\nAn arrest was reported by a regional police agency, in public statements.\n"
    "## Sources\n" + URLS + "\n"
)


def report(text=GOOD, sources=()):
    return {"content": text, "sources": list(sources)}


def lists_and_prompts():
    lists = {}
    for n in ("cti", "dimefil"):
        doc = yaml.safe_load((ROLE / "files" / "sources" / f"{n}.yml").read_text())
        lists[n] = doc
    prompts = {p.stem: p.read_text() for p in sorted((ROLE / "files" / "prompts").glob("*.md"))}
    return lists, prompts


JOBS = {
    "weekly-brief": {
        "report_type": "brief", "subject": "Example Threat Landscape", "list": "cti",
        "template": "brief", "since_days": 7, "tlp": "green", "max_runtime_s": 60,
        "max_age_s": 3600, "min_report_chars": 300, "min_sources": 3,
    },
    "country": {
        "report_type": "brief", "subject": "Example Country", "list": "dimefil",
        "template": "country-brief", "since_days": 30, "max_runtime_s": 60,
        "max_age_s": 3600, "min_report_chars": 300, "min_sources": 3,
    },
}  # fmt: skip


def make_config(tmp: Path, front_url="", jobs=None, notify_url="", **settings):
    cfg = tmp / "cfg"
    (cfg / "sources").mkdir(parents=True, exist_ok=True)
    (cfg / "prompts").mkdir(exist_ok=True)
    lists, prompts = lists_and_prompts()
    for n, doc in lists.items():
        (cfg / "sources" / f"{n}.json").write_text(json.dumps(doc))
    for n, text in prompts.items():
        (cfg / "prompts" / f"{n}.md").write_text(text)
    (cfg / "jobs.json").write_text(
        json.dumps({"schema": mod.JOBS_SCHEMA, "jobs": JOBS if jobs is None else jobs})
    )
    (cfg / "settings.json").write_text(
        json.dumps(
            {
                "research_url": front_url,
                "notify_url": notify_url,
                "poll_interval_s": 0.01,
                **settings,
            }
        )
    )
    creds = tmp / "creds"
    creds.mkdir(exist_ok=True)
    (creds / "research-username").write_text("cti\n")
    (creds / "research-password").write_text("pw\n")
    return cfg


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "creds"))
    monkeypatch.delenv("HNX_RUN_ID", raising=False)
    monkeypatch.delenv("HNX_CTI_RESEARCH_NOTIFY_TOKEN", raising=False)
    return tmp_path


def run(tmp, job="weekly-brief", lane="real", extra=()):
    return mod.main(
        ["run", "--job", job, "--lane", lane, "--config-dir", str(tmp / "cfg"),
         "--data-root", str(tmp / "data"), *extra]
    )  # fmt: skip


def last(tmp, job="weekly-brief", lane="real"):
    return json.loads((tmp / "data" / lane / "state" / f"{job}.last.json").read_text())


def record(tmp, job="weekly-brief", lane="real"):
    return json.loads(Path(last(tmp, job, lane)["record"]).read_text())


# ----------------------------------------------------------------------------- statuses


def test_an_ok_run_signs_in_once_and_writes_the_record_and_the_summary(env):
    with Front(report=report(sources=[{"url": "https://a.example.com/x", "title": "A"}])) as f:
        make_config(env, f.url)
        assert run(env) == 0
        assert f.logins == 1
        assert f.start_bodies[0]["mode"] == "quick" and f.start_bodies[0]["iterations"] == 2
        assert f.terminated == []
    rec = record(env)
    assert rec["schema"] == "hnx-cti-research/1"
    assert rec["status"] == rec["research_status"] == "ok" and rec["alerts_failed"] == 0
    assert (rec["job"], rec["lane"], rec["report_type"], rec["tlp"]) == (
        "weekly-brief", "real", "brief", "green",
    )  # fmt: skip
    assert rec["report_sha256"] == hashlib.sha256(rec["report"].encode()).hexdigest()
    assert "https://source1.example.com/post" in [s["url"] for s in rec["sources"]]
    assert {"signin_s", "research_s", "research_id"} <= set(rec["engine"])
    summary = last(env)
    assert summary["status"] == "ok" and summary["alerts_failed"] == 0
    raw = Path(summary["record"]).read_bytes()
    assert summary["record_sha256"] == hashlib.sha256(raw).hexdigest()
    assert Path(summary["record"]).parent == env / "data" / "real" / "out" / "weekly-brief"
    assert not list((env / "data" / "real").rglob(".tmp-*"))


@pytest.mark.parametrize("code", [401, 429])
def test_a_refused_sign_in_is_never_retried_and_is_engine_unavailable(env, code):
    with Front(login_status=code, report=report()) as f:
        make_config(env, f.url)
        assert run(env) == 1
        assert f.logins == 1 and f.queries == []
    assert record(env)["status"] == "engine_unavailable"
    assert last(env)["status"] == "engine_unavailable"


def test_a_wrong_account_is_engine_unavailable(env):
    with Front(users={"cti": "other"}, report=report()) as f:
        make_config(env, f.url)
        assert run(env) == 1 and f.logins == 1
    assert record(env)["status"] == "engine_unavailable"


def test_no_service_configured_is_engine_unavailable(env):
    make_config(env, "")
    assert run(env) == 1
    assert record(env)["status"] == "engine_unavailable"


@pytest.mark.parametrize("marker", list(mod.ENGINE_ERROR_MARKERS))
def test_a_model_failure_marker_in_the_report_is_engine_error(env, marker):
    with Front(report=report(GOOD + f"\n{marker}\n")) as f:
        make_config(env, f.url)
        assert run(env) == 1
    assert record(env)["status"] == "engine_error"
    assert "success" not in last(env)["status"]


def test_a_marker_only_in_a_cited_source_is_not_an_error(env):
    src = [{"url": f"https://s{i}.example.com", "title": "invalid_api_key page"} for i in range(3)]
    with Front(report=report(GOOD, src)) as f:
        make_config(env, f.url)
        assert run(env) == 0


def test_a_short_report_is_empty_never_ok(env):
    with Front(report=report("## Summary\nNothing much.\n" + URLS)) as f:
        make_config(env, f.url)
        assert run(env) == 1
    rec = record(env)
    assert rec["status"] == "empty" and "shorter" in rec["why"]


def test_too_few_sources_is_empty(env):
    long = "## Summary\n" + "Activity was reported. " * 60
    with Front(report=report(long + "\nOne cite: https://only.example.com/a")) as f:
        make_config(env, f.url)
        assert run(env) == 1
    rec = record(env)
    assert rec["status"] == "empty" and "sources" in rec["why"]


def test_a_per_job_floor_overrides_the_default(env):
    jobs = {"weekly-brief": {**JOBS["weekly-brief"], "min_sources": 1, "min_report_chars": 10}}
    with Front(report=report("short text https://a.example.com")) as f:
        make_config(env, f.url, jobs=jobs)
        assert run(env) == 0


def test_a_research_that_does_not_finish_in_time_is_timeout_and_is_terminated(env):
    jobs = {"weekly-brief": {**JOBS["weekly-brief"], "max_runtime_s": 1}}
    with Front(statuses=("in_progress",), report=report()) as f:
        make_config(env, f.url, jobs=jobs)
        assert run(env) == 1
        assert f.terminated == ["r-1"] and f.logins == 1
    assert record(env)["status"] == "timeout"


def test_an_engine_that_ends_the_research_as_failed_is_engine_error(env):
    with Front(statuses=("in_progress", "failed"), report=report()) as f:
        make_config(env, f.url)
        assert run(env) == 1
    assert record(env)["status"] == "engine_error"


def test_a_start_refused_is_engine_unavailable(env):
    with Front(start_status=503, report=report()) as f:
        make_config(env, f.url)
        assert run(env) == 1 and f.logins == 1
    assert record(env)["status"] == "engine_unavailable"


def test_the_lane_writes_only_under_its_own_root(env):
    with Front(report=report()) as f:
        make_config(env, f.url)
        assert run(env, lane="shadow") == 0
    assert (env / "data" / "shadow" / "state" / "weekly-brief.last.json").exists()
    assert not (env / "data" / "real").exists()
    assert record(env, lane="shadow")["lane"] == "shadow"


def test_the_run_id_comes_from_the_dispatcher_environment_else_is_generated(env, monkeypatch):
    with Front(report=report()) as f:
        make_config(env, f.url)
        monkeypatch.setenv("HNX_RUN_ID", "disp-run:42")
        assert run(env) == 0
        assert last(env)["run_id"] == "disp-run:42"
        monkeypatch.setenv("HNX_RUN_ID", "../escape")
        assert run(env) == 0
        assert last(env)["run_id"] != "../escape" and re.match(
            r"^\d{8}T\d{6}Z-[0-9a-f]{8}\Z", last(env)["run_id"]
        )


def test_the_run_id_and_the_reader_come_from_the_dispatchers_run_file(env):
    reader = env / "reader"
    reader.write_text(
        '#!/bin/sh\n[ "$1 $3 $5 $7" = "--dir /d --instance weekly-brief-real" ] || true\n'
        'echo \'{"version": 2, "run_id": "from-run-file"}\'\n'
    )
    reader.chmod(0o755)
    refuse = env / "refuse"
    refuse.write_text("#!/bin/sh\nexit 1\n")
    refuse.chmod(0o755)
    with Front(report=report()) as f:
        make_config(env, f.url)
        extra = ["--dispatch-dir", "/d", "--dispatch-owner", "o"]
        assert run(env, extra=["--dispatch-reader", str(reader), *extra]) == 0
        assert last(env)["run_id"] == "from-run-file"
        # a refused run file is a refused run: nothing is started
        before = f.logins
        assert run(env, extra=["--dispatch-reader", str(refuse), *extra]) == 2
        assert f.logins == before


def test_the_instance_form_splits_into_job_and_lane(env):
    with Front(report=report()) as f:
        make_config(env, f.url)
        rc = mod.main(
            ["run", "--instance", "weekly-brief-shadow", "--config-dir", str(env / "cfg"),
             "--data-root", str(env / "data")]
        )  # fmt: skip
        assert rc == 0
    assert last(env, lane="shadow")["job"] == "weekly-brief"


def test_an_unknown_job_or_lane_is_refused_before_any_work(env):
    with Front(report=report()) as f:
        make_config(env, f.url)
        assert run(env, job="nope") == 2
        assert run(env, lane="staging") == 2
        assert f.logins == 0 and not (env / "data").exists()


# ----------------------------------------------------------------------------- tags


def test_tags_hold_only_ids_found_in_the_text_in_valid_form(env):
    with Front(report=report(GOOD, [{"url": f"https://s{i}.example.com"} for i in range(3)])) as f:
        make_config(env, f.url)
        run(env)
    tags = record(env)["tags"]
    assert tags["cve"] == ["CVE-2025-0001", "CVE-2026-12345"]
    assert tags["attack"] == ["T1059.001", "T1566"]
    assert tags["subject"] == "Example Threat Landscape"
    assert tags["report_type"] == "brief" and tags["tlp"] == "green"
    assert tags["dimefil"] == []  # a brief on a list with no dimefil scheme is never DIMEFIL-tagged


def test_dimefil_tags_come_from_headings_with_real_content_only(env):
    with Front(report=report(COUNTRY)) as f:
        make_config(env, f.url)
        assert run(env, job="country") == 0
    # information (not found), economic (empty), financial (not found ...) are not tagged; military
    # has its content under a sub-heading
    assert record(env, "country")["tags"]["dimefil"] == [
        "diplomatic", "military", "intelligence", "law-enforcement",
    ]  # fmt: skip
    assert record(env, "country")["tags"]["tlp"] == "amber"  # the default


def test_an_id_the_model_would_invent_is_never_added(env):
    text = GOOD.replace("CVE-2026-12345", "no cve here").replace("T1566", "none")
    with Front(report=report(text, [{"url": f"https://s{i}.example.com"} for i in range(3)])) as f:
        make_config(env, f.url)
        run(env)
    assert record(env)["tags"]["cve"] == ["CVE-2025-0001"]


# ----------------------------------------------------------------------------- the query


def _by_hand(template, job, doc, started):
    """The query as the design says it is: the template, the subject, one date, the entries."""
    since = (started - timedelta(days=job["since_days"])).strftime("%Y-%m-%d")
    where = lambda e: e.get("url") or e["domain"]  # noqa: E731
    if doc.get("scheme") == "dimefil":
        sources = "\n".join(
            f"{inst}:\n"
            + "\n".join(
                f"- {e['name']} ({where(e)}; {e['kind']})"
                for e in doc["entries"]
                if inst in e["instruments"]
            )
            for inst in mod.DIMEFIL
            if any(inst in e["instruments"] for e in doc["entries"])
        )
    else:
        sources = "\n".join(f"- {e['name']} ({where(e)}; {e['kind']})" for e in doc["entries"])
    return (
        template.replace("{subject}", job["subject"])
        .replace("{since}", since)
        .replace("{sources}", sources)
    )


def test_the_query_is_template_subject_date_and_list_entries_only(env):
    lists, prompts = lists_and_prompts()
    with Front(report=report()) as f:
        make_config(env, f.url)
        run(env)
        started = datetime.strptime(record(env)["started"], "%Y-%m-%dT%H:%M:%SZ")
        run(env, job="country")
        queries = list(f.queries)
    for q, jdoc in zip(queries, JOBS.values(), strict=True):
        assert q == _by_hand(prompts[jdoc["template"]], jdoc, lists[jdoc["list"]], started)
        assert "{subject}" not in q and "{since}" not in q and "{sources}" not in q
        assert not re.search(
            r"192\.1" + r"68|10\.\d+\.\d+\.\d+|/ho" + r"me/|\.local\b|hnx" + r"-|inventory", q
        )


def test_the_script_reads_no_inventory_or_host_list():
    tree = ast.parse(SCRIPT.read_text())
    for node in ast.walk(tree):  # drop the docstrings: they say what the script never does
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and ast.get_docstring(
            node
        ):
            node.body = node.body[1:] or [ast.Pass()]
    code = ast.unparse(tree)
    for needle in ("inventory", "hosts.yml", "services.yml", "/etc/hosts", "getent", "gethost"):
        assert needle not in code, needle
    # the only paths it opens come from its arguments (config and data directories) and the
    # credentials directory
    assert code.count("os.environ") >= 1


def test_a_placeholder_inside_a_subject_or_entry_is_not_expanded_again():
    doc = {"entries": [{"name": "Name {subject}", "url": "https://x.example.com", "kind": "k"}]}
    q = mod.build_query("S={subject} D={since} L={sources}", {"subject": "A {since} B"}, doc,
                        datetime(2026, 1, 8, tzinfo=UTC))  # fmt: skip
    assert q.startswith("S=A {since} B D=2026-01-01 L=- Name {subject}")


# ----------------------------------------------------------------------------- alerts (LL-676)


def test_a_refused_alert_fails_a_run_whose_research_was_ok(env):
    jobs = {"weekly-brief": {**JOBS["weekly-brief"], "alert_on": "always"}}
    with Front(report=report(), notify_status=403) as f:
        make_config(env, f.url, jobs=jobs, notify_url=f.url + "/notify")
        assert run(env) == 1
        assert len(f.alerts) == 1
    rec, summary = record(env), last(env)
    assert (
        rec["research_status"] == "ok" and rec["status"] == "failed" and rec["alerts_failed"] == 1
    )
    assert summary["status"] == "failed" and summary["alerts_failed"] == 1
    # the work was still done and recorded
    assert rec["report"]


def _closed_port_url() -> str:
    with socket.socket() as s:
        s.bind(("localhost", 0))
        port = s.getsockname()[1]
    return f"http://localhost:{port}/notify"


def test_an_unreachable_alert_service_is_counted_not_fatal(env):
    jobs = {"weekly-brief": {**JOBS["weekly-brief"], "alert_on": "always"}}
    with Front(report=report()) as f:
        make_config(env, f.url, jobs=jobs, notify_url=_closed_port_url())
        assert run(env) == 1
    assert last(env)["alerts_failed"] == 1 and record(env)["research_status"] == "ok"


def test_no_alert_configured_is_not_a_failure(env):
    jobs = {"weekly-brief": {**JOBS["weekly-brief"], "alert_on": "always"}}
    with Front(report=report()) as f:
        make_config(env, f.url, jobs=jobs, notify_url="")
        assert run(env) == 0
    assert last(env)["alerts_failed"] == 0


def test_an_ok_run_posts_no_alert_by_default_and_a_failure_posts_one_short_alert(env):
    with Front(report=report("tiny"), notify_status=200) as f:
        make_config(env, f.url, notify_url=f.url + "/notify")
        assert run(env) == 1
        assert len(f.alerts) == 1
        body = f.alerts[0]["body"]
        assert (
            body == "weekly-brief (real): empty"
        )  # job, lane and status; no subject, no report text
    with Front(report=report(), notify_status=200) as f:
        make_config(env, f.url, notify_url=f.url + "/notify")
        assert run(env) == 0 and f.alerts == []


def test_the_alert_carries_the_bearer_token_when_one_is_set(env, monkeypatch):
    monkeypatch.setenv("HNX_CTI_RESEARCH_NOTIFY_TOKEN", "tok-1")
    with Front(report=report("tiny"), notify_status=200) as f:
        make_config(env, f.url, notify_url=f.url + "/notify")
        run(env)
        assert f.alerts[0]["auth"] == "Bearer tok-1"
    assert "tok-1" not in json.dumps(record(env)) and "tok-1" not in json.dumps(last(env))


def test_a_failed_research_with_a_refused_alert_keeps_its_own_status(env):
    with Front(report=report("tiny"), notify_status=403) as f:
        make_config(env, f.url, notify_url=f.url + "/notify")
        assert run(env) == 1
    assert last(env)["status"] == "empty" and last(env)["alerts_failed"] == 1


# ----------------------------------------------------------------------------- files


def test_the_record_is_written_through_a_temp_file_in_the_same_directory(tmp_path, monkeypatch):
    seen = []
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (seen.append((a, b)), real(a, b))[1])
    target = tmp_path / "out" / "j" / "r.json"
    mod.write_atomic(str(target), b"{}")
    assert seen and os.path.dirname(seen[0][0]) == str(target.parent) and seen[0][1] == str(target)
    assert target.read_bytes() == b"{}" and oct(target.stat().st_mode & 0o777) == "0o600"
    assert [p.name for p in target.parent.iterdir()] == ["r.json"]


def test_a_failed_write_leaves_the_old_file_and_no_temp(tmp_path, monkeypatch):
    target = tmp_path / "d" / "r.json"
    mod.write_atomic(str(target), b"old")
    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(OSError("boom")))
    with pytest.raises(OSError):
        mod.write_atomic(str(target), b"new")
    assert target.read_bytes() == b"old" and [p.name for p in target.parent.iterdir()] == ["r.json"]


# ----------------------------------------------------------------------------- validate, status


def _cli(*a, env=None):
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), *a], capture_output=True, text=True, env=env
    )


def test_validate_accepts_the_shipped_lists_prompts_and_a_good_table(env):
    make_config(env, "http://x.invalid")
    r = _cli("validate", "--config-dir", str(env / "cfg"))
    assert r.returncode == 0, r.stderr
    doc = json.loads(r.stdout)
    assert (
        doc["ok"]
        and doc["jobs"] == ["country", "weekly-brief"]
        and doc["lists"] == ["cti", "dimefil"]
    )


@pytest.mark.parametrize(
    ("patch", "needle"),
    [
        ({"list": "missing"}, "source list 'missing'"),
        ({"template": "missing"}, "prompt template 'missing'"),
        ({"report_type": "profile"}, "unknown report type"),
        ({"tlp": "purple"}, "tlp must be"),
        ({"max_age_s": None}, "max_age_s"),
        ({"subject": "has {brace}"}, "brace"),
        ({"alert_on": "sometimes"}, "alert_on"),
    ],
)
def test_validate_refuses_a_job_that_names_a_missing_input(env, patch, needle):
    job = {**JOBS["weekly-brief"], **patch}
    job = {k: v for k, v in job.items() if v is not None}
    make_config(env, "http://x.invalid", jobs={"weekly-brief": job})
    r = _cli("validate", "--config-dir", str(env / "cfg"))
    assert r.returncode == 2 and needle in r.stderr, r.stderr


def test_validate_refuses_a_list_without_an_address_or_with_a_bad_instrument(env):
    make_config(env, "http://x.invalid")
    p = env / "cfg" / "sources" / "dimefil.json"
    doc = json.loads(p.read_text())
    doc["entries"][0] = {"name": "x", "kind": "k", "instruments": ["weather"]}
    p.write_text(json.dumps(doc))
    r = _cli("validate", "--config-dir", str(env / "cfg"))
    assert (
        r.returncode == 2 and "https url or a bare domain" in r.stderr and "instruments" in r.stderr
    )


def test_status_prints_each_jobs_summary_and_check_judges_it(env, capsys):
    with Front(report=report()) as f:
        make_config(env, f.url)
        assert run(env) == 0
    capsys.readouterr()
    args = [
        "status",
        "--config-dir",
        str(env / "cfg"),
        "--data-root",
        str(env / "data"),
        "--lane",
        "real",
    ]
    assert mod.main([*args, "--check"]) == 1  # the country job never ran
    out = json.loads(capsys.readouterr().out)
    rows = {r["job"]: r for r in out["jobs"]}
    assert rows["weekly-brief"]["ok"] and rows["weekly-brief"]["last"]["status"] == "ok"
    assert not rows["country"]["ok"] and rows["country"]["last"] is None
    assert mod.main([*args, "--check", "--allow-no-run"]) == 0
    capsys.readouterr()
    assert mod.main(args) == 0  # without --check the exit code is 0 and the JSON says it


def test_status_refuses_a_stale_failed_or_altered_record(env, capsys):
    with Front(report=report()) as f:
        make_config(env, f.url)
        run(env)
    capsys.readouterr()
    state = env / "data" / "real" / "state" / "weekly-brief.last.json"
    base = json.loads(state.read_text())
    args = ["status", "--config-dir", str(env / "cfg"), "--data-root", str(env / "data"),
            "--lane", "real", "--check", "--allow-no-run"]  # fmt: skip

    def verdict(**patch):
        state.write_text(json.dumps({**base, **patch}))
        rc = mod.main(args)
        out = json.loads(capsys.readouterr().out)
        row = next(r for r in out["jobs"] if r["job"] == "weekly-brief")
        return rc, row["why"]

    assert verdict() == (0, "")
    assert verdict(finished="2020-01-01T00:00:00Z")[0] == 1
    assert "old" in verdict(finished="2020-01-01T00:00:00Z")[1]
    assert verdict(status="engine_error")[0] == 1
    assert verdict(alerts_failed=1)[0] == 1
    assert verdict(record_sha256="0" * 64) == (1, "the record does not match its recorded hash")
    assert verdict(record=str(env / "gone.json")) == (1, "the record is missing")
