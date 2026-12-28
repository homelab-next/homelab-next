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
import ipaddress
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
CITED = " ".join(f"(https://source{i}.example.com/post)" for i in range(4)) + "\n"
GOOD = (
    "## Summary\n"
    + "Activity was reported against example networks. " * 40
    + "\n"
    + CITED
    + "## Who\nA group tracked as Example Group exploited CVE-2026-12345 and cve-2025-0001.\n"
    "Techniques: T1566, T1059.001 and the lookalike XT1566 or T12345 which are not ids.\n"
    "## Sources\n" + URLS + "\n"
)
COUNTRY = (
    "## Diplomatic\n"
    + "Talks were held and reported by several outlets. " * 3
    + "\n"
    + CITED
    + "## Information\nNot found.\n"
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
    jobs["weekly-brief"]["min_public_hosts"] = 1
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


def test_tags_name_what_the_report_says_not_what_its_source_list_or_links_hold():
    text = (
        "## Intelligence\n\nThe actor used **CVE-2026-12345** and T1566 [1]"
        "[2](https://news.example.com/zero-day-cve-2026-77777-t1190).\n\n"
        "## Sources\n\n[1] Exploit Public-Facing Application, T1190 (source nr: 1)\n"
        "   URL: https://attack.example.org/techniques/T1190/\n\n"
        "[2] CVE-2026-99999 explained (source nr: 2)\n   URL: https://example.net/CVE-2026-99999\n\n"
        "## Research Metrics\n- Search Iterations: 51\n"
    )
    tags = mod.make_tags(text, {"subject": "China", "report_type": "brief"}, {})
    assert (tags["cve"], tags["attack"]) == (["CVE-2026-12345"], ["T1566"])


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
    """The query as the design says it is: the template, the subject, one date, the entries, and
    the one fixed line about the library."""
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
    filled = (
        template.replace("{subject}", job["subject"])
        .replace("{since}", since)
        .replace("{sources}", sources)
    )
    return (
        f"{filled.rstrip()}\n\nLibrary documents are leads only: open the original page named in "
        "them and cite that page.\n"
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


# ----------------------------------------------------------------------------- what is cited

# the shape of a real run whose metasearch engines all refused: only encyclopaedia pages with a
# title that happens to match, and every section "not found" with a long explanation under it
STUBS = [
    {"url": f"https://en.wikipedia.org/wiki/{t}", "title": t}
    for t in ("Test", "Chinese", "Sanction", "China_trade", "Cyber")
]
HEADINGS = (
    "Diplomatic", "Information", "Military", "Economic", "Financial", "Intelligence",
    "Law enforcement",
)  # fmt: skip
NOTHING = "".join(
    f"## {h}\n\n**not found**\n\n" + "No source retrieved reports anything on this. [1] " * 8 + "\n"
    for h in HEADINGS
)


def web(*hosts):
    return [{"url": f"https://{h}/post", "title": h} for h in hosts]


def listed(sources):
    """The source list as the research service appends it to a report."""
    rows = "".join(
        f"[{n}] {x['title']} (source nr: {n})\n   URL: {x['url']}\n\n"
        for n, x in enumerate(sources, 1)
    )
    return "\n## Sources\n\n" + rows


def cite(*numbers):
    return "Talks were held and reported by several outlets " + "".join(f"[{n}]" for n in numbers)


THREE = web("a.example.com", "b.example.org", "c.example.net")
FOUND = "## Diplomatic\n" + (cite(1, 2, 3) + ". ") * 30 + "\n"


def run_country(env, body, sources, tail=None, **settings):
    text = body + (listed(sources) if tail is None else tail)
    with Front(report=report(text, sources)) as f:
        make_config(env, f.url, **settings)
        code = run(env, job="country")
    return code, record(env, job="country")


def test_a_report_that_cites_only_encyclopaedias_is_no_result(env):
    code, rec = run_country(env, FOUND, STUBS)
    assert code == 1
    assert rec["status"] == rec["research_status"] == "no-result"
    assert "encyclopaedias" in rec["why"]
    assert last(env, job="country")["status"] == "no-result"


def test_what_the_search_turned_up_but_nothing_cites_does_not_count(env):
    code, rec = run_country(env, FOUND, STUBS[:3] + THREE)
    assert code == 1 and rec["status"] == "no-result"
    assert "encyclopaedias" in rec["why"]


@pytest.mark.parametrize(
    "citation",
    ["[1, 2, 3]", "[1-3]", "[1\u20133]", "\u30101\u3011\u30102\u3011\u30103\u3011", "[1, 3][2]"],
)
def test_the_citation_forms_are_read(env, citation):
    code, rec = run_country(env, FOUND.replace("[1][2][3]", citation), THREE)
    assert code == 0, rec["why"]


@pytest.mark.parametrize(
    "opening",
    [
        "**not found**\n\n",
        "**Not found.** ",
        "Not found \u2014 ",
        "**Not found** in the provided sources. ",
        "- Not found in open sources for this period.\n",
        "### Detail\n\nNot found. ",
    ],
)
def test_a_not_found_section_with_a_long_explanation_holds_no_finding(env, opening):
    nothing = "".join(
        f"## {h}\n\n{opening}"
        + "No source retrieved reports anything on this [1][2][3]. " * 8
        + "\n"
        for h in HEADINGS
    )
    code, rec = run_country(env, nothing, THREE)
    assert code == 1 and rec["status"] == "no-result", rec["why"]
    assert rec["why"] == "every section of the report is not found"
    assert rec["tags"]["dimefil"] == []


@pytest.mark.parametrize(
    "section",
    [
        "Not found for exercises, but an arrest was reported [1].",
        "### Posture\n\nNot found.\n\n### Spending\n\nThe budget rose this year [1].",
        "### Posture\n\nExercises were reported in the region [1].",
    ],
)
def test_a_section_with_a_finding_beside_a_not_found_is_content(section):
    assert mod.has_content(section)


def test_one_section_with_findings_among_not_found_ones_is_ok(env):
    code, rec = run_country(env, FOUND + "## Information\n\nNot found.\n", THREE)
    assert code == 0 and rec["status"] == "ok", rec["why"]


def test_fewer_public_hosts_than_the_floor_is_no_result(env):
    two = web("a.example.com", "www.a.example.com", "b.example.org")
    code, rec = run_country(env, FOUND, two)
    assert code == 1 and rec["status"] == "no-result"
    assert rec["why"] == "fewer than 3 distinct public hosts cited"


def test_the_public_host_floor_is_a_setting(env):
    two = [*web("a.example.com", "b.example.org"), STUBS[0]]
    code, rec = run_country(env, FOUND, two, min_public_hosts=4)
    assert code == 1 and "fewer than 4" in rec["why"]
    code, rec = run_country(env, FOUND, two)
    assert code == 0, rec["why"]


@pytest.mark.parametrize(
    "label",
    [
        "## Sources",
        "## References",
        "## 8. Sources consulted",
        "#### Works Cited",
        "**Sources**",
        "**Sources:**",
        "Sources:",
        "## Bibliography (retrieved)",
    ],
)
def test_addresses_listed_under_a_sources_label_are_not_cited(env, label):
    rows = "".join(f"- {s['url']} [{n}]\n" for n, s in enumerate(THREE, 1))
    body = "## Diplomatic\n" + "Talks were held and reported widely [1]. " * 20 + "\n"
    code, rec = run_country(env, body + f"\n{label}\n\n{rows}", STUBS[:1], tail="")
    assert code == 1 and rec["status"] == "no-result", rec["why"]


def test_the_prose_goes_on_at_the_next_heading_after_a_section_s_own_sources():
    text = "## A\nx\n**Sources:**\n- https://a.example.com\n## B\nhttps://b.example.org\n"
    assert mod.cited_urls(text) == {"https://b.example.org"}


def test_a_list_address_quoted_from_the_query_is_not_a_finding(env):
    lists, _ = lists_and_prompts()
    quoted = [e["url"] for e in lists["dimefil"]["entries"] if e.get("url")][:4]
    body = FOUND + "Nothing was retrieved from " + " or ".join(quoted) + "\n"
    code, rec = run_country(env, body, STUBS)
    assert code == 1 and rec["status"] == "no-result"


# synthetic addresses of private ranges, written as numbers
SITE_IP = ipaddress.ip_address(0x0A010203)
SITE_NET = str(ipaddress.ip_network((0x0A010200, 24)))
OTHER_IP = ipaddress.ip_address(0xC0A80101)
SITE = {"private_domains": ["lab.example"], "private_networks": [SITE_NET]}


@pytest.mark.parametrize(
    "extra",
    [
        "/library/document/6f1c",
        "library://collection/private-notes",
        "file:///data/notes.pdf",
        "",
        "http://[2001:db8::1]/page",
        "http://localhost/x",
        "http://intranet/x",
        "http://wiki.invalid/x",
        "http://2130706433/x",
        f"http://{OTHER_IP}/page",
        "https://user@a.example.com/x",
        "https://notes.lab.example/x",
    ],
)
def test_a_source_the_service_lists_must_be_public(env, extra):
    sources = [*THREE, {"url": extra, "title": "Quarterly notes"}]
    code, rec = run_country(env, FOUND, sources, tail="", **SITE)
    assert code == 1
    assert rec["status"] == rec["research_status"] == "private-source"
    assert rec["why"].startswith("cited addresses that are not public http(s) addresses: 1")


@pytest.mark.parametrize(
    "entry",
    [
        "[4] Quarterly notes (source nr: 4)\n   URL: /library/document/6f1c",
        "[4] Notes (source nr: 4)\n   URL: file:///data/notes.pdf",
        f"[4] Panel (source nr: 4)\n   URL: http://{OTHER_IP}/",
        "[4] Notes (source nr: 4)\n   URL: https://d.example.com/x\n   Collection: private-notes",
    ],
)
def test_an_entry_of_the_appended_source_list_must_be_public(env, entry):
    """The service's own `sources` field leaves out what is not http: only the appended list has it."""
    code, rec = run_country(env, FOUND, THREE, tail=listed(THREE) + entry + "\n", **SITE)
    assert code == 1 and rec["status"] == "private-source", rec["why"]


@pytest.mark.parametrize(
    "line",
    [
        "See [the notes](/library/document/6f1c).",
        "[4] Quarterly notes - /library/document/6f1c/pdf",
        "Read at https://notes.lab.example/x today.",
        "Kept on notes.lab.example.",
        "https://web.archive.example.org/web/2024/https://notes.lab.example/x",
        f"Seen on http://{SITE_IP}/admin today.",
        f"The host {SITE_IP} answered.",
    ],
)
def test_something_of_the_site_s_own_anywhere_fails_the_run(env, line):
    code, rec = run_country(env, FOUND + line + "\n", THREE, **SITE)
    assert code == 1 and rec["status"] == "private-source", rec["why"]


@pytest.mark.parametrize(
    "line",
    [
        "URL: hxxp://evil[.]com/gate.php",
        "- **URL**: hxxps://bad[.]example/x",
        "URL: /wp-admin/admin-ajax.php",
        "https://www.example.com/library/document/guide-2",
        "The payload is obj[0](payload) in the sample.",
        "[x](hxxp://evil[.]com) and [mail](mailto:soc@example.com)",
        f"The router at http://{OTHER_IP}/cgi-bin is targeted.",
        "http://evil-update[.]example/gate.php",
        "http://localhost/v1 and http://abcdefgh.onion/",
        "https://a.example.com\u3002 |https://a.example.com|",
        "Not ours: notlab.example and lab.example.org.",
    ],
)
def test_what_a_report_writes_about_is_not_a_private_source(env, line):
    code, rec = run_country(env, FOUND + line + "\n", THREE, **SITE)
    assert code == 0, rec["why"]


def test_a_refusal_names_the_document_library_paths(env):
    body = FOUND + "See [a](/library/document/6f1c), [b](/library/document/7a2d) and "
    body += "[a again](/library/document/6f1c).\n"
    code, rec = run_country(env, body, THREE)
    assert code == 1 and rec["status"] == "private-source"
    assert rec["why"].endswith(
        ": 2 (no-source-entry 2); distinct document library paths among them: 2"
    ), rec["why"]


def test_the_service_s_failure_page_with_sources_is_not_ok(env):
    body = "# \u26a0\ufe0f Research Failed\n\n**What happened:** Request timed out.\n\n"
    body += "Help: https://github.com/x https://discord.gg/y https://www.reddit.com/r/z\n"
    body += "Check the model service and start the research again.\n" * 40
    code, rec = run_country(env, body, THREE)
    assert code == 1 and rec["status"] == "engine_error", rec["why"]


def test_a_sentence_naming_a_publisher_must_cite_it_and_is_only_marked(env):
    publishers = {"Example CERT": ["cert.example.org"]}
    cert = {"url": "https://www.cert.example.org/a", "title": "A"}
    other = {"url": "https://news.example.net/b", "title": "B"}
    body = (
        FOUND
        + "Example CERT warned of it [1]. Example CERT also said so. [[2]](https://news.example.net/b). "
    )
    body += "Example CERT and others agree [1][2]. The U.S. arm of Example CERT named it [2].\n"
    code, rec = run_country(env, body, [cert, other, *THREE], publishers=publishers)
    assert code == 0 and rec["status"] == "ok", rec["why"]
    assert rec["publisher_mismatch"] == {"sentences": 2, "backed": 1, "numbers": [2]}
    assert last(env, "country")["publisher_mismatch"] == rec["publisher_mismatch"]
    line = "1 citations name a publisher but lead to another site, please check: [2]"
    assert rec["attention"] == last(env, "country")["attention"] == line
    assert not rec["report"].startswith("1 citations")


def test_the_notice_lists_twenty_numbers_and_counts_the_rest():
    assert mod.publisher_notice([]) == ""
    line = mod.publisher_notice(list(range(1, 24)))
    assert line.startswith("23 citations ") and line.endswith("[19], [20] and 3 more")


def test_a_run_with_nothing_to_check_has_no_notice(env):
    code, rec = run_country(env, FOUND, THREE, publishers={"Example CERT": ["cert.example.org"]})
    assert code == 0 and "attention" not in rec and "attention" not in last(env, "country")


@pytest.mark.parametrize(
    ("text", "sentences", "numbers"),
    [
        ("Example CERT warned of it. [1] Example CERT also said so. [2] Done.", 1, [2]),
        ("Example CERT warned of it.[1] Example CERT also said so.[2]", 1, [2]),
        ("News reported it. [2] Example CERT is a team.", 0, []),
        ("Example CERT warned of it. [2] 2026 was bad.", 1, [2]),
        ("Example CERT warned of it. [2] npm was hit.", 1, [2]),
        ('Example CERT said "patch now." [2] News said x [1].', 1, [2]),
        ("**Example CERT warned.** [2] More text [1].", 1, [2]),
        ('News said "it is bad." [2] Example CERT is a team.', 0, []),
        ("It is old [2]. [Example CERT](https://cert.example.org/a) warned [1].", 0, []),
    ],
)
def test_a_citation_after_the_full_stop_stays_with_its_sentence(text, sentences, numbers):
    sources = (
        "[1] A\n   URL: https://cert.example.org/a\n[2] B\n   URL: https://news.example.net/b\n"
    )
    found = mod.publisher_mismatches(
        f"{text}\n\n## Sources\n\n{sources}", {"Example CERT": ["cert.example.org"]}
    )
    assert (found["sentences"], found["numbers"]) == (sentences, numbers)


def test_a_publisher_list_of_the_wrong_shape_is_refused(env):
    with Front(report=report()) as f:
        make_config(env, f.url, publishers={"Example CERT": "cert.example.org"})
        assert run(env) == 2 and f.queries == []


@pytest.mark.parametrize("domains", [None, [None], "cert.example.org"])
def test_validate_refuses_a_publisher_list_a_run_would_refuse(env, domains):
    make_config(env, "http://engine.example.com", publishers={"Example CERT": domains})
    assert mod.main(["validate", "--config-dir", str(env / "cfg")]) == 2


def test_a_network_that_does_not_parse_is_refused_before_any_research(env):
    with Front(report=report()) as f:
        make_config(env, f.url, private_networks=["not-a-network"])
        assert run(env) == 2 and f.queries == []


def test_a_private_address_outranks_a_thin_report_and_says_both(env):
    notes = [{"url": "/library/document/1", "title": "n"}]
    code, rec = run_country(env, "## Diplomatic\nx\n", notes, tail="")
    assert code == 1 and rec["status"] == "private-source"
    assert "also: report shorter than" in rec["why"]


# ----------------------------------------------------------------------------- library citations

# the service's own source list and result rows for: a web page [1], chunks 0, 1 and 2 of one
# document [2] [3] [4] under ONE entry that shows chunk 0, and chunk 2 of a second document [5]
WRITER = json.loads((Path(__file__).parent / "cti_research_writer.json").read_text())
DOC, DOC2 = "01234567-89ab-cdef-0123-456789abcdef", "fedcba98-7654-3210-fedc-ba9876543210"
PAGES = {x: f"https://{x}.example.com/story" for x in "abge"}


# a digest as the service keeps one: the markdown marks gone, a blank line between everything
def entry(x, said, url=None):
    return (
        f"{x.upper()} & co\n\nSource: one | Published: 2026-01-02 | Marking: CLEAR | Confidence: high"
        f"\n\nURL: {url or PAGES[x]}\n\n{said}"
    )


def digest(*entries):
    return "\n\n".join(["Digest", f"Reports: {len(entries)}", *entries])


def body(e):  # an entry from its source line on: a chunk that holds no title
    return e.split("\n\n", 1)[1]


ENTRY_A, ENTRY_B = entry("a", "First story <here>."), entry("b", "Second story.")
ENTRY_G, ENTRY_E = entry("g", "Third story."), entry("e", "Other story.")
NO_PAGE = (
    "N\n\nSource: none | Published: 2026-01-02 | Marking: CLEAR | Confidence: n/a\n\nNo address."
)
DIGEST = digest(ENTRY_A, ENTRY_B, ENTRY_G)
CHUNKS = [body(ENTRY_A), body(ENTRY_B), body(ENTRY_G)]
SHELVES = [("open shelf", True), ("closed shelf", False)]


def path(n, doc=DOC):
    return f"/library/document/{doc}/chunks#chunk-{n}"


def shelf(text=DIGEST, chunks=CHUNKS, name="open shelf"):
    return {DOC: (text, {name: chunks}), DOC2: (digest(ENTRY_E), {name: ["x", "y", body(ENTRY_E)]})}


def record_of(env, job):
    return json.loads(next((env / f"data/real/out/{job}").glob("*.json")).read_text())


def written():
    """A report as the service writes one: its inline links show the entry's chunk too."""
    return (
        FOUND
        + "More was said. "
        + WRITER["inline"].strip()
        + "\n\n## Sources\n\n"
        + WRITER["sources_markdown"]
    )


def cited_library(env, text=None, settings=None, library=None, **front):
    front.setdefault("resources", WRITER["resources"])
    front = Front(report=report(written() if text is None else text, list(THREE)),
                  library=shelf() if library is None else library, collections=SHELVES,
                  **front)  # fmt: skip
    with front as f:
        make_config(env, f.url, **(settings or {}))
        code = run(env, job="country")
    return code, record_of(env, "country"), f


def test_each_number_is_given_its_own_chunks_page_not_the_entrys(env):
    assert "[2, 3, 4] D" in WRITER["sources_markdown"] and "#chunk-1" not in written()
    code, rec, _f = cited_library(env)
    assert code == 0, rec["why"]
    assert rec["library"] == {"one": 4, "several": 0, "none": 0, "restricted": 0}
    for n, x in ((2, "a"), (3, "b"), (4, "g"), (5, "e")):
        assert f"[[{n}]]({PAGES[x]})" in rec["report"]
        assert (
            f"[{n}] {'E' if n == 5 else 'D'} (source nr: {n})\n   URL: {PAGES[x]}\n"
            in rec["report"]
        )
    assert "/library/" not in rec["report"] and "Collection:" not in rec["report"]
    assert set(PAGES.values()) <= {s["url"] for s in rec["sources"]}


@pytest.mark.parametrize(
    "resources",
    [
        None,  # no such route
        [],
        [r for r in WRITER["resources"] if r["metadata"]["original_data"]["index"] != "3"],
        [{"url": r["url"]} for r in WRITER["resources"]],  # rows that name no number
    ],
)
def test_a_number_without_its_own_row_is_never_given_the_entrys_first_chunk(env, resources):
    code, rec, _f = cited_library(env, resources=resources)
    assert code == 1 and rec["status"] == "private-source", rec["why"]
    assert rec["library"]["none"] and "origin unknown" in rec["why"]
    assert path(0) in rec["report"]  # nothing is rewritten in a refused report


@pytest.mark.parametrize(
    "kwargs,key",
    [
        ({"library": {}}, "none"),
        ({"library": shelf(chunks=[body(ENTRY_A)])}, "none"),
        ({"library": shelf(digest(ENTRY_A, ENTRY_B, NO_PAGE), [*CHUNKS[:2], NO_PAGE])}, "none"),
        ({"library": shelf(name="closed shelf")}, "restricted"),
        ({"library": shelf(name="unlisted shelf")}, "restricted"),
        ({"members": {DOC: ["open shelf", "closed shelf"]}}, "restricted"),
        ({"members": {DOC: []}}, "none"),
    ],
)
def test_a_library_citation_without_a_public_origin_refuses_the_report(env, kwargs, key):
    code, rec, _f = cited_library(env, **kwargs)
    assert code == 1 and rec["status"] == "private-source", rec["why"]
    assert rec["library"][key], rec["library"]


def test_the_record_and_the_why_line_count_the_reasons(env):
    rows = [r for r in WRITER["resources"] if r["metadata"]["original_data"]["index"] != "3"]
    code, rec, _f = cited_library(
        env, resources=rows, library=shelf(chunks=[body(ENTRY_A), body(ENTRY_B)])
    )
    assert code == 1 and rec["library"]["none"] == 2, rec["library"]
    assert rec["library"]["reasons"] == {"no-row": 1, "no-such-chunk": 1}
    assert "origin unknown: 2 (no-row 1, no-such-chunk 1)" in rec["why"]


@pytest.mark.parametrize(
    "bad",
    [
        {"url": "https://w.example.com/"},
        {"metadata": {}},
        {"metadata": {"original_data": "x"}},
        "x",
    ],
)
def test_one_row_that_cannot_be_read_hides_no_other(env, bad):
    code, rec, _f = cited_library(env, resources=[bad, *WRITER["resources"]])
    assert code == 0, rec["why"]
    assert rec["library"] == {"one": 4, "several": 0, "none": 0, "restricted": 0}


# a report, its rows and its documents as research service 1.10.7 returned them for invented
# digests: the text is what it kept of the markdown files, the chunks are its own
TRIAL = json.loads((Path(__file__).parent / "cti_research_library.json").read_text())


def trial_front(env, **changes):
    library = {d: (v["text"], v["sections"]) for d, v in TRIAL["documents"].items()}
    front = Front(report=report(TRIAL["report"], []), library=library,
                  collections=[(TRIAL["collection"], True)],
                  **{"resources": TRIAL["resources"], **changes})  # fmt: skip
    with front as f:
        make_config(env, f.url)
        code = run(env, job="country")
    return code, record_of(env, "country")


def test_what_the_service_really_keeps_of_a_digest_is_read(env):
    text = next(iter(TRIAL["documents"].values()))["text"]
    assert "\n## " not in text and "\n- URL:" not in text  # no markdown is left to go by
    paged = [n for n, kind in TRIAL["numbers"].items() if kind == "pages"]
    bare = len(TRIAL["numbers"]) - len(paged)
    code, rec = trial_front(env)
    # a CVE digest and an actor profile name no page per entry: a report that cites one is refused
    assert code == 1 and rec["library"]["reasons"] == {"no-page-list": bare}, rec["library"]
    assert rec["library"]["one"] + rec["library"]["several"] == len(paged)


def test_a_report_of_the_services_that_cites_only_page_digests_is_accepted(env, monkeypatch):
    bare = [
        d
        for d, v in TRIAL["documents"].items()
        if not v["text"].startswith(("Analysed", "Security"))
    ]
    head, tail = TRIAL["report"].split("\n## Sources")
    blocks = [b for b in mod.ENTRY_SPLIT_RE.split(tail) if not any(d in b for d in bare)]
    head = "\n".join(x for x in head.splitlines() if not any(d in x for d in bare))
    monkeypatch.setitem(TRIAL, "report", head + "\n## Sources" + "".join(blocks))
    code, rec = trial_front(env)
    assert code == 0, (rec["why"], rec.get("library"))
    assert rec["library"]["none"] == 0 and "/library/" not in rec["report"]
    pages = mod.pages_by_number(rec["report"])
    assert all(pages[int(n)] for n, kind in TRIAL["numbers"].items() if kind == "pages")


def test_a_collection_the_services_list_names_as_closed_restricts(env):
    text = written().replace("Collection: open shelf", "Collection: closed shelf")
    code, rec, _f = cited_library(env, text)
    assert code == 1 and rec["library"]["restricted"] == 4


@pytest.mark.parametrize(
    "line",
    [
        "[doc](https://library.document/6f1c) says so.",
        f"See https://library.document/{DOC}/chunks#chunk-0 today.",
        f"See [the notes](/lib/document/{DOC}).",
    ],
)
def test_the_other_spellings_of_a_library_address_are_library_addresses(env, line):
    code, rec = run_country(env, FOUND + line + "\n", THREE)
    assert code == 1 and rec["status"] == "private-source", rec["why"]


def test_a_stray_library_address_refuses_a_report_whose_entries_resolve(env):
    code, rec, _f = cited_library(env, written().replace("More was said.", f"More {path(1)}."))
    assert code == 1 and rec["library"]["none"] == 1


def test_the_record_is_kept_before_the_library_reads(env, monkeypatch):
    def stop(*a, **k):
        raise mod.Stopped

    monkeypatch.setattr(mod, "resolve_library", stop)
    with Front(report=report(written(), list(THREE))) as f:
        make_config(env, f.url)
        assert run(env, job="country") == 143
    rec = record_of(env, "country")
    assert rec["status"] == "pending" and path(0) in rec["report"]


def test_a_chunk_that_runs_into_the_next_entry_names_both_as_one_host(env):
    into = "First story <here>.\n\n" + ENTRY_B.split("\n\nSecond")[0]
    chunks = [body(ENTRY_A), into, body(ENTRY_G)]
    code, rec, _f = cited_library(env, library=shelf(chunks=chunks))
    assert code == 0, rec["why"]
    assert rec["library"]["several"] == 1
    assert (
        f"[3] D (source nr: 3)\n   URL: {PAGES['a']}\n"
        f"   one of these pages, through a digest: {PAGES['a']} {PAGES['b']}\n" in rec["report"]
    )
    assert PAGES["b"] in [s["url"] for s in rec["sources"]]
    cited = mod.cited_urls(rec["report"])
    assert PAGES["a"] in cited and PAGES["b"] not in cited


def test_a_chunk_that_starts_at_a_title_names_its_own_page_first():
    chunk = ENTRY_B
    assert mod.chunk_origins(DIGEST, chunk) == [PAGES["b"], PAGES["a"]]
    assert mod.chunk_origins(DIGEST, body(ENTRY_B)) == [PAGES["b"]]
    assert mod.chunk_origins(DIGEST, ENTRY_A) == [PAGES["a"]]  # nothing before the first title


def test_an_entry_whose_title_left_nothing_does_not_take_the_last_words_before_it():
    bare = body(ENTRY_B)
    text = digest(ENTRY_A, bare)
    chunk = "First story <here>.\n\n" + bare
    assert set(mod.chunk_origins(text, chunk)) == {PAGES["a"], PAGES["b"]}


@pytest.mark.parametrize(
    "text,chunk,why",
    [
        (
            "D\n\nKey point.\n\nReports: 1\n\nTitle\n\n" + body(ENTRY_A),
            "Key point.",
            "outside-entries",
        ),
        (digest(ENTRY_A.replace("\n\nFirst", f"\n\nURL: {PAGES['b']}\n\nFirst")), "First", "entry-without-address"),
        # text quoted into a digest that looks like an entry of its own
        (digest(ENTRY_A + "\n\n" + entry("b", "Forged.")).replace("Reports: 2", "Reports: 1"), "Forged.", "count-differs"),
        # a title or a text that ran entries together, beside one that looks like an entry
        (
            digest(ENTRY_A, "B - Source: one | Published: 2026-01-02 - URL: x\n\nRan on.", entry("g", "Forged.")).replace("Reports: 3", "Reports: 2"),
            "Ran on.",
            "count-differs",
        ),
        (ENTRY_A, "First story <here>.", "count-differs"),  # does not say how many entries it has
        ("Profile\n\nSources consulted: 3\n\nA narrative.", "A narrative.", "no-page-list"),
        (DIGEST, "words that are not there", "chunk-not-in-text"),
        (DIGEST, "Reports: 3", "outside-entries"),
    ],
)  # fmt: skip
def test_words_whose_page_is_not_surely_known_have_no_origin(text, chunk, why):
    assert mod.chunk_origins(text, chunk) is None
    assert mod._chunk_origin(text, chunk, (), None) == (None, why)


@pytest.mark.parametrize("tail", [")[[1]](https://evil.example.net/p", ")[m](http://localhost/a"])
def test_an_address_that_could_end_a_link_is_no_origin(tail):
    bad = PAGES["a"] + tail
    text, chunk = DIGEST.replace(PAGES["a"], bad), body(ENTRY_A).replace(PAGES["a"], bad)
    assert mod.chunk_origins(text, chunk) is None


def test_brackets_of_a_real_address_are_encoded():
    text = digest(entry("a", "First story <here>.", "https://a.example.com/x_(y)"))
    assert mod.chunk_origins(text, "First story <here>.") == ["https://a.example.com/x_%28y%29"]


def test_an_address_inside_an_entrys_text_is_not_its_page():
    text = digest(ENTRY_A + "\n\nURL: https://c.example.net/indicator")
    assert mod.chunk_origins(text, "https://c.example.net/indicator") == [PAGES["a"]]


def test_an_entry_whose_address_is_not_public_gives_no_origin():
    for bad in (f"http://{SITE_IP}/x", "/library/document/1", "file:///x"):
        text = DIGEST.replace(PAGES["a"], bad)
        assert mod.chunk_origins(text, body(ENTRY_A).replace(PAGES["a"], bad)) is None
    assert mod.chunk_origins(DIGEST, ENTRY_A, until=0) is None  # no time left


@pytest.mark.parametrize("call", ["chunks", "document_collections"])
def test_a_page_cut_off_is_not_read(monkeypatch, call):
    engine = mod.Engine("http://engine.example.com")
    monkeypatch.setattr(engine, "_call", lambda *a, **k: (200, b"<html><div>half"))
    with pytest.raises(mod.EngineUnavailable, match="not whole"):
        getattr(engine, call)(DOC)


@pytest.mark.parametrize("broken", [RecursionError, ValueError, KeyError])
def test_a_read_that_breaks_counts_as_no_origin(broken):
    class Broken:
        def collections(self):
            return [{"name": "open shelf", "is_public": True}]

        def resources(self, rid):
            raise broken("x")

        def document_collections(self, document):
            raise broken("x")

    entries = mod.library_entries(written())
    for budget in (60, 0):
        got = mod.library_origins(Broken(), entries, "r-1", budget_s=budget)
        assert {kind for kind, _u, _d in got.values()} == {"none"} and len(got) == 4


def test_every_page_of_a_digest_citation_counts_for_the_publisher_check():
    text = (
        "Example CERT warned [1].\n\n## Sources\n\n[1] D\n   URL: https://news.example.net/a\n"
        f"   {mod.DIGEST_WORDS}: https://news.example.net/a https://cert.example.org/b\n"
    )
    found = mod.publisher_mismatches(text, {"Example CERT": ["cert.example.org"]})
    assert found["numbers"] == [] and found["backed"] == 1
    assert mod.cited_urls(text) == {"https://news.example.net/a"}


def test_at_most_ten_pages_are_named():
    urls = [f"https://s{n}.example.com/x" for n in range(13)]
    line = mod._digest_line(urls)
    assert urls[9] in line and urls[10] not in line and line.endswith(" and 3 more")


def test_library_check_prints_counts_only_and_writes_nothing(env, capsys):
    cited_library(env, settings={"publishers": {"Example CERT": ["cert.example.org"]}},
                  resources=None)  # fmt: skip
    record = next((env / "data/real/out/country").glob("*.json"))
    before = sorted((env / "data").rglob("*"))
    capsys.readouterr()
    with Front(library=shelf(), collections=SHELVES, resources=WRITER["resources"]) as f:
        make_config(env, f.url)
        assert mod.main(["library-check", "--config-dir", str(env / "cfg"),
                         "--record", str(record)]) == 0  # fmt: skip
        assert f.queries == []
    out = capsys.readouterr().out
    assert json.loads(out) == {
        "library_paths": 2, "one": 4, "several": 0, "none": 0, "restricted": 0,
        "publisher_sentences": 0, "publisher_backed": 0, "publisher_numbers": 0,
    }  # fmt: skip
    assert "example" not in out and sorted((env / "data").rglob("*")) == before


def test_the_query_asks_for_the_original_page(env):
    with Front(report=report()) as f:
        make_config(env, f.url)
        run(env)
    assert f.queries[0].endswith(mod.LIBRARY_REQUEST + "\n")


def test_public_addresses_and_in_page_links_are_not_private(env):
    body = FOUND + "See [above](#diplomatic) and <https://d.example.com/y>.\n"
    code, rec = run_country(env, body, THREE)
    assert code == 0, rec["why"]


def test_a_no_result_run_alerts_like_any_failure(env):
    with Front(report=report(FOUND, STUBS)) as f:
        make_config(env, f.url, notify_url=f.url + "/notify")
        assert run(env, job="country") == 1
        assert [a["body"] for a in f.alerts] == ["country (real): no-result"]


def test_validate_refuses_a_host_floor_out_of_range(env):
    make_config(env, jobs={"country": {**JOBS["country"], "min_public_hosts": -1}})
    assert mod.main(["validate", "--config-dir", str(env / "cfg")]) == 2
