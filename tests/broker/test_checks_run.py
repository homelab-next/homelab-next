# SPDX-License-Identifier: Apache-2.0
"""checks.run and checks.probe (homelabnext.checks_run): the typed params, the allowlist, the exit-code
mapping, the output cap and the argument list the script gets.  Every host and URL here is synthetic."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from homelabnext import checks_run as cr
from homelabnext.broker import risk
from homelabnext.broker.service import validate_manifest

ROOT = Path(__file__).resolve().parents[2]
HANDLERS = ROOT / "workflows" / "handlers"
TABLE = ROOT / "workflows" / "broker.manifest.json"
POLICY = ROOT / "examples" / "broker" / "risk" / "policy.yml"

ALLOW = {
    "version": 1,
    "checks_dir": "/opt/example-checks/bin/checks",
    "hosts": ["host-a-01", "host-b-02"],
    "pve_hosts": ["hv-1"],
    "targets": ["target-c-03"],
    "urls": ["http://host-a-01/ready"],
    "repos": ["example/repo"],
    "resolvers": ["resolver-a"],
    "dns_suffixes": ["lab.example.test"],
    "switches": ["sw-core"],
    "fixed": {"register-grep": ["--root", "/opt/example-overlay"]},
    "scripts": {"client-table": "example-clients.py"},
    "env_pass": {
        "pr-state": ["GH_TOKEN"],
        "client-table": ["EXAMPLE_API_KEY_FILE", "lower_case", "BAD NAME"],
    },
    "runners": {
        "local": [
            "pr-state",
            "http-health",
            "register-grep",
            "dns-lookup",
            "ci-failed-log",
            "port-probe",
            "client-table",
        ],
        "seat": {
            "target": "checks@seat-1.test",
            "identity": "/etc/example/key",
            "checks": [
                "unit-state",
                "host-health",
                "pve-vm",
                "gpu-state",
                "docker-state",
                "storage-state",
                "agent-state",
                "hostkey-check",
                "switch-port",
                "deploy-lock-status",
            ],
        },
    },
}

# one valid request per check
GOOD = {
    "pr-state": {"prs": [12, 13], "repo": "example/repo", "require_green": True},
    "ci-failed-log": {"pr": 7, "check": "unit tests (3.13)", "lines": 30, "grep": "Error"},
    "unit-state": {
        "host": "host-a-01",
        "units": ["svc.service", "app@" + "1.service"],
        "since": "2h",
        "expect": "active",
    },
    "gpu-state": {"hosts": ["host-a-01"], "expect": 2, "max_temp": 80, "apps": True},
    "register-grep": {"patterns": ["disk full"], "register": "lessons", "max": 5},
    "docker-state": {
        "host": "host-a-01",
        "name": "web",
        "expect": ["web", "db"],
    },
    "host-health": {"hosts": ["host-a-01", "host-b-02"], "max_disk_pct": 85},
    "pve-vm": {"hosts": ["hv-1"], "vmids": [101, 102], "fw": True},
    "http-health": {"urls": ["http://host-a-01/ready"], "status": 200, "json_eq": "status=ok"},
    "deploy-lock-status": {"resources": ["deploy"], "max_minutes": 10},
    "dns-lookup": {
        "name": "a.lab.example.test",
        "type": "A",
        "server": ["resolver-a"],
        "expect": "answer-x",
    },
    "storage-state": {"host": "hv-1", "pool": "tank", "max_pct": 80},
    "agent-state": {"hosts": ["host-a-01"], "max_age": 300},
    "hostkey-check": {"hosts": ["host-a-01"], "port": 22},
    "client-table": {"query": "host-a-01", "limit": 5},
    "switch-port": {"switch": "sw-core", "port_idx": 4, "expect_native": "Servers"},
    "port-probe": {"from_host": "host-a-01", "target": "target-c-03", "port": 443, "proto": "tcp"},
}


@pytest.fixture(autouse=True)
def _scripts_exist(tmp_path_factory, monkeypatch):
    """Every script of the table exists in a scratch checks_dir (the handler refuses a missing script)."""
    d = tmp_path_factory.mktemp("checks")
    for c in cr.CHECKS.values():
        (d / c.script(ALLOW)).write_text("", "utf-8")
    monkeypatch.setitem(ALLOW, "checks_dir", str(d))


ACTION_OF = {
    n: ("checks.probe" if c.klass == "probe" else "checks.run") for n, c in cr.CHECKS.items()
}


def validator(action):
    return Draft202012Validator(cr.params_schema(action))


def valid(check, args):
    return not list(validator(ACTION_OF[check]).iter_errors({"check": check, "args": args}))


# ---------------------------------------------------------------- the handler documents
def test_the_samples_cover_every_check():
    assert set(GOOD) == set(cr.CHECKS)


@pytest.mark.parametrize("name", sorted(GOOD))
def test_a_good_request_passes_the_params_schema_and_the_allowlist(name):
    assert valid(name, GOOD[name])
    assert cr.judge(cr.CHECKS[name], GOOD[name], ALLOW) == []


def test_the_documents_in_the_tree_are_what_the_code_generates():
    digest = "sha256:" + hashlib.sha256((HANDLERS / "checks-run.sh").read_bytes()).hexdigest()
    for action, fname in (
        ("checks.run", "checks-run.handler.json"),
        ("checks.probe", "checks-probe.handler.json"),
    ):
        assert json.loads((HANDLERS / fname).read_text("utf-8")) == cr.handler_doc(
            action, digest
        ), fname


def test_the_tree_manifest_declares_each_actions_worst_case_and_scores_stay_auto():
    manifest = json.loads(TABLE.read_text("utf-8"))
    policy = risk.load_policy(POLICY)
    for action in cr.ACTIONS:
        entry = next(a for a in manifest["actions"] if a["action"] == action)
        assert entry["tier"] == "read" and entry["requires_approval"] is False
        assert entry["risk"] == cr.action_risk(action)
        got = risk.evaluate_action(manifest, policy, action, risk.GateContext(0, False))
        assert got.tier == "auto"
    for c in cr.CHECKS.values():
        assert sum(c.risk) <= 2, c.name
        worst = cr.action_risk(ACTION_OF[c.name])
        assert all(a <= b for a, b in zip(c.risk, worst.values(), strict=True)), c.name


def test_only_port_probe_scores_above_a_read_and_it_has_its_own_action():
    assert [c.name for c in cr.CHECKS.values() if c.risk[0] or c.risk[1]] == ["port-probe"]
    assert [n for n, a in ACTION_OF.items() if a == "checks.probe"] == ["port-probe"]
    assert "port-probe" not in cr.params_schema("checks.run")["properties"]["check"]["enum"]


def test_a_served_manifest_with_the_two_actions_validates(tmp_path):
    for f in ("checks-run.sh", "checks-run.handler.json", "checks-probe.handler.json"):
        (tmp_path / "handlers").mkdir(exist_ok=True)
        shutil.copy(HANDLERS / f, tmp_path / "handlers" / f)
    manifest = {
        "manifest_id": "t",
        "default": "deny",
        "mode": "enforce",
        "approval_ttl_s": 900,
        "handler_docs": ["handlers/checks-run.handler.json", "handlers/checks-probe.handler.json"],
        "actions": [
            {
                "action": a,
                "tier": "read",
                "handler": "handlers/checks-run.sh",
                "requires_approval": False,
                "risk": cr.action_risk(a),
            }
            for a in cr.ACTIONS
        ],
        "grants": [{"profile": "profile:t", "actions": list(cr.ACTIONS), "max_tier": "read"}],
        "approvers": [{"issuer": "sso", "subject": "x", "kind": "human"}],
        "callers": [{"user": "t", "profile": "profile:t"}],
    }
    docs, problems = validate_manifest(manifest, tmp_path)
    assert problems == [] and len(docs) == 2


# ---------------------------------------------------------------- params-schema rejection
BAD_STRINGS = [
    "a;b",
    "a b|c",
    "$(id)",
    "`id`",
    "a&&b",
    "a\nb",
    "a\n",
    "a\r",
    "a\t",
    "a\x00",
    "-rf",
    "--json",
    "../x",
    "a'b",
    'a"b',
    "a>b",
    "a\\b",
    "{x}",
    "",
]


def _string_args():
    for name, c in cr.CHECKS.items():
        for a in c.args:
            sch = a.schema
            item = sch["items"] if sch.get("type") == "array" else sch
            if item.get("type") == "string":
                yield name, a, sch.get("type") == "array"


@pytest.mark.parametrize(
    "name,arg,is_list",
    list(_string_args()),
    ids=lambda v: getattr(v, "name", v) if not isinstance(v, bool) else "",
)
def test_no_string_argument_admits_a_shell_metacharacter_or_an_option(name, arg, is_list):
    for bad in BAD_STRINGS:
        args = dict(GOOD[name])
        args[arg.name] = [bad] if is_list else bad
        assert not valid(name, args), (name, arg.name, bad)


@pytest.mark.parametrize(
    "name,arg,is_list",
    list(_string_args()),
    ids=lambda v: getattr(v, "name", v) if not isinstance(v, bool) else "",
)
def test_an_over_long_argument_is_rejected(name, arg, is_list):
    args = dict(GOOD[name])
    args[arg.name] = ["a" * 400] if is_list else "a" * 400
    assert not valid(name, args)


def test_unknown_check_unknown_argument_and_free_text_are_rejected():
    assert not valid("host-health", {"hosts": ["host-a-01"], "extra": "x"})
    v = validator("checks.run")
    assert list(v.iter_errors({"check": "rm", "args": {}}))
    assert list(v.iter_errors({"check": "host-health", "args": "hosts host-a-01; id"}))
    assert list(v.iter_errors({"check": "host-health", "args": {}, "argv": ["x"]}))
    assert list(
        v.iter_errors({"check": "port-probe", "args": GOOD["port-probe"]})
    )  # the other action's


def test_numbers_are_bounded_and_the_exactly_one_groups_hold():
    assert not valid("pr-state", {"prs": [0]})
    assert not valid("pr-state", {"prs": list(range(1, 9))})
    assert not valid("ci-failed-log", {"pr": 1, "run": 2})
    assert not valid("ci-failed-log", {"lines": 5})
    assert not valid("register-grep", {"patterns": ["a"], "id": "LL-1"})
    assert not valid("register-grep", {})
    assert not valid("gpu-state", {"hosts": ["host-a-01"], "max_temp": 500})
    assert not valid("port-probe", {**GOOD["port-probe"], "port": 70000})


# ---------------------------------------------------------------- the allowlist
@pytest.mark.parametrize(
    "name,args,word",
    [
        ("host-health", {"hosts": ["unknown-host"]}, "unknown-host"),
        ("host-health", {"hosts": ["local"]}, "local"),
        ("unit-state", {"host": "hv-1x", "units": ["a"]}, "hv-1x"),
        ("pve-vm", {"hosts": ["host-a-01"]}, "host-a-01"),
        ("http-health", {"urls": ["http://elsewhere/ready"]}, "elsewhere"),
        ("pr-state", {"prs": [1], "repo": "other/repo"}, "other/repo"),
        ("dns-lookup", {"name": "evil.example.test"}, "evil.example.test"),
        ("dns-lookup", {"name": "x.lab.example.test", "server": ["resolver-z"]}, "resolver-z"),
        ("port-probe", {"from_host": "host-a-01", "target": "target-z", "port": 1}, "target-z"),
        ("switch-port", {"switch": "sw-x", "port_idx": 1}, "sw-x"),
    ],
)
def test_a_value_outside_the_allowlist_is_refused(name, args, word):
    probs = cr.judge(cr.CHECKS[name], args, ALLOW)
    assert probs and word in probs[0]


def test_a_suffix_must_match_a_whole_label():
    assert cr.judge(cr.CHECKS["dns-lookup"], {"name": "xlab.example.test"}, ALLOW)
    assert not cr.judge(cr.CHECKS["dns-lookup"], {"name": "lab.example.test"}, ALLOW)


def test_a_check_with_no_runner_is_refused_and_nothing_runs():
    calls = []
    allow = {**ALLOW, "runners": {"local": [], "seat": {}}}
    got = cr.run_check(
        "checks.run",
        {"check": "host-health", "args": {"hosts": ["host-a-01"]}},
        allow,
        runner=lambda *a: calls.append(a) or (0, "{}", ""),
    )
    assert got["status"] == "refused" and calls == []


def test_an_action_refuses_the_other_actions_checks():
    got = cr.run_check(
        "checks.run", {"check": "port-probe", "args": GOOD["port-probe"]}, ALLOW, runner=None
    )
    assert got["status"] == "refused"


# ---------------------------------------------------------------- the argument list
def test_argument_lists_are_built_without_a_shell():
    b = cr.build_argv
    assert b(cr.CHECKS["unit-state"], GOOD["unit-state"]) == [
        "host-a-01",
        "svc.service",
        "app@" + "1.service",
        "--json",
        "--since=2h",
        "--expect=active",
    ]
    assert b(cr.CHECKS["pve-vm"], GOOD["pve-vm"]) == [
        "101",
        "102",
        "--json",
        "--hosts=hv-1",
        "--fw",
    ]
    assert b(cr.CHECKS["register-grep"], GOOD["register-grep"]) == [
        "disk full",
        "--register=lessons",
        "--max=5",
    ]  # no --json: the script has none
    assert b(cr.CHECKS["docker-state"], GOOD["docker-state"])[-3:] == ["--expect", "web", "db"]
    assert b(cr.CHECKS["dns-lookup"], GOOD["dns-lookup"])[-2:] == ["--server", "resolver-a"]
    assert b(cr.CHECKS["port-probe"], GOOD["port-probe"]) == [
        "host-a-01",
        "target-c-03",
        "443",
        "--json",
        "--proto=tcp",
    ]


def fake(rc=0, out="{}", err=""):
    calls = []

    def runner(argv, env, timeout, stdin):
        calls.append({"argv": argv, "env": dict(env), "timeout": timeout, "stdin": stdin})
        return rc, out, err

    runner.calls = calls
    return runner


def test_a_local_check_runs_the_script_by_argument_list_with_a_small_environment():
    r = fake(out='{"rows": []}')
    env = {
        "PATH": "/x",
        "HOME": "/run/h",
        "TMPDIR": "/run/h",
        "GH_TOKEN": "t",
        "SECRET_OTHER": "no",
        "LANG": "C",
    }
    got = cr.run_check(
        "checks.run", {"check": "pr-state", "args": GOOD["pr-state"]}, ALLOW, runner=r, base_env=env
    )
    call = r.calls[0]
    assert (
        isinstance(call["argv"], list) and call["argv"][1] == ALLOW["checks_dir"] + "/pr-state.py"
    )
    assert call["argv"][2:5] == ["12", "13", "--json"]
    assert (
        call["env"].get("GH_TOKEN") == "t"
        and "SECRET_OTHER" not in call["env"]
        and call["env"]["PATH"] != "/x"
    )
    assert not any(part in ("sh", "bash", "-c") for part in call["argv"])
    assert got == {
        "check": "pr-state",
        "status": "ok",
        "exit": 0,
        "result": {"rows": []},
        "stderr": "",
        "stderr_truncated": False,
        "truncated": False,
    }


def test_the_site_may_rename_a_script_and_pass_named_variables_only():
    r = fake(out="{}")
    env = {"EXAMPLE_API_KEY_FILE": "/k", "lower_case": "x", "UNLISTED": "y"}
    cr.run_check(
        "checks.run",
        {"check": "client-table", "args": GOOD["client-table"]},
        ALLOW,
        runner=r,
        base_env=env,
    )
    assert r.calls[0]["argv"][1] == ALLOW["checks_dir"] + "/example-clients.py"
    assert r.calls[0]["env"].get("EXAMPLE_API_KEY_FILE") == "/k"
    assert "lower_case" not in r.calls[0]["env"] and "UNLISTED" not in r.calls[0]["env"]


def test_the_site_fixed_arguments_are_appended_and_a_script_without_json_is_wrapped():
    r = fake(out="lessons\tLL-1\tdisk\nmatches=1\n")
    got = cr.run_check(
        "checks.run",
        {"check": "register-grep", "args": GOOD["register-grep"]},
        ALLOW,
        runner=r,
        base_env={},
    )
    assert r.calls[0]["argv"][-2:] == ["--root", "/opt/example-overlay"]
    assert got["result"] == {"text": "lessons\tLL-1\tdisk\nmatches=1"}


def test_a_seat_check_goes_over_ssh_with_the_request_as_json_on_stdin():
    r = fake(out='{"rows": [1]}')
    args = {"host": "host-a-01", "units": ["svc.service"]}
    got = cr.run_check(
        "checks.run", {"check": "unit-state", "args": args}, ALLOW, runner=r, base_env={}
    )
    call = r.calls[0]
    assert (
        call["argv"][0] == "ssh"
        and call["argv"][-1] == "checks@seat-1.test"
        and "StrictHostKeyChecking=yes" in call["argv"]
    )
    assert json.loads(call["stdin"]) == {
        "check": "unit-state",
        "argv": ["host-a-01", "svc.service", "--json"],
    }
    assert "svc.service" not in " ".join(
        call["argv"]
    )  # nothing of the request is on the ssh command line
    assert got["status"] == "ok" and got["result"] == {"rows": [1]}


def test_an_unreachable_seat_is_not_measured():
    got = cr.run_check(
        "checks.run",
        {"check": "unit-state", "args": {"host": "host-a-01", "units": ["a"]}},
        ALLOW,
        runner=fake(255, "", "ssh: connect to host seat-1.test port 22: Connection refused"),
        base_env={},
    )
    assert got["status"] == "not-measured" and "seat unreachable" in got["stderr"]


# ---------------------------------------------------------------- exit codes and the cap
@pytest.mark.parametrize(
    "rc,status",
    [
        (0, "ok"),
        (1, "problem"),
        (2, "usage-error"),
        (3, "not-measured"),
        (7, "error"),
        (-9, "error"),
    ],
)
def test_exit_codes_map_to_a_status(rc, status):
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(rc, '{"rows": []}', "oops"),
        base_env={},
    )
    assert got["status"] == status and got["exit"] == rc and got["stderr"] == "oops"


def test_exit_3_with_no_output_is_not_measured_and_keeps_the_reason():
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(3, "", "could not measure: gh not logged in"),
        base_env={},
    )
    assert (
        got["status"] == "not-measured"
        and got["result"] is None
        and "gh not logged in" in got["stderr"]
    )


@pytest.mark.parametrize("out", ["{not json", "", "   \n", "null"])
def test_exit_0_with_no_readable_json_is_not_measured_never_ok(out):
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(0, out),
        base_env={},
    )
    assert got["status"] == "not-measured" and got["parse_error"] is True and got["exit"] == 0


def test_a_script_without_json_keeps_its_text_and_is_ok():
    got = cr.run_check(
        "checks.run",
        {"check": "register-grep", "args": GOOD["register-grep"]},
        ALLOW,
        runner=fake(0, "x\n"),
        base_env={},
    )
    assert got["status"] == "ok" and got["result"] == {"text": "x"}


def test_a_missing_script_is_an_error_and_nothing_runs():
    r = fake()
    allow = {**ALLOW, "checks_dir": "/nonexistent-checks-dir"}
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        allow,
        runner=r,
        base_env={},
    )
    assert got["status"] == "error" and "script not found" in got["stderr"] and r.calls == []


def test_a_crashed_script_is_an_error_not_a_problem():
    tb = "Traceback (most recent call last):\n  File x\nValueError: boom"
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(1, '{"rows": []}', tb),
        base_env={},
    )
    assert got["status"] == "error" and "crashed" in got["note"] and "boom" in got["stderr"]
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(1, '{"rows": []}', "limit exceeded"),
        base_env={},
    )
    assert got["status"] == "problem"


def test_stderr_keeps_its_tail_and_says_it_was_cut():
    err = "first-line\n" + "m" * 5000 + "\nthe-real-error"
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(3, "", err),
        base_env={},
    )
    assert got["stderr"].endswith("the-real-error") and "first-line" not in got["stderr"]
    assert got["stderr_truncated"] is True and len(got["stderr"]) <= cr.STDERR_CAP + 3


def test_a_cut_result_cannot_be_ok():
    big = json.dumps({"rows": ["x" * 100] * 5000})
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(0, big, ""),
        base_env={},
    )
    assert got["truncated"] is True and got["status"] == "not-measured" and "cut" in got["note"]
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(1, big, ""),
        base_env={},
    )
    assert got["truncated"] is True and got["status"] == "problem"


@pytest.mark.parametrize("rc,status", [(1, "problem"), (2, "usage-error"), (3, "not-measured")])
def test_seat_exits_map_like_local_ones_and_hostile_text_stays_off_the_ssh_line(rc, status):
    r = fake(rc, '{"rows": []}', "why")
    args = {"host": "host-a-01", "units": ["svc.service"], "since": "2h"}
    got = cr.run_check(
        "checks.run", {"check": "unit-state", "args": args}, ALLOW, runner=r, base_env={}
    )
    assert got["status"] == status and got["exit"] == rc
    argv = r.calls[0]["argv"]
    assert argv[-2:] == ["--", "checks@seat-1.test"]
    assert not any(x in " ".join(argv) for x in ("svc.service", "host-a-01", "2h"))


def test_a_seat_refusal_exit_64_is_refused():
    got = cr.run_check(
        "checks.run",
        {"check": "unit-state", "args": {"host": "host-a-01", "units": ["a"]}},
        ALLOW,
        runner=fake(64, "", "refused: no such check"),
        base_env={},
    )
    assert got["status"] == "refused" and "refused: no such check" in got["problems"][0]


def test_output_is_capped_below_the_broker_limit():
    big = json.dumps({"rows": ["x" * 100] * 5000})
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(0, big, "e" * 9000),
        base_env={},
    )
    encoded = json.dumps(got)
    assert len(encoded.encode()) <= 65536 and len(encoded) <= cr.OUTPUT_CAP
    assert got["truncated"] is True and len(got["stderr"]) <= cr.STDERR_CAP + 3


def test_a_small_answer_is_not_marked_truncated():
    got = cr.run_check(
        "checks.run",
        {"check": "http-health", "args": GOOD["http-health"]},
        ALLOW,
        runner=fake(0, "{}"),
        base_env={},
    )
    assert got["truncated"] is False


# ---------------------------------------------------------------- the handler's own entry point
def write_allow(tmp_path):
    p = tmp_path / "allow.yml"
    p.write_text(yaml.safe_dump(ALLOW), "utf-8")
    return str(p)


def test_main_prints_the_document_and_exits_0_even_for_a_refusal(tmp_path):
    out = io.StringIO()
    env = {"HNX_BROKER_ACTION": "checks.run", "HNX_CHECKS_ALLOWLIST": write_allow(tmp_path)}
    rc = cr.main(
        [],
        stdin=io.StringIO(json.dumps({"check": "host-health", "args": {"hosts": ["nope"]}})),
        stdout=out,
        env=env,
    )
    assert rc == 0 and json.loads(out.getvalue())["status"] == "refused"


def test_main_exits_1_when_it_cannot_work(tmp_path):
    p = io.StringIO(json.dumps({"check": "host-health", "args": {"hosts": ["host-a-01"]}}))
    assert cr.main([], stdin=p, stdout=io.StringIO(), env={"HNX_BROKER_ACTION": "notify.page"}) == 1
    p = io.StringIO(json.dumps({"check": "host-health", "args": {"hosts": ["host-a-01"]}}))
    env = {"HNX_BROKER_ACTION": "checks.run", "HNX_CHECKS_ALLOWLIST": str(tmp_path / "missing.yml")}
    assert cr.main([], stdin=p, stdout=io.StringIO(), env=env) == 1


def test_main_runs_a_real_script_end_to_end(tmp_path):
    checks = tmp_path / "checks"
    checks.mkdir()
    (checks / "http-health.py").write_text(
        "import json, sys\nprint(json.dumps({'argv': sys.argv[1:]}))\nsys.exit(3)\n", "utf-8"
    )
    allow = {**ALLOW, "checks_dir": str(checks)}
    f = tmp_path / "allow.yml"
    f.write_text(yaml.safe_dump(allow), "utf-8")
    out = io.StringIO()
    env = {
        "HNX_BROKER_ACTION": "checks.run",
        "HNX_CHECKS_ALLOWLIST": str(f),
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
    }
    rc = cr.main(
        [],
        stdin=io.StringIO(
            json.dumps({"check": "http-health", "args": {"urls": ["http://host-a-01/ready"]}})
        ),
        stdout=out,
        env=env,
    )
    doc = json.loads(out.getvalue())
    assert (
        rc == 0
        and doc["status"] == "not-measured"
        and doc["result"] == {"argv": ["http://host-a-01/ready", "--json"]}
    )


# ---------------------------------------------------------------- the second layer and the findings of the review
def test_a_float_is_not_an_integer_in_either_layer():
    assert not valid("hostkey-check", {"hosts": ["host-a-01"], "port": 1.5})
    probs = cr.judge(cr.CHECKS["hostkey-check"], {"hosts": ["host-a-01"], "port": 22.0}, ALLOW)
    assert probs and "integer" in probs[0]
    assert cr.judge(cr.CHECKS["hostkey-check"], {"hosts": ["host-a-01"], "port": True}, ALLOW)
    assert cr.judge(cr.CHECKS["hostkey-check"], {"hosts": ["host-a-01"], "port": 70000}, ALLOW)


@pytest.mark.parametrize(
    "bad",
    ["host-a-01\n", "host-a-01\r", "host-a-01\t", "host-a\x00", "-host", "host a", 7, None, ["x"]],
)
def test_the_second_layer_refuses_what_the_schema_would_miss(bad):
    assert cr.judge(cr.CHECKS["host-health"], {"hosts": [bad]}, ALLOW)


def test_the_second_layer_refuses_a_dash_where_it_is_not_flag_value_form():
    allow = {**ALLOW, "hosts": [*ALLOW["hosts"], "-x"]}
    assert cr.judge(cr.CHECKS["host-health"], {"hosts": ["-x"]}, allow)  # positional
    allow = {**ALLOW, "resolvers": ["-x"]}
    assert cr.judge(
        cr.CHECKS["dns-lookup"], {"name": "a.lab.example.test", "server": ["-x"]}, allow
    )  # after a flag
    assert cr.judge(cr.CHECKS["dns-lookup"], {"name": "a.lab.example.test", "expect": "-x"}, ALLOW)


def test_a_logical_value_cannot_start_with_a_dash():
    assert not valid("http-health", {"urls": ["http://host-a-01/ready"], "json_eq": "-x=ok"})
    assert valid("http-health", {"urls": ["http://host-a-01/ready"], "json_eq": "x=ok"})


def test_every_pattern_refuses_a_trailing_newline_in_both_layers():
    for name, arg, is_list in _string_args():
        args = dict(GOOD[name])
        item = (args[arg.name][0] if is_list else args[arg.name]) if arg.name in args else "a"
        args[arg.name] = [item + "\n"] if is_list else item + "\n"
        assert not valid(name, args), (name, arg.name)
        assert cr.judge(cr.CHECKS[name], args, ALLOW), (name, arg.name)


@pytest.mark.parametrize(
    "name,args",
    [
        ("host-health", {"hosts": ["unknown-host"]}),
        ("host-health", {"hosts": ["local"]}),
        ("pve-vm", {"hosts": ["host-a-01"]}),
        ("http-health", {"urls": ["http://elsewhere/ready"]}),
        ("pr-state", {"prs": [1], "repo": "other/repo"}),
        ("dns-lookup", {"name": "evil.example.test"}),
        ("dns-lookup", {"name": "x.lab.example.test", "server": ["resolver-z"]}),
        ("port-probe", {"from_host": "host-a-01", "target": "target-z", "port": 1}),
        ("switch-port", {"switch": "sw-x", "port_idx": 1}),
        ("unit-state", {"host": "host-a-01", "units": ["a"], "extra": 1}),
        ("hostkey-check", {"hosts": ["host-a-01"], "port": 22.0}),
        ("host-health", {"hosts": ["host-a-01\n"]}),
    ],
)
def test_every_refusal_starts_no_process(name, args):
    r = fake()
    got = cr.run_check(ACTION_OF[name], {"check": name, "args": args}, ALLOW, runner=r, base_env={})
    assert got["status"] == "refused" and r.calls == []


def test_the_sites_fixed_arguments_come_before_a_list_that_swallows_what_follows():
    allow = {**ALLOW, "fixed": {"dns-lookup": ["--tcp"], "docker-state": ["--site-flag"]}}
    got = cr.build_argv(cr.CHECKS["dns-lookup"], GOOD["dns-lookup"], allow["fixed"]["dns-lookup"])
    assert got[-3:] == ["--tcp", "--server", "resolver-a"]
    got = cr.build_argv(cr.CHECKS["docker-state"], GOOD["docker-state"], ["--site-flag"])
    assert got[-4:] == ["--site-flag", "--expect", "web", "db"]
    r = fake()
    cr.run_check(
        "checks.run",
        {"check": "dns-lookup", "args": GOOD["dns-lookup"]},
        allow,
        runner=r,
        base_env={},
    )
    assert r.calls[0]["argv"][-3:] == ["--tcp", "--server", "resolver-a"]


def test_the_argument_lists_of_three_more_checks_and_a_false_switch():
    b = cr.build_argv
    assert b(cr.CHECKS["ci-failed-log"], GOOD["ci-failed-log"]) == [
        "--json",
        "--pr=7",
        "--check=unit tests (3.13)",
        "--lines=30",
        "--grep=Error",
    ]
    assert b(cr.CHECKS["http-health"], GOOD["http-health"]) == [
        "http://host-a-01/ready",
        "--json",
        "--status=200",
        "--json-eq=status=ok",
    ]
    assert b(cr.CHECKS["switch-port"], GOOD["switch-port"]) == [
        "sw-core",
        "4",
        "--json",
        "--expect-native=Servers",
    ]
    assert b(cr.CHECKS["pr-state"], {"prs": [1], "require_green": False}) == ["1", "--json"]
    assert b(cr.CHECKS["unit-state"], {"host": "h", "units": ["a"], "user": False}) == [
        "h",
        "a",
        "--json",
    ]


# ---------------------------------------------------------------- the real runner
ENV = {"PATH": "/usr/bin:/bin"}


def test_the_default_runner_reports_a_missing_program_as_not_measured():
    rc, _out, err = cr._default_runner(["/nonexistent/prog"], ENV, 5, None)
    assert rc == 3 and "not found" in err


def test_the_default_runner_times_out_and_keeps_the_partial_output():
    code = "import sys,time;sys.stderr.write('partial-reason');sys.stderr.flush();time.sleep(30)"
    rc, _out, err = cr._default_runner([sys.executable, "-c", code], ENV, 1, None)
    assert rc == 3 and "timed out after 1s" in err and "partial-reason" in err


def test_the_default_runner_decodes_non_utf8_with_replacement():
    code = (
        "import sys;sys.stdout.buffer.write(b'ok \\xff\\xfe');sys.stderr.buffer.write(b'e \\xff')"
    )
    rc, out, err = cr._default_runner([sys.executable, "-c", code], ENV, 10, None)
    assert rc == 0 and out.startswith("ok ") and "�" in out and "�" in err


def test_the_default_runner_stops_a_script_whose_output_is_over_the_limit(monkeypatch):
    monkeypatch.setattr(cr, "READ_LIMIT", 100_000)
    code = "import sys\nwhile True: sys.stdout.write('x' * 65536); sys.stdout.flush()"
    rc, out, err = cr._default_runner([sys.executable, "-c", code], ENV, 20, None)
    assert rc == 3 and "over 100000 bytes" in err and len(out) <= 100_000


def test_the_default_runner_hands_over_stdin_and_only_the_given_environment():
    code = "import os,sys;print(sys.stdin.read(), os.environ.get('ONLY'), os.environ.get('HOME'))"
    rc, out, _ = cr._default_runner([sys.executable, "-c", code], {**ENV, "ONLY": "1"}, 10, "hello")
    assert rc == 0 and out.split() == ["hello", "1", "None"]


def test_only_the_allowed_variables_reach_a_real_script(tmp_path):
    (tmp_path / "pr-state.py").write_text(
        "import json,os;print(json.dumps(sorted(k for k in os.environ if k in ('GH_TOKEN','SECRET_OTHER','AWS_X'))))\n",
        "utf-8",
    )
    allow = {**ALLOW, "checks_dir": str(tmp_path)}
    env = {"GH_TOKEN": "t", "SECRET_OTHER": "s", "AWS_X": "a", "PATH": "/usr/bin"}
    got = cr.run_check(
        "checks.run", {"check": "pr-state", "args": {"prs": [1]}}, allow, base_env=env
    )
    assert got["status"] == "ok" and got["result"] == ["GH_TOKEN"]


# ---------------------------------------------------------------- the entry point
def test_main_turns_every_failure_into_one_error_document_and_exit_1(tmp_path):
    base = {"HNX_BROKER_ACTION": "checks.run"}
    good = write_allow(tmp_path)
    bad_yaml = tmp_path / "bad.yml"
    bad_yaml.write_text("version: 1\nruntime: [", "utf-8")
    not_dict = tmp_path / "list.yml"
    not_dict.write_text("- a\n- b\n", "utf-8")
    seat_no_target = tmp_path / "st.yml"
    seat_no_target.write_text(
        yaml.safe_dump({**ALLOW, "runners": {"local": [], "seat": {"checks": ["unit-state"]}}}),
        "utf-8",
    )
    bad_runners = tmp_path / "br.yml"
    bad_runners.write_text(yaml.safe_dump({**ALLOW, "runners": ["x"]}), "utf-8")
    cases = [
        (str(bad_yaml), json.dumps({"check": "x", "args": {}})),
        (str(not_dict), json.dumps({"check": "x", "args": {}})),
        (str(seat_no_target), json.dumps({"check": "x", "args": {}})),
        (str(bad_runners), json.dumps({"check": "x", "args": {}})),
        (good, "[1, 2]"),
        (good, "not json"),
        (good, ""),
    ]
    for path, params in cases:
        out = io.StringIO()
        rc = cr.main(
            [], stdin=io.StringIO(params), stdout=out, env={**base, "HNX_CHECKS_ALLOWLIST": path}
        )
        doc = json.loads(out.getvalue())
        assert rc == 1 and doc["status"] == "error" and doc["stderr"], (path, params)


def test_main_survives_a_runner_that_raises(tmp_path):
    def boom(*a):
        raise RuntimeError("runner broke")

    out = io.StringIO()
    env = {"HNX_BROKER_ACTION": "checks.run", "HNX_CHECKS_ALLOWLIST": write_allow(tmp_path)}
    rc = cr.main(
        [],
        stdin=io.StringIO(json.dumps({"check": "http-health", "args": GOOD["http-health"]})),
        stdout=out,
        env=env,
        runner=boom,
    )
    assert rc == 1 and "runner broke" in json.loads(out.getvalue())["stderr"]


def _run_sh(tmp_path, action, params, allow_path):
    env = {
        **os.environ,
        "HNX_TRIAGE_PYTHON": sys.executable,
        "PYTHONPATH": str(ROOT),
        "HNX_BROKER_ACTION": action,
        "HNX_CHECKS_ALLOWLIST": allow_path,
        "HOME": str(tmp_path),
    }
    return subprocess.run(
        ["sh", str(HANDLERS / "checks-run.sh")],
        input=json.dumps(params),
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
        cwd=tmp_path,
    )


def test_the_handler_program_refuses_with_one_document_and_exit_0(tmp_path):
    p = _run_sh(
        tmp_path,
        "checks.run",
        {"check": "host-health", "args": {"hosts": ["nope"]}},
        write_allow(tmp_path),
    )
    assert p.returncode == 0
    doc = json.loads(p.stdout)
    assert doc["status"] == "refused" and p.stdout.count("\n") == 1


def test_the_handler_program_exits_1_for_an_action_it_does_not_serve(tmp_path):
    p = _run_sh(
        tmp_path, "notify.page", {"check": "host-health", "args": {}}, write_allow(tmp_path)
    )
    assert p.returncode == 1 and p.stdout == ""


@pytest.mark.parametrize("script", ["checks-run.sh", "container-triage.sh"])
def test_in_the_brokers_environment_a_system_python_without_the_package_is_never_used(
    tmp_path, monkeypatch, script
):
    """The broker hands a handler only PATH, LANG, HOME, TMPDIR and HNX_BROKER_*, and the python3 on
    that PATH need not have homelabnext: the interpreter comes from the installed runtime's command."""
    from homelabnext.broker import execute

    def program(path, text):
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)
        return path

    program(tmp_path / "bin/python3", "#!/bin/sh\nexit 1\n")
    release = program(
        tmp_path / "release/python",
        f'#!/bin/sh\nPYTHONPATH={ROOT} exec {sys.executable} "$@"\n',
    )
    monkeypatch.setattr(execute, "SAFE_PATH", f"{tmp_path}/bin:/usr/bin:/bin")

    def run(interpreter):
        hnx = program(tmp_path / "hnx", f"#!{interpreter}\n")
        source = (HANDLERS / script).read_text("utf-8")
        assert source.count("\nruntime=/opt/hnx/bin/hnx\n") == 1
        copy = program(tmp_path / script, source.replace("=/opt/hnx/bin/hnx\n", f"={hnx}\n"))
        run_dir = tmp_path / f"run-{interpreter.parent.name}"
        run_dir.mkdir(mode=0o700)
        return execute.run_handler(
            copy,
            "sha256:" + hashlib.sha256(copy.read_bytes()).hexdigest(),
            params={"check": "host-health", "args": {"hosts": ["nope"]}},
            run_dir=run_dir,
            timeout_s=60,
            env={"HNX_BROKER_ACTION": "checks.run"},
        )

    good = run(release)
    assert b"cannot be imported" not in good.stderr and b"ModuleNotFound" not in good.stderr
    if script == "checks-run.sh":
        # checks_run's own answer (here: no allowlist, or a refusal of the made-up host)
        doc = json.loads(good.stdout)
        assert "allowlist" in doc["stderr"] or doc["status"] == "refused", doc
    for bad in (tmp_path / "bin/python3", tmp_path / "gone/python"):
        got = run(bad)
        said = got.stdout if script == "checks-run.sh" else got.stderr
        assert b"cannot be imported" in said or b"no interpreter" in said, (bad, got)


@pytest.mark.parametrize("extra", [{"logs": "web"}, {"tail": 20}, {"grep": "Error"}])
def test_docker_state_takes_no_log_arguments(extra):
    assert valid("docker-state", {"host": "host-a-01"})
    assert not valid("docker-state", {"host": "host-a-01", **extra})
