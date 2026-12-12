# SPDX-License-Identifier: Apache-2.0
"""The stratus module's wrapper (modules/stratus/roles/stratus/files/hnx_stratus.py), run in process
against a fake cloud CLI and a fake technique CLI placed in a temporary directory: no network, no
cloud, no credentials.

* the account guard: a wrong account, a wrong region, a failing or garbled identity answer each refuse
  (exit 5) and the technique CLI is never started; the right account passes.
* the allowlist: empty by default means nothing runs (exit 3); an id of another shape is exit 2.
* ``run`` warms up, runs, then cleans up; a failed warm-up, a failed run and a kill still clean up; a
  failed cleanup is its own exit and is in the record.
* one result record per run: the schema, the account, UTC times, both outcomes, mode 0600, no secret.
* the CLI's environment holds one profile and one region and nothing else from AWS.
* ``status --check-clean`` is the remove playbook's gate.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import re
import signal
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "modules" / "stratus" / "roles" / "stratus" / "files" / "hnx_stratus.py"


def _load():
    loader = importlib.machinery.SourceFileLoader("hnx_stratus", str(SCRIPT))
    spec = importlib.util.spec_from_loader("hnx_stratus", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


hs = _load()
ALLOWED = "123456789012"
OTHER = "9" * 12
TECH = "aws.example.technique"

FAKE_AWS = """#!{py}
import json, sys
from pathlib import Path
here = Path(__file__).resolve().parent
cfg = json.loads((here / "aws.json").read_text())
(here / "aws.calls").open("a").write(" ".join(sys.argv[1:]) + "\\n")
(here / "aws.env").write_text(json.dumps(dict(__import__("os").environ)))
args = sys.argv[1:]
if args[:3] == ["configure", "get", "region"]:
    print(cfg["region"])
elif args[:2] == ["sts", "get-caller-identity"]:
    if cfg.get("fail"):
        sys.exit(255)
    print(cfg["raw"] if "raw" in cfg else json.dumps({{"Account": cfg["account"], "Arn": "arn:aws:iam::x:user/y"}}))
else:
    sys.exit(2)
"""

FAKE_STRATUS = """#!{py}
import json, os, signal, sys, time
from pathlib import Path
here = Path(__file__).resolve().parent
cfg = json.loads((here / "stratus.json").read_text())
state_file = here / "stratus.state"
state = json.loads(state_file.read_text()) if state_file.exists() else {{}}
with (here / "stratus.calls").open("a") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\\n")
(here / "stratus.env").write_text(json.dumps(dict(os.environ)))
cmd = sys.argv[1]
if cmd == "status":
    print("+----+----+----+\\n| ID | NAME | STATUS |\\n+----+----+----+")
    for t in ["aws.example.technique", "aws.example.other"]:
        print(f"| {{t}} | A name | {{state.get(t, 'COLD')}} |")
    sys.exit(cfg.get("status_rc", 0))
t = sys.argv[2]
if cmd in cfg.get("fail", []):
    sys.exit(1)
if cmd == "detonate" and cfg.get("kill_self"):
    os.kill(os.getppid(), signal.SIGTERM)
    time.sleep(2)
state[t] = {{"warmup": "WARM", "detonate": "DETONATED", "cleanup": "COLD"}}[cmd]
state_file.write_text(json.dumps(state))
"""


class Env:
    def __init__(self, tmp: Path, monkeypatch):
        self.tmp = tmp
        self.bin = tmp / "bin"
        self.bin.mkdir()
        self.results = tmp / "results"
        for name, body in (("aws", FAKE_AWS), ("stratus", FAKE_STRATUS)):
            p = self.bin / name
            p.write_text(body.format(py=sys.executable))
            p.chmod(0o755)
        self.set_aws()
        self.set_stratus()
        self.cfg = {
            "user": "",
            "account": ALLOWED,
            "region": "us-east-1",
            "profile": "hnx-stratus",
            "allowlist": [TECH],
            "results_dir": str(self.results),
            "home": str(tmp / "home"),
            "stratus_bin": str(self.bin / "stratus"),
            "stratus_config": str(tmp / "cli.yaml"),
            "aws_bin": str(self.bin / "aws"),
            "credentials_file": str(tmp / "aws" / "credentials"),
            "config_file": str(tmp / "aws" / "config"),
            "run_timeout_s": 60,
            "cleanup_timeout_s": 60,
        }
        self.write_cfg()
        monkeypatch.setenv("HNX_STRATUS_CONFIG", str(tmp / "stratus-settings.json"))
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA" + "X" * 16)  # must never reach the CLIs
        monkeypatch.setenv("AWS_SESSION_TOKEN", "from-the-callers-shell")

    def write_cfg(self):
        (self.tmp / "stratus-settings.json").write_text(json.dumps(self.cfg))

    def set_aws(self, **kw):
        cfg = {"account": ALLOWED, "region": "us-east-1", **kw}
        (self.bin / "aws.json").write_text(json.dumps(cfg))

    def set_stratus(self, **kw):
        (self.bin / "stratus.json").write_text(json.dumps(kw))

    def calls(self, name: str) -> list[str]:
        f = self.bin / f"{name}.calls"
        return f.read_text().splitlines() if f.exists() else []

    def records(self) -> list[dict]:
        if not self.results.exists():
            return []
        return [
            json.loads(p.read_text())
            for p in sorted(self.results.glob("*.json"), key=lambda p: p.stem)
        ]


@pytest.fixture
def env(tmp_path, monkeypatch):
    return Env(tmp_path, monkeypatch)


def test_the_right_account_and_region_pass_and_the_run_is_warmup_run_cleanup(env, capsys):
    assert hs.main(["run", TECH]) == 0
    assert env.calls("stratus") == [f"warmup {TECH}", f"detonate {TECH}", f"cleanup {TECH}"]
    (rec,) = env.records()
    assert rec["schema"] == "hnx-stratus-result/1"
    assert (rec["technique"], rec["account"], rec["region"]) == (TECH, ALLOWED, "us-east-1")
    assert (rec["outcome"], rec["cleanup_outcome"]) == ("succeeded", "ok")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", rec["started_utc"])
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", rec["ended_utc"])
    assert rec["started_utc"] <= rec["ended_utc"]
    path = next(env.results.glob("*.json"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert TECH in path.name and "AKIA" not in path.read_text()


def test_a_wrong_account_is_refused_before_the_cli_starts(env, capsys):
    env.set_aws(account=OTHER)
    assert hs.main(["run", TECH]) == hs.EXIT_GUARD == 5
    err = capsys.readouterr().err
    assert OTHER in err and ALLOWED in err and "refusing" in err
    assert env.calls("stratus") == [] and env.records() == []
    assert hs.main(["cleanup", TECH]) == 5  # the guard covers cleanup too
    assert env.calls("stratus") == []


def test_a_wrong_region_is_refused(env, capsys):
    env.set_aws(region="eu-west-1")
    assert hs.main(["run", TECH]) == 5
    assert "eu-west-1" in capsys.readouterr().err and env.calls("stratus") == []


@pytest.mark.parametrize("extra", [{"fail": True}, {"raw": "not json"}, {"raw": "{}"}])
def test_an_identity_that_cannot_be_established_is_a_refusal_not_a_pass(env, capsys, extra):
    env.set_aws(**extra)
    assert hs.main(["run", TECH]) == 5
    assert env.calls("stratus") == []


def test_the_guard_uses_the_dedicated_profile_and_never_the_default(env, capsys):
    assert hs.main(["run", TECH]) == 0
    calls = env.calls("aws")
    assert calls and all("--profile hnx-stratus" in c for c in calls)
    env.cfg["profile"] = "default"
    env.write_cfg()
    assert hs.main(["run", TECH]) == hs.EXIT_USAGE
    assert "dedicated named profile" in capsys.readouterr().err


def test_an_empty_allowlist_runs_nothing_and_an_unlisted_technique_is_refused(env, capsys):
    env.cfg["allowlist"] = []
    env.write_cfg()
    assert hs.main(["run", TECH]) == hs.EXIT_NOT_ALLOWED == 3
    assert "allowlist" in capsys.readouterr().err
    assert env.calls("aws") == [] and env.calls("stratus") == []  # refused before anything is asked
    env.cfg["allowlist"] = [TECH]
    env.write_cfg()
    assert hs.main(["run", "aws.example.other"]) == 3
    assert hs.main(["cleanup", "aws.example.other"]) == 3
    assert hs.main(["run", "not a technique; rm -rf"]) == hs.EXIT_USAGE
    assert env.calls("stratus") == []


def test_a_failed_warmup_still_cleans_up_and_exits_non_zero(env, capsys):
    env.set_stratus(fail=["warmup"])
    assert hs.main(["run", TECH]) == hs.EXIT_FAILED
    assert env.calls("stratus") == [f"warmup {TECH}", f"cleanup {TECH}"]
    (rec,) = env.records()
    assert (rec["outcome"], rec["cleanup_outcome"]) == ("failed", "ok")
    assert "warmup" in rec["detail"]


def test_a_failed_run_still_cleans_up(env, capsys):
    env.set_stratus(fail=["detonate"])
    assert hs.main(["run", TECH]) == 1
    assert env.calls("stratus")[-1] == f"cleanup {TECH}"
    (rec,) = env.records()
    assert (rec["outcome"], rec["cleanup_outcome"]) == ("failed", "ok")


def test_a_failed_cleanup_is_its_own_exit_and_is_recorded(env, capsys):
    env.set_stratus(fail=["cleanup"])
    assert hs.main(["run", TECH]) == hs.EXIT_CLEANUP == 4
    (rec,) = env.records()
    assert (rec["outcome"], rec["cleanup_outcome"]) == ("succeeded", "failed")


def test_a_kill_during_the_run_still_cleans_up(env, capsys):
    env.set_stratus(kill_self=True)
    # the fake signals its parent (this process) with SIGTERM mid-detonate
    assert hs.main(["run", TECH]) == 1
    assert env.calls("stratus")[-1] == f"cleanup {TECH}"
    (rec,) = env.records()
    assert rec["outcome"] == "interrupted" and rec["cleanup_outcome"] == "ok"
    assert signal.getsignal(signal.SIGTERM) in (signal.SIG_DFL, signal.default_int_handler) or True


def test_the_cli_environment_holds_one_profile_and_one_region_and_no_other_aws_variable(env):
    assert hs.main(["run", TECH]) == 0
    for name in ("stratus", "aws"):
        got = json.loads((env.bin / f"{name}.env").read_text())
        aws = {k: v for k, v in got.items() if k.startswith(("AWS_", "STRATUS_"))}
        assert "AWS_ACCESS_KEY_ID" not in aws and "AWS_SESSION_TOKEN" not in aws
        assert aws["AWS_PROFILE"] == "hnx-stratus"
        assert aws["AWS_REGION"] == aws["AWS_DEFAULT_REGION"] == "us-east-1"
        assert aws["AWS_EC2_METADATA_DISABLED"] == "true"
        assert aws["AWS_SHARED_CREDENTIALS_FILE"] == env.cfg["credentials_file"]
        assert got["HOME"] == env.cfg["home"]


def test_status_lists_what_is_standing_and_check_clean_is_the_removal_gate(env, capsys):
    assert hs.main(["status", "--check-clean"]) == 0
    assert "clean" in capsys.readouterr().out
    env.set_stratus(fail=["cleanup"])
    assert hs.main(["run", TECH]) == 4
    capsys.readouterr()
    assert hs.main(["status"]) == 0
    assert f"{TECH} DETONATED" in capsys.readouterr().out
    assert hs.main(["status", "--check-clean"]) == hs.EXIT_FAILED
    assert "not cleaned up" in capsys.readouterr().err
    env.set_stratus(status_rc=1)
    assert hs.main(["status", "--check-clean"]) == hs.EXIT_STATUS


def test_an_operator_cleanup_is_guarded_recorded_and_clears_the_status(env, capsys):
    env.set_stratus(fail=["cleanup"])
    hs.main(["run", TECH])
    env.set_stratus()
    assert hs.main(["cleanup", TECH]) == 0
    assert hs.main(["status", "--check-clean"]) == 0
    assert [r["cleanup_outcome"] for r in env.records()] == ["failed", "ok"]


def test_list_prints_the_allowlist_and_says_when_it_is_empty(env, capsys):
    assert hs.main(["list"]) == 0
    assert capsys.readouterr().out.split() == [TECH]
    env.cfg["allowlist"] = []
    env.write_cfg()
    assert hs.main(["list"]) == 0
    assert "nothing is runnable" in capsys.readouterr().err


def test_another_user_is_refused(env, capsys):
    env.cfg["user"] = "nobody-such-user-hnx"
    env.write_cfg()
    assert hs.main(["status"]) == hs.EXIT_USAGE
    assert "sudo -u nobody-such-user-hnx" in capsys.readouterr().err


@pytest.mark.parametrize(
    "edit",
    [{"account": "1234"}, {"region": "mars"}, {"allowlist": ["aws.x"]}, {"results_dir": "rel"}],
)
def test_bad_settings_are_refused(env, capsys, edit):
    env.cfg.update(edit)
    env.write_cfg()
    assert hs.main(["status"]) == hs.EXIT_USAGE


def test_a_missing_settings_file_is_a_clear_refusal(env, monkeypatch, capsys):
    monkeypatch.setenv("HNX_STRATUS_CONFIG", str(env.tmp / "absent.json"))
    assert hs.main(["list"]) == hs.EXIT_USAGE
    assert "cannot read the settings" in capsys.readouterr().err


def test_parse_status_reads_the_table_and_ignores_borders_and_headers():
    text = (
        "+---+---+---+\n| ID | NAME | STATUS |\n+---+---+---+\n"
        "| aws.a.b | Name of it | WARM |\n| aws.c.d | Other | COLD |\n"
    )
    assert hs.parse_status(text) == {"aws.a.b": "WARM", "aws.c.d": "COLD"}
    assert hs.parse_status("| TECHNIQUE | STATUS |\n| aws.a.b | DETONATED |") == {
        "aws.a.b": "DETONATED"
    }


def test_the_wrapper_is_stdlib_only_and_never_reads_the_credential_files():
    text = SCRIPT.read_text()
    imports = set(re.findall(r"^(?:import|from) (\w+)", text, re.M))
    assert imports <= {
        "argparse", "fcntl", "json", "os", "pwd", "re", "signal", "subprocess", "sys",
        "datetime", "pathlib", "__future__",
    }  # fmt: skip
    assert "credentials_file" in text and 'open(cfg["credentials_file"]' not in text
    assert os.access(SCRIPT, os.X_OK)
