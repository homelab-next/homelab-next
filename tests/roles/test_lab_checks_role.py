# SPDX-License-Identifier: Apache-2.0
"""Role ``lab_checks`` (modules/lab-checks/roles/lab_checks), run on localhost against a fake ``hnx`` (CI is
unprivileged): main installs the probe and the pager, the register (validated on the host first), the pager's
configuration, the root-only token and the units, and a second run is ``changed=0``; a register that does not
validate is refused before it replaces the live one; malformed inputs are refused by name before anything is
written; health passes only with the timer armed and a recent results document."""

from __future__ import annotations

import grp
import http.server
import json
import os
import pwd
import re
import shlex
import subprocess
import threading
from pathlib import Path
from urllib.parse import urlsplit

from rolerun import fake, first_run, last_run_vars, run_cases, run_role

ROOT = Path(__file__).resolve().parents[2]
LOOP = ".".join(["127", "0", "0", "1"])
ROLE = str(ROOT / "modules" / "lab-checks" / "roles" / "lab_checks")
P = "lab_checks_"
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
TOKEN = "tk" + "-" + "t" * 20  # built here, never a literal that looks like a key
SECRETS = {"HNX_SECRET_LAB_CHECKS_NOTIFY_TOKEN": TOKEN}
CERT = "-----BEGIN " + "CERTIFICATE-----\n" + "x" * 20 + "\n-----END " + "CERTIFICATE-----"
REGISTER = """\
pillars:
- {letter: N, title: Lab}
criteria:
- id: N-01
  owner: lab-checks
  statement: A criterion that always holds.
  evidence: auto
  observable: echo fine
  expected: fine
  remediation: nothing to do, it always holds
"""


def _env(tmp_path: Path) -> dict:
    (tmp_path / "bin").mkdir(exist_ok=True)
    (tmp_path / "units").mkdir(exist_ok=True)
    hnx = fake(
        tmp_path / "bin" / "hnx-fake",
        "import os, runpy, sys\n"
        f"os.environ['PYTHONPATH'] = {str(ROOT)!r}\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "sys.argv = ['hnx'] + sys.argv[1:]\n"
        "from homelabnext.cli import main\nsys.exit(main())\n",
    )
    (tmp_path / "registry.yml").write_text(
        "services:\n  notify:\n    host: notify.example.internal\n    port: 80\n    scheme: http\n"
    )
    reg = tmp_path / "invariants.src.yml"
    reg.write_text(REGISTER)
    v = {
        "logical_id": "checks",
        "register_src": str(reg),
        "notify_allow_plain_http": True,
        "hnx_bin": hnx,
        "config_dir": str(tmp_path / "etc"),
        "data_root": str(tmp_path / "data"),
        "bin_dir": str(tmp_path / "bin"),
        "unit_dir": str(tmp_path / "units"),
        "owner": USER,
        "owner_group": GROUP,
        "start": False,
    }
    out = {P + k: x for k, x in v.items()}
    out.update(last_run_vars(tmp_path, "lab_checks"))
    out["hnx_registry_file"] = str(tmp_path / "registry.yml")
    return out


def _first_main(tmp_path):
    v = _env(tmp_path)
    return {"role": ROLE, "tasks_from": "main", "extra_vars": v, "env": SECRETS, "setup": {"v": v}}


def _first_main_with_ca(tmp_path):
    v = {**_env(tmp_path), P + "ca_ref": "secret:lab-checks/ca"}
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": v,
        "env": {**SECRETS, "HNX_SECRET_LAB_CHECKS_CA": CERT},
        "setup": {"v": v},
    }


@first_run(_first_main)
def test_main_installs_the_checks_with_the_token_only_in_the_root_only_file(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert TOKEN not in r.stdout + r.stderr
    etc = tmp_path / "etc"
    assert (etc / "credentials" / "notify-token").read_text().strip() == TOKEN
    assert oct((etc / "credentials" / "notify-token").stat().st_mode & 0o777) == "0o400"
    cfg = (etc / "notify.json").read_text()
    doc = json.loads(cfg)
    assert TOKEN not in cfg and doc["topic"] == "lab-checks"
    url = urlsplit(doc["url"])
    assert (url.scheme, url.hostname, url.port) == ("http", "notify.example.internal", 80)
    assert (etc / "invariants.yml").read_text() == REGISTER
    assert (
        not list(etc.glob("*.incoming"))
        and not (tmp_path / "data" / "state" / ".validate.json").exists()
    )
    for name in ("hnx-lab-probe", "hnx-lab-notify"):
        assert oct((tmp_path / "bin" / name).stat().st_mode & 0o777) == "0o755"
    service = (tmp_path / "units" / "hnx-checks.service").read_text()
    assert (
        f"invariants run {etc}/invariants.yml" in service and "SuccessExitStatus=1 100" in service
    )
    assert f"--state {tmp_path}/data/state/checks.hourly.json" in service
    assert "--notify-ceiling red" in service
    assert (
        f"Environment=PATH={tmp_path}/bin:" in service
    )  # the probes are found by their short names
    timer = (tmp_path / "units" / "hnx-checks.timer").read_text()
    assert "OnCalendar=*-*-* *:07:00 UTC" in timer and "OnBootSec=" not in timer


@first_run(_first_main)
def test_a_second_run_changes_nothing(first):
    first_r, tmp_path = first
    v = first.setup["v"]
    assert first_r.returncode == 0
    again = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


@first_run(_first_main)
def test_a_register_that_does_not_validate_is_refused_and_the_live_one_stays(first):
    first_r, tmp_path = first
    v = first.setup["v"]
    assert first_r.returncode == 0
    Path(v[P + "register_src"]).write_text(
        REGISTER.replace("remediation: nothing to do, it always holds", "")
    )
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode != 0
    assert (tmp_path / "etc" / "invariants.yml").read_text() == REGISTER


def test_bad_inputs_and_a_bad_token_are_refused_before_anything_is_written(tmp_path):
    bad = [
        {P + "logical_id": "Bad Name"},
        {P + "oncalendar": "hourly"},
        {P + "notify_ceiling": "purple"},
    ]
    results = run_cases(tmp_path, ROLE, "main", _env(tmp_path), bad, env=SECRETS)
    assert len(results) == 3
    for failed, message in results:
        assert failed and "lab-checks: an input is invalid" in message
    r = run_role(
        tmp_path, ROLE, "main", _env(tmp_path), env={"HNX_SECRET_LAB_CHECKS_NOTIFY_TOKEN": "x y"}
    )
    assert r.returncode != 0 and "missing or malformed" in r.stdout + r.stderr
    assert not (tmp_path / "etc" / "invariants.yml").exists()


@first_run(_first_main)
def test_health_needs_the_files_an_armed_timer_and_a_recent_results_document(first):
    first_r, tmp_path = first
    v = first.setup["v"]
    assert first_r.returncode == 0
    sysd = fake(
        tmp_path / "bin" / "systemctl",
        "import sys\nsys.exit(int(open(sys.argv[0] + '.rc').read()))\n",
    )
    Path(sysd + ".rc").write_text("0")
    v[P + "systemctl_cli"] = sysd
    res = tmp_path / "data" / "results" / "checks.hourly.json"
    r = run_role(tmp_path, ROLE, "health", v, env=SECRETS)
    assert r.returncode != 0 and "no results document" in r.stdout + r.stderr  # never ran
    res.write_text("{}")
    r = run_role(tmp_path, ROLE, "health", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    old = res.stat().st_mtime - 30000
    os.utime(res, (old, old))
    assert (
        run_role(tmp_path, ROLE, "health", v, env=SECRETS).returncode != 0
    )  # stale: the timer stopped firing
    os.utime(res)
    Path(sysd + ".rc").write_text("3")  # the timer is not active
    r = run_role(tmp_path, ROLE, "health", v, env=SECRETS)
    assert r.returncode != 0 and "is not active" in r.stdout + r.stderr
    (tmp_path / "etc" / "invariants.yml").unlink()
    Path(sysd + ".rc").write_text("0")
    r = run_role(tmp_path, ROLE, "health", v, env=SECRETS)
    assert r.returncode != 0 and "missing" in r.stdout + r.stderr


@first_run(_first_main)
def test_the_export_writes_the_documents_beside_and_renames_into_place(first):
    first_r, tmp_path = first
    v = first.setup["v"]
    assert first_r.returncode == 0
    (tmp_path / "data" / "results" / "checks.hourly.json").write_text('{"results": {}}')
    (tmp_path / "data" / "state" / "checks.hourly.json").write_text('{"N-01": "pass"}')
    r = run_role(tmp_path, ROLE, "export", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    (exp,) = (tmp_path / "data" / "export").iterdir()
    assert not exp.name.startswith(".")
    assert sorted(p.name for p in exp.iterdir()) == ["results.json", "state.json"]
    assert (exp / "state.json").read_text() == '{"N-01": "pass"}'
    # restore puts the paging state back
    (tmp_path / "data" / "state" / "checks.hourly.json").write_text("{}")
    r = run_role(tmp_path, ROLE, "restore", {**v, P + "restore_source": str(exp)}, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (
        tmp_path / "data" / "state" / "checks.hourly.json"
    ).read_text().strip() == '{"N-01": "pass"}'
    bad = run_role(tmp_path, ROLE, "restore", {**v, P + "restore_source": ""}, env=SECRETS)
    assert bad.returncode != 0


@first_run(_first_main_with_ca)
def test_the_ca_is_written_only_when_named_and_must_be_a_certificate(first):
    r, tmp_path = first
    v = first.setup["v"]
    cert = CERT
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "etc" / "ca.pem").read_text().strip() == cert
    assert oct((tmp_path / "etc" / "ca.pem").stat().st_mode & 0o777) == "0o644"
    again = run_role(tmp_path, ROLE, "main", v, env={**SECRETS, "HNX_SECRET_LAB_CHECKS_CA": cert})
    assert "changed=0" in again.stdout, again.stdout
    bad = run_role(
        tmp_path, ROLE, "main", v, env={**SECRETS, "HNX_SECRET_LAB_CHECKS_CA": "not a cert"}
    )
    assert bad.returncode != 0 and "not a PEM certificate" in bad.stdout + bad.stderr


def _one_run(switch: bool, changed: bool):
    def case(tmp_path):
        log = tmp_path / "systemctl.log"
        (tmp_path / "bin").mkdir(exist_ok=True)
        systemctl = fake(
            tmp_path / "bin" / "systemctl-fake",
            f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n",
        )
        v = {**_env(tmp_path), P + "start": True, P + "systemctl_cli": systemctl}
        v[P + "install_changed"] = changed
        if switch:  # left unset otherwise: the role's own default is what is tested
            v[P + "run_on_install"] = True
        return {"role": ROLE, "tasks_from": "run_on_install", "extra_vars": v, "env": SECRETS}

    return case


def test_the_install_starts_a_run_only_with_the_switch_and_only_after_a_change(tmp_path):
    calls = []
    for n, (switch, changed) in enumerate([(False, True), (True, True), (True, False)]):
        sub = tmp_path / str(n)
        sub.mkdir()
        case = _one_run(switch, changed)(sub)
        r = run_role(sub, ROLE, "run_on_install", case["extra_vars"], env=case["env"])
        assert r.returncode == 0, r.stdout + r.stderr
        log = sub / "systemctl.log"
        calls.append(log.read_text().splitlines() if log.exists() else [])
    asked = "is-failed hnx-checks.service"
    # the start is waited for: no --no-block
    assert calls == [[], [asked, "start hnx-checks.service"], [asked]]


def test_only_the_run_on_install_tasks_start_the_checks_service():
    # the unit is named elsewhere only to write its file and to ask whether systemd has read it
    users = {
        path.name
        for path in Path(ROLE, "tasks").glob("*.yml")
        if re.search(r"lab_checks_unit\b", path.read_text(encoding="utf-8"))
    }
    assert users == {"config.yml", "run_on_install.yml"}
    config = Path(ROLE, "tasks", "config.yml").read_text(encoding="utf-8")
    assert re.findall(r".*lab_checks_unit\b.*", config) == [
        '    - {src: lab-checks.service.j2, dest: "{{ lab_checks_unit }}"}',
        '    argv: ["{{ lab_checks_systemctl_cli }}", show, --property=NeedDaemonReload, '
        '"{{ lab_checks_unit }}", "{{ lab_checks_timer }}"]',
    ]


def test_the_metrics_are_off_by_default_and_on_give_the_unit_that_one_file(tmp_path):
    v = _env(tmp_path)
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    unit = tmp_path / "units" / "hnx-checks.service"
    assert "--metrics-out" not in unit.read_text() and ".prom" not in unit.read_text()
    shared = tmp_path / "textfile"
    shared.mkdir()
    shared.chmod(0o1775)  # not what the role would make: it must stay
    v[P + "textfile_dir"] = str(shared)
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    prom = shared / "hnx_lab_checks.prom"
    assert prom.read_text() == "" and prom.stat().st_mode & 0o777 == 0o644
    assert shared.stat().st_mode & 0o7777 == 0o1775
    text = unit.read_text()
    (start,) = [ln for ln in text.splitlines() if ln.startswith("ExecStart=")]
    assert start.endswith(f" --metrics-out {prom}")
    assert [ln for ln in text.splitlines() if ln.startswith("ReadWritePaths=")] == [
        f"ReadWritePaths={tmp_path}/data/results {tmp_path}/data/state",
        f"ReadWritePaths=-{prom}",
    ]
    again = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def test_the_metrics_directory_is_made_when_missing(tmp_path):
    v = {**_env(tmp_path), P + "textfile_dir": str(tmp_path / "textfile")}
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "textfile" / "hnx_lab_checks.prom").exists()


def test_the_metrics_need_a_runtime_that_knows_the_option(tmp_path):
    v = {**_env(tmp_path), P + "textfile_dir": str(tmp_path / "textfile")}
    v[P + "hnx_bin"] = fake(tmp_path / "bin" / "hnx-old", "print('usage: hnx invariants run')\n")
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode != 0 and "does not know --metrics-out" in r.stdout + r.stderr
    assert not (tmp_path / "units" / "hnx-checks.service").exists()


def test_a_bad_textfile_directory_is_refused(tmp_path):
    bad = [{P + "textfile_dir": "relative/dir"}, {P + "textfile_dir": "/var"}]
    results = run_cases(tmp_path, ROLE, "main", _env(tmp_path), bad, env=SECRETS)
    assert len(results) == 2
    for failed, message in results:
        assert failed and "lab-checks: an input is invalid" in message


# ----------------------------------------------------------------------------- the checks that ring

TWO = (
    REGISTER
    + """\
- id: N-02
  owner: lab-checks
  route: seat
  statement: A criterion the runner never tells of.
  evidence: auto
  observable: echo fine
  expected: fine
  remediation: nothing to do, it always holds
- id: N-03
  owner: lab-checks
  statement: A third one.
  evidence: auto
  observable: echo fine
  expected: fine
  remediation: nothing to do, it always holds
"""
)


def _ring_env(tmp_path):
    v = _env(tmp_path)
    Path(v[P + "register_src"]).write_text(TWO)
    loud = {
        **v,
        P + "notify_topic": "quiet-topic",
        P + "notify_priority": 2,
        P + "ring_checks": ["N-01", "N-03"],
        P + "ring_topic": "lab-checks",
    }
    return v, loud


def test_the_checks_that_ring_are_off_by_default(tmp_path):
    v, _ = _ring_env(tmp_path)
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = (tmp_path / "etc" / "notify.json").read_text()
    assert sorted(json.loads(cfg)) == ["token_file", "topic", "url"]
    assert cfg == json.dumps(json.loads(cfg), indent=4, sort_keys=True) + "\n"
    assert "--ring" not in (tmp_path / "units" / "hnx-checks.service").read_text()
    assert not (tmp_path / "etc" / "notify-ring.json").exists()


def test_the_checks_that_ring_get_a_topic_and_an_upgrade_rings_none_of_them_twice(tmp_path):
    v, loud = _ring_env(tmp_path)
    ring = tmp_path / "data" / "state" / "checks.hourly.json.ring"
    assert run_role(tmp_path, ROLE, "main", v, env=SECRETS).returncode == 0
    # red until now, and told on the topic that is to ring: N-01. N-02 is not listed, N-03 is green
    state = {"N-01": "error", "N-02": "fail", "N-03": "pass"}
    (tmp_path / "data" / "state" / "checks.hourly.json").write_text(json.dumps(state))
    r = run_role(tmp_path, ROLE, "main", loud, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    etc = tmp_path / "etc"
    quiet, own = (json.loads((etc / n).read_text()) for n in ("notify.json", "notify-ring.json"))
    assert (quiet["topic"], quiet["max_priority"]) == ("quiet-topic", 2) and "priority" not in quiet
    assert (own["topic"], own["priority"]) == ("lab-checks", 4) and "max_priority" not in own
    assert (own["url"], own["token_file"]) == (quiet["url"], quiet["token_file"])
    unit = (tmp_path / "units" / "hnx-checks.service").read_text()
    (start,) = [ln for ln in unit.splitlines() if ln.startswith("ExecStart=")]
    assert start.endswith(
        f' --ring-id N-01,N-03 --ring-cmd "{tmp_path}/bin/hnx-lab-notify --config '
        f'{etc}/notify-ring.json" --ring-channel lab-checks'
    )
    assert json.loads(ring.read_text()) == {"channel": "lab-checks", "told": ["N-01"]}

    # the runner's own record is never overwritten
    ring.write_text('{"channel": "lab-checks", "told": []}')
    again = run_role(tmp_path, ROLE, "main", loud, env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert ring.read_text() == '{"channel": "lab-checks", "told": []}'

    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)  # and all of it goes with the list
    assert r.returncode == 0, r.stdout + r.stderr
    assert not ring.exists() and not (etc / "notify-ring.json").exists()
    assert "--ring" not in (tmp_path / "units" / "hnx-checks.service").read_text()


def test_nothing_is_taken_as_told_when_it_was_not_or_when_that_is_in_doubt(tmp_path):
    red = json.dumps({"N-01": "fail"})
    for name, before, state in [
        ("another topic", {"notify_topic": "elsewhere"}, red),
        ("without a sound", {"notify_priority": 2}, red),
        ("unreadable", {}, "{"),
        ("no state", {}, None),
    ]:
        sub = tmp_path / name.replace(" ", "-")
        sub.mkdir()
        v, loud = _ring_env(sub)
        old = {**v, **{P + k: x for k, x in before.items()}}
        assert run_role(sub, ROLE, "main", old, env=SECRETS).returncode == 0
        if state is not None:
            (sub / "data" / "state" / "checks.hourly.json").write_text(state)
        r = run_role(sub, ROLE, "main", loud, env=SECRETS)
        assert r.returncode == 0, name + r.stdout + r.stderr
        assert not (sub / "data" / "state" / "checks.hourly.json.ring").exists(), name


def test_an_install_that_stops_half_way_silences_nothing(tmp_path):
    v, loud = _ring_env(tmp_path)
    assert run_role(tmp_path, ROLE, "main", v, env=SECRETS).returncode == 0
    (tmp_path / "data" / "state" / "checks.hourly.json").write_text(json.dumps({"N-01": "fail"}))
    before = (tmp_path / "etc" / "notify.json").read_text()
    good = Path(v[P + "register_src"]).read_text()
    Path(v[P + "register_src"]).write_text(good.replace("  expected: fine\n", "", 1))
    r = run_role(tmp_path, ROLE, "main", loud, env=SECRETS)  # the register is refused on the host
    assert r.returncode != 0
    # the unit of before runs on: it still posts where it rings, and nothing is taken as told
    assert (tmp_path / "etc" / "notify.json").read_text() == before
    assert not (tmp_path / "data" / "state" / "checks.hourly.json.ring").exists()


# systemd in small: it runs the units it read at its last reload, and the first reload after `fail` is made fails
SYSTEMCTL = r"""
import filecmp, os, shutil, sys
units, run = {UNITS}, {RUN}
a = [x for x in sys.argv[1:] if not x.startswith("-")]
open(f"{run}/calls", "a").write(" ".join(sys.argv[1:]) + "\n")
stale = lambda u: not (os.path.exists(f"{run}/{u}") and filecmp.cmp(f"{units}/{u}", f"{run}/{u}", False))
if a[0] == "daemon-reload":
    if os.path.exists(f"{run}/fail"):
        os.remove(f"{run}/fail")
        sys.exit("Failed to reload daemon: Connection timed out")
    for u in os.listdir(units):
        shutil.copy(f"{units}/{u}", f"{run}/{u}")
elif a[0] == "show":
    for u in a[1:]:
        print("LoadState=loaded\nActiveState=active\nNeedDaemonReload=" + ("yes" if stale(u) else "no"))
elif a[0] == "is-enabled":
    print("enabled")
"""


def test_an_apply_that_stops_at_the_reload_silences_nothing_and_the_next_repairs_it(tmp_path):
    v, loud = _ring_env(tmp_path)
    running, etc = tmp_path / "running", tmp_path / "etc"
    running.mkdir()
    (tmp_path / "path").mkdir()
    code = SYSTEMCTL.replace("{UNITS}", repr(v[P + "unit_dir"])).replace(
        "{RUN}", repr(str(running))
    )
    cli = fake(tmp_path / "path" / "systemctl", code)
    env = {**SECRETS, "PATH": f"{tmp_path / 'path'}:{os.environ['PATH']}"}
    on = {P + "start": True, P + "systemctl_cli": cli}
    r = run_role(tmp_path, ROLE, "main", {**v, **on}, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    before = (etc / "notify.json").read_text()

    (running / "fail").touch()
    r = run_role(tmp_path, ROLE, "main", {**loud, **on}, env=env)
    assert r.returncode != 0 and "Failed to reload daemon" in r.stdout + r.stderr
    # systemd runs the unit of before, which knows of no check that rings: its pager is the one of before
    assert "--ring-id" not in (running / "hnx-checks.service").read_text()
    assert (etc / "notify.json").read_text() == before

    (running / "calls").unlink()
    r = run_role(tmp_path, ROLE, "main", {**loud, **on}, env=env)  # no unit changes, and yet
    assert r.returncode == 0, r.stdout + r.stderr
    assert "--ring-id N-01,N-03" in (running / "hnx-checks.service").read_text()
    assert json.loads((etc / "notify.json").read_text())["topic"] == "quiet-topic"
    # a changed calendar counts from now on too
    assert "restart hnx-checks.timer" in (running / "calls").read_text().splitlines()

    (running / "calls").unlink()
    r = run_role(tmp_path, ROLE, "main", {**loud, **on}, env=env)
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout
    calls = (running / "calls").read_text()
    assert "daemon-reload" not in calls and "restart" not in calls


def test_the_reminder_of_standing_reds_is_silent_also_for_a_check_that_rings(tmp_path):
    """The installed command itself, against a notify service of our own: only the newly broken listed one rings."""
    posts = []

    class Notify(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            posts.append(
                (self.path[1:], int(self.headers["Priority"]), self.headers["Title"], body)
            )
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer((LOOP, 0), Notify)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        _, loud = _ring_env(tmp_path)
        (tmp_path / "registry.yml").write_text(
            f"services:\n  notify:\n    host: {LOOP}\n    port: {srv.server_port}\n    scheme: http\n"
        )
        # the first and the third are red: one that rings and one that does not
        (tmp_path / "invariants.src.yml").write_text(TWO.replace("echo fine", "exit 1"))
        loud.update({P + "standing_after_h": 24, P + "ring_checks": ["N-01"]})
        r = run_role(tmp_path, ROLE, "main", loud, env=SECRETS)
        assert r.returncode == 0, r.stdout + r.stderr
        unit = (tmp_path / "units" / "hnx-checks.service").read_text()
        (start,) = [ln for ln in unit.splitlines() if ln.startswith("ExecStart=")]
        cmd = shlex.split(start.removeprefix("ExecStart="))
        cmd[0] = loud[P + "hnx_bin"]

        def hourly():
            posts.clear()
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=60, cwd=tmp_path)
            assert done.returncode == 1, done.stdout + done.stderr  # red
            return [(topic, prio, title) for topic, prio, title, _ in posts]

        broken = "Invariant newly broken"
        assert hourly() == [("lab-checks", 4, broken), ("quiet-topic", 2, broken)]
        assert hourly() == []
        since = tmp_path / "data" / "state" / "checks.hourly.json.standing"
        doc = json.loads(since.read_text())
        assert sorted(doc["red_since"]) == ["N-01", "N-02", "N-03"]
        doc["red_since"] = dict.fromkeys(doc["red_since"], "2026-01-01T00:00:00+00:00")
        since.write_text(json.dumps(doc))
        assert hourly() == [("quiet-topic", 2, "Invariants still red")]
        assert [ln[:4] for ln in posts[0][3].splitlines()] == ["N-01", "N-03"]
        assert hourly() == []  # once a day
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_check_that_cannot_ring_is_refused_by_name(tmp_path):
    _, loud = _ring_env(tmp_path)
    bad = [
        {P + "ring_checks": ["N-01", "N-10"]},  # a typing error
        {P + "ring_checks": ["N-02"]},  # route: seat, the runner never tells of it
        {P + "ring_checks": "N-01"},
        {P + "ring_checks": ["N-01 --no-notify"]},
        {P + "ring_topic": "has space"},
        {P + "ring_priority": 2},  # shown without a sound: not a ring
        {P + "ring_priority": 6},
        {P + "notify_priority": 0},
        {P + "notify_priority": 6},
    ]
    results = run_cases(tmp_path, ROLE, "main", loud, bad, env=SECRETS)
    assert len(results) == len(bad) and all(failed for failed, _ in results), results
    assert "Not in the register: N-10" in results[0][1]
    assert "With route seat: N-02" in results[1][1]
    assert all("lab_checks_" in m or "lab-checks: an input is invalid" in m for _, m in results)
    assert not (tmp_path / "etc" / "notify.json").exists()


def test_the_checks_that_ring_need_a_runtime_that_knows_the_option(tmp_path):
    v, loud = _ring_env(tmp_path)
    assert run_role(tmp_path, ROLE, "main", v, env=SECRETS).returncode == 0
    before = (tmp_path / "etc" / "notify.json").read_text()
    loud[P + "hnx_bin"] = fake(tmp_path / "bin" / "hnx-old", "print('usage: hnx invariants run')\n")
    r = run_role(tmp_path, ROLE, "main", loud, env=SECRETS)
    assert r.returncode != 0 and "does not know --ring-id" in r.stdout + r.stderr
    # refused before the topic changed: what rang goes on ringing
    assert (tmp_path / "etc" / "notify.json").read_text() == before
