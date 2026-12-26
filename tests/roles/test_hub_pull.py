# SPDX-License-Identifier: Apache-2.0
"""The status hub's pull helper (role status_hub, files/hnx-hub-pull.py; ADR-0049 decision 7): it dials
each producer with a pinned host key and no remote command, files a JSON object at the dest the hub's own
configuration names (never one the stream supplies), by rename and group-readable, and leaves the previous
file as it was when the stream fails, is not a JSON object, is too large or the dest escapes the root."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import stat
from pathlib import Path

import pytest
import yaml
from rolerun import run_role

from homelabnext.status.collectors import COLLECTORS, CollectContext, CollectError
from homelabnext.status.model import SourceSpec

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "ansible/roles/status_hub"
SCRIPT = ROLE / "files/hnx-hub-pull.py"
spec = importlib.util.spec_from_file_location("hnx_hub_pull", SCRIPT)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


def _fake_ssh(tmp_path: Path, body: str, rc: int = 0) -> Path:
    """A stand-in for ssh: records its argv, prints ``body`` and exits ``rc``."""
    out = tmp_path / "payload"
    out.write_text(body)
    argv_log = tmp_path / "argv.json"
    script = tmp_path / "ssh"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        f"open({str(argv_log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
        f"sys.stdout.write(open({str(out)!r}).read())\n"
        f"sys.exit({rc})\n"
    )
    script.chmod(0o755)
    return script


def _cfg(tmp_path: Path, ssh: Path, **entry) -> Path:
    root = tmp_path / "files"
    root.mkdir(exist_ok=True)
    e = {
        "name": "lab-checks",
        "address": "producer",
        "user": "reader",
        "dest": "invariants/results.json",
    }
    e.update(entry)
    cfg = {
        "key_file": str(tmp_path / "id_pull"),
        "known_hosts": str(tmp_path / "known_hosts"),
        "root": str(root),
        "group": None,
        "ssh": str(ssh),
        "entries": [e],
    }
    path = tmp_path / "pulls.json"
    path.write_text(json.dumps(cfg))
    return path


DOC = json.dumps({"schema": "x", "results": {"N-01": {"status": "pass"}}})


def test_a_json_object_is_filed_at_the_configured_dest_group_readable(tmp_path):
    cfg = _cfg(tmp_path, _fake_ssh(tmp_path, DOC))
    assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 0
    out = tmp_path / "files/invariants/results.json"
    assert json.loads(out.read_text())["results"]["N-01"]["status"] == "pass"
    assert stat.S_IMODE(out.stat().st_mode) == 0o640
    assert not [p for p in out.parent.iterdir() if p.name.startswith(".pull-")]


def test_the_client_pins_the_host_key_and_sends_no_command(tmp_path):
    cfg = _cfg(tmp_path, _fake_ssh(tmp_path, DOC))
    helper.main(["hnx-hub-pull", "--config", str(cfg)])
    argv = json.loads((tmp_path / "argv.json").read_text())
    assert (
        "StrictHostKeyChecking=yes" in argv
        and "BatchMode=yes" in argv
        and "IdentitiesOnly=yes" in argv
    )
    assert f"UserKnownHostsFile={tmp_path / 'known_hosts'}" in argv
    # the destination is last, after `--`: nothing follows it, so the forced command decides what runs
    assert argv[-2:] == ["--", "producer"]


def test_an_asked_record_is_one_word_after_the_destination(tmp_path):
    ssh = _fake_ssh(tmp_path, DOC)
    cfg = _cfg(tmp_path, ssh, ask="agent-answers")
    assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 0
    argv = json.loads((tmp_path / "argv.json").read_text())
    assert argv[-3:] == ["--", "producer", "agent-answers"]
    for bad in ("two words", "-x", "a;b", ""):
        cfg = _cfg(tmp_path, ssh, ask=bad)
        assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 2


@pytest.mark.parametrize(
    ("body", "rc"),
    [("not json", 0), ("[1, 2]", 0), ("{}", 0), (DOC, 255)],
    ids=["not-json", "not-an-object", "empty-object", "ssh-failed"],
)
def test_a_bad_stream_leaves_the_previous_file_as_it_was(tmp_path, body, rc):
    cfg = _cfg(tmp_path, _fake_ssh(tmp_path, body, rc))
    prev = tmp_path / "files/invariants"
    prev.mkdir(parents=True)
    (prev / "results.json").write_text('{"previous": true}')
    assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 1
    assert json.loads((prev / "results.json").read_text()) == {"previous": True}
    assert not [p for p in prev.iterdir() if p.name.startswith(".pull-")]


def test_a_stream_over_the_cap_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(helper, "MAX_BYTES", 10)
    cfg = _cfg(tmp_path, _fake_ssh(tmp_path, DOC))
    assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 1
    assert not (tmp_path / "files/invariants/results.json").exists()


@pytest.mark.parametrize(
    "dest",
    [
        "../escape.json",
        "invariants/../../x.json",
        "/abs.json",
        "a/./b.json",
        "results.txt",
        "Upper.json",
    ],
)
def test_a_dest_outside_the_root_or_not_a_plain_json_path_is_a_configuration_error(tmp_path, dest):
    cfg = _cfg(tmp_path, _fake_ssh(tmp_path, DOC), dest=dest)
    assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 2
    assert not (tmp_path / "escape.json").exists() and not (tmp_path / "x.json").exists()


def test_a_symlinked_dest_directory_that_leaves_the_root_is_refused(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    cfg = _cfg(tmp_path, _fake_ssh(tmp_path, DOC))
    os.symlink(outside, tmp_path / "files/invariants")
    assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 2
    assert list(outside.iterdir()) == []


@pytest.mark.static
def test_the_role_wires_the_timer_as_a_calendar_and_keeps_the_key_out_of_the_environment():
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    assert defaults["status_hub_pulls"] == [] and defaults["status_hub_pull_key_ref"] == ""
    assert defaults["status_hub_pulls_oncalendar"].endswith(" UTC")
    timer = (ROLE / "templates/hnx-hub-pull.timer.j2").read_text()
    assert "OnCalendar=" in timer and "OnBootSec=" not in timer and "OnUnitActiveSec=" not in timer
    service = (ROLE / "templates/hnx-hub-pull.service.j2").read_text()
    assert (
        "ExecStart=/usr/bin/python3 -I /usr/local/libexec/hnx-hub/hnx-hub-pull --config" in service
    )
    assert (
        "ReadWritePaths={{ status_hub_root_dir }}" in service and "EnvironmentFile" not in service
    )
    tasks = (ROLE / "tasks/pulls.yml").read_text()
    assert 'mode: "0600"' in tasks and "no_log: true" in tasks
    validate = (ROLE / "tasks/validate.yml").read_text()
    assert "status_hub_pull_key_ref not in status_hub_secret_refs" in validate


# ---- bundle entries (ADR-0049 decision 7: every module's verdict files from one producer) ----


def _bundle_cfg(
    tmp_path: Path, ssh: Path, modules=("source-census",), directory="invariants"
) -> Path:
    cfg = json.loads(_cfg(tmp_path, ssh).read_text())
    e = cfg["entries"][0]
    del e["dest"]
    e["bundle"] = {"dir": directory, "modules": list(modules)}
    path = tmp_path / "pulls.json"
    path.write_text(json.dumps(cfg))
    return path


def _stream(**files) -> str:
    return json.dumps({"files": files})


def test_a_bundle_files_each_listed_modules_verdict_files_under_the_hub_chosen_dir(tmp_path):
    body = _stream(
        **{
            "source-census.daily.json": json.loads(DOC),
            "source-census.hourly.json": json.loads(DOC),
        }
    )
    cfg = _bundle_cfg(tmp_path, _fake_ssh(tmp_path, body))
    assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 0
    for name in ("source-census.daily.json", "source-census.hourly.json"):
        out = tmp_path / "files/invariants" / name
        assert json.loads(out.read_text())["results"]["N-01"]["status"] == "pass"
        assert stat.S_IMODE(out.stat().st_mode) == 0o640


@pytest.mark.parametrize(
    "name",
    [
        "alpha.hourly.json",  # a module the hub did not list
        "../escape.json",
        "source-census.json",  # no cadence
        "source-census.daily.json/../x.json",
        "SOURCE-CENSUS.daily.json",
        "results.json",  # the lab-checks file: a stream never names a file another pull owns
    ],
)
def test_a_bundle_member_the_hub_did_not_ask_for_is_dropped_never_filed(tmp_path, name):
    cfg = _bundle_cfg(tmp_path, _fake_ssh(tmp_path, _stream(**{name: json.loads(DOC)})))
    helper.main(["hnx-hub-pull", "--config", str(cfg)])
    filed = [p.name for p in (tmp_path / "files").rglob("*") if p.is_file()]
    assert filed == [".pulls.json"]  # the helper's own report, no member
    assert not (tmp_path / "escape.json").exists()


def test_a_bundle_member_that_is_not_an_object_is_dropped_and_the_others_still_filed(tmp_path):
    body = _stream(
        **{"source-census.daily.json": json.loads(DOC), "source-census.hourly.json": [1, 2]}
    )
    cfg = _bundle_cfg(tmp_path, _fake_ssh(tmp_path, body))
    assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 0
    assert sorted(p.name for p in (tmp_path / "files/invariants").iterdir()) == [
        "source-census.daily.json"
    ]


def test_a_stream_that_is_not_a_bundle_fails_and_keeps_the_previous_files(tmp_path):
    prev = tmp_path / "files/invariants"
    prev.mkdir(parents=True)
    (prev / "source-census.daily.json").write_text('{"previous": true}')
    cfg = _bundle_cfg(tmp_path, _fake_ssh(tmp_path, DOC))
    assert helper.main(["hnx-hub-pull", "--config", str(cfg)]) == 1
    assert json.loads((prev / "source-census.daily.json").read_text()) == {"previous": True}


@pytest.mark.parametrize(
    "bundle",
    [
        {"dir": "../x", "modules": ["a"]},
        {"dir": "invariants", "modules": []},
        {"dir": "invariants", "modules": ["Bad"]},
        {"dir": "invariants"},
        {"dir": "/abs", "modules": ["a"]},
    ],
)
def test_a_bad_bundle_configuration_is_refused(tmp_path, bundle):
    cfg = json.loads(_cfg(tmp_path, _fake_ssh(tmp_path, DOC)).read_text())
    e = cfg["entries"][0]
    del e["dest"]
    e["bundle"] = bundle
    (tmp_path / "pulls.json").write_text(json.dumps(cfg))
    assert helper.main(["hnx-hub-pull", "--config", str(tmp_path / "pulls.json")]) == 2


# ---- a producer that is not ready yet (LL-811) ----


def _report(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "files/.pulls.json").read_text())


def test_the_report_tells_a_producer_that_never_answered_from_one_that_stopped(tmp_path):
    cfg = str(_cfg(tmp_path, _fake_ssh(tmp_path, "", rc=255)))
    assert helper.main(["hnx-hub-pull", "--config", cfg]) == 1
    first = _report(tmp_path)
    entry = first["entries"]["lab-checks"]
    assert (entry["ok"], entry["ok_once"], entry["dest"]) == (
        False,
        False,
        "invariants/results.json",
    )
    assert entry["error"] == "ConnectionError: ssh exited 255"

    _fake_ssh(tmp_path, DOC)
    assert helper.main(["hnx-hub-pull", "--config", cfg]) == 0
    (tmp_path / "files/invariants/results.json").unlink()  # the report alone remembers
    _fake_ssh(tmp_path, "", rc=255)
    assert helper.main(["hnx-hub-pull", "--config", cfg]) == 1
    later = _report(tmp_path)
    assert (later["entries"]["lab-checks"]["ok"], later["entries"]["lab-checks"]["ok_once"]) == (
        False,
        True,
    )
    assert later["run"] != first["run"]


@pytest.mark.parametrize(
    "entry,left,once",
    [
        ({}, "invariants/results.json", True),
        ({}, "invariants/other.json", False),
        (
            {"bundle": {"dir": "invariants", "modules": ["sensor-a"]}},
            "invariants/sensor-a.hourly.json",
            True,
        ),
        (
            {"bundle": {"dir": "invariants", "modules": ["sensor-a"]}},
            "invariants/sensor-b.hourly.json",
            False,
        ),
    ],
)
def test_a_document_on_disk_proves_an_earlier_success_before_there_was_a_report(
    tmp_path, entry, left, once
):
    path = Path(_cfg(tmp_path, _fake_ssh(tmp_path, "", rc=255)))
    cfg = json.loads(path.read_text())
    if entry:
        cfg["entries"][0].pop("dest")
        cfg["entries"][0].update(entry)
    path.write_text(json.dumps(cfg))
    (tmp_path / "files" / left).parent.mkdir(parents=True)
    (tmp_path / "files" / left).write_text("{}")
    helper.main(["hnx-hub-pull", "--config", str(path)])
    assert _report(tmp_path)["entries"]["lab-checks"]["ok_once"] is once


def _slurped(run: str, **entries) -> dict:
    doc = {
        "run": run,
        "entries": {k: {"ok": ok, "ok_once": once} for k, (ok, once) in entries.items()},
    }
    return {"content": base64.b64encode(json.dumps(doc).encode()).decode()}


#: (what the report holds after the run, did the unit fail, does the play go on, what it says)
VERDICTS = {
    "only-a-new-producer": (
        ("b", {"new": (False, False), "old": (True, True)}),
        True,
        True,
        "NOT HOOKED UP YET: new.",
    ),
    "an-old-one-too": (
        ("b", {"new": (False, False), "old": (False, True)}),
        True,
        False,
        "worked before now fail: old",
    ),
    "no-new-report": (("a", {"new": (False, False)}), True, False, "left no report"),
    "no-report": (None, True, False, "left no report"),
    "no-pull-this-play": (("a", {"new": (False, False)}), False, True, "NOT HOOKED UP YET: new."),
    "all-fine": (("b", {"old": (True, True)}), False, True, ""),
}


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("case", sorted(VERDICTS))
def test_the_play_stops_only_for_a_producer_that_worked_before(tmp_path, case):
    after, failed, goes_on, says = VERDICTS[case]
    root = tmp_path / "files"
    root.mkdir()
    if after:
        content = base64.b64decode(_slurped(after[0], **after[1])["content"])
        (root / ".pulls.json").write_bytes(content)
    r = run_role(
        tmp_path,
        "status_hub",
        "pull_verdict",
        {
            "status_hub_root_dir": str(root),
            "status_hub_pull_failed": failed,
            "status_hub_pull_before": _slurped("a"),
        },
    )
    assert (r.returncode == 0) is goes_on, r.stdout + r.stderr
    assert says in r.stdout
    assert ("NOT HOOKED UP YET" in r.stdout) is (goes_on and bool(says))


@pytest.mark.parametrize(
    "file,pull,once,says",
    [
        (
            "invariants/results.json",
            {"dest": "invariants/results.json"},
            False,
            "not hooked up yet: the pull p",
        ),
        (
            "invariants/sensor-b.hourly.json",
            {"bundle": {"dir": "invariants", "modules": ["sensor-b"]}},
            False,
            "not hooked up yet",
        ),
        ("invariants/results.json", {"dest": "invariants/results.json"}, True, "No such file"),
        ("invariants/results.json", {"dest": "other.json"}, False, "No such file"),
    ],
)
def test_the_hubs_reading_says_not_hooked_up_yet(tmp_path, file, pull, once, says):
    (tmp_path / ".pulls.json").write_text(
        json.dumps({"run": "a", "entries": {"p": {"ok": False, "ok_once": once, **pull}}})
    )
    spec = SourceSpec(id="s", kind="poll-file", service="hub", capability="status-hub", interval_s=300,
                      what="w", file=file, mapping={"builtin": "invariants-results"})  # fmt: skip
    with pytest.raises(CollectError, match=says):
        COLLECTORS["poll-file"].collect(spec, CollectContext(root=tmp_path))
