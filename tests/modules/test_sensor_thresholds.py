# SPDX-License-Identifier: Apache-2.0
"""The network-sensor module's global thresholds: the role renders the thresholds file from its
variable before the deploy gate (so the gate loads it), keeps the previous file for the rescue, and
leaves a reload marker that only a reload (or a restart that loaded the file) clears. The default
bounds the per-packet TCP stream-event rules, which fire on every packet of a flow whose sequence
state the engine lost (one backup flow raised ~1,400 alerts/s for hours), and leaves the handshake
and injection events unbounded."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
TASKS = next(
    t
    for t in sorted(ROOT.glob("modules/*/roles/*/tasks/main.yml"))
    if "A placeholder address-groups include" in t.read_text()
)
ROLE = TASKS.parents[1]
PFX = ROLE.name
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
SPECS = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"]
# the stream events that fire per packet once a flow is desynchronised (bounded by default) and the
# ones that are rare and security-relevant (never bounded by default): handshake anomalies, suspected
# injection, a packet on the wrong thread
PER_PACKET = {
    2210020,
    2210021,
    2210029,
    2210044,
    2210045,
    2210046,
    2210050,
    2210051,
    2210053,
    2210056,
    2210061,
}
NEVER = {2210002, 2210057, 2210058, 2210059}


def _doc():
    return yaml.safe_load(TASKS.read_text())


def _block_tasks():
    (gate,) = [t for t in _doc() if t.get("name") == "Rules, HOME_NET and the gate"]
    return gate


@pytest.mark.static
def test_the_default_bounds_exactly_the_per_packet_stream_events_once_a_minute_per_source():
    sids = [t["sig_id"] for t in DEFAULTS[PFX + "_thresholds"]]
    assert set(sids) == PER_PACKET and len(sids) == len(PER_PACKET)
    assert not set(sids) & NEVER
    # every entry relies on the documented defaults: limit, by_src, 1 per 60 s
    assert all(set(t) == {"sig_id"} for t in DEFAULTS[PFX + "_thresholds"])
    tpl = (ROLE / "templates" / "threshold.config.j2").read_text()
    for frag in (
        "type {{ t.type | default('limit') }}",
        "track {{ t.track | default('by_src') }}",
        "count {{ t.count | default(1) | int }}",
        "seconds {{ t.seconds | default(60) | int }}",
    ):
        assert frag in tpl


@pytest.mark.static
def test_the_spec_default_is_the_role_default_and_the_configuration_names_the_rendered_file():
    opts = SPECS["main"]["options"]
    assert opts[PFX + "_thresholds"]["default"] == DEFAULTS[PFX + "_thresholds"]
    assert opts[PFX + "_threshold_file"]["default"] == DEFAULTS[PFX + "_threshold_file"]
    conf = next((ROLE / "templates").glob("*.yaml.j2")).read_text()
    assert "threshold-file: {{ " + PFX + "_config_dir }}/{{ " + PFX + "_threshold_file }}" in conf


@pytest.mark.static
def test_the_thresholds_are_rendered_before_the_gate_and_restored_by_the_rescue():
    gate = _block_tasks()
    names = [t["name"] for t in gate["block"]]
    render = names.index("Render the thresholds")
    assert (
        names.index(
            "Keep the previous thresholds to restore if the gate fails (only when they are about to change)"
        )
        < render
    )
    assert render < next(i for i, n in enumerate(names) if n.startswith("The deploy gate"))
    assert "Restore the previous thresholds" in [t["name"] for t in gate["rescue"]]


@pytest.mark.static
def test_a_threshold_change_alone_is_a_reload_not_a_restart():
    doc = _doc()
    (apply,) = [t for t in doc if t.get("name") == "Apply the thresholds to the running sensor"]
    reload_task = apply["block"][0]
    assert reload_task["ansible.builtin.command"]["argv"][1:] == ["-c", "reload-rules"]
    assert PFX + "_conf is not changed" in reload_task["when"]
    (svc,) = [t for t in doc if t.get("name", "").startswith("Start the sensor")]
    restart = svc["block"][1]
    assert "_threshold" not in str(restart["when"])  # thresholds never cause a restart


def _run(tmp_path, thresholds, conf):
    gate = _block_tasks()["block"]
    keep = {
        "Would the thresholds change",
        "Keep the previous thresholds to restore if the gate fails (only when they are about to change)",
        "Render the thresholds",
        "Mark a threshold reload as pending (removed only by a successful reload)",
    }
    (check,) = [t for t in _doc() if t.get("name") == "Validate the global thresholds"]
    tasks = [check] + [t for t in gate if t["name"] in keep]
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {
                PFX + "_config_dir": str(conf),
                PFX + "_threshold_file": "threshold.config",
                PFX + "_thresholds": thresholds,
                PFX + "_file_pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z",
            },
            "tasks": tasks,
        }
    ]
    (tmp_path / "p.yml").write_text(yaml.safe_dump(play))
    return subprocess.run(
        [
            "ansible-playbook",
            "-i",
            "localhost,",
            "-e",
            "ansible_python_interpreter=auto_silent",
            str(tmp_path / "p.yml"),
        ],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env={
            "ANSIBLE_ROLES_PATH": str(ROLE.parent),
            "PATH": __import__("os").environ["PATH"],
            "HOME": str(tmp_path),
            "ANSIBLE_TEMPLATE_PATH": str(ROLE / "templates"),
        },
    )


@pytest.mark.requires_tool("ansible-playbook")
def test_the_file_renders_once_marks_a_reload_and_is_stable(tmp_path):
    conf = tmp_path / "etc"
    conf.mkdir()
    (conf / "threshold.config").write_text("# the package's comments only\n")
    # the template module looks for templates beside the play; point it at the role's
    (tmp_path / "templates").symlink_to(ROLE / "templates")
    r = _run(tmp_path, DEFAULTS[PFX + "_thresholds"], conf)
    assert r.returncode == 0, r.stdout + r.stderr
    lines = [
        ln
        for ln in (conf / "threshold.config").read_text().splitlines()
        if ln and not ln.startswith("#")
    ]
    assert (
        lines[0]
        == "threshold gen_id 1, sig_id 2210020, type limit, track by_src, count 1, seconds 60"
    )
    assert len(lines) == len(PER_PACKET)
    assert (conf / "threshold.config.hnx-prev").read_text() == "# the package's comments only\n"
    marker = conf / ".threshold.config.hnx-reload-pending"
    assert marker.exists()
    marker.unlink()  # as a successful reload would
    again = _run(tmp_path, DEFAULTS[PFX + "_thresholds"], conf)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert not marker.exists()


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "bad",
    [
        [{"sig_id": 0}],
        [{"sig_id": 2210029}, {"sig_id": 2210029}],
        [{"sig_id": 2210029, "type": "suppress"}],
        [{"sig_id": 2210029, "track": "by_flow"}],
        [{"sig_id": 2210029, "seconds": 0}],
    ],
)
def test_a_malformed_entry_is_refused_before_anything_is_written(tmp_path, bad):
    conf = tmp_path / "etc"
    conf.mkdir()
    (tmp_path / "templates").symlink_to(ROLE / "templates")
    r = _run(tmp_path, bad, conf)
    assert r.returncode != 0
    assert not (conf / "threshold.config").exists()
