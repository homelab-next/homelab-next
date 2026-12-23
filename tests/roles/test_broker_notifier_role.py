# SPDX-License-Identifier: Apache-2.0
"""The broker role's notifier settings: unset, the unit and the environment file are byte for byte
what they are without them; set, ``hnx broker serve`` reads exactly what the role renders; what
``serve`` would refuse at start is refused before anything is written."""

import grp
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import test_control_plane_roles as cp
import yaml
from rolerun import ANSIBLE, run_cases
from test_control_plane_roles import BROKER, LOOP, REGISTRY, _here_registry, _manifest, _render

from homelabnext.broker import cli

pytestmark = pytest.mark.requires_tool("ansible-playbook")

ROLE = cp.ROLES / "broker"
TOPIC = "example-topic-7f3a"
TOKEN = "fake-token-9c2e"
#: the ports are apart from the name, as the other role tests build their endpoints
NAME = "notify.lab.test"
TLS, PLAIN, NO_SUCH_PORT = 443, 80, 99999
URL = f"https://{NAME}:{TLS}"
SET = {
    "broker_network": True,
    "broker_notify_topic": TOPIC,
    "broker_notify_token_ref": "secret:broker/notify-token",
    "broker_notify_ceiling": "red",
    "broker_notify_endpoint": URL,
}
ENV = {
    "HNX_SECRET_BROKER_NOTIFY_TOKEN": TOKEN,
    "HNX_SECRET_BROKER_NOTIFY_TOPIC": TOPIC,
    "HNX_SECRET_BROKER_DEMO_API_TOKEN": "fake-demo",  # BROKER's own handler secret
}
#: every other notifier setting, without the switch
OFF = {
    **{k: v for k, v in SET.items() if k.startswith("broker_notify_")},
    "broker_notify_topic": "",
    "broker_notify_pairs_dir": "/var/lib/homelabnext/notify-pairs",
}


def _task(file: str, name: str) -> dict:
    def walk(tasks):
        for t in tasks:
            yield t
            yield from walk(t.get("block", []))

    tasks = yaml.safe_load((ROLE / "tasks" / file).read_text())
    return next(t for t in walk(tasks) if t.get("name") == name)


def _cut_unit(text: str) -> str:
    """The unit template as it is without the notifier: its block and its ReadWritePaths part."""
    out, blocks = re.subn(
        r"\{% if broker_notify_topic %\}\n.*?\{% endif %\}\n\{% endif %\}\n", "", text, flags=re.S
    )
    out, paths = re.subn(r"\{\{ \(' ' ~ broker_notify_pairs_dir[^\n]*?else '' \}\}", "", out)
    out, proc = re.subn(
        r"\{% if broker_notify_topic and .*?\{% else %\}\n(ProcSubset=pid\n)\{% endif %\}\n",
        r"\1",
        out,
        flags=re.S,
    )
    assert (blocks, paths, proc) == (1, 1, 1)
    assert "notify" not in out
    return out


def _secrets_env(tmp_path, content: str, extra: dict) -> bytes:
    """The role's secrets.env task with ``content``, run as the test's own user."""
    task = _task("main.yml", "Write the handlers' secrets (HNX_BROKER_SECRET_<NAME>, "
                 "readable by root and the broker)")  # fmt: skip
    dest = tmp_path / "secrets.env"
    copy = {"dest": str(dest), "content": content, "mode": "0600"}
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
             "tasks": [{"ansible.builtin.copy": copy, "no_log": task["no_log"]}]}]  # fmt: skip
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    vars_ = {**defaults, "broker_handler_plan": [], "broker_secret_refs": {}, **extra}
    r = _play(tmp_path, play, vars_)
    assert r.returncode == 0, r.stdout + r.stderr
    return dest.read_bytes()


def _play(tmp_path, play, vars_):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    (tmp_path / "vars.json").write_text(
        json.dumps({"ansible_python_interpreter": sys.executable,
                    "hnx_registry_file": str(REGISTRY), **vars_})
    )  # fmt: skip
    return subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-e", f"@{tmp_path / 'vars.json'}",
         str(tmp_path / "play.yml")],
        capture_output=True, text=True, cwd=tmp_path,
        env=dict(os.environ, ANSIBLE_CONFIG=str(ANSIBLE / "ansible.cfg"),
                 ANSIBLE_HOME=str(tmp_path / ".ansible"), ANSIBLE_NOCOLOR="1", **ENV),
    )  # fmt: skip


def test_without_a_topic_the_unit_and_environment_are_byte_for_byte_as_before(
    tmp_path, monkeypatch
):
    assert shutil.which("ansible-playbook")
    unset = _render(tmp_path / "unset", "broker", BROKER)["hnx-broker.service"]
    off = _render(tmp_path / "off", "broker", {**BROKER, **OFF})["hnx-broker.service"]
    before = tmp_path / "before" / "broker"
    shutil.copytree(ROLE, before)
    template = before / "templates/hnx-broker.service.j2"
    template.write_text(_cut_unit(template.read_text()))
    monkeypatch.setattr(cp, "ROLES", before.parent)
    old = _render(tmp_path / "old", "broker", BROKER)["hnx-broker.service"]
    assert unset.encode() == off.encode() == old.encode()

    content = _task("main.yml", "Write the handlers' secrets (HNX_BROKER_SECRET_<NAME>, "
                    "readable by root and the broker)")["ansible.builtin.copy"]["content"]  # fmt: skip
    cut, n = re.subn(r"\{% if broker_notify_topic .*?\{% endif %\}\n", "", content, flags=re.S)
    assert n == 1
    refs = {"broker_secret_refs": {"DEMO": "secret:broker/notify-token"}}
    assert _secrets_env(tmp_path / "e1", content, {**refs, **OFF}) == _secrets_env(
        tmp_path / "e2", cut, refs
    )


@pytest.mark.parametrize("topic", [TOPIC, "secret:broker/notify-topic"])
def test_serve_reads_the_names_the_role_renders(tmp_path, monkeypatch, topic):
    conf = tmp_path / "conf"
    conf.mkdir()
    user = pwd.getpwuid(os.getuid()).pw_name
    group = grp.getgrgid(os.getgid()).gr_name
    pairs = "/var/lib/homelabnext/notify-pairs"
    settings = {**BROKER, **SET, "broker_notify_topic": topic, "broker_config_dir": str(conf),
                "broker_notify_pairs_dir": pairs}  # fmt: skip
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    unit = _render(tmp_path / "unit", "broker", settings)["hnx-broker.service"]
    content = _task("main.yml", "Write the handlers' secrets (HNX_BROKER_SECRET_<NAME>, "
                    "readable by root and the broker)")["ansible.builtin.copy"]["content"]  # fmt: skip
    env_file = _secrets_env(tmp_path / "env", content, settings).decode()

    # the topic's own task, as the role writes it
    vars_ = {**yaml.safe_load((ROLE / "defaults/main.yml").read_text()),
             **yaml.safe_load((ROLE / "vars/main.yml").read_text()), **settings,
             "broker_user": user, "broker_group": group}  # fmt: skip
    write = _task("main.yml", "Write the notifier's topic")
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
             "tasks": [{k: v for k, v in write.items() if k != "register"}]}]  # fmt: skip
    r = _play(tmp_path / "topic", play, vars_)
    assert r.returncode == 0, r.stdout + r.stderr
    assert TOPIC not in r.stdout + r.stderr
    written = conf / "notify-topic"
    assert written.read_text() == TOPIC + "\n"
    assert stat.S_IMODE(written.stat().st_mode) == 0o400

    # neither the topic nor the token in the unit; the topic's file and the token's name are
    assert TOPIC not in unit and TOKEN not in unit
    assert "ReadWritePaths=" in unit and f" {pairs}/broker\n" in unit
    assert "\nProcSubset=pid\n" not in unit  # the pairs record needs the boot id
    for name in [k for k in os.environ if k.startswith(("HNX_BROKER_", "HNX_NOTIFY_"))]:
        monkeypatch.delenv(name)
    for line in unit.splitlines():
        if line.startswith("Environment="):
            monkeypatch.setenv(*line.removeprefix("Environment=").split("=", 1))
    for line in env_file.splitlines():
        if not line.startswith("#"):
            name, value = line.split("=", 1)
            monkeypatch.setenv(name, value.strip("'"))
    monkeypatch.delenv("HNX_NOTIFY_PAIRS_DIR")  # /var/lib is not the test's to make

    args = cli._parser().parse_args(
        ["serve", "--socket", "/run/x.sock", "--state", str(tmp_path / "state")]
    )
    notifier = cli.notifier_from_args(args)
    sender = notifier.sender.inner
    assert str(notifier.sender.ceiling) == str(cli.ceiling_arg("red"))
    assert sender.default_topic == TOPIC and sender.base_url() == URL
    assert sender._auth() == f"Bearer {TOKEN}"
    assert f"Environment=HNX_NOTIFY_PAIRS_DIR={pairs}\n" in unit
    monkeypatch.setenv("HNX_NOTIFY_PAIRS_DIR", pairs)
    assert cli._parser().parse_args(["serve", "--socket", "s"]).notify_pairs_dir == pairs


def _registry(tmp_path, name: str, **row) -> str:
    """The test registry with a notify row."""
    doc = yaml.safe_load(Path(_here_registry(tmp_path)).read_text())
    doc["services"]["notify"] = {"capability": "notify", "host": NAME, "port": TLS,
                                 "scheme": "https", **row}  # fmt: skip
    path = tmp_path / f"registry-{name}.yml"
    path.write_text(yaml.safe_dump(doc))
    return str(path)


def test_the_notifier_refuses_what_serve_would_and_accepts_the_rest(tmp_path, monkeypatch):
    plain = _registry(tmp_path, "open", auth="none", tlp_ceiling="red")
    authed = _registry(tmp_path, "authed", auth="own")
    http = _registry(tmp_path, "http", auth="own", scheme="http", port=PLAIN)
    other = _registry(tmp_path, "other", capability="events")
    tcp = _registry(tmp_path, "tcp", auth="none", scheme="tcp")
    base = {**BROKER, **SET, "broker_manifest": _manifest(tmp_path, "lab-broker-proof"),
            "hnx_registry_file": authed}  # fmt: skip
    row_url = {"broker_notify_endpoint": ""}
    accepted = [
        {},
        {"broker_notify_pairs_dir": "/var/lib/homelabnext/notify-pairs"},
        row_url,  # the row's https url
        {
            "hnx_registry_file": plain,
            "broker_notify_ceiling": "",
            "broker_notify_token_ref": "",
            **row_url,
        },  # the row's ceiling; an open server needs no token
        {"broker_notify_endpoint": f"http://{LOOP}:{PLAIN}"},
        {"broker_notify_topic": "secret:broker/notify-topic"},
        {"broker_notify_topic": "", "broker_network": False, "broker_notify_endpoint": ""},
    ]
    refused = {
        "1 to 64 letters": [
            {"broker_notify_topic": "two words"},
            {"broker_notify_ceiling": "purple"},
            {"broker_notify_token_ref": "a-literal-token"},
            {"broker_notify_pairs_dir": "/tmp/pairs"},  # no-tmp: refused input
        ],
        "overlaps the broker's": [
            {"broker_notify_pairs_dir": "/var/lib/hnx-broker"},
            {"broker_notify_pairs_dir": "/var/lib/hnx-broker/state/pairs"},
            {"broker_notify_pairs_dir": "/var/lib/site", "broker_data_root": "/var/lib/site/data"},
        ],
        "must be http(s)://host:port": [
            {"broker_notify_endpoint": f"https://user@{NAME}:{TLS}"},
            {"broker_notify_endpoint": f"https://{NAME}"},  # serve wants the port
            {"broker_notify_endpoint": f"https://{NAME}:{NO_SUCH_PORT}"},
            {"broker_notify_endpoint": f"{URL}/topics"},  # and no path
            {"broker_notify_endpoint": f"http://[::1]:{PLAIN}"},  # serve loses the brackets
            # the row's url is checked with no token too
            {"hnx_registry_file": tcp, "broker_notify_token_ref": "", **row_url},
        ],
        "broker_network is false": [{"broker_network": False}],
        "must name the registry's notify row": [
            {"hnx_registry_file": other},
            {"broker_notify_id": "absent", **row_url},
        ],
        "a topic needs broker_notify_ceiling": [
            {"broker_notify_ceiling": ""},
            {"hnx_registry_file": plain, "broker_notify_ceiling": "amber"},
        ],
        "needs broker_notify_token_ref": [
            {"broker_notify_token_ref": ""},
        ],
        "plaintext http": [
            {"hnx_registry_file": http, **row_url},
            {"broker_notify_endpoint": f"http://{NAME}:{PLAIN}"},
        ],
        "does not resolve": [
            {"broker_notify_token_ref": "secret:broker/absent"},
            {"broker_notify_topic": "secret:broker/absent-topic"},
        ],
    }
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    cases = accepted + [c for group in refused.values() for c in group]
    results = run_cases(tmp_path, "broker", "validate", base, cases)
    assert results[: len(accepted)] == [(False, "")] * len(accepted), results[: len(accepted)]
    rest = iter(results[len(accepted) :])
    for sentence, group in refused.items():
        for case in group:
            failed, msg = next(rest)
            assert failed and sentence in msg, (case, failed, msg)


def test_the_notifier_is_checked_before_anything_is_written():
    tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    assert tasks[0]["ansible.builtin.include_tasks"] == "validate.yml"
    start = _task("main.yml", "Enable and start the broker, restarting it when its unit, "
                  "manifest, handlers or secrets changed")  # fmt: skip
    state = start["ansible.builtin.systemd_service"]["state"]
    assert "broker_notify_file is changed" in state
    # the topic's file goes only after the restart: the loaded unit may still name it until then
    names = [x.get("name", "") for x in tasks]
    removed = names.index("Remove the notifier's topic when notifications are off")
    assert removed > names.index(start["name"])


@pytest.mark.parametrize("configured", [True, False])
def test_health_says_whether_a_notifier_is_configured(tmp_path, configured):
    if configured:
        (tmp_path / "notify-topic").write_text(TOPIC + "\n")
        (tmp_path / "notify-topic").chmod(0o400)
    names = [
        "Look at the notifier's topic file",
        "Fail when a notifier is set but its topic file is not the broker's alone",
        "Say whether a notifier is configured",
    ]
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
             "tasks": [_task("health.yml", n) for n in names]}]  # fmt: skip
    vars_ = {"broker_config_dir": str(tmp_path), "broker_user": pwd.getpwuid(os.getuid()).pw_name,
             "broker_notify_topic": TOPIC if configured else ""}  # fmt: skip
    r = _play(tmp_path / "health", play, vars_)
    assert r.returncode == 0, r.stdout + r.stderr
    assert TOPIC not in r.stdout
    said = "a notifier is configured" if configured else "no notifier is configured"
    assert said in r.stdout
    if configured:  # set in the inventory, gone from the host
        (tmp_path / "notify-topic").unlink()
        r = _play(tmp_path / "gone", play, vars_)
        assert r.returncode != 0 and "is missing" in r.stdout
