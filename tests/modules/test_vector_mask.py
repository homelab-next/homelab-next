# SPDX-License-Identifier: Apache-2.0
"""Command lines in the log pipeline's rows: no recognised secret reaches any row (the raw archive
included), a masked record still parses, row ids do not move, and a masking error costs the command
text only.  Every secret here is invented."""

from __future__ import annotations

import json
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[2] / "modules" / "vector" / "roles" / "vector" / "files"),
)

from hnx_modules.vector import mask, ocsf, sidecar

from tests.modules.vector_addrs import DOC_A

NOW = datetime(2026, 11, 22, 12, 0, tzinfo=UTC)
ROUTE = "vector/siem-archives"
SECRET = "hunter2-example"
SPACED = "hunter2 example phrase"
# curl's sign-in options, apart from the command: the secret scan takes "curl", the option and an
# invented "name:password" on one line for a real login
U, USER = "-u", "--user"


def hexed(text: str) -> str:
    return text.encode().hex().upper()


def unhex(text: str) -> str:
    return bytes.fromhex(text).decode()


def audit_line(*records: str) -> str:
    return " ".join(
        f"type={r.split()[0]} msg=audit(1795000000.1:7): {r.split(' ', 1)[1]}" for r in records
    )


HEAD = (
    'SYSCALL arch=c000003e syscall=59 success=yes a0=55d0 a1=55d1 comm="tool" exe="/usr/bin/tool"'
)
SPLIT = hexed(f"--password={SPACED}")
PROCTITLE = hexed("\0".join(["tool", "--password", SPACED, "--port", "22"]))
FULL_LOG = audit_line(
    HEAD,
    f'EXECVE argc=9 a0="tool" a1="--password" a2="{SECRET}" a3={hexed("--token=" + SPACED)} '
    f'a4_len={len(SPLIT)} a4[0]={SPLIT[:20]} a4[1]={SPLIT[20:]} a5="--secret" a6={hexed(SPACED)} '
    f'a7_len=20 a7[0]="--api-key" a8="{SECRET}"',
    f"PROCTITLE proctitle={PROCTITLE}",
)
WIN_CMD = f'"C:\\x\\tool.exe" --password "{SPACED}" /q'
WIN_PARENT = f"cmd.exe /c tool --token {SECRET}"
WIN_MESSAGE = f'"Process Create:\r\nCommandLine: {WIN_CMD}\r\nParentCommandLine: {WIN_PARENT}\r\nProcess Command Line:\ttool --secret {SECRET}"'

EVENTS = {
    "audit": {
        "decoder": {"name": "auditd"},
        "full_log": FULL_LOG,
        "previous_output": FULL_LOG + "\n" + FULL_LOG,
        "rule": {"id": "80792", "level": 3, "description": f"Audit: tool --password {SECRET}"},
        "data": {
            "audit": {
                "type": "SYSCALL",
                "syscall": "59",
                "exe": "/usr/bin/tool",
                "execve": {
                    "a0": "tool",
                    "a1": "--password",
                    "a2": SECRET,
                    "a3": hexed("--token=" + SPACED),
                    "a4_len": str(len(SPLIT)),
                    "a4[0]": SPLIT[:20],
                    "a4[1]": SPLIT[20:],
                    "a5": "--secret",
                    "a6": SPACED,
                },
            }
        },
    },
    "user-cmd-hex": {
        "decoder": {"name": "auditd"},
        "full_log": audit_line(
            f'USER_CMD pid=1 msg=\'cwd="/root" cmd={hexed("tool --password " + SECRET)} exe="/usr/bin/sudo" res=success\''
        ),
        "data": {"audit": {"type": "USER_CMD", "exe": "/usr/bin/sudo"}},
    },
    "user-cmd-quoted": {
        "decoder": {"name": "auditd"},
        "full_log": audit_line(f"USER_CMD pid=1 msg='cmd=\"--password={SECRET}\" res=success'"),
        "data": {"audit": {"type": "USER_CMD", "cmd": hexed("mysql -p" + SECRET)}},
    },
    "windows": {
        "decoder": {"name": "windows_eventchannel"},
        "full_log": json.dumps(
            {
                "win": {
                    "system": {"message": WIN_MESSAGE},
                    "eventdata": {"commandLine": WIN_CMD, "parentCommandLine": WIN_PARENT},
                }
            }
        ),
        "rule": {"id": "92000", "level": 3, "description": f"Process: {WIN_PARENT}"},
        "data": {
            "win": {
                "system": {"message": WIN_MESSAGE},
                "eventdata": {
                    "image": "C:\\x\\tool.exe",
                    "commandLine": WIN_CMD,
                    "parentCommandLine": WIN_PARENT,
                },
            }
        },
    },
    "sudo": {
        "decoder": {"name": "sudo"},
        "full_log": f"Dec 01 00:00:00 host sudo[9]:  op : PWD=/root ; USER=root ; ENV=API_TOKEN={SECRET} ; "
        f"COMMAND=/usr/bin/tool '--password={SPACED}' --token {SECRET}",
        "data": {"command": f"/usr/bin/tool --password '{SPACED}'"},
    },
}


def rows_of(event, **kw):
    event = {"timestamp": "2026-11-22T11:00:00.000+0000", "agent": {"name": "h"}} | event
    return ocsf.map_event(event, "siem", ROUTE, NOW, **kw)


@pytest.mark.parametrize("name", sorted(EVENTS))
def test_an_invented_secret_reaches_no_row_in_plain_hex_or_split_form(name):
    rows = rows_of(EVENTS[name])
    text = json.dumps(rows)
    for leak in ("hunter2", hexed("hunter2"), hexed("hunter2").lower(), SPLIT[20:]):
        assert leak not in text
    assert "[REDACTED]" in text or hexed("[REDACTED]") in text
    raw = dict(rows)["raw_archive"]
    assert "hunter2" not in raw["full_log"] and "hunter2" not in raw["raw"]
    json.loads(raw["raw"])


def test_a_masked_record_still_parses():
    rows = dict(rows_of(EVENTS["audit"]))
    log = rows["raw_archive"]["full_log"]
    fields = dict(re.findall(r" (a\d+(?:\[\d+\])?|a\d+_len|proctitle|exe|comm)=(\S+)", log))
    assert fields["a0"] == '"tool"' and fields["a1"] == '"--password"'
    assert fields["a2"] == '"[REDACTED]"' and fields["exe"] == '"/usr/bin/tool"'
    assert unhex(fields["a3"]) == "--token=[REDACTED]"
    assert unhex(fields["a4[0]"]) == "--password=[REDACTED]" and "a4[1]" not in fields
    assert fields["a4_len"] == str(len(fields["a4[0]"]))
    assert unhex(fields["a6"]) == "[REDACTED]"  # it was written in hex, so it is again
    assert unhex(fields["proctitle"]).split("\0") == [
        "tool", "--password", "[REDACTED]", "--port", "22",
    ]  # fmt: skip
    execve = json.loads(rows["raw_archive"]["raw"])["data"]["audit"]["execve"]
    assert unhex(execve["a3"]) == "--token=[REDACTED]" and execve["a1"] == "--password"
    assert rows["process_activity"]["process_path"] == "/usr/bin/tool"
    assert rows["process_activity"]["process_cmd_line"].startswith("tool --password [REDACTED]")
    user = dict(rows_of(EVENTS["user-cmd-hex"]))["raw_archive"]["full_log"]
    assert unhex(re.search(r" cmd=([0-9A-F]+) ", user)[1]) == "tool --password [REDACTED]"
    win = json.loads(dict(rows_of(EVENTS["windows"]))["raw_archive"]["full_log"])["win"]
    assert win["eventdata"]["commandLine"] == '"C:\\x\\tool.exe" --password "[REDACTED]" /q'


def test_the_command_line_of_a_file_watch_event_is_masked_everywhere():
    """A watch (auditd group `persistence`) records no EXECVE, but every event carries the writing
    program's PROCTITLE. An invented value in it must not reach a row, plain or in hex."""
    value = "synthetic-value-2"
    title = hexed("\0".join(["sh", "-c", "echo x > /etc/cron.d/x", f"--password={value}"]))
    event = {
        "decoder": {"name": "auditd"},
        "full_log": audit_line(
            'SYSCALL arch=c000003e syscall=257 success=yes comm="sh" exe="/usr/bin/dash" key="cron"',
            'PATH item=1 name="/etc/cron.d/x" nametype=CREATE',
            f"PROCTITLE proctitle={title}",
        ),
        "rule": {"id": "80790", "level": 3, "description": "Linux persistence write (auditd)"},
        "data": {"audit": {"key": "cron", "exe": "/usr/bin/dash"}},
    }
    rows = rows_of(event)
    text = json.dumps(rows)
    for leak in (value, hexed(value)):
        assert leak not in text and leak.upper() not in text
    log = dict(rows)["raw_archive"]["full_log"]
    assert unhex(re.search(r"proctitle=([0-9A-Fa-f]+)", log)[1]).endswith("--password=[REDACTED]")
    assert not dict(rows).get("process_activity", {}).get("process_cmd_line")


def test_a_proctitle_cut_short_inside_a_secret_is_masked_with_its_execve_argument():
    url = "redis://:" + SECRET + "@cache.example.com"
    log = audit_line(
        HEAD,
        f'EXECVE argc=2 a0="tool" a1="{url}"',
        f"PROCTITLE proctitle={hexed(chr(0).join(['tool', url[:16]]))}",
    )
    out = mask.mask_text(log)
    assert "hunter" not in out and hexed("hunter") not in out


@pytest.mark.parametrize("name", sorted(EVENTS))
def test_row_ids_are_made_from_the_event_as_it_came(name):
    event = {"timestamp": "2026-11-22T11:00:00.000+0000", "agent": {"name": "h"}} | EVENTS[name]
    seed = ocsf.seed_of(ROUTE, event)
    for table, row in rows_of(EVENTS[name]):
        assert row["uid"] == ocsf.uid_for(seed, table)


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("git clone ssh://bob:hunter2@example.com/r", "git clone ssh://bob:[REDACTED]@example.com/r"),
        (f"cli redis://:hunter2@{DOC_A}:6379", f"cli redis://:[REDACTED]@{DOC_A}:6379"),
        ("psql postgresql://u:hun@ter2@db.example.com/x", "psql postgresql://u:[REDACTED]@db.example.com/x"),
        ("curl -H 'Authorization: hunter2 x' u", "curl -H 'Authorization: [REDACTED]' u"),
        ('curl -H "Authorization: token hunter2" u', 'curl -H "Authorization: token [REDACTED]" u'),
        ("sshpass -p hunter2 ssh -p 22 h", "sshpass -p [REDACTED] ssh -p 22 h"),
        ("sshpass -phunter2 ssh h", "sshpass -p[REDACTED] ssh h"),
        ("sshpass -p 12345 ssh h", "sshpass -p [REDACTED] ssh h"),
        ("env MYSQL_PWD=hunter2 mysql", "env MYSQL_PWD=[REDACTED] mysql"),
        ("sudo SIGNING_KEY=hunter2 make", "sudo SIGNING_KEY=[REDACTED] make"),
        (f"curl {U} bob:hunter2 https://example.com", f"curl {U} bob:[REDACTED] https://example.com"),
        ("sh -c 'tool --client-secret hunter2'", "sh -c 'tool --client-secret [REDACTED]'"),
        ("tool --password 'a hunter2", "tool --password [REDACTED]"),
    ],
)  # fmt: skip
def test_a_command_line_secret_is_masked(command, expected):
    assert mask.redact_command_line(command) == expected
    assert mask.redact_command_line(expected) == expected
    argv = mask.mask_argv(command.split(" "))
    assert "hunter2" not in " ".join(argv) or "'" in command or '"' in command


@pytest.mark.parametrize(
    "command",
    [
        "find /usr -perm -4000 -print0 -path /x",
        "docker run -p 8080:80 -p8443:443/tcp img",
        "ssh -p 22 op@host.example.com",
        "scp -P 2222 /etc/ssl/x.pem host:/tmp/",
        "git clone https://example.com" + ":8443/r@v1",
        "make sort_key=name SIGNING_KEY=/etc/keys/x",
        "pg_dump --no-password dbname",
        "curl -u bob https://example.com",
        "tool --password-stdin --verbose",
    ],
)
def test_ordinary_paths_ports_hosts_and_options_are_kept(command):
    assert mask.redact_command_line(command) == command
    assert mask.mask_argv(command.split(" ")) == command.split(" ")


def test_text_without_a_command_is_left_as_it_is():
    for text in (
        '{"ts":1.0,"id.orig_h":"' + DOC_A + '","uri":"/a?cmd=1&proctitle=2"}',
        "session opened for user root",
    ):
        assert mask.mask_text(text) == text


def _envelope(event):
    return json.dumps({"route": ROUTE, "event": event})


def _sidecar(line):
    cfg = sidecar.load_config(
        {"schema": sidecar.CONFIG_SCHEMA, "routes": {ROUTE: {"kind": "siem", "observe": "agent"}}}
    )
    counters = sidecar.Counters()
    out = sidecar.handle_line(
        line, cfg, sidecar.RuntimeTable(), sidecar.SourceTable(), NOW, counters
    )
    return [json.loads(x) for x in out], counters


def test_a_masking_error_keeps_the_event_without_its_command_text(monkeypatch, capsys):
    def boom(event):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(mask, "mask_event", boom)
    for name, event in EVENTS.items():
        rows, counters = _sidecar(_envelope(event))
        assert rows[0]["table"] == "raw_archive", name
        assert "hunter2" not in json.dumps(rows) and hexed("hunter2") not in json.dumps(rows), name
        assert "full_log" not in rows[0]["row"]
        assert counters[ROUTE]["mask_failed"] == 1
    assert SECRET not in capsys.readouterr().err


def test_an_event_the_remap_cannot_map_is_kept_masked_with_the_same_id(monkeypatch):
    good, _ = _sidecar(_envelope(EVENTS["audit"]))

    def boom(*a):
        raise RuntimeError("x")

    monkeypatch.setitem(ocsf.MAPPERS, "siem", boom)
    rows, counters = _sidecar(_envelope(EVENTS["audit"]))
    assert counters[ROUTE]["unmapped"] == 1 and len(rows) == 1 and good
    assert "hunter2" not in json.dumps(rows) and hexed("hunter2") not in json.dumps(rows)


def test_a_broken_line_that_holds_a_command_is_kept_without_it():
    broken = json.dumps(EVENTS["audit"])[:-40]
    rows, counters = _sidecar(json.dumps({"route": ROUTE, "line": broken}))
    assert [r["table"] for r in rows] == ["raw_archive"]
    assert "hunter2" not in json.dumps(rows)
    assert counters[ROUTE]["mask_failed"] == 1


# ------------------------------------------------------------ what a review's invented input found
R = "[REDACTED]"
S = "hunter2"
LONG = "hunter2hunter2hu"  # 16 characters: long enough to be a token in the user's place


def masked_to(command):
    """A case written with {s} for the secret: the line, and the line with it masked."""
    return command.replace("{s}", S), command.replace("{s}", R)


@pytest.mark.parametrize(
    "command",
    [
        f"nmap -p22,80 {DOC_A}",
        "cp -pr /a /b",
        "mkdir -pv /srv/x",
        "ss -pltn",
        "tar -pxzf a.tgz",
        "journalctl -perr",
        "docker run -p8080:80 img",
        "ssh -p2222,x host",
        "mysql db ; nmap -p22,80 h",
        "mysql -p hunter2db",  # the database, not a password
        "net user bob * /add",
        "net user bob /delete",
        "openssl rsa -passin file:/etc/x/pw -passout env:PW",
        "tool --password-file /etc/x/pw",
        "tool --token-path=/run/x --secret-name db --api-key-id 7 --password-env PW",
        "TOKEN_FILE=/run/x SECRET_DIR=/etc/x AWS_ACCESS_KEY_ID=abc PASSWORD_LENGTH=12 make",
        "gpg --key /etc/ssl/a.pem",
        "tool --key ./a --key ~/b --key C:\\x\\a.key --key site.crt",
        "sort --key 2,2 --key 3",
        "curl -sS https://example.com/a",
        "git clone https://bob@example.com/r",
        "git clone https://example.com" + ":8443/r@v1",
        "useradd -m bob",
        "tool --no-password dbname",
    ],
)
def test_a_port_a_path_or_a_name_is_not_a_password(command):
    assert mask.redact_command_line(command) == command


@pytest.mark.parametrize(
    "command",
    [
        *[f"{p} -h db -p{{s}} x" for p in ("mysql", "mysqldump", "mariadb-admin", "mycli", "7z", "unrar")],
        "cd /x && mysql -p{s}",
        "true || mysql -p{s}",
        "a | mysql -p{s}",
        "a;mysql -p{s}",
        "(mysql -p{s})",
        "sudo -u root env A=1 nohup timeout 5 nice -n 5 /usr/bin/mysql -p{s}",
        'sh -c "mysql -p{s} db"',
        "docker login -u bob -p {s} registry.example.com",
        "podman login -p {s} r",
        "nerdctl login -p {s} r",
        "helm registry login -u bob -p {s} r",
        "redis-cli -h c -a {s} ping",
        "valkey-cli -a {s}",
        "net user bob {s} /add",
        "curl -su bob:{s} u",
        "curl -sSu bob:{s} u",
        "curl -subob:{s} u",
        f"curl {USER} bob:{{s}} u",
        "openssl rsa -passin pass:{s} -passout pass:{s}",
        "openssl enc -pass pass:{s}",
        "htpasswd -b /etc/x bob {s}",
        "htpasswd -nb bob {s}",
        "garage key import -n k1 AKEXAMPLE {s}",
        "docker exec garage /garage key import AKEXAMPLE {s}",
        "garage -c /etc/garage.toml key import AKEXAMPLE {s} -n k1",
        "mc --insecure alias set lab http://store.example.com AKEXAMPLE {s} --api S3v4",
        "ldapsearch -x -D cn=x -w {s} -b dc=x",
        "ldappasswd -s {s} -w {s} uid=bob",
        "openssl enc -k {s} -in a",
        "useradd -p {s} bob",
        "usermod -p {s} bob",
        "smbclient //h/s -U bob%{s}",
        "rpcclient -Ubob%{s} h",
        "tool --db-pass {s}",
        "tool -Password {s}",
        "tool -Token:{s}",
        "tool -secret={s}",
        "tool --passphrase {s}",
        "tool --access-key={s} --secret-key {s}",
        "tool --key {s}",
        "tool --key={s}",
        "ConvertTo-SecureString {s} -AsPlainText -Force",
        "ConvertTo-SecureString -String '{s}' -AsPlainText",
        "$env:API_TOKEN='{s}'",
        "$env:DB_PASSWORD = '{s}'",
        """curl -d '{"password":"{s}"}' u""",
        """curl -d "{\\"api_key\\": \\"{s}\\"}" u""",
        "curl -H 'X-Api-Key: {s}' u",
        "curl -H 'X-Auth-Token: {s}' u",
        "curl -H 'Private-Token: {s}' u",
        "curl -H 'Proxy-Authorization: Basic {s}' u",
        "curl -H 'Cookie: a={s}; b={s}' u",
        "curl https://{s}@example.com/r",
    ],
)  # fmt: skip
def test_each_named_form_is_masked_in_text_and_as_arguments(command):
    line = command.replace("{s}", S if "://{s}@" not in command else LONG)
    out = mask.redact_command_line(line)
    assert S not in out and R in out
    assert mask.redact_command_line(out) == out


@pytest.mark.parametrize(
    "argv",
    [
        ["docker", "login", "-p", S],
        ["net", "user", "bob", S, "/add"],
        ["htpasswd", "-b", "f", "bob", S],
        ["sh", "-c", f"cd /x && mysql -p{S}"],
        ["tool", "--db-pass", f"{S} with spaces"],
        ["curl", "-H", f"X-Api-Key: {S} more"],
    ],
)
def test_an_argument_list_is_masked_by_its_program(argv):
    assert S not in " ".join(mask.mask_argv(argv))


@pytest.mark.parametrize(
    "url",
    [
        "postgres://u:{s}/x@db.example.com/d",
        "https://u:a@{s}@example.com",
        "amqp://u:{s}/{s}@mq.example.com",
        "git+https://x-access-token@example.com",
        "https://ghp_{s}@example.com",
        "https://github_pat_{s}@example.com",
        "https://glpat-{s}@example.com",
    ],
)
def test_a_url_password_runs_to_the_last_at_sign(url):
    out = mask.redact_command_line(url.replace("{s}", S))
    assert S not in out and R in out and out.endswith(("example.com", "example.com/d"))


SCRIPT = f"$x = 1\nConvertTo-SecureString '{S}' -AsPlainText\nInvoke-X -Password {S}"


@pytest.mark.parametrize("field", ["scriptBlockText", "details", "payload", "contextInfo"])
def test_script_and_registry_fields_are_masked_and_withheld(field):
    message = f'"Creating Scriptblock text (1 of 1):\r\n{SCRIPT}\r\nDetails: mysql -p{S}"'
    win = {"system": {"message": message}, "eventdata": {field: SCRIPT}}
    event = {"data": {"win": win}, "full_log": json.dumps({"win": win})}
    assert S not in json.dumps(mask.mask_event(event))
    # log text that is not masked field by field is withheld with the rest when masking fails
    event["data"]["extra_data"] = f"--password {S}"
    event |= {"previous_log": f"x --password {S}", "previous_output": f"y --password {S}"}
    kept = json.dumps(mask.withhold(event))
    assert S not in kept and field not in kept and "extra_data" not in kept


def test_a_file_diff_is_masked_in_the_field_and_in_the_log_line():
    diff = f"< a=1\n> password={S}\n> DB_PASSWORD={S}"
    event = {"syscheck": {"path": "/etc/x", "diff": diff}, "full_log": f"changed:\n{diff}"}
    assert S not in json.dumps(mask.mask_event(event))
    assert "diff" not in mask.withhold(event)["syscheck"]


#: input a sender could write to stall a regular expression
SLOW = {
    "labels": "ine:" + " A" * 50000,
    "curl-u": "curl -u " * 12500,
    "curl": "curl " * 20000,
    "jwt": "eyJ-" * 25000,
    "dash-p": "-p" * 50000,
    "password": "--password " * 9000,
    "userinfo": "a:b@" * 25000,
    "quotes": "'" * 100000,
    "double-quotes": '\\"' * 50000,
    "urls": "a://:" * 20000,
    "names": "PASS" * 25000,
    "json": '"password":"' * 8000,
    "headers": "Cookie: " * 12000,
    "records": "audit(" + "type=EXECVE " * 9000,
    "record-args": "type=EXECVE msg=audit(1.1:1): " + "a0=--password " * 7000,
    "user-cmd": "audit( " + "cmd=a " * 16000,
    "kept-names": "PASSWORD_ID=" * 9000,
    "kept-keys": "--key=/" * 14000,
    "kept-paths": "X_PWD=/" * 14000,
    "ampersands": "&" * 60000,
    "spaced-ampersands": "& " * 30000,
    "quote-lines": "'\n" * 30000,
    "marks": "> " * 30000,
    "mark-lines": "> \n" * 20000,
    "sign-on-marks": "[org.keycloak.events] " * 9000,
    "sign-on-lines": "[org.keycloak.events] x\n" * 9000,
    "sign-on-names": "[org.keycloak.events] " + 'username="' * 14000,
    "sign-on-keys": "[org.keycloak.events] " + "a_name" * 9000,
    "sign-on-value": '[org.keycloak.events] username="' + "\\" * 100001,
}


def cpu_seconds(call, value) -> float:
    began = time.process_time()
    call(value)
    return time.process_time() - began


def in_proportion(call, text: str, measure=cpu_seconds) -> bool:
    """Four times the text takes about four times the CPU time; a pattern that backtracks takes
    sixteen times or more, and nine times is the limit. A busy machine disturbs a measurement
    upwards, so each length counts with the smallest of three, taken in turns. Under 0.05 s for
    the whole text there is nothing to judge."""
    whole, quarter = [], []
    for _ in range(3):
        whole.append(measure(call, text))
        if min(whole) < 0.05:
            return True
        quarter.append(measure(call, text[: len(text) // 4]))
    return min(whole) < 9 * min(quarter)


@pytest.mark.parametrize("name", sorted(SLOW))
def test_masking_takes_time_in_proportion_to_the_text(name):
    def diff(value):
        mask.mask_event({"syscheck": {"diff": value}, "full_log": value})

    for call in (mask.redact_command_line, mask.mask_text, diff):
        assert in_proportion(call, SLOW[name]), call.__name__


@pytest.mark.parametrize(
    "whole, quarter, verdict",
    [
        pytest.param([0.4, 0.4, 0.4], [0.1, 0.1, 0.1], True, id="proportional"),
        pytest.param([1.6, 1.6, 1.6], [0.1, 0.1, 0.1], False, id="quadratic"),
        pytest.param([2.25, 2.25, 2.25], [0.25, 0.25, 0.25], False, id="nine-times"),
        pytest.param([2.0, 2.0, 2.0], [0.25, 0.25, 0.25], True, id="eight-times"),
        pytest.param([0.04], [], True, id="too-short-to-judge"),
        pytest.param([0.06, 0.04], [0.001], True, id="short-after-a-disturbed-whole"),
        pytest.param([1.6, 1.6, 1.6], [0.5, 0.1, 0.1], False, id="quadratic-disturbed-quarter"),
        pytest.param([2.0, 0.4, 0.4], [0.1, 0.1, 0.1], True, id="proportional-disturbed-whole"),
    ],
)
def test_time_out_of_proportion_is_seen(whole, quarter, verdict):
    # made-up seconds for the text (8 characters) and its quarter (2): no clock decides here
    readings = {8: iter(whole), 2: iter(quarter)}
    assert in_proportion(None, "x" * 8, lambda call, value: next(readings[len(value)])) is verdict


def test_cpu_seconds_runs_the_call_and_counts_its_time():
    seen = []
    assert cpu_seconds(lambda n: seen.append(sum(range(n))), 1_000_000) > 0
    assert seen == [sum(range(1_000_000))]


# ------------------------------------------------------------ what a second review found
LINES = [
    "# don't remove\nnet user bob {s} /add\nWrite-Host 'ok'",
    "# it's ok\nDB_HOST=x mysql -p{s}\n# that's it",
    "echo hi & net user bob {s} /add",
    "sleep 1 & mysql -p{s}",
    "sudo -nu root mysql -p{s}",
    "sudo -iu root mysql -p{s}",
    "sudo --user root mysql -p{s}",
    "timeout -vk 5 9 mysql -p{s}",
    "nice --adjustment 5 mysql -p{s}",
    "env --unset A mysql -p{s}",
]


def _copies(text):
    """One windows event holding ``text`` wherever such an event repeats a command."""
    win = {
        "system": {"message": f'"Creating Scriptblock text (1 of 1):\r\n{text}"'},
        "eventdata": {"scriptBlockText": text, "commandLine": text},
    }
    return {"data": {"win": win}, "full_log": json.dumps({"win": win})}


@pytest.mark.parametrize("line", LINES)
def test_a_second_review_input_is_masked_in_every_copy(line):
    command, masked = masked_to(line)
    assert mask.redact_command_line(command) == masked
    out = mask.mask_event(_copies(command))
    assert S not in json.dumps(out) and R in out["data"]["win"]["eventdata"]["scriptBlockText"]
    assert R in out["data"]["win"]["system"]["message"] and R in out["full_log"]


@pytest.mark.parametrize(
    "diff",
    [
        "1c1\n> mysql -p{s}\n",
        "1c1\n< mysql -p{s}\n---\n> true\n",
        "@@ -1 +1 @@\n-mysql -p{s}\n+mysql -h db -p{s}\n",
        "2a3\n> # don't\n> net user bob {s} /add\n> echo 'x'\n",
    ],
)
def test_a_diff_line_is_read_behind_its_mark(diff):
    text = diff.replace("{s}", S)
    event = {"syscheck": {"diff": text}, "full_log": f"File changed.\nWhat changed:\n{text}"}
    out = mask.mask_event(event)
    assert S not in json.dumps(out)
    assert out["syscheck"]["diff"] == diff.replace("{s}", R)


@pytest.mark.parametrize(
    "command",
    [
        "ssh -o PasswordAuthentication=no host",
        "ssh -oPasswordAuthentication=yes host",
        "ansible-playbook --ask-become-pass site.yml",
        "ansible-playbook --ask-vault-pass site.yml",
        "ansible-playbook --ask-pass site.yml",
        "docker build --secret" + "=id=npm,src=.npmrc .",
        "docker build --secret id=npm,src=.npmrc .",
        "docker build --secret type=env,id=x .",
        "tool --token none --password=false DB_PASSWORD=0 SECRET='ask'",
        "curl https://example.com/a?x=1&y=2",
        "sudo -uroot nmap -p22 h",
        "sudo --user=root nmap -p22 h",
    ],
)
def test_a_switch_a_flag_or_a_reference_is_kept(command):
    assert mask.redact_command_line(command) == command
    assert mask.mask_argv(command.split(" ")) == command.split(" ")
    out = mask.mask_event(_copies(command))
    assert out == _copies(command)
    assert (
        mask.mask_event({"syscheck": {"diff": "> " + command}})["syscheck"]["diff"]
        == "> " + command
    )
