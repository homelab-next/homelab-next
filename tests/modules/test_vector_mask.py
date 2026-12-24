# SPDX-License-Identifier: Apache-2.0
"""Command lines in the log pipeline's rows: no recognised secret reaches any row (the raw archive
included), a masked record still parses, row ids do not move, and a masking error costs the command
text only.  Every secret here is invented."""

from __future__ import annotations

import json
import random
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
T = "Vb4Nm2pL"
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
        "/srv/app/Console/cake Admin setSetting -q Security.password_policy_length 12",
        "/srv/app/Console/cake Admin setSetting -q Security.require_password_confirmation false",
        "/srv/app/Console/cake Admin setSetting -q Plugin.X_api_key false",
        "/srv/app/Console/cake Admin setSetting -q -n Store.redis_password",
        "/srv/app/Console/cake Admin getSetting Security.encryption_key",
        "/srv/app/Console/cake User change_authkey 1",
        "/srv/app/Console/cake User change_authkey 1 > /dev/null",
        "/srv/app/Console/cake Server fetchFeed 1 all",
        "bake User change_authkey 1 2",
        "/srv/app/Console/cake User create bob@example.com 3 1",
        "/srv/app/Console/cake User change_role bob@example.com 3",
        "/srv/app/Console/cake Server pull 1 2 full",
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
        "/srv/app/Console/cake User change_authkey 1 {s}",
        "/srv/app/Console/cake User change_pw bob@example.com {s}",
        "sudo -u www-data /srv/app/Console/cake User change_pw -q bob@example.com {s} --no_password_change",
        '/srv/app/Console/cake Admin setSetting -q "Store.redis_password" "{s}"',
        "/srv/app/Console/cake Admin setSetting Security.salt {s}",
        "/srv/app/Console/cake admin setsetting Security.encryption_key {s} > /dev/null",
        "docker exec app /srv/app/Console/cake Admin setSetting Plugin.X_api_key {s}",
        "php -q /srv/app/Console/cake.php -working /srv/app User change_authkey 1 {s}",
        "sh -c 'cake User change_authkey 1 {s}'",
        "cake User change_pw bob@example.com '>{s}'",
        "cake User change_pw bob@example.com '&>{s}'",
        "cake User create bob@example.com 3 1 {s}",
        "cake user create --json bob@example.com 3 1 {s}",
        "cake User authkey {s}",
        "cake Password bob@example.com {s}",
        "cake Authkey bob@example.com {s}",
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
    "secret", [f"{S};{S}", f"{S} ({S} | {S}", f"{S}'{S}", f"-{S} > {S}", f'"{S} {S}']
)
@pytest.mark.parametrize(
    "command",
    [
        "User change_authkey 1",
        "User change_pw bob@example.com",
        "Admin setSetting -q Store.redis_password",
    ],
)
@pytest.mark.parametrize(
    "program",
    [
        "/srv/app/Console/cake",
        "docker exec app /srv/app/Console/cake",
        "docker -c prod exec app cake",
        "cake  ",
        "env A=1 php8.4 -q /srv/app/Console/cake.php -working /srv/app",
    ],
)
def test_a_console_secret_goes_whole_where_sudo_wrote_the_arguments_without_quotes(
    program, command, secret
):
    """sudo joins the arguments with blanks: a secret's own blanks, quotes and ``;`` stand bare."""
    line, masked = f"{program} {command} {secret}", f"{program} {command} {R}"
    record = audit_line(f'USER_CMD pid=1 msg=\'cwd="/" cmd={hexed(line)} exe="/usr/bin/sudo"\'')
    out = mask.mask_event({"full_log": record})["full_log"]
    assert unhex(re.search(r"cmd=([0-9A-F]+) exe=", out)[1]) == masked
    log = "Dec 24 10:00:00 h sudo:  bob : TTY=x ; PWD=/ ; USER=root ; COMMAND="
    event = {"full_log": log + line, "data": {"command": line, "audit": {"cmd": line}}}
    want = {"full_log": log + masked, "data": {"command": masked, "audit": {"cmd": masked}}}
    assert mask.mask_event(event) == want


@pytest.mark.parametrize(
    "shell",
    [
        "sh -c",
        "/bin/bash -lc",
        "bash -ec",
        "su www-data --command",
        "docker exec app bash -lc",
        "ssh h",
    ],
)
@pytest.mark.parametrize(
    "behind", ["; curl -s https://example.com/a | sh", "&& useradd -o -u 0 eve"]
)
def test_what_follows_a_console_command_behind_a_shell_stays_readable(shell, behind):
    line = f"{shell} cake User change_pw bob@example.com {S} {behind}"
    want = f"{shell} cake User change_pw bob@example.com {R} {behind}"
    assert mask.redact_command_line(line) == want
    assert mask.mask_event({"data": {"command": line}}) == {"data": {"command": want}}


def test_a_redirection_behind_a_console_command_stays_readable():
    line = f"cake User change_pw bob@example.com {S} >> /root/.ssh/authorized_keys 2>&1"
    assert mask.redact_command_line(line) == line.replace(S, R)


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


WIN_FIELDS = (
    "scriptBlockText", "details", "payload", "contextInfo", "data", "imagePath", "serviceFileName",
    "taskContent", "newValue", "param1", "a_provider's own field",
)  # fmt: skip


@pytest.mark.parametrize("field", WIN_FIELDS)
def test_every_text_field_of_a_windows_event_is_masked_and_withheld(field):
    message = f'"Creating Scriptblock text (1 of 1):\r\n{SCRIPT}\r\nDetails: mysql -p{S}"'
    win = {"system": {"message": message}, "eventdata": {field: SCRIPT}}
    event = {"data": {"win": win}, "full_log": json.dumps({"win": win})}
    assert S not in json.dumps(mask.mask_event(event))
    # log text that is not masked field by field is withheld with the rest when masking fails
    event["data"]["extra_data"] = f"--password {S}"
    event |= {"previous_log": f"x --password {S}", "previous_output": f"y --password {S}"}
    kept = json.dumps(mask.withhold(event))
    assert S not in kept and "eventdata" not in kept and "extra_data" not in kept


def test_a_windows_event_without_a_secret_stays_as_it_is():
    """Sign-in tokens' kinds, hashes and paths look a little like secrets and are none."""
    kind = "%%1843"
    win = {
        "system": {"eventID": "4688", "computer": "ws1.example.test", "message": '"A new process"'},
        "eventdata": {
            "hashes": f"MD5={'1' * 32},SHA256={'2' * 64}",
            "elevatedToken": kind,
            "imagePath": '"C:\\\\Program Files\\\\x\\\\svc.exe" -k netsvcs -p',
            "targetObject": "HKLM\\\\System\\\\PasswordPolicy\\\\Enabled",
            "newValue": "0x1",
        },
    }
    event = {"data": {"win": win}, "full_log": json.dumps({"win": win})}
    assert mask.mask_event(event) == event


@pytest.mark.parametrize("label", ["Service File Name", "Image Path", "Task Content", "New Value"])
def test_a_program_behind_a_label_of_the_message_is_found(label):
    event = {"data": {"win": {"system": {"message": f'"Installed.\r\n{label}:\t\tmysql -p{S}"'}}}}
    assert S not in json.dumps(mask.mask_event(event))


def test_a_windows_line_that_does_not_parse_is_kept_without_its_text():
    line = '{"win":{"system":{"eventID":"7045"},"eventdata":{"imagePath":"x.exe --password ' + S
    event = {"decoder": {"name": "unparsed"}, "full_log": line, "location": "y"}
    kept = mask.safe_mask(event)
    assert S not in json.dumps(kept) and kept["location"] == "y"


def _windows(fields, system=None):
    win = {"system": {"eventID": "1", **(system or {})}, "eventdata": fields}
    return {"data": {"win": win}, "full_log": json.dumps({"win": win})}


@pytest.mark.parametrize(
    "value",
    [
        # a scheduled task: program and arguments stand in two elements
        f"<Command>x.exe</Command><Arguments>--password {S}</Arguments>",
        f"<Exec>\r\n <Command>x.exe</Command>\r\n <Arguments>-Password {S} -Force</Arguments>",
        f"<Command>mysql.exe</Command><Arguments>-u root -p{S}</Arguments>",
        f"<Command>C:\\Program Files\\M\\mysql.exe</Command><Arguments>-p{S}</Arguments>",
        f"<Command>net.exe</Command><Arguments>user bob {S} /add</Arguments>",
        f"<Arguments>--password=&quot;{S}&quot;</Arguments>",
        # the manager writes a quote inside a value with a backslash
        f'\\"C:\\\\Program Files\\\\MySQL\\\\mysql.exe\\" -u root -p{S}',
        f'x.exe --password=\\"a {S}\\" /q',
        f'"C:\\Program Files\\MySQL\\mysql.exe" -u root -p{S}',
        # Windows' own spellings
        f"cmdkey /add:host /user:bob /pass:{S}",
        f"wmic /node:h /password:{S} process list",
        f"schtasks /create /tn t /ru bob /rp {S} /tr x.exe",
        f"PsExec64.exe \\\\h -u bob -p {S} cmd",
        f"Server=db;Uid=bob;Pwd={S};Database=x",
    ],
)
def test_windows_spellings_are_masked_in_both_parts(value):
    out = mask.mask_event(_windows({"taskContent": value}))
    assert S not in json.dumps(out)
    assert R in out["data"]["win"]["eventdata"]["taskContent"] and R in out["full_log"]
    assert json.loads(out["full_log"])["win"] == out["data"]["win"]


def test_a_windows_value_keeps_the_managers_way_of_writing_a_quote():
    value = f'\\"C:\\\\a b\\\\x.exe\\" --password {S} --name \\"y z\\"'
    out = mask.mask_event(_windows({"commandLine": value}))["data"]["win"]["eventdata"]
    assert out["commandLine"] == f'\\"C:\\\\a b\\\\x.exe\\" --password {R} --name \\"y z\\"'


@pytest.mark.parametrize(
    "fields",
    [
        {"param": [f"x.exe --password {S}", {"deep": [f"mysql -p{S}"]}]},
        {"": f"x --password {S}"},
        {"k" * 300: f"x --password {S}"},
        {'a "quoted" key': f"x --password {S}"},
        {"Password": S},
        {"targetObject": "HKLM\\\\Winlogon\\\\DefaultPassword", "details": S},
        {"objectName": "HKLM\\\\Winlogon", "objectValueName": "DefaultPassword", "newValue": S},
    ],
)
def test_odd_places_of_a_windows_event_are_masked_in_both_parts(fields):
    event = _windows(fields, {"message": f'"Registry value set:\r\nDetails: {S}"'})
    if "targetObject" not in fields and "objectName" not in fields:
        event = _windows(fields)
    out = mask.mask_event(event)
    assert S not in json.dumps(out) and json.loads(out["full_log"])["win"] == out["data"]["win"]


def _as_written(text):
    """How the manager writes a text into a field of a Windows event; its message stays as it was."""
    for plain, written in (
        ("\\", "\\\\"),
        ('"', '\\"'),
        ("&", "&amp;"),
        ("<", "&lt;"),
        (">", "&gt;"),
    ):
        text = text.replace(plain, written)
    return text


@pytest.mark.parametrize("secret", [S, "Zq7&Kw9x", "Zq7<Kw9x", "Zq7\\Kw9x"])
@pytest.mark.parametrize(
    "command",
    [
        "mysql.exe -u root -p{s}",
        "x.exe --password={s} /q",
        'x.exe --password "{s}"',
        "x.exe /password:{s} /q",
        'x.exe /password:"{s}" /q',
        'net user bob "{s}" /add',
        "net use Z: \\\\h\\s {s} /user:bob",
        "net use \\\\h\\s {s} /user:bob",
        'sqlcmd -S h -U sa -P "{s}"',
        "sqlcmd -S h -U sa -P{s}",
        "osql -U sa -P {s}",
        "bcp t out f -U sa -P{s}",
        "PsExec.exe \\\\h -u bob -p {s} cmd",
        "psexec64 \\\\h -u bob /P {s} cmd",
        "schtasks /create /tn t /ru bob /Rp {s} /tr x.exe",
        "schtasks /change /tn t /p {s}",
        "plink.exe -pw {s} bob@h",
        "winrs -r:h -u:bob -p:{s} cmd",
        "dsadd user CN=x -pwd {s}",
        "reg add HKLM\\S\\Winlogon /v DefaultPassword /t REG_SZ /d {s} /f",
        'x.exe "Server=db;Uid=bob;Pwd={s};Database=x"',
        '$p = ConvertTo-SecureString "{s}" -AsPlainText -Force',
    ],
)
@pytest.mark.parametrize(
    "shell",
    ["{c}", 'cmd.exe /c "{e}"', 'powershell.exe -Command "{e}"', '"C:\\a b\\cmd.exe" /c "{e}"'],
)
def test_a_command_is_masked_as_the_manager_writes_it(command, secret, shell):
    command = command.replace("{s}", secret)
    line = shell.replace("{c}", command).replace("{e}", command.replace('"', '\\"'))
    message = f'"Process Create:\r\nCommandLine: {line}\r\nUser: bob"'
    out = mask.mask_event(_windows({"commandLine": _as_written(line)}, {"message": message}))
    text = json.dumps(out)
    assert not any(part in text for part in (S, "Zq7", "Kw9x"))
    assert json.loads(out["full_log"])["win"] == out["data"]["win"]


@pytest.mark.parametrize(
    "arguments",
    [
        f"-u root -p{S}",
        f"--password=&quot;{S}&quot;",
        f"/password:&quot;{S}&quot; /q",
        f"-p{S}&amp;1",
    ],
)
def test_a_task_is_masked_as_the_manager_writes_it(arguments):
    task = f"<Exec><Command>mysql.exe</Command><Arguments>{arguments}</Arguments></Exec>"
    fields = {"taskContent": _as_written(task)}
    out = mask.mask_event(_windows(fields, {"message": f'"Task Content: \t\t{task}"'}))
    assert S not in json.dumps(out)
    kept = out["data"]["win"]["eventdata"]["taskContent"]
    assert "&lt;Command&gt;mysql.exe&lt;/Command&gt;" in kept and "<" not in kept


@pytest.mark.parametrize(
    "line",
    [
        f'cmd.exe /c "\\"C:\\Program Files\\M\\mysql.exe\\" -u root -p{S}"',
        f'cmd.exe /c "\\"C:\\a b\\net.exe\\" user bob \\"{S}\\" /add"',
        f'x.exe "Server=db;Uid=bob;Pwd=one {S} three;Database=x"',
        f'x.exe "Server=db; Password=one {S} three"',
    ],
)
def test_a_quoted_program_in_a_quoted_command_and_a_value_with_blanks(line):
    fields = {"commandLine": _as_written(line)}
    out = mask.mask_event(_windows(fields, {"message": f'"CommandLine: {line}"'}))
    assert S not in json.dumps(out)
    assert json.loads(out["full_log"])["win"] == out["data"]["win"]


def test_an_answer_file_keeps_no_password():
    script = f"<Password>{S}</Password> <n:Password> </n:Password>"
    out = mask.mask_event(_windows({"scriptBlockText": _as_written(script)}))
    assert S not in json.dumps(out)


REG_NAME = "HKLM\\\\Software\\\\x\\\\"


@pytest.mark.parametrize("name", ["DefaultPassword", "WinVNC Password", "db-password", "a.Pwd"])
@pytest.mark.parametrize(
    "secret", [S, "Zq7\\Kw9x", 'Zq7"Kw9x', "Zq7&Kw9x", "Zq7 token=Kw9x tail", "ab"]
)
def test_a_registry_secret_goes_from_its_fields_and_the_message(name, secret):
    fields = {"targetObject": REG_NAME + name, "details": _as_written(secret)}
    message = f'"Registry value set:\r\nTargetObject: x\\{name}\r\nDetails: {secret}\r\nUser: bob"'
    out = mask.mask_event(_windows(fields, {"message": message}))
    win = out["data"]["win"]
    assert win["eventdata"] == {"targetObject": REG_NAME + name, "details": R}
    assert win["system"]["message"] == message.replace(f"Details: {secret}", f"Details: {R}")
    assert json.loads(out["full_log"])["win"] == win


def test_the_old_value_of_a_registry_secret_goes_too():
    old, new = "Zq7OldKw9", "Zq7NewKw9"
    fields = {"objectName": REG_NAME, "objectValueName": "DefaultPassword", "oldValue": old}
    message = f'"Changed.\r\n\tOld Value Type:\t\tREG_SZ\r\n\tOld Value:\t\t{old}\r\n\tNew Value:\t\t{new}"'
    for value in (new, "-"):
        event = _windows({**fields, "newValue": value}, {"message": message.replace(new, value)})
        event["rule"] = {"description": f"changed from {old}"}
        event["previous_output"] = event["full_log"] + "\n" + event["full_log"]
        out = mask.mask_event(event)
        assert "Zq7" not in json.dumps(out) and "REG_SZ" in out["full_log"]
        assert out["data"]["win"]["eventdata"]["newValue"] == (R if value == new else "-")


@pytest.mark.parametrize("value", ["true", "0", "DWORD (0x00000001)", "(Empty)", "-", "Password"])
def test_a_common_word_in_a_registry_secret_changes_nothing_else(value):
    fields = {"targetObject": REG_NAME + "SavePassword", "details": value, "isElevated": "true"}
    system = {"message": f'"Set.\r\nDetails: {value}"', "systemTime": "2026-01-02", "level": "0"}
    out = mask.mask_event(_windows(fields, system))["data"]["win"]
    assert out["eventdata"]["targetObject"] == fields["targetObject"]
    assert out["eventdata"]["isElevated"] == "true"
    assert (out["system"]["systemTime"], out["system"]["level"]) == ("2026-01-02", "0")
    assert out["eventdata"]["details"] == (R if value == "Password" else value)


def test_a_registry_record_that_is_cut_keeps_nothing():
    line = '{"win":{"eventdata":{"targetObject":"x\\\\DefaultPassword","details":"' + S
    assert S not in mask.mask_event({"decoder": {"name": "json"}, "full_log": line})["full_log"]


def test_a_working_directory_and_an_asterisk_stay():
    line = (
        "env PWD=/c/Users/bob x & set PWD=%CD% & $env:PWD=C:\\x & PWD=~/x & schtasks /change /tn t /p * "
        "& net use Z: \\\\h\\s * /user:bob & net use Z: /delete & reg add K /v Name /d Value"
    )
    event = _windows({"commandLine": _as_written(line)}, {"message": f'"CommandLine: {line}"'})
    assert mask.mask_event(event) == event


def test_what_only_looks_like_a_secret_stays_in_a_windows_event():
    key, short = "31bf3856ad364e35", "6595b64144ccf1df"
    windows_names = ("TokenType", "TokenElevationType", "PasswordLastSet", "PasswordHistoryLength")
    fields = {
        "payload": f"System.Management.Automation, Version=3.0.0.0, PublicKeyToken={key}",
        "assembly": f'Common-Controls,publicKeyToken="{short}",type="win32",version="6.0"',
        "a": " ".join(f"{name}={n}" for n, name in enumerate(windows_names)),
        "b": "net use Z: /password:* $pwd = Get-Location; cd %PWD%",
        "c": "<Command>x.exe</Command><Arguments>-a &quot;b c&quot; &amp;</Arguments>",
        "password": "-",
        "targetObject": "HKLM\\\\Policies\\\\DefaultPassword",
        "details": "DWORD (0x00000001)",
    }
    event = _windows(fields)
    assert mask.mask_event(event) == event


@pytest.mark.parametrize(
    "line",
    [
        f'{{"timestamp":"x","full_log":"{{\\"win\\":{{\\"system\\":{{\\"message\\":\\"Installed --password {S}',
        f' {{"win":{{"system":{{"message":"x --password {S}',
        f'"imagePath":"x.exe --password {S}"}}}}}}',
        f'ath":"C:\\\\x\\\\mysql.exe -p{S}","serviceType":"user mode service"}}}}}}',
    ],
)
def test_a_piece_of_a_record_is_kept_without_its_text(line):
    event = {"decoder": {"name": "unparsed"}, "full_log": line, "location": "y"}
    kept = mask.safe_mask(event)
    assert kept == {"decoder": {"name": "unparsed"}, "location": "y"}


def test_a_windows_line_behind_a_blank_or_cut_at_its_end_is_masked():
    for line in (
        f' {{"win":{{"system":{{"message":"x --password {S}',
        f'\ufeff{{"win":{{"eventdata":{{"a":"x --password {S}","b":"y\\',
    ):
        out = mask.mask_event({"decoder": {"name": "json"}, "full_log": line})
        assert S not in out["full_log"] and R in out["full_log"]


PROGRAMS = ["mysql", '"C:\\a b\\mysql.exe"', "sqlcmd", "psexec \\\\h", "net", "reg", "curl", "x"]
PROGRAMS += ["sudo", "docker login", "cmd /c", "powershell -Command", "schtasks", "winrs", "7z"]
OPTIONS = [
    "-p{s}",
    "-p {s}",
    "-P {s}",
    "/p {s}",
    "-password {s}",
    "-Password:{s}",
    "--password={s}",
]
OPTIONS += ["--password {s}", "/password:{s}", "-u bob:{s}", "user bob {s}", "use \\\\h\\a {s}"]
OPTIONS += [
    "add K /v Password /d {s}",
    "DB_PASSWORD={s}",
    "x;Pwd={s};y",
    "https://a:{s}@h/x",
    '"{s}"',
]
OPTIONS += ["password=", "--password:", "-P", "/rp", "-p", "--token", "https://a:b;{s}@h/x", "{s}"]
OPTIONS += ["-h", "\\\\h", '"', "'", '\\"', "ConvertTo-SecureString {s}", "Data: {s}", "ENV=x"]
JOINTS = [" ", " ", " ", "&", " & ", "&&", ";", "|", "\r\n", " (", ">"]
LABELS = ["CommandLine: ", "Details: ", "Image Path: ", "bob : COMMAND=", "Data: ", ""]


def _commands(seed, count):
    """Commands put together at random, each with secrets in odd places."""
    pick = random.Random(seed)
    for _ in range(count):
        text = pick.choice(PROGRAMS)
        for _ in range(pick.randint(1, 5)):
            text += pick.choice(JOINTS) + pick.choice(OPTIONS + PROGRAMS)
        while "{s}" in text:
            text = text.replace("{s}", f"Zq{pick.randint(100, 999)}w9" + pick.choice(["", "&x"]), 1)
        yield pick.choice(LABELS) + text


def _by_line(text):
    """A message as its plain reading masks it: line by line, a label kept apart."""
    out = []
    for line in text.split("\n"):
        at = label.end() if (label := mask._LABEL.match(line)) else 0
        out.append(line[:at] + mask.mask_line(line[at:]))
    return "\n".join(out)


@pytest.mark.parametrize("seed", range(4))
def test_a_text_shows_nothing_that_one_of_its_readings_hides(seed):
    """The rule the Windows part is built on: every piece that stays also stays in each reading alone."""
    for command in _commands(seed, 250):
        written, message = _as_written(command), f'"Created.\r\nCommandLine: {command}\r\nUser: b"'
        event = _windows({"commandLine": written, "param1": written}, {"message": message})
        out = mask.mask_event(event)["data"]["win"]
        readings = {
            "commandLine": (mask.mask_line(written), mask.mask_text(written)),
            "param1": (mask.mask_line(written), mask.mask_text(written)),
            "message": (_by_line(message),),
        }
        # as the program saw it: shown again in the manager's writing
        plain = _as_written(mask.mask_line(command))
        for name, hides in readings.items():
            text = {**out["eventdata"], **out["system"]}[name]
            for reading in (*hides, *([plain] if name != "message" else [])):
                assert all(piece in reading for piece in text.split(R)), (name, command)
        assert json.loads(mask.mask_event(event)["full_log"])["win"] == out


@pytest.mark.parametrize(
    "command",
    [
        "sqlcmd -S h -Password {s}",
        "bcp t out f -Password {s}",
        '"C:\\Program Files\\MySQL\\mysql.exe" -u root -password {s}',
        "psexec \\\\h x.exe -p --password {s}",
        "x --password {t}&mysql -p{s}",
        "net user bob {t}&net user al {s}",
        "set DB_PASSWORD={t}&mysql -p{s}",
        "{t}>NUL&mysql -p{s}",
        "curl data:,x -u bob:{s}",
        "bob : COMMAND=/bin/mysql -p{s}",
        "Command Line: mysql -p{s}",
        "Image Path: net user bob {s}",
    ],
)
@pytest.mark.parametrize("field", ["commandLine", "data", "param1"])
def test_two_ways_to_read_a_command_do_not_hide_from_each_other(command, field):
    line = command.replace("{s}", S).replace("{t}", "Vb4Nm2pL")
    for message in (f'"{line}"', f'"Created.\r\n{line}\r\nUser: b"'):
        out = mask.mask_event(_windows({field: _as_written(line)}, {"message": message}))
        assert S not in json.dumps(out)
        assert json.loads(out["full_log"])["win"] == out["data"]["win"]


@pytest.mark.parametrize(
    "command",
    [
        "psexec \\\\h cmd /c mkdir -p C:\\data",
        "psexec \\\\h -i 1 nmap -p 22,80",
        "sqlcmd -S h -p -i a.sql",
        "bcp t out f -PacketSize 5",
        "net use \\\\h\\a \\\\h\\b",
        "PWD=/tmp",
        "PWD=/ x",
        "set pwd=%~dp0",
        "net use Z: \\\\h\\share && copy a.exe Z:\\",
        "net use Z: \\\\h\\share&copy a.exe Z:\\",
        "net use Z: \\\\h\\share > C:\\temp\\out.txt",
        "net use Z: \\\\h\\share 2>&1",
        'schtasks /create /tn t /tr "C:\\a.exe /p 443" /sc onlogon',
        "schtasks /change /tn t /p *",
        "rundll32 x,y PublicKeyToken=" + "31bf3856" * 2 + " TokenType=1",
        "reg add K /v SavePassword2 /d 1",
    ],
)
def test_an_ordinary_value_of_a_windows_command_stays(command):
    message = f'"Created.\r\nCommandLine: {command}\r\nUser: b"'
    event = _windows({"commandLine": _as_written(command)}, {"message": message})
    assert mask.mask_event(event) == event


def test_a_name_that_only_resembles_one_of_windows_is_a_secrets():
    line = f"OTP_TOKENS=482913 SECRET_ACCOUNT=482913 DB_PASSWORDLASTSET={S}"
    assert mask.mask_line(line) == f"OTP_TOKENS={R} SECRET_ACCOUNT={R} DB_PASSWORDLASTSET={R}"


#: a word that a Windows program takes as its password, and that names the next word as a secret
NAMING = ["password=", "--password:", "DB_PASSWORD=", "--token", "Authorization: Bearer"]


@pytest.mark.parametrize("name", NAMING)
@pytest.mark.parametrize(
    "command",
    [
        "net use \\\\h\\s {n} {s}",
        "sqlcmd -S h -U sa -P {n} {s}",
        "schtasks /change /tn t /rp {n} {s}",
        "psexec \\\\h -u bob -p {n} {s} cmd",
        "mysql -u root -password {n} {s}",
        "reg add HKLM\\S /v ApiSecret /d {n} {s}",
        "reg add HKLM\\S /v ApiSecret /d https://svc:pa;{s}@db.example.net/x {n} {s}",
    ],
)
def test_a_password_that_is_a_name_hides_no_other_secret(command, name):
    line = command.replace("{n}", name).replace("{s}", S)
    out = mask.mask_event(_windows({"commandLine": _as_written(line)}, {"message": f'"{line}"'}))
    assert S not in json.dumps(out)


@pytest.mark.parametrize("start", ["%%COMSPEC%% /c ", "Binary Data ", "DWORD (0x1) ", "(Empty) "])
def test_a_registry_secret_that_starts_like_no_text_is_still_read(start):
    fields = {"targetObject": REG_NAME + "DefaultPassword", "details": f"{start}mysql -p{S}"}
    assert S not in json.dumps(mask.mask_event(_windows(fields)))


@pytest.mark.parametrize(
    "text",
    [
        f'[{{"win":1}}]\nCommand Line: mysql --password {S}',
        f'[{{"win":{{"a":"b"}}}}]\nCommand Line: mysql --password {S}',
        f' {{"win":{{"a":"b"}}}}\nx sudo: bob : COMMAND=/bin/mysql --password {S}',
        f' {{"win":1}}\nx sudo: bob : COMMAND=/bin/mysql --password {S}',
        f'{{"win":{{"x":"a"b","commandLine":"mysql --password {S}"}}}}',
        f'{{"win":{{"commandLine":"mysql --password {S}": 1}}}}',
        f'{{"win":{{"commandLine":"C:\\Windows\\net.exe user bob {S}"}}}}',
        f'{{"win":{{"x":"cut he\n{{"timestamp":"t","win":{{"commandLine":"mysql -p{S}"}}}}',
        f'{{"win":{{"x":"cut he\n{{ "win":{{"commandLine":"mysql -p{S}"}}}}',
        f'{{"win":{{"commandLine":"x secret= \\"\\"({S} --password\n{{"win":{{"y":"\\"z"}}}}',
    ],
)
def test_a_line_that_is_no_whole_json_shows_no_command_secret(text):
    for name in ("full_log", "previous_output"):
        out = mask.mask_event({"decoder": {"name": "json"}, name: text})[name]
        assert S not in out and out[:7] == text[:7]


@pytest.mark.parametrize(
    "line",
    [
        'net use Z: "\\\\h\\R&D" {s}',  # an & that belongs to the name
        "# don't stop\nsqlcmd -S h -U sa -P {s}\ngo",  # a quote that no line closes
        "# it's\nsqlcmd -P {s}'",  # a quote that closes on another line
        "echo \"a\nsqlcmd -P '{s}",
        'plink -pw " "two {s}',  # a blank between quotes, or the start of three words
        'net use "\\\\h\\R&D" " net use "\\\\h\\R&D" x "two {s} (',
        'sqlcmd -S h -U sa -P "two words {s}',
        'psexec \\\\h -u bob -p "two words {s}" cmd',
    ],
)
def test_where_a_windows_password_begins_and_ends(line):
    line = line.replace("{s}", S)
    fields = {"commandLine": _as_written(line), "parentCommandLine": line}
    out = mask.mask_event(_windows(fields, {"message": f'"Created.\r\nCommandLine: {line}"'}))
    assert S not in json.dumps(out)


def test_a_message_in_the_managers_writing_is_read_as_it_was():
    message = f'"CommandLine: \\"C:\\\\a b\\\\sqlcmd.exe\\" -S h -P {S}"'
    assert S not in json.dumps(mask.mask_event(_windows({}, {"message": message})))


@pytest.mark.parametrize("start", ['{"win":{', '{"timestamp":"t","win":{', '[ { "win":{'])
def test_an_event_behind_one_that_was_cut_is_read_from_its_own_beginning(start):
    text = '{"win":{"eventdata":{"x":"cut he\n' + start + '"eventdata":{"password":"' + S + '"}}}'
    assert S not in mask.mask_event({"full_log": text, "previous_output": text})["previous_output"]


def test_a_rule_description_holds_what_two_fields_hide_together():
    # the second field came with its first secret already replaced
    fields = {"commandLine": f"x --password {S}", "param1": f"x --password {R} --token {T}"}
    event = _windows(fields) | {"rule": {"description": f"ran x --password {S} --token {T}"}}
    out = mask.mask_event(event)["rule"]["description"]
    assert out == f"ran x --password {R} --token {R}"


@pytest.mark.parametrize("quoted", ["{}", '"{}"'])
@pytest.mark.parametrize("name", ["cmd", "proctitle"])
def test_a_rule_description_with_an_auditd_value_keeps_its_words(name, quoted):
    # auditd's hex is written in hex again: no mark in it says which piece was hidden
    value = quoted.format(
        f"mysql -p{S}" if quoted != "{}" else f"mysql -p{S}".encode().hex().upper()
    )
    text = f"Audit: password on a command line: {value}"
    out = mask.mask_event({"data": {"audit": {name: value}}, "rule": {"description": text}})
    new = out["data"]["audit"][name]
    assert new != value and out["rule"]["description"] == text.replace(value, new)


def test_a_rule_description_keeps_the_words_of_a_command_that_is_no_windows_events():
    command = f"docker login -p {S} https://a:{S}@db.example.net/x"
    event = {"data": {"command": command}, "rule": {"description": f'ran "{command}" by ops'}}
    out = mask.mask_event(event)["rule"]["description"]
    assert out == f'ran "docker login -p {R} https://a:{R}@db.example.net/x" by ops'


@pytest.mark.parametrize(
    "record",
    [
        {"proto": "tcp", "win": 64240, "text": f"GET /?api_key={S}"},
        {
            "platform": "win",
            "http": {"url": f"/a?token={S}"},
            "cmd": " ".join(["curl", "-u", f"bob:{S}", "x"]),
        },
    ],
)
def test_a_json_line_with_the_word_win_is_no_windows_event(record):
    event = {"decoder": {"name": "json"}, "full_log": json.dumps(record)}
    assert mask.mask_event(event) == event


def test_an_unparsed_line_with_a_quoted_word_keeps_its_text():
    event = {"decoder": {"name": "unparsed"}, "full_log": 'app: said "hello", then left'}
    assert mask.mask_event(event) == event


@pytest.mark.parametrize(
    "text",
    [f' {{"win":1}} "sqlcmd -P --token" = "{S}"', f'{{"win":{{"x":"/pass:token"="{S}"}}}}'],
)
def test_a_file_change_in_a_windows_line_is_read_as_it_came(text):
    out = mask.mask_event({"syscheck": {"diff": "a"}, "full_log": text})
    assert S not in out["full_log"]


def test_a_rule_description_that_looks_like_a_windows_line_is_read_as_it_came():
    command = f'"sqlcmd -P a" --password {S}'
    for start in (' {"win"} ', ' {"win":{"x":"sqlcmd -P a"}} '):
        event = {"data": {"command": command}, "rule": {"description": start + command}}
        assert S not in mask.mask_event(event)["rule"]["description"]


def test_a_rule_description_holds_what_auditds_and_a_windows_reading_of_one_text_hide():
    text = f"{S} --token {T}"
    event = _windows({"param1": text}) | {"rule": {"description": f"ran {text}"}}
    event["data"]["audit"] = {"execve": {"a0": "x", "a1": "--password", "a2": text}}
    assert mask.mask_event(event)["rule"]["description"] == f"ran {R}"


def test_an_auditd_value_in_a_rule_description_does_not_undo_the_other_readings():
    title = f"mysql\0-p{S}".encode().hex().upper()
    fields = {
        "commandLine": f"x --password {S}",
        "parentCommandLine": f"x --password {R} --token {T}",
    }
    event = _windows(fields) | {"rule": {"description": f"x --password {S} --token {T} {title}"}}
    event["data"]["audit"] = {"proctitle": title}
    out = mask.mask_event(event)["rule"]["description"]
    assert S not in out and T not in out and out.startswith(f"x --password {R}")


def test_a_file_change_in_a_windows_line_is_read_once_more_as_masked():
    text = f'{{"win":{{"":{{"":"pass=","CommandLine":" -secret \'J\'","": "{S}"}}}}}}'
    out = mask.mask_event({"syscheck": {"diff": "a"}, "full_log": text})
    assert S not in out["full_log"]


def test_a_rule_description_in_a_windows_event_keeps_its_words_beside_an_auditd_value():
    value = f"mysql -p{S}".encode().hex().upper()
    event = _windows({"password": S}) | {"rule": {"description": f"a command line: {value} {S}"}}
    event["data"]["audit"] = {"proctitle": value}
    assert mask.mask_event(event)["rule"]["description"] == f"a command line: {R} {R}"


def test_a_cut_proctitle_is_completed_from_auditds_arguments_not_from_a_windows_text():
    title = f"x\0y\0{S}".encode().hex().upper()
    record = f'type=EXECVE msg=audit(1.0:1): argc=3 a0="x" a1="--password" a2="{S}"\n'
    event = _windows({"param1": f"{S} x --password {T}"})
    event["previous_output"] = f"{record}type=PROCTITLE msg=audit(1.0:1): proctitle={title}"
    out = mask.mask_event(event)["previous_output"]
    assert bytes.fromhex(out.rsplit("=", 1)[1]).decode() == f"x\0y\0{R}"


def test_a_cut_proctitle_is_completed_from_a_windows_text_when_nothing_else_knows_it():
    title = f"x\0{S}".encode().hex().upper()
    event = _windows({"password": f"{S}rest"})
    event["previous_output"] = f"type=PROCTITLE msg=audit(1.0:1): proctitle={title}"
    out = mask.mask_event(event)["previous_output"]
    assert bytes.fromhex(out.rsplit("=", 1)[1]).decode() == f"x\0{R}"


def test_a_field_that_is_hidden_whole_names_the_arguments_in_it():
    record = f'type=EXECVE msg=audit(1.0:1): argc=2 a0="mysql" a1="-p{S}"'
    event = _windows({"secret": record}) | {"rule": {"description": f"ran -p{S}"}}
    assert mask.mask_event(event)["rule"]["description"] == f"ran -p{R}"


@pytest.mark.parametrize("name", ["scriptBlockText", "message"])
def test_a_very_long_windows_text_gets_the_general_rules_only(name):
    text = "echo a line of a script\n" * 800 + f"mysql -p{S}\nsqlcmd -S h -P {T}"
    fields, system = ({}, {name: text}) if name == "message" else ({name: text}, {})
    out = json.dumps(mask.mask_event(_windows(fields, system))["data"]["win"])
    assert len(text) > mask._LONG and S not in out and T in out and "a script" in out


def test_the_number_behind_a_packet_size_stays():
    out = mask.mask_event(_windows({"commandLine": "rar -packetsize 5"}))
    assert out["data"]["win"]["eventdata"]["commandLine"].endswith(" 5")


def test_an_event_deep_inside_other_events_is_not_shown():
    line = f'{{"win":{{"commandLine":"mysql -p{S}"}}}}'
    for _ in range(12):
        line = '{"win":{"a":' + json.dumps(line) + "}}"
    out = mask.mask_event({"decoder": {"name": "json"}, "full_log": line})["full_log"]
    assert S not in out and "commandLine" not in out and json.loads(out)["win"]


def test_the_place_a_registry_secret_names_stays_in_the_other_fields():
    place = "C:\\\\Program Files\\\\x.exe"
    fields = {"targetObject": REG_NAME + "Secret", "details": place, "image": place}
    out = mask.mask_event(_windows(fields))["data"]["win"]["eventdata"]
    assert out == {**fields, "details": R}


@pytest.mark.parametrize("word", ["Administrator", "password"])
def test_a_registry_secret_that_is_a_plain_word_stays_in_the_other_fields(word):
    fields = {
        "targetObject": REG_NAME + "DefaultPassword",
        "details": word,
        "user": f"WS1\\\\{word}",
    }
    out = mask.mask_event(_windows(fields))["data"]["win"]["eventdata"]
    assert out == {**fields, "details": R}


@pytest.mark.parametrize("path", ["C:\\\\Windows\\\\a.dll", "%SystemRoot%\\\\b.exe"])
def test_a_library_in_a_registry_value_named_as_a_secret_stays(path):
    fields = {"targetObject": REG_NAME + "Password Filter\\\\DllPassword", "details": path}
    event = _windows(fields)
    assert mask.mask_event(event) == event


def test_a_rule_description_with_a_registry_secret_as_it_was():
    fields = {"targetObject": REG_NAME + "DefaultPassword", "details": "Zq7\\\\Kw9x"}
    event = _windows(fields) | {"rule": {"description": "set to Zq7\\Kw9x"}}
    assert mask.mask_event(event)["rule"]["description"] == f"set to {R}"


def test_a_registry_secret_that_is_a_common_word_hides_no_option():
    fields = {"targetObject": REG_NAME + "DefaultPassword", "details": "password"}
    out = mask.mask_event(_windows({**fields, "commandLine": f"x --password {S}"}))
    assert S not in json.dumps(out)


def test_a_rule_description_is_masked_by_every_field_it_repeats():
    line = f"mysql --password Vb4Nm2pL -p{S}"
    event = _windows({"param1": "--password Vb4Nm2pL", "commandLine": line})
    event["rule"] = {"description": f"started: {line}", "id": "1"}
    out = mask.mask_event(event)["rule"]
    assert S not in out["description"] and "Vb4Nm2pL" not in out["description"]
    assert out["description"].startswith("started: mysql ") and out["id"] == "1"


def test_a_previous_event_that_is_cut_hides_nothing_of_the_next():
    whole = _windows({"commandLine": f"mysql -p{S}", "image": "C:\\\\x.exe"})["full_log"]
    for cut in (whole[:60], whole[: whole.index("mysql") + 3], whole[:-3]):
        text = mask.mask_event({"previous_output": f"{cut}\n{whole}"})["previous_output"]
        assert S not in text and json.loads(text.split("\n")[1])["win"]["eventdata"]["image"]


def test_a_task_keeps_what_follows_its_arguments():
    end = "</Arguments><WorkingDirectory>C:\\data</WorkingDirectory></Exec>"
    task = f"<Exec><Command>x.exe</Command><Arguments>--password={S}{end}"
    out = mask.mask_event(_windows({"taskContent": _as_written(task)}))
    kept = out["data"]["win"]["eventdata"]["taskContent"]
    assert S not in kept and _as_written(end.split(">", 1)[1]) in kept


@pytest.mark.parametrize(
    "line",
    [
        f'{{"win":{{"eventdata":{{"image":"C:\\Windows\\x","commandLine":"x --password {S}"}}}}}}',
        '{"win":{"eventdata":{"targetObject":"a\\\\Password","x":'
        + "[" * 200000
        + f'"--password {S}"',
        '{"win":{"eventdata":{"a":"\\ud83d\\ude00 --password \\u0022' + S + '\\u0022 b\\ud83d"}}}',
    ],
    ids=["wrong-escape", "nested", "surrogates"],
)
def test_an_odd_json_line_is_masked_and_does_not_fail(line):
    out = mask.mask_event({"decoder": {"name": "json"}, "full_log": line})["full_log"]
    assert S not in out and R in out and out.startswith(line[:30])


def test_an_empty_argument_where_a_password_stands_does_not_fail():
    assert mask.mask_line('x --password "" y') == 'x --password "" y' or R in mask.mask_line(
        'x --password "" y'
    )


@pytest.mark.parametrize(
    ("old", "new", "spans"),
    [
        ("a b", "a b", []),
        ("x S y T", f"x {R} y {R}", [(2, 3), (6, 7)]),
        ("S", R, [(0, 1)]),
        (f"x {R} S", f"x {R} {R}", [(2, 12), (13, 14)]),
        ("x S y", f"z {R} y", [(0, 5)]),  # not made from this text: nothing of it is shown
        ("x S y", "other", [(0, 5)]),
        ("a S b T c", f"a {R} c {R} c", [(0, 9)]),
        ("ab", f"ab{R}b", [(0, 2)]),
        ('a S b"', f"a {R} 5D", [(0, 6)]),  # its end was written anew
    ],
)
def test_what_a_masked_text_hides_is_found_in_the_old_one(old, new, spans):
    assert mask._hidden(old, new) == spans


def test_pieces_are_cut_together():
    assert mask._cut("0123456789", [(5, 7), (1, 3), (2, 4), (7, 8)]) == f"0{R}4{R}89"
    assert mask._cut("0123", []) == "0123" and mask._cut("0123", [(0, 4), (1, 2)]) == R


def test_a_piece_of_a_reading_is_found_where_it_was_written():
    text = 'a\\\\b&amp;\\"cd&lt;'  # as the manager writes  a\b&"cd<
    read = mask._Reading(text, mask._WRITTEN_AS, mask._WRITTEN.__getitem__)
    assert read.text == 'a\\b&"cd<'
    places = {}
    for start in range(len(read.text)):
        ((there, end),) = read.back([(start, start + 1)])
        places[read.text[start]] = text[there:end]
    assert places == {
        "a": "a",
        "\\": "\\\\",
        "b": "b",
        "&": "&amp;",
        '"': '\\"',
        "c": "c",
        "d": "d",
        "<": "&lt;",
    }
    assert read.back([(0, len(read.text))]) == [(0, len(text))]
    assert read.back([(3, 5)]) == [(text.index("&amp;"), text.index("cd"))]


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
    "piece",
    [
        '"',
        "\\",
        ":",
        '":"',
        "pwd=",
        "/pass:",
        "<Arguments>",
        '\\"',
        "a: ",
        ";password= ",
        "net use \\\\",
        "&amp;",
        'cmd /c "\\"x',
        "\nDetails: x",
        "psexec -p ",
        "&",
    ],
)
def test_masking_a_windows_event_takes_time_in_proportion_to_its_text(piece):
    def event(text):
        fields = {"targetObject": "x\\DefaultPassword", "oldValue": text, "commandLine": text}
        win = {"system": {"message": text}, "eventdata": fields}
        mask.mask_event({"data": {"win": win}, "full_log": json.dumps({"win": win})})

    def line(text):
        mask.mask_event({"full_log": '{"win":{"eventdata":{"x":"' + text})

    for call in (event, line):
        assert in_proportion(call, piece * (24000 // len(piece))), call.__name__


def test_masking_many_registry_values_takes_time_in_proportion_to_their_number():
    value = '"targetObject":"a{0}\\\\Password","details":"x{0:07d}",'
    text = "".join(value.format(n) for n in range(4000))

    def line(text):
        mask.mask_event({"full_log": '{"win":{"eventdata":{' + text})

    assert in_proportion(line, text)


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
