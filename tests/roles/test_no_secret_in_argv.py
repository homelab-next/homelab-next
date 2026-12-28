# SPDX-License-Identifier: Apache-2.0
"""No command puts a secret's value on a command line.

Every local account can read a command line (``/proc/PID/cmdline``), and it lands in the audit log
and from there in the log store. The check reads every string of the YAML under ``ansible/`` and
``modules/`` (command, argv, shell, healthcheck ``test:``, scripts held in variables) and every
shipped shell script, and finds a secret's variable expanded into a program's argument, or a secret
looked up straight into a command. Pass the value on standard input, in a file only the service
reads, or in the environment. The places that still do not are listed below; the list only gets
shorter."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest
import yaml
from forge_front import MID

ROOT = Path(__file__).resolve().parents[2]
TOPS = ("ansible", "modules")
COMMAND_KEYS = {"command", "shell", "argv", "cmd", "test", "entrypoint", "pre_exec"}

#: file: how many of its strings or lines still do (each says why at the line)
KNOWN: dict[str, int] = {
    # the forge takes an OpenID Connect client secret only as --secret
    f"modules/{MID}/roles/{MID}/tasks/seed.yml": 1,
    # gvmd takes a password only as --new-password
    "modules/vulnerability-scanner/roles/vulnerability_scanner/tasks/password.yml": 1,
}

# a shell expansion that holds a secret by its name ($PWD is the folder; a name ending in _FILE, _PORT
# and the like says where or what, not the value), or a file read into place
_VALUE = (
    r"(?:\$\{?(?!PWD\b)(?!\w*_(?:DIR|DIRECTORY|FILE|PATH|SOCK|PORT|TTL|NAME)(?!\w))(?!\w*(?:CLIENT|KEY)_ID(?!\w))"
    r"\w*(?:PASS|PWD|PW\b|SECRET|TOKEN|_KEY|APIKEY|AUTH|CRED)\w*"
    r"|\$\(\s*(?:cat\b|<))"
)
_OPEN = r"[\"'\\]*"  # quotes and backslashes before a value
_LINE = re.compile(
    "|".join(
        (
            # --password=$X, --secret "$X", ${X:+"--api-password=$X"}
            r"--(?![\w-]*(?:file|path|dir|stdin|name|ttl|ref|port|sock)\b)"
            r"[\w-]*(?:pass|secret|token|api-?key|auth-?key)[\w-]*(?:=|\s+)" + _OPEN + _VALUE,
            # -p$X, -a "$X", -u name:$X
            r"(?<![\w-])-[uapPw]\s*" + _OPEN + r"(?:[^\s\"']*:)?" + _VALUE,
            # --user "$X:$Y", -su name:$X
            r"(?<![\w-])(?:--(?:proxy-)?user(?:=|\s+)|-[a-zA-Z]+u\s*)"
            + _OPEN
            + r"[^\s\"']*:"
            + _VALUE,
            # -passout pass:$X, -storepass $X
            r"(?<![\w-])-pass(?:in|out)?\s+" + _OPEN + "pass:" + _VALUE,
            r"(?<![\w-])-(?:src|dest)?(?:store|key)pass\s+" + _OPEN + _VALUE,
            # htpasswd -b FILE USER $X
            r"\bhtpasswd\s+-[a-zA-Z]*b[^|;&\n]*" + _VALUE,
            # -d "password=$X"
            r"(?<![\w-])(?:-d|-F|--data(?:-raw|-urlencode|-binary)?|--form(?:-string)?)(?:=|\s+)"
            + _OPEN
            + r"[^\s\"'$]*(?:pass|secret|token|key)\w*="
            + _OPEN
            + _VALUE,
            # ?token=$X
            r"[?&][\w-]*(?:pass|secret|token|key)[\w-]*=" + _VALUE,
            # vault write auth/approle/login secret_id=$X
            r"\b(?:vault|bao)\s+(?:write|kv\s+(?:put|patch))\b[^|;&\n]*[ \t](?=\w*(?:pass|secret|token))\w+="
            + _OPEN
            + _VALUE,
            # -e TOKEN=$TOKEN, env X=$API_SECRET command
            r"(?<![\w-])(?:-e|--env)(?:\s+|=)" + _OPEN + r"\w+=" + _OPEN + _VALUE,
            r"(?<![\w-])env\s+(?:-\S+\s+)*(?:\w+=\S*\s+)*\w+=" + _OPEN + _VALUE,
            # -H "Authorization: Bearer $X"
            r"(?:-H|--header)[\s=]+[\"'\\]+(?:Authorization|[\w-]*(?:Key|Token))\b[^\"'\n]*"
            + _VALUE,
            # https://name:$X@host
            r"://[^\s/\"']*:" + _VALUE + r"[^\s/]*@",
        )
    ),
    re.I,
)
_LOOKUP = re.compile(r"\b(?:lookup|query|q)\(\s*['\"](?:[\w.]+\.)?hnx_secret['\"](?![^}]*hash\()")


class _Loader(yaml.SafeLoader):
    pass


_Loader.add_multi_constructor("!", lambda *_: None)


def _strings(node, command=False):
    """``(text, under a command key)``; a list of words is also read as one line."""
    if isinstance(node, dict):
        for key, value in node.items():
            name = str(key).rsplit(".", 1)[-1]
            if name in ("stdin", "environment", "vars"):
                yield from _strings(value)
            else:
                yield from _strings(value, command or name in COMMAND_KEYS)
    elif isinstance(node, list):
        if node and all(isinstance(v, str | int) for v in node):
            yield " ".join(map(str, node)), command
        else:
            for value in node:
                yield from _strings(value, command)
    elif isinstance(node, str):
        yield node, command


def scan_yaml(docs: list) -> int:
    return sum(
        bool(_LINE.search(text) or (command and _LOOKUP.search(text)))
        for text, command in _strings(docs)
    )


def scan_script(text: str) -> int:
    joined = text.replace("\\\n", " ")
    return sum(bool(_LINE.search(x)) for x in joined.splitlines() if not x.lstrip().startswith("#"))


def _is_script(path: Path) -> bool:
    if path.name.endswith((".sh", ".sh.j2")):
        return True
    if path.suffix and path.suffix != ".j2":
        return False
    with path.open("rb") as f:
        first = f.readline(80)
    return first.startswith(b"#!") and first.rstrip().endswith((b"sh", b"bash"))


def _tree() -> Counter:
    found: Counter = Counter()
    for top in TOPS:
        for path in sorted((ROOT / top).rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            if path.suffix in (".yml", ".yaml"):
                n = scan_yaml(list(yaml.load_all(path.read_text(encoding="utf-8"), Loader=_Loader)))
            elif _is_script(path):
                n = scan_script(path.read_text(encoding="utf-8"))
            else:
                continue
            if n:
                found[path.relative_to(ROOT).as_posix()] = n
    return found


@pytest.mark.static
def test_no_command_line_holds_a_secret_beyond_the_listed_places():
    assert dict(_tree()) == KNOWN, (
        "a secret must reach a program by standard input, a file or the environment, never an "
        "argument (a place that was repaired is removed from KNOWN)"
    )


_REF = "{{ lookup('hnx_secret', ref) }}"


@pytest.mark.parametrize(
    "task",
    [
        {"test": ["CMD-SHELL", "curl -u elastic:$ELASTIC_PASSWORD https://search.example.com/"]},
        {"argv": ["sh", "-c", 'forge admin user create --password "$HNX_FORGE_PASSWORD"']},
        {"shell": 'php cli/x.php ${HNX_PW:+"--api-password=$HNX_APIPW"}'},
        {"command": "mysql -u app -p$MYSQL_PASSWORD app"},
        {"test": ["CMD", "redis-cli", "-a", "${REDIS_PASSWORD}", "ping"]},
        {"argv": ["sh", "-c", 'curl -H "Authorization: Bearer $API_TOKEN" x']},
        {"cmd": "git clone https://ci:$CI_TOKEN@git.example.com/r.git"},
        {"argv": ["sh", "-c", 'tool --new-password="$(cat)"']},
        {"a_script_in_a_variable": 'set -eu\ntool --token "$HNX_TOKEN"\n'},
        {"shell": 'curl --user "$X:$PASSWORD" https://example.com/'},
        {"shell": "curl -su a:$PASSWORD https://example.com/"},
        {"shell": "openssl pkcs12 -export -passout pass:$STORE_PW"},
        {"shell": "keytool -list -storepass $STORE_PASSWORD"},
        {"shell": "htpasswd -b users admin $ADMIN_PASSWORD"},
        {"shell": 'curl -d "password=$X_PASSWORD" https://example.com/'},
        {"shell": 'curl "https://example.com/api?token=$API_TOKEN"'},
        {"shell": "docker run -e TOKEN=$TOKEN image"},
        {"shell": "env X=$API_SECRET cmd"},
        {"shell": 'tool --secret-id "$APPROLE_SECRET_ID"'},
        {"shell": "curl -d secret_id=$SECRET_ID https://example.com/"},
        {"shell": "vault write auth/approle/login role_id=$ROLE secret_id=$SECRET_ID"},
        {"ansible.builtin.command": {"argv": ["tool", _REF]}},
    ],
    ids=["curl-user", "password", "api-password", "mysql", "redis", "header", "url", "file-read",
         "variable", "long-user", "joined-flags", "passout", "storepass", "htpasswd", "data", "query",
         "container-env", "env", "secret-id", "data-secret-id", "vault-write", "lookup"],
)  # fmt: skip
def test_the_check_sees_a_planted_secret(task):
    assert scan_yaml([[task]]) == 1


def test_the_ways_that_keep_it_off_the_command_line_are_not_flagged():
    fine = [
        {"test": ["CMD-SHELL", 'REDISCLI_AUTH="$REDIS_PASSWORD" valkey-cli ping']},
        {"shell": """printf 'user = "a:%s"\\n' "$PASSWORD" | curl -K - https://example.com/"""},
        {"command": 'MYSQL_PWD="$MYSQL_PASSWORD" mariadb -u app -p "$DB_PORT"'},
        {"command": "mkdir -p $PWD/state --password-file=$PASSWORD_FILE"},
        {"shell": "ssh -p $AUTH_PORT host.example.com"},
        {
            "shell": 'mkdir -p "$SECRETS_DIR" && cp -a "$CREDENTIALS_DIR" /srv/x && test -w "$AUTH_SOCK"'
        },
        {
            "shell": 'tool --client-id "$AUTH_CLIENT_ID" -u $CLIENT_ID --access-key-id $AWS_ACCESS_KEY_ID'
        },
        {"shell": "tool --token-ttl=$TOKEN_TTL --secret-name $SECRET_NAME"},
        {"ansible.builtin.command": {"argv": ["tool", "-"], "stdin": _REF}},
        {"ansible.builtin.command": {"argv": ["tool"]}, "environment": {"P": _REF}},
    ]
    assert scan_yaml([fine]) == 0
    assert scan_script('# tool --password "$PASSWORD"\nssh -p "$PORT" host\n') == 0
    assert scan_script('tool \\\n  --password "$PASSWORD"\n') == 1
