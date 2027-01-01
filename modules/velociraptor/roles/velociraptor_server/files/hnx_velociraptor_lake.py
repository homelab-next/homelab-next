#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: velociraptor-lake
#   kind: job
#   purpose: Append the rows of the baseline hunts' result files to endpoint_forensics.hunts through the lake library, credentials masked, and record for each hunt how many of its rows the lake holds.
#   owner: platform
#   trigger: [role:velociraptor_server, timer:velociraptor_server/lake]
#   inputs: "run; environment HNX_VL_* and HNX_SECRET_*, the endpoints HNX_ENDPOINT_LAKE_QUERY; the results and marks directories of the hunt cycle; new-since-last-hunt.sql beside the schemas directory; runs under the hnx runtime release python"
#   outputs: rows written through LakeClient.write_batch; the status file (per hunt, counts only; what the newest hunt changed, counted by host and kind); with HNX_VL_PROM_FILE those counts as metrics; one line per problem on stderr, never a row or a value
#   installs_to: /usr/local/libexec/homelabnext/hnx-velociraptor-lake
#   exit:
#     "0": every row of every result file is in the lake
#     "1": a hunt's rows are not all in the lake (the next run sends the file again)
#     "2": refused before anything was read (a missing or malformed setting)
"""The hunt results' way into the lake.

The hunt cycle writes one file per hunt and replaces it with one holding at least as many rows.
A hunt is sent only when its mark says ``done``: a half-read one would show what is not read yet
as gone.  The rows go in several commits, so after them, when the lake counts them all and no line
was left out, one more row (no artifact, source ``hunt-sent``) says that the hunt is there; a reader
takes only hunts that have it.  A hunt with no rows gets that row too, at the start its mark holds.
Beside it, one such row for each source the hunt read (its name in ``path``): a source with no row
can then be told from one that was not read, whose rows are a first look and no change.
A file that changed, or whose rows are not all counted in the lake, is sent **whole**; the table's
key (``time``, the server's start of the hunt, and ``uid``) lets only the missing rows land.

The sender has one entrance, the query engine (``make_insert_lake``): SELECT and INSERT on the
table, which the site makes once (README). It creates nothing and never asks the lake's catalog.

Every string is masked before it becomes a row: the shared list
(:mod:`homelabnext.credential_mask`), then the command-line forms below, which that list does not
know and which only this data needs.  A secret typed as a bare word is not recognised.  Where
anything in a row was masked, its file hashes are dropped: with one, a weak password could be
guessed.

``uid`` is a hash of the masked row.  So is ``item``, by which two hunts are compared, except where
something was masked: there the masked text can be equal where the row changed, so ``item`` is an
HMAC-SHA256 of the row (or the file's line) before masking, with a random key this sender makes
once beside its status file (0600) and never sends or prints.

After a run that sent a hunt in full, what the newest hunt changed is counted by
``new-since-last-hunt.sql``. The engine does the counting: of its rows only the change, the host
name, the artifact, the source and numbers are asked for, so no path, data or item comes back."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path

from homelabnext.credential_mask import mask_value
from homelabnext.lake.errors import LakeError, SchemaMismatch, UnknownTable
from homelabnext.lake.tables import load_schemas
from homelabnext.state import atomic_write_text

NAMESPACE = "endpoint_forensics"
TABLE = "hunts"
STATUS_SCHEMA = "hnx-velociraptor-lake/1"
RESULTS = re.compile(r"hunts-(H\.[A-Za-z0-9]+)\.jsonl\Z")
#: the most characters of a row's JSON: a statement is capped, and one larger row fails the write
MAX_DATA = 256 * 1024
MAX_PATH = 4096
EXIT_OK, EXIT_FAILED, EXIT_REFUSED = 0, 1, 2
#: the key of the masked rows' ``item``, beside the status file
KEY_NAME, KEY_BYTES = "item.key", 32

# --- masking a command line ------------------------------------------------------------------
HIDDEN = "[redacted credential]"
#: the form of an engine's error name that the report line may hold
_ERROR_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_WORD = re.compile(r"""(?:"(?:\\.|[^"\\\n])*"|'[^'\n]*'|[^\s"';|&])+""")
_QUOTED = re.compile(r""""((?:\\.|[^"\\\n])*)"|'([^'\n]*)'""")
_SECRET_OPTION = re.compile(
    r"(?i)--?[\w.-]*?(password|passwd|passphrase|token|secret|api-?key|access-key|secret-key)\Z"
)
_SECRET_VARIABLE = re.compile(
    r"(?i:pass|secret|token|api_?key|access_key|private_key)|_PWD\Z|_KEY\Z|CREDENTIALS?\Z"
)
_NOT_A_SECRET = ("_file", "_path", "_dir", "_url", "_uri", "_name", "_id", "_type", "_length")
_SWITCHES = frozenset({"yes", "no", "true", "false", "none", "ask", "always", "never", "0", "1"})
_PATHISH = re.compile(r"[/.~$]|\d{1,4}[a-z]?(,\d{1,4}[a-z]?)?\Z")
_HEADER = re.compile(
    r"(?is)((?:--header=|-H)?(?:proxy-authorization|authorization|x-api-key|x-auth-token|"
    r"private-token|set-cookie|cookie)\s*:\s*(?:(?:bearer|basic|token|apikey|digest)\s+)?)(.+)"
)
#: programs whose ``-pVALUE`` is a password; for every other one it is a port, a flag or a path
_P_ATTACHED = frozenset(
    {"mysql", "mysqldump", "mysqladmin", "mysqlcheck", "mysqlimport", "mariadb", "mariadb-dump",
     "mariadb-admin", "mariadb-check", "mariadb-import", "mycli", "7z", "7za", "7zr", "rar",
     "unrar", "sshpass", "useradd", "usermod"}
)  # fmt: skip
_LDAP = ("ldapsearch", "ldapadd", "ldapmodify", "ldapdelete", "ldapwhoami", "ldapcompare")
_SNMP = ("snmpget", "snmpwalk", "snmpbulkwalk", "snmpset")
#: a program's short options whose value is a password, attached or as the next word
_VALUE_OPTIONS = {
    "sshpass": ("-p",), "useradd": ("-p",), "usermod": ("-p",), "redis-cli": ("-a",),
    "valkey-cli": ("-a",), "openssl": ("-k",), "ldappasswd": ("-w", "-a", "-s"),
    **dict.fromkeys(_LDAP, ("-w",)), **dict.fromkeys(_SNMP, ("-c",)),
    "zip": ("-P",), "sqlcmd": ("-P",),
}  # fmt: skip
#: and those whose value may also be written against the option
_ATTACHED = {
    **dict.fromkeys(_P_ATTACHED, "-p"), **dict.fromkeys(_LDAP, "-w"), **dict.fromkeys(_SNMP, "-c"),
    "zip": "-P", "sqlcmd": "-P",
}  # fmt: skip
_CONTAINERS = ("docker", "podman", "nerdctl", "helm")
_PROGRAMS = _P_ATTACHED | set(_VALUE_OPTIONS) | set(_CONTAINERS) | {
    "curl", "smbclient", "rpcclient", "htpasswd", "net", "mc"}  # fmt: skip


def _bare(word: str) -> str:
    if len(word) > 1 and word[0] == word[-1] and word[0] in "\"'":
        return word[1:-1]
    return word


def _like(word: str, value: str) -> str:
    """``value`` in the quotes ``word`` had."""
    return f"{word[0]}{value}{word[0]}" if _bare(word) != word else value


def _after(value: str, mark: str) -> str:
    user, found, secret = value.partition(mark)
    return f"{user}{mark}{HIDDEN}" if found and secret else value


def _hidden(value: str) -> str:
    keep = not value or value.startswith("[redacted") or value.lower() in _SWITCHES
    return value if keep else HIDDEN


def _option_value(option: str, value: str) -> str:
    """What stands for the value of an option or field whose name says it is a secret."""
    low = option.lstrip("-").lower()
    if low == "key":
        return value if _PATHISH.match(value) else _hidden(value)
    if low in ("passin", "passout", "pass") or low.endswith("-pass"):
        if value.startswith(("file:", "env:", "fd:")) or value in ("stdin", "-"):
            return value
        return "pass:" + HIDDEN if value.startswith("pass:") else _hidden(value)
    return _hidden(value)


def _is_secret_option(word: str) -> bool:
    low = word.lower()
    if low.startswith(("--no-", "--ask")):
        return False
    return bool(_SECRET_OPTION.match(word)) or low in ("--key", "--pass", "-pass", "-passin",
                                                      "-passout")  # fmt: skip


def _one_command(words: list[str]) -> list[str]:
    out = list(words)
    program, takes, login, places = "", None, False, []
    for i, word in enumerate(words):
        bare = _bare(word)
        if takes is not None:
            out[i] = _like(word, takes(bare))
            takes = None
            continue
        name = bare.rsplit("/", 1)[-1]
        if name in _PROGRAMS:
            program, places = name, []
            continue
        if header := _HEADER.fullmatch(bare):
            out[i] = _like(word, header[1] + _hidden(header[2]))
            continue
        option, eq, value = bare.partition("=")
        if eq and value and re.fullmatch(r"[\w.-]+|--?[\w.-]+", option):
            if option.startswith("-"):
                if option == "--user" and program == "curl":
                    out[i] = _like(word, f"{option}={_after(value, ':')}")
                elif _is_secret_option(option):
                    out[i] = _like(word, f"{option}={_option_value(option, _bare(value))}")
                continue
            v = _bare(value)
            # a variable that ends so holds a path as often as the secret itself
            path = option.endswith(("_PWD", "_KEY")) and v.startswith(("/", "."))
            named = _SECRET_VARIABLE.search(option) and not option.lower().endswith(_NOT_A_SECRET)
            if named and not path:
                out[i] = _like(word, f"{option}={_hidden(v)}")
            continue
        if _is_secret_option(bare):
            takes = lambda v, o=bare: _option_value(o, v)  # noqa: E731
            continue
        login = login or (program in _CONTAINERS and bare == "login")
        if program == "curl":
            if bare in ("--user", "--proxy-user") or re.fullmatch(r"-[A-Za-tv-z]*[uU]", bare):
                takes = lambda v: _after(v, ":")  # noqa: E731
                continue
            if found := re.fullmatch(r"(-[uU])(.+)", bare):
                out[i] = _like(word, found[1] + _after(found[2], ":"))
                continue
        if program in ("smbclient", "rpcclient") and bare in ("-U", "--user"):
            takes = lambda v: _after(v, "%")  # noqa: E731
            continue
        options = _VALUE_OPTIONS.get(program, ()) + (("-p",) if login else ())
        if bare in options:
            takes = _hidden
            continue
        attached = _ATTACHED.get(program)
        if attached and bare.startswith(attached) and len(bare) > 2:
            out[i] = _like(word, bare[:2] + _hidden(bare[2:]))
            continue
        if not bare.startswith("-"):
            places.append(i)
    _placed(program, words, places, out)
    return out


def _placed(program: str, words: list[str], places: list[int], out: list[str]) -> None:
    """A secret known by its place among the words after the program."""
    args = [_bare(words[i]) for i in places]
    hide: list[int] = []
    if program == "htpasswd":
        flags = "".join(w[1:] for w in words if w.startswith("-"))
        at = 1 if "n" in flags else 2
        hide = places[at : at + 1] if "b" in flags else []
    elif program == "net" and args[:1] == ["user"]:
        hide = [i for i in places[2:3] if words[i] != "*"]
    elif program == "mc" and args[:2] == ["alias", "set"]:
        hide = places[5:]
    for i in hide:
        out[i] = _like(words[i], _hidden(_bare(words[i])))


def mask_commands(text: str, depth: int = 0) -> str:
    """``text`` with the passwords of the command lines in it replaced, also in a quoted command."""
    if depth < 3:

        def inside(m: re.Match[str]) -> str:
            body = m[1] if m[1] is not None else m[2]
            if not re.search(r"\s", body) or _HEADER.fullmatch(body):
                return m[0]
            return f"{m[0][0]}{mask_commands(body, depth + 1)}{m[0][0]}"

        text = _QUOTED.sub(inside, text)
    commands: list[list[re.Match[str]]] = [[]]
    end = 0
    for word in _WORD.finditer(text):
        gap, last = text[end : word.start()], commands[-1]
        continued = bool(last) and last[-1][0] == "\\"
        if re.search(r"[;|&]", gap) or ("\n" in gap and not continued):
            commands.append([])
        commands[-1].append(word)
        end = word.end()
    pieces, done = [], 0
    for found in commands:
        for word, new in zip(found, _one_command([m[0] for m in found]), strict=True):
            if new != word[0]:
                pieces += [text[done : word.start()], new]
                done = word.end()
    return "".join([*pieces, text[done:]])


def _walk(value):
    if isinstance(value, str):
        return mask_commands(value)
    if isinstance(value, list):
        return [_walk(v) for v in value]
    if isinstance(value, dict):
        return {k: _walk(v) for k, v in value.items()}
    return value


#: sudo's tags: the shared list reads ``NOPASSWD: /usr/bin/x`` as a password and its value, which
#: would hide the command of the rule.  Kept only where a command, ``ALL`` or another tag follows
_SUDO_TAG = re.compile(r"\b((?:NO)?PASSWD):(?=[ \t]*(?:[/!]|sudoedit\b|[A-Z][A-Z0-9_]+\b))")
_MARK = "\x01"


def _sub(value, pattern, to: str):
    if isinstance(value, str):
        return pattern.sub(to, value)
    if isinstance(value, list):
        return [_sub(v, pattern, to) for v in value]
    if isinstance(value, dict):
        return {k: _sub(v, pattern, to) for k, v in value.items()}
    return value


def mask_row(row: dict) -> dict:
    """A hunt's row masked; without its file hashes when anything in it was."""
    kept = _sub(row, _SUDO_TAG, "\\1" + _MARK)
    masked = _walk(mask_value(kept)[0])
    masked = _sub(masked, re.compile("((?:NO)?PASSWD)" + _MARK), "\\1:")
    if masked != row:
        masked = {k: v for k, v in masked.items() if not _HASH.fullmatch(k)}
    return masked


_HASH = re.compile(r"(?i)md5|sha1|sha256|hash")

# --- rows ------------------------------------------------------------------------------------
#: sources whose file content is a list: one row a line, so that a new key or rule is a new row
BY_LINE = frozenset({"SSHAuthorizedKeys", "Sudoers"})
#: what names the machine, and what changes without the thing having changed
_NAMES = ("ClientId", "client_id", "Fqdn", "Hostname", "FlowId")
_TIMES = ("Mtime", "Atime", "Ctime", "Btime")


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _kernel_module(row: dict) -> dict:
    """A line of /proc/modules: name, size, users count, users, state, address, taint.  Name, size
    and taint stay: the others change with use and with every start of the machine."""
    words = str(row.get("Line", "")).split()
    return {**row, "Line": " ".join(words[:2] + words[6:])} if len(words) >= 6 else row


#: per source, what of a row changes without the thing having changed (besides :data:`_TIMES`):
#: left out of ``item``, never out of ``data``
VOLATILE: dict[str, Callable[[dict], dict]] = {"KernelModules": _kernel_module}


def _compared(source: str, bare: dict) -> bytes:
    """What of a row two hunts are compared by."""
    kept = {k: v for k, v in bare.items() if k not in _TIMES}
    return _json(VOLATILE.get(source, dict)(kept)).encode()


class KeyFileError(Exception):
    """The key file cannot be read or made, or does not hold a key."""


def item_key(path: Path) -> bytes:
    """The key in ``path``, made first when there is none."""
    try:
        key = _read_or_make(path)
    except OSError as exc:
        raise KeyFileError(path.name) from exc
    if len(key) != KEY_BYTES:
        raise KeyFileError(path.name)
    return key


def _read_or_make(path: Path) -> bytes:
    try:
        key = path.read_bytes()
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.tmp")
        tmp.unlink(missing_ok=True)
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(os.urandom(KEY_BYTES))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        key = path.read_bytes()
    return key


def _unnamed(row: dict) -> dict:
    return {k: v for k, v in row.items() if k not in _NAMES}


def _keyed(key: bytes, compared: bytes) -> str:
    return hmac.new(key, compared, hashlib.sha256).hexdigest()


def _items(source: str, raw: dict, key_of: Callable[[], bytes]) -> list[tuple[dict, str]]:
    """The table's rows of one result row, masked, each with its ``item``."""
    # the whole text is masked before it is cut into lines: a key block is one thing
    masked = mask_row(raw)
    rows = _split(source, masked)

    def plain(row):
        return hashlib.sha256(_compared(source, _unnamed(row))).hexdigest()

    if masked == raw:
        return [(row, plain(row)) for row in rows]
    key = key_of()
    whole = _keyed(key, _compared(source, _unnamed(raw)))
    if not (source in BY_LINE and isinstance(raw.get("Content"), str)):
        return [(row, whole) for row in rows]
    own = _split(source, raw)
    if len(own) == len(rows):
        return [
            (row, plain(row) if row == was else _keyed(key, _compared(source, _unnamed(was))))
            for row, was in zip(rows, own, strict=True)
        ]
    # lines cannot be paired (a key block went out whole): a change of the file shows on all
    return [(row, _keyed(key, _compared(source, _unnamed(row)) + whole.encode())) for row in rows]


def _split(source: str, row: dict) -> list[dict]:
    content = row.get("Content")
    if source not in BY_LINE or not isinstance(content, str):
        return [row]
    rest = {k: v for k, v in row.items() if k != "Content" and not _HASH.fullmatch(k)}
    lines = [x.strip() for x in content.split("\n")]
    # "#include" and "#includedir" are sudo's directives, not comments
    return [{**rest, "Line": x} for x in lines if x and (x[0] != "#" or x.startswith("#include"))]


def _time(text) -> datetime:
    when = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    if when.tzinfo is None:
        raise ValueError("a time without a zone")
    return when.astimezone(UTC)


def rows_of(hunt_id: str, data: bytes, key_of: Callable[[], bytes]) -> tuple[list[dict], int]:
    """The table's rows of one result file, and how many of its lines cannot become one."""
    rows: list[dict] = []
    seen: Counter[str] = Counter()
    bad = 0
    for line in data.split(b"\n"):
        if not line.strip():
            continue
        try:
            r = json.loads(line.decode("utf-8"))
            if r["hunt_id"] != hunt_id or not isinstance(r["row"], dict):
                raise ValueError("not a row of this hunt")
            started, collected = _time(r["hunt_started"]), _time(r["time"])
            client, artifact = str(r["client_id"]), str(r["artifact"])
            source = str(r["source"])
        except (ValueError, KeyError, TypeError):
            bad += 1
            continue
        for row, item in _items(source, r["row"], key_of):
            bare = _unnamed(row)
            key = _json([hunt_id, artifact, source, client, bare])
            seen[key] += 1
            text = _json(row)
            rows.append(
                {
                    "uid": hashlib.sha256(f"{key}{seen[key]}".encode()).hexdigest(),
                    "time": started,
                    "collected_at": collected,
                    "hunt_id": hunt_id,
                    "client_id": client,
                    "hostname": str(r.get("hostname") or ""),
                    "artifact": artifact,
                    "source": source,
                    "category": str(r.get("category") or ""),
                    "path": str(row.get("OSPath") or "")[:MAX_PATH],
                    "data": text[:MAX_DATA],
                    "item": item,
                    "truncated": len(text) > MAX_DATA,
                    "tlp": "red",
                }
            )
    return rows, bad


# --- sending ---------------------------------------------------------------------------------
SENT = "hunt-sent"
#: what a hunt read whole had, when its mark does not list it: the catalogue's sources of that time
UNSAID = ("Linux.Sys.Crontab/CronTabs", "Linux.Sys.SUID", "Linux.Sys.Users", "Linux.Sys.Groups",
          *(f"Custom.Linux.Persistence.ConfigHunt/{s}" for s in
            ("SSHAuthorizedKeys", "SystemdUnitFiles", "Sudoers", "PAMConfig", "LdSoPreload",
             "RcLocalInitdMotd", "KernelModules")))  # fmt: skip


def _read_parts(mark: dict) -> list[str]:
    """The sources the hunt read fully, by its mark: never guessed from the rows it has."""
    read = mark.get("sources")
    if isinstance(read, list):
        return sorted({str(x) for x in read})
    return [] if mark.get("missing") else sorted(UNSAID)


def sent_rows(
    hunt_id: str, at: datetime, collected: datetime, read: list[str] | set[str]
) -> list[dict]:
    """The rows that say a hunt's rows are all in the lake, and which sources it read."""
    empty = dict.fromkeys(("client_id", "hostname", "artifact", "category", "item"), "")
    out = []
    for part in ["", *sorted(read)]:
        key = _json([hunt_id, at.isoformat(), SENT, part])
        out.append({**empty, "uid": hashlib.sha256(key.encode()).hexdigest(), "time": at,
                    "collected_at": collected, "hunt_id": hunt_id, "source": SENT, "path": part,
                    "data": "{}", "truncated": False, "tlp": "red"})  # fmt: skip
    return out


def _mark(marks: Path, hunt_id: str) -> dict:
    """The cycle's mark of a hunt, ``{}`` for none; one that may not be read raises."""
    try:
        mark = json.loads((marks / f"{hunt_id}.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {}
    return mark if isinstance(mark, dict) else {}


def _started(mark: dict) -> datetime | None:
    at = mark.get("started")
    if not isinstance(at, int | float) or at <= 0:
        return None
    return datetime.fromtimestamp(int(at), UTC)


def _nothing_read(marks: Path) -> set[str]:
    """Hunts given up or accepted: one of them without a results file is a hunt with no rows."""
    found = set()
    for path in marks.glob("H.*.json"):
        try:
            mark = _mark(marks, path.stem)
        except OSError:
            continue  # a hunt with a file says so itself
        if mark.get("done") is True and mark.get("missing"):
            found.add(path.stem)
    return found


def _held(lake, hunt_id: str, started: list[datetime]) -> int:
    n = 0
    for at in started:
        found = lake.query(
            f"SELECT count(*) AS n FROM {TABLE} WHERE hunt_id = :h AND time = :t AND artifact <> ''",
            {"h": hunt_id, "t": at},
        )
        n += int(found[0]["n"])
    return n


def _digest(path: Path | None) -> str | None:
    """The sha256 of a results file (of nothing for none), None when it cannot be read."""
    try:
        return hashlib.sha256(b"" if path is None else path.read_bytes()).hexdigest()
    except OSError:
        return None


def _unchanged(record: dict, digest: str | None, mark: dict) -> bool:
    """Whether what was sent of a hunt is still what there is: its file, and (a re-read can find a
    source empty and leave the file as it was) the sources its mark, once done, lists."""
    if digest != record.get("sha256"):
        return False
    return mark.get("done") is not True or _read_parts(mark) == record.get("parts")


def _previous(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return dict(doc["hunts"]) if doc.get("schema") == STATUS_SCHEMA else {}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}  # everything is sent again; the key keeps it from landing twice


def _previous_changes(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return dict(doc["changes"]) if doc.get("schema") == STATUS_SCHEMA else {}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def _save(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(doc, sort_keys=True) + "\n", new_file_mode=0o640)


def send(
    results: Path,
    status: Path,
    open_lake,
    *,
    marks: Path,
    clock=time.time,
    max_age_s=10800,
    grace_s=21600,
    query: Path | None = None,
    prom: Path | None = None,
) -> dict:
    """One run; returns the status document it saved.  ``open_lake()`` is called for the first
    file that has to be sent, so that a lake that does not answer is recorded like any failure."""
    now = clock()
    old = _previous(status)
    doc = {"schema": STATUS_SCHEMA, "enabled": True, "checked_at": now, "max_age_s": max_age_s,
           "grace_s": grace_s, "hunts": {}, "problems": []}  # fmt: skip
    # every record from the start: a run that is killed must not forget what is owed
    doc["hunts"] = {i: dict(r) for i, r in old.items()}
    hunts, problems = doc["hunts"], doc["problems"]
    if before_changes := _previous_changes(status):
        doc["changes"] = before_changes
    newly_sent = False
    if not results.is_dir():
        raise FileNotFoundError(f"{results}: no results directory")
    files = {m[1]: p for p in sorted(results.iterdir()) if (m := RESULTS.match(p.name))}

    def mark_of(hunt_id: str) -> dict:
        try:
            return _mark(marks, hunt_id)
        except OSError:
            return {}  # named when the hunt is sent

    given_up = _nothing_read(marks)
    for hunt_id in given_up - set(files):
        if not old.get(hunt_id, {}).get("rows"):  # not one whose file went after it was sent
            files[hunt_id] = None
    # every file that is new or changed is owed before the first is sent: a run that is killed
    # must not leave one of them looking complete
    for hunt_id, path in files.items():
        record = hunts.setdefault(hunt_id, {"pending_since": now})
        if record.get("pending_since") is None and not _unchanged(
            record, _digest(path), mark_of(hunt_id)
        ):
            record["pending_since"] = now
    _save(status, doc)
    lake = None
    for hunt_id, path in sorted(files.items()):
        before = old.get(hunt_id, {})
        since = before.get("pending_since")
        record = {**before, "pending_since": now if since is None else since}
        hunts[hunt_id] = record
        try:
            # the mark before the file: a file replaced in between is then never called complete
            mark = _mark(marks, hunt_id)
            found = results / f"hunts-{hunt_id}.jsonl"  # looked for again: it may have come since
            if found.is_symlink():
                raise OSError("a link is not read")
            data = found.read_bytes() if path is not None or found.exists() else b""
            digest = hashlib.sha256(data).hexdigest()
            if since is None and _unchanged(before, digest, mark):
                record["pending_since"] = None
                continue
            if mark.get("done") is not True:
                continue  # still being read: owed, and not yet a problem
            rows, bad = rows_of(hunt_id, data, lambda: item_key(status.with_name(KEY_NAME)))
            parts = _read_parts(mark)
            record.update(sha256=digest, parts=parts, rows=len(rows), bad_lines=bad, in_lake=0)
            if rows:
                lake = lake or open_lake()
                batch = hashlib.sha256("".join(sorted(r["uid"] for r in rows)).encode())
                lake.write_batch(TABLE, rows, idempotency_key=batch.hexdigest())
                record["in_lake"] = _held(lake, hunt_id, sorted({r["time"] for r in rows}))
            if bad:
                problems.append(f"hunt {hunt_id}: {bad} lines of its file cannot become rows")
            elif record["in_lake"] < len(rows):
                problems.append(f"hunt {hunt_id}: {record['in_lake']} of {len(rows)} rows are in")
            else:
                at = max((r["time"] for r in rows), default=_started(mark))
                if at is not None:
                    collected = max((r["collected_at"] for r in rows), default=at)
                    said = sent_rows(hunt_id, at, collected, parts)
                    lake = lake or open_lake()
                    batch = hashlib.sha256("".join(r["uid"] for r in said).encode())
                    lake.write_batch(TABLE, said, idempotency_key=batch.hexdigest())
                    newly_sent = True
                record["pending_since"] = None
        except Exception as exc:  # one hunt's trouble never stops the others
            record.pop("sha256", None)
            record["pending_since"] = now if since is None else since
            why = f" ({_why(exc)})"
            if isinstance(exc, KeyFileError):
                why = f": the key file {KEY_NAME} is unusable"
            line = f"hunt {hunt_id}: not sent{why}"
            # the table's trouble is every hunt's: said once. Its names and types are the module's
            if isinstance(exc, UnknownTable):
                line = (
                    f"the table {NAMESPACE}.{TABLE} does not exist: make the table first (README)"
                )
            elif isinstance(exc, SchemaMismatch):
                line = (
                    f"the table {NAMESPACE}.{TABLE} differs from the schema: {'; '.join(exc.diffs)}"
                )
            if line not in problems:
                problems.append(line)
        _save(status, doc)
    # a file that went before all of it was sent is still owed
    for hunt_id, record in old.items():
        if hunt_id in files:
            continue
        if record.get("pending_since") is None:
            if hunt_id not in given_up:  # its record keeps it from being said a second time
                del hunts[hunt_id]
        else:
            problems.append(f"hunt {hunt_id}: its file is gone and not all of it was sent")
    _save(status, doc)  # what was sent is recorded before anything is asked about it
    # a comparison that failed is made again, whether or not anything new was sent
    if query is not None and (newly_sent or "error" in doc.get("changes", {})):
        doc["changes"] = _compare(open_lake, query, prom, now, doc.get("changes", {}))
        _save(status, doc)
    return doc


# --- what the newest hunt changed -------------------------------------------------------------
QUERY_NAME = "new-since-last-hunt.sql"
LOOK_BACK_S = 14 * 86400
#: the most lines (change, host, artifact, source) taken from the comparison
MAX_GROUPS = 500
_CONFIG_HUNT = "Custom.Linux.Persistence.ConfigHunt"
#: (artifact, source) -> (one, several). No source: the artifact with any of its sources
KINDS = {
    ("Linux.Sys.Users", None): ("account", "accounts"),
    ("Linux.Sys.Groups", None): ("group", "groups"),
    ("Linux.Sys.Crontab", None): ("scheduled job", "scheduled jobs"),
    ("Linux.Sys.SUID", None): ("file that runs as root", "files that run as root"),
    (_CONFIG_HUNT, "SSHAuthorizedKeys"): ("sign-in key", "sign-in keys"),
    (_CONFIG_HUNT, "Sudoers"): ("sudo rule", "sudo rules"),
    (_CONFIG_HUNT, "PAMConfig"): ("sign-in setting", "sign-in settings"),
    (_CONFIG_HUNT, "LdSoPreload"): ("preloaded library", "preloaded libraries"),
    (_CONFIG_HUNT, "RcLocalInitdMotd"): ("start script", "start scripts"),
    (_CONFIG_HUNT, "KernelModules"): ("kernel module", "kernel modules"),
    (_CONFIG_HUNT, "SystemdUnitFiles"): ("start file", "start files"),
}
OTHER = ("other item", "other items")
#: of a row that is about the machine, not about a kind
MACHINE = ("machine", "machine")
#: kinds whose new ones are only counted: they change with every deployment, or nothing is known
COUNTED_ONLY = frozenset({"start files", "other items"})
#: kinds whose new ones a note names, and the word of the row that is the name: a plain system name
#: and nothing else of the row.  A path, a rule, a key or a command is never named
NAMED: dict[str, Callable[[dict], object]] = {
    "accounts": lambda row: row.get("User"),
    "groups": lambda row: row.get("Group"),
    "kernel modules": lambda row: str(row.get("Line", "")).split(" ", 1)[0],
}
#: the same kinds for the query, which brings back the first and the last row of each and no more
_NAMED_ROWS = (
    "change = 'new' AND (artifact IN ('Linux.Sys.Users', 'Linux.Sys.Groups') "
    f"OR (artifact = '{_CONFIG_HUNT}' AND source = 'KernelModules'))"
)
#: a name with anything else in it is counted and not named
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}")
CHANGES = ("new", "gone", "first-look", "machine-missing", "first-hunt")
_HOST = re.compile(
    r"(?=.{1,253}\Z)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
)
_HUNT_ID = re.compile(r"H\.[A-Za-z0-9]+")


def _kind(artifact: str, source: str) -> tuple[str, str]:
    if not artifact:
        return MACHINE
    return KINDS.get((artifact, source)) or KINDS.get((artifact, None)) or OTHER


def _names(kind: str, rows: Iterable[str]) -> set[str]:
    """The plain names in ``rows``, the stored text of new items of one kind."""
    found = set()
    for text in rows:
        try:
            name = NAMED[kind](json.loads(text))
        except (ValueError, AttributeError):  # not JSON, or not a row
            continue
        if isinstance(name, str) and _NAME.fullmatch(name):
            found.add(name)
    return found


def changes_of(lake, query: str, now: float) -> dict:
    """What the newest hunt sent in the last 14 days changed, counted by host, kind and change."""
    since = {"since": datetime.fromtimestamp(now - LOOK_BACK_S, UTC)}
    newest = lake.query(
        "SELECT hunt_id, max(time) AS time FROM hunts WHERE artifact = '' AND time >= :since "
        "GROUP BY hunt_id ORDER BY 2 DESC, 1 DESC LIMIT 1",
        since,
    )
    if not newest:
        raise LookupError("no hunt in the window")
    # the column has a zone: both engines answer with an aware datetime
    hunt_id, at = str(newest[0]["hunt_id"]), newest[0]["time"]
    if not _HUNT_ID.fullmatch(hunt_id):
        raise ValueError("not a hunt id")
    found = lake.query(
        "SELECT change, hostname, artifact, source, count(*) AS n, sum(n_rows) AS n_rows,\n"
        f"min(CASE WHEN {_NAMED_ROWS} THEN data END) AS one,\n"
        f"max(CASE WHEN {_NAMED_ROWS} THEN data END) AS other\n"
        f"FROM (\n{query}\n) AS found\n"
        "GROUP BY change, hostname, artifact, source\n"
        # what matters most first, should the lines be cut
        "ORDER BY CASE change WHEN 'machine-missing' THEN 0 WHEN 'new' THEN 1 ELSE 2 END, "
        "change, hostname, artifact, source\n"
        f"LIMIT {MAX_GROUPS + 1}",
        since,
    )
    counts: Counter[tuple[str, str, str]] = Counter()
    names: dict[tuple[str, str, str], set[str]] = {}
    for r in found[:MAX_GROUPS]:
        change, host = r["change"], str(r["hostname"])
        if change not in CHANGES:
            raise ValueError("not a change")
        host = host if _HOST.fullmatch(host) else "unnamed"
        kind = _kind(str(r["artifact"]), str(r["source"]))[1]
        # a first look is one line per source that says how many rows were not compared
        counts[host, kind, change] += int(r["n_rows" if change == "first-look" else "n"])
        if change == "new" and kind in NAMED:
            rows = [r[k] for k in ("one", "other") if r[k]]
            names.setdefault((host, kind, change), set()).update(_names(kind, rows))
    return {
        "hunt_id": hunt_id,
        "time": int(at.timestamp()),
        "cut": len(found) > MAX_GROUPS,
        "counts": [
            {"host": h, "kind": k, "change": c, "count": n}
            | ({"names": sorted(names[h, k, c])[:2]} if names.get((h, k, c)) else {})
            for (h, k, c), n in sorted(counts.items())
        ],
    }


def _label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _new(n: int, one: str, many: str, host: str, names: list[str]) -> str:
    """A note on new items: ``1 new account on host-1: web``, or how many and two of the names."""
    if n == 1:
        return f"1 new {one} on {host}: {names[0]}" if names else f"1 new {one} on {host}"
    if not names:
        return f"{n} new {many} on {host}"
    among = ": " if len(names) == n else ", among them "
    return f"{n} new {many} on {host}{among}{' and '.join(names)}"


def prom_text(changes: dict) -> str:
    """The counts as metrics, and one note for each thing worth a line in a brief."""
    singular = {many: one for one, many in (*KINDS.values(), OTHER)}
    values, notes = [], []
    # most systems make a group of the same name with each account: one note says it
    accounts = {
        c["host"]: c for c in changes["counts"] if c["kind"] == "accounts" and c["change"] == "new"
    }
    for c in changes["counts"]:
        host, kind, change, n = c["host"], c["kind"], c["change"], c["count"]
        # "machine", not "host": the scraper puts its own host label on every series of this file
        labels = f'machine="{_label(host)}",kind="{_label(kind)}",change="{_label(change)}"'
        values.append(f"hnx_velociraptor_hunt_changes{{{labels}}} {n}")
        note = ""
        if change == "machine-missing":
            note = f"{host} did not answer"
        elif change == "new" and kind not in COUNTED_ONLY:
            names = c.get("names", [])
            same = accounts.get(host, {}) if kind == "groups" and len(names) == n else {}
            if (same.get("count"), same.get("names")) != (n, names):
                note = _new(n, singular[kind], kind, host, names)
        if note:
            notes.append(f'hnx_velociraptor_hunt_note{{what="{_label(note)}"}} 1')
    lines = [
        "# HELP hnx_velociraptor_hunt_changes What the newest hunt changed, by host and kind.",
        "# TYPE hnx_velociraptor_hunt_changes gauge",
        *values,
        "# HELP hnx_velociraptor_hunt_note One finding of the newest hunt in words.",
        "# TYPE hnx_velociraptor_hunt_note gauge",
        *notes,
        "# HELP hnx_velociraptor_hunt_changes_timestamp_seconds The start of the newest hunt.",
        "# TYPE hnx_velociraptor_hunt_changes_timestamp_seconds gauge",
        f"hnx_velociraptor_hunt_changes_timestamp_seconds {changes['time']}",
    ]
    return "\n".join(lines) + "\n"


def _why(exc: Exception) -> str:
    """The kind and the engine's error name only: a message can quote a statement or a value,
    which hold rows."""
    name = getattr(exc, "error_name", None)
    plain = type(name) is str and _ERROR_NAME.fullmatch(name)
    return f"{type(exc).__name__}{f' {name}' if plain else ''}"


def _compare(open_lake, query: Path, prom: Path | None, now: float, before: dict) -> dict:
    """The status file's ``changes``. A failure keeps what was last counted (its hunt and time say
    how old it is), leaves the metrics file alone and names itself in ``error``."""
    try:
        found = changes_of(open_lake(), query.read_text(encoding="utf-8"), now)
    except Exception as exc:  # the rows are in: the comparison never fails the sending
        return {**before, "error": _why(exc)}
    if prom is not None:
        try:
            atomic_write_text(prom, prom_text(found), mode=0o644)
        except OSError as exc:
            found["error"] = _why(exc)
    return found


def _required(name: str) -> str:
    """The setting ``name``; an unset or empty one is named, never its value."""
    if value := os.environ.get(name):
        return value
    raise ValueError(f"{name} is not set")


def _lake_opener(schema_dir: str):
    from homelabnext.conform.adapters.lake import make_insert_lake

    needed = {"user": "LAKE_USER", "credential": "LAKE_CREDENTIAL"}
    options = {option: _required(f"HNX_VL_{name}") for option, name in needed.items()}
    options |= {
        "ca_file": os.environ.get("HNX_VL_LAKE_CA_FILE") or None,
        "namespace": NAMESPACE,
        "domain": os.environ.get("HNX_VL_DOMAIN") or "unused",
    }
    options["schemas"] = list(load_schemas(schema_dir).values())
    return lambda: make_insert_lake(**options)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="hunt results into the lake")
    parser.add_argument("command", choices=["run"])
    parser.parse_args(argv)
    try:
        results = Path(_required("HNX_VL_RESULTS_DIR"))
        status = Path(_required("HNX_VL_STATUS_FILE"))
        marks = Path(_required("HNX_VL_MARKS_DIR"))
        schemas = _required("HNX_VL_SCHEMA_DIR")
        opener = _lake_opener(schemas)
    except (LakeError, LookupError, ValueError) as exc:  # names a setting, never its value
        print(f"velociraptor-lake: refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    try:
        prom = os.environ.get("HNX_VL_PROM_FILE")
        query = Path(schemas).parent / QUERY_NAME
        doc = send(
            results, status, opener, marks=marks, query=query, prom=Path(prom) if prom else None
        )
    except (OSError, ValueError) as exc:
        print(f"velociraptor-lake: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAILED
    for problem in doc["problems"]:
        print(f"velociraptor-lake: {problem}", file=sys.stderr)
    if error := doc.get("changes", {}).get("error"):
        print(f"velociraptor-lake: what the newest hunt changed: {error}", file=sys.stderr)
    return EXIT_FAILED if doc["problems"] else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
