# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: vector-mask
#   kind: tool
#   purpose: Mask command-line secrets and sign-in values in an event, before any row is made from it.
#   owner: platform
#   trigger: [role:vector]
#   inputs: one event, or one command line
#   outputs: the same with each recognised secret replaced by [REDACTED]
#   exit:
#     "0": imported
"""Command lines hold secrets; no row may.  Standard library only.

``mask_event(event)`` returns a copy of the event with every command line it carries masked: auditd's
EXECVE arguments (in ``data.audit.execve`` and in the record text, the split ``aN[0]`` form and the
``aN_len`` markers included), PROCTITLE, USER_CMD's ``cmd=``, the Windows command lines (event data,
message text and the JSON ``full_log``) and sudo's ``COMMAND=``.  An argument auditd wrote in hex is
decoded, masked and written in hex again, so a replay of the record still parses.

Only what can be recognised is masked: the value of an option, variable, JSON field or header whose
name says it is a secret, a URL's password, the secret arguments of named programs (``_program``),
JSON web tokens and AWS key ids.  An attached ``-pVALUE`` is a password only for a known client.
A secret typed as a bare word is not recognised.

An identity provider's event line goes the other way round: a list says which values stay
(``_SIGN_ON_KEPT``), every other one is masked, also in a field nobody has seen yet.  It holds what a
person typed, sometimes the password in the name field, and any field of a person's profile.
``sign_on_fields(line)`` reads such a line for the ``authentication`` row: the provider's format is
known in this one file.

Every search here takes time in proportion to the text: find an anchor, then look at a bounded
piece, or consume what was looked at.  A log line is the sender's to write.

``withhold(event)`` is what is kept when masking fails: the event without any command text.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable, Mapping
from typing import Any

REDACTED = "[REDACTED]"
_MAX_DEPTH = 3  # a command inside an argument inside an argument (sh -c "ssh h 'x --password y'")

# ------------------------------------------------------------------------------ names
# environment variables: a secret word anywhere in the name, or an upper-case suffix
_NAME_WORDS = re.compile(r"(?i)PASS|SECRET|TOKEN|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY")
_NAME_SUFFIX = ("_PWD", "_KEY", "CREDENTIAL", "CREDENTIALS")  # upper case: sort_key= is no secret
# a name that goes on like this points at a secret, it is not one
_NOT_A_SECRET = ("_file", "_path", "_dir", "_url", "_uri", "_name", "_id", "_type", "_length")
# options and fields: the name is, or ends in, one of these
_OPTION_ENDS = (
    "password", "passwd", "passphrase", "token", "secret", "apikey", "api-key", "access-key",
    "secret-key",
)  # fmt: skip
_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "x-api-key", "x-auth-token", "private-token",
     "cookie", "set-cookie"}
)  # fmt: skip
_SCHEMES = ("bearer", "basic", "token", "apikey", "digest")
_HINT = re.compile(r"(?i)pass|secret|token|key|credential|authorization|cookie|_pwd")
_KEY_PATH = re.compile(
    r"(?i)[/.~]|[a-z]:[\\/]|.*\.(?:pem|key|crt|cer|pub|json|yml)$|\d{1,4}[a-z]?(?:,\d{1,4}[a-z]?)?$"
)


#: values that switch something on or off: never a secret worth hiding, and rules read them
_SWITCHES = frozenset({"yes", "no", "true", "false", "none", "ask", "always", "never", "0", "1"})


def _switch(value: str) -> bool:
    return value.strip("\"'").lower() in _SWITCHES


def _secret_option(name: str) -> str | None:
    """How an option or field name is secret: ``value``, ``key`` (``--key``, whose value is often a
    path), ``pass`` (openssl writes where the secret is) or None."""
    word = name.lstrip("-").lower().replace("_", "-")[-64:]
    if word.startswith(("no-", "nopass", "ask")):  # --ask-become-pass is a flag
        return None
    if word == "key":
        return "key" if name.startswith("-") else None
    if word in ("pass", "passin", "passout") or word.endswith("-pass"):
        return "pass"
    if word == "secret":
        return "secret"  # docker writes a reference to one here
    return "value" if word.endswith(_OPTION_ENDS) else None


def _secret_variable(name: str, value: str) -> bool:
    if name.lower().endswith(_NOT_A_SECRET) or _switch(value):
        return False
    if _NAME_WORDS.search(name):
        return True
    return name.endswith(_NAME_SUFFIX) and not value.startswith(("/", "."))


def _replacement(kind: str, value: str) -> str:
    """What stands where the value of a secret option stood."""
    if _switch(value) or (kind == "secret" and value.lstrip("\"'").startswith(("id=", "type="))):
        return value
    if kind == "key" and _KEY_PATH.match(value):
        return value
    if kind == "pass":
        if value.startswith(("file:", "env:", "fd:")) or value in ("stdin", "-"):
            return value
        if value.startswith("pass:"):
            return "pass:" + REDACTED
    return REDACTED


# ------------------------------------------------------------------------------ text scans
_NAME = re.compile(r"[\w.-]+")
_SEPARATOR = re.compile(r"(?P<close>\\{0,8}[\"'])?[ \t]*(?P<sep>[=:])[ \t]*|[ \t]+")
_QUOTE = re.compile(r"\\{0,8}[\"']")
_WORD = re.compile(r"""(?:\\.|(?!["'](?:\s|$))[^\s;&])+""")
_SCHEME = re.compile(r"(?i)(?:" + "|".join(_SCHEMES) + r")[ \t]+")
_REST = re.compile(r"[^\n\"']+")


def _header_span(text: str, start: int, name: str, at: int) -> tuple[int, int] | None:
    """Where a header's value stands: inside quotes to their end, else one word (a cookie: the line)."""
    scheme = _SCHEME.match(text, at)
    at = scheme.end() if scheme else at
    before = start - 1
    quote = text[before] if before >= 0 and text[before] in "\"'" else ""
    if quote:
        end = text.find(quote, at)
        end = len(text) if end < 0 else end
        return (at, end) if end > at else None
    value = (_REST if name.endswith("cookie") else _WORD).match(text, at)
    return value.span() if value else None


def _assignments(text: str) -> str:
    """``name=value``, ``--name value``, ``-Name:value``, ``"name":"value"`` and headers, by name.
    Each name is looked at once, and a value that is read is passed over."""
    if not _HINT.search(text):
        return text
    pieces: list[str] = []
    done = read = 0  # what is written out, and what was read as a value that stays
    for m in _NAME.finditer(text):
        if m.start() < max(done, read) or not _HINT.search(m[0]):
            continue
        sep = _SEPARATOR.match(text, m.end())
        if not sep:
            continue
        name, mark, quoted = m[0], sep["sep"], bool(sep["close"])
        option = name.startswith("-")
        header = name[2:] if name.startswith("-H") else name
        if mark == ":" and not quoted and header.lower() in _HEADERS:
            span = _header_span(text, m.start(), header.lower(), sep.end())
            if span:
                pieces += [text[done : span[0]], REDACTED]
                done = span[1]
            continue
        if mark is None and not (
            option and (m.start() == 0 or text[m.start() - 1] in " \t\n\"'(;|")
        ):
            continue
        if mark == ":" and not (option or quoted):
            continue
        by_variable = mark == "=" and not option
        kind = None if by_variable else _secret_option(name)
        if quoted and header.lower() in _HEADERS:
            kind = "value"
        if not by_variable and not kind:
            continue
        if by_variable and not _secret_variable(name, ""):
            continue  # the value of such a name is not read: it is looked at in its own right
        opening = _QUOTE.match(text, sep.end())
        if opening:
            start = opening.end()
            end = text.find(opening[0], start)
            end, after = (len(text), len(text)) if end < 0 else (end, end + len(opening[0]))
        else:
            word = _WORD.match(text, sep.end())
            if not word:
                continue
            start, end = word.span()
            after = end
        value = text[start:end]
        if by_variable:
            if not _secret_variable(name, value):
                read = after
                continue
            new = REDACTED
        else:
            new = _replacement(kind, value)
            if new == value:
                read = after
                continue
        if not quoted:  # the quotes go with the value; a JSON field keeps its own
            start, end = sep.end(), after
        pieces += [text[done:start], new]
        done = end
    pieces.append(text[done:])
    return "".join(pieces)


_URL_RUN = re.compile(r"[^\s\"'`]+")
_URL_END = re.compile(r"[/?#]")
_TOKEN_PREFIXES = ("ghp_", "github_pat_", "glpat-", "x-access-token")


def _authority(rest: str) -> str:
    """What follows ``://``, its password (or a token in the user's place) masked."""
    at = rest.rfind("@")
    if at < 0:
        return rest
    user, colon, password = rest[:at].partition(":")
    if colon and not _URL_END.search(user):
        port = _URL_END.split(password, maxsplit=1)[0]
        if user and port != password and port.isdigit() and len(port) <= 5:
            return rest  # host:port/path@ref, not a password
        return f"{user}:{REDACTED}{rest[at:]}" if password else rest
    authority = _URL_END.split(rest, maxsplit=1)[0]
    at = authority.rfind("@")
    user = authority[: max(at, 0)]
    if ":" not in user and (len(user) >= 16 or (user and user.startswith(_TOKEN_PREFIXES))):
        return REDACTED + rest[at:]
    return rest


def _url(m: re.Match[str]) -> str:
    parts = m[0].split("://")
    return "://".join([parts[0], *map(_authority, parts[1:])])


_DOTTED = re.compile(r"[A-Za-z0-9_.-]+")
_JWT_HEAD = re.compile(r"(?<![A-Za-z0-9_])eyJ")
_AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")


def _jwt(m: re.Match[str]) -> str:
    if "eyJ" not in m[0]:
        return m[0]
    parts, out, i = m[0].split("."), [], 0
    while i < len(parts):
        head = _JWT_HEAD.search(parts[i])
        if head and i + 2 < len(parts) and parts[i + 1] and parts[i + 2]:
            out.append(parts[i][: head.start()] + REDACTED)
            i += 3
        else:
            out.append(parts[i])
            i += 1
    return ".".join(out)


def _patterns(text: str) -> str:
    """The secrets recognised wherever they stand in a text."""
    text = _assignments(text)
    if "://" in text:
        text = _URL_RUN.sub(_url, text)
    if "eyJ" in text:
        text = _DOTTED.sub(_jwt, text)
    return _AWS_KEY.sub(REDACTED, text) if "AKIA" in text else text


# ------------------------------------------------------------------------------ programs
#: the programs whose ``-pVALUE`` is a password (for every other one it is a port, a flag, a path)
_P_CLIENTS = frozenset(
    {"mysql", "mysqldump", "mysqladmin", "mysqlcheck", "mysqlimport", "mariadb", "mariadb-dump",
     "mariadb-admin", "mariadb-check", "mariadb-import", "mycli", "7z", "7za", "7zr", "rar", "unrar"}
)  # fmt: skip
_VARIABLE = re.compile(r"[A-Za-z_]\w*=")
#: what runs another program: its short options that take a value, its long ones, and the
#: arguments that stand before the program
_WRAPPERS: dict[str, tuple[str, frozenset[str], int]] = {
    "sudo": (
        "ughpCDrtU",
        frozenset(
            {"--user", "--group", "--host", "--prompt", "--close-from", "--chdir", "--role",
             "--type", "--other-user"}
        ),
        0,
    ),
    "env": ("uCS", frozenset({"--unset", "--chdir", "--split-string"}), 0),
    "timeout": ("sk", frozenset({"--signal", "--kill-after"}), 1),
    "nice": ("n", frozenset({"--adjustment"}), 0),
    "nohup": ("", frozenset(), 0),
    "sshpass": ("pfdP", frozenset(), 0),
    "cmd": ("", frozenset(), 0),
}  # fmt: skip


def _takes_next(option: str, short: str, long: frozenset[str]) -> bool:
    """Whether a wrapper's option takes the next argument: ``-u``, ``-nu`` and ``--user`` do,
    ``-uroot`` and ``--user=root`` hold their value."""
    if option.startswith("--"):
        return option in long
    for at, letter in enumerate(option[1:], 1):
        if letter in short:
            return at == len(option) - 1
    return False


def _base(arg: str) -> str:
    """A program's name without its path, quotes and ``.exe``."""
    name = arg.strip("\"'").rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    return name.removesuffix(".exe")


def _program(args: list[str]) -> tuple[int, str]:
    """Where the program of one command stands and its name, behind wrappers and ``NAME=value``."""
    i = 0
    while i < len(args):
        if _VARIABLE.match(args[i]):
            i += 1
            continue
        name = _base(args[i])
        if name not in _WRAPPERS:
            return i, name
        short, long, before = _WRAPPERS[name]
        i += 1
        while i < len(args) and (args[i].startswith("-") or (name == "cmd" and args[i][:1] == "/")):
            i += 2 if _takes_next(args[i], short, long) else 1
        i += before
    return i, ""


#: ``PROGRAM WORD WORD PLACE...``: after which two words, from which place on, a secret key can stand
_PLACED_KEYS: dict[str, tuple[tuple[str, str], int]] = {
    "garage": (("key", "import"), 1),
    "mc": (("alias", "set"), 3),
}


def _positional_secrets(program: str, start: int, args: list[str], out: list[str]) -> None:
    """``net user NAME SECRET``, ``htpasswd -b FILE USER SECRET``, ``mc alias set NAME URL ID SECRET``
    and ``garage key import ID SECRET``: a secret known by its place."""
    rest = range(start + 1, len(args))
    if program in ("net", "net1") and len(args) > start + 1 and args[start + 1].lower() == "user":
        places = [i for i in rest if not args[i].startswith("/")][1:]
        if len(places) > 1 and args[places[1]] != "*":
            out[places[1]] = REDACTED
    elif program == "htpasswd":
        flags = "".join(args[i][1:] for i in rest if args[i].startswith("-"))
        places = [i for i in rest if not args[i].startswith("-")]
        at = 1 if "n" in flags else 2
        if "b" in flags and len(places) > at:
            out[places[at]] = REDACTED
    # object stores' clients, also when run inside a container. An option's own value can stand among
    # the places, so everything from the key's place on is masked
    for i in rest if program in ("docker", "podman", "nerdctl") else (start,):
        words, place = _PLACED_KEYS.get(_base(args[i]), (None, 0)) if i < len(args) else (None, 0)
        if words is None:
            continue
        at = next((k + 2 for k in range(i + 1, len(args)) if tuple(args[k : k + 2]) == words), None)
        if at is not None:
            for k in [k for k in range(at, len(args)) if not args[k].startswith("-")][place:]:
                out[k] = REDACTED
        break


# ------------------------------------------------------------------------------ arguments
_ASSIGN_ARG = re.compile(r"(?s)([\w.-]+)([=:])(.+)")
_OPTION_ARG = re.compile(r"--?[A-Za-z][\w.-]*")
_HEADER_ARG = re.compile(
    r"(?is)((?:--header=|-H)?(?:"
    + "|".join(sorted(_HEADERS))
    + r")[ \t]*:[ \t]*(?:(?:"
    + "|".join(_SCHEMES)
    + r")[ \t]+)?)(.*)"
)
_CURL_USER = re.compile(r"(?s)(--user=|-[A-Za-tv-z]*u)(.+)")


def _open_quote(value: str) -> str | None:
    """The quote a value opens and does not close, for text that was split inside quotes."""
    return value[0] if value[:1] in "\"'" and (len(value) == 1 or value[-1] != value[0]) else None


def _after(value: str, mark: str) -> str:
    """``user:secret`` (or ``user%secret``) with what follows the first ``mark`` masked."""
    user, found, secret = value.partition(mark)
    return f"{user}{mark}{REDACTED}" if found and secret else value


#: the short options of one program whose next argument is a password
_VALUE_OPTIONS: dict[str, tuple[str, ...]] = {
    "useradd": ("-p",),
    "usermod": ("-p",),
    "redis-cli": ("-a",),
    "valkey-cli": ("-a",),
    "openssl": ("-k",),
    **dict.fromkeys(
        ("ldapsearch", "ldapadd", "ldapmodify", "ldapdelete", "ldapwhoami", "ldapcompare"), ("-w",)
    ),
    "ldappasswd": ("-w", "-a", "-s"),
}


def _next_is(arg: str, program: str, curl: bool, login: bool) -> str | None:
    """What the argument after ``arg`` holds, when ``arg`` says so."""
    if curl and (arg == "--user" or (_CURL_USER.fullmatch(arg + ":") and arg[1:2] != "-")):
        return "user"
    if program in ("smbclient", "rpcclient") and arg in ("-U", "--user"):
        return "smb"
    if (arg == "-p" and login) or arg in _VALUE_OPTIONS.get(program, ()):
        return "value"
    if arg.lower() == "convertto-securestring":
        return "secure"
    return _secret_option(arg) if _OPTION_ARG.fullmatch(arg) else None


def mask_argv(args: list[str], depth: int = 0) -> list[str]:
    """One command's arguments with their secrets masked, one for one: an option and its value may
    be two arguments, and one argument's value may hold spaces."""
    out = list(args)
    start, program = _program(args)
    login = program in ("docker", "podman", "nerdctl", "helm") and "login" in args
    expect = closing = None
    sshpass = curl = False
    for i, arg in enumerate(args):
        value = None  # the part of this argument that was masked whole
        if closing:
            out[i] = REDACTED
            closing = None if arg.endswith(closing) else closing
            continue
        if expect == "header" and arg.lower() in _SCHEMES:
            continue
        if expect == "secure" and arg.startswith(("-", "$")):
            continue
        if expect:
            if expect == "user":
                out[i] = _after(arg, ":")
            elif expect == "smb":
                out[i] = _after(arg, "%")
            else:
                out[i] = _replacement(expect, arg)
            closing = _open_quote(arg) if out[i] != arg else None
            expect = None
            continue
        base = _base(arg)
        curl = curl or base == "curl"
        if base == "sshpass":
            sshpass = True
            continue
        if sshpass:
            if arg == "-p":
                expect, sshpass = "value", False
                continue
            if arg.startswith("-p"):
                out[i], sshpass = "-p" + REDACTED, False
                continue
            sshpass = arg.startswith("-") or args[i - 1] in ("-f", "-d", "-P")
        if i > start:
            attached = len(arg) > 2 and arg.startswith("-p") and arg[2] != " "
            if attached and (program in _P_CLIENTS or login):
                out[i] = "-p" + REDACTED
                continue
            user = _CURL_USER.fullmatch(arg) if curl else None
            if user and ":" in user[2]:
                out[i] = user[1] + _after(user[2], ":")
                continue
            if program in ("smbclient", "rpcclient") and arg.startswith(("-U", "--user=")):
                out[i] = _after(arg, "%")
                if out[i] != arg:
                    continue
        expect = _next_is(arg, program, curl, login)
        if expect:
            continue
        header = _HEADER_ARG.fullmatch(arg) if ":" in arg else None
        assign = _ASSIGN_ARG.fullmatch(arg) if "=" in arg or ":" in arg else None
        if header:
            if header[2].strip("\"' "):
                out[i] = header[1] + REDACTED
            else:
                expect = "header"
            continue
        if assign:
            name, mark, rest = assign.groups()
            new = rest
            if name.startswith("-"):
                kind = _secret_option(name)
                new = _replacement(kind, rest) if kind else rest
            elif mark == "=" and _secret_variable(name, rest):
                new = REDACTED
            if new != rest:
                out[i], value = name + mark + new, rest
        if value is None:
            if depth < _MAX_DEPTH and any(c.isspace() for c in arg):
                out[i] = mask_line(arg, depth + 1)
            else:
                out[i] = _patterns(arg)
        closing = _open_quote(value) if value else None
    _positional_secrets(program, start, args, out)
    return out


# ------------------------------------------------------------------------------ a command line
_PIECE = re.compile(
    r"""(?P<space>[^\S\n]+)|(?P<operator>\n|;|\|\||&&|\||\$\(|\(|(?<!\S)&(?!\S))|(?P<quote>["'])"""
    r"""|(?P<text>\\.|[^\s"'\\;|&($]+|.)""",
    re.S,
)


def _closing_quote(text: str, at: int, quote: str) -> int:
    """Where the quote opened at ``at`` closes (a double quote skips escaped ones), or -1."""
    end = first = text.find(quote, at + 1)
    while quote == '"' and end >= 0:
        back = end - 1
        while back > at and text[back] == "\\":
            back -= 1
        if (end - 1 - back) % 2 == 0:
            return end
        end = text.find(quote, end + 1)
    return end if end >= 0 else first  # C:\dir\" ends in a backslash


def _commands(text: str) -> list[list[tuple[int, int, str]]]:
    """The words of each command of a line, as (start, end, quote): commands are parted by
    ``; | && || (``, an ``&`` that stands alone (a URL's does not) and line ends; ``quote`` is set for a word that is one quoted string."""
    commands: list[list[tuple[int, int, str]]] = [[]]
    unclosed: set[str] = set()  # a quote with no partner is searched for once
    start, quoted, pos = -1, "", 0
    while pos < len(text):
        piece = _PIECE.match(text, pos)
        kind, end = piece.lastgroup, piece.end()
        if kind == "operator" and piece[0] == "(" and start >= 0:
            kind = "text"
        if kind in ("space", "operator"):
            if start >= 0:
                commands[-1].append((start, pos, quoted))
                start = -1
            if kind == "operator" and commands[-1]:
                commands.append([])
        else:
            fresh = start < 0
            if fresh:
                start, quoted = pos, ""
            else:
                quoted = ""
            if kind == "quote":
                close = -1 if piece[0] in unclosed else _closing_quote(text, pos, piece[0])
                if close >= 0:
                    end = close + 1
                    quoted = piece[0] if fresh else ""
                else:
                    unclosed.add(piece[0])
                    end = len(text) if fresh else end
        pos = end
    if start >= 0:
        commands[-1].append((start, len(text), quoted))
    return commands


def mask_line(text: str, depth: int = 0) -> str:
    """A command line (a shell's text) masked, its spacing and quoting kept.

    A text of several lines is read line by line first, so that a lone apostrophe (a comment's)
    hides nothing that follows it, and then whole, for the quotes that do span lines."""
    if "\n" in text:
        text = "\n".join(_mask_quoted(line, depth) for line in text.split("\n"))
    return _mask_quoted(text, depth)


def _mask_quoted(text: str, depth: int) -> str:
    """One pass over a text, a quoted string read as one word."""
    out, at = [], 0
    for words in _commands(text):
        args = [text[s + 1 : e - 1] if q else text[s:e] for s, e, q in words]
        for (start, end, quote), arg, new in zip(words, args, mask_argv(args, depth), strict=True):
            if new != arg:
                out += [text[at:start], f"{quote}{new}{quote}"]
                at = end
    out.append(text[at:])
    return _patterns("".join(out))


def redact_command_line(value: str | None) -> str | None:
    """Replace likely secret values while keeping the surrounding command line readable."""
    return mask_line(value) if value else value


# ------------------------------------------------------------------------------ auditd records
_HEX = re.compile(r"(?:[0-9A-F]{2})+[0-9A-F]?")  # a cut-off record may end in half a byte
_RECORD_HEAD = re.compile(r"\btype=(\w+) (?:msg=)?audit\(([^)\n]{0,64})\)|\x1d|\n")
_ARG = re.compile(r"(?<=\s)a(\d+)(?:\[(\d+)\])?=(\"[^\"]*\"?|[^\s\"]*)")
_ARG_LEN = re.compile(r"(?<=\s)a(\d+)_len=(\d+)")
_EXECVE_KEY = re.compile(r"a(\d+)(?:\[(\d+)\])?")
_PROCTITLE = re.compile(r"(\bproctitle=)(\"[^\"\n]*\"?|[^\s\"\x1d']+)")
_USER_CMD = re.compile(
    r"(\bcmd=)(\"[^\"\n]*\"?|(?:[0-9A-F]{2})+[0-9A-F]?(?=[\s'\x1d]|$)|[^\n\x1d]*)"
)
_CMD_END = re.compile(r"\s(?:exe|terminal)=|'?$")


def _unhex(value: str) -> str | None:
    if not _HEX.fullmatch(value):
        return None
    return bytes.fromhex(value[: len(value) // 2 * 2]).decode("utf-8", "surrogateescape")


def _hex(value: str) -> str:
    return value.encode("utf-8", "surrogateescape").hex().upper()


def _needs_hex(value: str) -> bool:
    """auditd's own rule for writing a value in hex."""
    return any(c == '"' or not "!" <= c <= "~" for c in value)


def _encode(value: str, hexed: bool, quote: str) -> str:
    if hexed or (quote and _needs_hex(value)):
        return _hex(value)
    return f"{quote}{value}{quote}"


def _record_arguments(text: str, seen: dict[str, str]) -> str:
    """The EXECVE arguments of a record text, masked across their split parts."""
    groups: dict[str, dict[int, list[tuple[int, int, int, str]]]] = {}
    lengths: dict[tuple[str, int], tuple[int, int]] = {}
    heads = list(_RECORD_HEAD.finditer(text))
    for n, head in enumerate(heads):
        if head[1] not in ("EXECVE", "1309"):
            continue
        start, end = head.end(), heads[n + 1].start() if n + 1 < len(heads) else len(text)
        key = head[2]
        for m in _ARG.finditer(text, start, end):
            groups.setdefault(key, {}).setdefault(int(m[1]), []).append(
                (int(m[2] or 0), m.start(), m.end(), m[3])
            )
        for m in _ARG_LEN.finditer(text, start, end):
            lengths[key, int(m[1])] = m.span(2)
    edits: list[tuple[int, int, str]] = []
    for key, numbered in groups.items():
        order = sorted(numbered)
        args, forms = [], []
        for n in order:
            parts = sorted(numbered[n])
            values = [p[3] for p in parts]
            quoted = any(v.startswith('"') for v in values)
            joined = "".join(v.strip('"') for v in values)
            decoded = None if quoted else _unhex(joined)
            args.append(joined if decoded is None else decoded)
            forms.append((parts, decoded is not None, '"' if quoted else ""))
        for n, old, new, (parts, hexed, quote) in zip(
            order, args, mask_argv(args), forms, strict=True
        ):
            if old == new:
                continue
            seen[old] = new
            written = _encode(new, hexed, quote)
            _, start, end, value = parts[0]
            edits.append((end - len(value), end, written))
            edits.extend((start - 1, end, "") for _, start, end, _ in parts[1:])
            if (key, n) in lengths:
                edits.append((*lengths[key, n], str(len(written.strip('"')))))
    pieces, at = [], 0
    for start, end, replacement in sorted(edits):
        pieces += [text[at:start], replacement]
        at = end
    pieces.append(text[at:])
    return "".join(pieces)


def _proctitle(value: str, seen: Mapping[str, str]) -> str:
    """A proctitle (quoted, or hex with its arguments parted by NUL) masked."""
    if value.startswith('"'):
        old = value.strip('"')
        new = mask_line(old)
        return value if new == old else _encode(new, False, '"')
    decoded = _unhex(value)
    args = (value if decoded is None else decoded).split("\0")
    new_args = mask_argv(args)
    # the kernel cuts a proctitle short: a last argument that begins a masked one is that one
    last = args[-1]
    if last and new_args[-1] == last:
        for old, new in seen.items():
            if old.startswith(last):
                new_args[-1] = new
                break
    if new_args == args:
        return value
    return _hex("\0".join(new_args)) if decoded is not None else mask_line(value)


def _user_cmd(value: str) -> str:
    if not value.startswith('"') and not _HEX.fullmatch(value):
        # not as auditd writes it: the command runs to the next field or the closing quote
        end = _CMD_END.search(value)
        cut = end.start() if end else len(value)
        return mask_line(value[:cut]) + value[cut:]
    if value.startswith('"'):
        old, hexed, quote = value.strip('"'), False, '"'
    else:
        decoded = _unhex(value)
        old, hexed, quote = (
            (value, False, "") if decoded is None else (decoded.rstrip("\0"), True, "")
        )
    new = mask_line(old)
    return value if new == old else _encode(new, hexed, quote)


# ------------------------------------------------------------------------------ other record texts
_SUDO = re.compile(r"((?:;|\s:)[ \t]*COMMAND=|\(command continued\))([^\n]*)")
#: the labels a Windows message puts before a command; bounded, so a long line costs what it is
_LABEL = re.compile(
    r"(?i)[ \t]*(?:[A-Za-z ]{0,30}Command ?Line|Details|Payload|Context ?Info):[ \t]*"
)
#: event data that holds a command, a script or what one was given
_SCRIPT_FIELDS = frozenset({"scriptblocktext", "details", "payload", "contextinfo"})
_WIN_KEY = (
    r"(?:\w*[Cc]ommand[Ll]ine|parentProcess\d+|message|scriptBlockText|details|payload|contextInfo)"
)
_JSON_FIELD = re.compile(r'("(' + _WIN_KEY + r')"\s*:\s*")((?:\\.|[^"\\])*)')
_MARKERS = re.compile(
    r"\"execve\"|(?i:command ?line|scriptblocktext)|\"diff\"|\baudit\(\d|COMMAND=|proctitle="
    r"|\[org\.keycloak\.events\]"
)
#: the logger's name in a line of the identity provider's event log (modules/keycloak)
_SIGN_ON_MARK = "[org.keycloak.events]"
#: one ``name="value"`` behind it, up to the closing quote or the end of a line that was cut; the
#: provider puts a backslash before a quote or backslash of a value and never writes a line break
_SIGN_ON_FIELD = re.compile(r'([A-Za-z0-9_.-]{1,64})="((?:[^"\\]|\\.)*)')


#: what stands before the fields, as the journal's reader hands it on: a sign-in's or an administrator's
#: change.  Matched from the line's first character: the same words inside another program's line (a
#: URL, a user agent) are no event of the provider.
_SIGN_ON_LINE = re.compile(
    r"[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \S+ keycloak-keycloak(?:\[\d+\])?: "
    r"\S+ \S+ +[A-Z]+ +\[org\.keycloak\.events\] \([^)]*\) (?=(?:type|operationType)=)"
)
#: one field after the other, from the first on; a line that goes on in another way is not read further
_SIGN_ON_PART = re.compile(r'([^\s"=,]+)="((?:[^"\\]|\\.)*)"(?:, |\Z)')


#: the fields whose value stays: ids, kinds, addresses, times and counts.  No name, no label, no free
#: text and no field of a person's profile; a field that is not here is masked.
_SIGN_ON_KEPT = frozenset(
    {"type", "operationType", "realmId", "realmName", "clientId", "userId", "sessionId",
     "ipAddress", "error", "resourceType", "resourcePath", "authSessionParentId",
     "authSessionTabId", "auth_type", "auth_method", "response_type", "response_mode",
     "grant_type", "scope", "audience", "code_id", "redirect_uri", "token_id", "token_type",
     "refresh_token_id", "refresh_token_type", "updated_refresh_token_id",
     "access_token_expiration_time", "age_of_refresh_token", "credential_type", "credential_id",
     "selected_credential_id", "identity_provider", "client_auth_method", "action",
     "custom_required_action", "remember_me", "login_retry", "num_failures", "not_before",
     "user_session_expired", "restart_after_timeout", "impersonator_id", "impersonator_realm"}
)  # fmt: skip


def sign_on_fields(line: Any) -> dict[str, str] | None:
    """The fields of an identity provider's event line, or None for any other line.  The first of a
    name counts: the provider writes the type, the ids and the address before anything a caller typed."""
    head = _SIGN_ON_LINE.match(line) if isinstance(line, str) else None
    if not head:
        return None
    out: dict[str, str] = {}
    at = head.end()
    while part := _SIGN_ON_PART.match(line, at):
        value = "" if part[2] == "null" else re.sub(r"\\(.)", r"\1", part[2])  # null: none
        out.setdefault(part[1], value)
        at = part.end()
    return out


def _typed_name(field: re.Match[str]) -> str:
    name = field[1]
    typed = name in ("username", "email") or name.endswith(("_email", "_name"))
    return f'{name}="{REDACTED}' if typed else field[0]


def _sign_on_line(line: str) -> str:
    """A line with the logger's mark.  The provider's own keeps the values of ``_SIGN_ON_KEPT``; from
    where it cannot be read on, nothing.  Any other keeps all but the values that are named as a name:
    whoever puts the mark into a request must not be able to hide the end of that log line."""
    head = _SIGN_ON_LINE.match(line)
    if not head:
        before, mark, fields = line.partition(_SIGN_ON_MARK)
        return before + mark + _SIGN_ON_FIELD.sub(_typed_name, fields)
    out, at = [head[0]], head.end()
    while at < len(line):
        part = _SIGN_ON_PART.match(line, at)
        if not part:
            out.append(REDACTED)
            break
        kept = part[1] in _SIGN_ON_KEPT
        out.append(part[0] if kept else part[0].replace(f'"{part[2]}"', f'"{REDACTED}"', 1))
        at = part.end()
    return "".join(out)


def _message(text: str, labelled_only: bool = False) -> str:
    """A message line by line, a command's label kept apart so that its program is found."""
    out = []
    for line in text.split("\n"):
        label = _LABEL.match(line)
        if label:
            line = label[0] + mask_line(line[label.end() :])
        elif not labelled_only:
            line = mask_line(line)
        out.append(line)
    return "\n".join(out)


_DIFF_MARK = re.compile(r"[<>+-][ \t]*")


def _diff(text: str) -> str:
    """A file integrity diff: each line's own mark is kept apart, so that a command's program is
    found behind it."""
    out = []
    for line in text.split("\n"):
        mark = _DIFF_MARK.match(line)
        at = mark.end() if mark else 0
        out.append(line[:at] + _mask_quoted(line[at:], 0))
    return _mask_quoted("\n".join(out), 0)  # and whole, for a quote that spans lines


def _json_field(m: re.Match[str]) -> str:
    body = m[3]
    try:  # strict off: a line break written as it is must not cost the whole event
        old = json.loads(f'"{body}"', strict=False)
    except ValueError:  # cut off inside an escape
        old = json.loads('"' + re.sub(r"\\[^\\]{0,4}$", "", body) + '"', strict=False)
    new = _message(old) if m[2] == "message" else mask_line(old)
    return m[0] if new == old else m[1] + json.dumps(new, ensure_ascii=False)[1:-1]


def mask_text(text: str, seen: dict[str, str] | None = None) -> str:
    """A log text with the command lines and sign-ins it holds masked; any other text is returned
    as it is."""
    seen = {} if seen is None else seen
    if _SIGN_ON_MARK in text:  # line by line: a previous_output repeats whole events
        text = "\n".join(_sign_on_line(line) for line in text.split("\n"))
    if text.startswith("{") and '"win"' in text:
        return _JSON_FIELD.sub(_json_field, text)
    if "audit(" in text:
        # line by line: a previous_output repeats whole events, whose argument numbers would mix
        text = "\n".join(_record_arguments(line, seen) for line in text.split("\n"))
        text = _PROCTITLE.sub(lambda m: m[1] + _proctitle(m[2], seen), text)
        text = _USER_CMD.sub(lambda m: m[1] + _user_cmd(m[2]), text)
    if "COMMAND=" in text or "(command continued)" in text:
        text = _SUDO.sub(lambda m: m[1] + mask_line(m[2]), text)
        # what sudo logs before the command (ENV=...)
        text = re.sub(r"ENV=[^\n;]*", lambda m: _patterns(m[0]), text)
    if "ine:" in text:
        text = _message(text, labelled_only=True)
    return text


# ------------------------------------------------------------------------------ the event
def _execve(execve: Mapping[str, Any], seen: dict[str, str]) -> dict[str, Any]:
    """``data.audit.execve`` masked; an argument that changes is written as auditd wrote it."""
    out = dict(execve)
    numbered: dict[int, list[tuple[int, str]]] = {}
    for key, value in execve.items():
        m = _EXECVE_KEY.fullmatch(key) if isinstance(key, str) else None
        if m and value is not None:
            numbered.setdefault(int(m[1]), []).append((int(m[2] or 0), key))
    args, forms = [], []
    for n in sorted(numbered):
        keys = [k for _, k in sorted(numbered[n])]
        joined = "".join(str(execve[k]) for k in keys)
        decoded = _unhex(joined)
        hexed = decoded is not None and _needs_hex(decoded)
        args.append(decoded if hexed else joined)
        forms.append((n, keys, hexed))
    for old, new, (n, keys, hexed) in zip(args, mask_argv(args), forms, strict=True):
        if old == new:
            continue
        seen[old] = new
        out[keys[0]] = _hex(new) if hexed else new
        for extra in keys[1:]:
            del out[extra]
        if f"a{n}_len" in out:
            out[f"a{n}_len"] = str(len(out[keys[0]]))
    return out


def _is_command_field(path: tuple[str, ...], key: str) -> bool:
    return (
        key.lower().endswith("commandline")
        or bool(re.fullmatch(r"parentProcess\d+", key))
        or (path == ("data",) and key == "command")
        or (path == ("data", "win", "eventdata") and key.lower() in _SCRIPT_FIELDS)
    )


def _walk(value: Any, path: tuple[str, ...], seen: dict[str, str]) -> Any:
    if isinstance(value, str):
        return mask_text(value, seen)
    if isinstance(value, list):
        return [_walk(v, path, seen) for v in value]
    if not isinstance(value, Mapping):
        return value
    out: dict[str, Any] = {}
    for key, item in value.items():
        name = str(key)
        audit = path == ("data", "audit")
        if audit and name == "execve" and isinstance(item, Mapping):
            out[key] = _execve(item, seen)
            continue
        if isinstance(item, str) and (
            _is_command_field(path, name) or (audit and name in ("cmd", "proctitle"))
        ):
            if audit and name == "proctitle":
                new = _proctitle(item, seen)
            elif audit and name == "cmd":
                new = _user_cmd(item)
            else:
                new = mask_line(item)
            if new != item:
                seen[item] = new
            out[key] = new
            continue
        if isinstance(item, str) and path == ("syscheck",) and name == "diff":
            out[key] = _diff(item)
            continue
        if isinstance(item, str) and path == ("data", "win", "system") and name == "message":
            out[key] = _message(item)
            continue
        out[key] = item if not path and name == "labels" else _walk(item, (*path, name), seen)
    return out


def mask_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of the event with its command lines and sign-ins masked (see the module doc)."""
    decoder = event.get("decoder")
    if (
        isinstance(decoder, Mapping)
        and decoder.get("name") == "unparsed"
        and _MARKERS.search(str(event.get("full_log") or ""))
    ):
        # a broken line that carries one cannot be taken apart, so it cannot be masked
        raise ValueError("a line that does not parse holds a command or a sign-in")
    seen: dict[str, str] = {}
    out = _walk(event, (), seen)
    syscheck = event.get("syscheck")
    if (
        isinstance(syscheck, Mapping)
        and syscheck.get("diff")
        and isinstance(out.get("full_log"), str)
    ):
        out["full_log"] = _diff(out["full_log"])  # the log line repeats the changed lines
    rule = out.get("rule")
    if seen and isinstance(rule, Mapping):  # a rule description may quote the command
        for key, text in rule.items():
            if isinstance(text, str):
                for old, new in seen.items():
                    if len(old) >= 4:
                        text = text.replace(old, new)
                out["rule"] = {**out["rule"], key: text}
    return out


_COMMAND_TEXT = frozenset(
    {"full_log", "previous_output", "previous_log", "extra_data", "command", "execve", "cmd",
     "proctitle", "message", "description", "scriptBlockText", "details", "payload", "contextInfo",
     "diff"}
)  # fmt: skip


def _without_commands(value: Any) -> Any:
    if isinstance(value, list):
        return [_without_commands(v) for v in value]
    if not isinstance(value, Mapping):
        return value
    return {
        k: _without_commands(v)
        for k, v in value.items()
        if str(k) not in _COMMAND_TEXT and not _is_command_field((), str(k))
    }


def withhold(event: Mapping[str, Any]) -> dict[str, Any]:
    """The event without any field that may carry command text."""
    try:
        return _without_commands(event)
    except Exception:  # an event too odd to walk keeps only what says where it came from
        return {k: event[k] for k in ("timestamp", "labels") if k in event}


def safe_mask(
    event: Mapping[str, Any], on_error: Callable[[], None] | None = None
) -> dict[str, Any]:
    """:func:`mask_event`, and on any error the event without its command text: never a lost
    event, never an unmasked one.  The error is counted (``on_error``) and logged by its type only."""
    try:
        return mask_event(event)
    except Exception as exc:
        print(f"mask: command text withheld: {type(exc).__name__}", file=sys.stderr)
        if on_error:
            on_error()
        return withhold(event)
