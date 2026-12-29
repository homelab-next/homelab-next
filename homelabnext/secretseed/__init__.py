# SPDX-License-Identifier: Apache-2.0
"""Find every credential a lab names, and create the missing ones in OpenBao (and Vaultwarden).

Git holds credential *names* (``secret:<name>``); OpenBao holds the values, which the deploy reads
by name (``ansible/plugins/lookup/hnx_secret.py``, docs/private-overlay.md).  On a new site every
one of those values has to exist before the first deploy.  This module:

* :func:`scan` lists every ``secret:<name>`` the given files name (comment lines skipped), with
  where each is named: the overlay's site, registry, guests and inventory, and the roles' defaults;
* :class:`Spec` says how each name gets its value, by the first rule whose glob matches it:
  ``password`` (letters, digits, ``-`` and ``_``), ``token`` (URL-safe base64 of N random bytes),
  ``hex`` (N random bytes), or ``external`` (issued elsewhere, such as an API key: never generated,
  asked for with ``--ask``, read with ``--from-file`` or reported as still needed).  A name no
  rule matches is ``unclassified`` and is never generated: a value made up for a key some other
  system issues would only fail later, and could not be replaced by a later run;
* :func:`seed` creates each missing value in the store's KV v2 with check-and-set 0, so an existing
  secret is never overwritten (not even by a concurrent run), and optionally copies it into
  Vaultwarden through the Bitwarden CLI.  The mount must be KV version 2: version 1 ignores
  check-and-set, so a write there would overwrite, and the client refuses it before any write.

A rule may also say how old a value may get (``max_age``), and the spec lists the standing
exceptions for broad credentials (``exceptions``, :mod:`.standing`) and the names a rotation drill
rotates (``drill``): ADR-0045 decisions 10 and 11.  :mod:`.rotate` rotates them and :mod:`.audit`
judges their ages; ``probes`` says how a rotation is checked before the old value is destroyed.

Values exist only in memory, in the HTTPS request body and on the ``bw`` processes' standard
input: never in a file, a command line, an argument list or the output, which names secrets only.
"""

from __future__ import annotations

import base64
import fnmatch
import http.client
import json
import os
import re
import secrets
import string
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from homelabnext._http import credential_opener, is_loopback
from homelabnext._yaml import UniqueKeyLoader
from homelabnext.recovery.drills import parse_duration

from . import standing
from .standing import StandingException

#: a reference as the roles' validators accept it (``secret:<seg>[/<seg>...]``)
#: a reference as the roles' validators accept it, not inside a longer word (``x-secret:``) and
#: never ending in punctuation (a reference to a/b that ends a sentence is still a/b)
_SEG = r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?"
REF = re.compile(rf"(?<![\w.-])secret:({_SEG}(?:/{_SEG})*)")
NAME = re.compile(rf"{_SEG}(?:/{_SEG})*\Z")
#: the settings a role also accepts as a bare name, adding ``secret:`` itself (modules/assemblyline)
_BARE = re.compile(
    rf"""\b(?:api_token|ssh_key)_secret_name["']?\s*:\s*["']?(?!secret:)({_SEG}(?:/{_SEG})*)"""
    r"""(?=["']?\s*(?:[,}}#]|$))"""
)
SCANNED = {".yml", ".yaml", ".json", ".hujson", ".j2", ".toml", ".cfg", ".ini"}
_MAX_DEPTH = 16
#: who checks a probe's value: a registry row (``service:<row>``) or a name of the lab's own
VERIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]{0,99}")
#: what the store keeps of a name's versions when neither it nor the mount says
_STORE_DEFAULT_VERSIONS = 10
SKIPPED_DIRS = {".git", "__pycache__", "node_modules", ".terraform", ".venv"}
KINDS = ("password", "token", "hex", "external")
UNCLASSIFIED = "unclassified"
PASSWORD_ALPHABET = string.ascii_letters + string.digits + "-_"
#: the oldest a ``token`` or ``hex`` value may get without ``local_only``, and the oldest any
#: value under a permanent standing exception may get (ADR-0045 decisions 10 and 11)
SHORT_AGE = timedelta(days=90)
#: the oldest any value may get when its rule says nothing (decision 10)
DEFAULT_AGE = timedelta(days=365)


class SeedError(Exception):
    """A spec, a backend or a request that cannot be used; the message never carries a value."""


class SeedConfigError(SeedError):
    """The caller's settings are missing or unsafe (``BAO_ADDR``, ``BAO_TOKEN``,
    ``BW_SESSION``): a usage error (exit 2), unlike a backend that fails (exit 1)."""


# --------------------------------------------------------------------------------- scanning
def _files(paths: Iterable[Path]) -> Iterable[Path]:
    for p in paths:
        if p.is_file():
            yield p
        elif p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and f.suffix in SCANNED and not SKIPPED_DIRS & set(f.parts):
                    yield f
        else:
            raise SeedError(f"{p}: no such file or directory")


def scan(paths: Iterable[str | Path]) -> dict[str, list[str]]:
    """``{name: ["file:line", ...]}`` for every ``secret:<name>`` the files name, sorted.  A line
    that is only a comment (``#`` or ``//``) is skipped: an example in a comment is not a
    credential the lab uses."""
    found: dict[str, list[str]] = {}
    for f in _files(Path(p) for p in paths):
        try:
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith(("#", "//")):
                continue
            for m in [*REF.finditer(line), *_BARE.finditer(line)]:
                found.setdefault(m.group(1), []).append(f"{f}:{n}")
    return dict(sorted(found.items()))


# ------------------------------------------------------------------------------------ spec
@dataclass(frozen=True)
class Rule:
    match: str
    kind: str = "password"
    length: int = 32  # password
    nbytes: int = 32  # token, hex
    how: str = ""  # external: where the value comes from
    prefix: str = ""  # token: a fixed start some software requires (some client keys: sk-)
    broad: bool = False  # acts as an administrator or on more than one service (ADR-0045)
    fresh: bool = False  # never a value that existed before this store
    max_age: timedelta | None = None  # None: not said
    local_only: bool = False  # never leaves its host, so a token or hex may live longer
    why: str = ""  # why it is local_only

    @property
    def takes_no_supplied_value(self) -> bool:
        return self.broad or self.fresh

    @property
    def age(self) -> timedelta:
        """How old a value may get: ``max_age``, else 90 days for a ``token`` or ``hex`` that
        may leave its host and 365 days for anything else (ADR-0045 decision 10)."""
        if self.max_age is not None:
            return self.max_age
        short = self.kind in ("token", "hex") and not self.local_only
        return SHORT_AGE if short else DEFAULT_AGE

    def generate(self) -> str:
        if self.kind == "password":
            return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(self.length))
        if self.kind == "token":
            raw = secrets.token_bytes(self.nbytes)
            return self.prefix + base64.urlsafe_b64encode(raw).decode().rstrip("=")
        if self.kind == "hex":
            return secrets.token_hex(self.nbytes)
        raise SeedError(f"{self.match}: an {self.kind} secret is never generated")


@dataclass(frozen=True)
class Probe:
    """Where a rotated value is tried for one ``verifier``: ``GET url`` with it as the bearer
    token."""

    match: str
    verifier: str
    url: str
    ca_file: str | None = None


@dataclass(frozen=True)
class Spec:
    default: Rule | None = None  # None: a name no rule matches is unclassified, never generated
    rules: tuple[Rule, ...] = ()
    also: tuple[str, ...] = ()  # names no scanned file holds (a workflow's variable, say)
    vaultwarden_folder: str = "homelab"
    vaultwarden_include: tuple[str, ...] = ("*",)
    vaultwarden_exclude: tuple[str, ...] = ()
    exceptions: tuple[StandingException, ...] = ()
    drill: tuple[str, ...] = ()
    drill_rows: tuple[str, ...] = ()  # registry rows that are a drill's own, by their say-so here
    probes: tuple[Probe, ...] = ()
    unverified: tuple[tuple[str, str], ...] = ()  # (match, why): no service checks callers on it
    mentioned: tuple[tuple[str, str], ...] = ()  # (match, why): written down, read by nothing

    def probes_for(self, name: str) -> list[Probe]:
        return [p for p in self.probes if fnmatch.fnmatchcase(name, p.match)]

    def declared_unverified(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, m) for m, _ in self.unverified)

    def mention(self, name: str) -> str | None:
        """Why ``name`` is said to be only mentioned (:mod:`.mentioned` says whether it may be)."""
        return next((w for m, w in self.mentioned if fnmatch.fnmatchcase(name, m)), None)

    def expired(self, today: date) -> list[StandingException]:
        return [e for e in self.exceptions if e.expires is not None and e.expires < today]

    def unexcepted_broad(self, today: date | None = None) -> list[Rule]:
        """The rules marked ``broad`` that no standing exception covers (ADR-0045 decision 11).
        With ``today``, an exception that has expired covers nothing."""
        gone = self.expired(today) if today else []
        live = [e.match for e in self.exceptions if e not in gone]
        return [
            r for r in self.rules if r.broad and not any(standing.covers(m, r.match) for m in live)
        ]

    def unrotated_permanent(self, names: Iterable[str]) -> list[str]:
        """Those of ``names`` a permanent exception matches whose deciding rule has no
        ``max_age`` of at most 90 days."""
        permanent = [e.match for e in self.exceptions if e.permanent]
        return [
            n
            for n in names
            if any(fnmatch.fnmatchcase(n, m) for m in permanent) and not _short_lived(self.rule(n))
        ]

    def rule(self, name: str) -> Rule:
        hit = next((r for r in self.rules if fnmatch.fnmatchcase(name, r.match)), self.default)
        return hit if hit is not None else Rule(name, UNCLASSIFIED)

    def shadowed_mark(self, name: str) -> tuple[Rule, Rule] | None:
        """``(first, later)`` when the rule that decides ``name`` is unmarked and a later one
        that also matches it is marked ``broad`` or ``fresh``, so the mark has no effect."""
        hits = [r for r in self.rules if fnmatch.fnmatchcase(name, r.match)]
        if not hits or hits[0].takes_no_supplied_value:
            return None
        return next(((hits[0], r) for r in hits[1:] if r.takes_no_supplied_value), None)

    def matched(self, name: str) -> bool:
        """True when a rule names it (not only the default)."""
        return any(fnmatch.fnmatchcase(name, r.match) for r in self.rules)

    def copied(self, name: str, *, own: bool = False) -> bool:
        """Whether the spec's globs ask for a copy of ``name`` for people; with ``own``, by a
        glob other than ``*``."""

        def hit(globs: Iterable[str]) -> bool:
            return any(fnmatch.fnmatchcase(name, g) for g in globs)

        globs = self.vaultwarden_include
        if own:
            globs = tuple(g for g in globs if g != "*")
        return hit(globs) and not hit(self.vaultwarden_exclude)


def _rule(where: str, raw: Any, *, default: bool = False) -> Rule:
    if not isinstance(raw, dict):
        raise SeedError(f"{where}: a mapping")
    allowed = {"kind", "length", "bytes", "how", "prefix", "max_age", "local_only", "why"}
    allowed |= set() if default else {"match", "broad", "fresh"}
    extra = set(raw) - allowed
    if extra:
        raise SeedError(f"{where}: unknown key(s) {sorted(map(str, extra))}")
    match = "*" if default else raw.get("match")
    if not isinstance(match, str) or not match:
        raise SeedError(f"{where}: match is a glob over secret names (without 'secret:')")
    kind = raw.get("kind", "password")
    if kind not in KINDS:
        raise SeedError(f"{where}: kind is one of {', '.join(KINDS)}")
    length, nbytes = raw.get("length", 32), raw.get("bytes", 32)
    if kind == "password" and not (isinstance(length, int) and 20 <= length <= 128):
        raise SeedError(f"{where}: a password's length is 20 to 128 characters")
    if kind in ("token", "hex") and not (isinstance(nbytes, int) and 16 <= nbytes <= 128):
        raise SeedError(f"{where}: a {kind}'s bytes is 16 to 128")
    how = raw.get("how", "")
    if kind == "external" and not (isinstance(how, str) and how.strip()):
        raise SeedError(f"{where}: an external secret says how to get it (how)")
    prefix = raw.get("prefix", "")
    if prefix and (kind != "token" or not re.fullmatch(r"[A-Za-z0-9_-]{1,16}", str(prefix))):
        raise SeedError(f"{where}: prefix is up to 16 of [A-Za-z0-9_-], on a token only")
    marks = {m: raw.get(m, False) for m in ("broad", "fresh")}
    for mark, val in marks.items():
        if not isinstance(val, bool):  # "false", 0 and null must not read as unmarked
            raise SeedError(f"{where}: {mark} is true or false")
    local_only, why = raw.get("local_only", False), raw.get("why", "")
    if not isinstance(local_only, bool):
        raise SeedError(f"{where}: local_only is true or false")
    if local_only and not (isinstance(why, str) and why.strip()):
        raise SeedError(f"{where}: a local_only rule says why")
    if "why" in raw and not local_only:
        raise SeedError(f"{where}: why goes with local_only: true")
    max_age = _max_age(where, raw["max_age"]) if "max_age" in raw else None
    if kind in ("token", "hex") and not local_only and max_age and max_age > SHORT_AGE:
        raise SeedError(
            f"{where}: a {kind}'s max_age is at most {SHORT_AGE.days}d unless the rule is "
            "local_only, with a why"
        )
    return Rule(
        match, kind, length, nbytes, how, prefix, **marks,
        max_age=max_age, local_only=local_only, why=why,
    )  # fmt: skip


def _max_age(where: str, value: Any) -> timedelta:
    try:
        age = parse_duration(value) if isinstance(value, str) else None
    except (ValueError, OverflowError):
        age = None
    if not age:
        raise SeedError(f"{where}: max_age is <n>d or <n>h, more than nothing")
    return age


def _short_lived(rule: Rule) -> bool:
    return rule.max_age is not None and rule.max_age <= SHORT_AGE


def _check_permanent(where: str, match: str, default: Rule | None, rules: tuple[Rule, ...]) -> None:
    """A permanent exception is kept in force by rotation, so every rule that may decide a name
    it matches has a ``max_age`` of at most 90 days."""
    deciding: list[Rule] = []
    for r in rules:
        if standing.overlaps(match, r.match):
            deciding.append(r)
            if standing.covers(r.match, match):
                break
    else:
        if default is not None:
            deciding.append(default)
    bad = sorted({r.match for r in deciding if not _short_lived(r)})
    if bad or not deciding:
        over = f"the rule(s) {', '.join(map(repr, bad))}" if bad else "no rule"
        raise SeedError(
            f"{where}: a permanent exception over {match!r} needs a max_age of at most "
            f"{SHORT_AGE.days}d on every rule it covers; it covers {over} without one"
        )


def _load(p: Path) -> Any:
    """The spec's YAML.  A parse error quotes the source line, which may hold a value someone
    pasted there: only the place is said, and the error is raised clear of the caught one."""
    failed, doc = "", None
    try:
        doc = yaml.load(p.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    except OSError as exc:
        failed = exc.strerror or exc.__class__.__name__
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        failed = "not valid YAML"
        if mark is not None:
            failed += f" at line {mark.line + 1}, column {mark.column + 1}"
    except (ValueError, TypeError, RecursionError):  # not text, a date no calendar has
        failed = "a value that is no date or number, or a key that cannot be read"
    if failed:
        raise SeedError(f"cannot read {p}: {failed}")
    return doc


def load_spec(path: str | Path) -> Spec:
    """Read ``secrets.yml``: ``{secrets_version: 1, default, rules: [...], vaultwarden}``."""
    p = Path(path)
    doc = _load(p)
    if not isinstance(doc, dict) or doc.get("secrets_version") != 1:
        raise SeedError(f"{p}: expected a mapping with secrets_version: 1")
    known = {
        "secrets_version",
        "default",
        "rules",
        "also",
        "vaultwarden",
        "exceptions",
        "drill",
        "drill_rows",
        "probes",
        "unverified",
        "mentioned",
    }
    extra = set(doc) - known
    if extra:
        raise SeedError(f"{p}: unknown key(s) {sorted(map(str, extra))}")
    default = None
    if "default" in doc:
        default = _rule(f"{p}: default", doc["default"], default=True)
        if default.kind == "external":
            raise SeedError(f"{p}: default: the default cannot be external")
    also = doc.get("also") or []
    if not isinstance(also, list) or not all(isinstance(n, str) and NAME.match(n) for n in also):
        raise SeedError(f"{p}: also is a list of secret names (without 'secret:')")
    rules = tuple(_rule(f"{p}: rules[{i}]", r) for i, r in enumerate(doc.get("rules") or []))
    vw = doc.get("vaultwarden") or {}
    if not isinstance(vw, dict) or set(vw) - {"folder", "include", "exclude"}:
        raise SeedError(f"{p}: vaultwarden takes folder, include and exclude")
    folder = vw.get("folder", "homelab")
    if not isinstance(folder, str) or not folder.strip():
        raise SeedError(f"{p}: vaultwarden.folder is a folder name")
    globs = {}
    for key, dflt in (("include", ["*"]), ("exclude", [])):
        val = vw.get(key, dflt)
        if not isinstance(val, list) or not all(isinstance(g, str) and g for g in val):
            raise SeedError(f"{p}: vaultwarden.{key} is a list of globs")
        globs[key] = tuple(val)
    spec = Spec(default, rules, tuple(also), folder, globs["include"], globs["exclude"])
    return replace(
        spec,
        exceptions=_exceptions(p, doc, spec),
        drill=_drill(p, doc, spec),
        drill_rows=_drill_rows(p, doc),
        probes=_probes(p, doc),
        unverified=_unverified(p, doc),
        mentioned=_mentioned(p, doc),
    )


def _probes(p: Path, doc: dict) -> tuple[Probe, ...]:
    raw = doc.get("probes", [])
    if not isinstance(raw, list):
        raise SeedError(f"{p}: probes is a list")
    out = []
    for i, entry in enumerate(raw):
        where = f"{p}: probes[{i}]"
        if not isinstance(entry, dict) or set(entry) - {"match", "verifier", "url", "ca_file"}:
            raise SeedError(f"{where}: a mapping of match, verifier, url and ca_file")
        match, url, ca_file = entry.get("match"), entry.get("url"), entry.get("ca_file")
        if not isinstance(match, str) or not match:
            raise SeedError(f"{where}: match is a glob over secret names (without 'secret:')")
        verifier = entry.get("verifier")
        if not isinstance(verifier, str) or not VERIFIER.fullmatch(verifier):
            raise SeedError(
                f"{where}: verifier says whose check the url is, such as service:gateway"
            )
        if not isinstance(url, str) or not _safe_url(url):
            raise SeedError(
                f"{where}: url is https:// (plain http only on loopback), with no user in it"
            )
        if ca_file is not None and not (isinstance(ca_file, str) and ca_file):
            raise SeedError(f"{where}: ca_file is a path")
        out.append(Probe(match, verifier, url, ca_file))
    return tuple(out)


def _unverified(p: Path, doc: dict) -> tuple[tuple[str, str], ...]:
    raw = doc.get("unverified", [])
    if not isinstance(raw, list):
        raise SeedError(f"{p}: unverified is a list")
    out = []
    for i, entry in enumerate(raw):
        where = f"{p}: unverified[{i}]"
        if not isinstance(entry, dict) or set(entry) != {"match", "why"}:
            raise SeedError(f"{where}: a mapping of match and why")
        match, why = entry["match"], entry["why"]
        if not isinstance(match, str) or not match:
            raise SeedError(f"{where}: match is a glob over secret names (without 'secret:')")
        if not isinstance(why, str) or not why.strip():
            raise SeedError(f"{where}: why says why no service checks callers on these names")
        out.append((match, why))
    return tuple(out)


def _mentioned(p: Path, doc: dict) -> tuple[tuple[str, str], ...]:
    raw = doc.get("mentioned", [])
    if not isinstance(raw, list):
        raise SeedError(f"{p}: mentioned is a list")
    out = []
    for i, entry in enumerate(raw):
        where = f"{p}: mentioned[{i}]"
        if not isinstance(entry, dict) or set(entry) != {"match", "why"}:
            raise SeedError(f"{where}: a mapping of match and why")
        match, why = entry["match"], entry["why"]
        if not isinstance(match, str) or not match.strip("*"):
            raise SeedError(f"{where}: match is a glob over secret names, never '*' alone")
        if not isinstance(why, str) or not why.strip():
            raise SeedError(f"{where}: why says why nothing reads these names")
        out.append((match, why))
    return tuple(out)


def _safe_url(url: str) -> bool:
    try:
        u = urllib.parse.urlsplit(url)
        host, _ = u.hostname, u.port
    except ValueError:
        return False
    if not host or "@" in u.netloc or any(c <= " " or c > "~" for c in url):
        return False
    return u.scheme == "https" or (u.scheme == "http" and is_loopback(host))


def _exceptions(p: Path, doc: dict, spec: Spec) -> tuple[StandingException, ...]:
    raw = doc.get("exceptions", [])
    if not isinstance(raw, list):
        raise SeedError(f"{p}: exceptions is a list")
    out = []
    for i, entry in enumerate(raw):
        where = f"{p}: exceptions[{i}]"
        try:
            found = standing.parse(where, entry)
        except standing.StandingError as exc:
            raise SeedError(str(exc)) from None
        if found.permanent:
            _check_permanent(where, found.match, spec.default, spec.rules)
        out.append(found)
    return tuple(out)


def _drill_rows(p: Path, doc: dict) -> tuple[str, ...]:
    raw = doc.get("drill_rows", [])
    if not isinstance(raw, list) or not all(isinstance(r, str) and NAME.match(r) for r in raw):
        raise SeedError(f"{p}: drill_rows is a list of registry row names")
    return tuple(raw)


#: a drill's own names: ``drill/...``, and the gateway key of a registry row ``drill`` or
#: ``drill-...`` (ADR-0045 decision 6 names a service's key for it)
_DRILL_NAME = re.compile(r"drill/.+|llm-gateway/key-svc-drill(-[a-z0-9-]+)?")


def is_drill_name(name: str) -> bool:
    return _DRILL_NAME.fullmatch(name) is not None


def _drill(p: Path, doc: dict, spec: Spec) -> tuple[str, ...]:
    raw = doc.get("drill", [])
    if not isinstance(raw, list) or not all(isinstance(n, str) and NAME.match(n) for n in raw):
        raise SeedError(f"{p}: drill is a list of secret names (without 'secret:')")
    if len(set(raw)) != len(raw):
        raise SeedError(f"{p}: drill names each secret once")
    for name in raw:
        rule = spec.rule(name)
        if rule.kind in ("external", UNCLASSIFIED) or rule.broad:
            raise SeedError(
                f"{p}: drill: secret:{name}: a drill rotates a generated name that is not broad"
            )
        if not is_drill_name(name):
            raise SeedError(
                f"{p}: drill: secret:{name}: a drill rotates a secret made for it, named drill/... "
                "or, for a gateway key of a drill's own registry row, llm-gateway/key-svc-drill..."
            )
    return tuple(raw)


# --------------------------------------------------------------------------------- OpenBao
class OpenBaoKV:
    """OpenBao's KV v2 by name, as the operator: ``BAO_ADDR`` (https, or http on loopback only),
    ``BAO_TOKEN``, ``BAO_CACERT``, ``BAO_KV_MOUNT`` (default ``secret``) and ``BAO_FIELD``
    (default ``value``, the field the ``hnx_secret`` lookup reads).  No redirect is followed and
    no proxy is used, so the token reaches the configured address only."""

    def __init__(
        self, addr: str, token: str, *, cacert: str | None = None, mount: str = "secret",
        field: str = "value", now: Callable[[], datetime] | None = None,
    ):  # fmt: skip
        u = urllib.parse.urlsplit(addr)
        loopback = is_loopback(u.hostname)
        if u.scheme != "https" and not (u.scheme == "http" and loopback):
            raise SeedConfigError("BAO_ADDR must be https:// (plain http only on loopback)")
        if not token:
            raise SeedConfigError(
                "BAO_TOKEN is not set: seed as an operator token with write access"
            )
        if not NAME.match(mount) or "/" in mount:
            raise SeedConfigError(f"BAO_KV_MOUNT {mount!r} is not a mount name")
        self.base = addr.rstrip("/")
        self.mount, self.field, self._token = mount, field, token
        # verified https, no proxy, no redirect followed: the token reaches this origin only
        self._open = credential_opener(cacert).open
        self._checked = False
        self._now = now or (lambda: datetime.now(UTC))

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> OpenBaoKV:
        e = os.environ if env is None else env
        if not e.get("BAO_ADDR"):
            raise SeedConfigError("BAO_ADDR is not set")
        return cls(
            e["BAO_ADDR"],
            e.get("BAO_TOKEN", ""),
            cacert=e.get("BAO_CACERT") or None,
            mount=e.get("BAO_KV_MOUNT", "secret"),
            field=e.get("BAO_FIELD", "value"),
        )

    def _url(self, kind: str, name: str) -> str:
        if not NAME.match(name):
            raise SeedError(f"secret:{name} is not a secret name")
        return self._at(kind, name)

    def _at(self, kind: str, name: str) -> str:
        """The URL of a name the store itself listed, which need not be one a file can name."""
        parts = name.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise SeedError(f"the store's name {name!r} cannot be asked for")
        path = "/".join(urllib.parse.quote(s, safe="") for s in parts)
        return f"{self.base}/v1/{self.mount}/{kind}/{path}"

    def _call(self, method: str, url: str, body: dict | None = None) -> tuple[int, dict]:
        """``(status, document)``.  A body and an answer may hold a value, so no exception
        leaves here with the one that was caught as its context: each is raised after its
        ``except`` block has ended."""
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("X-Vault-Token", self._token)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        status, raw, failed = 0, b"", ""
        try:
            with self._open(req, timeout=15) as resp:
                status, raw = resp.status, resp.read(1 << 20)
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, _error_body(exc)
        except (urllib.error.URLError, OSError) as exc:
            failed = f"OpenBao is unreachable: {getattr(exc, 'reason', exc)}"
        except (http.client.HTTPException, ValueError) as exc:
            failed = f"the store's answer could not be read: {exc.__class__.__name__}"
        if failed:
            raise SeedError(failed)
        doc = _json(raw) if raw else {}
        if doc is None and status < 300:
            raise SeedError(
                f"{self.base} answered {status} with something not JSON: "
                "is BAO_ADDR OpenBao itself, not a proxy or a login page?"
            )
        doc = doc if isinstance(doc, dict) else {}
        if not isinstance(doc.get("data"), (dict, type(None))):
            if status < 300:
                raise SeedError(f"{self.base} answered {status} with data that is no mapping")
            doc.pop("data")
        if not isinstance(doc.get("errors", []), list):
            doc.pop("errors")
        return status, doc

    def check_mount(self) -> None:
        """Refuse anything but a KV version 2 mount: version 1 ignores check-and-set, so a
        write would overwrite, and it keeps no metadata, so every name would look missing."""
        if self._checked:
            return
        status, doc = self._call("GET", f"{self.base}/v1/sys/internal/ui/mounts/{self.mount}")
        data = doc.get("data") or {}
        options = data.get("options")
        version = str(options.get("version", "")) if isinstance(options, dict) else ""
        if status != 200 or data.get("type") not in ("kv", "generic") or version != "2":
            raise SeedError(
                f"mount {self.mount!r} is not a KV version 2 mount (answered {status}, "
                f"type {data.get('type')!r}, version {version or 'none'!r}): seeding writes "
                "only where check-and-set protects an existing value"
            )
        self._checked = True

    def state(self, name: str) -> str:
        """``missing``, ``present`` or ``deleted`` (its current version deleted or destroyed: the
        deploy cannot read it, and seeding will not overwrite it either)."""
        self.check_mount()
        status, doc = self._call("GET", self._url("metadata", name))
        if status == 404:
            return "missing"
        if status != 200:
            raise SeedError(f"secret:{name}: OpenBao answered {status} reading its metadata")
        data = doc.get("data") or {}
        versions = data.get("versions")
        versions = versions if isinstance(versions, dict) else {}
        current = versions.get(str(data.get("current_version", "")))
        current = current if isinstance(current, dict) else {}
        if current.get("destroyed") or _deleted_by(current.get("deletion_time"), self._now()):
            return "deleted"
        return "present"

    def exists(self, name: str) -> bool:
        return self.state(name) != "missing"

    def create(self, name: str, value: str) -> bool:
        """Write ``value`` only if the name has no version yet (check-and-set 0): True when it was
        written, False when it already existed."""
        self.check_mount()
        body = {"options": {"cas": 0}, "data": {self.field: value}}
        status, doc = self._call("POST", self._url("data", name), body)
        if status == 200 and (doc.get("data") or {}).get("version"):
            return True
        if status == 400 and any("check-and-set" in str(e) for e in doc.get("errors", [])):
            return False
        raise SeedError(f"secret:{name}: OpenBao answered {status} writing it")

    def read(self, name: str, version: int | None = None) -> str:
        value = self.version_fields(name, version).get(self.field)
        if not isinstance(value, str) or not value:
            raise SeedError(f"secret:{name}: the version holds no {self.field!r}")
        return value

    def version_fields(self, name: str, version: int | None = None) -> dict:
        """Every field of one version (the current one without ``version``)."""
        query = "" if version is None else f"?version={int(version)}"
        status, doc = self._call("GET", self._url("data", name) + query)
        data = (doc.get("data") or {}).get("data")
        if status != 200 or not isinstance(data, dict):
            which = "" if version is None else f" version {version}"
            raise SeedError(f"secret:{name}: OpenBao answered {status} with no{which} value")
        return data

    def fields(self, name: str) -> dict:
        """Every field of the current version of a name the store listed."""
        self.check_mount()
        status, doc = self._call("GET", self._at("data", name))
        data = (doc.get("data") or {}).get("data")
        if status != 200 or not isinstance(data, dict):
            raise SeedError(f"{name!r}: the store answered {status} with no value")
        return data

    def metadata(self, name: str) -> dict | None:
        """The KV v2 metadata of a name (versions, their times, custom metadata), or None."""
        self.check_mount()
        status, doc = self._call("GET", self._at("metadata", name))
        if status == 404:
            return None
        data = doc.get("data")
        if status != 200 or not isinstance(data, dict):
            raise SeedError(f"{name!r}: the store answered {status} reading its metadata")
        versions, custom = data.get("versions"), data.get("custom_metadata")
        if not (
            isinstance(versions, (dict, type(None)))
            and all(isinstance(v, dict) for v in (versions or {}).values())
            and isinstance(custom, (dict, type(None)))
            and all(isinstance(v, str) for v in (custom or {}).values())
            and isinstance(data.get("max_versions", 0), int)
        ):
            raise SeedError(f"{name!r}: its metadata is not what the store writes")
        return data

    def mount_max_versions(self) -> int:
        """How many versions the mount keeps of a name that sets none of its own."""
        self.check_mount()
        status, doc = self._call("GET", f"{self.base}/v1/{self.mount}/config")
        data = doc.get("data")
        kept = data.get("max_versions") if status == 200 and isinstance(data, dict) else None
        if not isinstance(kept, int):
            raise SeedError(
                f"mount {self.mount!r}: the store answered {status} and does not say how many "
                "versions it keeps"
            )
        return kept or _STORE_DEFAULT_VERSIONS

    def names(self) -> list[str]:
        """Every name in the mount (``list`` on its metadata; no value is read)."""
        self.check_mount()
        out: list[str] = []
        folders = [""]
        while folders:
            folder = folders.pop()
            url = f"{self.base}/v1/{self.mount}/metadata/"
            if folder:
                url = self._at("metadata", folder.rstrip("/")) + "/"
            status, doc = self._call("GET", url + "?list=true")
            if status == 404 and not folder:
                return []
            keys = (doc.get("data") or {}).get("keys")
            if status != 200 or not isinstance(keys, list):
                raise SeedError(f"the store answered {status} listing {self.mount}/{folder}")
            for key in map(str, keys):
                if key.endswith("/"):
                    if key == "/" or (folder + key).count("/") > _MAX_DEPTH:
                        raise SeedError(f"{self.mount}/{folder}: too deep to list")
                    folders.append(folder + key)
                else:
                    out.append(folder + key)
        return sorted(out)

    def write(self, name: str, value: str, cas: int) -> int | None:
        """Write version ``cas`` again with ``value`` in place of its value, every other field
        kept, only if it is still the current one: the new number, or None when another write
        came first.  A version whose fields cannot be read is not written over."""
        return self.write_fields(name, {**self.version_fields(name, cas), self.field: value}, cas)

    def write_fields(self, name: str, fields: Mapping[str, Any], cas: int) -> int | None:
        """A new version of exactly ``fields``, under check-and-set on ``cas``."""
        self.check_mount()
        body = {"options": {"cas": cas}, "data": dict(fields)}
        status, doc = self._call("POST", self._url("data", name), body)
        version = (doc.get("data") or {}).get("version")
        if status == 200 and isinstance(version, int):
            return version
        if status == 400 and any("check-and-set" in str(e) for e in doc.get("errors", [])):
            return None
        raise SeedError(f"secret:{name}: the store answered {status} writing it")

    def destroy(self, name: str, version: int) -> None:
        self.check_mount()
        status, _ = self._call("POST", self._url("destroy", name), {"versions": [version]})
        if status not in (200, 204):
            raise SeedError(f"secret:{name}: the store answered {status} destroying {version}")

    def annotate(self, name: str, custom: Mapping[str, str]) -> None:
        """Replace the name's custom metadata (never a value)."""
        self.check_mount()
        body = {"custom_metadata": dict(custom)}
        status, _ = self._call("POST", self._url("metadata", name), body)
        if status not in (200, 204):
            raise SeedError(f"secret:{name}: the store answered {status} writing its metadata")

    def token_name(self) -> str:
        """The display name of the token in use, ``unknown`` when the store does not say."""
        status, doc = self._call("GET", f"{self.base}/v1/auth/token/lookup-self")
        name = (doc.get("data") or {}).get("display_name")
        return name if status == 200 and isinstance(name, str) and name else "unknown"


def _error_body(exc: urllib.error.HTTPError) -> bytes:
    try:
        return exc.read(1 << 16)
    except (OSError, ValueError, http.client.HTTPException):
        return b""


def _json(raw: bytes | str) -> Any:
    """``raw`` parsed, or None.  A parse error holds the whole text, so it is dropped here."""
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _when(value: object) -> datetime | None:
    """A time as the store writes it (RFC 3339, nanoseconds), or None."""
    m = re.fullmatch(
        r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)", str(value).strip()
    )
    if not m:
        return None
    frac = (m[2] or "")[:7]  # the store writes nanoseconds; datetime holds microseconds
    tz = "+00:00" if m[3] == "Z" else m[3]
    try:
        return datetime.fromisoformat(m[1] + frac + tz)
    except ValueError:
        return None


def _deleted_by(deletion_time: object, now: datetime) -> bool:
    """A KV v2 version is deleted once its ``deletion_time`` has passed.  With the mount's
    ``delete_version_after`` set, every version carries a FUTURE deletion time from the moment
    it is written; that secret is live until then.  Empty means never; a value that does not
    parse is read as deleted (the safe side: seeding then reports it, it never overwrites)."""
    if not deletion_time:
        return False
    when = _when(deletion_time)
    if when is None:
        return True
    return when <= now


# ------------------------------------------------------------------------------ Vaultwarden
#: the slot: the store that holds a secret's value
ValueStore = OpenBaoKV


def value_store_from_env() -> ValueStore:
    """The secret store as the environment names it, for a caller that only needs the slot
    (``create``, ``read``, ``state``)."""
    return ValueStore.from_env()


class Vaultwarden:
    """A Vaultwarden (or Bitwarden) vault through the official ``bw`` CLI, already pointed at the
    server (``bw config server``), logged in and unlocked: ``BW_SESSION`` holds the session.
    An item is a login named ``secret:<name>`` whose password is the value, in one folder; the
    value reaches ``bw`` on standard input only."""

    #: what ``bw`` gets of the environment: never BAO_TOKEN or anything else it has no use for
    ENV_KEEP = (
        "PATH", "HOME", "BW_SESSION", "BITWARDENCLI_APPDATA_DIR", "NODE_EXTRA_CA_CERTS",
        "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
        "LANG", "TMPDIR",
    )  # fmt: skip

    def __init__(
        self, folder: str, *, bw: str = "bw", env: Mapping[str, str] | None = None,
        dry_run: bool = False,
    ):  # fmt: skip
        src = os.environ if env is None else env
        self.env = {k: src[k] for k in self.ENV_KEEP if k in src}
        if not self.env.get("BW_SESSION"):
            raise SeedConfigError(
                "BW_SESSION is not set: run `bw config server <url>`, `bw login`, then "
                "`export BW_SESSION=$(bw unlock --raw)`"
            )
        self.bw, self.folder_name, self.dry_run = bw, folder, dry_run
        self._run("sync")
        self.folder_id = self._folder()
        self._items: dict[str, list[str]] = {}  # name -> item ids (never their passwords)
        if self.folder_id is not None:
            for item in self._list("list", "items", "--folderid", self.folder_id):
                self._items.setdefault(item.get("name"), []).append(item.get("id"))

    def _list(self, *args: str) -> list[dict]:
        found = _json(self._run(*args) or "[]")
        if not isinstance(found, list) or not all(isinstance(i, dict) for i in found):
            raise SeedError(f"bw {args[0]} {args[1]}: not the answer expected")
        return found

    def _run(self, *args: str, stdin: str | None = None) -> str:
        failed = ""
        try:
            r = subprocess.run(
                [self.bw, *args, "--nointeraction"],
                input=stdin, capture_output=True, text=True, env=self.env, timeout=120,
            )  # fmt: skip
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            failed = f"bw {args[0]}: {exc.__class__.__name__}"  # its text may hold output
        if failed:
            raise SeedError(failed)
        if r.returncode != 0:
            # never bw's own output: a value it was given on stdin could be echoed in it
            raise SeedError(f"bw {' '.join(args[:2])} failed (exit {r.returncode})")
        return r.stdout

    def _encoded(self, doc: dict) -> str:
        return self._run("encode", stdin=json.dumps(doc)).strip()

    def _folder(self) -> str | None:
        found = self._list("list", "folders", "--search", self.folder_name)
        for f in found:
            if f.get("name") == self.folder_name:
                return f["id"]
        if self.dry_run:
            return None  # a dry run creates nothing, not even the folder
        made = _json(self._run("create", "folder", stdin=self._encoded({"name": self.folder_name})))
        if not isinstance(made, dict) or "id" not in made:
            raise SeedError("bw create folder: not the answer expected")
        return made["id"]

    @classmethod
    def of(cls, spec: Spec) -> Copies:
        """The folder ``spec`` names."""
        return cls(spec.vaultwarden_folder)

    def has(self, name: str) -> bool:
        return f"secret:{name}" in self._items

    def create(self, name: str, value: str, note: str) -> None:
        item = {
            "type": 1,
            "name": f"secret:{name}",
            "folderId": self.folder_id,
            "notes": note,
            "login": {"username": None, "password": value, "uris": []},
        }
        made = _json(self._run("create", "item", stdin=self._encoded(item)))
        ids = self._items.setdefault(f"secret:{name}", [])
        if isinstance(made, dict) and made.get("id"):
            ids.append(made["id"])

    def update(self, name: str, value: str, note: str) -> None:
        """Set the password of every item of this name; create one when there is none."""
        ids = self._items.get(f"secret:{name}")
        if not ids:
            return self.create(name, value, note)
        for item_id in ids:
            item = _json(self._run("get", "item", item_id))
            if not isinstance(item, dict) or not isinstance(item.get("login"), dict):
                raise SeedError(f"bw get item: secret:{name} is not a login item")
            item["login"]["password"], item["notes"] = value, note
            self._run("edit", "item", item_id, stdin=self._encoded(item))


#: the slot: where copies for people are kept
Copies = Vaultwarden


# ------------------------------------------------------------------------------------ seed
@dataclass
class Outcome:
    name: str
    kind: str
    openbao: str  # created | exists | would-create | needs-value | error
    vaultwarden: str = "-"  # created | exists | would-create | skipped | error | -
    detail: str = ""


def _refuse_shadowed_marks(names: Iterable[str], spec: Spec) -> None:
    problems = [
        f"secret:{n}: the rule {hit[0].match!r} comes before the rule {hit[1].match!r}, which "
        "is marked broad or fresh, and the first match wins: move the marked rule up"
        for n in sorted(set(names))
        if (hit := spec.shadowed_mark(n))
    ]
    if problems:
        raise SeedConfigError("; ".join(problems))


def _refuse_supplied(
    names: list[str],
    spec: Spec,
    state: Callable[[str], str] | None,  # the store's; None when nothing is read
    ask: object,
    given: Mapping[str, str],
) -> None:
    """Every name ``--from-file`` gives (present in the store or not), and every missing one
    ``--ask`` would prompt for, whose rule is marked ``broad`` or ``fresh``."""
    refused = {n for n in given if spec.rule(n).takes_no_supplied_value}
    for name in names if ask is not None else ():
        rule = spec.rule(name)
        would_ask = rule.kind == "external" and rule.takes_no_supplied_value
        if would_ask and (state is None or state(name) == "missing"):
            refused.add(name)
    if refused:
        raise SeedConfigError(
            ", ".join(f"secret:{n}" for n in sorted(refused))
            + ": its rule is marked broad or fresh, so seed takes no supplied value "
            "(--from-file, --ask) for it: a generated rule draws the value here; an external "
            "one is written to the secret store by hand"
        )


def seed(
    names: Iterable[str],
    spec: Spec,
    bao: ValueStore | None,
    vault: Vaultwarden | None = None,
    *,
    dry_run: bool = False,
    ask: Callable[[str, Rule], str] | None = None,
    given: Mapping[str, str] | None = None,
) -> list[Outcome]:
    """Create each missing secret in OpenBao, and copy it into Vaultwarden when ``vault`` is given
    and the spec includes it.  ``bao`` may be None only for a dry run (nothing is read).  An
    external secret is taken from ``given`` (``--from-file``), else asked for through ``ask`` (an
    empty answer leaves it), else reported; an unclassified one is reported and never written.
    A rule marked ``broad`` or ``fresh`` takes no supplied value: ``SeedConfigError`` before
    anything is written (ADR-0045 decision 5); the same when a marked rule is hidden behind an
    unmarked one for a requested name."""
    names = list(names)
    _refuse_shadowed_marks([*names, *(given or {})], spec)
    _refuse_supplied(names, spec, None if bao is None else bao.state, ask, given or {})
    out = []
    for name in names:
        rule = spec.rule(name)
        o = Outcome(name, rule.kind, "would-create" if dry_run else "")
        value: str | None = None
        try:
            state = bao.state(name) if bao is not None else "missing"
            supplied = (given or {}).get(name, "")
            if state == "present":
                o.openbao = "exists"
            elif state == "deleted":
                o.openbao = "error"
                o.detail = "its current version is deleted: undelete it, or destroy its metadata"
            elif supplied:
                o.openbao = "would-create" if dry_run else ""
                value = None if dry_run else supplied
            elif rule.kind == UNCLASSIFIED:
                o.openbao, o.detail = UNCLASSIFIED, "no rule in the spec matches it"
            elif rule.kind == "external":
                value = "" if dry_run or ask is None else ask(name, rule)
                if not value:
                    o.openbao, o.detail = "needs-value", rule.how
            elif dry_run:
                o.openbao = "would-create"
            else:
                value = rule.generate()
            if value:
                assert bao is not None
                o.openbao = "created" if bao.create(name, value) else "exists"
                if o.openbao == "exists":
                    value = None  # another run won the race: its value is the one
        except SeedError as exc:
            o.openbao, o.detail = "error", str(exc)
        if vault is not None and o.openbao not in ("error", UNCLASSIFIED):
            o.vaultwarden = _to_vault(name, spec, bao, vault, value, o, dry_run)
        out.append(o)
    return out


def _to_vault(
    name: str, spec: Spec, bao: ValueStore | None, vault: Vaultwarden, value: str | None,
    o: Outcome, dry_run: bool,
) -> str:  # fmt: skip
    if not spec.copied(name):
        return "skipped"
    if vault.has(name):
        return "exists"
    if o.openbao in ("needs-value", UNCLASSIFIED):
        return "-"
    if dry_run:
        return "would-create"
    try:
        if value is None:
            assert bao is not None
            value = bao.read(name)
        where = f"{bao.mount}/{name}" if bao is not None else name
        vault.create(
            name, value, f"Copy of OpenBao {where} (the source of truth); hnx secrets seed."
        )
        return "created"
    except SeedError as exc:
        o.detail = (o.detail + "; " if o.detail else "") + str(exc)
        return "error"
