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

Values exist only in memory, in the HTTPS request body and on the ``bw`` processes' standard
input: never in a file, a command line, an argument list or the output, which names secrets only.
"""

from __future__ import annotations

import base64
import fnmatch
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
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext._http import credential_opener, is_loopback

#: a reference as the roles' validators accept it (``secret:<seg>[/<seg>...]``)
#: a reference as the roles' validators accept it, not inside a longer word (``x-secret:``) and
#: never ending in punctuation (a reference to a/b that ends a sentence is still a/b)
_SEG = r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?"
REF = re.compile(rf"(?<![\w.-])secret:({_SEG}(?:/{_SEG})*)")
NAME = re.compile(rf"{_SEG}(?:/{_SEG})*\Z")
SCANNED = {".yml", ".yaml", ".json", ".hujson", ".j2", ".toml", ".cfg", ".ini"}
SKIPPED_DIRS = {".git", "__pycache__", "node_modules", ".terraform", ".venv"}
KINDS = ("password", "token", "hex", "external")
UNCLASSIFIED = "unclassified"
PASSWORD_ALPHABET = string.ascii_letters + string.digits + "-_"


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
            for m in REF.finditer(line):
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

    @property
    def takes_no_supplied_value(self) -> bool:
        return self.broad or self.fresh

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
class Spec:
    default: Rule | None = None  # None: a name no rule matches is unclassified, never generated
    rules: tuple[Rule, ...] = ()
    also: tuple[str, ...] = ()  # names no scanned file holds (a workflow's variable, say)
    vaultwarden_folder: str = "homelab"
    vaultwarden_include: tuple[str, ...] = ("*",)
    vaultwarden_exclude: tuple[str, ...] = ()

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

    def to_vaultwarden(self, name: str) -> bool:
        def hit(globs: Iterable[str]) -> bool:
            return any(fnmatch.fnmatchcase(name, g) for g in globs)

        return hit(self.vaultwarden_include) and not hit(self.vaultwarden_exclude)


def _rule(where: str, raw: Any, *, default: bool = False) -> Rule:
    if not isinstance(raw, dict):
        raise SeedError(f"{where}: a mapping")
    allowed = {"kind", "length", "bytes", "how", "prefix"}
    allowed |= set() if default else {"match", "broad", "fresh"}
    extra = set(raw) - allowed
    if extra:
        raise SeedError(f"{where}: unknown key(s) {sorted(extra)}")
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
    return Rule(match, kind, length, nbytes, how, prefix, **marks)


def load_spec(path: str | Path) -> Spec:
    """Read ``secrets.yml``: ``{secrets_version: 1, default, rules: [...], vaultwarden}``."""
    from homelabnext._yaml import load_unique

    p = Path(path)
    doc = load_unique(p, SeedError)
    if not isinstance(doc, dict) or doc.get("secrets_version") != 1:
        raise SeedError(f"{p}: expected a mapping with secrets_version: 1")
    extra = set(doc) - {"secrets_version", "default", "rules", "also", "vaultwarden"}
    if extra:
        raise SeedError(f"{p}: unknown key(s) {sorted(extra)}")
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
    return Spec(default, rules, tuple(also), folder, globs["include"], globs["exclude"])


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
        path = "/".join(urllib.parse.quote(s, safe="") for s in name.split("/"))
        return f"{self.base}/v1/{self.mount}/{kind}/{path}"

    def _call(self, method: str, url: str, body: dict | None = None) -> tuple[int, dict]:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("X-Vault-Token", self._token)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self._open(req, timeout=15) as resp:
                raw = resp.read(1 << 20)
                try:
                    doc = json.loads(raw) if raw else {}
                except ValueError:
                    raise SeedError(
                        f"{self.base} answered {resp.status} with something not JSON: "
                        "is BAO_ADDR OpenBao itself, not a proxy or a login page?"
                    ) from None
                return resp.status, doc if isinstance(doc, dict) else {}
        except urllib.error.HTTPError as exc:
            try:
                doc = json.loads(exc.read(1 << 16) or b"{}")
            except ValueError:
                doc = {}
            return exc.code, doc if isinstance(doc, dict) else {}
        except (urllib.error.URLError, OSError) as exc:
            raise SeedError(f"OpenBao is unreachable: {getattr(exc, 'reason', exc)}") from None

    def check_mount(self) -> None:
        """Refuse anything but a KV version 2 mount: version 1 ignores check-and-set, so a
        write would overwrite, and it keeps no metadata, so every name would look missing."""
        if self._checked:
            return
        status, doc = self._call("GET", f"{self.base}/v1/sys/internal/ui/mounts/{self.mount}")
        data = doc.get("data") or {}
        version = str((data.get("options") or {}).get("version", ""))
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
        current = (data.get("versions") or {}).get(str(data.get("current_version", ""))) or {}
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

    def read(self, name: str) -> str:
        status, doc = self._call("GET", self._url("data", name))
        value = ((doc.get("data") or {}).get("data") or {}).get(self.field)
        if status != 200 or not isinstance(value, str) or not value:
            raise SeedError(f"secret:{name}: OpenBao answered {status} with no {self.field!r}")
        return value


def _deleted_by(deletion_time: object, now: datetime) -> bool:
    """A KV v2 version is deleted once its ``deletion_time`` has passed.  With the mount's
    ``delete_version_after`` set, every version carries a FUTURE deletion time from the moment
    it is written; that secret is live until then.  Empty means never; a value that does not
    parse is read as deleted (the safe side: seeding then reports it, it never overwrites)."""
    if not deletion_time:
        return False
    text = str(deletion_time).strip()
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)", text)
    if not m:
        return True
    frac = (m[2] or "")[:7]  # the store writes nanoseconds; datetime holds microseconds
    tz = "+00:00" if m[3] == "Z" else m[3]
    try:
        when = datetime.fromisoformat(m[1] + frac + tz)
    except ValueError:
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
        self._names: set[str] = set()
        if self.folder_id is not None:
            listed = json.loads(self._run("list", "items", "--folderid", self.folder_id) or "[]")
            self._names = {i.get("name") for i in listed}

    def _run(self, *args: str, stdin: str | None = None) -> str:
        try:
            r = subprocess.run(
                [self.bw, *args, "--nointeraction"],
                input=stdin, capture_output=True, text=True, env=self.env, timeout=120,
            )  # fmt: skip
        except (OSError, subprocess.SubprocessError) as exc:
            raise SeedError(f"bw {args[0]}: {exc}") from None
        if r.returncode != 0:
            # never bw's own output: a value it was given on stdin could be echoed in it
            raise SeedError(f"bw {' '.join(args[:2])} failed (exit {r.returncode})")
        return r.stdout

    def _encoded(self, doc: dict) -> str:
        return self._run("encode", stdin=json.dumps(doc)).strip()

    def _folder(self) -> str | None:
        found = json.loads(self._run("list", "folders", "--search", self.folder_name) or "[]")
        for f in found:
            if f.get("name") == self.folder_name:
                return f["id"]
        if self.dry_run:
            return None  # a dry run creates nothing, not even the folder
        made = json.loads(
            self._run("create", "folder", stdin=self._encoded({"name": self.folder_name}))
        )
        return made["id"]

    def has(self, name: str) -> bool:
        return f"secret:{name}" in self._names

    def create(self, name: str, value: str, note: str) -> None:
        item = {
            "type": 1,
            "name": f"secret:{name}",
            "folderId": self.folder_id,
            "notes": note,
            "login": {"username": None, "password": value, "uris": []},
        }
        self._run("create", "item", stdin=self._encoded(item))
        self._names.add(f"secret:{name}")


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
    if not spec.to_vaultwarden(name):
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
