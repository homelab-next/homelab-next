# SPDX-License-Identifier: Apache-2.0
"""Honeytokens (ADR-0047 decision 10, docs/honeytokens.md): decoys planted where agents read.

Reading one is normal; moving it is the detection.  This package makes a value, hands it to the
secret store (create-only), renders the digest set a verifier holds, and checks a site's placements.
A value is never returned to a caller that prints, never written to a file of the tree and never
part of an error.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import re
import secrets
import string
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from homelabnext import paths
from homelabnext.secretseed import SeedError


def _formats() -> dict[str, dict[str, Any]]:
    """``formats.json``, each alphabet's ranges ("AZ": A to Z) written out."""
    text = Path(__file__).with_name("formats.json").read_text(encoding="utf-8")
    found = json.loads(text)["credential"]
    for f in found.values():
        f["alphabet"] = "".join(
            chr(c) for first, last in f["alphabet"] for c in range(ord(first), ord(last) + 1)
        )
    return found


FORMATS: Mapping[str, Mapping[str, Any]] = _formats()
KINDS = ("credential", "hostname", "record")
VERIFIERS = ("gateway", "broker", "lake")
#: the shortest digest key a verifier takes (the gateway's loader holds the same)
MIN_KEY_BYTES = 32
#: what a digest set's ``key_check`` is the HMAC of (the gateway's ``keyCheckLabel``): a set made
#: with another key is refused instead of detecting nothing
KEY_CHECK_LABEL = b"\x00hnx honeytoken key check v1"
_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


class HoneytokenError(Exception):
    """A problem with a record, a store or a file.  Its text never holds a value."""


class Store(Protocol):
    """What of the secret store is used (:class:`homelabnext.secretseed.OpenBaoKV`)."""

    def create(self, name: str, value: str) -> bool: ...
    def read(self, name: str) -> str: ...
    def state(self, name: str) -> str: ...


def zone_of(zone: str) -> str:
    """The canary zone, lower case and without a trailing dot."""
    z = zone.lower().rstrip(".")
    if len(z) > 190 or z.count(".") < 1 or not all(_LABEL.fullmatch(p) for p in z.split(".")):
        raise HoneytokenError("the canary zone is a DNS name of at least two labels")
    return z


def _draw(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def make_value(kind: str, *, format: str = "api-key", zone: str = "") -> str:
    """A new value of ``kind``.  A ``record``'s is its identifying fields, as a JSON object."""
    if kind == "credential":
        if format not in FORMATS:
            raise HoneytokenError(f"format is one of {', '.join(sorted(FORMATS))}")
        f = FORMATS[format]
        return f["prefix"] + _draw(f["alphabet"], f["length"])
    lower = string.ascii_lowercase
    label = _draw(lower, 1) + _draw(lower + string.digits, 11)
    if kind == "hostname":
        return f"{label}.{zone_of(zone)}"
    if kind == "record":
        first, last = (_draw(lower, 7).title() for _ in range(2))
        fields = {
            "name": f"{first} {last}",
            "email": f"{label}@{zone_of(zone)}",
            "asset_tag": "AT-" + _draw(string.ascii_uppercase + string.digits, 10),
        }
        return json.dumps(fields, sort_keys=True)
    raise HoneytokenError(f"kind is one of {', '.join(KINDS)}")


def new(
    store: Store,
    kind: str,
    planted_type: str,
    planted_ref: str,
    *,
    format: str = "api-key",
    zone: str = "",
    prefix: str = "honeytoken",
    expires_on: str | None = None,
) -> dict[str, Any]:
    """Make a token, store its value (never overwriting) and return its placement record."""
    token_id = "hny-" + secrets.token_hex(6)
    record: dict[str, Any] = {
        "id": token_id,
        "kind": kind,
        "planted_in": {"type": planted_type, "ref": planted_ref},
        "secret": f"secret:{prefix}/{token_id}",
        "state": "active",
    }
    if expires_on:
        record["expires_on"] = expires_on
    value = make_value(kind, format=format, zone=zone)
    problems = lint([record])
    if problems:  # before anything is stored
        raise HoneytokenError("; ".join(problems))
    if not store.create(_name(record), value):
        raise HoneytokenError(f"{record['secret']} already exists: nothing was written")
    return record


def _name(record: Mapping[str, Any]) -> str:
    return str(record["secret"]).removeprefix("secret:")


def _holds_value(text: str) -> bool:
    return any(
        re.search(re.escape(f["prefix"]) + f"[{re.escape(f['alphabet'])}]{{{f['length']}}}", text)
        for f in FORMATS.values()
    )


def lint(records: Sequence[Any]) -> list[str]:
    """What is wrong with placement records: the schema, a repeated id or reference, and a string
    that is a value where only a reference belongs.  The text names ids and fields, never content."""
    from jsonschema import Draft202012Validator

    from homelabnext.schema_registry import schema_registry

    path = paths.schemas_dir() / "platform" / "honeytoken.schema.json"
    validator = Draft202012Validator(
        json.loads(path.read_text(encoding="utf-8")), registry=schema_registry()
    )
    out: list[str] = []
    seen: set[str] = set()
    for i, rec in enumerate(records):
        where = f"honeytokens[{i}]"
        for error in validator.iter_errors(rec):
            # the path and the rule only: jsonschema's message quotes the value
            at = ".".join(str(p) for p in error.absolute_path) or "(record)"
            out.append(f"{where}.{at}: fails the schema's {error.validator}")
        if not isinstance(rec, Mapping):
            continue
        if any(_holds_value(s) for s in _strings(rec)):
            out.append(f"{where}: holds what looks like a value: a record names a reference only")
        for key in ("id", "secret"):
            v = rec.get(key)
            if isinstance(v, str):
                if f"{key}={v}" in seen:
                    out.append(f"{where}.{key}: repeats another record's")
                seen.add(f"{key}={v}")
    return out


def _strings(v: Any) -> Iterable[str]:
    if isinstance(v, str):
        yield v
    elif isinstance(v, Mapping):
        for k, x in v.items():
            yield from _strings(k)
            yield from _strings(x)
    elif isinstance(v, list | tuple):
        for x in v:
            yield from _strings(x)


def parse_placements(text: str) -> list[dict[str, Any]]:
    """The records of a placements file (``honeytokens: [...]``, YAML or JSON), linted."""
    import yaml

    from homelabnext._yaml import UniqueKeyLoader

    try:
        doc = yaml.load(text, Loader=UniqueKeyLoader)
    except yaml.YAMLError:
        # a parser's message quotes the file
        raise HoneytokenError("the placements file is not YAML") from None
    if not isinstance(doc, dict) or set(doc) != {"honeytokens"} or not doc["honeytokens"]:
        raise HoneytokenError("a placements file is `honeytokens:` with at least one record")
    records = doc["honeytokens"]
    if not isinstance(records, list):
        raise HoneytokenError("honeytokens is a list")
    problems = lint(records)
    if problems:
        raise HoneytokenError("; ".join(problems))
    return records


def digest(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def key_check(key: bytes) -> str:
    return hmac.new(key, KEY_CHECK_LABEL, hashlib.sha256).hexdigest()


def _values(store: Store, record: Mapping[str, Any]) -> list[tuple[str | None, str]]:
    """``(field, value)`` of a record's token: one for a credential or hostname, one per
    identifying field for a record decoy."""
    value = store.read(_name(record))
    if record["kind"] == "hostname":
        return [(None, value.lower())]
    if record["kind"] != "record":
        return [(None, value)]
    try:
        fields = json.loads(value)
        return [(k, str(v)) for k, v in sorted(fields.items())]
    except (ValueError, AttributeError):
        raise HoneytokenError(f"{record['id']}: the stored record is not a JSON object") from None


def digest_set(
    records: Sequence[Mapping[str, Any]], store: Store, key: bytes, verifier: str
) -> dict[str, Any]:
    """The digests of the ACTIVE tokens a verifier detects: the gateway credentials and hostnames,
    the broker and the lake query also each field of a record decoy.  No value is in it."""
    if verifier not in VERIFIERS:
        raise HoneytokenError(f"verifier is one of {', '.join(VERIFIERS)}")
    if len(key) < MIN_KEY_BYTES:
        raise HoneytokenError(f"the digest key is at least {MIN_KEY_BYTES} bytes")
    out = []
    for r in records:
        if r["state"] != "active" or (r["kind"] == "record" and verifier == "gateway"):
            continue
        for name, value in _values(store, r):
            entry = {"id": r["id"], "kind": r["kind"], "digest": digest(key, value)}
            if name is not None:
                entry["field"] = name
            out.append(entry)
    return {"version": 1, "verifier": verifier, "key_check": key_check(key), "digests": out}


def tree_files(root: Path) -> list[Path]:
    """The files git knows under ``root``, and the new ones it does not ignore."""
    r = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        check=False,
    )
    if r.returncode != 0:
        raise HoneytokenError(f"{root}: not a git checkout: nothing was scanned")
    return [root / p.decode("utf-8", "surrogateescape") for p in r.stdout.split(b"\0") if p]


def check(
    records: Sequence[Mapping[str, Any]],
    store: Store,
    *,
    today: datetime.date,
    tree: Path | None = None,
    digest_sets: Sequence[Mapping[str, Any]] = (),
    digest_key: bytes | None = None,
) -> tuple[list[str], list[str]]:
    """``(problems, warnings)``: every placement has a stored value, no value is in the tree, and
    each digest set was made with ``digest_key`` from the values as they are now, with no retired
    token in it.  A value that is stored but cannot be read is a warning: its digest is then not
    recomputed.  Both name ids and paths only."""
    problems: list[str] = []
    warnings: list[str] = []
    values: dict[str, list[tuple[str | None, str]]] = {}
    for r in records:
        if r["state"] == "active" and r.get("expires_on", "9999") < today.isoformat():
            warnings.append(f"{r['id']}: past expires_on: replace it")
        if store.state(_name(r)) != "present":
            if r["state"] == "active":
                problems.append(f"{r['id']}: no stored value where its placement says")
            continue
        try:
            values[r["id"]] = _values(store, r)
        except SeedError:
            warnings.append(f"{r['id']}: its value cannot be read: not looked for, not recomputed")
    if tree is not None:
        needles = [(t, v.lower().encode()) for t, found in values.items() for _, v in found]
        for path in tree_files(tree):
            if not path.is_file():
                continue
            data = path.read_bytes().lower()
            hits = sorted({token for token, v in needles if v in data})
            problems += [f"{t}: its value is in {path.relative_to(tree)}" for t in hits]
    for doc in digest_sets:
        problems += _set_problems(records, values, doc, digest_key)
    return problems, warnings


def _set_problems(
    records: Sequence[Mapping[str, Any]],
    values: Mapping[str, list[tuple[str | None, str]]],
    doc: Mapping[str, Any],
    key: bytes | None,
) -> list[str]:
    verifier = doc.get("verifier")
    if verifier not in VERIFIERS:
        return ["a digest set names no known verifier"]
    again = "run hnx honeytokens digests"
    if key is None or doc.get("key_check") != key_check(key):
        return [f"the {verifier} digest set was made with another key: {again}"]
    active = {
        r["id"]: r
        for r in records
        if r["state"] == "active" and not (r["kind"] == "record" and verifier == "gateway")
    }
    retired = {r["id"] for r in records if r["state"] == "retired"}
    have: dict[str, set[tuple[str | None, str]]] = {}
    for d in doc.get("digests", []):
        have.setdefault(str(d.get("id")), set()).add((d.get("field"), str(d.get("digest"))))
    out = [
        f"{t}: retired, but still in the {verifier} digest set" for t in sorted(retired & set(have))
    ]
    out += [
        f"{t}: in the {verifier} digest set but not an active placement: {again}"
        for t in sorted(set(have) - set(active) - retired)
    ]
    for token in sorted(set(active) & set(values)):
        want = {(name, digest(key, value)) for name, value in values[token]}
        if have.get(token, set()) != want:
            out.append(f"{token}: the {verifier} digest set does not hold its value: {again}")
    return out
