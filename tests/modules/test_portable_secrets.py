# SPDX-License-Identifier: Apache-2.0
"""A secret value never stands in clear outside the store while it is exported and imported
(ADR-0040 decision 6): every byte written, every log line and every error is searched.  No
assertion here shows a value or the bytes it searched."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from conformance.fakes.secret_store import PortableSecretStore
from conformance.suites._util import exc_text
from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import load_module
from homelabnext.modules.importcheck import ImportRefused, build_manifest
from homelabnext.modules.sealed import AgeSealer, SealError, recipient_problem
from tests.suite_policy import require_tool

# age's file layout with toy cryptography: the sealed export job's own stand-in
_JOB = Path(__file__).resolve().parents[1] / "roles" / "test_compose_app_export_sealed.py"
_RUNNER = Path(__file__).resolve().parents[2] / "ansible/roles/compose_app/files/hnx-export-run.py"
_ALPHABET = "".join(
    re.findall(
        r'"(\w+)"',
        re.search(r"^BECH32 = (.+)$", _RUNNER.read_text(encoding="utf-8"), re.M).group(1),
    )
)


def _stand_in() -> str:
    text = _JOB.read_text(encoding="utf-8")
    start = text.index('STAND_IN = r"""') + len('STAND_IN = r"""')
    body = text[start : text.index('"""', start)].replace("ALPHABET", repr(_ALPHABET))
    # the job decrypts a file; like age, the stand-in must also read its standard input
    named = 'data = open(args[3], "rb").read()'
    assert named in body
    return body.replace(
        named, 'data = open(args[3], "rb").read() if len(args) > 3 else sys.stdin.buffer.read()'
    )


@pytest.fixture(params=["stand-in", "real"])
def age(request, tmp_path_factory, monkeypatch):
    """Makes an AgeSealer with a key of its own, over age or the stand-in."""
    if request.param == "real":
        for name in ("age", "age-keygen"):
            require_tool(name)
    else:
        bin_dir = tmp_path_factory.mktemp("bin")
        for name in ("age", "age-keygen"):
            (bin_dir / name).write_text(f"#!{sys.executable}\n{_stand_in()}", encoding="utf-8")
            (bin_dir / name).chmod(0o755)
        monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    def make() -> AgeSealer:
        key = tmp_path_factory.mktemp("key") / "key.txt"
        subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
        return AgeSealer(key)

    return make


def _value(n: int = 0) -> str:
    """A value no other text holds by chance."""
    return "v-" + hashlib.sha256(f"fixture {n}".encode()).hexdigest()


def _shows(value: str, blobs) -> bool:
    raw = value.encode()
    forms = (raw, base64.b64encode(raw).rstrip(b"="), raw.hex().encode())
    return any(form in blob for form in forms for blob in blobs)


def _files(root: Path) -> list[bytes]:
    return [p.read_bytes() for p in root.rglob("*") if p.is_file()]


def test_no_value_is_written_logged_printed_or_raised(age, tmp_path, monkeypatch, caplog, capfd):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))  # whatever a temp file holds is read
    caplog.set_level(logging.DEBUG)
    values = [_value(1), _value(2)]
    source = PortableSecretStore(sealer=age())
    target = PortableSecretStore(sealer=age())
    for value in values:
        source.put("app/db", {"password": value})
    out = tmp_path / "export"
    out.mkdir()
    manifest = source.export(out, "json", recipient=target.export_recipient())
    assert target.import_(out, manifest) == 1
    same = [target.get("app/db", v).data["password"] for v in (1, 2)] == values
    assert same, "the values did not arrive"

    errors = []
    refusals = (
        lambda: source.import_(out, manifest),  # sealed for the target only
        lambda: source.export(tmp_path / "none", "json", recipient=target.export_recipient()),
    )
    for refused in refusals:
        with pytest.raises((ImportRefused, ValueError)) as caught:
            refused()
        errors.append(exc_text(caught.value).encode())

    written = [*_files(tmp_path), json.dumps(manifest).encode(), caplog.text.encode()]
    written += [*errors, *(s.encode() for s in capfd.readouterr())]
    for value in values:
        assert not _shows(value, written), "a value stands in clear"


def test_an_export_that_opens_but_is_not_secrets_is_refused_without_quoting_it(tmp_path):
    store = PortableSecretStore()
    store.put("keep/me", {"k": "one"})
    value = _value()
    sealer = store._sealer
    (tmp_path / "secrets.sealed").write_bytes(
        sealer.seal(f'{{"broken": "{value}"'.encode(), sealer.recipient())
    )
    manifest = build_manifest(tmp_path, "secrets", "json")
    with pytest.raises(ImportRefused) as caught:
        store.import_(tmp_path, manifest)
    assert not _shows(value, [exc_text(caught.value).encode()]), "the refusal quotes the export"
    assert store.list() == ["keep/me"]


def test_the_secrets_suite_passes_over_age(age):
    suite = load_module("secrets").SUITE
    results = run_checks(
        suite, lambda: PortableSecretStore(sealer=age()), features=PortableSecretStore.features
    )
    failed = [(r.check, r.evidence) for r in results if r.status != "pass"]
    assert failed == []


def test_age_refuses_every_damaged_file(tmp_path):
    """The real program only (the stand-in's toy cryptography says nothing about it)."""
    for name in ("age", "age-keygen"):
        require_tool(name)
    key = tmp_path / "key.txt"
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    sealer = AgeSealer(key)
    data = b"x" * 200_000  # several chunks of age's 64 KiB
    sealed = sealer.seal(data, sealer.recipient())
    assert sealer.open(sealed) == data
    last = 200_000 % 65_536 + 16  # the last chunk and its tag
    damaged = {
        "one byte short": sealed[:-1],
        "without its last chunk": sealed[:-last],
        "twice": sealed + sealed,
        "one byte added": sealed + b"x",
        "one byte changed": sealed[:-100] + bytes([sealed[-100] ^ 1]) + sealed[-99:],
    }
    opened = []
    for what, given in damaged.items():
        try:
            sealer.open(given)
        except SealError:
            continue
        opened.append(what)
    assert opened == []


def test_a_private_or_odd_recipient_is_refused_without_quoting_it():
    private = "AGE-SECRET-KEY-1" + "Q" * 58
    for given in ("", private, "age1short", None):
        problem = recipient_problem(given)
        assert problem and private not in problem
    with pytest.raises(ValueError, match="PRIVATE"):
        AgeSealer().seal(b"x", private)
    with pytest.raises(SealError, match="no key of its own"):
        AgeSealer().open(b"x")


def test_without_age_nothing_is_sealed(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(SealError, match="not installed"):
        AgeSealer().seal(b"x", "age1" + "q" * 58)
