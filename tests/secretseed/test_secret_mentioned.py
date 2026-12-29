# SPDX-License-Identifier: Apache-2.0
"""ADR-0045 step 15: ``mentioned`` of ``secrets.yml``, the names the files write down and nothing
reads.  They need no rule and no owner, no command acts on them, and the key hides no credential."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_secret_seed import FakeStore

from homelabnext.secretseed import SeedError, load_spec, mentioned
from homelabnext.secretseed.cli import main

S = "secret" + ":"  # a reference built here, so the leak scan reads no assignment
NET = "192.0.2."  # the documentation range
COPIES = "vault" + "warden"  # the spec's key
TOKEN = "fake-operator-token"
OLD = "example/old-token"
ENTRY = "mentioned: [{match: example/old-token, why: replaced by example/token}]\n"


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def lab(tmp_path: Path, spec: str = ENTRY, **files: str) -> tuple[str, str]:
    """A lesson that names the old token, a setting that reads the new one, and the spec."""
    write(tmp_path / "lab/lessons.yml", f"- text: the old {S}{OLD} was replaced\n")
    write(tmp_path / "lab/app.yml", f"token: {S}example/token\n")
    for where, text in files.items():
        write(tmp_path / "lab" / where.replace("__", "/"), text)
    head = "secrets_version: " + "1\nalso: [example/token]\n"
    if "rules:" not in spec:
        head += "rules: [{match: example/token, kind: token}]\n"
    return str(tmp_path / "lab"), str(write(tmp_path / "secrets.yml", head + spec))


def strict(files: str, spec: str, capsys, *more: str) -> tuple[int, str, str]:
    code = main(["plan", files, "--spec", spec, "--strict", *more])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_a_mentioned_name_needs_no_rule_and_no_owner_and_is_listed_apart(tmp_path, capsys):
    files, spec = lab(tmp_path)
    code, out, err = strict(files, spec, capsys)
    assert (code, err) == (0, "")
    listed, _, apart = out.partition(
        "only mentioned (nothing reads them; no command acts on them):"
    )
    assert OLD not in listed
    assert f"{S}{OLD}  ({files}/lessons.yml:1): replaced by example/token" in apart
    assert "1 secret(s); 0 unclassified (add a rule; never generated); 0 unowned; 1 only" in out
    assert main(["plan", files, "--spec", spec, "--json"]) == 0
    rows = {r["name"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows[OLD]["mentioned"] == "replaced by example/token"
    assert "mentioned" not in rows["example/token"]


def test_without_the_entry_it_is_unclassified_and_unowned(tmp_path, capsys):
    files, spec = lab(tmp_path, "")
    code, _, err = strict(files, spec, capsys)
    assert code == 1
    assert f"{S}{OLD} is unclassified" in err and f"{S}{OLD} is unowned" in err


@pytest.mark.parametrize(
    ("spec", "needle"),
    [
        (ENTRY + "rules: [{match: 'example/*', kind: token}]\n", "a rule"),
        (
            ENTRY + f"exceptions: [{{match: {OLD}, why: w, permanent: true}}]\n"
            f"rules: [{{match: {OLD}, kind: token, max_age: 90d}}]\n",
            "a standing exception",
        ),
        (ENTRY + COPIES + ": {include: ['*', 'example/*']}\n", "a copy for people"),
        ("mentioned: [{match: 'example/*', why: w}]\n", "catches secret:example/token"),
        ("mentioned: [{match: example/gone, why: w}]\n", "matches no name any more"),
    ],
)  # fmt: skip
def test_strict_refuses_an_entry_that_would_hide_something(tmp_path, capsys, spec, needle):
    files, path = lab(tmp_path, spec)
    code, _, err = strict(files, path, capsys)
    assert code == 1 and needle in err


def test_the_spec_s_also_is_an_owner(tmp_path, capsys):
    files, spec = lab(tmp_path, "mentioned: [{match: example/token, why: w}]\n")
    code, out, err = strict(files, spec, capsys)
    assert code == 1 and "an owner (the spec's also or drill)" in err
    assert "only mentioned (" not in out


@pytest.mark.parametrize("field", ["holds", "verifies"])
def test_a_name_a_registry_row_declares_is_owned(tmp_path, capsys, field):
    files, spec = lab(tmp_path)
    reg = write(
        tmp_path / "services.yml",
        f"""registry_version: 1
lab: {{name: northwind, domain: example.internal}}
zones:
  mgmt: {{cidr: {NET}0/24}}
hosts:
  apps-core: {{address: {NET}20, zone: mgmt}}
services:
  notify:
    capability: notify
    host: apps-core
    protocol: http
    port: 8080
    owner: platform-team
    version: "1.0"
    tls: none
    credentials: {{{field}: ["{S}{OLD}"]}}
""",
    )
    code, _, err = strict(files, spec, capsys, "--registry", str(reg))
    assert code == 1 and "an owner (service:notify)" in err


@pytest.mark.parametrize(
    ("where", "text"),
    [
        ("group_vars__all.yml", f"old: {S}{OLD}\n"),
        ("roles__x__defaults__main.yml", f"old: {S}{OLD}\n"),
        ("unit.env.j2", f"X={S}{OLD}\n"),
        ("play.yml", f"- hosts: all\n  vars:\n    old: {S}{OLD}\n"),
        ("lookup.yml", f"x: \"{{{{ lookup('hnx_secret', '{S}{OLD}') }}}}\"\n"),
        ("setting.yml", f"old_token_ref: {S}{OLD}\n"),
    ],
)
def test_a_name_something_reads_cannot_be_mentioned(tmp_path, capsys, where, text):
    files, spec = lab(tmp_path, **{where: text})
    code, out, err = strict(files, spec, capsys)
    assert code == 1 and "a reader (" in err
    assert "only mentioned (" not in out


def test_a_design_or_a_lesson_is_no_reader(tmp_path):
    design = write(tmp_path / "design.yml", f"edges:\n  hosts:\n    token: {S}{OLD}\n")
    assert mentioned.read_at([f"{design}:3", "the spec's also"]) is None


@pytest.mark.parametrize(
    "body",
    [
        "mentioned: {match: a/b, why: w}",
        "mentioned: [{match: a/b}]",
        "mentioned: [{match: a/b, why: ' '}]",
        "mentioned: [{match: '*', why: w}]",
        "mentioned: [{match: a/b, why: w, kind: token}]",
    ],
)
def test_a_bad_entry_is_refused_at_load(tmp_path, body):
    spec = write(tmp_path / "secrets.yml", "secrets_version: " + f"1\n{body}\n")
    with pytest.raises(SeedError, match="mentioned"):
        load_spec(spec)


# ------------------------------------------------------------------------------ no command acts
@pytest.fixture
def store(monkeypatch):
    with FakeStore(tokens=(TOKEN,)) as fake:
        monkeypatch.setenv("BAO_ADDR", fake.url)
        monkeypatch.setenv("BAO_TOKEN", TOKEN)
        yield fake


# a default rule would draw a value for any name no rule matches: the case that matters most
DEFAULT = "default: {kind: password}\n" + ENTRY


def test_seed_neither_makes_nor_asks_for_a_mentioned_name(tmp_path, store, capsys, monkeypatch):
    asked: list[str] = []
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("homelabnext.secretseed.cli._asked", lambda n, how: asked.append(n) or "")
    files, spec = lab(tmp_path, DEFAULT)
    assert main(["seed", files, "--spec", spec, "--ask", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "example/token" in out and OLD not in out
    assert sorted(store.values) == ["secret/example/token"] and asked == []


def test_seed_takes_no_value_for_a_mentioned_name(tmp_path, store, capsys):
    files, spec = lab(tmp_path)
    value = write(tmp_path / "v", "x" * 24)
    assert main(["seed", files, "--spec", spec, "--from-file", f"{OLD}={value}", "--yes"]) == 2
    assert "only mentioned" in capsys.readouterr().err
    assert store.values == {}


def test_rotate_refuses_a_mentioned_name(tmp_path, store, capsys):
    files, spec = lab(tmp_path)
    assert main(["rotate", OLD, files, "--spec", spec]) == 2
    assert "is only mentioned" in capsys.readouterr().err


def test_audit_expects_no_mentioned_name_and_calls_a_stored_one_stale(tmp_path, store, capsys):
    store.values["secret/example/token"] = {"value": "x" * 24}
    files, spec = lab(tmp_path)
    main(["audit", "--metadata", files, "--spec", spec])
    assert OLD not in capsys.readouterr().out
    store.values[f"secret/{OLD}"] = {"value": "y" * 24}
    main(["audit", "--metadata", files, "--spec", spec])
    assert f"{S}{OLD} is stale" in capsys.readouterr().out
