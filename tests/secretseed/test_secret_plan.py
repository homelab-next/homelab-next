# SPDX-License-Identifier: Apache-2.0
"""ADR-0045 steps 4 and 5: ``hnx secrets plan`` sees generated names and owners, and ``secrets.yml``
says how old a value may get and which broad credentials are excepted.  Names, owners and dates
only: a marked value planted around every new path never comes out."""

from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext.generators.builtin import idp_realm
from homelabnext.generators.llm_gateway import load_spec as load_gateway
from homelabnext.generators.llm_gateway import render
from homelabnext.registry.model import load as load_registry
from homelabnext.registry.model import secret_env_name
from homelabnext.secretseed import SeedError, load_spec, standing
from homelabnext.secretseed.cli import main

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "examples/private-overlay/lab/secrets.yml"
MARK = "Zz9-MARKED-VALUE-7q"
S = "secret" + ":"  # a reference built here, so the leak scan reads no assignment
VERSION = "secrets_version: " + "1\n"
NET = "192.0.2."  # the documentation range
TODAY = datetime.date(2026, 6, 1)
ENV = re.compile(r"HNX_SECRET_[A-Z0-9_]+")


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def profile(path: Path, slug: str, **extra) -> Path:
    doc = {"id": f"profile:{slug}", "model_role": "mdl:main-reasoner-a", "data_tier": "local-only"}
    return write(path, json.dumps({**doc, **extra}))


def registry(path: Path, extra: str = "") -> Path:
    return write(
        path,
        """registry_version: 1
lab: {name: northwind, domain: example.internal}
zones:
  mgmt: {cidr: NET0/24}
hosts:
  apps-core: {address: NET20, zone: mgmt}
services:
  notify:
    capability: notify
    host: apps-core
    protocol: http
    port: 8080
    owner: platform-team
    version: "1.0"
    tls: none
""".replace("NET", NET)
        + extra,
    )


def rows(capsys) -> dict[str, dict]:
    return {r["name"]: r for r in json.loads(capsys.readouterr().out)}


# ------------------------------------------------------------------------- without the switches
def test_without_the_new_switches_the_output_is_as_before(tmp_path, capsys):
    write(tmp_path / "lab/a.yml", f"one: {S}app/token\ntwo: {S}app/other\n")
    spec = write(
        tmp_path / "secrets.yml",
        VERSION + "also: [ansible/vault-password]\nrules: [{match: 'app/token', kind: token}]\n",
    )
    assert main(["plan", str(tmp_path / "lab"), "--spec", str(spec)]) == 0
    a = tmp_path / "lab/a.yml"
    assert capsys.readouterr().out == (
        "unclassified secret:ansible/vault-password  (the spec's also)\n"
        f"unclassified secret:app/other  ({a}:2)\n"
        f"token        secret:app/token  ({a}:1)\n"
        "3 secret(s); 2 unclassified (add a rule; never generated)\n"
    )
    assert main(["plan", str(tmp_path / "lab"), "--json"]) == 0
    assert all("owner" not in r for r in rows(capsys).values())


# ----------------------------------------------------------------------------- generated names
def test_every_reference_of_the_rendered_realm_and_gateway_is_in_the_plan(tmp_path, capsys):
    shutil.copytree(ROOT / "examples/llm-orchestrator-gateway", tmp_path / "gw")
    for slug in ("watcher", "fixer"):
        profile(tmp_path / f"profiles/{slug}.json", slug)
    doc = yaml.safe_load((tmp_path / "gw/gateway.yml").read_text())
    for key in ("keys", "controller", "telemetry_reader"):
        del doc[key]
    doc["profiles"] = ["../profiles/*.json"]
    gateway = write(tmp_path / "gw/plan.yml", yaml.safe_dump(doc))
    reg = ROOT / "examples/services.yml"
    rendered = [*idp_realm(load_registry(reg)).values(), *render(load_gateway(gateway)).values()]
    wanted = {m for text in rendered for m in ENV.findall(text)}
    assert secret_env_name("secret:llm-gateway/key-watcher") in wanted
    assert secret_env_name("secret:idp/clients/auth-proxy") in wanted
    argv = ["plan", str(gateway), "--json", "--registry", str(reg)]
    assert main([*argv, "--profiles", str(tmp_path / "profiles/*.json")]) == 0
    found = rows(capsys)
    assert wanted - {secret_env_name(f"secret:{n}") for n in found} == set()
    refs = {m for text in rendered for m in re.findall(r"secret:([a-z0-9/_.-]+)", text)}
    assert refs - set(found) == set()
    assert found["llm-gateway/key-watcher"]["owner"] == "profile:watcher"
    assert "the gateway renderer" in found["llm-gateway/key-fixer"]["named_in"][0]
    assert found["idp/clients/dashboards"]["owner"] == "service:dashboards"
    assert found["idp/clients/auth-proxy"]["owner"] == "service:auth-proxy"
    # without the switches neither is written anywhere, so neither is planned
    assert main(["plan", str(gateway), "--json"]) == 0
    assert not {"llm-gateway/key-watcher", "idp/clients/dashboards"} & set(rows(capsys))


def test_a_registry_outside_the_paths_still_gives_its_names_and_owners(tmp_path, capsys):
    reg = registry(
        tmp_path / "services.yml",
        "    credentials: {holds: ['secret:app/held'], verifies: ['secret:app/checked']}\n",
    )
    write(tmp_path / "lab/a.yml", "x: 1\n")
    assert main(["plan", str(tmp_path / "lab"), "--registry", str(reg), "--json"]) == 0
    found = rows(capsys)
    assert found["app/held"]["owner"] == "service:notify"
    assert found["app/checked"]["owner"] == "unowned"  # checking is not holding


# ------------------------------------------------------------------------------ owners, strict
def clean(tmp_path: Path) -> list[str]:
    """A lab where every name has one owner and a rule: site, deploy, module, service."""
    lab = tmp_path / "lab"
    write(lab / "site.yml", "site_version: 1\nrouter: {reads: 'secret:network/router/api-key'}\n")
    write(lab / "modules/shim/module.yml", "manifest_version: '1.0'\nid: shim\n")
    write(lab / "roles.yml", f"a: {S}shim/token\nb: {S}llm-gateway/admin-key\n")
    reg = registry(tmp_path / "services.yml", "    credentials: {holds: ['secret:app/held']}\n")
    write(
        tmp_path / "secrets.yml",
        VERSION + "also: [ansible/vault-password]\ndefault: {kind: token}\n"
        "rules:\n  - {match: llm-gateway/admin-key, kind: token, broad: true, max_age: 90d}\n"
        "exceptions:\n  - {match: llm-gateway/admin-key, why: read at start, permanent: true}\n",
    )
    return ["plan", str(lab), "--spec", str(tmp_path / "secrets.yml"), "--registry", str(reg)]


def test_a_clean_lab_passes_strict(tmp_path, capsys):
    assert main([*clean(tmp_path), "--strict", "--json"]) == 0
    owners = {n: r["owner"] for n, r in rows(capsys).items()}
    assert owners == {
        "ansible/vault-password": "deploy",
        "app/held": "service:notify",
        "llm-gateway/admin-key": "deploy",
        "network/router/api-key": "site",
        "shim/token": "module:shim",
    }


def test_the_owner_column(tmp_path, capsys):
    assert main(clean(tmp_path)) == 0
    out = capsys.readouterr().out
    assert re.search(r"^token +service:notify +secret:app/held \(default\)  \(", out, re.M)
    assert out.endswith("; 0 unowned\n")


@pytest.mark.parametrize(
    ("add", "said"),
    [
        ({"lab/x.yml": "a: secret:nobody/token\n"}, "secret:nobody/token is unowned"),
        # a module's namespace is its id, not a name that merely starts alike
        ({"lab/x.yml": "a: secret:shimmer/token\n"}, "secret:shimmer/token is unowned"),
        (
            {"lab/x.yml": f"site_version: 1\na: {S}app/held\n"},
            "secret:app/held has more than one owner: service:notify, site",
        ),
        (
            {"lab/gw.yml": f"roles: r.json\nadmin_key: {S}app/held\n"},
            "secret:app/held is a gateway's admin key, held by service:notify",
        ),
    ],
)
def test_strict_finds(tmp_path, capsys, add, said):
    argv = clean(tmp_path)
    for rel, text in add.items():
        write(tmp_path / rel, text)
    assert main(argv) == 0  # not a failure without --strict
    capsys.readouterr()
    assert main([*argv, "--strict"]) == 1
    assert said in capsys.readouterr().err


@pytest.mark.parametrize(
    ("old", "new", "said"),
    [
        ("default: {kind: token}\n", "", "is unclassified"),
        ("exceptions:\n  - {match: llm-gateway/admin-key, why: read at start, permanent: true}\n",
         "", "is broad and no standing exception covers it"),
        ("match: llm-gateway/admin-key, why", "match: llm-gateway/other, why",
         "is broad and no standing exception covers it"),
        ("rules:\n", "rules:\n  - {match: 'llm-gateway/*', kind: token, max_age: 30d}\n",
         "hides the marked rule"),
    ],
)  # fmt: skip
def test_strict_judges_the_spec(tmp_path, capsys, old, new, said):
    argv = clean(tmp_path)
    spec = tmp_path / "secrets.yml"
    text = spec.read_text()
    assert old in text
    spec.write_text(text.replace(old, new))
    if "other" in new:  # a permanent exception needs a rule with a max_age
        spec.write_text(
            spec.read_text().replace("rules:\n", "rules:\n  - {match: llm-gateway/other, "
                                     "max_age: 1d}\n")
        )  # fmt: skip
    assert main([*argv, "--strict"]) == 1
    assert said in capsys.readouterr().err


def test_a_service_holding_the_admin_key_behind_its_front_door_is_found_by_strict(tmp_path, capsys):
    argv = clean(tmp_path)
    registry(
        tmp_path / "services.yml",
        "    auth: idp\n    status_sources:\n      - {id: s, kind: poll-http-json, interval_s: 60, "
        "timeout_s: 5, target: {path: /x}, mapping: {state: a}, what: the reading, "
        "auth: {secret: 'secret:llm-gateway/admin-key'}}\n"
        "  idp:\n    {capability: idp, host: apps-core, protocol: https, port: 8443, "
        "owner: platform-team, version: '1.0', tls: internal}\n",
    )
    assert main([*argv, "--strict"]) == 1
    assert "is a gateway's admin key, held by service:notify" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("args", "said"),
    [
        (["--profiles", "{tmp}/none/*.json"], "matches no file"),
        (["--profiles", "{tmp}/bad/*.json"], "not a compiled agent profile"),
        (["--profiles", "{tmp}/broken/*.json"], "cannot be read as JSON"),
        (["--registry", "{tmp}/bad.yml"], "not a valid registry"),
        (["--registry", "{tmp}/absent.yml"], "cannot be read"),
    ],
)
def test_a_bad_input_is_a_usage_error_that_quotes_nothing(tmp_path, capsys, args, said):
    write(tmp_path / "bad/p.json", json.dumps({"id": f"profile:{MARK} x"}))
    write(tmp_path / "broken/p.json", f'{{"id": "{MARK}" ')
    registry(tmp_path / "bad.yml", f"    credentials: {{holds: ['{MARK}']}}\n")
    write(tmp_path / "lab/a.yml", "x: 1\n")
    assert main(["plan", str(tmp_path / "lab"), *(a.format(tmp=tmp_path) for a in args)]) == 2
    out = capsys.readouterr()
    assert said in out.err and MARK not in out.out + out.err


# --------------------------------------------------------------------------------- the spec keys
def spec_of(tmp_path: Path, body: str) -> Path:
    return write(tmp_path / "secrets.yml", VERSION + body)


def permanent(match: str) -> str:
    return f"exceptions: [{{match: '{match}', why: w, permanent: true}}]\n"


@pytest.mark.parametrize(
    ("body", "needle"),
    [
        ("rules: [{match: a, kind: token, max_age: 91d}]\n", "at most 90d unless"),
        ("rules: [{match: a, kind: hex, max_age: 2161h}]\n", "at most 90d unless"),
        ("default: {kind: token, max_age: 365d}\n", "at most 90d unless"),
        ("rules: [{match: a, kind: token, max_age: 91d, local_only: true}]\n", "says why"),
        ("rules: [{match: a, local_only: 'yes', why: w}]\n", "true or false"),
        ("rules: [{match: a, why: w}]\n", "goes with local_only"),
        ("rules: [{match: a, max_age: 0d}]\n", "more than nothing"),
        ("rules: [{match: a, max_age: 90}]\n", "max_age is <n>d"),
        ("rules: [{match: a, max_age: 999999999999d}]\n", "max_age is <n>d"),
        ("rules: [{match: a, max_age: 3w}]\n", "max_age is <n>d"),
        ("rules: [{match: a}]\n" + permanent("a"), "needs a max_age of at most 90d"),
        ("rules: [{match: a, max_age: 91d}]\n" + permanent("a"), "needs a max_age"),
        ("rules: [{match: 'a/*'}]\n" + permanent("a/b"), "needs a max_age"),
        ("rules: [{match: a/b}]\n" + permanent("a/*"), "needs a max_age"),
        (
            "rules: [{match: 'a/b', max_age: 1d}, {match: '*/c'}]\n" + permanent("a/*"),
            "needs a max_age",
        ),
        ("default: {}\nrules: [{match: a/b, max_age: 1d}]\n" + permanent("a/*"), "needs a max_age"),
        (permanent("nothing/*"), "covers no rule"),
        ("exceptions: {match: a}\n", "exceptions is a list"),
        ("exceptions: [{match: a, why: w}]\n", "an exception has match"),
        ("exceptions: [{match: a, why: w, permanent: false}]\n", "permanent is true"),
        ("exceptions: [{match: a, why: w, expires: 2026-01-01}]\n", "an exception has match"),
        (
            "exceptions: [{match: a, why: w, expires: soon, replaced_by: x}]\n",
            "expires is a date",
        ),
        (
            "exceptions: [{match: a, why: w, expires: 2026-01-01 10:00:00, replaced_by: x}]\n",
            "expires is a date",
        ),
        (
            "exceptions: [{match: a, why: w, expires: 2026-13-01, replaced_by: x}]\n",
            "no date or number",
        ),
        ("exceptions: [{match: a, why: ' ', expires: 2026-01-01, replaced_by: x}]\n", "why is"),
        ("drill: a/b\n", "drill is a list"),
        ("drill: [drill/b]\n", "a drill rotates"),
        ("rules: [{match: drill/b, kind: external, how: h}]\ndrill: [drill/b]\n", "a drill rotates"),
        ("rules: [{match: drill/b, kind: token, broad: true}]\ndrill: [drill/b]\n", "a drill rotates"),
        ("default: {}\ndrill: [a/b, a/b]\n", "once"),
        ("rules: [{match: a/b, kind: token}]\ndrill: [a/b]\n", "named drill/"),
    ],
)  # fmt: skip
def test_a_spec_that_breaks_a_rule_is_refused(tmp_path, body, needle):
    with pytest.raises(SeedError, match=re.escape(needle)):
        load_spec(spec_of(tmp_path, body))


@pytest.mark.parametrize(
    "body",
    [
        "rules: [{match: a, kind: token, max_age: 90d}]\n",
        "rules: [{match: a, kind: hex, max_age: 2160h}]\n",
        "rules: [{match: a, kind: token, max_age: 400d, local_only: true, why: one host}]\n",
        "rules: [{match: a, max_age: 365d}]\n",  # a password has no cap
        "rules: [{match: a, max_age: 90d}]\n" + permanent("a"),
        # the first rule that covers the exception decides; a later wider one never applies to it
        "rules: [{match: 'a/*', max_age: 9d}, {match: '*'}]\n" + permanent("a/b"),
        "default: {max_age: 9d}\nrules: [{match: b/c}]\n" + permanent("a/*"),
        "rules: [{match: drill/b, kind: token}]\ndrill: [drill/b]\n",
        "rules: [{match: a, broad: true}]\n",  # refused by plan --strict, not by the loader
    ],
)
def test_a_spec_within_the_rules_loads(tmp_path, body):
    load_spec(spec_of(tmp_path, body))


def test_a_name_under_a_permanent_exception_without_a_max_age_stops_plan(tmp_path, capsys):
    """The rules pass (``x/a`` has its age); the name ``x/b`` has no rule at all."""
    spec = spec_of(tmp_path, "rules: [{match: x/a, max_age: 9d}]\n" + permanent("x/*"))
    write(tmp_path / "lab/a.yml", "a: secret:x/b\n")
    assert main(["plan", str(tmp_path / "lab"), "--spec", str(spec)]) == 2
    assert "secret:x/b: under a permanent exception" in capsys.readouterr().err


def test_the_template_s_broad_rules_have_exceptions():
    spec = load_spec(TEMPLATE)
    assert spec.unexcepted_broad() == []
    assert datetime.timedelta(days=21) in {r.max_age for r in spec.rules}  # the 30-day secret_id


@pytest.mark.parametrize(
    ("outer", "inner", "covered", "shared"),
    [
        ("a/b", "a/b", True, True),
        ("*", "a/*", True, True),
        ("a/*", "a/b", True, True),
        ("a/*", "a/b*", True, True),
        ("a/?", "a/*", False, True),  # `?` matches the character `*`, not what `a/*` matches
        ("a/b", "a/*", False, True),
        ("*/key", "a/*", False, True),
        ("a/[bc]", "a/d*", False, True),  # a set is read as any character
        ("a/?", "a/bc", False, False),
        ("a/*", "b/*", False, False),
        ("a*b", "a*c", False, False),
    ],
)
def test_globs(outer, inner, covered, shared):
    assert standing.covers(outer, inner) is covered
    assert standing.overlaps(outer, inner) is shared
    assert standing.overlaps(inner, outer) is shared


# ------------------------------------------------------------------------- dated commits
def git(repo: Path, *args: str, day: datetime.date | None = None) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    if day:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = f"{day}T12:00:00+00:00"
    base = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    base += ["-c", "maintenance.auto=false"]  # its lock file would come and go in the tests
    subprocess.run([*base, *args], check=True, capture_output=True, env=env)


def day(n: int) -> datetime.date:
    return TODAY + datetime.timedelta(days=n)


def transitional(expires: datetime.date, why: str = "w", match: str = "a") -> str:
    return (
        VERSION + "exceptions:\n"
        f"  - {{match: {match}, why: {why}, expires: {expires}, replaced_by: certificates}}\n"
    )


def commit(repo: Path, text: str, on: datetime.date, name: str = "secrets.yml") -> Path:
    if not (repo / ".git").is_dir():
        repo.mkdir(parents=True, exist_ok=True)
        git(repo, "init", "-q", "-b", "main")
    path = write(repo / name, text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "c", day=on)
    return path


def late(path: Path, today: datetime.date = TODAY) -> list[str]:
    return standing.date_problems(path, load_spec(path).exceptions, today)


@pytest.mark.parametrize(("after", "refused"), [(180, False), (181, True)])
def test_180_days_from_the_commit_that_set_it(tmp_path, after, refused):
    path = commit(tmp_path / "r", transitional(day(-100 + after)), day(-100))
    found = late(path)
    assert bool(found) is refused
    if refused:
        assert f"{after} days after the commit of {day(-100)}" in found[0]


def test_one_not_committed_counts_from_today(tmp_path):
    repo = tmp_path / "r"
    path = commit(repo, VERSION, day(-100))
    path.write_text(transitional(day(180)))
    assert late(path) == []
    path.write_text(transitional(day(181)))
    assert "not committed yet" in late(path)[0]
    empty = tmp_path / "e"
    empty.mkdir()
    git(empty, "init", "-q")
    assert late(write(empty / "secrets.yml", transitional(day(180)))) == []
    assert late(write(empty / "secrets.yml", transitional(day(181))))


def test_a_later_edit_or_a_rename_does_not_restart_the_days(tmp_path):
    repo = tmp_path / "r"
    commit(repo, transitional(day(100)), day(-200))  # 300 days
    path = commit(repo, transitional(day(100), why="reworded"), day(-1))
    assert "300 days" in late(path)[0]
    (repo / "lab").mkdir()
    git(repo, "mv", "secrets.yml", "lab/secrets.yml")
    git(repo, "commit", "-q", "-m", "move", day=day(0))
    assert "300 days" in late(repo / "lab/secrets.yml")[0]
    # a new date does not renew it: the days count from the first commit that excepted the name
    path = commit(repo, transitional(day(150)), day(-1), "lab/secrets.yml")
    assert "350 days" in late(path)[0]
    path = commit(repo, transitional(day(-20)), day(-1), "lab/secrets.yml")
    assert late(path) == []


def test_a_date_set_on_a_branch_keeps_its_day_through_the_merge(tmp_path):
    repo = tmp_path / "r"
    commit(repo, VERSION, day(-300))
    git(repo, "checkout", "-q", "-b", "side")
    commit(repo, transitional(day(100)), day(-200))
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "m", "side", day=day(-1))
    assert "300 days" in late(repo / "secrets.yml")[0]


def test_a_commit_dated_after_today_counts_as_today(tmp_path):
    path = commit(tmp_path / "r", transitional(day(300)), day(200))
    assert late(path)


def test_a_hook_s_git_variables_do_not_move_the_question(tmp_path, monkeypatch):
    other = commit(tmp_path / "other", "x: 1\n", day(-1)).parent
    path = commit(tmp_path / "r", transitional(day(100)), day(-200))
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    assert "300 days" in late(path)[0]


def test_outside_a_checkout_and_in_a_shallow_one_it_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    with pytest.raises(standing.StandingError, match="in no checkout"):
        late(write(tmp_path / "loose/secrets.yml", transitional(day(1))))
    repo = tmp_path / "r"
    commit(repo, transitional(day(30)), day(-10))
    commit(repo, transitional(day(30), why="again"), day(-5))
    git(tmp_path, "clone", "-q", "--depth", "1", f"file://{repo}", "shallow")
    assert "shallow" in late(tmp_path / "shallow/secrets.yml")[0]
    assert late(repo / "secrets.yml") == []


def test_plan_refuses_a_late_exception(tmp_path, capsys):
    lab = write(tmp_path / "lab/a.yml", f"a: {S}a/b\n").parent
    path = commit(tmp_path / "r", transitional(day(182)), TODAY)
    argv = ["plan", str(lab), "--spec", str(path)]
    assert main(argv, today=TODAY) == 2
    assert "a transitional exception lasts at most 180" in capsys.readouterr().err
    commit(tmp_path / "r", transitional(day(30)), TODAY)
    assert main(argv, today=TODAY) == 0


# ------------------------------------------------------------------------------- no value
def test_a_value_near_any_new_path_never_comes_out(tmp_path, capsys, monkeypatch):
    for var in ("BAO_TOKEN", "BW_SESSION", "HNX_SECRET_APP_HELD"):
        monkeypatch.setenv(var, MARK)
    argv = clean(tmp_path)
    write(tmp_path / "lab/site.yml", f"site_version: 1\nnote: {MARK}\n")
    write(
        tmp_path / "lab/modules/shim/module.yml",
        f"manifest_version: '1.0'\nid: shim\npurpose: {MARK}\n",
    )
    write(tmp_path / "lab/gw.yml", f"roles: r\nadmin_key: {MARK}\n")
    write(tmp_path / "value.txt", MARK)
    profile(tmp_path / "profiles/p.json", "p", note=MARK)
    spec = tmp_path / "secrets.yml"
    repo = tmp_path / "repo"
    later = TODAY + datetime.timedelta(days=30)
    text = spec.read_text().replace("why: read at start", f"why: {MARK}") + (
        f"  - {{match: ansible/vault-password, why: {MARK}, expires: {later}, "
        f"replaced_by: {MARK}}}\n"
    )
    argv[argv.index(str(spec))] = str(commit(repo, text, TODAY))
    calls = []
    real = subprocess.run

    def seen(args, *a, **kw):
        calls.append(list(map(str, args)))
        return real(args, *a, **kw)

    monkeypatch.setattr(subprocess, "run", seen)

    def files() -> dict[Path, bytes]:
        return {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}

    before = files()
    for extra in ([], ["--json"], ["--strict"]):
        assert (
            main([*argv, "--profiles", str(tmp_path / "profiles/*.json"), *extra], today=TODAY) == 0
        )
    out = capsys.readouterr()
    assert MARK not in out.out + out.err
    assert calls and not any(MARK in a for call in calls for a in call)
    assert files() == before
