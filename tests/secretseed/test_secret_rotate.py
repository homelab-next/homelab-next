# SPDX-License-Identifier: Apache-2.0
"""``hnx secrets rotate`` (ADR-0045 decision 10) against the fake store: check-and-set on the
current version, the old one kept until ``--finish``, what each half-way stop leaves, and no value
in any output, file, argument or exception."""

from __future__ import annotations

import contextlib
import datetime
import io
import json
import os
import socket
import sys
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from homelabnext.secretseed import Copies, SeedError, ValueStore, load_spec, rotate
from homelabnext.secretseed.cli import main

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_secret_seed import BW_STUB, FakeStore

TOKEN = "fake-operator-token"
NOW = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)
APP = "app/session-key"
API = "cloud/api-key"
OLD = "-".join(["marked", "old", "value"])
NEW = "-".join(["marked", "new", "value"])
S = "secret" + ":"
REGISTRY = Path(__file__).resolve().parents[2] / "examples" / "services.yml"  # no verifiers here

SPEC = textwrap.dedent(
    """\
    rules:
      - {match: "app/*", kind: token}
      - {match: "cloud/*", kind: external, how: "the cloud console"}
      - {match: "admin/*", kind: token, broad: true, fresh: true}
      - {match: "root/*", kind: external, how: "the console", broad: true}
    exceptions:
      - {match: "nothing/*", why: "x", expires: "2026-01-01", replaced_by: "y"}
    """
)


class Verifier:
    """A service that accepts the bearer tokens in ``accept``."""

    def __init__(self, *accept: str):
        self.accept = set(accept)
        self.status = None  # answer this to everything
        self.broken: set[str] = set()  # these get a 500
        self.seen: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                got = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
                outer.seen.append(got)
                status = 500 if got in outer.broken else (200 if got in outer.accept else 401)
                self.send_response(outer.status or status)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("localhost", 0), Handler)
        self.url = f"http://localhost:{self.server.server_address[1]}/v1/models"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def bw(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "bw").write_text(BW_STUB)
    (bindir / "bw").chmod(0o755)
    monkeypatch.setenv("BW_SESSION", "fake-session")
    monkeypatch.setenv("PATH", f"{bindir}:" + os.environ["PATH"])
    return bindir / "bw-state.json", bindir / "bw-log.jsonl", bindir


def spec_file(tmp_path: Path, extra: str = "") -> Path:
    path = tmp_path / "secrets.yml"
    path.write_text("secrets_version: " + "1\n" + SPEC + extra)
    return path


def probes(url: str, match: str = "app/*", verifier: str = "service:gw") -> str:
    return f'probes:\n  - {{match: "{match}", verifier: "{verifier}", url: "{url}"}}\n'


def unverified(match: str = "app/*") -> str:
    return f'unverified:\n  - {{match: "{match}", why: "only its own service reads it"}}\n'


@pytest.fixture
def bao(monkeypatch):
    with FakeStore(
        {f"secret/{APP}": {"value": OLD}, f"secret/{API}": {"value": OLD}}, tokens=(TOKEN,)
    ) as fake:
        monkeypatch.setenv("BAO_ADDR", fake.url)
        monkeypatch.setenv("BAO_TOKEN", TOKEN)
        yield fake


def run(*args, **kw) -> int:
    return main(["rotate", *map(str, args)], now=NOW, **kw)


def private(tmp_path: Path, value: str, mode: int = 0o600) -> Path:
    path = tmp_path / "value"
    path.write_text(value)
    path.chmod(mode)
    return path


def writes(fake) -> list[tuple]:
    return [c for c in fake.calls if c[0] == "POST"]


def chain(exc: BaseException | None) -> str:
    """Everything an exception and those behind it hold."""
    out, todo, seen = [], [exc], set()
    while todo:
        e = todo.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        held = [getattr(e, a, "") for a in ("doc", "object", "partial", "stdout", "stderr")]
        out += [repr(e), str(e), repr(e.args), *map(str, held)]
        todo += [e.__context__, e.__cause__]
    return "\n".join(out)


def clean(fake, *texts: str) -> None:
    """No value the store holds, and neither marked one, is in ``texts``."""
    for value in fake.ever() | {OLD, NEW}:
        for text in texts:
            assert value not in text


# ------------------------------------------------------------------------------ rotate
def test_without_run_it_says_what_it_would_do_and_reads_no_value(tmp_path, bao, capsys):
    spec = spec_file(tmp_path)
    assert run(APP, "--spec", spec) == 0
    assert run(API, "--spec", spec) == 0
    out = capsys.readouterr()
    assert "would write version 2" in out.out and "nothing was changed" in out.out
    assert not writes(bao) and not [c for c in bao.calls if "/data/" in c[1]]
    clean(bao, out.out, out.err)


def test_a_rotation_is_the_next_version_under_check_and_set_with_its_record(tmp_path, bao, capsys):
    assert run(f"{S}{APP}", "--spec", spec_file(tmp_path), "--run") == 0
    out = capsys.readouterr()
    key = f"secret/{APP}"
    assert bao.values[key]["value"] not in (OLD, "")
    assert bao.older[key][0] == {
        "data": {"value": OLD},
        "destroyed": False,
        "created_time": bao.now,
    }
    record = bao.custom[key]
    assert record == {
        "version": "2",
        "rotated_at": "2026-06-01T00:00:00Z",
        "rotated_by": "userpass-operator",
        "reason": "rotation",
        "rule": "app/*",
        "finished": "no",
    }
    assert "version 2 written; version 1 is kept" in out.out and "--finish --run" in out.out
    clean(bao, out.out, out.err, json.dumps(record), repr(bao.calls))


def test_a_rotation_at_the_same_time_loses_and_overwrites_nothing(tmp_path, bao, capsys):
    key, other = f"secret/{APP}", {"value": "-".join(["the", "other", "writer"])}

    def first(method, path, n):
        if method == "POST" and "/data/" in path:
            bao.fault = None
            bao.put(key, dict(other))

    bao.fault = first
    assert run(APP, "--spec", spec_file(tmp_path), "--run") == 1
    out = capsys.readouterr()
    assert "another write came first" in out.err and bao.values[key] == other
    assert key not in bao.custom  # the loser writes no record over the winner's
    clean(bao, out.out, out.err)


def test_an_unfinished_rotation_refuses_the_next(tmp_path, bao, capsys):
    spec = spec_file(tmp_path)
    assert run(APP, "--spec", spec, "--run") == 0
    before = len(writes(bao))
    assert run(APP, "--spec", spec, "--run") == 1
    assert run(APP, "--spec", spec) == 1
    assert "unfinished rotation" in capsys.readouterr().err and len(writes(bao)) == before


@pytest.mark.parametrize(
    ("name", "needle"),
    [
        (API, "--ask or --from-file"),
        ("other/thing", "no rule"),
        ("Not A Name", "not a secret name"),
    ],
)
def test_what_the_spec_forbids_is_a_usage_error(tmp_path, bao, capsys, name, needle):
    assert run(name, "--spec", spec_file(tmp_path), "--run") == 2
    assert needle in capsys.readouterr().err and not writes(bao)


def test_a_drawn_admin_key_takes_no_value_but_a_broad_external_one_does(tmp_path, bao, capsys):
    bao.values["secret/admin/key"] = {"value": OLD}
    bao.values["secret/root/token"] = {"value": OLD}
    spec, given = spec_file(tmp_path), private(tmp_path, NEW)
    assert run("admin/key", "--spec", spec, "--from-file", given, "--run") == 2
    assert "drawn here" in capsys.readouterr().err
    assert run("root/token", "--spec", spec, "--from-file", given, "--run") == 0
    assert bao.values["secret/root/token"] == {"value": NEW}


def test_a_marked_rule_hidden_behind_an_unmarked_one_is_refused(tmp_path, bao, capsys):
    spec = tmp_path / "shadow.yml"
    spec.write_text(
        "secrets_version: " + "1\nrules:\n  - {match: 'app/*', kind: token}\n"
        "  - {match: '*', kind: token, broad: true}\n"
    )
    assert run(APP, "--spec", spec, "--run") == 2
    assert "move the marked rule up" in capsys.readouterr().err and not writes(bao)


@pytest.mark.parametrize("value", [OLD, OLD + "\n", "", "  \n"])
def test_a_supplied_value_equal_to_the_current_one_or_empty_is_refused(
    tmp_path, bao, capsys, value
):
    given = private(tmp_path, value)
    assert run(API, "--spec", spec_file(tmp_path), "--from-file", given, "--run") == 1
    out = capsys.readouterr()
    assert "nothing was written" in out.err and not writes(bao)
    clean(bao, out.out, out.err)


def test_a_supplied_value_comes_from_a_private_file_or_a_pipe(tmp_path, bao, capsys, monkeypatch):
    spec = spec_file(tmp_path)
    for mode in (0o644, 0o640, 0o604):
        given = private(tmp_path, NEW, mode)
        assert run(API, "--spec", spec, "--from-file", given, "--run") == 2
        assert "chmod 600" in capsys.readouterr().err
    assert run(API, "--spec", spec, "--from-file", "/dev/null", "--run") == 2
    assert run(API, "--spec", spec, "--ask", "--run") == 2  # not a terminal
    assert not writes(bao)
    monkeypatch.setattr(sys, "stdin", io.StringIO(NEW + "\n"))
    assert run(API, "--spec", spec, "--from-file", "-", "--run") == 0
    assert bao.values[f"secret/{API}"] == {"value": NEW}
    out = capsys.readouterr()
    clean(bao, out.out, out.err, repr(bao.calls))


def test_a_reason_that_holds_the_value_is_refused(tmp_path, bao, capsys):
    given = private(tmp_path, NEW)
    spec = spec_file(tmp_path)
    for reason in (f"it was {OLD}", f"it is {NEW}"):
        args = (API, "--spec", spec, "--from-file", given, "--reason", reason, "--run")
        assert run(*args) == 2
    assert not writes(bao)
    out = capsys.readouterr()
    clean(bao, out.out, out.err)
    assert run(APP, "--spec", spec, "--reason", "x" * 401, "--run") == 2


def test_it_names_who_to_redeploy_from_the_registry(tmp_path, bao, capsys):
    spec = spec_file(tmp_path)
    assert run(APP, "--spec", spec) == 0
    assert "redeploy: not known" in capsys.readouterr().out
    root = Path(__file__).resolve().parents[2]
    registry = root / "examples" / "services.yml"
    assert run(APP, root / "examples", "--spec", spec, "--registry", registry) == 0
    assert "redeploy: holder unowned; verifiers none" in capsys.readouterr().out


# ------------------------------------------------------------------------------ the copy
def test_the_password_vault_s_copy_is_updated_where_the_spec_includes_it(tmp_path, bao, bw, capsys):
    state, log, _ = bw
    spec = spec_file(tmp_path)
    Copies("homelab").create(APP, OLD, "seeded")
    assert run(APP, "--spec", spec, "--copy", "--run") == 0
    items = json.loads(state.read_text())["items"]
    new = bao.values[f"secret/{APP}"]["value"]
    assert [i["login"]["password"] for i in items] == [new]  # edited, not doubled
    out = capsys.readouterr()
    clean(bao, out.out, out.err, log.read_text())


def test_a_copy_that_fails_is_reported_and_finish_repairs_it(tmp_path, bao, bw, capsys):
    state, log, bindir = bw
    spec = spec_file(tmp_path)
    (bindir / "bw-fail").write_text("")
    assert run(APP, "--spec", spec, "--copy", "--run") == 1
    out = capsys.readouterr()
    assert "is rotated, but the password vault's copy was not updated" in out.err
    assert bao.older[f"secret/{APP}"][0]["data"] == {"value": OLD}  # nobody is locked out
    clean(bao, out.out, out.err, log.read_text())
    (bindir / "bw-fail").unlink()
    assert run(APP, "--spec", spec, "--copy", "--finish", "--run") == 100
    items = json.loads(state.read_text())["items"]
    assert [i["login"]["password"] for i in items] == [bao.values[f"secret/{APP}"]["value"]]


def test_bw_locked_stops_before_anything_is_written(tmp_path, bao, bw, capsys, monkeypatch):
    monkeypatch.delenv("BW_SESSION")
    assert run(APP, "--spec", spec_file(tmp_path), "--copy", "--run") == 2
    assert not writes(bao)


# ------------------------------------------------------------------------------ finish
def rotated(tmp_path, bao, capsys, extra: str = "") -> tuple[Path, str]:
    spec = spec_file(tmp_path, extra)
    assert run(APP, "--spec", spec, "--registry", REGISTRY, "--run") == 0
    capsys.readouterr()
    return spec, bao.values[f"secret/{APP}"]["value"]


def old_of(bao) -> dict:
    return bao.older[f"secret/{APP}"][0]


def test_finish_destroys_every_old_version_every_probe_refuses(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    bao.older[key] = [{"data": {"value": "ancient"}, "destroyed": False, "created_time": "x"}]
    bao.older[key].append({"data": None, "destroyed": True, "created_time": "x"})
    with Verifier() as verifier:
        spec = spec_file(tmp_path, probes(verifier.url))
        args = (APP, "--spec", spec, "--registry", REGISTRY)
        assert run(*args, "--run") == 1  # version 1 was never finished
        assert "version 1 still readable" in capsys.readouterr().err
        verifier.accept = {OLD}
        assert run(*args, "--finish", "--run") == 0  # "ancient" is refused, the current accepted
        assert run(*args, "--run") == 0
        verifier.accept = {bao.values[key]["value"]}
        capsys.readouterr()
        assert run(*args, "--finish") == 0
        assert "would destroy version 3" in capsys.readouterr().out
        assert run(*args, "--finish", "--run") == 0
    out = capsys.readouterr()
    assert [v["destroyed"] for v in bao.older[key]] == [True, True, True]
    assert bao.custom[key]["finished"] == "yes" and bao.custom[key]["probe"] == "passed"
    assert "forced_reason" not in bao.custom[key]
    clean(bao, out.out, out.err)


def test_a_hand_write_leaves_two_old_versions_and_only_the_refused_one_goes(tmp_path, bao, capsys):
    key, hand = f"secret/{APP}", "-".join(["marked", "hand", "value"])
    with Verifier() as verifier:
        spec, new = rotated(tmp_path, bao, capsys, probes(verifier.url))
        bao.put(key, {"value": hand})
        verifier.accept = {hand, new}  # the consumers still hold the rotation's value
        assert run(APP, "--spec", spec, "--registry", REGISTRY, "--finish", "--run") == 1
        err = capsys.readouterr().err
        assert "version 1 is destroyed" in err and "version 2 is kept" in err
        assert [v["destroyed"] for v in bao.older[key]] == [True, False]
        assert bao.custom[key]["finished"] == "no"
        assert run(APP, "--spec", spec, "--run") == 1  # still unfinished
        verifier.accept = {hand}
        capsys.readouterr()
        assert run(APP, "--spec", spec, "--registry", REGISTRY, "--finish", "--run") == 0
    assert all(v["destroyed"] for v in bao.older[key]) and bao.custom[key]["finished"] == "yes"
    clean(bao, *capsys.readouterr())


def test_force_over_several_old_versions_names_each(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    spec, _ = rotated(tmp_path, bao, capsys)
    bao.put(key, {"value": "third"})
    args = (APP, "--spec", spec, "--finish", "--force", "--reason", "gone", "--run")
    assert run(*args) == 2 and "name what to destroy" in capsys.readouterr().err
    assert run(*args, "--version", "7") == 1
    assert run(*args, "--version", "1") == 100  # version 2 is left
    assert [v["destroyed"] for v in bao.older[key]] == [True, False]
    assert run(*args, "--version", "2") == 0
    assert bao.custom[key]["forced_history"] == (
        "2026-06-01 version 2: gone | 2026-06-01 version 1: gone"
    )


@pytest.mark.parametrize(
    ("accept", "status", "code"),
    [
        ("both", None, 1),  # the old value is still accepted
        ("old", None, 1),  # the new value is refused
        ("neither", None, 1),
        ("new", 500, 100),
        ("new", 404, 100),
        ("new", 200, 1),
    ],
)
def test_finish_keeps_the_old_version_unless_the_probe_passes(
    tmp_path, bao, capsys, accept, status, code
):
    with Verifier() as verifier:
        spec, new = rotated(tmp_path, bao, capsys, probes(verifier.url))
        verifier.accept = {"both": {OLD, new}, "old": {OLD}, "new": {new}, "neither": set()}[accept]
        verifier.status = status
        assert run(APP, "--spec", spec, "--finish", "--run") == code
        out = capsys.readouterr()
        assert "version 1 is kept" in out.err and not old_of(bao)["destroyed"]
        clean(bao, out.out, out.err)
        assert run(APP, "--spec", spec, "--finish", "--force", "--run") == 2  # no reason
        assert not old_of(bao)["destroyed"]
        args = ("--finish", "--force", "--reason", "redeployed by hand", "--run")
        assert run(APP, "--spec", spec, *args) == 0
    record = bao.custom[f"secret/{APP}"]
    assert record["forced_reason"] == "redeployed by hand" and record["finished"] == "yes"
    assert bao.older[f"secret/{APP}"][0]["destroyed"]
    out = capsys.readouterr()
    clean(bao, out.out, out.err, json.dumps(record))


def test_an_old_value_that_is_neither_accepted_nor_refused_is_not_a_pass(tmp_path, bao, capsys):
    with Verifier() as verifier:
        spec, new = rotated(tmp_path, bao, capsys, probes(verifier.url))
        verifier.accept, verifier.broken = {new}, {OLD}
        assert run(APP, "--spec", spec, "--finish", "--run") == 100
    assert not old_of(bao)["destroyed"]


def test_a_forced_reason_that_holds_a_value_is_refused(tmp_path, bao, capsys):
    spec, new = rotated(tmp_path, bao, capsys)
    for value in (OLD, new):
        args = ("--finish", "--force", "--reason", f"was {value}", "--run")
        assert run(APP, "--spec", spec, *args) == 2
    assert not old_of(bao)["destroyed"] and "forced_reason" not in bao.custom[f"secret/{APP}"]
    out = capsys.readouterr()
    clean(bao, out.out, out.err)


def test_a_probe_nobody_answers_is_not_a_pass(tmp_path, bao, capsys):
    with Verifier() as verifier:
        url = verifier.url
    spec, _ = rotated(tmp_path, bao, capsys, probes(url))
    assert run(APP, "--spec", spec, "--finish", "--run") == 100
    assert not old_of(bao)["destroyed"]


def test_nobody_verifies_is_declared_and_then_named_by_number(tmp_path, bao, capsys):
    spec, _ = rotated(tmp_path, bao, capsys)
    assert run(APP, "--spec", spec, "--finish", "--run") == 100
    assert "not the same as none" in capsys.readouterr().err and not old_of(bao)["destroyed"]
    spec_file(tmp_path, unverified())
    assert run(APP, "--spec", spec, "--finish", "--run") == 100
    assert "--version 1" in capsys.readouterr().err and not old_of(bao)["destroyed"]
    loaded, kv = load_spec(spec), ValueStore.from_env()
    code, why = rotate.finish(APP, loaded, kv, verifiers=["service:gw"], versions=[1], now=NOW)
    assert code == 100 and "service:gw" in why and "no probe" in why
    assert run(APP, "--spec", spec, "--finish", "--version", "1", "--run") == 0
    assert old_of(bao)["destroyed"]


def test_without_a_registry_the_verifiers_are_not_known(tmp_path, bao, capsys):
    with Verifier() as verifier:
        loaded = load_spec(spec_file(tmp_path, probes(verifier.url) + unverified()))
        kv = ValueStore.from_env()
        rotate.rotate(APP, loaded, kv, now=NOW)
        verifier.accept = {bao.values[f"secret/{APP}"]["value"]}
        code, why = rotate.finish(APP, loaded, kv, now=NOW)
        assert code == 100 and "pass --registry" in why and not old_of(bao)["destroyed"]
        assert rotate.finish(APP, loaded, kv, verifiers=[], now=NOW)[0] == 0


def test_every_verifier_needs_its_own_probe_to_pass(tmp_path, bao, capsys):
    both = ["service:gw", "service:sidecar"]
    with Verifier() as gateway, Verifier() as sidecar:
        kv = ValueStore.from_env()
        one = load_spec(spec_file(tmp_path, probes(gateway.url)))
        rotate.rotate(APP, one, kv, verifiers=both, now=NOW)
        new = bao.values[f"secret/{APP}"]["value"]
        gateway.accept = {new}
        code, why = rotate.finish(APP, one, kv, now=NOW)
        assert code == 100 and "service:sidecar" in why and not old_of(bao)["destroyed"]
        two = probes(gateway.url) + (
            f'  - {{match: "app/*", verifier: "service:sidecar", url: "{sidecar.url}"}}\n'
        )
        two = load_spec(spec_file(tmp_path, two))
        sidecar.accept = {OLD, new}
        code, why = rotate.finish(APP, two, kv, now=NOW)
        assert code == 1 and "service:sidecar" in why and not old_of(bao)["destroyed"]
        sidecar.accept = {new}
        assert rotate.finish(APP, two, kv, now=NOW)[0] == 0


def test_the_rotation_s_own_record_of_the_verifiers_counts_at_finish(tmp_path, bao, capsys):
    spec = load_spec(spec_file(tmp_path, unverified()))
    kv = ValueStore.from_env()
    rotate.rotate(APP, spec, kv, verifiers=["service:gw"], now=NOW)
    code, why = rotate.finish(APP, spec, kv, versions=[1], now=NOW)
    assert code == 100 and "service:gw" in why
    assert rotate.finish(APP, spec, kv, verifiers=[], versions=[1], now=NOW)[0] == 100
    bao.put(f"secret/{APP}", {"value": "by-hand"})  # the record is about version 2
    code, why = rotate.finish(APP, spec, kv, verifiers=[], versions=[1], now=NOW)
    assert code == 100 and "service:gw" in why


def test_a_record_about_another_version_is_not_believed(tmp_path, bao, capsys):
    spec = load_spec(spec_file(tmp_path, unverified()))
    kv = ValueStore.from_env()
    rotate.rotate(APP, spec, kv, verifiers=[], now=NOW)
    bao.custom[f"secret/{APP}"]["version"] = "1"  # an earlier rotation's
    code, why = rotate.finish(APP, spec, kv, versions=[1], now=NOW)
    assert code == 100 and "not known" in why


# ------------------------------------------------------------- fields, versions, the way back
def test_a_rotation_keeps_the_other_fields(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    other = {"username": "svc", "tls_key": "-".join(["marked", "tls", "key"]) + "\nsecond"}
    bao.values[key] = {"value": OLD, **other}
    assert run(APP, "--spec", spec_file(tmp_path), "--run") == 0
    now_held = bao.values[key]
    assert now_held.pop("value") != OLD and now_held == other
    out = capsys.readouterr()
    assert not [v for v in other.values() if len(v) > 8 and v in out.out + out.err]


def test_a_version_whose_fields_cannot_be_read_is_not_written_over(bao):
    bao.no_data.add(TOKEN)
    with pytest.raises(SeedError):
        ValueStore.from_env().write(APP, NEW, 1)
    assert bao.values[f"secret/{APP}"] == {"value": OLD} and not writes(bao)


@pytest.mark.parametrize(("mount", "own"), [(1, 0), (0, 1), (5, 1)])
def test_a_store_that_keeps_one_version_is_refused(tmp_path, bao, capsys, mount, own):
    bao.max_versions = mount
    if own:
        bao.name_max_versions[f"secret/{APP}"] = own
    spec = spec_file(tmp_path)
    assert run(APP, "--spec", spec) == 1
    assert run(APP, "--spec", spec, "--run") == 1
    assert "max_versions" in capsys.readouterr().err and not writes(bao)


def test_two_kept_versions_allow_a_rotation_but_no_way_back_that_drops_one(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    bao.name_max_versions[key] = 2
    spec, _ = rotated(tmp_path, bao, capsys)
    bao.put(key, {"value": "third"})  # by hand: version 1 is dropped by the store
    assert run(APP, "--spec", spec, "--back", "--run") == 0  # carries version 2 over
    assert [v["destroyed"] for v in bao.older[key]] == [True, True, False]


@pytest.mark.parametrize("bad", ["two\nlines", "tab\there", "bell\a"])
def test_a_reason_is_one_printable_line(tmp_path, bao, capsys, bad):
    assert run(APP, "--spec", spec_file(tmp_path), "--reason", bad, "--run") == 2
    assert not writes(bao)


def test_a_forced_reason_is_refused_when_a_version_cannot_be_compared(tmp_path, bao, capsys):
    spec, _ = rotated(tmp_path, bao, capsys)
    bao.fault = lambda method, path, n: 500 if "/data/" in path else None
    args = (APP, "--spec", spec, "--finish", "--force", "--reason", f"was {OLD}", "--run")
    assert run(*args) == 1
    bao.fault = None
    assert not old_of(bao)["destroyed"] and "forced_reason" not in bao.custom[f"secret/{APP}"]
    clean(bao, *capsys.readouterr())


def test_a_rotation_keeps_the_metadata_others_wrote_and_every_forced_finish(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    bao.custom[key] = {"owner": "team-a", "ticket": "42"}
    spec, _ = rotated(tmp_path, bao, capsys)
    args = (APP, "--spec", spec, "--finish", "--force", "--reason", "first", "--run")
    assert run(*args) == 0
    assert run(APP, "--spec", spec, "--run") == 0
    record = bao.custom[key]
    assert record["owner"] == "team-a" and record["ticket"] == "42"
    assert "forced_reason" not in record and "probe" not in record
    assert record["forced_history"] == "2026-06-01 version 1: first"


def test_the_way_back_keeps_the_date_of_the_value_and_updates_the_copy(tmp_path, bao, bw, capsys):
    state, log, _ = bw
    key = f"secret/{APP}"
    bao.values[key] = {"value": OLD, "username": "svc"}
    bao.created[key] = "2025-01-02T03:04:05Z"
    bao.now = "2026-05-30T00:00:00Z"
    Copies("homelab").create(APP, OLD, "seeded")
    with Verifier() as verifier:
        spec = spec_file(tmp_path, probes(verifier.url))
        args = (APP, "--spec", spec, "--registry", REGISTRY)
        assert run(*args, "--copy", "--run") == 0
        verifier.accept = {OLD}
        assert run(*args, "--back") == 0 and len(bao.older[key]) == 1
        assert run(*args, "--back", "--copy", "--run") == 0
        assert bao.values[key] == {"value": OLD, "username": "svc"}
        assert bao.custom[key]["value_dates"] == "3=2025-01-02T03:04:05Z"
        assert run(*args, "--finish", "--copy", "--run") == 0
    assert all(v["destroyed"] for v in bao.older[key])
    items = json.loads(state.read_text())["items"]
    assert [i["login"]["password"] for i in items] == [OLD]
    assert bao.custom[key]["value_dates"] == "3=2025-01-02T03:04:05Z"
    out = capsys.readouterr()
    clean(bao, out.out, out.err, log.read_text())


def test_finish_without_copy_says_the_copy_was_not_looked_at(tmp_path, bao, capsys):
    spec, _ = rotated(tmp_path, bao, capsys)
    run(APP, "--spec", spec, "--finish", "--run")
    assert "--copy updates it" in capsys.readouterr().out


@pytest.mark.parametrize("given", ["file", "-"])
def test_a_trailing_newline_is_removed_and_said(tmp_path, bao, capsys, monkeypatch, given):
    monkeypatch.setattr(sys, "stdin", io.StringIO(NEW + "\n"))
    path = private(tmp_path, NEW + "\n") if given == "file" else "-"
    assert run(API, "--spec", spec_file(tmp_path), "--from-file", path, "--run") == 0
    assert bao.values[f"secret/{API}"] == {"value": NEW}
    assert "trailing newline" in capsys.readouterr().err


@pytest.mark.parametrize(
    "answer",
    ['{"data": "text"}', '{"data": [1]}', '{"data": {"versions": "x", "current_version": 1}}',
     '{"data": {"versions": {"1": 2}, "current_version": 1}}', '{"data": {"options": "2"}}'],
)  # fmt: skip
def test_a_mount_that_answers_nonsense_is_an_error_not_a_crash(tmp_path, bao, capsys, answer):
    kv = ValueStore.from_env()
    kv._open = lambda req, timeout=0: _Answer(answer)
    for call in (kv.check_mount, lambda: rotate.stored(kv, APP, NOW), kv.names):
        kv._checked = call != kv.check_mount
        with pytest.raises(SeedError):
            call()


class _Answer(io.BytesIO):
    status = 200

    def __init__(self, text: str):
        super().__init__(text.encode())


# ------------------------------------------------------------------------------ probes
class Trickle:
    """Answers one header byte at a time, never finishing."""

    def __enter__(self):
        self.sock = socket.create_server(("localhost", 0))
        self.url = f"http://localhost:{self.sock.getsockname()[1]}/x"
        self.stop = threading.Event()

        def serve():
            conns = []
            self.sock.settimeout(0.05)
            while not self.stop.is_set():
                try:
                    conn = self.sock.accept()[0]
                    conn.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                    conns.append(conn)
                except OSError:
                    pass
                for conn in conns:
                    with contextlib.suppress(OSError):
                        conn.sendall(b"a")
            for conn in conns:
                conn.close()

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(5)
        self.sock.close()


def test_a_probe_that_trickles_is_given_up(tmp_path, bao, monkeypatch):
    monkeypatch.setattr(rotate, "PROBE_DEADLINE", 0.5)
    with Trickle() as slow:
        loaded = load_spec(spec_file(tmp_path, probes(slow.url)))
        kv = ValueStore.from_env()
        rotate.rotate(APP, loaded, kv, verifiers=[], now=NOW)
        code, why = rotate.finish(APP, loaded, kv, now=NOW)
    assert code == 100 and "answered nothing" in why


def test_a_probe_s_huge_answer_is_not_read(tmp_path, bao):
    class Huge(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(401)
            self.send_header("Content-Length", str(10**12))
            self.end_headers()

    server = ThreadingHTTPServer(("localhost", 0), Huge)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    probe = rotate.Probe("app/*", "v", f"http://localhost:{server.server_address[1]}/x")
    assert rotate._status(probe, "value") == 401
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("verifier", ["", "a,b", "a\nb", "?", 7])
def test_a_probe_says_whose_check_it_is(tmp_path, verifier):
    extra = "probes: " + json.dumps(
        [{"match": "app/*", "verifier": verifier, "url": "https://gw.example.com"}]
    )
    with pytest.raises(SeedError, match="verifier"):
        load_spec(spec_file(tmp_path, extra + "\n"))


def test_nobody_verifies_needs_a_why(tmp_path):
    with pytest.raises(SeedError, match="why"):
        load_spec(spec_file(tmp_path, 'unverified: [{match: "app/*", why: " "}]\n'))


@pytest.mark.parametrize("name", ['a"b', "a'b", "app/x\n", "a b"])
def test_a_quoted_or_broken_name_is_refused_everywhere(tmp_path, bao, capsys, name):
    spec = spec_file(tmp_path)
    assert run(name, "--spec", spec, "--run") == 2 and not writes(bao)
    with pytest.raises(SeedError):
        load_spec(spec_file(tmp_path, "also: " + json.dumps([name]) + "\n"))


def test_an_interrupt_says_so_and_shows_nothing(tmp_path, bao, capsys, monkeypatch):
    def stop(*a, **kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(ValueStore, "version_fields", stop)
    assert run(APP, "--spec", spec_file(tmp_path), "--run") == 130
    assert "interrupted" in capsys.readouterr().err and not writes(bao)


def test_finish_with_nothing_to_finish_changes_nothing(tmp_path, bao, capsys):
    assert run(APP, "--spec", spec_file(tmp_path), "--finish", "--run") == 0
    assert "no unfinished rotation" in capsys.readouterr().out and not writes(bao)


def test_a_bad_probe_is_refused(tmp_path):
    for url in ("http://gw.example.com/x", "ftp://gw.example.com", "https://u@gw.example.com"):
        with pytest.raises(SeedError, match="https"):
            load_spec(spec_file(tmp_path, probes(url)))


# ------------------------------------------------------------------- half-way, and no value
FAULTS = [500, "drop", "short", "garbled", "badline"]


def attempt(bao, at: int, what, command) -> tuple[bool, str]:
    """Run ``command`` with its ``at``-th request broken: (the fault was reached, what the
    exception holds)."""
    hit, start = [], len(bao.calls)

    def fault(method, path, n):
        if n - start == at:
            hit.append(path)
            return what

    bao.fault = fault
    held = ""
    try:
        command()
    except SeedError as exc:
        held = chain(exc)
    finally:
        bao.fault = None
    return bool(hit), held


@pytest.mark.parametrize("what", FAULTS)
def test_every_point_a_rotation_can_stop_at_leaves_the_old_value_readable(tmp_path, bao, what):
    spec, kv = load_spec(spec_file(tmp_path)), ValueStore.from_env()
    key, at = f"secret/{APP}", 1
    while True:
        bao.values[key], bao.older[key], bao.custom[key] = {"value": OLD}, [], {}
        kv._checked = False
        said: list[str] = []
        reached, held = attempt(
            bao,
            at,
            what,
            lambda: said.extend(rotate.rotate(APP, spec, kv, now=NOW)[1]),  # noqa: B023
        )
        clean(bao, held, *said)
        kept = [bao.values[key], *(v["data"] for v in bao.older[key])]
        assert {"value": OLD} in kept
        found = rotate.stored(kv, APP, NOW)
        if found.current == 1:
            rotate.check_finished(found)  # nothing was written: the next run goes ahead
        else:
            with pytest.raises(SeedError, match="unfinished"):
                rotate.check_finished(found)
        if not reached:
            break
        at += 1
    assert at > 6  # mount, metadata, read, name, write, record


@pytest.mark.parametrize("what", FAULTS)
def test_every_point_finish_can_stop_at_is_taken_up_by_the_next(tmp_path, bao, what):
    key, at = f"secret/{APP}", 1
    with Verifier() as verifier:
        spec = load_spec(spec_file(tmp_path, probes(verifier.url)))
        kv = ValueStore.from_env()
        while True:
            bao.values[key], bao.older[key], bao.custom[key] = {"value": OLD}, [], {}
            rotate.rotate(APP, spec, kv, verifiers=[], now=NOW)
            verifier.accept = {bao.values[key]["value"]}
            said: list[str] = []
            reached, held = attempt(
                bao,
                at,
                what,
                lambda: said.append(rotate.finish(APP, spec, kv, now=NOW)[1]),  # noqa: B023
            )
            clean(bao, held, *said)
            code, why = rotate.finish(APP, spec, kv, now=NOW)
            assert code == 0, why
            assert bao.older[key][0]["destroyed"] and bao.custom[key]["finished"] == "yes"
            if not reached:
                break
            at += 1
    assert at > 4


def test_a_value_no_header_can_carry_is_never_sent_or_quoted(tmp_path, bao, capsys):
    with Verifier() as verifier:
        spec = load_spec(spec_file(tmp_path, probes(verifier.url, "cloud/*")))
        kv = ValueStore.from_env()
        # a header would carry this one folded over two lines
        rotate.rotate(API, spec, kv, supply=lambda: NEW + "\n second line", verifiers=[], now=NOW)
        code, why = rotate.finish(API, spec, kv, now=NOW)
        assert code == 100 and verifier.seen == [OLD]
        clean(bao, why)


@pytest.mark.parametrize("what", FAULTS)
def test_bw_and_the_store_keep_no_value_in_an_exception(tmp_path, bao, bw, what, monkeypatch):
    _, _, bindir = bw
    vault = Copies("homelab")
    vault.create(APP, OLD, "seeded")
    stub = bindir / "bw"
    stub.write_text('#!/bin/sh\nprintf \'{"login": "' + OLD + "'\n")
    os.chmod(stub, 0o755)
    with pytest.raises(SeedError) as failed:
        vault.update(APP, NEW, "note")
    clean(bao, chain(failed.value))
    stub.write_text("#!/bin/sh\nprintf '\\377" + OLD + "'\n")
    with pytest.raises(SeedError) as failed:
        vault.update(APP, NEW, "note")
    clean(bao, chain(failed.value))
    bao.fault = lambda *a: what
    with pytest.raises(SeedError) as failed:
        ValueStore.from_env().read(APP)
    bao.fault = None
    clean(bao, chain(failed.value))


def test_a_write_while_finish_runs_is_not_called_done(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    spec, _ = rotated(tmp_path, bao, capsys, unverified())

    def write_first(method, path, n):
        if "/destroy/" in path:
            bao.put(key, {"value": "meanwhile"})

    bao.fault = write_first
    args = (APP, "--spec", spec, "--registry", REGISTRY, "--finish", "--version", "1", "--run")
    assert run(*args) == 1
    bao.fault = None
    assert "written meanwhile" in capsys.readouterr().err
    assert bao.custom[key]["finished"] == "no"


def test_a_way_back_that_would_drop_another_old_version_is_refused(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    spec, _ = rotated(tmp_path, bao, capsys)
    bao.put(key, {"value": "third"})
    bao.name_max_versions[key] = 2  # lowered afterwards: the next write would drop version 1
    before = len(writes(bao))
    assert run(APP, "--spec", spec, "--back", "--version", "2", "--run") == 1
    assert "would drop version 1" in capsys.readouterr().err and len(writes(bao)) == before


def test_the_library_refuses_a_reason_of_two_lines_too(tmp_path, bao):
    with pytest.raises(SeedError, match="one line"):
        rotate.rotate(
            APP, load_spec(spec_file(tmp_path)), ValueStore.from_env(), reason="a\nb", now=NOW
        )
    assert not writes(bao)


def test_a_reason_that_holds_another_field_s_line_is_refused(tmp_path, bao, capsys):
    held = "-".join(["marked", "tls", "line"])
    bao.values[f"secret/{APP}"] = {"value": OLD, "tls_key": "begin\n" + held, "user": "svc"}
    spec = spec_file(tmp_path)
    assert run(APP, "--spec", spec, "--reason", f"leaked {held}", "--run") == 2
    assert not writes(bao) and held not in capsys.readouterr().err
    assert run(APP, "--spec", spec, "--reason", "new svc owner", "--run") == 0  # short: no secret


# ------------------------------------------------------------- the way back, typed twice
def held(bao) -> str:
    return bao.values[f"secret/{APP}"]["value"]


def test_back_typed_again_changes_nothing(tmp_path, bao, capsys):
    spec, bad = rotated(tmp_path, bao, capsys)
    args = (APP, "--spec", spec, "--back", "--run")
    assert run(*args) == 0
    before = len(writes(bao))
    for _ in range(2):
        assert run(*args) == 0
        assert run(*args[:-1]) == 0
        assert "already back at version 1" in capsys.readouterr().out
    assert held(bao) == OLD != bad and len(writes(bao)) == before


def test_back_after_a_record_that_was_not_written_finishes_the_record(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    bao.created[key] = "2020-01-01T00:00:00Z"
    spec, _ = rotated(tmp_path, bao, capsys)
    bao.fault = lambda method, path, n: 500 if method == "POST" and "/metadata/" in path else None
    args = (APP, "--spec", spec, "--back", "--run")
    assert run(*args) == 1
    bao.fault = None
    assert "value_dates" not in bao.custom[key]
    assert run(*args) == 0 and held(bao) == OLD and len(bao.older[key]) == 2
    record = bao.custom[key]
    assert record["back"] == "3 1" and record["left"] == "2"
    assert record["value_dates"] == "3=2020-01-01T00:00:00Z"


def test_the_way_back_never_takes_a_version_it_left(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    spec, bad = rotated(tmp_path, bao, capsys)
    args = (APP, "--spec", spec, "--back", "--run")
    assert run(*args) == 0
    bao.put(key, {"value": "by-hand"})  # version 4
    assert run(*args) == 0 and held(bao) == OLD  # not the bad version 2
    assert run(APP, "--spec", spec, "--back", "--version", "2", "--run") == 0
    assert held(bao) == bad  # asked for by number


def test_a_value_keeps_its_date_however_often_it_is_written_back(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    bao.created[key], bao.now = "2020-01-01T00:00:00Z", "2026-05-30T00:00:00Z"
    spec, _ = rotated(tmp_path, bao, capsys)
    for version in ("1", "2", "3"):  # the old value, the new one, the old one again
        assert run(APP, "--spec", spec, "--back", "--version", version, "--run") == 0
    meta = ValueStore.from_env().metadata(APP)
    assert held(bao) == OLD and meta["current_version"] == 5
    assert rotate.value_date(meta["custom_metadata"], 5) == "2020-01-01T00:00:00Z"
    assert rotate.value_date(meta["custom_metadata"], 4) == "2026-05-30T00:00:00Z"


def test_already_back_is_known_when_the_version_it_came_from_is_gone(tmp_path, bao, capsys):
    spec, _ = rotated(tmp_path, bao, capsys)
    assert run(APP, "--spec", spec, "--back", "--run") == 0
    args = (
        APP,
        "--spec",
        spec,
        "--registry",
        REGISTRY,
        "--finish",
        "--version",
        "1",
        "--version",
        "2",
        "--force",
        "--reason",
        "ticket 42",
        "--run",
    )
    assert run(*args) == 0
    before = len(writes(bao))
    assert run(APP, "--spec", spec, "--back", "--run") == 0
    assert "already back at version 1" in capsys.readouterr().out
    assert held(bao) == OLD and len(writes(bao)) == before


def test_a_left_version_is_not_taken_when_the_newer_ones_are_gone(tmp_path, bao, capsys):
    key = f"secret/{APP}"
    spec, _ = rotated(tmp_path, bao, capsys)
    args = (APP, "--spec", spec, "--back", "--run")
    assert run(*args) == 0  # version 3 is version 1 again, 2 is left
    bao.put(key, {"value": "by-hand"})  # version 4
    bao.older[key][-1]["destroyed"] = True  # version 3
    assert run(*args) == 0 and held(bao) == OLD


@pytest.mark.parametrize("probe", [True, False])
def test_a_forced_reason_is_recorded_even_where_it_was_not_needed(tmp_path, bao, capsys, probe):
    with Verifier() as verifier:
        extra = probes(verifier.url) if probe else unverified()
        spec, new = rotated(tmp_path, bao, capsys, extra)
        verifier.accept = {new}
        args = (APP, "--spec", spec, "--registry", REGISTRY, "--finish", "--version", "1")
        assert run(*args, "--force", "--reason", "ticket 42", "--run") == 0
    record = bao.custom[f"secret/{APP}"]
    assert record["forced_reason"] == "ticket 42"
    assert record["forced_history"] == "2026-06-01 version 1: ticket 42"
