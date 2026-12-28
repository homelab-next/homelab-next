# SPDX-License-Identifier: Apache-2.0
"""``hnx secrets drill`` (ADR-0045 decision 10) on the fake store and fake verifiers: a rotation
and its way back proved on drill secrets only, a stop at any request cleaned by the next run, a
record that never says passed for what was not measured, and F-06's rule over it."""

from __future__ import annotations

import copy
import dataclasses
import datetime
import json
import sys
import textwrap
import threading
from pathlib import Path

import pytest
import yaml

from homelabnext.secretseed import SeedConfigError, drill, is_drill_name, load_spec
from homelabnext.secretseed.cli import main

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_secret_rotate import FAULTS, Verifier
from test_secret_seed import FakeStore

ROOT = Path(__file__).resolve().parents[2]
TOKEN = "fake-operator-token"
NOW = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)
NAME, KEY = "drill/gateway-key", "secret/drill/gateway-key"
S = "secret" + ":"


class Lab:
    def __init__(self, tmp_path: Path, bao: FakeStore, gateway: Verifier):
        self.bao, self.gateway, self.dir = bao, gateway, tmp_path
        self.record = tmp_path / "drills.json"
        self.site = tmp_path / "site"
        self.site.mkdir()
        self.spec = tmp_path / "secrets.yml"
        self.write_spec()
        self.services = yaml.safe_load((ROOT / "examples/services.yml").read_text())
        self.write_registry()

    def write_spec(self, name: str = NAME, probe: str = "service:llm-gateway") -> None:
        self.spec.write_text(
            "secrets_version: " + "1\n"
            + textwrap.dedent(
                f"""\
                rules: [{{match: "drill/*", kind: token, max_age: 365d, local_only: true, why: "t"}}, {{match: "app/*", kind: token}}]
                drill: ["{name}"]
                drill_rows: [drill-client]
                probes: [{{match: "{name}", verifier: "{probe}", url: "{self.gateway.url}"}}]
                """
            )
        )  # fmt: skip

    def row(self, name: str, **credentials) -> None:
        self.services["services"][name]["credentials"] = credentials
        self.write_registry()

    def write_registry(self) -> None:
        (self.dir / "services.yml").write_text(yaml.safe_dump(self.services))

    def drill(self, step: str, *names: str, now: datetime.datetime = NOW) -> int:
        args = ["drill", step, *names, "--spec", self.spec, "--registry", self.dir / "services.yml"]
        args += ["--site", self.site]
        return main([str(a) for a in [*args, "--record", self.record]], now=now)

    def seed(self, value: str) -> None:
        """A value an earlier drill left."""
        self.bao.values[KEY] = {"value": value, "hnx_drill": "made"}

    def current(self) -> str:
        return self.bao.values[KEY]["value"]

    def deploy(self) -> None:
        self.gateway.accept = {self.current()}

    def entries(self) -> list[dict]:
        return json.loads(self.record.read_text())["entries"]

    def whole(self) -> None:
        """A drill from the first run to its pass."""
        assert self.drill("run") in (0, 100)
        self.deploy()
        if KEY not in self.bao.older:  # it was only created
            assert self.drill("run") == 0
            self.deploy()
        for code in (100, 100, 0):
            assert self.drill("verify") == code
            self.deploy()

    def audit(self, *extra: str, now: datetime.datetime = NOW) -> int:
        files = self.dir / "files.yml"
        files.write_text("site_version: 1\n")
        args = ["audit", "--metadata", str(files), "--spec", str(self.spec), *extra]
        return main(args, now=now)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    with FakeStore(tokens=(TOKEN,)) as bao, Verifier() as gateway:
        monkeypatch.setenv("BAO_ADDR", bao.url)
        monkeypatch.setenv("BAO_TOKEN", TOKEN)
        yield Lab(tmp_path, bao, gateway)


def values_of(lab) -> set[str]:
    return lab.bao.ever() | lab.gateway.accept


def shows_nothing(lab, seen: set[str], *texts: str) -> None:
    for value in seen:
        for text in texts:
            assert value not in text


# ------------------------------------------------------------------------------- the drill
def test_a_drill_proves_the_rotation_and_the_way_back_and_records_it(lab, capsys):
    seen = set()
    assert lab.drill("run") == 100  # created: nothing is proved yet
    assert lab.entries()[-1]["result"] == "not measured"
    lab.deploy()
    seen |= values_of(lab)
    first = lab.current()
    assert lab.drill("run") == 0
    second = lab.current()
    lab.deploy()
    seen |= values_of(lab)
    assert lab.drill("verify") == 100 and len(lab.entries()) == 2  # created, begun
    assert lab.current() == first  # written back
    lab.deploy()  # the old value is served again, the rotated one refused (401)
    assert lab.drill("verify") == 100 and len(lab.entries()) == 2
    third = lab.current()
    assert third not in (first, second)
    lab.deploy()
    seen |= values_of(lab)
    assert lab.drill("verify") == 0
    entry = lab.entries()[-1]
    assert entry["result"] == "passed" and set(entry["checks"].values()) == {"passed"}
    assert entry["verifiers"] == ["service:llm-gateway"] and entry["at"] == "2026-06-01T00:00:00Z"
    assert entry["code"] and entry["store"] == f"{lab.bao.url} mount secret"
    assert [v["destroyed"] for v in lab.bao.older[KEY]] == [True, True, True]
    assert "drill_stage" not in lab.bao.custom[KEY]
    assert second not in lab.gateway.accept
    out = capsys.readouterr()
    shows_nothing(lab, seen, out.out, out.err, lab.record.read_text(), repr(lab.bao.calls))


def test_a_verify_before_the_deploy_is_a_failure_and_the_drill_goes_on(lab, capsys):
    lab.seed("seeded-value")
    lab.deploy()
    assert lab.drill("run") == 0
    assert lab.drill("verify") == 1  # the new value is refused still
    entry = lab.entries()[-1]
    assert entry["result"] == "failed" and entry["checks"]["way back"] == "not measured"
    for code in (100, 100, 0):
        lab.deploy()
        assert lab.drill("verify") == code
    assert lab.entries()[-1]["result"] == "passed"


def test_a_verifier_that_cannot_be_asked_is_not_measured(lab):
    lab.seed("seeded-value")
    lab.deploy()
    assert lab.drill("run") == 0
    lab.gateway.status = 500
    assert lab.drill("verify") == 100
    entry = lab.entries()[-1]
    assert entry["result"] == "not measured" and entry["checks"]["rotation"] == "not measured"
    assert lab.current() != "seeded-value"  # no way back on an unproved rotation


def test_nothing_is_rotated_unless_the_old_value_is_accepted(lab, capsys):
    lab.seed("seeded-value")
    assert lab.drill("run") == 100
    assert lab.current() == "seeded-value" and "not rotated" in capsys.readouterr().out
    assert lab.entries()[-1]["checks"]["old value accepted before"] == "not measured"


def test_a_verify_with_no_drill_in_progress_records_nothing(lab, capsys):
    lab.seed("seeded-value")
    assert lab.drill("verify") == 100 and lab.entries() == []
    lab.deploy()
    assert lab.drill("run") == 0
    lab.bao.put(KEY, {"value": "by-hand", "hnx_drill": "made"})
    assert lab.drill("verify") == 100 and [e["result"] for e in lab.entries()] == ["begun"]
    assert "another write" in capsys.readouterr().out


# ------------------------------------------------------------------------------ only its own
@pytest.mark.parametrize(
    ("name", "own"),
    [
        ("drill/x", True),
        ("llm-gateway/key-svc-drill", True),
        ("llm-gateway/key-svc-drill-gateway", True),
        ("llm-gateway/key-svc-orchestrator", False),
        ("llm-gateway/key-svc-drilled", False),
        ("llm-gateway/key-svc-drill-a/b", False),
        ("app/drill/x", False),
    ],
)
def test_which_names_are_a_drill_s_own(name, own):
    assert is_drill_name(name) is own


@pytest.mark.parametrize(
    "name",
    [
        "app/session-key",
        "drill",
        "drilled/x",
        "drill/../app",
        "Drill/x",
        "llm-gateway/key-svc-orchestrator",
        "llm-gateway/key-svc-drilled",
        "llm-gateway/key-svc-drill-a/b",
        "llm-gateway/admin-key",
    ],
)
def test_a_name_outside_the_drill_s_own_is_refused(lab, capsys, name):
    lab.bao.values["secret/app/session-key"] = {"value": "live"}
    assert lab.drill("run", name) == 2
    assert lab.bao.calls == [] and lab.bao.values["secret/app/session-key"] == {"value": "live"}


def test_the_spec_cannot_list_a_live_name(lab, capsys):
    lab.write_spec("app/session-key")
    assert lab.drill("run") == 2 and lab.bao.calls == []
    assert "named drill/" in capsys.readouterr().err


def test_the_names_are_checked_again_whatever_the_loader_let_through(lab):
    spec = dataclasses.replace(load_spec(lab.spec), drill=("app/session-key",))
    with pytest.raises(SeedConfigError, match="only a name under drill/"):
        drill.check_names(["app/session-key"], spec)


def test_a_name_not_in_the_list_and_a_spec_without_a_list_are_refused(lab, capsys):
    lab.spec.write_text(lab.spec.read_text().replace(f'match: "{NAME}"', 'match: "drill/*"'))
    assert lab.drill("run", "drill/other") == 2
    assert "not in the spec's drill" in capsys.readouterr().err
    lab.spec.write_text("secrets_version: " + "1\n")
    assert lab.drill("run") == 2 and "lists no drill" in capsys.readouterr().err
    assert lab.bao.calls == []


@pytest.mark.parametrize(
    "credentials",
    [
        {"holds": [S + NAME]},
        {"holds": [S + NAME], "verifies": ["x"]},
    ],
)
def test_a_name_a_registry_row_uses_is_refused(lab, capsys, credentials):
    lab.row("notify", **{k: [v for v in refs if v != "x"] for k, refs in credentials.items()})
    assert lab.drill("run") == 2 and lab.bao.calls == []
    assert "not the drill's own" in capsys.readouterr().err


def test_a_front_door_secret_of_another_row_is_a_use_too(lab, capsys):
    lab.services["services"]["status-hub"]["front_door"] = {
        "secret": S + NAME,
        "header": "X-Drill-Secret",
    }
    lab.write_registry()
    assert lab.drill("run") == 2 and lab.bao.calls == []


def test_the_drill_s_own_row_and_a_verifier_may_name_it(lab):
    services = lab.services["services"]
    services["drill-client"] = {
        **{
            k: copy.deepcopy(v)
            for k, v in services["orchestrator"].items()
            if k != "status_sources"
        },
        "capability": "drill-client",
        "port": 4999,
        "upstreams": [],
        "credentials": {"holds": [S + NAME]},
    }
    lab.row("llm-gateway", verifies=[S + NAME])
    assert lab.drill("run") == 100  # created


@pytest.mark.parametrize("probe", ["service:other", None])
def test_every_verifier_needs_a_probe_before_anything_is_touched(lab, capsys, probe):
    lab.row("llm-gateway", verifies=[S + NAME])
    if probe:
        lab.write_spec(probe=probe)
    else:
        lab.spec.write_text(lab.spec.read_text().split("probes:")[0])
    assert lab.drill("run") == 2 and lab.bao.calls == []
    assert "needs a probe for every verifier" in capsys.readouterr().err


def test_a_record_that_cannot_be_read_or_written_stops_it_before_the_store(lab, capsys):
    lab.record.write_text("{not json")
    assert lab.drill("run") == 1 and lab.bao.calls == []
    lab.record = lab.dir / "no-such-folder" / "drills.json"
    assert lab.drill("run") == 1 and lab.bao.calls == []


# ------------------------------------------------------------------------------ half-way
@pytest.mark.parametrize(
    ("step", "what"),  # both kinds of fault, not every pair: each case is a drill per request
    [
        ("run", 500),
        ("run", "drop"),
        ("verify", 500),
        ("verify back", "drop"),
        ("verify again", 500),
    ],
)
def test_a_stop_at_any_request_is_cleaned_by_the_next_run(lab, capsys, step, what):
    assert what in FAULTS
    at, reached = 1, True
    while reached:
        lab.seed("start")
        lab.bao.older[KEY], lab.bao.custom[KEY] = [], {}
        lab.record.unlink(missing_ok=True)
        lab.deploy()
        if step != "run":
            assert lab.drill("run") == 0
            lab.deploy()
        for _ in range({"verify back": 1, "verify again": 2}.get(step, 0)):
            assert lab.drill("verify") == 100
            lab.deploy()
        start, hit = len(lab.bao.calls), []

        def fault(method, path, n, at=at, start=start, hit=hit):
            if n - start == at:
                hit.append(path)
                return what

        lab.bao.fault = fault
        lab.drill(step.split()[0])
        lab.bao.fault = None
        reached = bool(hit)
        if lab.record.exists():  # nothing half done is written as passed
            for entry in lab.entries():
                if entry["result"] == "passed":
                    assert all(v["destroyed"] for v in lab.bao.older[KEY])
        capsys.readouterr()
        lab.deploy()  # whatever is current now gets deployed, and a whole drill passes
        assert lab.drill("run") == 0, capsys.readouterr()
        lab.deploy()
        for code in (100, 100, 0):
            assert lab.drill("verify") == code
            lab.deploy()
        assert all(v["destroyed"] for v in lab.bao.older[KEY])
        assert "drill_stage" not in lab.bao.custom[KEY]
        at += 1
    assert at > 4


def test_the_next_run_says_what_it_found_and_cleaned(lab, capsys):
    lab.seed("start")
    lab.bao.values["secret/app/key"] = {"value": "live"}
    lab.bao.put("secret/app/key", {"value": "live-2"})
    lab.deploy()
    assert lab.drill("run") == 0
    lab.deploy()
    capsys.readouterr()
    assert lab.drill("run") == 0
    out = capsys.readouterr().out
    assert "found an unfinished drill at stage rotated" in out
    assert "version(s) 1 destroyed" in out
    assert not lab.bao.older["secret/app/key"][0]["destroyed"]  # never another name's


# ------------------------------------------------------------------------------------ F-06
def test_f_06_needs_the_record_and_reads_it(lab, capsys):
    lab.seed("start")
    lab.bao.created[KEY] = "2026-05-30T00:00:00Z"
    lab.bao.now = "2026-05-30T00:00:00Z"
    with_record = ("--drills", str(lab.record))

    def said(code: int, *extra: str, now: datetime.datetime = NOW) -> str:
        assert lab.audit(*extra, now=now) == code
        out = capsys.readouterr()
        return out.out + out.err

    assert "pass --drills" in said(100)
    assert "there is no drill record" in said(100, *with_record)
    lab.record.write_text("[1]")
    assert "cannot be read" in said(100, *with_record)
    lab.record.unlink()
    lab.deploy()
    lab.whole()
    capsys.readouterr()
    assert "0 finding(s)" in said(0, *with_record)
    later = NOW + datetime.timedelta(days=90)
    assert "0 finding(s)" in said(0, *with_record, now=later)
    assert "more than 90 days ago" in said(1, *with_record, now=later + datetime.timedelta(1))
    entries = lab.entries()

    def rewrite(**change) -> None:
        drill.save_record(lab.record, [*entries[:-1], {**entries[-1], **change}])

    drill.save_record(lab.record, [{**e, "store": "https://other mount secret"} for e in entries])
    assert "of another store" in said(1, *with_record)
    rewrite(checks={**entries[-1]["checks"], "way back": "not measured"})
    assert "no passing drill" in said(1, *with_record)
    rewrite(at="2027-01-01T00:00:00Z")
    assert "cannot be believed" in said(1, *with_record)
    drill.save_record(
        lab.record,
        [*entries, {**entries[-1], "result": "failed", "at": "2026-06-01T00:00:01Z"}],
    )
    assert "the drill failed on 2026-06-01, after its last pass" in said(1, *with_record)


def test_a_record_for_a_spec_without_a_drill_is_not_green(lab, capsys):
    lab.spec.write_text("secrets_version: " + "1\n")
    lab.bao.values["secret/x"] = {"value": "v"}
    assert lab.audit("--drills", str(lab.record)) == 1  # the stored name is stale
    assert "lists no drill" in capsys.readouterr().err


def test_the_record_keeps_the_last_twenty_of_each_name(tmp_path):
    path = tmp_path / "r.json"
    entries = [{"name": "drill/a", "n": i} for i in range(30)] + [{"name": "drill/b", "n": 0}]
    drill.save_record(path, entries)
    kept = drill.load_record(path)
    assert [e["n"] for e in kept if e["name"] == "drill/a"] == list(range(10, 30))
    assert len(kept) == 21 and not list(tmp_path.glob("*.part"))


# -------------------------------------------------------------------- no live secret is drilled
def refused(lab, capsys, needle: str, *args: str) -> None:
    before = dict(lab.bao.values), len(lab.bao.older.get(KEY, []))
    assert lab.drill("run", *args) == 2
    assert needle in capsys.readouterr().err
    assert (lab.bao.values, len(lab.bao.older.get(KEY, []))) == before
    assert not lab.record.exists() or lab.entries() == []


def test_a_row_is_not_the_drill_s_own_for_its_name_alone(lab, capsys):
    lab.seed("live")
    services = lab.services["services"]
    services["drill-query"] = {
        **{
            k: copy.deepcopy(v)
            for k, v in services["orchestrator"].items()
            if k != "status_sources"
        },
        "capability": "drill-query",
        "port": 4998,
        "upstreams": [],
        "auth": "idp",
        "public_hostname": "drill-query.lab.example",
        "front_door": {"secret": S + NAME, "header": "X-Drill-Secret"},
    }
    lab.write_registry()
    refused(lab, capsys, "drill-query, which is not the drill's own")


@pytest.mark.parametrize(
    ("file", "text"),
    [
        ("compose.yml", "env: {TOKEN: '" + S + NAME + "'}\n"),
        ("vars.json", '{"token": "' + S + NAME + '"}\n'),
        (
            "gateway.yml",
            "roles: r.json\nkeys:\n  - {name: a, owner: orchestrator, key: '" + S + NAME + "'}\n",
        ),
        (
            "gateway2.yml",
            "roles: r.json\nadmin_key: " + S + NAME + "\n"
            "keys:\n  - {name: a, owner: drill-client, key: '" + S + NAME + "'}\n",
        ),
    ],
)
def test_a_name_a_file_of_the_site_uses_is_refused(lab, capsys, file, text):
    lab.seed("live")
    (lab.site / file).write_text(text)
    refused(lab, capsys, f"named by the site's own files ({lab.site / file}:")


def test_the_drill_row_s_gateway_key_entry_is_not_a_use_and_the_scan_says_so(lab, capsys):
    (lab.site / "gateway.yml").write_text(
        "roles: r.json\nkeys:\n  - {name: a, owner: drill-client, key: '" + S + NAME + "'}\n"
    )
    assert lab.drill("run") == 100
    assert f"scanned 1 file(s) under {lab.site}" in capsys.readouterr().out


def test_a_gateway_key_needs_its_row_in_drill_rows(lab, capsys):
    name = "llm-gateway/key-svc-drill-gateway"
    lab.spec.write_text(
        lab.spec.read_text().replace(f'"{NAME}"', f'"{name}"').replace("drill/*", "llm-gateway/*")
    )
    assert lab.drill("run") == 2 and lab.bao.calls == []
    assert "drill-gateway is not there" in capsys.readouterr().err


# --------------------------------------------------------- nothing is destroyed unaccepted
def test_a_second_run_before_the_deploy_destroys_nothing(lab, capsys):
    lab.seed("seeded-value")
    lab.deploy()
    assert lab.drill("run") == 0
    for _ in range(2):
        assert lab.drill("run") == 100
    assert not lab.bao.older[KEY][0]["destroyed"]
    assert lab.bao.older[KEY][0]["data"]["value"] == "seeded-value"
    assert "nothing destroyed" in capsys.readouterr().out


@pytest.mark.parametrize("step", ["run", "verify"])
def test_a_name_no_drill_created_is_left_as_it_is(lab, capsys, step):
    lab.bao.values[KEY] = {"value": "live"}
    lab.bao.put(KEY, {"value": "live-2"})
    lab.gateway.accept = {"live-2"}
    assert lab.drill(step) == 2
    assert "no drill created it" in capsys.readouterr().err
    assert lab.current() == "live-2" and not lab.bao.older[KEY][0]["destroyed"]
    assert not lab.bao.custom.get(KEY)


# ------------------------------------------------------------------ F-06 after a failure
def said(lab, capsys, *, now: datetime.datetime = NOW) -> tuple[int, str]:
    capsys.readouterr()
    code = lab.audit("--drills", str(lab.record), now=now)
    out = capsys.readouterr()
    return code, out.out + out.err


def passed_once(lab) -> None:
    lab.seed("start")
    lab.bao.created[KEY] = lab.bao.now = "2026-05-30T00:00:00Z"
    lab.deploy()
    lab.whole()


def test_an_old_value_still_accepted_at_finish_is_a_failure(lab, capsys, monkeypatch):
    passed_once(lab)
    lab.deploy()
    assert lab.drill("run") == 0
    lab.deploy()
    assert lab.drill("verify") == 100
    lab.deploy()
    old = lab.bao.older[KEY][-1]["data"]["value"]
    real = drill.rotate.finish

    def finish(*args, **kwargs):
        lab.gateway.accept.add(old)  # it is served again between the proof and the finish
        return real(*args, **kwargs)

    monkeypatch.setattr(drill.rotate, "finish", finish)
    assert lab.drill("verify") == 1
    assert lab.entries()[-1]["result"] == "failed"
    code, text = said(lab, capsys)
    assert code == 1 and "failed on 2026-06-01, after its last pass" in text


def test_a_store_that_fails_in_the_middle_is_a_failure(lab, capsys):
    passed_once(lab)
    lab.deploy()
    lab.bao.fault = lambda method, path, n: 500 if method == "POST" and "/data/" in path else None
    assert lab.drill("run") == 1
    lab.bao.fault = None
    assert lab.entries()[-1]["result"] == "failed"
    assert "after its last pass" in said(lab, capsys)[1]


def test_after_the_last_pass_is_the_record_s_order_not_the_clock(lab, capsys):
    passed_once(lab)
    early = {**lab.entries()[-1], "result": "failed", "at": "2026-05-01T00:00:00Z"}
    drill.append_entry(lab.record, early)
    code, text = said(lab, capsys)
    assert code == 1 and "failed on 2026-05-01, after its last pass" in text


def test_a_drill_that_began_and_did_not_end_is_not_green_after_a_day(lab, capsys):
    passed_once(lab)
    lab.deploy()
    assert lab.drill("run") == 0
    later = NOW + datetime.timedelta(days=1)
    assert "did not end" not in said(lab, capsys, now=later)[1]
    code, text = said(lab, capsys, now=later + datetime.timedelta(seconds=1))
    assert code == 1 and "a drill that began on 2026-06-01 did not end" in text


# ------------------------------------------------------------------- one record, two drills
def test_an_entry_another_drill_wrote_meanwhile_is_kept(lab, monkeypatch):
    lab.seed("start")
    lab.deploy()
    assert lab.drill("run") == 0
    other = {"name": "drill/other", "result": "failed"}
    real = drill.rotate.try_values

    def try_values(*args):
        drill.append_entry(lab.record, other)  # another drill ends while this one is asking
        return real(*args)

    monkeypatch.setattr(drill.rotate, "try_values", try_values)
    assert lab.drill("verify") == 1  # not deployed: an entry of this drill is written after it
    names = [e["name"] for e in lab.entries()]
    assert names == [NAME, "drill/other", NAME]


def test_writers_at_once_lose_nothing(tmp_path):
    path = tmp_path / "r.json"
    threads = [
        threading.Thread(target=drill.append_entry, args=(path, {"name": f"drill/{i}"}))
        for i in range(16)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(drill.load_record(path)) == 16


# ------------------------------------------------------------------------- a dropped name
def test_a_name_dropped_from_the_list_is_reported_with_and_without_the_record(lab, capsys):
    passed_once(lab)
    lab.spec.write_text("secrets_version: " + "1\n")
    code, text = said(lab, capsys)
    assert code == 1 and "no longer listed in drill: (list it again" in text
    assert lab.audit() == 1
    assert "was made by a drill and is no longer listed" in capsys.readouterr().out


# ------------------------------------------------------- the scan reads everything it counts
REF_LINE = "TOKEN=" + S + NAME + "\n"


@pytest.mark.parametrize(
    ("file", "data"),
    [
        (".env", REF_LINE.encode()),
        ("deploy.sh", ("hnx_secret " + S + NAME + "\n").encode()),
        ("job.py", ('KEY = "' + S + NAME + '"\n').encode()),
        ("latin.yml", b"# gr\xfc\xdfe\na: " + (S + NAME).encode() + b"\n"),
        ("wide.yml", ("a: " + S + NAME + "\n").encode("utf-16")),
        ("block.yml", ("run: |\n  # " + S + NAME + "\n  true\n").encode()),
        ("Makefile", REF_LINE.encode()),
    ],
)
def test_every_file_under_the_site_is_read_whatever_it_is(lab, capsys, file, data):
    lab.seed("live")
    (lab.site / file).write_bytes(data)
    refused(lab, capsys, f"named by the site's own files ({lab.site / file}:")


def test_a_linked_folder_is_followed_and_a_loop_ends(lab, capsys):
    lab.seed("live")
    other = lab.dir / "elsewhere"
    other.mkdir()
    (other / "app.env").write_text(REF_LINE)
    (other / "back").symlink_to(lab.site)
    (lab.site / "linked").symlink_to(other)
    refused(lab, capsys, f"{lab.site / 'linked' / 'app.env'}:1")


@pytest.mark.parametrize("how", ["mode 000 file", "mode 000 folder", "dangling link"])
def test_what_cannot_be_read_is_refused_not_passed_over(lab, capsys, how):
    lab.seed("live")
    path = lab.site / "x.yml"
    if how == "dangling link":
        path.symlink_to(lab.dir / "gone")
    elif how == "mode 000 file":
        path.write_text("a: 1\n")
        path.chmod(0)
    else:
        path.mkdir()
        path.chmod(0)
    try:
        refused(lab, capsys, f"--site: {path} cannot be read")
    finally:
        if not path.is_symlink():
            path.chmod(0o700)


def test_a_drill_says_which_rows_it_treats_as_its_own(lab, capsys):
    assert lab.drill("run") == 100
    assert "drill's own (the spec's drill_rows:): drill-client" in capsys.readouterr().out


# ------------------------------------------------------------ a store that fails at once
@pytest.mark.parametrize("at", [1, 2, 3, 4])
def test_a_store_error_before_the_drill_starts_is_recorded_as_failed(lab, capsys, at):
    passed_once(lab)
    lab.deploy()
    start = len(lab.bao.calls)
    lab.bao.fault = lambda method, path, n: 500 if n - start == at else None
    assert lab.drill("run") == 1
    lab.bao.fault = None
    assert lab.entries()[-1]["result"] == "failed"
    assert "after its last pass" in said(lab, capsys)[1]
