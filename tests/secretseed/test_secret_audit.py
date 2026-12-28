# SPDX-License-Identifier: Apache-2.0
"""``hnx secrets audit`` (ADR-0045 decisions 4, 10 and 11) against the fake store: metadata
only, one value under two names, and "could not measure" never a pass."""

from __future__ import annotations

import datetime
import io
import sys
import textwrap
from pathlib import Path

import pytest

from homelabnext.secretseed import ValueStore, cli

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_secret_seed import FakeStore

TOKEN = "fake-operator-token"
NOW = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)
FRESH = "2026-05-20T00:00:00.000000000Z"
S = "secret" + ":"
SHARED = "-".join(["marked", "shared", "value"])

SPEC = textwrap.dedent(
    """\
    rules:
      - {match: "app/*", kind: token}
      - {match: "local/*", kind: token, local_only: true, why: "stays"}
      - {match: "admin/*", kind: token, broad: true, max_age: 30d}
      - {match: "cloud/*", kind: external, how: "the console"}
    exceptions:
      - {match: "admin/*", why: "read at start", permanent: true}
    """
)


class Lab:
    def __init__(self, tmp_path: Path, bao: FakeStore, names: list[str]):
        self.bao = bao
        self.spec = tmp_path / "secrets.yml"
        self.spec.write_text("secrets_version: " + "1\n" + SPEC)
        self.files = tmp_path / "site.yml"
        self.name(names)

    def name(self, names: list[str]) -> None:
        refs = "".join(f"  - {S}{n}\n" for n in names)
        self.files.write_text("site_version: 1\nrefs:\n" + refs)

    def store(self, name: str, value: str, created: str = FRESH) -> None:
        self.bao.values[f"secret/{name}"] = {"value": value}
        self.bao.created[f"secret/{name}"] = created

    def metadata(self, spec: Path | None = None) -> int:
        args = ["audit", "--metadata", str(self.files), "--spec", str(spec or self.spec)]
        return cli.main(args, now=NOW)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    with FakeStore(tokens=(TOKEN,)) as bao:
        monkeypatch.setenv("BAO_ADDR", bao.url)
        monkeypatch.setenv("BAO_TOKEN", TOKEN)
        made = Lab(tmp_path, bao, ["app/key", "cloud/api/key"])
        made.store("app/key", SHARED)
        made.store("cloud/api/key", "another-value")
        yield made


# ------------------------------------------------------------------------------ metadata
def test_a_lab_in_order_passes_and_no_value_is_read(lab, capsys):
    lab.bao.no_data.add(TOKEN)  # the store refuses this token every value
    assert lab.metadata() == 0
    assert "2 stored name(s); 0 finding(s)" in capsys.readouterr().out
    assert not [c for c in lab.bao.calls if "/data/" in c[1] or c[0] == "POST"]


def test_each_thing_wrong_is_reported_by_name_without_reading_a_value(lab, capsys):
    lab.bao.no_data.add(TOKEN)
    names = ["app/old", "app/at-the-limit", "cloud/old", "cloud/young", "local/old"]
    names += ["admin/key", "app/open", "app/gone"]
    lab.name(["app/key", "cloud/api/key", *names])
    lab.store("app/old", SHARED, "2026-03-01T00:00:00Z")  # a token: 90 days
    lab.store("app/at-the-limit", SHARED, "2026-03-03T00:00:00Z")  # 90 days to the second
    lab.store("cloud/old", SHARED, "2025-05-31T00:00:00Z")  # external: 365 days
    lab.store("cloud/young", SHARED, "2025-06-02T00:00:00Z")
    lab.store("local/old", SHARED, "2026-01-01T00:00:00Z")  # local_only: 365 days
    lab.store("admin/key", SHARED, "2026-04-01T00:00:00Z")  # its rule: 30 days
    lab.bao.put("secret/app/open", {"value": SHARED})
    lab.store("app/open", SHARED)
    lab.bao.put("secret/app/open", {"value": SHARED})
    lab.bao.created["secret/app/open"] = FRESH
    lab.store("app/gone", SHARED)
    lab.bao.deleted.add("secret/app/gone")
    lab.store("app/nobody-names-it", SHARED)
    lab.store("Odd Name", SHARED)
    assert lab.metadata() == 1
    out = capsys.readouterr().out
    lines = out.splitlines()

    def about(name: str) -> str:
        return "\n".join(x for x in lines if x.startswith(name))

    assert "past its rotate-by" in about(S + "app/old")
    assert "past its rotate-by" in about(S + "cloud/old")
    assert "permanent exception 'admin/*'" in about(S + "admin/key")
    assert "unfinished rotation" in about(S + "app/open")
    assert "deleted" in about(S + "app/gone")
    assert "stale" in about(S + "app/nobody-names-it")
    assert "stale" in about("'Odd Name'")
    for name in ("app/at-the-limit", "cloud/young", "local/old", "app/key"):
        assert not about(S + name), name
    assert "7 finding(s)" in out and SHARED not in out
    assert not [c for c in lab.bao.calls if "/data/" in c[1]]


def test_a_named_secret_with_no_owner_is_unowned(lab, capsys):
    other = lab.files.parent / "other.yml"
    other.write_text(f"key: {S}app/loose\n")
    lab.store("app/loose", SHARED)
    args = ["audit", "--metadata", str(lab.files), str(other), "--spec", str(lab.spec)]
    assert cli.main(args, now=NOW) == 1
    assert f"{S}app/loose is unowned" in capsys.readouterr().out


def test_an_expired_transitional_exception_fails_and_one_ending_today_does_not(lab, capsys):
    for expires, code in (("2026-06-01", 0), ("2026-05-31", 1)):
        spec = lab.files.parent / "with.yml"
        spec.write_text(
            lab.spec.read_text()
            + f'  - {{match: "app/*", why: "w", expires: "{expires}", replaced_by: "r"}}\n'
        )
        assert lab.metadata(spec) == code, expires
    assert "expired on 2026-05-31" in capsys.readouterr().out


def test_a_name_in_the_files_that_needs_rotation_under_an_exception_is_reported(lab, capsys):
    spec = lab.files.parent / "loose.yml"
    spec.write_text(
        "secrets_version: " + "1\nrules:\n  - {match: 'app/*', max_age: 30d}\n"
        "  - {match: '*'}\nexceptions:\n  - {match: 'app/*', why: w, permanent: true}\n"
    )
    assert lab.metadata(spec) == 0


@pytest.mark.parametrize("what", [500, 403, "drop", "short", "garbled"])
@pytest.mark.parametrize("at", ["?list=true", "/metadata/app/key"])
def test_what_cannot_be_read_is_exit_100(lab, capsys, what, at):
    lab.bao.fault = lambda method, path, n: what if at in path else None
    assert lab.metadata() == 100
    out = capsys.readouterr()
    assert "could not measure" in out.err and SHARED not in out.out + out.err


def test_a_store_that_is_down_or_empty_is_not_a_pass(lab, capsys, monkeypatch):
    lab.bao.values.clear()
    assert lab.metadata() == 100
    assert "wrong mount" in capsys.readouterr().err
    with FakeStore() as gone:
        monkeypatch.setenv("BAO_ADDR", gone.url)
    assert lab.metadata() == 100


def test_a_finding_stays_a_finding_when_something_else_cannot_be_read(lab, capsys):
    lab.store("app/nobody-names-it", SHARED)
    lab.bao.fault = lambda method, path, n: 403 if "/metadata/app/key" in path else None
    assert lab.metadata() == 1
    assert "could not measure" in capsys.readouterr().err


def test_a_folder_that_is_refused_is_exit_100(lab, capsys):
    lab.bao.fault = lambda method, path, n: 403 if path.endswith("cloud?list=true") else None
    lab.bao.fault = lambda method, path, n: 403 if "/cloud/" in path and "list" in path else None
    assert lab.metadata() == 100


def test_metadata_needs_the_files(lab, capsys):
    assert cli.main(["audit", "--metadata", "--spec", str(lab.spec)], now=NOW) == 2


def test_the_two_checks_are_two_switches(lab, capsys):
    for args in (["audit"], ["audit", "--metadata", "--values"]):
        with pytest.raises(SystemExit):
            cli.main(args, now=NOW)


# ------------------------------------------------------------------------------ values
class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def values(monkeypatch, answer: str = "y") -> int:
    monkeypatch.setattr(sys, "stdin", Terminal(answer + "\n"))
    return cli.main(["audit", "--values"], now=NOW)


def test_one_value_under_two_names_is_reported_by_name_only(lab, capsys, monkeypatch, tmp_path):
    lab.store("cloud/copy", SHARED + "\n")
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert values(monkeypatch) == 1
    out = capsys.readouterr()
    assert f"one value under 2 names: {S}app/key, {S}cloud/copy" in out.out
    assert "READS EVERY VALUE" in out.err and SHARED not in out.out + out.err
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
    assert not [c for c in lab.bao.calls if c[0] == "POST" or SHARED in c[1]]


def test_different_values_pass_and_the_key_is_new_each_run(lab, capsys, monkeypatch):
    keys = []
    real = cli.audit.hmac.new
    monkeypatch.setattr(cli.audit.hmac, "new", lambda k, *a: keys.append(k) or real(k, *a))
    assert values(monkeypatch) == 0
    assert values(monkeypatch) == 0
    assert len(set(keys)) == 2 and all(len(k) == 32 for k in keys)
    out = capsys.readouterr()
    assert not any(k.hex() in out.out + out.err for k in keys)


def test_values_runs_only_at_a_terminal_after_a_yes(lab, capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("y\n"))
    assert cli.main(["audit", "--values"], now=NOW) == 2
    for answer in ("", "n", "yess"):
        assert values(monkeypatch, answer) == 2
    assert not lab.bao.calls


@pytest.mark.parametrize("what", [500, 403, "drop", "short", "garbled"])
def test_a_value_that_cannot_be_read_is_exit_100_and_shows_nothing(lab, capsys, monkeypatch, what):
    lab.bao.fault = lambda method, path, n: what if "/data/app/key" in path else None
    assert values(monkeypatch) == 100
    out = capsys.readouterr()
    assert SHARED not in out.out + out.err


def test_a_name_without_the_field_is_not_a_pass_and_a_deleted_one_is_skipped(
    lab, capsys, monkeypatch
):
    lab.store("app/gone", SHARED)
    lab.bao.deleted.add("secret/app/gone")
    assert values(monkeypatch) == 0
    lab.bao.values["secret/app/other"] = {"token": SHARED}
    assert values(monkeypatch) == 100
    assert SHARED not in capsys.readouterr().err


def test_a_name_the_files_hold_and_the_store_does_not_is_reported(lab, capsys):
    lab.name(["app/key", "cloud/api/key", "app/never-seeded"])
    assert lab.metadata() == 1
    assert f"{S}app/never-seeded is named by the files and not in the store" in (
        capsys.readouterr().out
    )


def test_a_time_in_the_future_is_reported(lab, capsys):
    lab.store("app/key", SHARED, "2027-01-01T00:00:00Z")
    assert lab.metadata() == 1
    assert "in the future" in capsys.readouterr().out


def test_every_older_version_is_an_unfinished_rotation(lab, capsys):
    key = "secret/app/key"
    lab.bao.put(key, {"value": "second"})
    lab.bao.put(key, {"value": "third"})
    lab.bao.older[key][1].update(destroyed=True, data=None)  # only the oldest is left
    assert lab.metadata() == 1
    assert "old version(s) 1 still readable" in capsys.readouterr().out


def test_a_value_written_back_keeps_the_age_of_the_value(lab, capsys):
    key = "secret/app/key"
    lab.bao.custom[key] = {"value_dates": "1=2025-01-01T00:00:00Z"}
    assert lab.metadata() == 1
    assert "past its rotate-by date: its value is from 2025-01-01" in capsys.readouterr().out
    lab.bao.custom[key] = {"value_dates": "7=2025-01-01T00:00:00Z"}  # about another version
    assert lab.metadata() == 0


def test_the_gateway_s_admin_key_is_not_stale(lab, capsys):
    lab.store("llm-gateway/admin-key", "x-admin")
    assert lab.metadata() == 0, capsys.readouterr().out


@pytest.mark.parametrize("which", ["--metadata", "--values"])
def test_a_mount_that_lists_nothing_is_not_a_pass(lab, capsys, monkeypatch, which):
    lab.bao.values.clear()
    monkeypatch.setattr(sys, "stdin", _Terminal("y\n"))
    args = ["audit", which]
    if which == "--metadata":
        args += [str(lab.files), "--spec", str(lab.spec)]
    assert cli.main(args, now=NOW) == 100
    assert "lists no name" in capsys.readouterr().err


def test_values_asks_where_it_is_seen_and_survives_an_interrupt(lab, capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Terminal("y\n"))
    cli.main(["audit", "--values"], now=NOW)
    out = capsys.readouterr()  # the question is not in the output a redirect takes
    assert "read them?" in out.err and "read them?" not in out.out
    monkeypatch.setattr(sys, "stdin", _Terminal("y\n"))

    def stop(*args, **kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(ValueStore, "fields", stop)
    assert cli.main(["audit", "--values"], now=NOW) == 130
    out = capsys.readouterr()
    assert "interrupted; nothing was judged" in out.err and SHARED not in out.out + out.err


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True
