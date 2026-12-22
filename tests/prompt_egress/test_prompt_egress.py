# SPDX-License-Identifier: Apache-2.0
"""The prompt check: what it refuses, that it fails closed, and that nothing it emits holds a value.

Secret-shaped values are built here from pieces, so no such literal sits in the repository.
"""

import hashlib
import io
import json
from datetime import UTC, datetime

import pytest

from homelabnext import cli
from homelabnext import prompt_egress as pe

CLEAN = (
    "Researchers described a campaign exploiting CVE-2025-12345 in a web gateway. The operators\n"
    "staged tools on 198.51.100.7 and 203.0.113.9 and used the domain updates.example.com.\n"
    "Defenders should patch and review authentication logs.\n"
)


def _token() -> str:
    return "ghp" + "_" + "Ab1Cd2Ef3Gh4" + "Ij5Kl6Mn7Op8" + "Qr9St0Uv1Wx2"


def _aws() -> str:
    return "AK" + "IA" + "QWERTYUIOPASDFGH"


def _key() -> str:
    head = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
    foot = "-----END " + "RSA PRIVATE" + " KEY-----"
    return f"{head}\n" + "MIIEowIBAAKCAQEA" * 4 + f"\n{foot}"


def _jwt() -> str:
    seg = "eyJhbGciOiJIUzI1NiJ9"
    return ".".join([seg, "eyJzdWIiOiJ0ZXN0LXVzZXIifQ", "c2lnbmF0dXJlLXZhbHVlLWhlcmU"])


def _secret_line() -> str:
    return "db_" + "password" + "=" + "Zq8" + "xK2mVp9Lr4Tn"


def _v4(*octets: int) -> str:
    return ".".join(str(o) for o in octets)


def _private_addr() -> str:
    return _v4(10, 20, 30, 40)


def _logs(n: int = 25) -> str:
    return "\n".join(
        f"2025-03-01T10:{i % 60:02d}:00Z host-a sshd[{100 + i}]: connection closed"
        for i in range(n)
    )


def _classes(prompt, settings=None):
    return set(pe.check(prompt, settings).classes)


def test_clean_public_article_passes():
    v = pe.check(CLEAN)
    assert v.verdict == pe.ALLOWED and v.classes == {}


@pytest.mark.parametrize(
    ("make", "cls"),
    [
        (_key, "private-key"),
        (_jwt, "jwt"),
        (_token, "token"),
        (_aws, "token"),
        (_secret_line, "secret"),
        (_private_addr, "private-address"),
    ],
)
def test_each_class_refuses_on_its_own(make, cls):
    v = pe.check(CLEAN + "note: " + make() + "\n")
    assert v.refused and cls in v.classes
    assert v.classes[cls]["count"] >= 1


def test_planted_token_is_refused():
    assert pe.check(f"please summarise {_token()} for me").verdict == pe.REFUSED


def test_raw_log_is_refused_by_count_and_by_share():
    v = pe.check(_logs(25))
    assert v.refused and set(v.classes) == {"raw-log"}
    s = pe.Settings(raw_log_max_lines=500, raw_log_max_share=0.5, raw_log_share_min_lines=5)
    assert "raw-log" in _classes(_logs(8), s)  # all lines log-shaped: the share trips
    assert "raw-log" not in _classes(CLEAN + _logs(2), s)


def test_log_shapes():
    syslog = "\n".join(f"Mar  1 10:00:{i:02d} host-a sshd[9]: ok" for i in range(25))
    js = "\n".join(f'{{"time": "x", "msg": "m{i}"}}' for i in range(25))
    kv = "\n".join(f"a=1 b=2 c=3 d=4 n={i}" for i in range(25))
    for body in (syslog, js, kv):
        assert _classes(body) == {"raw-log"}


def test_one_log_line_in_an_article_passes():
    assert pe.check(CLEAN + _logs(1) + "\n").verdict == pe.ALLOWED


def test_private_addresses_refused_documentation_and_public_pass():
    for addr in (
        _v4(192, 168, 1, 5),
        _v4(172, 16, 4, 4),
        _v4(100, 64, 1, 1),
        _v4(169, 254, 1, 1),
        _private_addr(),
    ):
        assert "private-address" in _classes(f"host at {addr} failed")
    assert "private-address" in _classes(
        "see " + ":".join(["fd12", "3456", "789a", "", "1"]) + " for it"
    )
    for addr in ("192.0.2.1", "198.51.100.5", "203.0.113.8", "8.8.8.8", "2001:db8::1"):
        assert pe.check(f"indicator {addr} seen").verdict == pe.ALLOWED, addr


def test_denylist_refuses_and_the_term_is_never_echoed():
    term = "quartz-" + "harbor-gw"
    s = pe.Settings(denylist=(term,))
    v = pe.check(f"the {term} box is down", s)
    assert set(v.classes) == {"denylist"}
    blob = json.dumps(v.record()).encode()
    assert term.encode() not in blob


def test_denylist_file(tmp_path):
    term = "quartz-" + "harbor-gw"
    f = tmp_path / "deny.txt"
    f.write_text(f"# comment\n{term}\n")
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"denylist_file": str(f)}))
    assert _classes(f"the {term} box", pe.Settings.load(p)) == {"denylist"}


def test_unscannable_inputs_are_refused():
    assert "unscannable" in _classes(b"\xff\xfe\x00bad")
    assert "unscannable" in _classes("x" * 50, pe.Settings(max_bytes=10))


def test_unreadable_settings_refuse(tmp_path):
    with pytest.raises(pe.SettingsError):
        pe.Settings.load(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(pe.SettingsError):
        pe.Settings.load(bad)
    bad.write_text(json.dumps({"mode": "off"}))
    with pytest.raises(pe.SettingsError):
        pe.Settings.load(bad)
    bad.write_text(json.dumps({"colour": "red"}))
    with pytest.raises(pe.SettingsError):
        pe.Settings.load(bad)


def test_exception_in_a_detector_refuses(monkeypatch):
    def boom(text, settings, starts):
        raise RuntimeError(f"leaked {text}")

    monkeypatch.setattr(pe, "DETECTORS", (boom,))
    v = pe.check("harmless text")
    assert v.refused and set(v.classes) == {"error"}
    assert "harmless" not in json.dumps(v.record())


def test_bad_settings_object_refuses():
    v = pe.check("text", settings="not settings")  # type: ignore[arg-type]
    assert v.refused and "error" in v.classes


def test_output_and_record_never_hold_the_value():
    planted = [_token(), _aws(), _key(), _jwt(), _secret_line(), _private_addr()]
    prompt = "\n".join([*planted, CLEAN])
    v = pe.check(prompt)
    assert v.refused
    blob = json.dumps(v.record(caller="m/j", provider="p", model="m")).encode()
    for value in planted:
        for piece in (value, value.split("=")[-1], value.splitlines()[-1]):
            assert piece.encode() not in blob
    rec = v.record()
    assert rec["sha256"] == hashlib.sha256(prompt.encode()).hexdigest()
    assert rec["size"] == len(prompt.encode())
    assert set(rec) == {
        "time",
        "caller",
        "destination",
        "sha256",
        "size",
        "verdict",
        "mode",
        "classes",
        "checked",
        "rule_version",
        "release_id",
    }


def test_line_numbers_are_reported():
    v = pe.check(f"one\ntwo\nkey {_token()}\nfour\n")
    assert v.classes["token"]["lines"] == [3]


def test_allow_entry_lets_exactly_that_value_through():
    s = pe.Settings(allow=(_token(),))
    assert pe.check(f"example {_token()} in an article", s).verdict == pe.ALLOWED
    other = _token()[:-1] + "Z"
    assert pe.check(f"example {other}", s).refused
    a = pe.Settings(allow=(_v4(192, 168, 1, 5),))
    assert pe.check(f"at {_v4(192, 168, 1, 5)} only", a).verdict == pe.ALLOWED
    assert pe.check(f"at {_v4(192, 168, 1, 6)} only", a).refused


def test_observe_reports_the_same_classes_and_marks_it():
    prompt = f"{_token()} and {_private_addr()}"
    enforce = pe.check(prompt)
    observe = pe.check(prompt, pe.Settings(mode="observe"))
    assert enforce.verdict == pe.REFUSED and observe.verdict == pe.OBSERVED
    assert observe.classes == enforce.classes
    assert observe.record()["mode"] == "observe"
    assert pe.check(CLEAN, pe.Settings(mode="observe")).verdict == pe.ALLOWED


def test_same_input_same_verdict():
    assert pe.check(f"a {_token()}") == pe.check(f"a {_token()}")


def test_record_clock_is_injectable():
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert pe.check("x").record(now=now)["time"] == "2026-01-02T03:04:05+00:00"


# ------------------------------------------------------------------ the command
def _run(monkeypatch, capsys, stdin: bytes, *args):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin)))
    code = cli.main(["prompt-check", "scan", *args])
    return code, capsys.readouterr().out


def test_command_exit_codes_and_json(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, CLEAN.encode(), "--caller", "mod/job")
    assert code == 0 and json.loads(out)["verdict"] == "allowed"
    assert json.loads(out)["caller"] == "mod/job"
    code, out = _run(monkeypatch, capsys, _token().encode())
    assert code == 3 and json.loads(out)["verdict"] == "refused"
    assert _token() not in out


def test_command_refuses_on_unreadable_settings(monkeypatch, capsys, tmp_path):
    code, out = _run(monkeypatch, capsys, CLEAN.encode(), "--settings", str(tmp_path / "none"))
    assert code == 3 and "error" in json.loads(out)["classes"]


def test_command_refuses_invalid_utf8(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, b"\xff\xfe")
    assert code == 3 and "unscannable" in json.loads(out)["classes"]


def test_command_observe_exits_zero(monkeypatch, capsys, tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"mode": "observe"}))
    code, out = _run(monkeypatch, capsys, _token().encode(), "--settings", str(p))
    assert code == 0 and json.loads(out)["verdict"] == "observed"


def test_command_is_registered():
    assert "prompt-check" in cli.COMMANDS


def test_observe_mode_does_not_block_what_it_could_not_read_but_never_calls_it_clean():
    for prompt, settings, cls in (
        (b"\xff\xfe\x00", pe.Settings(mode="observe"), "unscannable"),
        ("x" * 50, pe.Settings(mode="observe", max_bytes=10), "unscannable"),
    ):
        v = pe.check(prompt, settings)
        assert v.verdict == pe.OBSERVED and not v.refused and v.checked is False
        assert set(v.classes) == {cls}
    enforce = pe.check(b"\xff\xfe\x00", pe.Settings(mode="enforce"))
    assert enforce.refused and enforce.checked is False
    assert pe.check(CLEAN, pe.Settings(mode="observe")).checked is True


def test_observe_mode_fault_is_recorded_as_not_checked(monkeypatch):
    def boom(text, settings, starts):
        raise RuntimeError(f"leaked {text}")

    monkeypatch.setattr(pe, "DETECTORS", (boom,))
    v = pe.check("harmless text", pe.Settings(mode="observe"))
    assert v.verdict == pe.OBSERVED and v.checked is False and set(v.classes) == {"error"}
    assert "harmless" not in json.dumps(v.record())
