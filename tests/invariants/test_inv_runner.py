# SPDX-License-Identifier: Apache-2.0
import datetime as dt
import json
import os
import re
import threading

import pytest

from homelabnext.invariants import (
    Check,
    CheckResult,
    Context,
    Registry,
    Ring,
    default_registry,
    diff_state,
    load_directory,
    load_entry_points,
    overall_exit,
    page_changes,
    run_criteria,
    standing_body,
)
from homelabnext.invariants.__main__ import main as inv_main
from homelabnext.invariants.runner import (
    EVIDENCE_MAX,
    PAGE_MAX_BYTES,
    clip_evidence,
    metrics_text,
    page_body,
    write_metrics,
)

T0 = dt.datetime(2026, 1, 1, 12, 0, tzinfo=dt.UTC)


def crit(id_, cmd, **kw):
    return {
        "id": id_,
        "statement": "s" * 12,
        "evidence": "auto",
        "observable": cmd,
        "expected": "exit 0",
        "remediation": "fix it properly",
        **kw,
    }


def run(criteria, tmp_path, **kw):
    return run_criteria(
        criteria, Context(tmp_path), kw.pop("registry", None), clock=lambda: T0, **kw
    )


@pytest.mark.parametrize(
    "cmd, status",
    [
        ("exit 0", "pass"),
        ("exit 1", "fail"),
        ("exit 2", "fail"),
        ("exit 99", "fail"),
        ("exit 100", "error"),
        ("exit 127", "error"),
        ("echo boom; exit 101", "error"),
    ],
)
def test_exit_code_semantics(tmp_path, cmd, status):
    doc = run([crit("F-01", cmd)], tmp_path)
    assert doc["results"]["F-01"]["status"] == status


def test_timeout_is_error_not_fail(tmp_path):
    doc = run([crit("F-01", "sleep 5", timeout=1)], tmp_path)
    assert doc["results"]["F-01"]["status"] == "error"
    assert "timeout" in doc["results"]["F-01"]["evidence"]


def test_expect_regex_must_match_output(tmp_path):
    ok = run([crit("F-01", "echo count=3", expect_regex=r"count=\d")], tmp_path)
    bad = run([crit("F-01", "echo nothing", expect_regex=r"count=\d")], tmp_path)
    assert ok["results"]["F-01"]["status"] == "pass"
    assert bad["results"]["F-01"]["status"] == "fail"


def test_overall_exit_precedence(tmp_path):
    p = run([crit("F-01", "exit 0")], tmp_path)
    e = run([crit("F-01", "exit 0"), crit("F-02", "exit 100")], tmp_path)
    f = run([crit("F-01", "exit 100"), crit("F-02", "exit 1")], tmp_path)
    assert (overall_exit(p), overall_exit(e), overall_exit(f)) == (0, 100, 1)


def test_only_merges_and_fast_skips_slow(tmp_path):
    cs = [crit("F-01", "exit 0"), crit("F-02", "exit 1", slow=True)]
    first = run(cs, tmp_path)
    assert set(first["results"]) == {"F-01", "F-02"}
    fast = run(cs, tmp_path, fast=True)
    assert set(fast["results"]) == {"F-01"}
    only = run(cs, tmp_path, only={"F-01"}, previous=first)
    assert set(only["results"]) == {"F-01", "F-02"}  # F-02 carried over


def test_checked_at_only_advances_on_change(tmp_path):
    cs = [crit("F-01", "echo same")]
    a = run_criteria(cs, Context(tmp_path), clock=lambda: T0)
    later = T0 + dt.timedelta(hours=3)
    b = run_criteria(cs, Context(tmp_path), clock=lambda: later, previous=a, only={"F-01"})
    assert b["results"]["F-01"]["checked_at"] == a["results"]["F-01"]["checked_at"]
    c = run_criteria(
        [crit("F-01", "echo different")],
        Context(tmp_path),
        clock=lambda: later,
        previous=b,
        only={"F-01"},
    )
    assert c["results"]["F-01"]["checked_at"] != a["results"]["F-01"]["checked_at"]


# ---- paging ---------------------------------------------------------------------------------


class Sender:
    def __init__(self):
        self.sent = []

    def __call__(self, title, body):
        self.sent.append((title, body))


def doc_of(**statuses):
    return {
        "results": {
            k.replace("_", "-"): {"status": v, "evidence": f"ev {k}"} for k, v in statuses.items()
        }
    }


def test_newly_red_pages_once_standing_set_never_repages(tmp_path):
    st, s = tmp_path / "state.json", Sender()
    page_changes(doc_of(F_01="pass", F_02="pass"), st, s)
    assert s.sent == []
    page_changes(doc_of(F_01="fail", F_02="pass"), st, s)
    assert len(s.sent) == 1 and "F-01" in s.sent[0][1] and "F-02" not in s.sent[0][1]
    for _ in range(3):  # still red: silence
        page_changes(doc_of(F_01="fail", F_02="pass"), st, s)
    assert len(s.sent) == 1
    page_changes(
        doc_of(F_01="error", F_02="pass"), st, s
    )  # fail -> error is still the standing set
    assert len(s.sent) == 1
    page_changes(doc_of(F_01="pass", F_02="pass"), st, s)  # recovery announced once
    assert [t for t, _ in s.sent] == ["Invariant newly broken", "Invariant recovered"]
    page_changes(doc_of(F_01="pass", F_02="pass"), st, s)
    assert len(s.sent) == 2


def test_two_new_reds_are_one_message(tmp_path):
    s = Sender()
    page_changes(doc_of(F_01="fail", F_02="error"), tmp_path / "s.json", s)
    assert len(s.sent) == 1 and "F-01" in s.sent[0][1] and "F-02" in s.sent[0][1]


def _routed_run(tmp_path, criteria, *, name="run"):
    """``hnx invariants run`` of ``criteria`` ({id: (command, route or None)}) with a notify command
    that records each message it is given; returns the messages of this run."""
    reg = tmp_path / "invariants.yml"
    entries = []
    for cid, (command, route) in criteria.items():
        entry = {
            "id": cid,
            "statement": f"statement of {cid}",
            "evidence": "auto",
            "observable": command,
            "expected": "exit 0",
            "remediation": "repair the thing",
        }
        entries.append(entry if route is None else {**entry, "route": route})
    reg.write_text(json.dumps({"criteria": entries}))
    log = tmp_path / f"{name}.log"
    notify = tmp_path / f"{name}.sh"
    notify.write_text(f'#!/bin/sh\nprintf "%s\\n%s\\n\\0" "$1" "$2" >> "{log}"\n')
    notify.chmod(0o755)
    args = ["run", str(reg), "--state", str(tmp_path / "state.json"), "--notify-cmd", str(notify)]
    inv_main([*args, "--notify-ceiling", "red", "--standing-after-h", "0"])
    return [m for m in log.read_text().split("\0") if m] if log.exists() else []


def test_a_seat_criterion_is_never_put_into_a_message(tmp_path):
    mixed = {"F-01": ("exit 1", "phone"), "F-02": ("exit 1", "seat"), "F-03": ("exit 100", "seat")}
    first = _routed_run(tmp_path, mixed)
    assert [m.splitlines()[0] for m in first] == ["Invariant newly broken", "Invariants still red"]
    assert all("F-01" in m and "F-02" not in m and "F-03" not in m for m in first)
    doc = json.loads((tmp_path / "invariants.results.json").read_text())["results"]
    assert [doc[i]["status"] for i in ("F-01", "F-02", "F-03")] == ["fail", "fail", "error"]
    # all recover: only the phone one is announced
    green = {i: ("true", route) for i, (_, route) in mixed.items()}
    recovered = _routed_run(tmp_path, green, name="green")
    assert recovered == ["Invariant recovered\nF-01 recovered\n"]


def test_only_seat_reds_send_nothing(tmp_path):
    seat = {"F-02": ("exit 1", "seat"), "F-03": ("exit 100", "seat")}
    assert _routed_run(tmp_path, seat) == []
    assert _routed_run(tmp_path, dict.fromkeys(seat, ("true", "seat")), name="green") == []


def test_a_register_without_route_pages_every_criterion(tmp_path):
    sent = _routed_run(tmp_path, {"F-01": ("exit 1", None), "F-02": ("exit 100", None)})
    assert [m.splitlines()[0] for m in sent] == ["Invariant newly broken", "Invariants still red"]
    assert all("F-01" in m and "F-02" in m for m in sent)


@pytest.mark.parametrize("bad", ["sear", "", None])
def test_an_unknown_route_refuses_the_register(tmp_path, bad):
    reg = tmp_path / "invariants.yml"
    entry = {"id": "F-01", "statement": "s" * 12, "evidence": "auto", "observable": "true"}
    entry |= {"expected": "exit 0", "remediation": "x" * 12, "route": bad}
    reg.write_text(json.dumps({"criteria": [entry]}))
    assert inv_main(["run", str(reg), "--no-notify"]) == 2


def test_baseline_records_without_paging(tmp_path):
    st, s = tmp_path / "s.json", Sender()
    page_changes(doc_of(F_01="fail"), st, s, baseline=True)
    page_changes(doc_of(F_01="fail"), st, s)
    assert s.sent == []  # adopted red is standing, not new


# ---- the criteria that ring: a channel of their own -------------------------------------------


class Two:
    """Runs of page_changes with a quiet and a ringing sender; a refused one raises."""

    def __init__(self, tmp_path, ids=("F-01", "F-02"), channel="loud"):
        self.state, self.ids, self.channel = tmp_path / "state.json", ids, channel
        self.told, self.refused = tmp_path / "state.json.ring", set()

    def run(self, ring=True, **kw):
        sent = []

        def sender(name):
            def send(title, body):
                if name in self.refused:
                    raise OSError("refused")
                sent.append(
                    (name, title, [ln.split()[0] for ln in body.splitlines() if ln[0] != " "])
                )

            return send

        extra = {k: kw.pop(k) for k in ("baseline", "seat", "standing_after_s", "now") if k in kw}
        if ring:
            extra["ring"] = Ring(frozenset(self.ids), sender("ring"), self.channel)
        self.error = None
        try:
            page_changes(doc_of(**kw), self.state, sender("quiet"), **extra)
        except OSError as ex:
            self.error = ex
        return sent


BROKEN, RECOVERED = "Invariant newly broken", "Invariant recovered"


def test_a_message_with_both_kinds_is_split_and_the_recovery_is_quiet(tmp_path):
    t = Two(tmp_path)
    assert t.run(F_01="fail", F_02="pass", F_03="error") == [
        ("ring", BROKEN, ["F-01"]),
        ("quiet", BROKEN, ["F-03"]),
    ]
    assert t.run(F_01="error", F_02="pass", F_03="fail") == []  # still red: neither again
    assert t.run(F_01="skip", F_02="pass", F_03="fail") == []
    assert t.run(F_01="fail", F_02="fail", F_03="fail") == [("ring", BROKEN, ["F-02"])]
    assert t.run(F_01="pass", F_02="fail", F_03="pass") == [("quiet", RECOVERED, ["F-01", "F-03"])]
    assert t.run(F_01="fail", F_02="fail", F_03="pass") == [("ring", BROKEN, ["F-01"])]


def test_a_failed_ringing_post_is_owed_for_its_own_channel_only(tmp_path, capsys):
    t = Two(tmp_path)
    t.refused = {"ring"}
    assert t.run(F_01="fail", F_03="fail") == [("quiet", BROKEN, ["F-03"])]
    assert t.error is not None and "F-01" in capsys.readouterr().err
    assert t.run(F_01="fail", F_03="fail") == [] and t.error is not None
    t.refused = set()
    assert t.run(F_01="fail", F_03="fail") == [("ring", BROKEN, ["F-01"])] and t.error is None
    assert t.run(F_01="fail", F_03="fail") == []


def test_a_red_that_was_never_told_has_no_recovery(tmp_path):
    t = Two(tmp_path)
    t.refused = {"ring"}
    assert t.run(F_01="fail") == []
    assert t.run(F_01="pass") == [] and t.error is None


def test_a_failed_quiet_post_is_owed_for_its_own_channel_only(tmp_path):
    t = Two(tmp_path)
    t.refused = {"quiet"}
    assert t.run(F_01="fail", F_03="fail") == [("ring", BROKEN, ["F-01"])] and t.error is not None
    assert t.run(F_01="fail", F_03="fail") == [] and t.error is not None
    t.refused = set()
    assert t.run(F_01="pass", F_03="fail") == [
        ("quiet", BROKEN, ["F-03"]),
        ("quiet", RECOVERED, ["F-01"]),
    ]


def test_a_check_that_is_red_again_before_its_recovery_was_posted_rings_again(tmp_path):
    t = Two(tmp_path)
    assert t.run(F_01="fail") == [("ring", BROKEN, ["F-01"])]
    t.refused = {"quiet"}
    assert t.run(F_01="pass") == [] and t.error is not None
    assert t.run(F_01="fail") == [("ring", BROKEN, ["F-01"])]


def test_the_upgrade_rings_what_the_ringing_channel_was_never_told(tmp_path):
    t = Two(tmp_path)
    assert t.run(ring=False, F_01="fail", F_02="fail", F_03="fail") == [
        ("quiet", BROKEN, ["F-01", "F-02", "F-03"])
    ]
    # the role seeds what the ringing topic already heard; a listed one it did not hear rings
    t.told.write_text(json.dumps({"channel": "loud", "told": ["F-01"]}))
    red = {"F_01": "fail", "F_02": "fail", "F_03": "fail"}
    assert t.run(**red) == [("ring", BROKEN, ["F-02"])]
    assert t.run(**red) == []
    t.ids = (
        "F-01",
        "F-02",
        "F-03",
    )  # listed while it is red: its red was told only without a sound
    assert t.run(**red) == [("ring", BROKEN, ["F-03"])]
    t.ids = ("F-01",)  # off the list again: nothing is said twice
    assert t.run(**red) == []
    t.channel = "another"  # a new ringing topic was told nothing yet
    assert t.run(**red) == [("ring", BROKEN, ["F-01"])]


@pytest.mark.parametrize(
    "broken", ["", "{", "[]", "null", '{"told": 1, "channel": "loud"}', '{"told": ["F-01"]}']
)
def test_a_told_file_in_doubt_rings(tmp_path, broken):
    t = Two(tmp_path)
    t.run(F_01="fail")
    t.told.write_text(broken)
    assert t.run(F_01="fail") == [("ring", BROKEN, ["F-01"])]
    assert t.run(F_01="fail") == []


@pytest.mark.parametrize("state", [None, {"F-01": "pass"}])
def test_a_told_file_the_state_does_not_bear_out_rings(tmp_path, state):
    t = Two(tmp_path)
    t.run(F_01="fail")
    t.state.unlink() if state is None else t.state.write_text(json.dumps(state))
    assert t.run(F_01="fail") == [("ring", BROKEN, ["F-01"])]


def test_a_red_that_nobody_was_told_of_survives_the_end_of_the_list(tmp_path):
    t = Two(tmp_path)
    t.refused = {"ring", "quiet"}
    assert t.run(F_01="fail", F_03="fail") == [] and t.error is not None
    t.refused = set()
    assert t.run(ring=False, F_01="fail", F_03="fail") == [("quiet", BROKEN, ["F-01", "F-03"])]


def test_a_check_left_out_of_one_run_is_not_told_twice(tmp_path):
    t = Two(tmp_path)
    t.run(F_01="fail")
    assert t.run(F_03="pass") == []
    assert t.run(F_01="fail") == []


def test_a_told_file_that_cannot_be_written_is_an_error_and_holds_back_nothing(tmp_path):
    t = Two(tmp_path)
    t.told.mkdir()
    both = [("ring", BROKEN, ["F-01"]), ("quiet", BROKEN, ["F-03"])]
    assert t.run(F_01="fail", F_03="fail") == both and t.error is not None


def test_what_a_failed_ringing_post_says_never_repeats_the_page(tmp_path, capsys):
    def send(title, body):
        raise RuntimeError(body)

    ring = Ring(frozenset({"F-01"}), send, "loud")
    with pytest.raises(RuntimeError):
        page_changes(
            doc_of(F_01="fail"), tmp_path / "s", send, statements={"F-01": "a detail"}, ring=ring
        )
    err = capsys.readouterr().err
    assert "not delivered to loud (RuntimeError)" in err and "a detail" not in err


def test_an_unwritable_state_holds_back_neither_channel(tmp_path, monkeypatch):
    import homelabnext.state

    def full(*a, **k):
        raise OSError("no space")

    t = Two(tmp_path)
    monkeypatch.setattr(homelabnext.state, "atomic_write_text", full)
    both = [("ring", BROKEN, ["F-01"]), ("quiet", BROKEN, ["F-03"])]
    assert t.run(F_01="fail", F_03="fail") == both and t.error is not None


def test_a_baseline_records_the_ringing_ones_too(tmp_path):
    t = Two(tmp_path)
    assert t.run(baseline=True, F_01="fail", F_03="fail") == []
    assert t.run(F_01="fail", F_03="fail") == []


def test_a_listed_check_rings_even_with_route_seat_and_stays_in_the_quiet_digest(tmp_path):
    t = Two(tmp_path)
    kw = {"seat": {"F-01", "F-03"}, "standing_after_s": 0, "now": T0}
    assert t.run(F_01="fail", F_03="fail", **kw) == [
        ("ring", BROKEN, ["F-01"]),
        ("quiet", "Invariants still red", ["F-01"]),
    ]


def test_without_a_list_there_is_no_told_file(tmp_path):
    t = Two(tmp_path)
    t.run(ring=False, F_01="fail")
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_random_runs_tell_each_channel_every_red_of_its_own_once(tmp_path):
    import random

    ids = ["F_01", "F_02", "F_03", "F_04"]
    for seed in range(150):
        r = random.Random(seed)
        d = tmp_path / str(seed)
        d.mkdir()
        t, red, heard = Two(d), {}, {}  # heard: which reds the reader of a channel knows of
        for step in range(40):
            calm = step >= 36
            for i in ids:
                if not calm and r.random() < 0.3:
                    red[i] = r.choice(["pass", "pass", "fail", "error", "skip"])
            t.refused = set() if calm else {c for c in ("ring", "quiet") if r.random() < 0.25}
            now = {i: red.get(i, "pass") for i in ids}
            for name, title, said in t.run(**now):
                for i in said:
                    own = "ring" if i in t.ids else "quiet"
                    if title == BROKEN:
                        assert name == own and now[i.replace("-", "_")] in ("fail", "error")
                        assert not heard.get(i), (seed, step, i, "told twice")
                        heard[i] = True
                    else:
                        assert name == "quiet" and now[i.replace("-", "_")] == "pass"
                        heard[i] = False
            for i, s in now.items():  # one that passed may be told anew before its recovery got out
                if s == "pass" and i.replace("_", "-") in t.ids:
                    heard[i.replace("_", "-")] = False
        for i, s in now.items():
            if s in ("fail", "error"):
                assert heard.get(i.replace("_", "-")), (seed, i, "never told")


def test_cli_a_listed_check_goes_through_its_own_command_and_an_unknown_id_is_named(
    tmp_path, capsys
):
    reg, log = tmp_path / "reg.yml", tmp_path / "log"
    for name in ("quiet", "ring"):
        cmd = tmp_path / name
        cmd.write_text(
            f'#!/bin/sh\nprintf "%s|%s\\n" {name} "$1" >> {log}\nprintf "%s\\n" "$2" >> {log}\n'
        )
        cmd.chmod(0o755)
    reg.write_text(json.dumps({
        "pillars": [{"letter": "F", "title": "F"}],
        "criteria": [crit("F-01", "exit 1", owner="o"), crit("F-02", "exit 1", owner="o")],
    }))  # fmt: skip
    argv = ["run", str(reg), "--root", str(tmp_path), "--state", str(tmp_path / "s.json")]
    argv += ["--notify-cmd", str(tmp_path / "quiet")]
    ring = [
        "--ring-id",
        "F-01,F-99",
        "--ring-cmd",
        str(tmp_path / "ring"),
        "--ring-channel",
        "loud",
    ]
    assert inv_main([*argv, *ring, "--notify-ceiling", "red"]) == 1
    said = log.read_text()
    assert said.index("ring|Invariant newly broken\nF-01 fail") < said.index(
        "quiet|Invariant newly broken\nF-02 fail"
    )
    assert said.count("F-01") == said.count("F-02") == 1
    err = capsys.readouterr().err
    assert "--ring-id names no criterion of this register: F-99" in err and "F-01" not in err
    # the same ceiling holds for it, and it is refused without one
    log.unlink(), (tmp_path / "s.json").unlink()
    assert inv_main([*argv, *ring, "--notify-ceiling", "amber"]) == 1
    assert "F-01" not in log.read_text() and "ring|" in log.read_text()
    for bad in (
        ring,
        [*ring[:4], "--notify-ceiling", "red"],
        [*ring[2:], "--notify-ceiling", "red"],
    ):
        with pytest.raises(SystemExit) as ex:
            inv_main([*argv, *bad])
        assert ex.value.code == 2
    # nor without the state file, and on its own it needs the ceiling as well
    for bad in ([*argv[:4], *ring, "--notify-ceiling", "red"], [*argv[:-2], *ring]):
        with pytest.raises(SystemExit) as ex:
            inv_main(bad)
        assert ex.value.code == 2


def test_skip_does_not_clear_a_known_red(tmp_path):
    st, s = tmp_path / "s.json", Sender()
    page_changes(doc_of(F_01="fail"), st, s)
    page_changes(doc_of(F_01="skip"), st, s)
    page_changes(doc_of(F_01="fail"), st, s)
    assert len(s.sent) == 1


def test_failed_send_is_retried_not_lost(tmp_path):
    st = tmp_path / "s.json"

    def boom(*_):
        raise RuntimeError("sender down")

    with pytest.raises(RuntimeError):
        page_changes(doc_of(F_01="fail"), st, boom)
    s = Sender()
    page_changes(doc_of(F_01="fail"), st, s)
    assert len(s.sent) == 1


def test_diff_state_pure():
    assert diff_state({}, doc_of(F_01="fail")) == (["F-01"], [])
    assert diff_state({"F-01": "fail"}, doc_of(F_01="pass")) == ([], ["F-01"])


# ---- plugin API -----------------------------------------------------------------------------


def test_registered_plugin_runs_and_crash_is_error(tmp_path):
    reg = Registry()
    reg.register(Check("Z-01", "ok", lambda ctx: CheckResult("pass", "fine")))

    @reg.check("Z-02", "crashes")
    def _boom(ctx):
        raise ValueError("kaput")

    cs = [
        {"id": c, "statement": "s" * 12, "evidence": "plugin", "plugin": c, "remediation": "x" * 12}
        for c in ("Z-01", "Z-02", "Z-03")
    ]
    doc = run(cs, tmp_path, registry=reg)
    assert doc["results"]["Z-01"]["status"] == "pass"
    assert (
        doc["results"]["Z-02"]["status"] == "error"
        and "kaput" in doc["results"]["Z-02"]["evidence"]
    )
    assert doc["results"]["Z-03"]["status"] == "error"  # unknown plugin = cannot measure


def test_duplicate_plugin_id_rejected():
    reg = default_registry()
    with pytest.raises(ValueError):
        reg.register(Check("X-01", "again", lambda c: CheckResult("pass")))


def test_directory_plugins_load(tmp_path):
    d = tmp_path / "checks"
    d.mkdir()
    (d / "mine.py").write_text(
        "from homelabnext.invariants import Check, CheckResult\n"
        "CHECKS=[Check('Z-10','ten',lambda c: CheckResult('pass','dir'))]\n"
    )
    (d / "other.py").write_text(
        "from homelabnext.invariants import Check, CheckResult\n"
        "def register(r): r.register(Check('Z-11','eleven',lambda c: CheckResult('fail','dir2')))\n"
    )
    (d / "_ignored.py").write_text("raise SystemExit('must not be imported')\n")
    reg = Registry()
    assert load_directory(reg, d) == ["mine", "other"]
    assert set(reg.checks) == {"Z-10", "Z-11"}


def test_entry_point_plugins_load():
    class EP:
        def __init__(self, name, obj):
            self.name, self._o = name, obj

        def load(self):
            return self._o

    one = Check("Z-20", "one", lambda c: CheckResult("pass"))
    reg = Registry()
    names = load_entry_points(
        reg,
        [
            EP("a", one),
            EP("b", lambda r: r.register(Check("Z-21", "two", lambda c: CheckResult("pass")))),
            EP("c", [Check("Z-22", "three", lambda c: CheckResult("pass"))]),
        ],
    )
    assert names == ["a", "b", "c"] and set(reg.checks) == {"Z-20", "Z-21", "Z-22"}


def test_bad_status_rejected():
    with pytest.raises(ValueError):
        CheckResult("green")


# ---- CLI ------------------------------------------------------------------------------------

REGISTER = """\
pillars:
- {letter: F, title: Foundation}
criteria:
- id: F-01
  statement: A thing that must hold now.
  evidence: auto
  observable: "{cmd}"
  expected: exit 0
  remediation: Fix the thing properly.
"""


def test_cli_end_to_end_with_paging(tmp_path, capsys):
    reg = tmp_path / "invariants.yml"
    out = tmp_path / "res.json"
    state = tmp_path / "state.json"

    def args():
        return [
            "run",
            str(reg),
            "--root",
            str(tmp_path),
            "--out",
            str(out),
            "--state",
            str(state),
        ]

    reg.write_text(REGISTER.replace("{cmd}", "exit 0"))
    assert inv_main(args()) == 0
    reg.write_text(REGISTER.replace("{cmd}", "exit 1"))
    assert inv_main(args()) == 1
    assert "[page] Invariant newly broken" in capsys.readouterr().out
    assert inv_main(args()) == 1
    assert "[page]" not in capsys.readouterr().out  # standing red: quiet
    reg.write_text(REGISTER.replace("{cmd}", "exit 100"))
    assert inv_main(args()) == 100
    assert json.loads(out.read_text())["results"]["F-01"]["status"] == "error"


def test_cli_invalid_register_is_exit_2(tmp_path):
    reg = tmp_path / "invariants.yml"
    reg.write_text("criteria:\n- id: F-01\n")
    assert inv_main(["run", str(reg), "--root", str(tmp_path)]) == 2


def test_cli_skip_leaves_a_criterion_out_and_out_dir_is_created(tmp_path, capsys):
    reg = tmp_path / "invariants.yml"
    out = tmp_path / "build" / "inv" / "res.json"
    reg.write_text(REGISTER.replace("{cmd}", "exit 1"))
    argv = ["run", str(reg), "--root", str(tmp_path), "--out", str(out), "--no-notify"]
    assert inv_main(argv) == 1
    assert inv_main([*argv, "--skip", "F-01"]) == 0
    assert "F-01" not in json.loads(out.read_text())["results"]


def test_cli_skips_add_up(tmp_path):
    # `make invariants` passes the experimental components' criteria (tools/experimental.yml) and
    # INVARIANTS_ARGS may pass its own: a second --skip must add to the first, not replace it
    reg = tmp_path / "invariants.yml"
    out = tmp_path / "res.json"
    reg.write_text(REGISTER.replace("{cmd}", "exit 1"))
    argv = ["run", str(reg), "--root", str(tmp_path), "--out", str(out), "--no-notify"]
    assert inv_main([*argv, "--skip", "F-01", "--skip", "X-99"]) == 0
    assert inv_main([*argv, "--skip", "X-99", "--skip", "F-01"]) == 0
    assert "F-01" not in json.loads(out.read_text())["results"]


def test_only_exit_ignores_carried_results_and_drops_criteria_gone_from_the_register(tmp_path):
    previous = {
        "results": {
            "A-01": {"status": "fail", "evidence": "x", "checked_at": "t"},
            "GONE-1": {"status": "error", "evidence": "x", "checked_at": "t"},
        }
    }
    cs = [crit("A-01", "exit 1"), crit("B-01", "exit 0")]
    doc = run(cs, tmp_path, only={"B-01"}, previous=previous)
    assert set(doc["results"]) == {"A-01", "B-01"}  # A-01 carried, GONE-1 dropped
    assert overall_exit(doc, {"B-01"}) == 0
    assert overall_exit(doc) == 1


def test_main_only_exit_is_judged_over_the_criteria_it_ran(tmp_path):
    reg = tmp_path / "invariants.yml"
    reg.write_text(
        REGISTER.replace("{cmd}", "exit 1")
        + REGISTER.split("criteria:\n", 1)[1].replace("F-01", "F-02").replace("{cmd}", "exit 0")
    )
    out = tmp_path / "results.json"
    argv = ["run", str(reg), "--root", str(tmp_path), "--out", str(out), "--no-notify"]
    assert inv_main(argv) == 1
    assert inv_main([*argv, "--only", "F-02"]) == 0  # F-01's carried fail does not decide it
    assert set(json.loads(out.read_text())["results"]) == {"F-01", "F-02"}


def test_observables_run_through_the_injectable_context_runner(tmp_path):
    calls = []

    def fake(argv, timeout=120):
        calls.append((argv, timeout))
        return {"probe-ok": 0, "probe-killed": -9}[argv[-1]], "out"

    cs = [crit("A-01", "probe-ok", timeout=7), crit("B-01", "probe-killed")]
    doc = run_criteria(cs, Context(tmp_path, fake), clock=lambda: T0)
    assert [c[0][-1] for c in calls] == ["probe-ok", "probe-killed"] and calls[0][1] == 7
    assert doc["results"]["A-01"]["status"] == "pass"
    assert doc["results"]["B-01"]["status"] == "error"  # killed by a signal: did not finish
    assert "signal 9" in doc["results"]["B-01"]["evidence"]


def test_cli_pages_go_through_the_channel_ceiling(tmp_path, capsys):
    """A page is an egress point (ADR-0033 decision 13): its evidence is lab data (red), so on a
    channel below red the fixed withheld notice goes out, never the evidence."""
    reg = tmp_path / "invariants.yml"
    reg.write_text(REGISTER.replace("{cmd}", "echo secret-evidence-text; exit 1"))
    argv = ["run", str(reg), "--root", str(tmp_path), "--out", str(tmp_path / "r.json")]
    argv += ["--state", str(tmp_path / "s.json"), "--notify-ceiling", "green"]
    assert inv_main(argv) == 1
    out = capsys.readouterr().out
    page = out[out.index("[page]") :]
    assert "Notification withheld (TLP)" in page and "F-01" not in page
    assert "secret-evidence-text" not in page


def test_cli_an_unlabelled_page_reads_as_red_so_an_amber_channel_withholds_it(tmp_path, capsys):
    reg = tmp_path / "invariants.yml"
    reg.write_text(REGISTER.replace("{cmd}", "exit 1"))
    argv = ["run", str(reg), "--root", str(tmp_path), "--out", str(tmp_path / "r.json")]
    argv += ["--state", str(tmp_path / "s.json"), "--notify-ceiling", "amber"]
    assert inv_main(argv) == 1
    assert "Notification withheld (TLP)" in capsys.readouterr().out


def test_cli_a_misspelt_notify_ceiling_is_a_usage_error(tmp_path, capsys):
    reg = tmp_path / "invariants.yml"
    reg.write_text(REGISTER.replace("{cmd}", "exit 0"))
    with pytest.raises(SystemExit) as exc:
        inv_main(["run", str(reg), "--notify-ceiling", "gren"])
    assert exc.value.code == 2


def test_cli_notify_cmd_without_a_ceiling_is_a_usage_error(tmp_path, capsys):
    reg = tmp_path / "invariants.yml"
    reg.write_text(REGISTER.replace("{cmd}", "exit 0"))
    argv = ["run", str(reg), "--root", str(tmp_path), "--state", str(tmp_path / "s.json")]
    with pytest.raises(SystemExit) as exc:
        inv_main([*argv, "--notify-cmd", "true"])
    assert exc.value.code == 2
    assert "--notify-ceiling" in capsys.readouterr().err


def test_cli_notify_cmd_with_a_ceiling_withholds_red_evidence(tmp_path):
    reg = tmp_path / "invariants.yml"
    reg.write_text(REGISTER.replace("{cmd}", "echo secret-evidence-text; exit 1"))
    sink = tmp_path / "sink.txt"
    cmd = tmp_path / "pager.sh"
    cmd.write_text(f'#!/bin/sh\nprintf "%s\\n%s\\n" "$1" "$2" >> {sink}\n')
    cmd.chmod(0o755)
    argv = ["run", str(reg), "--root", str(tmp_path), "--out", str(tmp_path / "r.json")]
    argv += ["--state", str(tmp_path / "s.json"), "--notify-cmd", str(cmd)]
    assert inv_main([*argv, "--notify-ceiling", "amber"]) == 1
    got = sink.read_text()
    assert "Notification withheld (TLP)" in got and "secret-evidence-text" not in got


# ---- a page a person can read (LL-688) --------------------------------------------------------

#: what a check of ten jobs prints when one failed: the failure first, then every job's verdict
_JOBS = [
    "cve",
    "enrich",
    "extract",
    "fresh",
    "graph-report",
    "graph-sync",
    "publish",
    "research",
    "threat-digest",
]
_OBJECT = json.dumps(
    {"jobs": {j: {"age_s": 175017, "fresh": j != "publish", "max_age_s": 864000, "run_id": "r" * 32} for j in _JOBS},
     "ok": False},
    sort_keys=True,
)  # fmt: skip
_FAILING = (
    "NOT FRESH publish: the last run did not succeed (exit 1, finished) [age 2820 s, limit 10800 s]"
)
STATEMENT = "Every judged job's last finished run succeeded within its max age."


def test_long_evidence_keeps_its_start_and_its_end():
    """The failing lines a check prints first survive; so does an error a check ends with."""
    text = "FIRST failing line\n" + "x" * (EVIDENCE_MAX + 3000) + "\nLAST line"
    kept = clip_evidence(text)
    assert len(kept) <= EVIDENCE_MAX
    assert kept.startswith("FIRST failing line") and kept.endswith("LAST line")
    assert f"[... {len(text) - EVIDENCE_MAX} characters cut ...]" in kept
    assert clip_evidence("short") == "short"


def test_the_page_for_a_check_of_many_items_names_the_one_that_failed(tmp_path):
    """The 2026-12-08 page read `N-20 fail: ph-report": {"age_s": 175017, "fresh": true, ...`:
    a slice of an object that named neither the failed job nor the reason.  Run for real: the
    criterion prints the failing line, then the object, and the page must carry the line."""
    script = tmp_path / "check.sh"
    script.write_text(f"echo '{_FAILING}'\necho '{_OBJECT}'\nexit 1\n")
    c = crit("F-20", f"sh {script}", statement=STATEMENT)
    doc = run([c], tmp_path)
    s = Sender()
    page_changes(doc, tmp_path / "state.json", s, statements={"F-20": STATEMENT})
    ((title, body),) = s.sent
    assert title == "Invariant newly broken"
    first, second = body.splitlines()[:2]
    assert first == f"F-20 fail: {STATEMENT}"
    assert "publish" in second and "the last run did not succeed (exit 1" in second
    assert '"age_s"' not in body and '"fresh": true' not in body  # no slice of the object


def test_the_cli_page_carries_the_statement_and_the_failing_line(tmp_path, capsys):
    """Through the command the timer runs: register in, page out."""
    reg = tmp_path / "invariants.yml"
    script = tmp_path / "check.sh"
    script.write_text(f"echo '{_FAILING}'\necho '{_OBJECT}'\nexit 1\n")
    reg.write_text(json.dumps({"schema": "homelabnext.invariants/1", "criteria": [
        crit("F-20", f"sh {script}", statement=STATEMENT, owner="platform")]}))  # fmt: skip
    code = inv_main(
        ["run", str(reg), "--root", str(tmp_path), "--state", str(tmp_path / "st.json")]
    )
    out = capsys.readouterr().out
    assert code == 1, out
    page = out.split("[page] Invariant newly broken\n")[1]
    assert page.startswith(f"F-20 fail: {STATEMENT}\n  [exit 1] NOT FRESH publish:")


def test_a_check_that_prints_only_an_object_still_pages_its_statement():
    """Nothing plain to quote: the statement says which property broke, then the start of what
    was printed (as before), never nothing."""
    body = page_body(
        ["F-20"],
        {"F-20": {"status": "fail", "evidence": "[exit 1] " + _OBJECT}},
        {"F-20": STATEMENT},
    )
    assert body.splitlines()[0] == f"F-20 fail: {STATEMENT}"
    assert body.splitlines()[1].startswith('  [exit 1] {"jobs"')


def test_the_cut_middle_of_an_object_is_not_taken_for_a_failing_line():
    cut = 'ph-report": {"age_s": 175017, "fresh": true, "max_age_s": 864000},\n' + _FAILING
    body = page_body(["F-20"], {"F-20": {"status": "fail", "evidence": cut}})
    assert body == f"F-20 fail\n  {_FAILING}"


def test_a_page_stays_under_the_notify_size_limit_and_names_every_criterion():
    """A notify service refuses a plain message near 4 KiB (LL-687): however many criteria break
    at once and however much each printed, the page is under the cap and names each one."""
    ids = [f"F-{n:02d}" for n in range(1, 61)]
    res = {
        i: {"status": "fail", "evidence": "\n".join(f"line {k} é " + "y" * 300 for k in range(9))}
        for i in ids
    }
    body = page_body(ids, res, dict.fromkeys(ids, "statement " * 60))
    assert len(body.encode("utf-8")) <= PAGE_MAX_BYTES < 3500
    assert all(i in body for i in ids)
    assert (
        body.startswith("F-01 fail: statement") and "\n  line 0" in body
    )  # the first keeps its detail
    assert "(+5 more lines in the results)" in body
    one = page_body(ids[:1], res)
    assert len(one.encode("utf-8")) <= PAGE_MAX_BYTES and one.count("\n  line") == 4


# ---- standing reds ---------------------------------------------------------------------------


def _red(checked_at="2026-01-01T00:00:00+00:00", status="fail"):
    return {"status": status, "evidence": "e", "checked_at": checked_at}


def test_standing_digest_is_off_unless_asked(tmp_path):
    st, s = tmp_path / "state.json", Sender()
    doc = {"results": {"F-01": _red()}}
    for _ in range(3):
        page_changes(doc, st, s)
    assert [t for t, _ in s.sent] == ["Invariant newly broken"]
    assert not (tmp_path / "state.json.standing").exists()


def test_standing_digest_pages_old_reds_with_age_once_a_day(tmp_path):
    import datetime as dt

    st, s = tmp_path / "state.json", Sender()
    t0 = dt.datetime(2026, 1, 3, 12, tzinfo=dt.UTC)
    doc = {
        "results": {
            "F-01": _red("2026-01-01T00:00:00+00:00"),  # 2d 12h at t0
            "F-02": _red("2026-01-03T11:00:00+00:00"),  # 1h: under the threshold
            "F-03": {"status": "pass", "evidence": "e", "checked_at": "x"},
        }
    }
    kw = {"standing_after_s": 6 * 3600, "statements": {"F-01": "the thing holds"}}
    page_changes(doc, st, s, now=t0, **kw)
    assert [t for t, _ in s.sent] == ["Invariant newly broken", "Invariants still red"]
    body = s.sent[1][1]
    assert body == "F-01 fail for 2d 12h: the thing holds"
    page_changes(doc, st, s, now=t0 + dt.timedelta(hours=3), **kw)  # same day: silent
    assert len(s.sent) == 2
    later = t0 + dt.timedelta(hours=25)
    page_changes(doc, st, s, now=later, **kw)  # a day on: F-02 is now old enough too
    assert s.sent[2][0] == "Invariants still red"
    assert s.sent[2][1].splitlines()[0].startswith("F-01 fail for 3d 13h")
    assert s.sent[2][1].splitlines()[1].startswith("F-02 fail for 1d 2h")


def test_standing_digest_forgets_a_recovered_criterion_and_stays_quiet_when_none(tmp_path):
    import datetime as dt

    st, s = tmp_path / "state.json", Sender()
    t0 = dt.datetime(2026, 1, 3, 12, tzinfo=dt.UTC)
    page_changes({"results": {"F-01": _red()}}, st, s, now=t0, standing_after_s=3600)
    page_changes({"results": {"F-01": {"status": "pass", "evidence": "e"}}}, st, s, now=t0)
    page_changes(
        {"results": {"F-01": {"status": "pass", "evidence": "e"}}},
        st,
        s,
        now=t0 + dt.timedelta(days=2),
        standing_after_s=3600,
    )
    assert [t for t, _ in s.sent] == [
        "Invariant newly broken",
        "Invariants still red",
        "Invariant recovered",
    ]


def test_standing_body_stays_within_the_page_limit():
    rows = [(f"X-{n:03d}", "fail", 90000 + n) for n in range(300)]
    body = standing_body(rows, {r[0]: "statement " * 30 for r in rows})
    assert len(body.encode()) <= 3000 and "more:" in body.splitlines()[-1]


def test_a_whole_register_run_says_until_when_it_counts_only_with_valid_for(tmp_path):
    reg = tmp_path / "invariants.yml"
    entry = {"id": "A-01", "statement": "s" * 12, "evidence": "auto", "observable": "true",
             "expected": "exit 0", "remediation": "repair the thing"}  # fmt: skip
    reg.write_text(json.dumps({"criteria": [entry]}))
    out = tmp_path / "out.json"
    args = ["run", str(reg), "--out", str(out), "--no-notify"]
    assert inv_main(args) == 0
    assert "valid_until" not in json.loads(out.read_text())
    assert inv_main([*args, "--valid-for", "hourly"]) == 0
    doc = json.loads(out.read_text())
    ran = dt.datetime.fromisoformat(doc["generated_at"])
    assert dt.datetime.fromisoformat(doc["valid_until"]) - ran == dt.timedelta(minutes=90)
    for bad in (
        ["--valid-for", "sometimes"],
        ["--valid-for", "hourly", "--module", "m", "--cadence", "hourly"],
    ):
        with pytest.raises(SystemExit):
            inv_main([*args, *bad])


# --- the run's metrics (--metrics-out) ---------------------------------------
# no Prometheus client is in the test extras: the text is parsed strictly here
_SAMPLE = re.compile(r'(hnx_lab_check\w+?)(?:\{check="([^"\\]+)"\})? (\d+)\Z')


def samples(path):
    """``{(metric, check or None): value}``; every line must be HELP, TYPE or one sample of a
    family declared above it, and no series may appear twice."""
    text = path.read_text()
    assert text.endswith("\n")
    typed, out = set(), {}
    for line in text.splitlines():
        if line.startswith("# HELP "):
            continue
        if line.startswith("# TYPE "):
            _, _, name, kind = line.split(" ")
            assert kind == "gauge" and name not in typed
            typed.add(name)
            continue
        name, check, value = _SAMPLE.match(line).groups()
        assert name in typed and (name, check) not in out
        out[name, check] = int(value)
    return out


def _metrics_register(tmp_path, commands, extra=()):
    reg = tmp_path / "invariants.yml"
    rows = [crit(i, cmd) for i, cmd in commands.items()] + list(extra)
    reg.write_text(json.dumps({"pillars": [{"letter": "F", "title": "Test"}], "criteria": rows}))
    return reg


def _metrics_run(tmp_path, reg, *more):
    prom = tmp_path / "checks.prom"
    out = tmp_path / "results.json"
    rc = inv_main(
        [
            "run",
            str(reg),
            "--root",
            str(tmp_path),
            "--out",
            str(out),
            "--no-notify",
            "--metrics-out",
            str(prom),
            *more,
        ]
    )
    return rc, prom, out


def test_metrics_pass_fail_could_not_measure_and_no_result(tmp_path):
    manual = {
        "id": "F-04",
        "statement": "s" * 12,
        "evidence": "manual",
        "observable": "a person reads the log",
        "expected": "a person looked",
        "remediation": "look at it again",
    }
    reg = _metrics_register(
        tmp_path, {"F-01": "exit 0", "F-02": "exit 1", "F-03": "exit 100"}, [manual]
    )
    rc, prom, out = _metrics_run(tmp_path, reg, "--valid-for", "hourly")
    assert rc == 1
    ended = dt.datetime.fromisoformat(json.loads(out.read_text())["generated_at"])
    assert samples(prom) == {
        ("hnx_lab_check_pass", "F-01"): 1,
        ("hnx_lab_check_pass", "F-02"): 0,
        ("hnx_lab_check_measured", "F-01"): 1,
        ("hnx_lab_check_measured", "F-02"): 1,
        ("hnx_lab_check_measured", "F-03"): 0,
        ("hnx_lab_checks_run_timestamp_seconds", None): int(ended.timestamp()),
    }
    assert "ssss" not in prom.read_text()  # the id is the only thing said of a criterion
    assert prom.read_text().splitlines()[-1].startswith("hnx_lab_checks_run_timestamp_seconds ")


def test_metrics_the_timestamp_is_the_end_of_the_run_not_checked_at(tmp_path):
    doc = {"results": {"F-01": {"status": "pass", "checked_at": "2000-01-01T00:00:00+00:00"}}}
    assert metrics_text(doc, T0).splitlines()[-1].endswith(f" {int(T0.timestamp())}")


def test_metrics_the_run_takes_the_documents_generated_at(tmp_path, monkeypatch):
    # a run takes under a second, so only a fixed time tells generated_at from a second clock
    stamped = {"generated_at": T0.isoformat(), "valid_until": T0.isoformat()}
    monkeypatch.setattr("homelabnext.invariants.modules.validity", lambda cadence: stamped)
    reg = _metrics_register(tmp_path, {"F-01": "exit 0"})
    _, prom, _ = _metrics_run(tmp_path, reg, "--valid-for", "hourly")
    assert samples(prom)["hnx_lab_checks_run_timestamp_seconds", None] == int(T0.timestamp())


def test_metrics_a_skipped_result_is_not_measured():
    text = metrics_text({"results": {"F-01": {"status": "skip"}}}, T0)
    assert 'hnx_lab_check_measured{check="F-01"} 0' in text
    assert "hnx_lab_check_pass{check=" not in text


def test_metrics_a_removed_criterion_leaves_the_file(tmp_path):
    reg = _metrics_register(tmp_path, {"F-01": "exit 0", "F-02": "exit 0"})
    _, prom, _ = _metrics_run(tmp_path, reg)
    assert ("hnx_lab_check_pass", "F-02") in samples(prom)
    _metrics_register(tmp_path, {"F-01": "exit 0"})
    rc, prom, _ = _metrics_run(tmp_path, reg)
    assert rc == 0 and {c for _, c in samples(prom)} == {"F-01", None}


@pytest.mark.parametrize(
    "partial", [["--only", "F-01"], ["--fast"], ["--skip", "F-02"]], ids=["only", "fast", "skip"]
)
def test_metrics_a_partial_run_writes_no_file_and_keeps_the_old_one(tmp_path, capsys, partial):
    reg = _metrics_register(tmp_path, {"F-01": "exit 0", "F-02": "exit 0"})
    rc, prom, _ = _metrics_run(tmp_path, reg, *partial)
    assert rc == 0 and not prom.exists()
    assert "did not execute the whole register" in capsys.readouterr().err
    prom.write_text("old\n")
    _metrics_run(tmp_path, reg, *partial)
    assert prom.read_text() == "old\n"


def test_metrics_a_module_run_writes_no_file(tmp_path):
    reg = _metrics_register(tmp_path, {}, [crit("demo/one", "exit 0", cadence="*-*-* *:00:00 UTC")])
    rc, prom, _ = _metrics_run(tmp_path, reg, "--module", "demo", "--cadence", "hourly")
    assert rc == 0 and not prom.exists()


@pytest.mark.parametrize("target", ["missing-dir", "symlink", "pipe"])
def test_metrics_an_unwritable_target_changes_neither_exit_code_nor_results(
    tmp_path, capsys, target
):
    reg = _metrics_register(tmp_path, {"F-01": "exit 1"})
    prom = tmp_path / "checks.prom"
    other = tmp_path / "other"
    other.write_text("keep\n")
    if target == "missing-dir":
        prom = tmp_path / "none" / "checks.prom"
    elif target == "symlink":
        prom.symlink_to(other)
    else:
        os.mkfifo(prom)
    out = tmp_path / "results.json"
    rc = inv_main(["run", str(reg), "--out", str(out), "--no-notify", "--metrics-out", str(prom)])
    assert rc == 1 and other.read_text() == "keep\n"
    assert json.loads(out.read_text())["results"]["F-01"]["status"] == "fail"
    said = capsys.readouterr()
    assert [
        ln for ln in said.err.splitlines() if "metrics not written" in ln
    ] == said.err.splitlines()
    assert len(said.err.splitlines()) == 1 and "F-01" in said.out


def test_metrics_the_file_is_0644_under_the_units_umask_and_rewritten_whole(tmp_path):
    prom = tmp_path / "checks.prom"
    old = os.umask(0o077)
    try:
        write_metrics(prom, "a long first text\n" * 20)
        assert prom.stat().st_mode & 0o777 == 0o644
        inode = prom.stat().st_ino
        write_metrics(prom, "short\n")
    finally:
        os.umask(old)
    assert prom.read_text() == "short\n" and prom.stat().st_ino == inode  # in place


def test_jobs_run_commands_side_by_side_and_give_the_serial_document(tmp_path):
    criteria = [crit("A-01", "one"), crit("A-02", "two"), crit("A-03", "three")]
    meet = threading.Barrier(3, timeout=30)

    def command(argv, timeout):
        meet.wait()  # passes only when all three are running at once
        return (1 if argv[-1] == "two" else 0), argv[-1]

    def alone(argv, timeout):
        return (1 if argv[-1] == "two" else 0), argv[-1]

    clock = lambda: dt.datetime(2026, 1, 1, tzinfo=dt.UTC)  # noqa: E731
    given = {"clock": clock, "timer": lambda: 0.0}
    side_by_side = run_criteria(criteria, Context(tmp_path, run=command), jobs=3, **given)
    serial = run_criteria(criteria, Context(tmp_path, run=alone), **given)
    assert json.dumps(side_by_side) == json.dumps(serial)  # the order of the results too
    assert overall_exit(side_by_side) == overall_exit(serial) == 1


def test_jobs_run_a_plugin_beside_the_commands_registered_before_it(tmp_path):
    reached = threading.Event()

    def command(argv, timeout):
        return (0 if reached.wait(30) else 1), ""

    def plugin(ctx):
        reached.set()
        return CheckResult("pass", "")

    registry = Registry()
    registry.register(Check("P-1", "a plugin", plugin))
    criteria = [crit("A-01", "one"), {"id": "A-02", "evidence": "plugin", "plugin": "P-1"}]
    doc = run_criteria(criteria, Context(tmp_path, run=command), registry, jobs=2)
    assert list(doc["results"]) == ["A-01", "A-02"] and overall_exit(doc) == 0


def test_jobs_leave_plugins_in_the_calling_thread(tmp_path):
    seen = []

    def plugin(ctx):
        seen.append(threading.current_thread() is threading.main_thread())
        return CheckResult("pass", "")

    registry = Registry()
    registry.register(Check("P-1", "a plugin", plugin))
    criteria = [{"id": "A-01", "evidence": "plugin", "plugin": "P-1"}]
    run_criteria(criteria, Context(tmp_path), registry, jobs=4)
    assert seen == [True]


def test_jobs_an_interrupt_starts_no_command_still_queued(tmp_path):
    started, go = [], threading.Event()

    def command(argv, timeout):
        started.append(argv[-1])
        go.wait(30)
        return 0, ""

    def plugin(ctx):
        threading.Timer(0.05, go.set).start()
        raise KeyboardInterrupt

    registry = Registry()
    registry.register(Check("P-1", "a plugin", plugin))
    criteria = [crit(f"A-0{i}", str(i)) for i in range(1, 9)]
    criteria.append({"id": "A-09", "evidence": "plugin", "plugin": "P-1"})
    with pytest.raises(KeyboardInterrupt):
        run_criteria(criteria, Context(tmp_path, run=command), registry, jobs=2)
    assert len(started) <= 2
