# SPDX-License-Identifier: Apache-2.0
"""What a run leaves for the metrics service, and how its exit tells a refusal from a fault."""

from __future__ import annotations

import errno
import json

import pytest

from homelabnext.publishing import gate as gt
from homelabnext.publishing import metrics
from homelabnext.publishing import run as rn
from tests.publishing.helpers import make_item
from tests.publishing.test_publishing_hardening import DENY2, RecordingOpener, notify_lab
from tests.publishing.test_publishing_pages_stage_run import setup_lab


def samples(path) -> dict[str, float]:
    out = {}
    for line in path.read_text().splitlines():
        if not line.startswith("#"):
            name, value = line.rsplit(" ", 1)
            out[name] = float(value)
    return out


def write(tmp_path, now, refused=None, failed=0, notice_failed=False) -> dict[str, float]:
    metrics.write(
        tmp_path / "p.prom",
        tmp_path,
        now=now,
        refused=refused or {},
        failed=failed,
        notice_failed=notice_failed,
    )
    return samples(tmp_path / "p.prom")


def test_a_refusal_keeps_its_start_across_new_items_and_failed_runs(tmp_path):
    since = "hnx_publishing_refusing_since_timestamp_seconds"
    ok = "hnx_publishing_last_success_timestamp_seconds"
    assert write(tmp_path, 100)[since] == 0
    first = write(tmp_path, 200, {"build-1": {"posture"}})
    assert first[since] == 200 and first[ok] == 200  # a refusal is not a failure
    # the next build replaces the refused one and is refused too: the same refusal goes on
    assert write(tmp_path, 300, {"build-2": {"posture"}})[since] == 200
    broken = write(tmp_path, 400, failed=1)  # it may not have judged everything
    assert broken[since] == 200 and broken[ok] == 300
    assert broken["hnx_publishing_items_failed"] == 1
    clean = write(tmp_path, 500)
    assert clean[since] == 0 and clean[ok] == 500
    assert write(tmp_path, 600, {"build-3": {"deny-list"}})[since] == 600


def test_counts_are_by_rule_and_carry_no_item_name(tmp_path):
    got = write(
        tmp_path,
        100,
        {"secret-item": {"posture", "deny-list"}, "lane:other": {"posture"}},
    )
    assert got["hnx_publishing_items_refused"] == 2
    assert got['hnx_publishing_items_refused_by_rule{rule="posture"}'] == 2
    assert got['hnx_publishing_items_refused_by_rule{rule="deny-list"}'] == 1
    text = (tmp_path / "p.prom").read_text()
    assert "secret-item" not in text and "lane:other" not in text
    assert (tmp_path / "p.prom").stat().st_mode & 0o777 == 0o644


def test_an_unreadable_state_file_starts_again_instead_of_stopping(tmp_path):
    (tmp_path / metrics.STATE_FILE).write_text("[not an object]")
    assert (
        write(tmp_path, 100, {"a": {"posture"}})["hnx_publishing_refusing_since_timestamp_seconds"]
        == 100
    )


def test_failed_notices_are_counted(tmp_path):
    assert write(tmp_path, 1, notice_failed=True)["hnx_publishing_notice_send_failed"] == 1
    write(tmp_path, 2, notice_failed=True)
    got = write(tmp_path, 3)
    assert got["hnx_publishing_notice_send_failed"] == 0
    assert got["hnx_publishing_notice_send_failures_total"] == 2


def with_metrics(base, **more):
    doc = json.loads((base / "config.json").read_text())
    doc["metrics_file"] = str(base / "run.prom")
    doc.update(more)
    (base / "config.json").write_text(json.dumps(doc))
    return ["--config", str(base / "config.json")]


def test_the_run_exits_3_on_a_refusal_and_leaves_its_counts(tmp_path):
    base, pub, _cfg = setup_lab(tmp_path, "stage", deny=DENY2)
    make_item(pub, "site", "b1", {"a.html": "secrethost"})
    args = with_metrics(base)
    assert rn.main(args) == 3
    got = samples(base / "run.prom")
    assert got["hnx_publishing_items_refused"] == 1
    assert got['hnx_publishing_items_refused_by_rule{rule="deny-list"}'] == 1


def test_a_run_by_hand_in_another_mode_does_not_speak_for_the_scheduled_one(tmp_path):
    base, _pub, _cfg = setup_lab(tmp_path, "dry-run", deny=DENY2)
    assert rn.main([*with_metrics(base), "--mode", "stage"]) == 0
    assert not (base / "run.prom").exists()


def test_a_metrics_file_that_cannot_be_written_leaves_the_result(tmp_path, capsys):
    base, pub, _cfg = setup_lab(tmp_path, "stage", deny=DENY2)
    make_item(pub, "site", "b1", {"a.html": "secrethost"})
    args = with_metrics(base, metrics_file=str(base / "no-such-dir" / "run.prom"))
    assert rn.main(args) == 3
    assert "metrics not written" in capsys.readouterr().err


def test_a_refusal_beside_a_technical_failure_exits_1(tmp_path):
    rep = rn.Report("live")
    rep.refuse("a", "posture")
    assert rep.code == 3
    rep.failed.append("b")
    assert rep.code == 1


def test_a_notice_that_cannot_be_sent_is_counted_by_the_run(tmp_path, monkeypatch):
    base, pub, _cfg = notify_lab(tmp_path)
    make_item(pub, "site", "b1", {"a.html": "secrethost"})
    args = with_metrics(base, notify={"url": "https://notify.example.test", "topic": "pub"})
    build = rn.build_notifier
    monkeypatch.setattr(
        rn, "build_notifier", lambda cfg: build(cfg, opener=RecordingOpener(fail=True))
    )
    assert rn.main(args) == 3
    assert samples(base / "run.prom")["hnx_publishing_notice_send_failures_total"] == 1


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (OSError(errno.ENOSPC, "full"), 1),
        (PermissionError(errno.EACCES, "no"), 1),
        (OSError(errno.ELOOP, "a link"), 3),
    ],
)
@pytest.mark.parametrize("wrapped", [False, True])
def test_an_item_unreadable_through_our_fault_is_a_failure_too(
    tmp_path, monkeypatch, error, code, wrapped
):
    base, pub, _cfg = setup_lab(tmp_path, "stage", deny=DENY2)
    make_item(pub, "site", "b1", {"a.html": "x"})

    def boom(*_a, **_k):
        if wrapped:
            raise gt.GateError("unreadable") from error
        raise error

    monkeypatch.setattr(rn.gt, "snapshot_item", boom)
    assert rn.main(with_metrics(base)) == code
    got = samples(base / "run.prom")
    assert got["hnx_publishing_items_refused"] == 1
    assert (got["hnx_publishing_last_success_timestamp_seconds"] == 0) == (code == 1)


def test_an_absent_source_does_not_end_a_refusal(tmp_path):
    since = "hnx_publishing_refusing_since_timestamp_seconds"
    write(tmp_path, 100, {"a": {"posture"}})
    metrics.write(
        tmp_path / "p.prom",
        tmp_path,
        now=200,
        refused={},
        failed=0,
        notice_failed=False,
        absent=1,
    )
    got = samples(tmp_path / "p.prom")
    assert got[since] == 100 and got["hnx_publishing_sources_absent"] == 1


def test_a_failed_run_never_says_that_everything_passes_again(tmp_path, monkeypatch):
    _base, pub, cfg = notify_lab(tmp_path)
    make_item(pub, "site", "b1", {"a.html": "secrethost"})
    opener = RecordingOpener()
    notifier = rn.build_notifier(cfg, opener=opener)
    rn.run(cfg, notifier=notifier)

    def boom(*_a, **_k):
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr(rn.gt, "snapshot_item", boom)
    for entry in pub.rglob("a.html"):
        entry.write_text("<p>ok</p>")
    assert rn.run(cfg, notifier=notifier).code == 1
    assert len(opener.calls) == 1  # the first notice only
