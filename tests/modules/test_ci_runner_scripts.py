# SPDX-License-Identifier: Apache-2.0
"""The ci-runner module's two scripts, run in-process against a scratch data root.

* The slot script: a slot run empties its directory, claims exactly one spooled registration by
  rename, boots one VM (a fake) and leaves nothing behind, so the next run starts from nothing; two
  slots never claim the same registration; every destructive path refuses anything that is not a
  direct child of the slots (or images) directory; the feed side accepts only ``put <name>`` with
  encoded text and ``status``; the golden image is kept only when its build printed the marker.
* The feeder: how many registrations it mints, which runners are orphans, and the routing variable
  set on while the pool answers and off once it has not for long enough.
"""

from __future__ import annotations

import email.message
import importlib.util
import io
import json
import subprocess
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
FILES = ROOT / "modules" / "ci-runner" / "roles" / "ci_runner" / "files"


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, FILES / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


slot = _load("hnx_ci_slot", "hnx_ci_slot.py")
feeder = _load("hnx_ci_feeder", "hnx_ci_feeder.py")
ENC = "QUJDREVG" * 4  # encoded text of the registration's shape, nothing real


@pytest.fixture
def cfg(tmp_path):
    root = tmp_path / "var" / "lib" / "pool"
    for d in ("spool", "slots", "images"):
        (root / d).mkdir(parents=True)
    (root / "images" / "golden-0123456789abcdef.qcow2").write_bytes(b"img")
    (root / "images" / "current").write_text("golden-0123456789abcdef.qcow2\n")
    c = {"data_root": str(root), "vcpus": 2, "memory_mb": 2048, "disk_gb": 20, "job_timeout_s": 60,
         "claim_wait_s": 0, "qemu": "qemu", "qemu_img": "qemu-img", "iso_tool": "iso", "slots": 2,
         "console_keep_bytes": 100}  # fmt: skip
    path = tmp_path / "slot.json"
    path.write_text(json.dumps(c))
    return slot.load_config(path)


class FakeRun:
    """Stands in for subprocess.run: records argv, writes what the real tools would."""

    def __init__(
        self, console=b"booted\n", timeout=False, canary=b"HNX-CI-CANARY-OK aaaaaaaaaaaaaaaa\n"
    ):
        self.calls, self.console, self.timeout = [], console, timeout
        self.canary, self.canary_seeds = canary, []  # the console of a canary VM, and its seeds

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        if argv[0] == "iso":
            out = Path(argv[argv.index("-output") + 1])
            out.write_bytes(b"iso")
            if out.parent.name == "canary":
                self.canary_seeds.append((out.parent / "seed" / "user-data").read_text())
        elif argv[0] == "qemu-img":
            Path(argv[-1] if argv[1] == "convert" else argv[-2]).write_bytes(b"disk")
        elif argv[0] == "qemu":
            serial = next(a for a in argv if a.startswith("file:"))[5:]
            Path(serial).write_bytes(self.canary if "/canary/" in serial else self.console)
            # a job writes into its disk; the slot must not keep it
            disk = next(a for a in argv if a.startswith("file=") and "qcow2" in a)
            Path(disk[5:].split(",")[0]).write_bytes(b"job wrote this")
            if self.timeout:
                raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
        return SimpleNamespace(returncode=0)


def _spool(cfg, *names):
    for n in names:
        slot.feed_put(cfg, n, ENC)


def test_a_slot_run_boots_one_vm_with_one_registration_and_leaves_nothing(cfg):
    _spool(cfg, "hnx-ci-a")
    run = FakeRun()
    assert slot.run_slot(cfg, 0, runner=run) == 0
    qemu = [c for c in run.calls if c[0] == "qemu"]
    assert len(qemu) == 1 and "user,id=n0,ipv6=off" in qemu[0]
    d = Path(cfg["data_root"]) / "slots" / "0"
    assert list(d.iterdir()) == []
    assert slot.slot_state(d)["state"] == "waiting"
    assert d.stat().st_mode & 0o777 == 0o700
    assert not list((Path(cfg["data_root"]) / "spool").iterdir())
    assert (Path(cfg["data_root"]) / "slots" / "0.last.log").read_bytes() == b"booted\n"


def test_the_next_job_in_a_slot_sees_none_of_the_previous_job_s_files(cfg):
    _spool(cfg, "hnx-ci-a", "hnx-ci-b")
    d = Path(cfg["data_root"]) / "slots" / "0"
    slot.run_slot(cfg, 0, runner=FakeRun())
    (d / "left-behind").write_text("x")  # anything at all in the slot directory
    seen = []

    class Peek(FakeRun):
        def __call__(self, argv, **kw):
            if argv[0] == "qemu":
                seen.extend(sorted(p.name for p in d.iterdir()))
            return super().__call__(argv, **kw)

    slot.run_slot(cfg, 0, runner=Peek())
    assert seen == ["disk.qcow2", "runner", "seed", "seed.iso"]  # nothing of job one


def test_the_seed_carries_the_registration_and_the_jit_file_is_gone_before_boot(cfg):
    _spool(cfg, "hnx-ci-a")
    d = Path(cfg["data_root"]) / "slots" / "0"
    got = {}

    class Peek(FakeRun):
        def __call__(self, argv, **kw):
            if argv[0] == "qemu":
                got["user-data"] = (d / "seed" / "user-data").read_text()
                got["jit"] = (d / "jit").exists()
            return super().__call__(argv, **kw)

    slot.run_slot(cfg, 0, runner=Peek())
    assert f"content: {ENC}" in got["user-data"] and got["jit"] is False
    assert "hnx-ci-job.service" in got["user-data"]


def test_a_vm_past_the_time_limit_is_killed_and_the_slot_still_emptied(cfg):
    _spool(cfg, "hnx-ci-a")
    assert slot.run_slot(cfg, 0, runner=FakeRun(timeout=True)) == 0
    d = Path(cfg["data_root"]) / "slots" / "0"
    assert list(d.iterdir()) == []


def test_with_nothing_spooled_the_run_ends_waiting_and_boots_nothing(cfg):
    run = FakeRun()
    assert slot.run_slot(cfg, 1, runner=run, sleep=lambda s: None) == 0
    assert run.calls == []
    assert slot.slot_state(Path(cfg["data_root"]) / "slots" / "1")["state"] == "waiting"


def test_a_slot_s_state_is_read_from_what_its_directory_holds(cfg, tmp_path):
    d = Path(cfg["data_root"]) / "slots" / "0"
    assert slot.slot_state(d)["state"] == "unknown"  # not there
    d.mkdir()
    (d / "runner").write_text("hnx-ci-a\n")
    assert slot.slot_state(d) | {"at": 0} == {"state": "booting", "runner": "hnx-ci-a", "at": 0}
    (d / "disk.qcow2").write_bytes(b"x")
    assert slot.slot_state(d)["state"] == "running"


def test_two_slots_never_claim_the_same_registration(cfg):
    _spool(cfg, "hnx-ci-a")
    slots = Path(cfg["data_root"]) / "slots"
    for n in ("0", "1"):
        (slots / n).mkdir()
    assert slot.claim(cfg, slots / "0") == "hnx-ci-a"
    assert slot.claim(cfg, slots / "1") is None


def test_a_spool_entry_with_a_bad_name_or_a_link_is_never_claimed(cfg):
    spool = Path(cfg["data_root"]) / "spool"
    (spool / "Evil Name.jit").write_text(ENC)
    (spool / "hnx-ci-link.jit").symlink_to(spool / "Evil Name.jit")
    d = Path(cfg["data_root"]) / "slots" / "0"
    d.mkdir()
    assert slot.claim(cfg, d) is None


@pytest.mark.parametrize(
    "target",
    ["/", "/var", "/var/lib", "../escape", "slots-sibling"],
)
def test_empty_dir_refuses_anything_but_a_direct_child_of_its_parent(cfg, tmp_path, target):
    parent = Path(cfg["data_root"]) / "slots"
    path = Path(target) if target.startswith("/") else parent / target
    if target == "slots-sibling":
        path = parent.parent / "images"
    with pytest.raises(slot.Refused):
        slot.empty_dir(path, parent)
    assert (Path(cfg["data_root"]) / "images" / "current").exists()


def test_empty_dir_refuses_a_shallow_parent_and_a_linked_slot(cfg, tmp_path):
    with pytest.raises(slot.Refused):
        slot.empty_dir(Path("/tmp/x"), Path("/tmp"))
    parent = Path(cfg["data_root"]) / "slots"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x")
    (parent / "0").symlink_to(outside)
    with pytest.raises(slot.Refused):
        slot.empty_dir(parent / "0", parent)
    assert (outside / "keep").exists()


def test_a_slot_number_outside_the_pool_is_refused(cfg):
    with pytest.raises(slot.Refused):
        slot.slot_dir(cfg, 2)


@pytest.mark.parametrize(
    "bad",
    [
        {"data_root": "/var"},
        {"data_root": "rel/a/b/c"},
        {"slots": 0},
        {"vcpus": True},
        {"qemu": None},
    ],
)
def test_a_bad_configuration_is_refused(tmp_path, bad):
    c = {"data_root": "/var/lib/a/b", "vcpus": 2, "memory_mb": 2048, "disk_gb": 20,
         "job_timeout_s": 60, "claim_wait_s": 0, "qemu": "q", "qemu_img": "qi", "iso_tool": "i",
         "slots": 2, "console_keep_bytes": 0, **bad}  # fmt: skip
    p = tmp_path / "c.json"
    p.write_text(json.dumps(c))
    with pytest.raises(slot.Refused):
        slot.load_config(p)


def test_a_missing_or_bad_golden_pointer_is_refused(cfg):
    images = Path(cfg["data_root"]) / "images"
    (images / "current").write_text("../../etc/passwd\n")
    with pytest.raises(slot.Refused):
        slot.golden_image(cfg)
    (images / "current").write_text("golden-ffffffffffffffff.qcow2\n")
    with pytest.raises(slot.Refused):
        slot.golden_image(cfg)


# ----------------------------------------------------------------------------- the feed side


def test_the_feed_side_takes_put_and_status_only(cfg, capsys):
    assert slot.feed(cfg, "put hnx-ci-a", io.StringIO(ENC + "\n")) == 0
    assert slot.feed(cfg, "status", io.StringIO()) == 0
    out = capsys.readouterr().out.splitlines()
    st = json.loads(out[-1])
    assert st["spooled"] == ["hnx-ci-a"] and st["slots_total"] == 2
    assert st["golden"] == "golden-0123456789abcdef.qcow2"
    for cmd in ("", "sh", "status; id", "put", "put ../x", "put hnx-ci-a extra", "rm hnx-ci-a"):
        with pytest.raises(slot.Refused):
            slot.feed(cfg, cmd, io.StringIO(ENC))


@pytest.mark.parametrize("data", ["", "not base64!", "#cloud-config\nruncmd: [id]", "A" * 70000])
def test_put_refuses_anything_but_encoded_text(cfg, data):
    with pytest.raises(slot.Refused):
        slot.feed_put(cfg, "hnx-ci-a", data)
    assert not list((Path(cfg["data_root"]) / "spool").iterdir())


def test_put_refuses_a_name_already_spooled(cfg):
    _spool(cfg, "hnx-ci-a")
    with pytest.raises(slot.Refused):
        slot.feed_put(cfg, "hnx-ci-a", ENC)


def test_the_user_data_refuses_text_that_could_add_cloud_config():
    with pytest.raises(slot.Refused):
        slot.user_data("x\nruncmd: [id]")


# ----------------------------------------------------------------------------- the golden image


def _build(cfg, run, tmp_path):
    images = Path(cfg["data_root"]) / "images"
    (images / "base-0.img").write_bytes(b"base")
    ud = tmp_path / "user-data"
    ud.write_text("#cloud-config\n")
    return slot.build_golden(cfg, images / "base-0.img", ud, "golden-aaaaaaaaaaaaaaaa.qcow2",
                             "HNX-CI-BUILD-OK 0000000000000000", 2, 2048, 20, 60, runner=run)  # fmt: skip


def test_the_golden_image_is_kept_and_pointed_at_only_with_the_marker(cfg, tmp_path):
    images = Path(cfg["data_root"]) / "images"
    with pytest.raises(slot.Refused):
        _build(cfg, FakeRun(console=b"failed\n"), tmp_path)
    assert (
        not (images / "golden-aaaaaaaaaaaaaaaa.qcow2").exists() and not (images / ".build").exists()
    )
    assert (images / "current").read_text().strip() == "golden-0123456789abcdef.qcow2"
    out = _build(cfg, FakeRun(console=b"...HNX-CI-BUILD-OK 0000000000000000\n"), tmp_path)
    assert out.name == "golden-aaaaaaaaaaaaaaaa.qcow2" and out.is_file()
    assert (images / "current").read_text().strip() == out.name
    assert (images / "golden-0123456789abcdef.qcow2").exists()  # the old image is kept


@pytest.mark.parametrize(
    "console", [b"", b"+ job refs/heads/main\n", b"HNX-CI-BUILD-OK 0000000000000000\n"]
)
def test_an_image_whose_canary_fails_is_neither_kept_nor_pointed_at(cfg, tmp_path, console):
    images = Path(cfg["data_root"]) / "images"
    built = b"HNX-CI-BUILD-OK 0000000000000000\n"
    with pytest.raises(slot.Refused, match="failed its canary run"):
        _build(cfg, FakeRun(console=built, canary=console), tmp_path)
    assert not (images / "golden-aaaaaaaaaaaaaaaa.qcow2").exists()
    assert not (images / ".build").exists()
    assert (images / "current").read_text().strip() == "golden-0123456789abcdef.qcow2"


def test_the_canary_boots_the_new_image_with_no_registration_and_only_once(cfg, tmp_path):
    run = FakeRun(console=b"HNX-CI-BUILD-OK 0000000000000000\n")
    _build(cfg, run, tmp_path)
    (seed,) = run.canary_seeds
    doc = yaml.safe_load(seed)
    assert seed.startswith("#cloud-config\n") and "jit" not in seed
    (script,) = doc["write_files"]
    assert script["content"] == slot.CANARY
    assert "HNX-CI-CANARY-OK aaaaaaaaaaaaaaaa" in doc["runcmd"][0][2]
    overlay = next(a for a in run.calls if a[:2] == ["qemu-img", "create"])
    assert overlay[overlay.index("-b") + 1].endswith("/.build/golden.qcow2")
    # an image that is already there passed when it was built: re-pointed, not booted again
    boots = sum(a[0] == "qemu" for a in run.calls)
    _build(cfg, run, tmp_path)
    assert boots == 2 and sum(a[0] == "qemu" for a in run.calls) == 2


def test_the_canary_script_is_valid_shell():
    subprocess.run(["bash", "-n"], input=slot.CANARY, text=True, check=True)


def test_a_base_image_outside_the_images_directory_is_refused(cfg, tmp_path):
    other = tmp_path / "base.img"
    other.write_bytes(b"x")
    with pytest.raises(slot.Refused):
        slot.build_golden(cfg, other, other, "golden-aaaaaaaaaaaaaaaa.qcow2",
                          "HNX-CI-BUILD-OK 0000000000000000", 2, 2048, 20, 60, runner=FakeRun())  # fmt: skip


# ----------------------------------------------------------------------------- the feeder


def _status(states, spooled=(), total=None, golden="golden-x"):
    return {"slots_total": len(states) if total is None else total, "spooled": list(spooled),
            "golden": golden,
            "slots": {str(i): {"state": s, "runner": f"hnx-ci-r{i}"} for i, s in enumerate(states)}}  # fmt: skip


def test_it_mints_one_per_idle_slot_plus_the_buffer_never_more_than_the_pool():
    assert feeder.wanted(_status(["running", "running"]), 2) == 2
    assert feeder.wanted(_status(["waiting", "done", "running", "running"]), 1) == 3
    assert feeder.wanted(_status(["waiting", "waiting"], spooled=["a", "b"]), 2) == 0
    assert feeder.wanted(_status(["waiting"] * 3), 5) == 3
    # a slot whose state cannot be read is not idle: an unreadable slot directory mints nothing
    assert feeder.wanted(_status(["unknown"] * 4), 2) == 2


def test_an_orphan_is_offline_idle_prefixed_and_held_by_no_slot():
    st = _status(["running", "done"], spooled=["hnx-ci-s"])
    runners = [
        {"id": 1, "name": "hnx-ci-r0", "status": "offline", "busy": False},  # booting in slot 0
        {
            "id": 2,
            "name": "hnx-ci-r1",
            "status": "offline",
            "busy": False,
        },  # slot 1 is done: orphan
        {"id": 3, "name": "hnx-ci-s", "status": "offline", "busy": False},  # spooled
        {"id": 4, "name": "hnx-ci-x", "status": "online", "busy": True},
        {"id": 5, "name": "deploy-1", "status": "offline", "busy": False},  # not the pool's
    ]
    assert [r["id"] for r in feeder.orphans(runners, feeder.held(st))] == [2]


class FakeForge:
    def __init__(self):
        self.vars, self.minted, self.deleted = {}, [], []

    def mint(self, name, labels):
        self.minted.append((name, tuple(labels)))
        return ENC

    def runners(self):
        return []

    def delete_runner(self, rid):
        self.deleted.append(rid)

    def get_var(self, name):
        return self.vars.get(name)

    def set_var(self, name, value):
        self.vars[name] = value


class FakeHost:
    def __init__(self, status):
        self.st, self.puts = status, []

    def status(self):
        if isinstance(self.st, Exception):
            raise self.st
        return json.loads(json.dumps(self.st))

    def put(self, name, jit):
        self.puts.append((name, jit))


def _args(**kw):
    a = {"labels": ["self-hosted", "linux", "x64", "pool"], "on_value": "on", "off_value": "off",
         "selection_var": "POOL", "tag": "t", "buffer": 1, "reap_every": 1, "down_after": 100.0}  # fmt: skip
    a.update(kw)
    return SimpleNamespace(**a)


def test_a_round_feeds_the_idle_slots_and_routes_to_the_pool():
    forge, host = FakeForge(), FakeHost(_status(["waiting", "running"]))
    feeder.Feeder(forge, host, _args()).round()
    assert len(host.puts) == 2 and all(n.startswith("hnx-ci-t-") for n, _ in host.puts)
    assert forge.minted[0][1] == ("self-hosted", "linux", "x64", "pool")
    assert forge.vars["POOL"] == "on"


def test_an_unreachable_pool_is_routed_away_only_after_the_grace_period():
    forge, host = FakeForge(), FakeHost(_status(["waiting"]))
    now = [0.0]
    f = feeder.Feeder(forge, host, _args(), clock=lambda: now[0])
    f.round()
    host.st = RuntimeError("no route")
    now[0] = 50.0
    with pytest.raises(RuntimeError):
        f.round()
    assert forge.vars["POOL"] == "on"
    now[0] = 200.0
    with pytest.raises(RuntimeError):
        f.round()
    assert forge.vars["POOL"] == "off"


def test_a_host_without_a_golden_image_gets_no_registrations():
    forge, host = FakeForge(), FakeHost(_status(["waiting"], golden=None))
    feeder.Feeder(forge, host, _args()).round()
    assert host.puts == [] and forge.minted == []


class _OtherForge(FakeForge):
    def __init__(self, queued):
        super().__init__()
        self.queued = queued

    def queued_jobs(self, labels):
        return self.queued


def test_another_repository_is_fed_only_against_its_queued_jobs():
    other = _OtherForge(3)
    labels = ["self-hosted", "linux", "x64", "ov"]
    forge, host = FakeForge(), FakeHost(_status(["waiting"] * 6))
    extras = [(other, labels, "ov")]
    feeder.Feeder(forge, host, _args(extras=extras)).round()
    mine = [n for n, _ in host.puts if n.startswith("hnx-ci-t-")]
    theirs = [n for n, _ in host.puts if n.startswith("hnx-ci-ov-")]
    assert len(theirs) == 3 and other.minted and other.minted[0][1] == tuple(labels)
    assert len(mine) == 3 and forge.minted  # the room left: 6 idle + 1 buffer, 3 taken by the other
    # its registrations in the spool or booting already cover its queue
    st = _status(["waiting"] * 6, spooled=["hnx-ci-ov-x", "hnx-ci-ov-y", "hnx-ci-ov-z"])
    other2, host2 = _OtherForge(3), FakeHost(st)
    feeder.Feeder(FakeForge(), host2, _args(extras=[(other2, labels, "ov")])).round()
    assert not [n for n, _ in host2.puts if n.startswith("hnx-ci-ov-")]
    assert feeder.supply(st, "ov") == 3 and feeder.supply(st, "other") == 0


def test_a_failing_demand_query_does_not_stop_the_main_feed(capsys):
    class Broken(_OtherForge):
        def queued_jobs(self, labels):
            raise RuntimeError("api down")

    forge, host = FakeForge(), FakeHost(_status(["waiting"]))
    feeder.Feeder(forge, host, _args(extras=[(Broken(1), ["x"], "ov")])).round()
    assert len(host.puts) == 1 and "ov demand failed" in capsys.readouterr().out


def test_also_parses_and_refuses_a_malformed_spec():
    a = feeder.parse(["--repo", "o/r", "--host", "h", "--ssh-key", "k",
                      "--also", "o/ov=self-hosted,hnx-ci-overlay=ov"])  # fmt: skip
    assert a.extras == [("o/ov", ["self-hosted", "hnx-ci-overlay"], "ov")]
    with pytest.raises(SystemExit):
        feeder.parse(["--repo", "o/r", "--host", "h", "--ssh-key", "k", "--also", "bad"])


class _IdleForge(FakeForge):
    def __init__(self, runners, queued=0):
        super().__init__()
        self._runners, self.queued = runners, queued

    def runners(self):
        return self._runners

    def queued_jobs(self, labels):
        return self.queued


def _idle(n, prefix="hnx-ci-t-"):
    return [{"id": i, "name": f"{prefix}{i}", "status": "online", "busy": False} for i in range(n)]


def test_idle_runners_of_the_main_repository_are_released_for_another_repositorys_queue():
    status = _status(["running"] * 4, spooled=["hnx-ci-ov-a", "hnx-ci-ov-b"])  # no slot free
    main = _IdleForge(_idle(3))
    other = _OtherForge(2)
    f = feeder.Feeder(main, FakeHost(status), _args(extras=[(other, ["ov"], "ov")], idle_ttl=0))
    f.round()
    assert sorted(main.deleted) == [0, 1]  # one for one with the queued jobs it starves


def test_nothing_is_released_while_a_slot_is_free_or_nothing_waits():
    main = _IdleForge(_idle(3))
    feeder.Feeder(
        main,
        FakeHost(_status(["waiting", "running"])),
        _args(extras=[(_OtherForge(2), ["ov"], "ov")], idle_ttl=0),
    ).round()
    assert main.deleted == []
    main2 = _IdleForge(_idle(3))
    feeder.Feeder(
        main2,
        FakeHost(_status(["running"] * 3)),
        _args(extras=[(_OtherForge(0), ["ov"], "ov")], idle_ttl=0),
    ).round()
    assert main2.deleted == []


def test_runners_idle_past_the_ttl_are_released_keeping_the_buffer():
    now = [0.0]
    main = _IdleForge(_idle(4))
    f = feeder.Feeder(
        main,
        FakeHost(_status(["running"] * 4)),
        _args(idle_ttl=100.0, reap_every=2),
        clock=lambda: now[0],
    )
    f.round()  # round 1: nothing yet
    f.round()  # round 2 (the reclaim round): first sight, not old
    assert main.deleted == []
    now[0] = 150.0
    f.rounds = 3
    f.round()  # round 4: the oldest go, the buffer (1) stays
    assert sorted(main.deleted) == [0, 1, 2]


def _two_hosts(st_a, st_b, forge=None, **kw):
    forge = forge or FakeForge()
    ha, hb = FakeHost(st_a), FakeHost(st_b)
    now = [0.0]
    f = feeder.Feeder(forge, [("pma", ha), ("pmb", hb)], _args(**kw), clock=lambda: now[0])
    return f, forge, ha, hb, now


def test_one_host_s_spooled_registration_is_not_an_orphan_for_the_other():
    st_a = _status(["waiting"], spooled=["hnx-ci-pma-1-aa"])
    st_b = _status(["waiting"], spooled=["hnx-ci-pmb-1-bb"])
    runners = [
        {"id": 1, "name": "hnx-ci-pma-1-aa", "status": "offline", "busy": False},
        {"id": 2, "name": "hnx-ci-pmb-1-bb", "status": "offline", "busy": False},
        {"id": 3, "name": "hnx-ci-pma-0-dead", "status": "offline", "busy": False},
    ]
    forge = _IdleForge(runners)
    f, _, _, _, _ = _two_hosts(st_a, st_b, forge=forge, buffer=0)
    f.round()
    assert forge.deleted == [3]  # only host A's own dead one; B's spooled one is left alone
    assert feeder.orphans(runners, feeder.held(st_a), "hnx-ci-pma-") == [runners[2]]
    assert feeder.orphans(runners, feeder.held(st_b), "hnx-ci-pmb-") == []
    # the unscoped prefix would have taken A's spooled registration for an orphan of B
    assert runners[0] in feeder.orphans(runners, feeder.held(st_b))


def test_each_host_is_fed_with_its_own_tag_and_buffer():
    f, _, ha, hb, _ = _two_hosts(_status(["waiting"] * 2), _status(["running"]), buffer=1)
    f.round()
    assert len(ha.puts) == 2 and all(n.startswith("hnx-ci-pma-") for n, _ in ha.puts)
    assert len(hb.puts) == 1 and all(n.startswith("hnx-ci-pmb-") for n, _ in hb.puts)


def test_the_switch_stays_on_while_one_of_two_hosts_answers_and_goes_off_when_none_does():
    f, forge, ha, hb, now = _two_hosts(_status(["waiting"]), _status(["waiting"]))
    f.round()
    assert forge.vars["POOL"] == "on"
    ha.st = RuntimeError("no route")
    now[0] = 500.0  # host A silent past down-after, B answering
    with pytest.raises(RuntimeError):
        f.round()
    assert forge.vars["POOL"] == "on" and len(hb.puts) >= 1  # B was still fed
    hb.st = RuntimeError("no route")
    now[0] = 550.0  # B silent, but only for 50 s
    with pytest.raises(RuntimeError):
        f.round()
    assert forge.vars["POOL"] == "on"
    now[0] = 700.0
    with pytest.raises(RuntimeError):
        f.round()
    assert forge.vars["POOL"] == "off"


def test_also_registrations_are_named_and_counted_per_host():
    other = _OtherForge(2)
    labels = ["self-hosted", "ov"]
    f, _, ha, hb, _ = _two_hosts(_status(["waiting"] * 4), _status(["waiting"] * 4),
                                     buffer=0, extras=[(other, labels, "ov")])  # fmt: skip
    f.round()
    assert [n for n, _ in ha.puts if n.startswith("hnx-ci-pma-ov-")]
    assert [n for n, _ in hb.puts if n.startswith("hnx-ci-pmb-ov-")]


def test_a_reserve_keeps_slots_the_main_repository_never_takes():
    labels = ["self-hosted", "ov"]

    def puts(status, queued=0, reserve=2, buffer=2):
        host = FakeHost(status)
        extras = [(_OtherForge(queued), labels, "ov")]
        feeder.Feeder(FakeForge(), host, _args(extras=extras, reserve=reserve, buffer=buffer)).round()  # fmt: skip
        names = [n for n, _ in host.puts]
        theirs = [n for n in names if n.startswith("hnx-ci-ov-")]
        return len(names) - len(theirs), len(theirs)

    assert puts(_status(["waiting"] * 6)) == (4, 0)  # 6 slots less 2, whatever the buffer says
    assert puts(_status(["waiting"] * 6), reserve=0) == (6, 0)
    # its spooled registrations and its slots that are not idle count, an unreadable slot too
    st = _status(["running", "booting", "unknown", "waiting", "waiting", "waiting"])
    assert puts(st) == (1, 0)
    assert puts(_status(["waiting"] * 6, spooled=["hnx-ci-t-a", "hnx-ci-t-b", "hnx-ci-t-c"])) == (1, 0)  # fmt: skip
    # the other repository's do not: it works in its own reserve and leaves the main share alone
    st = _status(["running", "running", "waiting", "waiting", "waiting", "waiting"])
    for i in "01":
        st["slots"][i]["runner"] = f"hnx-ci-ov-{i}"
    assert puts(st) == (4, 0)
    assert puts(st, reserve=1, buffer=0) == (4, 0)  # a share of 5, but only 4 slots are idle
    # the main share is full: the reserve still serves the other repository at once
    assert puts(_status(["running"] * 4 + ["waiting"] * 2), queued=2) == (0, 2)


def test_a_reserve_counts_per_host():
    extras = [(_OtherForge(0), ["ov"], "ov")]
    a = _status(["waiting"] * 4)
    b = _status(["running", "waiting", "waiting", "waiting"])
    b["slots"]["0"]["runner"] = "hnx-ci-pmb-ov-1"
    f, _, ha, hb, _ = _two_hosts(a, b, buffer=0, extras=extras, reserve=1)
    f.round()
    assert len(ha.puts) == 3 and len(hb.puts) == 3


def test_a_host_whose_every_slot_is_reserved_does_not_switch_the_pool_on():
    now = [0.0]
    forge, host = FakeForge(), FakeHost(_status(["waiting"] * 2))
    extras = [(_OtherForge(0), ["ov"], "ov")]
    f = feeder.Feeder(forge, host, _args(extras=extras, reserve=2), clock=lambda: now[0])
    f.round()
    assert "POOL" not in forge.vars and host.puts == []
    now[0] = 200.0
    f.round()
    assert forge.vars["POOL"] == "off"


def test_a_main_repository_over_its_share_at_a_restart_gets_no_more_and_loses_no_busy_runner():
    # 24 slots, 6 reserved: 22 already run its jobs when a new feeder process starts
    busy = [{"id": i, "name": f"hnx-ci-r{i}", "status": "online", "busy": True} for i in range(22)]
    forge = _IdleForge(busy)
    host = FakeHost(_status(["running"] * 22 + ["waiting"] * 2))
    extras = [(_OtherForge(5), ["ov"], "ov")]
    f = feeder.Feeder(forge, host, _args(extras=extras, reserve=6, buffer=2, idle_ttl=1.0))
    f.round()
    assert host.puts and all(n.startswith("hnx-ci-ov-") for n, _ in host.puts)
    f.rounds = 100
    f.round()
    assert forge.minted == [] and forge.deleted == []


def test_reserve_needs_another_repository():
    base = ["--repo", "o/r", "--host", "h", "--ssh-key", "k"]
    also = ["--also", "o/ov=hnx-ci-overlay=ov"]
    assert feeder.parse(base).reserve == 0
    assert feeder.parse([*base, *also, "--reserve", "6"]).reserve == 6
    for bad in (["--reserve", "6"], [*also, "--reserve", "-1"], [*also, "--tag", "ov"]):
        with pytest.raises(SystemExit):
            feeder.parse(base + bad)


def _ups(waiting, working, prefix="hnx-ci-r"):
    """The forge's runners of the first slots: so many wait for a job, so many have one."""
    return [
        {"id": i, "name": f"{prefix}{i}", "status": "online", "busy": i >= waiting}
        for i in range(waiting + working)
    ]


def test_warm_lets_only_so_many_wait_and_tops_them_up_as_jobs_take_them():
    def puts(status, runners=(), warm=3, **kw):
        host = FakeHost(status)
        extras = [(_OtherForge(0), ["ov"], "ov")]
        forge = _IdleForge(list(runners))
        feeder.Feeder(forge, host, _args(extras=extras, buffer=2, warm=warm, **kw)).round()
        return len(host.puts)

    assert puts(_status(["waiting"] * 8)) == 3
    assert puts(_status(["waiting"] * 8), warm=0) == 8  # as before: every free slot
    # spooled, booting and up without a job all wait; one with a job does not
    st = _status(["running", "running", "booting", "waiting", "waiting"], spooled=["hnx-ci-t-a"])
    assert puts(st, _ups(2, 0)) == 0
    assert puts(st, _ups(1, 1)) == 0
    assert puts(st, _ups(0, 2)) == 1
    # a runner that is up and not listed yet still waits, another repository's never counts
    st = _status(["running", "running", "waiting", "waiting", "waiting"])
    assert puts(st) == 1
    st["slots"]["0"]["runner"] = "hnx-ci-ov-1"
    assert puts(st) == 2
    # a slot that cannot be read says no name: it must not take a place for ever
    st = _status(["unknown", "waiting", "waiting", "waiting", "waiting"])
    st["slots"]["0"]["runner"] = None
    assert puts(st) == 3
    # the reserve still holds when it leaves less than that
    assert puts(_status(["waiting"] * 8), reserve=6) == 2


def test_with_warm_no_runner_of_the_main_repository_is_ever_released():
    now = [0.0]
    main, other = _IdleForge(_idle(3)), _OtherForge(2)
    other.runners = lambda: _idle(1, "hnx-ci-ov-")
    extras = [(other, ["ov"], "ov")]
    status = _status(["running"] * 4, spooled=["hnx-ci-ov-a", "hnx-ci-ov-b"])  # no slot is free
    args = _args(extras=extras, idle_ttl=100.0, warm=3)
    f = feeder.Feeder(main, FakeHost(status), args, clock=lambda: now[0])
    f.round()
    now[0] = 150.0
    f.round()
    f.round()
    assert main.deleted == []
    assert other.deleted == [0]  # its own idle runners still go: nothing tops them up


def test_who_works_is_asked_once_a_round_for_all_hosts_and_not_again_too_soon():
    now, asked = [0.0], []
    forge = _IdleForge([])
    forge.runners = lambda: asked.append(now[0]) or []
    hosts = [(t, FakeHost(_status(["waiting"] * 4))) for t in ("pma", "pmb")]
    args = _args(warm=2, demand_interval=15.0, reap_every=100)
    f = feeder.Feeder(forge, hosts, args, clock=lambda: now[0])
    f.rounds = 1
    for t in (0.0, 5.0, 10.0, 15.0):
        now[0] = t
        f.round()
    assert asked == [0.0, 15.0]


def test_warm_is_never_negative():
    base = ["--repo", "o/r", "--host", "h", "--ssh-key", "k"]
    assert feeder.parse(base).warm == 0
    assert feeder.parse([*base, "--warm", "8"]).warm == 8
    with pytest.raises(SystemExit):
        feeder.parse([*base, "--warm", "-1"])


def test_idle_runners_are_released_only_from_their_own_host():
    runners = _idle(2, "hnx-ci-pma-") + [
        {"id": 10 + i, "name": f"hnx-ci-pmb-{i}", "status": "online", "busy": False}
        for i in range(2)
    ]
    forge = _IdleForge(runners)
    f, _, _, _, _ = _two_hosts(_status(["running"] * 2), _status(["running"] * 2),
                                 forge=forge, buffer=0, idle_ttl=1.0, reap_every=2)  # fmt: skip
    f.rounds = 1
    f.round()  # first sight
    f.targets[0].seen = dict.fromkeys(f.targets[0].seen, -10.0)
    f.targets[1].seen = dict.fromkeys(f.targets[1].seen, -10.0)
    f.rounds = 3
    f.round()
    assert sorted(forge.deleted) == [0, 1, 10, 11]
    assert feeder.idle_runners(runners, "hnx-ci-pma-") == runners[:2]


def test_pool_and_single_host_cli_forms():
    a = feeder.parse(["--repo", "o/r", "--host", "u@h", "--ssh-key", "k"])
    assert a.pools == [("pool", "u@h")] and a.tag == "pool"
    a = feeder.parse(["--repo", "o/r", "--host", "u@h", "--tag", "pma", "--ssh-key", "k"])
    assert a.pools == [("pma", "u@h")]
    a = feeder.parse(["--repo", "o/r", "--ssh-key", "k",
                      "--pool", "pma=u@host-a", "--pool", "pmb=u@host-b"])  # fmt: skip
    assert a.pools == [("pma", "u@host-a"), ("pmb", "u@host-b")]
    base = ["--repo", "o/r", "--ssh-key", "k"]
    for bad in (
        ["--pool", "pma=u@a", "--host", "u@b"],
        ["--pool", "pma=u@a", "--tag", "x"],
        ["--pool", "pma=u@a", "--pool", "pma=u@b"],
        ["--pool", "u@a"],
        ["--pool", "p-a=u@a"],
        [],
    ):
        with pytest.raises(SystemExit):
            feeder.parse(base + bad)


class _CountingForge(_OtherForge):
    def __init__(self, queued):
        super().__init__(queued)
        self.asks = 0

    def queued_jobs(self, labels):
        self.asks += 1
        if isinstance(self.queued, Exception):
            raise self.queued
        return self.queued


def test_an_also_repository_s_demand_is_asked_once_a_round_for_all_hosts():
    other = _CountingForge(2)
    f, _, ha, hb, _ = _two_hosts(_status(["waiting"] * 4), _status(["waiting"] * 4),
                                 buffer=0, extras=[(other, ["ov"], "ov")])  # fmt: skip
    f.round()
    assert other.asks == 1
    assert len(ha.puts) >= 2 and len(hb.puts) >= 2  # each host still covers the queue itself
    f.round()
    assert other.asks == 2


def test_demand_is_asked_at_most_every_demand_interval():
    other, now = _CountingForge(0), [0.0]
    args = _args(extras=[(other, ["ov"], "ov")], demand_interval=20.0)
    f = feeder.Feeder(FakeForge(), FakeHost(_status(["waiting"])), args, clock=lambda: now[0])
    for now[0] in (0.0, 5.0, 10.0, 15.0):
        f.round()
    assert other.asks == 1
    now[0] = 20.0
    f.round()
    assert other.asks == 2


def test_with_the_default_intervals_the_demand_is_asked_every_round():
    a = feeder.parse(["--repo", "o/r", "--host", "u@h", "--ssh-key", "k", "--also", "o/ov=ov=ov"])
    other, now = _CountingForge(0), [0.0]
    a.extras = [(other, ["ov"], "ov")]
    f = feeder.Feeder(FakeForge(), FakeHost(_status(["waiting"])), a, clock=lambda: now[0])
    for i in range(4):
        now[0] = i * a.interval
        f.round()
    assert other.asks == 4


def test_a_failed_demand_question_leaves_no_stale_number_and_is_not_repeated_at_once(capsys):
    other, now = _CountingForge(1), [0.0]
    host = FakeHost(_status(["waiting"] * 2))
    args = _args(extras=[(other, ["ov"], "ov")], demand_interval=20.0, buffer=0)
    f = feeder.Feeder(FakeForge(), host, args, clock=lambda: now[0])
    f.round()
    other.queued, now[0] = RuntimeError("api down"), 20.0
    host.puts.clear()
    for now[0] in (20.0, 25.0, 39.0):
        f.round()
    assert other.asks == 2 and not [n for n, _ in host.puts if "-ov-" in n]
    assert capsys.readouterr().out.count("ov demand failed") == 1


def test_an_answer_used_again_registers_nothing_twice_for_a_job_already_taken():
    other, now = _CountingForge(2), [0.0]
    host = FakeHost(_status(["waiting"] * 6))
    args = _args(extras=[(other, ["ov"], "ov")], demand_interval=20.0, buffer=0)
    f = feeder.Feeder(_IdleForge(_idle(3)), host, args, clock=lambda: now[0])
    f.round()
    theirs = [n for n, _ in host.puts if "-ov-" in n]
    assert len(theirs) == 2
    # both VMs have started their jobs; the answer from before still says two are queued
    host.st = _status(["running"] * 6)
    for i, name in enumerate(theirs):
        host.st["slots"][str(i)]["runner"] = name
    host.puts.clear()
    now[0] = 5.0
    f.round()
    assert host.puts == [] and f.forge.deleted == []  # nor is an idle runner released for them
    now[0] = 20.0  # asked again: two jobs still (or newly) queued are served
    f.round()
    assert len([n for n, _ in host.puts if "-ov-" in n]) == 2


def _headers(**kw):
    m = email.message.Message()
    for k, v in kw.items():
        m[k.replace("_", "-")] = str(v)
    return m


class FakeApi:
    """The forge's REST API as an opener: ETags, 304, a rate limit and the calls it was sent."""

    def __init__(self, runs=0):
        self.runs, self.sent, self.counted, self.limit = runs, [], 0, None

    def __call__(self, req, timeout):
        path = req.full_url.split("/repos/", 1)[1]
        self.sent.append((req.get_method(), path, req.get_header("If-none-match")))
        if self.limit:
            code, head = self.limit
            raise urllib.error.HTTPError(req.full_url, code, "refused", head, None)
        if path.endswith("/jobs?per_page=100"):
            doc = {"jobs": []}
        elif "status=in_progress" in path:
            doc = {"workflow_runs": [{"id": i} for i in range(self.runs)]}
        elif "generate-jitconfig" in path:
            doc = {"encoded_jit_config": ENC}
        else:
            doc = {"workflow_runs": [], "runners": [], "value": "on"}
        raw = json.dumps(doc).encode()
        etag = f'"{len(raw)}-{hash(raw)}"'
        if req.get_header("If-none-match") == etag:
            raise urllib.error.HTTPError(req.full_url, 304, "not modified", _headers(), None)
        self.counted += 1
        r = io.BytesIO(raw)
        r.headers = _headers(ETag=etag)
        return r


def test_a_get_is_conditional_and_a_304_gives_the_kept_answer():
    api = FakeApi(runs=1)
    forge = feeder.Forge("o/r", "t0ken", opener=api)
    first = forge.call("GET", "/actions/runs?status=in_progress&per_page=100")
    first["workflow_runs"].clear()  # a caller cannot spoil the kept answer
    again = forge.call("GET", "/actions/runs?status=in_progress&per_page=100")
    assert again == {"workflow_runs": [{"id": 0}]}
    assert api.sent[0][2] is None and api.sent[1][2] and api.counted == 1
    assert (forge.budget.sent, forge.budget.unchanged) == (2, 1)


def test_the_kept_answers_are_bounded():
    forge = feeder.Forge("o/r", "t0ken", opener=FakeApi())
    for i in range(feeder.CACHED + 50):
        forge.call("GET", f"/actions/runs/{i}/jobs?per_page=100")
    assert len(forge._seen) == feeder.CACHED
    assert f"/actions/runs/{feeder.CACHED + 49}/jobs?per_page=100" in forge._seen


def _limited(limit, host=None, **kw):
    now, api = [0.0], FakeApi()
    budget = feeder.Budget(clock=lambda: now[0], wall=lambda: 1000.0 + now[0])
    forge = feeder.Forge("o/r", "t0ken", opener=api, budget=budget)
    other = feeder.Forge("o/ov", "t0ken", opener=api, budget=budget)
    host = host or FakeHost(_status(["waiting"]))
    args = _args(extras=[(other, ["ov"], "ov")], demand_interval=20.0, **kw)
    api.limit = limit
    return feeder.Feeder(forge, host, args, clock=lambda: now[0]), api, host, now


@pytest.mark.parametrize(
    ("limit", "wait"),
    [
        ((403, _headers(x_ratelimit_remaining=0, x_ratelimit_reset=1600)), 600),
        ((429, _headers(retry_after=90)), 90),
        ((403, _headers(x_ratelimit_remaining=0, x_ratelimit_reset=999999)), 3600),
    ],
)
def test_a_rate_limit_stops_the_asking_with_one_line_at_each_end(limit, wait, capsys):
    f, api, host, now = _limited(limit)
    for now[0] in (0.0, 5.0, wait / 2, wait - 1.0):
        f.round()  # no error: nothing for the loop to print each round
    assert len(api.sent) == 1 and host.puts == []
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and f"no REST calls for {wait} s" in out and "t0ken" not in out
    api.limit, now[0] = None, float(wait)
    f.round()
    out = capsys.readouterr().out
    assert out.count("rate limit over") == 1 and host.puts and "t0ken" not in out


def test_a_refused_mint_is_a_rate_limit_like_any_other(capsys):
    f, api, host, _ = _limited(None, selection_var="")
    limit = (403, _headers(x_ratelimit_remaining=0, x_ratelimit_reset=1600))

    def mint_refused(req, timeout):
        api.limit = limit if req.get_method() == "POST" else None
        return api(req, timeout)

    f.forge._open = mint_refused
    f.round()
    sent = len(api.sent)
    f.round()
    assert len(api.sent) == sent and host.puts == []
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "rate limited" in out


def test_a_refused_demand_question_is_not_reported_as_a_failed_one(capsys):
    f, api, host, now = _limited(None, selection_var="")
    limit = (429, _headers(retry_after=600))

    def runs_refused(req, timeout):
        api.limit = limit if "/actions/runs?" in req.full_url else None
        return api(req, timeout)

    f.extras[0][0]._open = runs_refused
    f.round()
    assert host.puts == [] and len(api.sent) == 1
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "demand failed" not in out
    f.extras[0][0]._open, api.limit, now[0] = api, None, 600.0
    f.round()  # asked again as soon as the limit is over
    assert len(api.sent) > 1 and host.puts


def _refusal(code, body=b"", **head):
    fp = io.BytesIO(body)
    return urllib.error.HTTPError("https://example.com", code, "refused", _headers(**head), fp)


SECONDARY = b'{"message": "You have exceeded a Secondary Rate Limit. secret-body-text"}'


@pytest.mark.parametrize(
    ("error", "wait"),
    [
        (_refusal(429), 60),
        # calls remain, so the reset time of the primary allowance says nothing about this one
        (_refusal(429, x_ratelimit_remaining=4000, x_ratelimit_reset=4000), 60),
        (_refusal(403, SECONDARY, x_ratelimit_remaining=4000, x_ratelimit_reset=4000), 60),
        (_refusal(403, SECONDARY, retry_after=7), 7),
    ],
)
def test_a_secondary_rate_limit_without_headers_is_a_rate_limit(error, wait, capsys):
    budget = feeder.Budget(clock=lambda: 0.0, wall=lambda: 1000.0)
    assert budget.refused(error) and budget.until == wait
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "secret-body-text" not in out


def test_a_plain_403_is_an_error_not_a_rate_limit():
    body = b'{"message": "Resource not accessible by personal access token"}'
    f, _, _, _ = _limited(None)
    error = _refusal(403, body, x_ratelimit_remaining=4000)

    def refused(req, timeout):
        raise error

    f.forge._open = refused
    with pytest.raises(urllib.error.HTTPError):
        f.round()
    assert f.budget.until is None


def test_a_rate_limit_never_switches_the_pool_off_but_a_silent_host_still_does():
    f, api, host, now = _limited(None)
    f.round()
    api.limit = (403, _headers(x_ratelimit_remaining=0, x_ratelimit_reset=4600))
    now[0] = 30.0
    f.round()
    now[0] = 1000.0  # far past --down-after, the host answering all along
    f.round()
    host.st = RuntimeError("no route")  # silent for 50 s only
    api.limit, now[0] = None, 1050.0
    f.budget.until = now[0]
    with pytest.raises(RuntimeError):
        f.round()
    assert not [s for s in api.sent if s[0] in ("POST", "PATCH") and "variables" in s[1]]
    now[0] = 1200.0  # silent past --down-after: its own silence switches it off
    f.forge.get_var = lambda name: "on"
    written = []
    f.forge.set_var = lambda name, value: written.append(value)
    with pytest.raises(RuntimeError):
        f.round()
    assert written == ["off"]


def test_the_number_of_calls_is_printed_once_an_hour(capsys):
    f, _, _, now = _limited(None)
    f.round()
    now[0] = 3599.0
    f.round()
    assert "REST calls" not in capsys.readouterr().out
    sent, unchanged = f.budget.sent, f.budget.unchanged
    now[0] = 3600.0
    f.round()
    line = f"REST calls in the last hour: {sent} sent, {unchanged} of them answered 304"
    assert capsys.readouterr().out.count(line) == 1
    assert f.budget.sent < sent


@pytest.mark.parametrize(("runs", "most"), [(0, 800), (3, 1500)])
def test_an_hour_of_the_measured_set_up_stays_far_inside_the_allowance(runs, most):
    """--interval 5, two hosts, one --also repository, the other options at their defaults."""
    now, api = [0.0], FakeApi(runs)
    budget = feeder.Budget(clock=lambda: now[0])
    a = feeder.parse(["--repo", "o/r", "--ssh-key", "k", "--pool", "pma=u@host-a",
                      "--pool", "pmb=u@host-b", "--also", "o/ov=ov=ov",
                      "--interval", "5", "--selection-var", "POOL"])  # fmt: skip
    a.extras = [(feeder.Forge("o/ov", "t", opener=api, budget=budget), ["ov"], "ov")]
    f = feeder.Feeder(
        feeder.Forge("o/r", "t", opener=api, budget=budget),
        # at rest each host already holds its --buffer of spooled registrations: nothing to mint
        [
            (tag, FakeHost(_status(["running"] * 4, spooled=[f"hnx-ci-{tag}-{i}" for i in "ab"])))
            for tag, _ in a.pools
        ],
        a,
        clock=lambda: now[0],
    )
    for i in range(720):
        now[0] = i * 5.0
        f.round()
    print(f"runs={runs}: {len(api.sent)} sent, {api.counted} counted")
    demand = 240 * (2 + runs)
    listings = 4 * 36 * 2  # orphans and idle runners: two hosts, two repositories
    assert len(api.sent) == demand + listings + 1 <= most
    assert api.counted < 20  # nothing changes here, so nearly every answer is a 304


# ----------------------------------------------------------------------------- the job-started hook
HOOK = FILES / "hnx_ci_job_started.sh"
POOL_REPO = "owner-fake/repo-fake"
PUSH = {
    "GITHUB_REPOSITORY": POOL_REPO,
    "GITHUB_EVENT_NAME": "push",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_WORKFLOW_REF": f"{POOL_REPO}/.github/workflows/ci.yml@refs/heads/main",
}
PULL = {
    "GITHUB_REPOSITORY": POOL_REPO,
    "GITHUB_EVENT_NAME": "pull_request",
    "GITHUB_REF": "refs/pull/7/merge",
    "GITHUB_WORKFLOW_REF": f"{POOL_REPO}/.github/workflows/ci.yml@refs/pull/7/merge",
}


def _hook(tmp_path, env, head=POOL_REPO, payload=None, script=HOOK):
    import os

    from tests.suite_policy import require_tool

    bash = require_tool("bash")
    require_tool("jq")
    event = tmp_path / "event.json"
    event.write_text(
        payload
        if payload is not None
        else json.dumps({"pull_request": {"head": {"repo": {"full_name": head}}}})
    )
    return subprocess.run(
        [bash, str(script)], capture_output=True, text=True,
        env={"PATH": os.environ["PATH"], "GITHUB_EVENT_PATH": str(event), **env},
    )  # fmt: skip


def test_the_hook_accepts_a_push_to_main_and_a_same_repository_pull_request(tmp_path):
    for env in (PUSH, PULL):
        r = _hook(tmp_path, env)
        assert r.returncode == 0 and "accepted" in r.stdout, r.stderr


@pytest.mark.parametrize(
    ("env", "kwargs", "why"),
    [
        # a fork's pull request: its own workflow file named the pool's labels
        (PULL, {"head": "fork-owner-fake/repo-fake"}, "not from"),
        (PULL, {"payload": "{}"}, "head repository"),
        (PULL, {"payload": "not json"}, "not JSON"),
        # the right head, a workflow file the pull request added
        ({**PULL, "GITHUB_WORKFLOW_REF": f"{POOL_REPO}/.github/workflows/x.yml@refs/pull/7/merge"}, {}, "ci.yml"),
        ({**PULL, "GITHUB_REF": "refs/heads/evil"}, {}, "merge ref"),
        # a push to another branch, or from another workflow file
        ({**PUSH, "GITHUB_REF": "refs/heads/evil",
          "GITHUB_WORKFLOW_REF": f"{POOL_REPO}/.github/workflows/ci.yml@refs/heads/evil"}, {}, "only main"),
        ({**PUSH, "GITHUB_WORKFLOW_REF": f"{POOL_REPO}/.github/workflows/x.yml@refs/heads/main"}, {}, "ci.yml"),
        ({**PUSH, "GITHUB_WORKFLOW_REF": "other-fake/repo/.github/workflows/ci.yml@refs/heads/main"}, {}, "ci.yml"),
        # every other event
        ({**PUSH, "GITHUB_EVENT_NAME": "pull_request_target"}, {}, "event"),
        ({**PUSH, "GITHUB_EVENT_NAME": "workflow_dispatch"}, {}, "event"),
        ({**PUSH, "GITHUB_EVENT_NAME": "schedule"}, {}, "event"),
        ({**PUSH, "GITHUB_REPOSITORY": ""}, {}, "owner/repo"),
    ],
)  # fmt: skip
def test_the_hook_refuses_every_other_job(tmp_path, env, kwargs, why):
    r = _hook(tmp_path, env, **kwargs)
    assert r.returncode == 1 and r.stdout == "", r.stdout
    assert "refusing this job" in r.stderr and why in r.stderr, r.stderr


# The same pool serves a public repository (never listed) and a private one (listed in the
# root-owned file beside the hook).  One table: who may run what.
PUBLIC, PRIVATE = "example/public", "example/private.repo"
LIST = (
    "# OWNER/NAME WORKFLOW EVENT,EVENT\n"
    f"{PRIVATE} checks.yml push,pull_request,merge_group,schedule,workflow_dispatch\n"
    f"{PRIVATE} nightly.yml schedule\n"
)
SHA = "0123456789abcdef0123456789abcdef01234567"
MAIN, BRANCH, MERGE = "refs/heads/main", "refs/heads/topic", "refs/pull/7/merge"
QUEUE = f"refs/heads/gh-readonly-queue/main/pr-7-{SHA}"
OTHER_QUEUE = f"refs/heads/gh-readonly-queue/topic/pr-7-{SHA}"
ACC, REF = "accepted", "refused"

# case: (event, ref, public repository, private repository, other settings)
TABLE = {
    "push main": ("push", MAIN, ACC, ACC, {}),
    "push branch": ("push", BRANCH, REF, REF, {}),
    "pull_request same repo": ("pull_request", MERGE, ACC, ACC, {}),
    "pull_request from a fork": ("pull_request", MERGE, REF, REF, {"head": "example/fork"}),
    "pull_request with a deleted fork": ("pull_request", MERGE, REF, REF, {"payload": "{}"}),
    "merge_group queue ref": ("merge_group", QUEUE, REF, ACC, {}),
    "merge_group other ref": ("merge_group", MAIN, REF, REF, {}),
    "merge_group queue of another branch": ("merge_group", OTHER_QUEUE, REF, REF, {}),
    "schedule main": ("schedule", MAIN, REF, ACC, {}),
    "schedule branch": ("schedule", BRANCH, REF, REF, {}),
    "workflow_dispatch main": ("workflow_dispatch", MAIN, REF, ACC, {}),
    "workflow_dispatch branch": ("workflow_dispatch", BRANCH, REF, REF, {}),
    "pull_request_target": ("pull_request_target", MAIN, REF, REF, {}),
    "issue_comment": ("issue_comment", MAIN, REF, REF, {}),
    "workflow_run": ("workflow_run", MAIN, REF, REF, {}),
    "unlisted workflow file": ("push", MAIN, REF, REF, {"file": "deploy.yml"}),
    "listed file, event not listed for it": ("push", MAIN, REF, REF, {"file": "nightly.yml"}),
    "a second line of the list": ("schedule", MAIN, REF, ACC, {"file": "nightly.yml"}),
    "no list file, merge_group": ("merge_group", QUEUE, REF, REF, {"list": None}),
    "no list file, push main from ci.yml": (
        "push",
        MAIN,
        ACC,
        ACC,
        {"list": None, "file": "ci.yml"},
    ),
}


def _listed_hook(tmp_path, listing=LIST):
    script = tmp_path / "job-started.sh"
    script.write_text(HOOK.read_text())
    if listing is not None:
        (tmp_path / "private-jobs").write_text(listing)
    return script


def _job(tmp_path, repo, event, ref, file, script, extra=None, **kwargs):
    env = {
        "GITHUB_REPOSITORY": repo,
        "GITHUB_EVENT_NAME": event,
        "GITHUB_REF": ref,
        "GITHUB_WORKFLOW_REF": f"{repo}/.github/workflows/{file}@{ref}",
        **(extra or {}),
    }
    return _hook(tmp_path, env, head=kwargs.pop("head", repo), script=script, **kwargs)


def _verdict(r):
    if r.returncode == 0:
        assert "accepted" in r.stdout, r.stdout
        return ACC
    assert r.returncode == 1 and r.stdout == "", r.stdout
    assert r.stderr.startswith("hnx-ci runner: refusing this job: "), r.stderr
    assert r.stderr.count("\n") == 1, r.stderr
    return REF


@pytest.mark.parametrize("case", TABLE)
def test_the_hook_table_of_who_may_run_what(tmp_path, case):
    event, ref, public, private, other = TABLE[case]
    other = dict(other)
    script = _listed_hook(tmp_path, other.pop("list", LIST))
    file = other.pop("file", None)
    for repo, own, want in ((PUBLIC, "ci.yml", public), (PRIVATE, "checks.yml", private)):
        r = _job(tmp_path, repo, event, ref, file or own, script, **other)
        assert _verdict(r) == want, (repo, r.stdout, r.stderr)


def test_the_hook_compares_repository_names_as_strings_not_patterns(tmp_path):
    script = _listed_hook(tmp_path)
    r = _job(tmp_path, "example/privateXrepo", "merge_group", QUEUE, "checks.yml", script)
    assert _verdict(r) == REF, r.stderr


def test_the_hook_reads_its_list_only_from_its_own_directory(tmp_path):
    script = _listed_hook(tmp_path, None)
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "private-jobs").write_text(f"{PUBLIC} checks.yml merge_group\n")
    extra = dict.fromkeys(("list", "HNX_CI_PRIVATE_JOBS"), str(other / "private-jobs"))
    extra |= {"self": str(other / "job-started.sh"), "BASH_SOURCE": str(other / "job-started.sh")}
    r = _job(tmp_path, PUBLIC, "merge_group", QUEUE, "checks.yml", script, extra=extra)
    assert _verdict(r) == REF, r.stderr


@pytest.mark.parametrize("file", ["checks.yml", "ci.yml"])
def test_a_listed_merge_group_needs_the_workflow_at_the_queue_ref(tmp_path, file):
    script = _listed_hook(tmp_path)
    env = {
        "GITHUB_REPOSITORY": PRIVATE,
        "GITHUB_EVENT_NAME": "merge_group",
        "GITHUB_REF": QUEUE,
        "GITHUB_WORKFLOW_REF": f"{PRIVATE}/.github/workflows/{file}@{BRANCH}",
    }
    assert _verdict(_hook(tmp_path, env, script=script)) == REF
