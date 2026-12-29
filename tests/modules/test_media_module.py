# SPDX-License-Identifier: Apache-2.0
"""The media provider module, ``modules/media`` (modules/media/README.md).

* The public tree loads clean and the module's ``roles/`` holds only its one contributed role.
* The manifest says what the README says: local accounts and one optional secret (health's API key), internet egress that the
  site must grant, a pinned image whose version is the product's, a read-only library at a
  configurable path, CPU transcoding.
* A fictional overlay that places it on a guest (and grants its egress and public route) passes
  ``hnx modules check --overlay`` and renders ``modules.yml`` on ``mod_media_server``; a registry
  row that differs, an ungranted egress and a guest without the ``base`` baseline are refused.
* The module's own probe reads the three anonymous endpoints from the resolved endpoint only.
* role_lint passes the role and the lifecycle playbooks.
* The leftover-stream cleaner (files/hnx_media_leftover_streams.py), run against a temp folder with
  an invented /proc and docker: what counts as a stream and as in use, what is never touched.
"""

from __future__ import annotations

import copy
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.conform.adapters._env import AdapterConfigError
from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from tests.modules.media_front import Server
from tests.modules.play_vars import without_footprint

ROOT = Path(__file__).resolve().parents[2]

FIXTURES = Path(__file__).resolve().parent / "fixtures"
MODULE = ROOT / "modules" / "media"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
REQUIRED = sorted(
    s
    for s, d in ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"].items()
    if d.get("required_in_core")
)


class _NoAliases(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def _dump(doc) -> str:
    return yaml.dump(doc, Dumper=_NoAliases, sort_keys=False)


def _args(ov: Path) -> list[str]:
    return [
        "--root", str(ROOT), "--overlay", str(ov),
        "--keyring", str(ROOT / "examples" / "keyring" / "keyring.json"),
        "--mcp-catalog", str(ROOT / "examples" / "mcp"),
    ]  # fmt: skip


def bound_row() -> dict:
    row = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]["media"]
    version = str(ld.load_yaml(MODULE / "module.yml")["product"]["version"])
    return {
        **copy.deepcopy(row),
        "host": "media-1",
        "version": version,
        "public_hostname": "media.lab.example.internal",
    }


def overlay(tmp: Path) -> Path:
    lab = tmp / "lab"
    (lab / "guests").mkdir(parents=True)
    reg = ld.load_yaml(ROOT / "examples" / "services.yml")
    reg["hosts"]["media-1"] = {"address": GUEST, "zone": "mgmt", "role": "media"}
    reg["services"]["media-server"] = bound_row()
    hosts = {"agent-runtime": "runtime-core", "backup": "secrets-core", "broker": "idp-core",
             "edge": "edge-core", "records": "lake-core"}  # fmt: skip
    for i, (slot, host) in enumerate(sorted(hosts.items())):
        reg["services"][f"{slot}-incumbent"] = {
            "capability": slot, "impl": "example", "host": host, "protocol": "tcp",
            "port": 7001 + i, "health": {"kind": "none"}, "owner": "platform-team",
            "version": "1.0", "tls": "none",
        }  # fmt: skip
    (lab / "services.yml").write_text(_dump(reg))
    shutil.copy(FIXTURES / "guests" / "_baselines.yml", lab / "guests" / "_baselines.yml")
    (lab / "guests" / "media-1.yml").write_text(
        "# SPDX-License-Identifier: Apache-2.0\n"
        "id: guest:media-1\nkind: vm\nprovisioning: terraform\nstatus: planned\n"
        "placement: {node: hv-01, vmid: 241, vmid_scheme: freeform}\n"
        "resources:\n  cpu: {cores: 4}\n  memory: {size_mb: 14336}\n"
        "  disks: [{name: rootfs, size_gb: 40, pool: fast}]\n"
        "image: {logical: debian-13-cloudinit, kind: template-clone, os_type: linux-6}\n"
        "cloudinit: {user: ansible, ssh_authorized_keys: [operator]}\n"
        f"network: {{zone: mgmt, ip: {GUEST}}}\n"
        "capability: cap:media\nbackup: {policy: none}\n"
        "owners: {primary: platform-team}\nbaseline: {names: [base]}\n"
    )
    rows = {n: r["capability"] for n, r in reg["services"].items()}
    incumbents = {
        slot: {"service": next(n for n, c in rows.items() if c == slot), "why": "fictional"}
        for slot in REQUIRED
    }
    sel = {
        "profile": "media-pilot",
        "hosts": {"media": {"guest": "guest:media-1"}},
        "slots": {"media": [{"provider": "media", "instance": "media-server", "placement": {"server": "media"}}]},
        "incumbents": incumbents,
        "grants": {"egress": {"media": {"server": ["internet"]}}, "public_routes": {"media": ["media"]}},
    }  # fmt: skip
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


def _check(ov: Path, capsys) -> tuple[int, str]:
    code = mcli.main(["check", *_args(ov)])
    return code, capsys.readouterr().out


# ----------------------------------------------------------------------------- the public tree


@pytest.mark.static
def test_the_public_tree_loads_clean(capsys):
    code = mcli.main(["check", "--root", str(ROOT)])
    out = capsys.readouterr().out
    assert code == 0, out
    public = sum(1 for p in (ROOT / "modules").iterdir() if (p / "module.yml").is_file())
    assert out.rstrip().endswith(f"{public} module(s), 0 problem(s)")


@pytest.mark.static
def test_roles_holds_only_the_contributed_role():
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["media"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))
    manifest = ld.load_yaml(MODULE / "module.yml")
    assert [c["file"] for c in manifest["contributes"]["roles"]] == ["roles/media"]


def test_the_manifest_keeps_local_accounts_and_declares_its_egress():
    manifest = ld.load_yaml(MODULE / "module.yml")
    # the accounts are the server's own; the one secret is the API key health counts libraries with,
    # and it is the one the role reads
    assert [c["secret"] for c in manifest["credentials"]] == ["secret:media/api-token"]
    defaults = ld.load_yaml(MODULE / "roles" / "media" / "defaults" / "main.yml")
    assert defaults["media_api_login_ref"] == "secret:media/api-token"
    assert defaults["media_health_min_libraries"] == 0  # read only when a site sets a minimum
    assert defaults["media_health_new_files_hours"] == 0  # opt-in
    assert manifest["egress"][0]["to"] == ["internet"]
    row = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]["media"]
    assert row["auth"] == "own" and row["port"] == 8096 and row["health"]["path"] == "/health"
    assert "version" not in row  # a provider's row takes product.version
    assert "forward" not in str(row).lower()  # no SSO in front of the TV clients


def test_the_image_pin_is_the_product_version_and_a_digest():
    defaults = ld.load_yaml(MODULE / "roles" / "media" / "defaults" / "main.yml")
    version = ld.load_yaml(MODULE / "module.yml")["product"]["version"]
    image = defaults["media_image"]
    assert image.split("@")[0].endswith(":" + version)
    assert image.split("@")[1].startswith("sha256:") and len(image.split("@")[1]) == 71


@pytest.mark.static
def test_the_defaults_are_a_configurable_read_only_library_cpu_transcoding_and_quick_connect():
    d = ld.load_yaml(MODULE / "roles" / "media" / "defaults" / "main.yml")
    assert d["media_library_path"] == "/srv/media"
    assert d["media_hwaccel"] == "none" and d["media_quick_connect"] is True
    task = (MODULE / "roles" / "media" / "tasks" / "app.yml").read_text()
    assert "{{ media_library_path }}:{{ media_library_path }}:ro" in task


# ----------------------------------------------------------------------------- an overlay


def test_an_overlay_placing_the_module_on_a_guest_checks_clean_and_renders(tmp_path, capsys):
    ov = overlay(tmp_path / "ov")
    code, out = _check(ov, capsys)
    assert code == 0, out
    dest = tmp_path / "out"
    code = mcli.main(["render", *_args(ov), "--out", str(dest)])
    out = capsys.readouterr().out
    assert code == 0, out
    books = yaml.safe_load((dest / "modules.yml").read_text())
    plays = [p for p in books if p["hosts"] == "mod_media_server"]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/media/roles/media")
    assert without_footprint(plays[0]["vars"]) == {"hnx_module_slice": "hnx-media-server.slice"}


def test_a_registry_row_that_differs_is_named(tmp_path, capsys):
    ov = overlay(tmp_path)
    reg = ld.load_yaml(ov / "lab" / "services.yml")
    reg["services"]["media-server"]["auth"] = "idp"
    (ov / "lab" / "services.yml").write_text(_dump(reg))
    code, out = _check(ov, capsys)
    assert code == 1 and "registry: services.media-server.auth" in out, out


def test_an_ungranted_egress_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path)
    sel = ld.load_yaml(ov / "lab" / "modules.yml")
    del sel["grants"]["egress"]
    (ov / "lab" / "modules.yml").write_text(_dump(sel))
    code, out = _check(ov, capsys)
    assert code == 1 and "internet" in out, out


def test_a_guest_without_the_base_baseline_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path)
    g = ov / "lab" / "guests" / "media-1.yml"
    g.write_text(g.read_text().replace("names: [base]", "names: []"))
    code, out = _check(ov, capsys)
    assert code == 1 and "base" in out, out


# ----------------------------------------------------------------------------- the probe


def test_the_probe_reads_the_three_endpoints_from_the_resolved_endpoint(monkeypatch):
    from homelabnext.conform.adapters.media import make

    monkeypatch.delenv("HNX_ENDPOINT_MEDIA", raising=False)
    with pytest.raises(AdapterConfigError, match="HNX_ENDPOINT_MEDIA"):
        make()  # no default endpoint
    with Server() as srv:
        monkeypatch.setenv("HNX_ENDPOINT_MEDIA", "http://{}:{}".format(*srv.addr))
        probe = make()
        assert probe.health() and probe.quick_connect_enabled()
        assert probe.info()["ProductName"] == "Media Server"
        assert srv.paths == ["/health", "/QuickConnect/Enabled", "/System/Info/Public"]
    probe.close()


# ----------------------------------------------------------------------------- lint


def test_role_lint_passes_the_role_and_the_lifecycle_playbooks():
    lint = [sys.executable, str(ROOT / "tools" / "role_lint.py")]
    r = subprocess.run([*lint, str(MODULE / "roles" / "media")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    r = subprocess.run(
        [*lint, "--playbook", *books, "--inventory", inv], capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.static
def test_the_declared_footprint_memory_matches_the_default_memory_limit():
    """The footprint is the container limit (12g) plus the slice headroom (MemoryHigh is 90 %), not the tmpfs plus it."""
    manifest = yaml.safe_load((ROOT / "modules" / "media" / "module.yml").read_text())
    defaults = yaml.safe_load(
        (ROOT / "modules" / "media" / "roles" / "media" / "defaults" / "main.yml").read_text()
    )
    assert defaults["media_mem_limit"] == "12g"
    footprint = manifest["requires"]["hosts"][0]["footprint"]["memory_mb"]
    assert footprint == 14336
    assert footprint * 0.9 >= 12 * 1024


# ------------------------------------------------- the leftover-stream cleaner (run by root)

CLEANER = MODULE / "roles/media/files/hnx_media_leftover_streams.py"
NOW = 2_000_000_000.0
MIB = 1 << 20
ONE, TWO, THREE = "a" * 32, "b" * 32, "0123456789abcdef" * 2


def _cleaner():
    spec = importlib.util.spec_from_file_location("hnx_media_leftover_streams", CLEANER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Host:
    """An invented /proc with the container's process 7 and a transcode folder, and a docker."""

    def __init__(self, tmp: Path, ids: str = "c0ffee", pid: int = 7):
        self.tmp = tmp
        self.proc = tmp / "proc"
        self.folder = self.proc / "7" / "root" / "transcode"
        self.folder.mkdir(parents=True)
        (self.proc / "7" / "fd").mkdir()
        (self.proc / "self").mkdir()  # not a process id
        self.compose = tmp / "docker-compose.yml"
        self.compose.write_text("services: {}")
        self.docker = tmp / "docker"
        self.docker.write_text(
            f"#!{sys.executable}\nimport sys\n"
            f"print({ids!r} if 'ps' in sys.argv else {str(pid)!r})\n"
        )
        self.docker.chmod(0o755)

    def file(self, name: str, read: int = 120, written: int = 120, size: int = 10, at=None):
        """A file last read and written that many minutes ago."""
        path = (at or self.folder) / name
        path.write_bytes(b"x" * size)
        os.utime(path, (NOW - read * 60, NOW - written * 60))
        return path

    def open_in(self, path: Path, pid: int = 7):
        fds = self.proc / str(pid) / "fd"
        fds.mkdir(parents=True, exist_ok=True)
        (fds / str(len(list(fds.iterdir())) + 3)).symlink_to(path)

    def names(self) -> set:
        return {p.name for p in self.folder.iterdir()}

    def argv(self, *more, minutes: int = 60) -> list:
        return [
            "--compose", str(self.compose), "--service", "media", "--transcode", "/transcode",
            "--minutes", str(minutes), "--now", str(NOW), "--proc", str(self.proc),
            "--docker", str(self.docker), *more,
        ]  # fmt: skip

    def run(self, *more, module=None, **kw) -> int:
        try:
            (module or _cleaner()).main(self.argv(*more, **kw))
        except SystemExit as e:
            return e.code
        return 0


def test_an_old_stream_goes_and_a_used_one_stays(tmp_path, capsys):
    h = _Host(tmp_path)
    for name in (ONE + ".m3u8", ONE + "0.ts", ONE + "1.ts"):
        h.file(name)
    h.file(TWO + "0.ts")  # one segment of it read a moment ago keeps the whole stream
    h.file(TWO + "1.ts", read=59)
    h.file(THREE + "0.ts", written=59)  # the converter is still writing
    assert h.run() == 0
    assert h.names() == {TWO + "0.ts", TWO + "1.ts", THREE + "0.ts"}
    out = capsys.readouterr().out
    assert "removed 1 leftover stream(s)" in out and "MB free" in out
    assert ONE not in out and len(out.splitlines()) == 1


@pytest.mark.parametrize("pid", [7, 8], ids=["the-main-process", "another-process"])
def test_a_stream_with_an_open_file_stays(tmp_path, pid):
    h = _Host(tmp_path)
    h.file(ONE + "0.ts")
    h.open_in(h.file(ONE + "1.ts"), pid)
    assert h.run() == 0
    assert h.names() == {ONE + "0.ts", ONE + "1.ts"}


@pytest.mark.parametrize("what", ["its list", "one of its files"])
def test_nothing_goes_when_a_process_cannot_be_looked_into(tmp_path, capsys, what):
    h = _Host(tmp_path)
    h.file(ONE + "0.ts")
    hidden = h.proc / "9" / "fd"
    hidden.mkdir(parents=True)
    if what == "one of its files":
        h.open_in(tmp_path / "locked" / "file", pid=9)
        hidden = tmp_path / "locked"
        hidden.mkdir()
    hidden.chmod(0)
    try:
        assert h.run() == 2
    finally:
        hidden.chmod(0o700)
    assert h.names() == {ONE + "0.ts"}
    assert "open files cannot be read" in capsys.readouterr().err


def test_other_names_folders_and_links_are_never_touched(tmp_path):
    h = _Host(tmp_path)
    keep = [ONE[:31] + ".ts", ONE.upper() + "0.ts", "x" + ONE + ".ts", "notes.txt"]
    for name in keep:
        h.file(name)
    outside = h.file(TWO + "0.ts", at=tmp_path)
    (h.folder / (TWO + "1.ts")).symlink_to(outside)
    os.utime(h.folder / (TWO + "1.ts"), (0, 0), follow_symlinks=False)
    sub = h.folder / THREE
    sub.mkdir()
    inside = h.file(ONE + "0.ts", at=sub)
    os.utime(sub, (0, 0))
    h.file(ONE + "9.ts")  # the one that goes
    assert h.run() == 0
    assert h.names() == {*keep, TWO + "1.ts", THREE}
    assert outside.exists() and inside.exists()


@pytest.mark.parametrize("linked", ["transcode", "parent"])
def test_a_link_on_the_way_to_the_folder_is_never_followed(tmp_path, linked):
    """The container can write there, and the script is root: a link would lead into the host."""
    h = _Host(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "transcode").mkdir(parents=True)
    victim = h.file(ONE + "0.ts", at=elsewhere / "transcode")
    root = h.proc / "7" / "root"
    h.folder.rmdir()
    if linked == "transcode":
        h.folder.symlink_to(elsewhere / "transcode")
        argv = []
    else:
        (root / "var").symlink_to(elsewhere)
        argv = ["--transcode", "/var/transcode"]
    assert h.run(*argv) == 2
    assert victim.exists()


def _space(monkeypatch, module, folder: Path, total: int):
    """The folder's file system holds ``total`` MiB and each of its files takes its own size."""

    def fstatvfs(fd):
        used = sum(p.lstat().st_blocks * 512 for p in folder.iterdir())
        return os.statvfs_result((MIB, MIB, total, 0, total - used // MIB, 0, 0, 0, 0, 255))

    monkeypatch.setattr(module.os, "fstatvfs", fstatvfs)


@pytest.mark.parametrize("dry", [[], ["--dry-run"]], ids=["real", "dry-run"])
def test_low_space_takes_the_least_recently_used_until_a_quarter_is_free(
    tmp_path, monkeypatch, capsys, dry
):
    h = _Host(tmp_path)
    h.file(ONE + "0.ts", read=20, written=30, size=MIB)
    h.file(TWO + "0.ts", read=40, written=50, size=MIB)  # the least recently used
    h.file(THREE + "0.ts", read=10, written=30, size=MIB)
    before = h.names()
    m = _cleaner()
    _space(monkeypatch, m, h.folder, 4)  # 3 of 4 MiB used: exactly a quarter free is enough
    assert h.run(module=m) == 0 and h.names() == before
    _space(monkeypatch, m, h.folder, 3)  # nothing free
    capsys.readouterr()
    assert h.run(*dry, module=m) == 0
    out = capsys.readouterr().out
    assert "remove 1 " in out if dry else "removed 1 " in out, out
    assert h.names() == (before if dry else {ONE + "0.ts", THREE + "0.ts"})


def test_low_space_never_takes_a_stream_used_in_the_last_5_minutes(tmp_path, monkeypatch):
    h = _Host(tmp_path)
    h.file(ONE + "0.ts", read=4, written=30, size=MIB)
    h.open_in(h.file(TWO + "0.ts", size=MIB))
    h.file(THREE + "0.ts", read=6, written=30, size=MIB)
    m = _cleaner()
    _space(monkeypatch, m, h.folder, 3)
    assert h.run(module=m) == 0
    assert h.names() == {ONE + "0.ts", TWO + "0.ts"}


@pytest.mark.parametrize("how", ["read", "opened", "written"])
def test_a_stream_used_between_the_first_look_and_the_removal_stays(tmp_path, monkeypatch, how):
    h = _Host(tmp_path)
    first = h.file(ONE + "0.ts")
    m = _cleaner()
    real, looks = m.open_files, []

    def open_files(proc):
        looks.append(proc)
        if len(looks) == 2:  # the second look, just before the removal
            if how == "read":
                os.utime(first, (NOW, first.stat().st_mtime))
            elif how == "opened":
                h.open_in(first)
            else:
                h.file(ONE + "1.ts", read=0, written=0)
        return real(proc)

    monkeypatch.setattr(m, "open_files", open_files)
    assert h.run(module=m) == 0
    assert first.exists() and len(looks) == 2


def test_a_dry_run_removes_nothing(tmp_path, capsys):
    h = _Host(tmp_path)
    h.file(ONE + "0.ts")
    assert h.run("--dry-run") == 0
    assert h.names() == {ONE + "0.ts"}
    assert "would remove 1 leftover stream(s)" in capsys.readouterr().out


@pytest.mark.parametrize(
    "host, words",
    [
        ({"ids": ""}, "not running"),
        ({"pid": 0}, "not running"),
        ({"pid": 99}, "no transcode folder"),
    ],
    ids=["no-container", "stopped", "no-folder"],
)
def test_no_container_or_no_folder_is_said_and_nothing_is_done(tmp_path, capsys, host, words):
    h = _Host(tmp_path, **host)
    h.file(ONE + "0.ts")
    assert h.run() == 0
    out = capsys.readouterr().out
    assert words in out and "nothing done" in out
    assert h.names() == {ONE + "0.ts"}


def test_a_docker_that_fails_is_not_a_stopped_container(tmp_path, capsys):
    h = _Host(tmp_path)
    h.docker.write_text("#!/bin/sh\nexit 1\n")
    assert h.run() == 2
    assert "exited 1" in capsys.readouterr().err


def test_the_cleaner_runs_as_installed(tmp_path):
    h = _Host(tmp_path)
    h.file(ONE + "0.ts")
    r = subprocess.run(
        [sys.executable, "-I", str(CLEANER), *h.argv()],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert "removed 1 leftover stream(s)" in r.stdout and not h.names()
