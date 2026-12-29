# SPDX-License-Identifier: Apache-2.0
"""Role ``media`` (modules/media/roles/media), run on localhost against fakes (CI is unprivileged):
main renders the server through compose_app (library read-only, cache outside the data root, no
secrets, Quick Connect seeded without overwriting) and a second run is ``changed=0``; malformed
inputs and a missing library are refused; health passes against a stand-in and fails on a server
that is not Healthy, has another server id or has Quick Connect off; export archives the config
with the server stopped and restore refuses a tampered archive; a newer pin first starts only after a
checked copy of the config and an older pin is refused; upgrade refuses an unpinned target."""

from __future__ import annotations

import hashlib
import json
import os
import pwd
import runpy
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml
from rolerun import fake, last_run_vars, run_role, tree

from tests.modules.media_front import SERVER_ID, Server

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "media" / "roles" / "media")
USER = pwd.getpwuid(os.getuid()).pw_name
DEFAULT_IMAGE = yaml.safe_load(
    (ROOT / "modules" / "media" / "roles" / "media" / "defaults" / "main.yml").read_text()
)["media_image"]
REPO = DEFAULT_IMAGE.split("@")[0].rsplit(":", 1)[0]
GUEST = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())["hosts"]["dns-core"][
    "address"
]


# The library is mounted into the container at its own path, and the container's /tmp is a tmpfs, so
# a library under /tmp is refused (the mounts would overlap). pytest's base directory is /tmp on CI,
# so the test library lives under /var/tmp, one directory per test, removed afterwards.
_LIBS: list[Path] = []


def lib_dir(tmp_path: Path) -> Path:
    lib = Path("/var/tmp") / (
        "hnx-media-lib-" + hashlib.sha256(str(tmp_path).encode()).hexdigest()[:16]
    )
    lib.mkdir(exist_ok=True)
    if lib not in _LIBS:
        _LIBS.append(lib)
    return lib


@pytest.fixture(autouse=True)
def _remove_test_libraries():
    yield
    while _LIBS:
        lib = _LIBS.pop()
        # only a directory this module made: /var/tmp/hnx-media-lib-<16 hex>, never a link
        assert (
            lib.parent == Path("/var/tmp")
            and lib.name.startswith("hnx-media-lib-")
            and not lib.is_symlink()
        )
        shutil.rmtree(lib, ignore_errors=True)


def _fake_systemctl(tmp_path: Path) -> None:
    fake(
        tmp_path / "systemctl",
        "import pathlib, sys\n"
        f"t = pathlib.Path({str(tmp_path)!r})\n"
        "verb = sys.argv[1]\n"
        "open(t / 'systemctl.log', 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "if verb == 'enable':\n"
        "    (t / 'timer-enabled').write_text('')\n"
        "elif verb == 'disable':\n"
        "    (t / 'timer-enabled').unlink(missing_ok=True)\n"
        "elif verb == 'is-enabled':\n"
        "    on = (t / 'timer-enabled').exists()\n"
        "    print('enabled' if on else 'disabled')\n"
        "    sys.exit(0 if on else 1)\n",
    )


def _host_vars(tmp_path: Path) -> dict:
    """What the role installs on the host (units, scripts, records), pointed into ``tmp_path``."""
    _fake_systemctl(tmp_path)
    return {
        "media_libexec_dir": str(tmp_path / "libexec"),
        "media_unit_dir": str(tmp_path / "units"),
        "media_systemctl_cli": str(tmp_path / "systemctl"),
        **last_run_vars(tmp_path, "media"),
    }


def media_vars(tmp_path: Path, **kw) -> dict:
    lib = lib_dir(tmp_path)
    lib.mkdir(exist_ok=True)
    (lib / ".hnx-media-library").write_text("")  # the operator's marker on a mounted library
    v = {
        "media_logical_id": "media",
        "ansible_host": GUEST,
        "media_dir": str(tmp_path / "app"),
        "media_data_root": str(tmp_path / "data"),
        "media_cache_dir": str(tmp_path / "cache"),
        "media_library_path": str(lib),
        "media_owner": USER,
        "media_uid": os.getuid(),
        "media_gid": os.getgid(),
        "media_start": False,
        "media_validate_with_docker": False,
        **_host_vars(tmp_path),
    }
    (tmp_path / "units").mkdir(exist_ok=True)  # the host's unit directory
    v.update(kw)
    return v


def test_main_renders_a_read_only_library_cpu_transcoding_and_no_secrets(tmp_path):
    v = media_vars(tmp_path)
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "app" / "docker-compose.yml").read_text()
    svc = yaml.safe_load(text)["services"]["media"]
    assert svc["image"] == DEFAULT_IMAGE
    assert "@sha256:" in svc["image"]
    assert svc["user"] == f"{os.getuid()}:{os.getgid()}"
    assert svc["cap_drop"] == ["ALL"] and svc["security_opt"] == ["no-new-privileges:true"]
    assert svc["ports"] == [GUEST + ":8096:8096"]
    lib = v["media_library_path"]
    assert f"{lib}:{lib}:ro" in svc["volumes"]  # the library never writable
    assert f"{tmp_path}/data/config:/config" in svc["volumes"]
    assert f"{tmp_path}/cache:/cache" in svc["volumes"]  # outside the data root: not backed up
    # CPU transcoding: no device, no GPU variable, no privilege
    assert "devices" not in svc and not svc.get("privileged")
    assert not any("NVIDIA" in k or "VAAPI" in k for k in svc.get("environment", {}))
    assert not (tmp_path / "app" / "secrets").exists()  # the module holds no secret
    # Quick Connect seeded on a fresh install, readable only by the container's user
    sysxml = tmp_path / "data" / "config" / "config" / "system.xml"
    assert "<QuickConnectAvailable>true</QuickConnectAvailable>" in sysxml.read_text()
    assert oct(sysxml.stat().st_mode & 0o777) == "0o600"
    assert oct((tmp_path / "data" / "config").stat().st_mode & 0o777) == "0o700"
    again = run_role(tmp_path, ROLE, "main", v)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def test_an_existing_system_xml_is_never_overwritten(tmp_path):
    v = media_vars(tmp_path)
    existing = tmp_path / "data" / "config" / "config"
    existing.mkdir(parents=True)
    (existing / "system.xml").write_text(
        "<ServerConfiguration><ServerName>keep</ServerName></ServerConfiguration>"
    )
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0
    assert "<ServerName>keep</ServerName>" in (existing / "system.xml").read_text()


def test_published_url_and_timezone_reach_the_environment(tmp_path):
    v = media_vars(
        tmp_path,
        media_published_url="https://media.example.internal",
        media_timezone="Europe/Berlin",
    )
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0
    env = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"][
        "media"
    ]["environment"]
    assert env["TZ"] == "Europe/Berlin"
    assert list(env.values()).count("https://media.example.internal") == 1 and len(env) == 2


def test_the_container_joins_the_role_slice_the_module_play_names(tmp_path):
    v = media_vars(tmp_path, hnx_module_slice="hnx-media-server.slice")
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    assert doc["services"]["media"]["cgroup_parent"] == "hnx-media-server.slice"


GIB = 1 << 30


def _encoding(tmp_path: Path) -> str:
    return (tmp_path / "data" / "config" / "config" / "encoding.xml").read_text()


def test_main_runs_a_read_only_root_with_the_transcode_tmpfs_and_points_the_server_at_it(tmp_path):
    v = media_vars(tmp_path)
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    svc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"]["media"]
    assert svc["read_only"] is True
    tmpfs = [m for m in svc["volumes"] if isinstance(m, dict)]
    assert {m["target"]: m for m in tmpfs} == {
        "/tmp": {"type": "tmpfs", "target": "/tmp", "tmpfs": {"size": 256 << 20, "mode": 0o1777}},
        "/transcode": {
            "type": "tmpfs",
            "target": "/transcode",
            "tmpfs": {"size": 8 * GIB, "mode": 0o1777},
        },
    }
    assert svc["mem_limit"] == "12g"
    xml = _encoding(tmp_path)
    assert "<TranscodingTempPath>/transcode</TranscodingTempPath>" in xml
    assert "<EnableThrottling>true</EnableThrottling>" in xml
    assert "<EnableSegmentDeletion>true</EnableSegmentDeletion>" in xml
    assert "<ThrottleDelaySeconds>60</ThrottleDelaySeconds>" in xml
    assert "<SegmentKeepSeconds>300</SegmentKeepSeconds>" in xml
    enc = tmp_path / "data" / "config" / "config" / "encoding.xml"
    assert oct(enc.stat().st_mode & 0o777) == "0o600"
    again = run_role(tmp_path, ROLE, "main", v)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


EXISTING_ENCODING = """<?xml version="1.0" encoding="utf-8"?>
<EncodingOptions xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <EncodingThreadCount>-1</EncodingThreadCount>
  <TranscodingTempPath>/old/transcodes</TranscodingTempPath>
  <EnableThrottling>false</EnableThrottling>
  <ThrottleDelaySeconds>180</ThrottleDelaySeconds>
  <EnableSegmentDeletion>false</EnableSegmentDeletion>
  <SegmentKeepSeconds>720</SegmentKeepSeconds>
  <HardwareAccelerationType>none</HardwareAccelerationType>
</EncodingOptions>
"""


def test_an_existing_encoding_xml_is_edited_in_place_and_keeps_its_other_settings(tmp_path):
    v = media_vars(tmp_path)
    cfg = tmp_path / "data" / "config" / "config"
    cfg.mkdir(parents=True)
    (cfg / "encoding.xml").write_text(EXISTING_ENCODING)
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0
    xml = _encoding(tmp_path)
    assert "/old/transcodes" not in xml and xml.count("<TranscodingTempPath>") == 1
    assert "<TranscodingTempPath>/transcode</TranscodingTempPath>" in xml
    assert (
        "<EnableThrottling>true</EnableThrottling>" in xml and "false</EnableThrottling>" not in xml
    )
    assert "<EnableSegmentDeletion>true</EnableSegmentDeletion>" in xml
    assert "<SegmentKeepSeconds>300</SegmentKeepSeconds>" in xml
    assert "<EncodingThreadCount>-1</EncodingThreadCount>" in xml
    assert "<HardwareAccelerationType>none</HardwareAccelerationType>" in xml
    assert xml.rstrip().endswith("</EncodingOptions>") and xml.count("<EncodingOptions") == 1


def test_an_indented_closing_tag_is_found_and_the_edit_stays_inside_the_root(tmp_path):
    cfg = tmp_path / "data" / "config" / "config"
    cfg.mkdir(parents=True)
    body = EXISTING_ENCODING.replace(
        "  <TranscodingTempPath>/old/transcodes</TranscodingTempPath>\n", ""
    )
    (cfg / "encoding.xml").write_text(body.replace("</EncodingOptions>", "    </EncodingOptions>"))
    assert run_role(tmp_path, ROLE, "main", media_vars(tmp_path)).returncode == 0
    xml = _encoding(tmp_path)
    assert xml.index("<TranscodingTempPath>/transcode<") < xml.index("</EncodingOptions>")
    assert xml.rstrip().endswith("</EncodingOptions>") and xml.count("</EncodingOptions>") == 1
    ET.fromstring(xml)  # still well-formed


@pytest.mark.parametrize(
    ("name", "text", "why"),
    [
        (
            "no closing tag",
            EXISTING_ENCODING.replace("</EncodingOptions>\n", ""),
            "not well-formed",
        ),
        (
            "a self-closing root",
            '<?xml version="1.0"?>\n<EncodingOptions />\n',
            "no closing </EncodingOptions>",
        ),
        ("not xml at all", "this is not xml\n", "not well-formed"),
        ("a truncated file", EXISTING_ENCODING[:200], "not well-formed"),
        ("another root", "<Other>\n  <A>1</A>\n</Other>\n", "not EncodingOptions"),
        ("an empty file", "", "not well-formed"),
    ],
)
def test_a_malformed_encoding_xml_is_refused_and_left_alone(tmp_path, name, text, why):
    cfg = tmp_path / "data" / "config" / "config"
    cfg.mkdir(parents=True)
    (cfg / "encoding.xml").write_text(text)
    r = run_role(tmp_path, ROLE, "main", media_vars(tmp_path))
    assert r.returncode != 0, name
    assert why in r.stdout + r.stderr, (name, r.stdout)
    assert "left unchanged" in r.stdout + r.stderr
    assert (cfg / "encoding.xml").read_text() == text, name
    assert not (tmp_path / "app" / "docker-compose.yml").exists()  # nothing was started


def test_an_empty_transcoding_path_element_is_filled(tmp_path):
    cfg = tmp_path / "data" / "config" / "config"
    cfg.mkdir(parents=True)
    (cfg / "encoding.xml").write_text(
        EXISTING_ENCODING.replace(
            "<TranscodingTempPath>/old/transcodes</TranscodingTempPath>", "<TranscodingTempPath />"
        )
    )
    assert run_role(tmp_path, ROLE, "main", media_vars(tmp_path)).returncode == 0
    xml = _encoding(tmp_path)
    assert xml.count("TranscodingTempPath") == 2 and "<TranscodingTempPath>/transcode<" in xml


def test_a_size_of_zero_keeps_transcodes_in_the_cache_volume(tmp_path):
    v = media_vars(tmp_path, media_transcode_tmpfs_size=0, media_mem_limit="4g")
    cfg = tmp_path / "data" / "config" / "config"
    cfg.mkdir(parents=True)
    (cfg / "encoding.xml").write_text(EXISTING_ENCODING.replace("/old/transcodes", "/transcode"))
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0
    svc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"]["media"]
    assert svc["read_only"] is True  # still read-only: only /tmp is a tmpfs
    assert [m["target"] for m in svc["volumes"] if isinstance(m, dict)] == ["/tmp"]
    xml = _encoding(tmp_path)
    assert "<TranscodingTempPath />" in xml and "/transcode<" not in xml
    assert "<EnableThrottling>false</EnableThrottling>" in xml  # not ours to change when off
    # a fresh install with the tmpfs off writes no encoding.xml at all
    t2 = tmp_path / "fresh"
    t2.mkdir()
    assert run_role(t2, ROLE, "main", media_vars(t2, media_transcode_tmpfs_size=0)).returncode == 0
    assert not (t2 / "data" / "config" / "config" / "encoding.xml").exists()


def test_a_size_of_zero_leaves_a_path_it_did_not_set_alone(tmp_path):
    cfg = tmp_path / "data" / "config" / "config"
    cfg.mkdir(parents=True)
    (cfg / "encoding.xml").write_text(EXISTING_ENCODING)
    v = media_vars(tmp_path, media_transcode_tmpfs_size=0, media_mem_limit="4g")
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0
    assert "<TranscodingTempPath>/old/transcodes</TranscodingTempPath>" in _encoding(tmp_path)


@pytest.mark.parametrize(
    "over",
    [
        {"media_transcode_tmpfs_size": 1},  # a page, not a transcode directory
        {"media_transcode_tmpfs_size": GIB - 1},
        {"media_transcode_tmpfs_size": (1 << 40) + 1},
        {"media_transcode_tmpfs_size": -1},
        {"media_transcode_tmpfs_size": "8g"},  # bytes, not a unit
        {"media_transcode_tmpfs_size": True},
        {"media_transcode_tmpfs_size": 8.5},
        {"media_mem_limit": "8g"},  # the default tmpfs plus /tmp and headroom does not fit
        {"media_mem_limit": "10g"},  # 8 GiB + 256 MiB + 2 GiB = 10.25 GiB
        {"media_transcode_tmpfs_size": 4 * GIB, "media_mem_limit": "6g"},
        {"media_transcode_tmpfs_size": 0, "media_mem_limit": "2g"},  # /tmp and headroom alone
    ],
)
def test_main_refuses_a_tmpfs_the_memory_limit_cannot_hold(tmp_path, over):
    r = run_role(tmp_path, ROLE, "main", media_vars(tmp_path, **over))
    assert r.returncode != 0, r.stdout


def test_a_memory_limit_that_covers_the_tmpfs_is_accepted(tmp_path):
    v = media_vars(tmp_path, media_transcode_tmpfs_size=4 * GIB, media_mem_limit="7g")
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0


def test_the_library_cannot_be_mounted_over_the_transcode_directory(tmp_path):
    t = tmp_path / "t"
    t.mkdir()
    v = media_vars(t, media_library_path="/transcode")
    r = run_role(t, ROLE, "main", {**v, "media_start": False})
    assert r.returncode != 0 and "refused tmpfs mount" in r.stdout + r.stderr, r.stdout


def test_a_library_under_tmp_is_refused_because_tmp_is_a_tmpfs(tmp_path):
    v = media_vars(tmp_path, media_library_path="/tmp/hnx-media-test-library")
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode != 0 and "refused tmpfs mount" in r.stdout + r.stderr, r.stdout


@pytest.mark.parametrize(
    "over",
    [
        {"media_image": REPO + ":latest"},
        {"media_image": DEFAULT_IMAGE.split("@")[0]},  # a tag without a digest
        {"ansible_host": "media.example.internal"},
        {"media_hwaccel": "nvenc"},  # hardware transcoding is not supported yet
        {"media_uid": 0},
        {"media_library_path": "/srv"},  # a host-wide directory
        {"media_library_path": "relative/media"},
        {"media_library_path": "/var/lib/../etc"},
        {"media_expected_server_id": "not-hex"},
        {"media_published_url": "javascript:alert(1)"},
        {"media_quick_connect": "yes please"},
    ],
)
def test_main_refuses_bad_inputs(tmp_path, over):
    r = run_role(tmp_path, ROLE, "main", media_vars(tmp_path, **over))
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def test_main_refuses_a_library_inside_the_data_root(tmp_path):
    inside = tmp_path / "data" / "config" / "lib"
    inside.mkdir(parents=True)
    r = run_role(tmp_path, ROLE, "main", media_vars(tmp_path, media_library_path=str(inside)))
    assert r.returncode != 0 and not (tmp_path / "app" / "docker-compose.yml").exists()


def test_main_refuses_to_start_on_a_library_that_is_not_there(tmp_path):
    """No mount at the library path would be served as an empty library (and pruned on a scan)."""
    v = media_vars(tmp_path, media_start=True, media_library_path=str(tmp_path / "not-mounted"))
    r = run_role(tmp_path, ROLE, "main", v)
    assert r.returncode != 0 and "is not a mounted library" in r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def test_main_refuses_to_start_on_an_empty_directory_that_is_not_a_mount(tmp_path):
    """An unmounted mount point is an existing, empty directory: is-a-directory proves nothing."""
    empty = tmp_path / "empty-library"
    empty.mkdir()
    r = run_role(
        tmp_path,
        ROLE,
        "main",
        media_vars(tmp_path, media_start=True, media_library_path=str(empty)),
    )
    assert r.returncode != 0 and "is not a mounted library" in r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


# ----------------------------------------------------------------------------- health


STARTED = "2026-11-17T18:00:00.123456789Z"
# what a server that started prints, and what one prints that was handed a database a newer version
# migrated (the 2026-11-17 import: /health said Healthy all the same)
GOOD_LOG = "[INF] Main: Startup complete 0:00:21\n"
DOWNGRADE_LOG = (
    "[INF] Main: version 10.11.11\n"
    "[ERR] Microsoft.EntityFrameworkCore.Query: An exception occurred while iterating over the "
    "results of a query. SQLite Error 1: 'no such column: b.ExtraIds'.\n"
    "[FTL] Main: An error occurred starting the application\n"
)


def _docker(tmp_path: Path, health: str = "healthy", log: str | None = GOOD_LOG) -> dict:
    """A docker that answers compose ps (the state), ps -q (one id), inspect (the start time) and
    logs (``log``; None = the command fails), recording each call."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    state = json.dumps({"Service": "media", "State": "running", "Health": health})
    calls = tmp_path / "docker-calls.log"
    fake(
        bindir / "docker",
        "import json, sys\n"
        f"open({str(calls)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "a = sys.argv[1:]\n"
        "if a[:1] == ['compose'] and '-q' in a:\n"
        "    print('c0ffee')\n"
        "elif a[:1] == ['compose']:\n"
        f"    sys.stdout.write({state + chr(10)!r})\n"
        "elif a[:1] == ['inspect']:\n"
        f"    print(json.dumps([{{'State': {{'StartedAt': {STARTED!r}}}}}]))\n"
        "elif a[:1] == ['logs']:\n"
        + ("    sys.exit(1)\n" if log is None else f"    sys.stdout.write({log!r})\n"),
    )
    return {"PATH": f"{bindir}:{os.environ['PATH']}"}


def _health(tmp_path, srv, docker=None, env=None, **kw):
    host, port = srv.addr
    v = media_vars(tmp_path, media_bind=host, media_port=port, **kw)
    return run_role(
        tmp_path, ROLE, "health", v, env={**(docker or _docker(tmp_path)), **(env or {})}
    )


def test_health_passes_and_only_reads(tmp_path):
    with Server() as srv:
        r = _health(tmp_path, srv, media_expected_server_id=SERVER_ID)
        paths = list(srv.paths)
    assert r.returncode == 0, r.stdout + r.stderr
    assert paths == ["/health", "/System/Info/Public", "/QuickConnect/Enabled"]


def test_health_reads_the_log_since_the_container_started(tmp_path):
    with Server() as srv:
        r = _health(tmp_path, srv)
    assert r.returncode == 0, r.stdout + r.stderr
    calls = (tmp_path / "docker-calls.log").read_text().splitlines()
    assert f"logs --since {STARTED} c0ffee" in calls


def test_health_fails_on_the_downgrade_that_still_answered_healthy(tmp_path):
    """2026-11-17: a config from a newer server imported into an older one. The server could not
    open its database ("no such column: b.ExtraIds", "An error occurred starting the
    application"), yet /health said Healthy and the public info answered with the right id."""
    with Server() as srv:
        r = _health(
            tmp_path, srv, docker=_docker(tmp_path, log=DOWNGRADE_LOG),
            media_expected_server_id=SERVER_ID,
        )  # fmt: skip
        paths = list(srv.paths)
    assert r.returncode != 0
    assert "the server did not start" in r.stdout and "b.ExtraIds" in r.stdout
    assert "An error occurred starting the application" in r.stdout
    assert paths == []  # it failed on the log, before asking the server anything


@pytest.mark.parametrize("log", [None, ""], ids=["unreadable", "empty"])
def test_health_fails_when_the_log_cannot_be_read_or_is_empty(tmp_path, log):
    """No log is not a clean log: an unreadable or empty one proves nothing."""
    with Server() as srv:
        r = _health(tmp_path, srv, docker=_docker(tmp_path, log=log))
    assert r.returncode != 0 and "cannot read the server's log" in r.stdout + r.stderr


@pytest.mark.parametrize("started", [False, None], ids=["not-complete", "absent"])
def test_health_fails_on_the_startup_page_when_a_started_server_is_expected(tmp_path, started):
    """A server still starting or one whose start failed answers the public info from its startup
    page, setup not complete; with an expected server id that is a failure."""
    with Server(started=started) as srv:
        r = _health(tmp_path, srv, media_expected_server_id=SERVER_ID)
    assert r.returncode != 0 and "first-run setup not complete" in r.stdout
    with Server(started=started) as srv:  # a fresh install (no expected id) may still be in setup
        assert _health(tmp_path, srv).returncode == 0


def _key_env() -> dict:
    # a short, obviously fake key, built at run time
    return {"HNX_SECRET_MEDIA_API_TOKEN": "-".join(["not", "a", "key"])}


def test_health_counts_the_libraries_with_the_api_key(tmp_path):
    key = _key_env()["HNX_SECRET_MEDIA_API_TOKEN"]
    with Server(folders=3, token=key) as srv:
        r = _health(tmp_path, srv, env=_key_env(), media_health_min_libraries=3)
        paths, auth = list(srv.paths), list(srv.auth)
    assert r.returncode == 0, r.stdout + r.stderr
    assert paths[-1] == "/Library/VirtualFolders"
    assert auth == [f'MediaBrowser Token="{key}"']
    assert key not in r.stdout  # never logged


NEW_FILES = ROOT / "modules/media/roles/media/files/hnx_media_new_files.py"


def _new_files_vars(tmp_path: Path, **kw) -> dict:
    """The new-file check on, everything it installs pointed into ``tmp_path``."""
    _fake_systemctl(tmp_path)
    (tmp_path / "units").mkdir(exist_ok=True)  # the host's unit directory
    return {
        "media_health_new_files_hours": 1,
        "media_libexec_dir": str(tmp_path / "libexec"),
        "media_unit_dir": str(tmp_path / "units"),
        "media_textfile_dir": str(tmp_path / "textfile"),
        "media_textfile_owner": USER,
        "media_systemctl_cli": str(tmp_path / "systemctl"),
        **last_run_vars(tmp_path, "media"),
        **kw,
    }


def _new_files_health(tmp_path, listed=False, hours_later=2, installed=True, **kw):
    """health with the new-file check on, against an invented database and one library; the clock is
    moved, a file's change time cannot be set."""
    library = lib_dir(tmp_path) / "movies"
    new = library / "Invented Story" / "Invented Story.mkv"
    new.parent.mkdir(parents=True, exist_ok=True)
    new.write_text("x")
    config = tmp_path / "data" / "config"
    database = config.joinpath(*runpy.run_path(str(NEW_FILES))["DATABASE"])
    database.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(database) as con:
        con.execute("create table BaseItems (Path text, MediaType text)")
        if listed:
            con.execute("insert into BaseItems values (?, 'Video')", (str(new),))
    _library(tmp_path, "Movies", _options(path=str(library)))
    now = time.time()  # hermetic: allow a file's ctime is always the real clock
    v = _new_files_vars(tmp_path, media_new_files_now=now + hours_later * 3600, **kw)
    if installed:
        (tmp_path / "libexec").mkdir(exist_ok=True)
        shutil.copy(NEW_FILES, tmp_path / "libexec" / "hnx-media-new-files")
        (tmp_path / "libexec" / "hnx-media-new-files").chmod(0o755)
    with Server() as srv:
        host, port = srv.addr
        v = media_vars(tmp_path, media_bind=host, media_port=port, **v)
        r = run_role(tmp_path, ROLE, "health", v, env=_docker(tmp_path))
        paths = list(srv.paths)
    assert paths == ["/health", "/System/Info/Public", "/QuickConnect/Enabled"]  # no API key
    return r


def test_health_fails_on_a_new_file_the_server_does_not_list(tmp_path):
    r = _new_files_health(tmp_path)
    assert r.returncode != 0
    assert "1 video file(s) of 1 are not listed" in " ".join(r.stdout.split()), r.stdout
    assert "2 hour(s) old" in r.stdout and "media_realtime_monitor" in r.stdout
    assert "Invented" not in r.stdout + r.stderr  # no title in a log
    assert not (tmp_path / "textfile").exists()  # health writes no metric


def test_health_passes_when_the_new_file_is_listed(tmp_path):
    r = _new_files_health(tmp_path, listed=True)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "installed, words", [(True, "cannot be read"), (False, "is it installed")], ids=["db", "script"]
)
def test_health_says_when_it_could_not_check_for_new_files(tmp_path, installed, words):
    kw = {"media_data_root": str(tmp_path / "elsewhere")} if installed else {}
    r = _new_files_health(tmp_path, installed=installed, **kw)
    assert r.returncode != 0, r.stdout
    assert "could not check for new files" in r.stdout and words in r.stdout, r.stdout


def test_the_new_file_timer_is_installed_when_on_and_gone_when_off(tmp_path):
    _server(tmp_path)
    v = _realtime_vars(tmp_path, "keep", **_new_files_vars(tmp_path))
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    unit = tmp_path / "units" / "hnx-media-new-files.service"
    script = tmp_path / "libexec" / "hnx-media-new-files"
    assert script.read_text() == NEW_FILES.read_text() and script.stat().st_mode & 0o111
    text = unit.read_text()
    assert "ExecStart=/usr/local/libexec/homelabnext/hnx-media-new-files --library " in text
    assert f"--out {tmp_path}/textfile/media_new_files.prom" in text and "--hours 1 " in text
    assert f"ReadWritePaths={tmp_path}/textfile\n" in text and "PrivateNetwork=yes\n" in text
    assert "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_CHOWN\n" in text
    timer = unit.with_suffix(".timer").read_text()
    assert "OnCalendar=*-*-* *:23:00 UTC\nRandomizedDelaySec=300\n" in timer
    log = tmp_path / "systemctl.log"
    assert "enable --now hnx-media-new-files.timer" in log.read_text()
    again = _main(tmp_path, v)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    (tmp_path / "timer-enabled").unlink()  # disabled by hand: the units are as before
    back = _main(tmp_path, v)
    assert back.returncode == 0 and "changed=1" in back.stdout, back.stdout
    assert (tmp_path / "timer-enabled").exists()
    dry = _main(tmp_path, {**v, "media_health_new_files_hours": 0}, check=True)
    assert dry.returncode == 0 and script.exists(), dry.stdout + dry.stderr
    metrics = tmp_path / "textfile" / "media_new_files.prom"
    metrics.write_text("old")
    record = tmp_path / "last-run" / "timer%3Amedia%2Fhnx-media-new-files.json"
    record.write_text("{}")
    off = _main(tmp_path, {**v, "media_health_new_files_hours": 0})
    assert off.returncode == 0, off.stdout + off.stderr
    assert "disable --now hnx-media-new-files.timer" in log.read_text()
    for gone in (unit, unit.with_suffix(".timer"), script, metrics, record):
        assert not gone.exists(), gone


CLEANER = ROOT / "modules/media/roles/media/files/hnx_media_leftover_streams.py"


def test_the_leftover_cleaner_is_installed_with_the_tmpfs_and_gone_without_it(tmp_path):
    _server(tmp_path)
    v = _realtime_vars(tmp_path, "keep")
    unit = tmp_path / "units" / "hnx-media-leftover-streams.service"
    timer = unit.with_suffix(".timer")
    script = tmp_path / "libexec" / "hnx-media-leftover-streams"
    record = tmp_path / "last-run" / "timer%3Amedia%2Fhnx-media-leftover-streams.json"
    log = tmp_path / "systemctl.log"
    before = _main(tmp_path, v, check=True)  # nothing installed yet
    assert before.returncode == 0, before.stdout + before.stderr
    assert not unit.exists() and not script.exists()
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert script.read_text() == CLEANER.read_text() and script.stat().st_mode & 0o111
    text = unit.read_text()
    assert (
        "ExecStart=/usr/local/libexec/homelabnext/hnx-media-leftover-streams "
        f"--compose {tmp_path}/app/docker-compose.yml --service media --transcode /transcode "
        "--minutes 60\n"
    ) in text
    assert "CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH\n" in text
    assert "PrivateNetwork=yes\n" in text and "ProtectSystem=strict\n" in text
    assert "OnCalendar=*-*-* *:0/5:00 UTC\n" in timer.read_text()
    assert "enable --now hnx-media-leftover-streams.timer" in log.read_text()
    again = _main(tmp_path, v)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    record.parent.mkdir(exist_ok=True)
    record.write_text("{}")
    for off in ({"media_transcode_leftover_minutes": 0}, {"media_transcode_tmpfs_size": 0}):
        dry = _main(tmp_path, {**v, **off}, check=True)
        assert dry.returncode == 0 and script.exists() and unit.exists(), dry.stdout + dry.stderr
    gone = _main(tmp_path, {**v, "media_transcode_leftover_minutes": 0})
    assert gone.returncode == 0, gone.stdout + gone.stderr
    assert "disable --now hnx-media-leftover-streams.timer" in log.read_text()
    for path in (unit, timer, script, record):
        assert not path.exists(), path
    assert _main(tmp_path, v).returncode == 0 and script.exists()
    assert _main(tmp_path, {**v, "media_transcode_tmpfs_size": 0}).returncode == 0
    assert not unit.exists() and not timer.exists() and not script.exists()


@pytest.mark.parametrize("value", [1, 9, 1441, -10, "1h", True])
def test_main_refuses_a_leftover_limit_outside_0_or_10_to_1440(tmp_path, value):
    r = run_role(
        tmp_path, ROLE, "main", media_vars(tmp_path, media_transcode_leftover_minutes=value)
    )
    assert r.returncode != 0 and "leftover" in r.stdout, r.stdout


def test_health_fails_when_fewer_libraries_load_than_expected(tmp_path):
    key = _key_env()["HNX_SECRET_MEDIA_API_TOKEN"]
    with Server(folders=1, token=key) as srv:
        r = _health(tmp_path, srv, env=_key_env(), media_health_min_libraries=3)
    assert r.returncode != 0 and "lists 1 libraries, fewer than the 3 expected" in r.stdout
    with Server(folders=0, token=key) as srv:
        r = _health(tmp_path, srv, env=_key_env(), media_health_min_libraries=1)
    assert r.returncode != 0 and "lists 0 libraries" in r.stdout


def test_health_fails_when_the_api_key_is_refused(tmp_path):
    with Server(folders=3, token="another") as srv:
        r = _health(tmp_path, srv, env=_key_env(), media_health_min_libraries=1)
    assert r.returncode != 0 and "the API key was refused (HTTP 401)" in r.stdout
    assert _key_env()["HNX_SECRET_MEDIA_API_TOKEN"] not in r.stdout


def test_health_fails_when_the_server_is_not_healthy(tmp_path):
    with Server(health="Unhealthy") as srv:
        r = _health(tmp_path, srv)
    assert r.returncode != 0 and "The server answers /health" in r.stdout


def test_health_fails_on_another_server_id(tmp_path):
    """A different id makes every TV client treat the server as new."""
    with Server(server_id="f" * 32) as srv:
        r = _health(tmp_path, srv, media_expected_server_id=SERVER_ID)
    assert r.returncode != 0 and "expected server" in r.stdout


def test_health_fails_when_quick_connect_is_off(tmp_path):
    with Server(quick_connect="false") as srv:
        r = _health(tmp_path, srv)
    assert r.returncode != 0 and "Quick Connect is off" in r.stdout


def test_health_fails_when_the_library_is_no_longer_mounted(tmp_path):
    with Server() as srv:
        lib_dir(tmp_path).mkdir(exist_ok=True)
        (lib_dir(tmp_path) / ".hnx-media-library").unlink(missing_ok=True)
        host, port = srv.addr
        v = media_vars(tmp_path, media_bind=host, media_port=port)
        (lib_dir(tmp_path) / ".hnx-media-library").unlink()  # the mount (and its marker) went away
        r = run_role(tmp_path, ROLE, "health", v, env=_docker(tmp_path))
    assert r.returncode != 0 and "is not a mounted library" in r.stdout


def test_health_fails_when_the_container_is_unhealthy(tmp_path):
    with Server() as srv:
        host, port = srv.addr
        v = media_vars(tmp_path, media_bind=host, media_port=port)
        r = run_role(tmp_path, ROLE, "health", v, env=_docker(tmp_path, "unhealthy"))
    assert r.returncode != 0


# ----------------------------------------------------------------------------- export, restore


def _config(root: Path) -> None:
    for name in ("data", "config", "log"):
        (root / "config" / name).mkdir(parents=True, exist_ok=True)
    (root / "config" / "data" / "device.txt").write_text(SERVER_ID)
    (root / "config" / "data" / "main.db").write_bytes(b"db")
    (root / "config" / "log" / "x.log").write_text("noise")


def _docker_log(tmp_path: Path) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "docker.log"
    fake(
        bindir / "docker",
        f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n",
    )
    return log


def test_export_archives_the_config_with_the_server_stopped_and_restore_checks_it(tmp_path):
    v = media_vars(tmp_path)
    _config(tmp_path / "data")
    log = _docker_log(tmp_path)
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    r = run_role(tmp_path, ROLE, "export", {**v, "media_start": True}, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    calls = log.read_text().splitlines()
    assert calls[0].endswith(" stop") and calls[-1].endswith(
        " up -d"
    )  # restarted whatever happened
    export = tmp_path / "data" / "export"
    with tarfile.open(export / "media-config.tar.gz") as t:
        names = sorted(t.getnames())
    assert "./data/device.txt" in names and not any("log" in n for n in names)  # logs left out
    listing = json.loads((export / "listing.jsonl").read_text())
    assert (
        listing["sha256"]
        == hashlib.sha256((export / "media-config.tar.gz").read_bytes()).hexdigest()
    )
    # restore from a copy of the export into a config with another server id
    src = tmp_path / "src"
    src.mkdir()
    for p in export.iterdir():
        (src / p.name).write_bytes(p.read_bytes())
    (tmp_path / "data" / "config" / "data" / "device.txt").write_text("e" * 32)
    log.unlink()
    ok = run_role(tmp_path, ROLE, "restore", {**v, "media_restore_source": str(src)}, env=env)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert (tmp_path / "data" / "config" / "data" / "device.txt").read_text() == SERVER_ID
    assert (
        tmp_path / "data" / "config.before-restore" / "data" / "device.txt"
    ).read_text() == "e" * 32
    # a tampered archive is refused before anything is stopped or moved
    log.unlink(missing_ok=True)
    with open(src / "media-config.tar.gz", "ab") as f:
        f.write(b"x")
    bad = run_role(tmp_path, ROLE, "restore", {**v, "media_restore_source": str(src)}, env=env)
    assert bad.returncode != 0 and "not intact" in bad.stdout
    assert not log.exists()


def test_restore_refuses_an_archive_without_a_server_id(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    payload = tmp_path / "payload"
    payload.mkdir()
    (payload / "something").write_text("x")
    archive = src / "media-config.tar.gz"
    with tarfile.open(archive, "w:gz") as t:
        t.add(payload / "something", arcname="something")
    (src / "listing.jsonl").write_text(
        json.dumps(
            {"key": archive.name, "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
        )
        + "\n"
    )
    _docker_log(tmp_path)
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    r = run_role(
        tmp_path,
        ROLE,
        "restore",
        {**media_vars(tmp_path), "media_restore_source": str(src)},
        env=env,
    )
    assert r.returncode != 0 and "data/device.txt" in r.stdout


def test_backup_names_the_data_root_not_the_library(tmp_path):
    v = media_vars(tmp_path)
    assert run_role(tmp_path, ROLE, "backup", v).returncode == 0
    manifest = json.loads((tmp_path / "app" / "backup-manifest.json").read_text())
    assert manifest == {"app": "media", "paths": [str(tmp_path / "data")]}


def test_upgrade_refuses_an_unpinned_target_and_records_a_pinned_one(tmp_path):
    v = media_vars(tmp_path)
    assert run_role(tmp_path, ROLE, "main", v).returncode == 0
    assert (
        run_role(
            tmp_path,
            ROLE,
            "upgrade",
            {**v, "media_target_image": REPO + ":99.0.0"},
        ).returncode
        != 0
    )
    other = "docker.io/someone/other:99.0.0@sha256:" + "a" * 64
    assert run_role(tmp_path, ROLE, "upgrade", {**v, "media_target_image": other}).returncode != 0
    target = REPO + ":99.0.0@sha256:" + "a" * 64
    ok = run_role(tmp_path, ROLE, "upgrade", {**v, "media_target_image": target})
    assert ok.returncode == 0, ok.stdout + ok.stderr
    pending = json.loads((tmp_path / "app" / "pending-upgrade.json").read_text())
    assert pending == {"service": "media", "tag": "99.0.0", "digest": "sha256:" + "a" * 64}


def _export_for_restore(tmp_path):
    v = media_vars(tmp_path)
    _config(tmp_path / "data")
    log = _docker_log(tmp_path)
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    assert run_role(tmp_path, ROLE, "export", v, env=env).returncode == 0
    src = tmp_path / "src"
    src.mkdir()
    for p in (tmp_path / "data" / "export").iterdir():
        (src / p.name).write_bytes(p.read_bytes())
    log.unlink(missing_ok=True)
    return v, src, log, env


def _write_archive(src: Path, add) -> None:
    archive = src / "media-config.tar.gz"
    with tarfile.open(archive, "w:gz") as t:
        data = SERVER_ID.encode()
        info = tarfile.TarInfo("data/device.txt")
        info.size = len(data)
        t.addfile(info, __import__("io").BytesIO(data))
        add(t)
    (src / "listing.jsonl").write_text(
        json.dumps(
            {"key": archive.name, "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
        )
        + "\n"
    )


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE])
def test_restore_refuses_link_and_special_members_before_stopping_anything(tmp_path, kind):
    v, src, log, env = _export_for_restore(tmp_path)

    def add(t):
        info = tarfile.TarInfo("data/evil")
        info.type = kind
        info.linkname = "data/device.txt" if kind == tarfile.LNKTYPE else "/etc/passwd"
        t.addfile(info)

    _write_archive(src, add)
    bad = run_role(tmp_path, ROLE, "restore", {**v, "media_restore_source": str(src)}, env=env)
    assert bad.returncode != 0 and "link or special file" in bad.stdout
    assert not log.exists()  # the server was never stopped
    assert not (tmp_path / "data" / "config.restoring").exists()


def test_restore_with_another_server_id_leaves_the_server_running_and_the_config_alone(tmp_path):
    v, src, log, env = _export_for_restore(tmp_path)
    other = "f" * 32
    bad = run_role(
        tmp_path, ROLE, "restore",
        {**v, "media_restore_source": str(src), "media_expected_server_id": other}, env=env,
    )  # fmt: skip
    assert bad.returncode != 0 and "is not the expected" in bad.stdout
    assert not log.exists()  # never stopped
    assert (tmp_path / "data" / "config" / "data" / "device.txt").read_text() == SERVER_ID
    assert not (tmp_path / "data" / "config.before-restore").exists()


def test_restore_starts_the_server_only_after_the_swap(tmp_path):
    v, src, log, env = _export_for_restore(tmp_path)
    (tmp_path / "app").mkdir(exist_ok=True)
    (tmp_path / "app" / "docker-compose.yml").write_text("services:\n  media:\n    image: ''\n")
    ok = run_role(
        tmp_path, ROLE, "restore",
        {**v, "media_restore_source": str(src), "media_expected_server_id": SERVER_ID, "media_start": True}, env=env,
    )  # fmt: skip
    assert ok.returncode == 0, ok.stdout + ok.stderr
    calls = log.read_text().splitlines()
    assert calls[0].endswith(" stop") and calls[-1].endswith(" up -d")
    assert (tmp_path / "data" / "config" / "data" / "device.txt").read_text() == SERVER_ID


def test_restore_compares_the_server_id_without_the_byte_order_mark(tmp_path):
    """The server writes data/device.txt with a UTF-8 byte order mark; trim does not remove it, so
    a real config was refused as "another server" against its own id."""
    v, src, _log, env = _export_for_restore(tmp_path)
    archive = src / "media-config.tar.gz"
    with tarfile.open(archive, "w:gz") as t:
        data = b"\xef\xbb\xbf" + SERVER_ID.encode() + b"\n"  # what the server writes
        info = tarfile.TarInfo("data/device.txt")
        info.size = len(data)
        t.addfile(info, __import__("io").BytesIO(data))
    (src / "listing.jsonl").write_text(
        json.dumps(
            {"key": archive.name, "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
        )
        + "\n"
    )
    ok = run_role(
        tmp_path, ROLE, "restore",
        {**v, "media_restore_source": str(src), "media_expected_server_id": SERVER_ID}, env=env,
    )  # fmt: skip
    assert ok.returncode == 0, ok.stdout + ok.stderr
    restored = (tmp_path / "data" / "config" / "data" / "device.txt").read_bytes()
    assert restored.startswith(b"\xef\xbb\xbf")  # restored byte for byte, the mark kept
    # another id behind the same mark is still refused (before any swap), named without the mark
    bad = run_role(
        tmp_path, ROLE, "restore",
        {**v, "media_restore_source": str(src), "media_expected_server_id": "f" * 32}, env=env,
    )  # fmt: skip
    assert bad.returncode != 0 and f"({SERVER_ID}) is not the expected" in bad.stdout


# ----------------------------------------------------------------------------- realtime monitor


def _options(monitor: str = "false", path: str = "/srv/media/movies") -> str:
    element = f"  <EnableRealtimeMonitor>{monitor}</EnableRealtimeMonitor>\n" if monitor else ""
    return (
        '\ufeff<?xml version="1.0" encoding="utf-8"?>\n<LibraryOptions>\n'
        f"  <Enabled>true</Enabled>\n{element}  <PathInfos>\n    <MediaPathInfo>\n"
        f"      <Path>{path}</Path>\n    </MediaPathInfo>\n  </PathInfos>\n</LibraryOptions>"
    )


def _library(tmp_path: Path, name: str, text: str) -> Path:
    d = tmp_path / "data" / "config" / "root" / "default" / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "options.xml").write_text(text, encoding="utf-8")
    return d / "options.xml"


def _realtime_vars(tmp_path: Path, value: str = "on", **kw) -> dict:
    # started, so that the server is stopped and started; the boot unit is not these tests' business
    return media_vars(
        tmp_path,
        media_realtime_monitor=value,
        media_start=True,
        compose_app_boot_unit=False,
        compose_app_unit_dir=str(tmp_path / "units"),
        **kw,
    )


def _server(tmp_path: Path) -> None:
    """A docker that keeps one container: ``up`` creates and starts it (failing while
    ``up.fails`` exists), ``stop`` stops it (and then spoils the file ``stop.spoils`` names, as a
    server might on its way down). Each stop and up is logged with the realtime values the
    libraries held at that moment."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    fake(
        bindir / "docker",
        "import json, pathlib, re, sys\n"
        f"t = pathlib.Path({str(tmp_path)!r})\n"
        "a = sys.argv[1:]\n"
        "verb = next(x for x in ('ps', 'stop', 'up', 'other') if x in a or x == 'other')\n"
        "if verb == 'ps' and (t / 'state').exists() and ('running' not in a or (t / 'state').read_text() == 'running'):\n"
        "    print('c0ffee')\n"
        "if verb in ('stop', 'up'):\n"
        "    seen = [v for f in sorted(t.glob('data/config/root/default/*/options.xml'))\n"
        "            for v in re.findall('Monitor>(true|false)<', f.read_text())]\n"
        "    with open(t / 'events', 'a') as log:\n"
        "        log.write(json.dumps([verb, seen]) + '\\n')\n"
        "    if verb == 'up' and (t / 'up.fails').exists():\n"
        "        sys.exit('port is already allocated')\n"
        "    (t / 'state').write_text('running' if verb == 'up' else 'stopped')\n"
        "if verb == 'stop' and (t / 'stop.spoils').exists():\n"
        "    pathlib.Path((t / 'stop.spoils').read_text()).write_text('<LibraryOptions')\n",
    )


def _main(tmp_path: Path, v: dict, check: bool = False):
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    return run_role(tmp_path, ROLE, "main", v, env=env, check=check)


def _installed(tmp_path: Path, **kw) -> dict:
    """A server installed and running, with no library yet; returns the variables to turn it on."""
    _server(tmp_path)
    first = _main(tmp_path, _realtime_vars(tmp_path, **kw))  # no library yet is not an error
    assert first.returncode == 0, first.stdout + first.stderr
    assert _events(tmp_path) == [["up", []]]
    return _realtime_vars(tmp_path, **kw)


def test_realtime_monitor_stops_writes_and_starts_and_leaves_collections_alone(tmp_path):
    v = _installed(tmp_path)
    movies = _library(tmp_path, "Home Movies", _options())
    movies.chmod(0o640)
    shows = _library(tmp_path, "Shows", _options(monitor=""))  # no element yet
    boxed = _options(path="%AppDataPath%/collections")
    collections = _library(tmp_path, "Collections", boxed)
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    # stopped while the files still hold the old values, started once they hold the new ones
    assert _events(tmp_path) == [["stop", ["false", "false"]], ["up", ["false", "true", "true"]]]
    assert movies.read_text(encoding="utf-8") == _options("true")  # only the one element
    assert (movies.stat().st_mode & 0o777) == 0o640
    assert [p.name for p in movies.parent.iterdir()] == ["options.xml"]
    root = ET.fromstring(shows.read_bytes())
    assert [e.text for e in root.findall("EnableRealtimeMonitor")] == ["true"]
    assert collections.read_text(encoding="utf-8") == boxed
    again = _main(tmp_path, v)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert [e[0] for e in _events(tmp_path)] == ["up"]
    off = _main(tmp_path, {**v, "media_realtime_monitor": "off"})
    assert off.returncode == 0, off.stdout + off.stderr
    assert movies.read_text(encoding="utf-8") == _options("false")
    assert [e[0] for e in _events(tmp_path)] == ["stop", "up"]


def test_a_new_port_and_a_new_setting_converge_in_one_run(tmp_path):
    v = _installed(tmp_path)
    f = _library(tmp_path, "Movies", _options())
    r = _main(tmp_path, {**v, "media_port": 8097})
    assert r.returncode == 0, r.stdout + r.stderr
    assert _events(tmp_path) == [["stop", ["false"]], ["up", ["true"]]]
    assert ":8097:8096" in (tmp_path / "app" / "docker-compose.yml").read_text()
    assert f.read_text(encoding="utf-8") == _options("true")


def test_a_run_that_fails_after_the_stop_is_repaired_by_the_next_one(tmp_path):
    v = _installed(tmp_path)
    _library(tmp_path, "Movies", _options())
    (tmp_path / "up.fails").write_text("")
    r = _main(tmp_path, v)
    assert r.returncode != 0 and (tmp_path / "state").read_text() == "stopped", r.stdout
    # tried once more by the role, which says that it is down
    assert [e[0] for e in _events(tmp_path)] == ["stop", "up", "up"] and "is DOWN" in r.stdout
    (tmp_path / "up.fails").unlink()
    again = _main(tmp_path, v)
    assert again.returncode == 0, again.stdout + again.stderr
    assert (tmp_path / "state").read_text() == "running"
    assert _events(tmp_path) == [["up", ["true"]]]


def test_realtime_monitor_writes_a_restored_library_before_the_first_start(tmp_path):
    _server(tmp_path)
    _library(tmp_path, "Movies", _options())
    r = _main(tmp_path, _realtime_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert _events(tmp_path) == [["up", ["true"]]]  # nothing to stop


def test_realtime_monitor_keeps_crlf_and_fills_a_self_closing_element(tmp_path):
    v = _installed(tmp_path)
    empty = _options().replace(
        "<EnableRealtimeMonitor>false</EnableRealtimeMonitor>", "<EnableRealtimeMonitor />"
    )
    files = {
        "crlf": _options().replace("\n", "\r\n"),
        "crlf, no element": _options(monitor="").replace("\n", "\r\n"),
        "self-closing": empty,
    }
    for name, text in files.items():
        _library(tmp_path, name, _options()).write_bytes(text.encode())
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    base = tmp_path / "data" / "config" / "root" / "default"
    assert (base / "crlf" / "options.xml").read_bytes() == (
        _options("true").replace("\n", "\r\n").encode()
    )
    added = (base / "crlf, no element" / "options.xml").read_bytes()
    assert b"<EnableRealtimeMonitor>true</EnableRealtimeMonitor>\r\n</LibraryOptions>" in added
    assert added.count(b"\n") == added.count(b"\r\n")
    assert (base / "self-closing" / "options.xml").read_text(encoding="utf-8") == _options("true")


def test_realtime_monitor_is_left_alone_when_the_role_starts_nothing(tmp_path):
    f = _library(tmp_path, "Movies", _options())
    r = run_role(tmp_path, ROLE, "main", media_vars(tmp_path, media_realtime_monitor="on"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "realtime monitor is not touched" in r.stdout
    assert f.read_text(encoding="utf-8") == _options()


def test_realtime_monitor_keep_is_the_default_and_touches_nothing(tmp_path):
    _server(tmp_path)
    f = _library(tmp_path, "Movies", "not even xml")
    v = _realtime_vars(tmp_path)
    del v["media_realtime_monitor"]
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f.read_text() == "not even xml"
    assert [e[0] for e in _events(tmp_path)] == ["up"]


def test_realtime_monitor_check_mode_writes_and_stops_nothing(tmp_path):
    v = _installed(tmp_path)
    f = _library(tmp_path, "Home Movies", _options())
    r = _main(tmp_path, v, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "would stop the server" in r.stdout and "Home Movies" in r.stdout
    assert f.read_text(encoding="utf-8") == _options()
    assert _events(tmp_path) == []


@pytest.mark.parametrize(
    "bad",
    [
        "file link",
        "directory link",
        "root link",
        "fifo",
        "broken",
        "other root",
        "one line",
        "doubled",
        "commented out",
        "too big",
    ],
)
def test_realtime_monitor_refuses_before_stopping_and_changes_nothing(tmp_path, bad):
    v = _installed(tmp_path)
    good = _library(tmp_path, "A first", _options())  # read before the bad one: still not written
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "options.xml").write_text(_options(), encoding="utf-8")
    base = good.parent.parent
    element = "<EnableRealtimeMonitor>false</EnableRealtimeMonitor>"
    text = {
        "broken": _options()[:120],
        "other root": "<Other/>",
        "one line": _options().replace("\n", ""),
        "doubled": _options().replace(element, element + "\n  " + element),
        "commented out": _options().replace(element, "<!--\n  " + element + "\n  -->"),
        "too big": _options() + " " * (1 << 20),
    }.get(bad)
    if text is not None:
        victim = _library(tmp_path, "Z bad", text)
    elif bad == "directory link":
        (base / "Z bad").symlink_to(outside)
    elif bad == "root link":
        shutil.move(base, tmp_path / "moved")
        base.symlink_to(tmp_path / "moved")
    else:
        (base / "Z bad").mkdir()
        if bad == "fifo":
            os.mkfifo(base / "Z bad" / "options.xml")
        else:
            (base / "Z bad" / "options.xml").symlink_to(outside / "options.xml")
    r = _main(tmp_path, v)
    assert r.returncode != 0, r.stdout
    assert "left unchanged" in r.stdout and str(base) in r.stdout, r.stdout
    assert _events(tmp_path) == []
    assert good.read_text(encoding="utf-8") == _options()
    assert (outside / "options.xml").read_text(encoding="utf-8") == _options()
    if text is not None:
        assert victim.read_text(encoding="utf-8") == text


def test_a_refused_options_file_is_found_before_the_throttling_change_stops_the_server(tmp_path):
    v = _installed(tmp_path)
    _library(tmp_path, "Movies", "<LibraryOptions")
    r = _main(tmp_path, {**v, "media_transcode_throttling": False})
    assert r.returncode != 0 and "left unchanged" in r.stdout, r.stdout
    assert _events(tmp_path) == [] and (tmp_path / "state").read_text() == "running"


@pytest.mark.parametrize("before", ["running", "stopped"])
def test_a_refusal_after_the_stop_starts_the_server_that_ran_before(tmp_path, before):
    v = _installed(tmp_path)
    f = _library(tmp_path, "Movies", _options())
    (tmp_path / "state").write_text(before)
    (tmp_path / "stop.spoils").write_text(str(f))
    r = _main(tmp_path, v)
    assert r.returncode != 0 and "is not well-formed XML" in r.stdout, r.stdout
    # one a person had stopped stays stopped
    assert [e[0] for e in _events(tmp_path)] == ["stop", "up"][: 2 if before == "running" else 1]
    assert (tmp_path / "state").read_text() == before


@pytest.mark.parametrize("value", ["yes", True])
def test_realtime_monitor_refuses_another_value(tmp_path, value):
    r = run_role(tmp_path, ROLE, "main", media_vars(tmp_path, media_realtime_monitor=value))
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


# ----------------------------------------------------------------------------- a newer version


OLD_TAG, NEW_TAG = "12.1", DEFAULT_IMAGE.split("@")[0].rsplit(":", 1)[1]
OLD_IMAGE = f"{REPO}:{OLD_TAG}@sha256:" + "1" * 64


DB = runpy.run_path(str(NEW_FILES))["DATABASE"]  # the server's database, under config/


def _versioned(tmp_path: Path) -> None:
    """A docker that keeps one container (``state``), records each stop, up and down with the version
    the compose file names then (``stop.fails``, ``up.fails``), and each inspected and pulled
    reference in ``refs`` (``image.present``, ``pull.fails``); a tar that records the copy and the
    compare (``compare.fails``; ``link.appears``: a link is made as the copy starts); and a df that
    reports one free byte while ``disk.full`` exists."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    head = f"import os, pathlib, re, sys\nt = pathlib.Path({str(tmp_path)!r})\na = sys.argv[1:]\n"
    note = "open(t / 'events', 'a').write"
    fake(
        bindir / "docker",
        head + "if a[:2] == ['image', 'inspect'] or a[:1] == ['pull']:\n"
        "    verb = 'pull' if a[0] == 'pull' else 'inspect'\n"
        "    open(t / 'refs', 'a').write(verb + ' ' + a[-1] + '\\n')\n"
        "    if verb == 'inspect':\n"
        "        sys.exit(0 if (t / 'image.present').exists() else 1)\n"
        f"    {note}('pull\\n')\n"
        "    sys.exit('manifest unknown' if (t / 'pull.fails').exists() else 0)\n"
        "if 'ps' in a:\n"
        "    if (t / 'state').exists():\n"
        "        print('c0ffee')\n"
        "    sys.exit(0)\n"
        "verb = next((x for x in ('stop', 'up', 'down') if x in a), None)\n"
        "if verb:\n"
        "    text = (t / 'app' / 'docker-compose.yml').read_text()\n"
        f"    {note}(verb + ' ' + re.search(r'image: \\S*?:([0-9.]+)@', text)[1] + '\\n')\n"
        "    if (t / (verb + '.fails')).exists():\n"
        "        sys.exit(verb + ': the daemon says no')\n"
        "    if verb == 'up':\n"
        "        (t / 'state').write_text('running')\n"
        "    else:\n"
        "        (t / 'state').unlink(missing_ok=True)\n",
    )
    fake(
        bindir / "tar",
        head + "if '-czf' in a:\n"
        f"    {note}('copy\\n')\n"
        "    if (t / 'link.appears').exists():\n"
        "        os.symlink('device.txt', a[a.index('-C') + 1] + '/data/late')\n"
        "if '--compare' in a:\n"
        f"    {note}('compare\\n')\n"
        "    if (t / 'compare.fails').exists():\n"
        "        sys.exit('database: Contents differ')\n"
        f"os.execv({shutil.which('tar')!r}, ['tar', *a])\n",
    )
    fake(
        bindir / "df",
        head + "if (t / 'disk.full').exists():\n"
        "    print('Avail\\n1')\n"
        "    sys.exit(0)\n"
        f"os.execv({shutil.which('df')!r}, ['df', *a])\n",
    )


def _old_server(tmp_path: Path, **kw) -> dict:
    """An older version installed, with its database; returns the variables without an image."""
    _versioned(tmp_path)
    v = _realtime_vars(tmp_path, "keep", **kw)
    first = _main(tmp_path, {**v, "media_image": OLD_IMAGE})
    assert first.returncode == 0, first.stdout + first.stderr
    assert _copies(tmp_path) == []  # a fresh install has nothing to copy
    _config(tmp_path / "data")
    ((tmp_path / "data" / "config").joinpath(*DB)).write_bytes(b"old database")
    _events(tmp_path, text=True)
    _refs(tmp_path)
    return v


def _events(tmp_path: Path, text: bool = False) -> list:
    """The stops and ups since the last call (``text``: plain lines, else JSON ones)."""
    log = tmp_path / "events"
    if not log.exists():
        return []
    lines = log.read_text().splitlines()
    log.unlink()
    return lines if text else [json.loads(line) for line in lines]


def _copies(tmp_path: Path) -> list[str]:
    export = tmp_path / "data" / "export"
    return sorted(p.name for p in export.iterdir() if p.name.startswith("before-"))


def _refs(tmp_path: Path) -> list[str]:
    """The references inspected and pulled since the last call."""
    log = tmp_path / "refs"
    lines = log.read_text().splitlines() if log.exists() else []
    log.unlink(missing_ok=True)
    return lines


PINNED = REPO + "@" + DEFAULT_IMAGE.split("@")[1]  # the reference the role inspects and pulls


def _image_tag(tmp_path: Path) -> str:
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    return doc["services"]["media"]["image"].split("@")[0].rsplit(":", 1)[1]


STEP = f"before-{NEW_TAG}-from-{OLD_TAG}"


def test_a_newer_pin_copies_and_checks_the_config_before_it_first_starts(tmp_path):
    v = _old_server(tmp_path)
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _events(tmp_path, text=True) == [
        "pull",
        f"stop {OLD_TAG}",
        "copy",
        "compare",
        f"up {NEW_TAG}",
    ]
    assert _copies(tmp_path) == [STEP]
    assert _refs(tmp_path) == [f"inspect {PINNED}", f"pull {PINNED}"]
    copy = tmp_path / "data" / "export" / STEP
    archive = copy / "media-config.tar.gz"
    with tarfile.open(archive) as t:
        names = t.getnames()
        assert t.extractfile("./" + "/".join(DB)).read() == b"old database"
    assert "./data/device.txt" in names and not any("log" in n for n in names)
    listing = json.loads((copy / "listing.jsonl").read_text())
    assert listing["sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert listing["size"] == archive.stat().st_size > 0
    again = _main(tmp_path, v)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert _events(tmp_path, text=True) == [f"up {NEW_TAG}"] and _copies(tmp_path) == [STEP]


def test_going_back_follows_the_readme_and_restore_needs_no_compose_file(tmp_path):
    """ "Going back": compose down, move the compose file away, the old pin, restore with nothing
    started, install."""
    v = _old_server(tmp_path)
    assert _main(tmp_path, v).returncode == 0
    database = (tmp_path / "data" / "config").joinpath(*DB)
    database.write_bytes(b"migrated database")
    _events(tmp_path, text=True)
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    compose = tmp_path / "app" / "docker-compose.yml"
    subprocess.run(["docker", "compose", "-f", str(compose), "down"], env=env, check=True)
    compose.rename(compose.with_suffix(".yml.newer"))
    source = str(tmp_path / "data" / "export" / STEP)
    back = {**v, "media_image": OLD_IMAGE, "media_restore_source": source, "media_start": False}
    r = run_role(tmp_path, ROLE, "restore", back, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert database.read_bytes() == b"old database"
    assert _events(tmp_path, text=True) == [f"down {NEW_TAG}"]
    r = _main(tmp_path, {**v, "media_image": OLD_IMAGE})
    assert r.returncode == 0, r.stdout + r.stderr
    assert _events(tmp_path, text=True) == ["pull", "copy", "compare", f"up {OLD_TAG}"]


def test_a_moved_digest_under_the_same_tag_is_copied_too(tmp_path):
    v = _old_server(tmp_path)
    assert _main(tmp_path, v).returncode == 0
    _events(tmp_path, text=True)
    _refs(tmp_path)
    moved = DEFAULT_IMAGE.split("@")[0] + "@sha256:" + "2" * 64
    r = _main(tmp_path, {**v, "media_image": moved})
    assert r.returncode == 0, r.stdout + r.stderr
    events = _events(tmp_path, text=True)
    assert events == ["pull", f"stop {NEW_TAG}", "copy", "compare", f"up {NEW_TAG}"]
    assert _refs(tmp_path)[-1] == f"pull {REPO}@sha256:" + "2" * 64
    assert f"before-{NEW_TAG}-from-{NEW_TAG}" in _copies(tmp_path)


@pytest.mark.parametrize("running", [True, False])
def test_a_run_that_starts_nothing_stops_a_running_server_for_the_copy(tmp_path, running):
    v = _old_server(tmp_path)
    if not running:
        (tmp_path / "state").unlink()
    (tmp_path / "compare.fails").write_text("")
    r = _main(tmp_path, {**v, "media_start": False})
    assert r.returncode != 0, r.stdout
    again = [f"up {OLD_TAG}"] if running else []  # started again only if it was running
    assert _events(tmp_path, text=True) == [f"stop {OLD_TAG}", "copy", "compare", *again]
    (tmp_path / "compare.fails").unlink()
    r = _main(tmp_path, {**v, "media_start": False})
    assert r.returncode == 0, r.stdout + r.stderr
    assert _events(tmp_path, text=True) == [f"stop {OLD_TAG}", "copy", "compare"]
    assert not (tmp_path / "state").exists() and _copies(tmp_path) == [STEP]


def test_a_failure_after_the_copy_starts_the_old_server_and_the_rerun_upgrades(tmp_path):
    v = _old_server(tmp_path)
    encoding = tmp_path / "data" / "config" / "config" / "encoding.xml"
    good = encoding.read_text()
    encoding.write_text("not xml")
    r = _main(tmp_path, v)
    words = " ".join(r.stdout.split())
    assert r.returncode != 0 and "not well-formed" in words, r.stdout
    assert "The server is running." in words and f"export/{STEP}" in words
    events = _events(tmp_path, text=True)
    assert events == ["pull", f"stop {OLD_TAG}", "copy", "compare", f"up {OLD_TAG}"]
    assert _image_tag(tmp_path) == OLD_TAG
    encoding.write_text(good)
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _image_tag(tmp_path) == NEW_TAG and _copies(tmp_path) == [STEP, STEP + ".2"]


def test_a_new_server_that_does_not_start_is_reported_down_with_the_copy(tmp_path):
    v = _old_server(tmp_path)
    (tmp_path / "up.fails").write_text("")
    r = _main(tmp_path, v)
    words = " ".join(r.stdout.split())
    assert r.returncode != 0 and "The server is DOWN." in words and f"export/{STEP}" in words
    assert _events(tmp_path, text=True)[-1] == f"up {NEW_TAG}"  # the old one is not started


def test_an_old_server_that_does_not_start_again_keeps_the_first_error(tmp_path):
    v = _old_server(tmp_path)
    (tmp_path / "compare.fails").write_text("")
    (tmp_path / "up.fails").write_text("")
    r = _main(tmp_path, v)
    words = " ".join(r.stdout.split())
    assert r.returncode != 0 and "Contents differ" in words and "The server is DOWN" in words


def test_a_stop_that_fails_takes_no_copy(tmp_path):
    v = _old_server(tmp_path)
    (tmp_path / "stop.fails").write_text("")
    r = _main(tmp_path, v)
    assert r.returncode != 0 and "stop: the daemon says no" in r.stdout, r.stdout
    assert _events(tmp_path, text=True) == ["pull", f"stop {OLD_TAG}", f"up {OLD_TAG}"]
    assert _copies(tmp_path) == []


def test_a_database_without_a_server_id_is_refused_before_anything_stops(tmp_path):
    v = _old_server(tmp_path)
    (tmp_path / "data" / "config" / "data" / "device.txt").unlink()
    r = _main(tmp_path, v)
    assert r.returncode != 0 and "no device.txt" in " ".join(r.stdout.split()), r.stdout
    assert _events(tmp_path, text=True) == [] and _refs(tmp_path) == []


def test_two_links_inside_the_config_are_refused_and_one_from_outside_passes(tmp_path):
    v = _old_server(tmp_path)
    data = tmp_path / "data" / "config" / "data"
    os.link(data / "device.txt", tmp_path / "snapshot-copy")  # as a snapshot tool makes them
    os.link(data / "device.txt", data / "twin")
    r = _main(tmp_path, v)
    words = " ".join(r.stdout.split())
    assert r.returncode != 0 and "./data/device.txt, ./data/twin" in words, r.stdout
    assert _events(tmp_path, text=True) == []
    (data / "twin").unlink()
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _copies(tmp_path) == [STEP]


def test_a_copy_that_does_not_compare_starts_the_old_server_and_never_the_new_one(tmp_path):
    v = _old_server(tmp_path)
    (tmp_path / "compare.fails").write_text("")
    r = _main(tmp_path, v)
    assert r.returncode != 0 and "so it was not started" in r.stdout, r.stdout
    assert "Contents differ" in r.stdout
    stopped = ["pull", f"stop {OLD_TAG}", "copy", "compare", f"up {OLD_TAG}"]
    assert _events(tmp_path, text=True) == stopped
    assert _image_tag(tmp_path) == OLD_TAG and _copies(tmp_path) == []


def test_a_link_in_the_config_is_refused_by_name_before_anything_stops(tmp_path):
    v = _old_server(tmp_path)
    (tmp_path / "data" / "config" / "data" / "link").symlink_to("device.txt")
    (tmp_path / "data" / "config" / "log" / "left-out").symlink_to("x.log")  # not in the copy
    r = _main(tmp_path, v)
    words = " ".join(r.stdout.split())
    assert r.returncode != 0 and "./data/link" in words and "left-out" not in words, r.stdout
    assert _events(tmp_path, text=True) == []
    assert _image_tag(tmp_path) == OLD_TAG and _copies(tmp_path) == []


def test_a_link_that_only_the_archive_holds_still_fails_the_copy(tmp_path):
    v = _old_server(tmp_path)
    (tmp_path / "link.appears").write_text("")
    r = _main(tmp_path, v)
    assert r.returncode != 0 and "link or special file" in r.stdout, r.stdout
    assert _events(tmp_path, text=True)[-1] == f"up {OLD_TAG}" and _image_tag(tmp_path) == OLD_TAG


def test_a_pull_that_fails_stops_nothing_and_writes_nothing(tmp_path):
    v = _old_server(tmp_path)
    compose = (tmp_path / "app" / "docker-compose.yml").read_text()
    (tmp_path / "pull.fails").write_text("")
    r = _main(tmp_path, v)
    assert r.returncode != 0 and "manifest unknown" in r.stdout, r.stdout
    assert _refs(tmp_path) == [f"inspect {PINNED}", f"pull {PINNED}"]
    assert _events(tmp_path, text=True) == ["pull"]
    assert (tmp_path / "app" / "docker-compose.yml").read_text() == compose
    assert list((tmp_path / "data" / "export").iterdir()) == []


def test_an_image_the_host_has_is_not_pulled(tmp_path):
    v = _old_server(tmp_path)
    (tmp_path / "image.present").write_text("")
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _events(tmp_path, text=True)[0] == f"stop {OLD_TAG}"
    assert _refs(tmp_path) == [f"inspect {PINNED}"]


def test_too_little_space_stops_nothing_and_starts_nothing_new(tmp_path):
    v = _old_server(tmp_path)
    (tmp_path / "disk.full").write_text("")
    r = _main(tmp_path, v)
    assert r.returncode != 0 and "bytes free" in " ".join(r.stdout.split()), r.stdout
    assert _events(tmp_path, text=True) == [
        "pull"
    ]  # measured after the pull, which takes space too
    assert _image_tag(tmp_path) == OLD_TAG and _copies(tmp_path) == []


def test_an_earlier_copy_is_never_overwritten(tmp_path):
    v = _old_server(tmp_path)
    earlier = tmp_path / "data" / "export" / STEP
    earlier.mkdir()
    (earlier / "media-config.tar.gz").write_bytes(b"keep me")
    r = _main(tmp_path, v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _copies(tmp_path) == [STEP, STEP + ".2"]
    assert [p.name for p in earlier.iterdir()] == ["media-config.tar.gz"]
    assert (earlier / "media-config.tar.gz").read_bytes() == b"keep me"
    assert (tmp_path / "data" / "export" / (STEP + ".2") / "listing.jsonl").exists()


def test_an_unfinished_copy_an_interrupted_run_left_is_refused_and_kept(tmp_path):
    v = _old_server(tmp_path)
    left = tmp_path / "data" / "export" / "before.partial"
    left.mkdir()
    r = _main(tmp_path, v)
    assert r.returncode != 0 and "interrupted run" in " ".join(r.stdout.split()), r.stdout
    assert _events(tmp_path, text=True) == [] and left.is_dir() and _copies(tmp_path) == []


def test_the_upgrade_playbook_runs_to_its_end_and_copies_before_the_new_image_starts(tmp_path):
    """The real playbook and roles (tests/modules/test_upgrade_playbooks.py stands the roles in,
    for the playbooks whose converge is conditional)."""
    v = _old_server(tmp_path)
    playbook = ROOT / "modules" / "media" / "playbooks" / "upgrade.yml"
    group = yaml.safe_load(playbook.read_text())[0]["hosts"]
    (tmp_path / "inv.ini").write_text(f"[{group}]\nlocalhost ansible_connection=local\n")
    given = {
        **v, "media_target_image": DEFAULT_IMAGE, "ansible_become": False,
        "hnx_registry_file": str(ROOT / "ansible/inventory/example/registry.yml"),
        "ansible_python_interpreter": sys.executable,
    }  # fmt: skip
    (tmp_path / "vars.json").write_text(json.dumps(given))
    env = dict(
        os.environ,
        PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}",
        ANSIBLE_CONFIG=str(ROOT / "ansible" / "ansible.cfg"),
        ANSIBLE_ROLES_PATH=f"{Path(ROLE).parent}:{ROOT / 'ansible' / 'roles'}",
        ANSIBLE_HOME=str(tmp_path / ".ansible"),
        ANSIBLE_NOCOLOR="1",
    )
    r = subprocess.run(
        ["ansible-playbook", "-i", "inv.ini", "-e", "@vars.json", str(playbook)],
        capture_output=True, text=True, env=env, cwd=tmp_path,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1000:]
    assert _events(tmp_path, text=True) == [
        "pull",
        f"stop {OLD_TAG}",
        "copy",
        "compare",
        f"up {NEW_TAG}",
    ]
    assert _copies(tmp_path) == [STEP] and _image_tag(tmp_path) == NEW_TAG
    assert (tmp_path / "app" / "pending-upgrade.json").exists()


def test_a_pin_older_than_the_running_version_is_refused(tmp_path):
    _versioned(tmp_path)
    v = _realtime_vars(tmp_path, "keep")
    assert _main(tmp_path, v).returncode == 0
    _events(tmp_path, text=True)
    r = _main(tmp_path, {**v, "media_image": OLD_IMAGE})
    words = " ".join(r.stdout.split())
    assert (
        r.returncode != 0 and f"names {NEW_TAG} and the run asks for the older {OLD_TAG}" in words
    )
    assert _events(tmp_path, text=True) == [] and _image_tag(tmp_path) == NEW_TAG
    hook = run_role(tmp_path, ROLE, "upgrade", {**v, "media_target_image": OLD_IMAGE})
    assert hook.returncode != 0 and "asks for the older" in " ".join(hook.stdout.split())
    assert not (tmp_path / "app" / "pending-upgrade.json").exists()


def test_a_restored_config_without_a_compose_file_is_copied_as_from_unknown(tmp_path):
    _versioned(tmp_path)
    _config(tmp_path / "data")
    ((tmp_path / "data" / "config").joinpath(*DB)).write_bytes(b"restored")
    r = _main(tmp_path, _realtime_vars(tmp_path, "keep"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert _events(tmp_path, text=True) == ["pull", "copy", "compare", f"up {NEW_TAG}"]
    assert _copies(tmp_path) == [f"before-{NEW_TAG}-from-unknown"]


def test_check_mode_takes_no_copy_and_still_refuses(tmp_path):
    v = _old_server(tmp_path)
    r = _main(tmp_path, v, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _events(tmp_path, text=True) == [] and _copies(tmp_path) == []
    (tmp_path / "data" / "config" / "data" / "link").symlink_to("device.txt")
    r = _main(tmp_path, v, check=True)
    assert r.returncode != 0 and "./data/link" in r.stdout, r.stdout
    (tmp_path / "data" / "config" / "data" / "link").unlink()
    r = _main(
        tmp_path, {**v, "media_image": DEFAULT_IMAGE.replace(f":{NEW_TAG}@", ":1.0@")}, check=True
    )
    assert r.returncode != 0 and "asks for the older" in " ".join(r.stdout.split()), r.stdout


def test_health_fails_on_a_server_that_refuses_an_empty_database(tmp_path):
    role_vars = yaml.safe_load((Path(ROLE) / "vars" / "main.yml").read_text())
    (words,) = [p for p in role_vars["media_startup_failure_patterns"] if "empty database" in p]
    log = f"[FTL] Main: This server has been set up before, but the database does not exist. {words}.\n"
    with Server() as srv:
        r = _health(tmp_path, srv, docker=_docker(tmp_path, log=log))
    assert r.returncode != 0 and "the server did not start" in r.stdout, r.stdout


def test_a_dry_run_of_health_judges_the_running_server(tmp_path):
    key = _key_env()["HNX_SECRET_MEDIA_API_TOKEN"]
    with Server(folders=3, token=key) as srv:
        host, port = srv.addr
        v = media_vars(tmp_path, media_bind=host, media_port=port, media_health_min_libraries=3)
        env = {**_docker(tmp_path), **_key_env()}
        r = run_role(tmp_path, ROLE, "health", v, env=env, check=True)
        paths = list(srv.paths)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "/Library/VirtualFolders" in paths and "/QuickConnect/Enabled" in paths
    assert key not in r.stdout


def test_a_dry_run_of_a_restore_checks_the_archive_and_changes_nothing(tmp_path):
    v = media_vars(tmp_path)
    _config(tmp_path / "data")
    log = _docker_log(tmp_path)
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    assert run_role(tmp_path, ROLE, "export", v, env=env).returncode == 0
    src = tmp_path / "src"
    src.mkdir()
    for p in (tmp_path / "data" / "export").iterdir():
        (src / p.name).write_bytes(p.read_bytes())
    log.unlink(missing_ok=True)
    before = tree(tmp_path / "data")
    v = {**v, "media_restore_source": str(src)}
    r = run_role(tmp_path, ROLE, "restore", v, env=env, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "nothing was extracted" in r.stdout
    assert tree(tmp_path / "data") == before
    assert not log.exists()


# ----------------------------------------------------------------------------- throttling


@pytest.mark.parametrize("size", [8 * GIB, 0])
def test_a_change_of_throttling_alone_restarts_the_server_once(tmp_path, size):
    _server(tmp_path)
    cfg = tmp_path / "data" / "config" / "config"
    cfg.mkdir(parents=True)
    (cfg / "encoding.xml").write_text(
        EXISTING_ENCODING.replace("false</EnableThr", "true</EnableThr")
    )
    v = _realtime_vars(tmp_path, "keep", media_transcode_tmpfs_size=size)
    assert _main(tmp_path, v).returncode == 0
    _events(tmp_path)
    off = {**v, "media_transcode_throttling": False}
    look = _main(tmp_path, off, check=True)
    assert look.returncode == 0 and "would stop the server" in look.stdout, look.stdout
    assert _events(tmp_path) == [] and "true</EnableThrottling>" in _encoding(tmp_path)
    r = _main(tmp_path, off)
    assert r.returncode == 0, r.stdout + r.stderr
    assert [e[0] for e in _events(tmp_path)] == ["stop", "up"]
    assert "<EnableThrottling>false</EnableThrottling>" in _encoding(tmp_path)
    again = _main(tmp_path, off)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert [e[0] for e in _events(tmp_path)] == ["up"]


def test_throttling_is_left_to_the_next_start_when_the_role_starts_nothing(tmp_path):
    cfg = tmp_path / "data" / "config" / "config"
    cfg.mkdir(parents=True)
    (cfg / "encoding.xml").write_text(EXISTING_ENCODING)
    _server(tmp_path)
    v = media_vars(tmp_path)
    assert _main(tmp_path, v).returncode == 0  # renders the compose file, starts nothing
    (tmp_path / "state").write_text("running")
    r = _main(tmp_path, {**v, "media_transcode_throttling": False})
    assert r.returncode == 0, r.stdout + r.stderr
    assert _events(tmp_path) == []
    assert "<EnableThrottling>false</EnableThrottling>" in _encoding(tmp_path)


@pytest.mark.parametrize("value", ["false", 0, "no"])
def test_main_refuses_a_throttling_value_that_is_not_a_boolean(tmp_path, value):
    r = run_role(tmp_path, ROLE, "main", media_vars(tmp_path, media_transcode_throttling=value))
    assert r.returncode != 0
