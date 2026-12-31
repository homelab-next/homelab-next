# SPDX-License-Identifier: Apache-2.0
"""The lab's own flaresolverr image with a newer Chromium (modules/media-automation/image/Dockerfile)
and the role that runs it, on localhost against a fake docker: the derived reference is accepted and
rendered, an unpinned or foreign one is refused, the archive is checked before it is loaded, and with
the upstream default the daemon is not asked anything."""

from __future__ import annotations

import hashlib
import os

import pytest
from rolerun import fake, run_role

from tests.roles.test_media_automation_role import (
    DEFAULTS,
    MODULE,
    ROLE,
    SECRETS,
    compose,
    mv,
)

VAR = "media_automation_flaresolverr_image"
UPSTREAM = DEFAULTS[VAR]
UPSTREAM_REPO, VERSION = UPSTREAM.split("@")[0].rsplit(":", 1)
OWN = DEFAULTS["media_automation_flaresolverr_build_repositories"][0]
DIGEST = "sha256:" + "d" * 64
TAG = f"{VERSION}-chromium156.0.8078.159"
DERIVED = f"{OWN}:{TAG}@{DIGEST}"


def docker(tmp_path, loads: str) -> dict:
    """A fake docker: ``image inspect`` finds only what ``load`` added.  Every call is logged."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    body = f"""
import os, sys
a = sys.argv[1:]
open({str(tmp_path / "docker.log")!r}, "a").write(" ".join(a) + "\\n")
present = {str(tmp_path / "present")!r}
if a[0] == "load":
    open(present, "a").write({loads!r} + "\\n")
elif a[:2] == ["image", "inspect"]:
    refs = open(present).read().split() if os.path.exists(present) else []
    sys.exit(0 if a[-1] in refs else 1)
"""
    fake(bindir / "docker", body)
    return {**SECRETS, "PATH": f"{bindir}:{os.environ['PATH']}"}


def calls(tmp_path) -> list[str]:
    log = tmp_path / "docker.log"
    return log.read_text().splitlines() if log.exists() else []


def archive_vars(tmp_path, sha: str | None = None) -> dict:
    tar = tmp_path / "image.tar"
    tar.write_bytes(b"not really an image")
    return mv(
        tmp_path,
        **{
            VAR: DERIVED,
            f"{VAR}_archive": str(tar),
            f"{VAR}_archive_sha256": sha or hashlib.sha256(tar.read_bytes()).hexdigest(),
        },
    )


def test_the_dockerfile_builds_on_the_image_the_role_pins():
    text = (MODULE / "image" / "Dockerfile").read_text()
    lines = text.splitlines()
    assert [x.split()[1] for x in lines if x.startswith("FROM ")] == [UPSTREAM]
    # root for apt only; the upstream's user again, its entrypoint, command and ports left alone
    words = [x.split()[0] for x in lines if x[:1].isalpha()]
    assert words[0] == "FROM" and [w for w in words if w != "ARG"] == [
        "FROM",
        "USER",
        "RUN",
        "USER",
    ]
    assert [x for x in lines if x.startswith("USER ")] == ["USER root", "USER flaresolverr"]


def test_the_browser_starts_on_a_blank_page():
    # without it chromedriver never answers on Chromium 156's new tab page and the container does not start
    text = (MODULE / "image" / "Dockerfile").read_text()
    assert "options.add_argument('about:blank')" in text and "did not go into utils.py" in text


def test_the_derived_reference_is_accepted_and_rendered(tmp_path):
    r = run_role(tmp_path, ROLE, "main", mv(tmp_path, **{VAR: DERIVED}), env=docker(tmp_path, ""))
    assert r.returncode == 0, r.stdout + r.stderr
    assert compose(tmp_path)["flaresolverr"]["image"] == DERIVED


@pytest.mark.parametrize(
    "bad",
    [
        f"{OWN}:{TAG}",  # not pinned by digest
        f"{OWN}:{VERSION}@{DIGEST}",  # the lab's repository without the Chromium version
        f"{OWN}:latest@{DIGEST}",
        f"{UPSTREAM_REPO}:{TAG}@{DIGEST}",  # the upstream publishes no such tag
        f"registry.example.test/other:{TAG}@{DIGEST}",
    ],
)
def test_an_unpinned_or_foreign_derived_reference_is_refused_and_nothing_written(tmp_path, bad):
    r = run_role(tmp_path, ROLE, "main", mv(tmp_path, **{VAR: bad}), env=SECRETS)
    assert r.returncode != 0 and "pinned by tag and digest" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "app").exists()


def test_the_archive_is_loaded_once_and_only_when_its_sha256_is_the_pinned_one(tmp_path):
    env = docker(tmp_path, f"{OWN}@{DIGEST}")
    r = run_role(tmp_path, ROLE, "main", archive_vars(tmp_path, "0" * 64), env=env)
    assert r.returncode != 0 and "is not a regular file whose sha256" in r.stdout, r.stdout
    assert not [c for c in calls(tmp_path) if c.startswith("load")]
    assert not (tmp_path / "app").exists()
    v = archive_vars(tmp_path)
    for _ in range(2):
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
    assert "changed=0" in r.stdout, r.stdout
    assert [c for c in calls(tmp_path) if c.startswith("load")] == [f"load -i {tmp_path}/image.tar"]


def test_a_load_that_does_not_provide_the_pinned_digest_fails_and_renders_nothing(tmp_path):
    env = docker(tmp_path, f"{OWN}@sha256:{'e' * 64}")
    r = run_role(tmp_path, ROLE, "main", archive_vars(tmp_path), env=env)
    assert r.returncode != 0 and "the daemon still lacks" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "app").exists()


@pytest.mark.parametrize(
    "half", [f"{VAR}_archive", f"{VAR}_archive_sha256"], ids=["path", "sha256"]
)
def test_an_archive_without_its_sha256_or_the_reverse_is_refused(tmp_path, half):
    v = archive_vars(tmp_path)
    v[half] = ""
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode != 0 and not (tmp_path / "app").exists(), r.stdout


def test_with_the_upstream_pin_the_daemon_is_asked_for_no_image_even_with_an_archive(tmp_path):
    env = docker(tmp_path, "")
    v = archive_vars(tmp_path)
    v[VAR] = UPSTREAM
    r = run_role(tmp_path, ROLE, "main", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    asked = [c for c in calls(tmp_path) if not c.startswith("ps ")]  # ps: the transcode container
    assert asked == [] and compose(tmp_path)["flaresolverr"]["image"] == UPSTREAM
