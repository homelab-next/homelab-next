# SPDX-License-Identifier: Apache-2.0
"""The threat-intel module's own images of a version that upstream has published no image of
(image/docker-bake.hcl, image/Dockerfile.web) and the role that runs the pair: what the build is
pinned to, that the role takes the web server image only with the application's version and from the
lab's repository, and that each image is loaded from its own archive."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

import yaml
from rolerun import fake, run_cases, run_role

from tests.modules.threat_intel_module import MID, MODULE, P
from tests.roles.test_threat_intel_role import (
    CORE_REPO,
    DEFAULTS,
    MODULES_IMAGE,
    NGINX_IMAGE,
    NGINX_REPO,
    ROLE,
    SECRETS,
    dv,
)

IMAGE = MODULE / "image"
BAKE = (IMAGE / "docker-bake.hcl").read_text()
TAG, COMMIT = f"{MID.upper()}_TAG", f"{MID.upper()}_COMMIT"  # the build's variables
WEB_FILE = (IMAGE / "Dockerfile.web").read_text()
(OWN_CORE,) = DEFAULTS[P + "core_build_repositories"]
(OWN_WEB,) = DEFAULTS[P + "nginx_build_repositories"]
CORE = f"{OWN_CORE}:v99.0.1-php8.4.29-r1@sha256:" + "1" * 64
WEB = f"{OWN_WEB}:v99.0.1-nginx1.31.11-r1@sha256:" + "2" * 64


# ------------------------------------------------------------------------------------- the build


def test_the_build_is_pinned_to_a_tag_its_commit_and_images_by_digest():
    defaults = dict(re.findall(r'variable "(\w+)" \{\n  default = "([^"]+)"', BAKE))
    assert re.fullmatch(r"v\d+\.\d+\.\d+", defaults[TAG])
    assert re.fullmatch(r"[0-9a-f]{40}", defaults[COMMIT])
    # upstream's recipe at a commit, never a branch; the images its stages name by tag, by digest
    recipe = re.search(r'context = "https://github\.com/\S+\.git#([0-9a-f]{40}):core"', BAKE)[1]
    readme = (MODULE / "README.md").read_text()
    assert f"commit `{recipe}`, which built the pinned" in readme  # the pinned images' own
    named = re.findall(r'^    "(\S+)"\s+= "docker-image://(\S+)"$', BAKE, re.M)
    assert len(named) == 3
    for tag, pinned in named:
        assert re.fullmatch(r"\S+:\S+@sha256:[0-9a-f]{64}", pinned)
        assert pinned.split("@")[0].endswith(tag)
    # the commit is checked in the application image, after which both images are made of it
    assert f"{COMMIT} = {COMMIT}" in BAKE
    text = (IMAGE / "Dockerfile").read_text()
    assert '"$(cat /var/www/' + MID.upper() + '/.git/HEAD)" = "$' + COMMIT + '"' in text


def test_the_tags_the_build_gives_are_ones_the_role_takes():
    values = dict(re.findall(r'variable "(\w+)" \{\n  default = "([^"]+)"', BAKE))
    tags = [
        re.sub(r"\$\{(\w+)\}", lambda m: values[m[1]], t)
        for t in re.findall(r'tags\s+= \["([^"]+)"\]', BAKE)
    ]
    fixed = yaml.safe_load((Path(ROLE) / "vars" / "main.yml").read_text())
    for repo, kind, tag in ((OWN_CORE, "core", tags[0]), (OWN_WEB, "nginx", tags[1])):
        assert tag.rsplit(":", 1)[0] == repo
        pattern = fixed[f"{P}{kind}_derived_tag_pattern"].replace(r"\Z", "$")
        assert re.match(pattern, tag.rsplit(":", 1)[1])
    assert len(tags) == 2


def test_the_web_server_is_the_upstreams_start_scripts_on_a_pinned_base():
    bases = re.findall(r"^FROM (\S+)", WEB_FILE, re.M)
    assert bases[0] == NGINX_IMAGE  # the start scripts and templates of the pinned upstream image
    assert len(bases) == 2 and re.fullmatch(r"\S+:\S+@sha256:[0-9a-f]{64}", bases[1])
    version = re.search(r"nginx-unprivileged:([0-9.]+)-", bases[1])[1]
    assert f'default = "nginx{version}-r' in BAKE  # the tag names the nginx that is in it
    # the static files are the application image's: one version by construction
    root = f"/var/www/{MID.upper()}/app/webroot"
    assert f"COPY --from=core --chown=101:101 {root} {root}\n" in WEB_FILE
    assert not re.search(r"^USER ", WEB_FILE, re.M)  # the base's, which is not root


# -------------------------------------------------------------------------------------- the role


def docker(tmp_path: Path, wrong: str = "") -> dict:
    """A fake docker that has no container; ``load`` brings what the archive's name says (or, for the
    archive named ``wrong``, another image)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    present, log = str(tmp_path / "present"), str(tmp_path / "docker.log")
    pins = {"core.tar": CORE, "web.tar": WEB}
    loads = {k: f"{v.split('@')[0].rsplit(':', 1)[0]}@{v.split('@')[1]}" for k, v in pins.items()}
    if wrong:
        loads[wrong] = "localhost/other@sha256:" + "0" * 64
    body = f"""
import os, sys
a = sys.argv[1:]
open({log!r}, "a").write(" ".join(a) + "\\n")
if a[0] == "load":
    open({present!r}, "a").write({loads!r}[os.path.basename(a[-1])] + "\\n")
elif a[:2] == ["image", "inspect"]:
    have = open({present!r}).read().split() if os.path.exists({present!r}) else []
    sys.exit(0 if a[-1] in have else 1)
"""
    fake(bindir / "docker", body)
    return {**SECRETS, "PATH": f"{bindir}:{os.environ['PATH']}"}


def own(tmp_path: Path) -> dict:
    v = {"core_image": CORE, "nginx_image": WEB}
    for kind, name in (("core", "core.tar"), ("nginx", "web.tar")):
        archive = tmp_path / name
        archive.write_bytes(name.encode())
        v[f"{kind}_image_archive"] = str(archive)
        v[f"{kind}_image_archive_sha256"] = hashlib.sha256(name.encode()).hexdigest()
    return v


def loads(tmp_path: Path) -> list[str]:
    calls = (tmp_path / "docker.log").read_text().splitlines()
    return [c.rsplit("/", 1)[1] for c in calls if c.startswith("load ")]


def test_the_pair_is_loaded_from_its_two_archives_once_and_rendered(tmp_path):
    env, v = docker(tmp_path), dv(tmp_path, **own(tmp_path))
    r = run_role(tmp_path, ROLE, "main", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    services = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"]
    assert services[f"{MID}-core"]["image"] == CORE
    assert services[f"{MID}-nginx"]["image"] == WEB
    r = run_role(tmp_path, ROLE, "main", v, env=env)
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout + r.stderr
    assert loads(tmp_path) == ["core.tar", "web.tar"]


def test_a_web_server_archive_that_is_not_the_pinned_one_writes_nothing(tmp_path):
    v = dv(tmp_path, **{**own(tmp_path), "nginx_image_archive_sha256": "0" * 64})
    r = run_role(tmp_path, ROLE, "main", v, env=docker(tmp_path))
    assert r.returncode != 0 and P + "nginx_image_archive_sha256" in r.stdout, r.stdout
    assert loads(tmp_path) == ["core.tar"]
    r = run_role(
        tmp_path, ROLE, "main", dv(tmp_path, **own(tmp_path)), env=docker(tmp_path, "web.tar")
    )
    assert r.returncode != 0 and f"still lacks {OWN_WEB}@" in r.stdout, r.stdout
    assert not (tmp_path / "app").exists()


def test_the_pair_is_never_pulled(tmp_path):
    v = dv(tmp_path, **own(tmp_path))
    v[P + "pull_images"] = [CORE, WEB, MODULES_IMAGE]
    env = docker(tmp_path)
    # one archive forgotten: said before anything is stopped, not by `up`
    (tmp_path / "present").write_text(f"{OWN_CORE}@{CORE.split('@')[1]}\n")
    r = run_role(tmp_path, ROLE, "pull", v, env=env)
    assert r.returncode != 0 and f"the daemon has no {WEB} and" in r.stdout, r.stdout
    assert not [c for c in (tmp_path / "docker.log").read_text().splitlines() if "pull" in c]
    r = run_role(tmp_path, ROLE, "pull", v, env=env, check=True)  # a dry run loads no archive
    assert r.returncode == 0, r.stdout + r.stderr
    (tmp_path / "docker.log").unlink()
    with (tmp_path / "present").open("a") as present:
        present.write(f"{OWN_WEB}@{WEB.split('@')[1]}\n")
    r = run_role(tmp_path, ROLE, "pull", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    pulls = [c for c in (tmp_path / "docker.log").read_text().splitlines() if c.startswith("pull ")]
    assert len(pulls) == 1 and MODULES_IMAGE.split("@")[1] in pulls[0]


def test_a_web_server_of_another_version_or_repository_is_refused(tmp_path):
    digest = "@sha256:" + "3" * 64
    cases = [
        (
            {"nginx_image": f"{OWN_WEB}:v99.0.0-nginx1.31.11{digest}"},
            "with a web server of the same",
        ),
        ({"nginx_image": NGINX_IMAGE}, "with a web server of the same"),
        ({"nginx_image": f"{OWN_WEB}:v99.0.1{digest}"}, "pinned by tag and digest"),
        ({"nginx_image": f"{OWN_WEB}:v99.0.1-nginx1.31.11-r1"}, "pinned by tag and digest"),
        ({"nginx_image": f"{NGINX_REPO}:v99.0.1-nginx1.31.11{digest}"}, "pinned by tag and digest"),
        ({"nginx_image_archive": "/var/lib/x.tar", "nginx_image_archive_sha256": ""}, "pinned by"),
    ]
    base = dv(tmp_path, core_image=CORE, nginx_image=WEB)
    over = [{P + k: x for k, x in c.items()} for c, _ in cases]
    results = run_cases(tmp_path, ROLE, "main", base, over, env=docker(tmp_path))
    for (case, said), (failed, message) in zip(cases, results, strict=True):
        assert failed and said in message, (case, message)
    assert not (tmp_path / "app").exists()


def test_the_upgrade_moves_to_the_pair_and_back_to_upstreams_images(tmp_path):
    (tmp_path / "app").mkdir()
    archives = {k: x for k, x in own(tmp_path).items() if "archive" in k}
    pending = tmp_path / "app" / "pending-upgrade.json"
    digest = "@sha256:" + "3" * 64
    upstream = {
        "target_core_image": f"{CORE_REPO}:v99.0.2{digest}",
        "target_nginx_image": f"{NGINX_REPO}:v99.0.2{digest}",
    }
    pair = {"target_core_image": CORE, "target_nginx_image": WEB}
    modules = {"target_modules_image": MODULES_IMAGE}
    for now, to, tag in (
        # from the role's default pins: given as an extra variable they would outrank the target
        (archives, pair, "v99.0.1-php8.4.29-r1"),
        ({"core_image": CORE, "nginx_image": WEB}, upstream, "v99.0.2"),
    ):
        v = dv(tmp_path, **now, **to, **modules)
        r = run_role(tmp_path, ROLE, "upgrade", v, env=docker(tmp_path))
        assert r.returncode == 0, r.stdout + r.stderr
        assert json.loads(pending.read_text())["tag"] == tag
        pending.unlink()
    assert loads(tmp_path) == ["core.tar", "web.tar"]  # before anything is recorded or stopped
    base = dv(tmp_path, **pair, **modules)
    cases = [
        {P + "target_nginx_image": f"{OWN_WEB}:v99.0.0-nginx1.31.11{digest}"},  # another version
        {P + "target_nginx_image": f"{OWN_WEB}:v99.0.1{digest}"},  # the own one, without nginx's
        {P + "target_nginx_image": f"localhost/other:v99.0.1-nginx1.31.11{digest}"},  # foreign
        {P + "target_nginx_image": f"{NGINX_REPO}:v99.0.1-nginx1.31.11{digest}"},
    ]
    results = run_cases(tmp_path, ROLE, "upgrade", base, cases, env=docker(tmp_path))
    assert all(f and "the targets must be" in m for f, m in results), results
    assert not pending.exists()
