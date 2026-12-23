# SPDX-License-Identifier: Apache-2.0
"""The lab's own images with a fixed Brotli (a provider module's image/Dockerfile) and the roles that
run them, on localhost against a fake docker: the Dockerfile builds on the image the role pins, the
derived reference is accepted and rendered, an unpinned or foreign one is refused, the archive is
checked before it is loaded, and the upgrade hook records a derived target and refuses the rest."""

from __future__ import annotations

import grp
import hashlib
import json
import os
import pwd
import re
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

from tests.modules.research_module import MID as RESEARCH

ROOT = Path(__file__).resolve().parents[2]
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
GUEST = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())["hosts"]["edge-core"][
    "address"
]
BROTLI = "1.2.1"
DIGEST = "sha256:" + "d" * 64
REGISTRY = """\
lab: {name: demo, domain: example.internal, svc_label: svc, owner: platform-team}
hosts:
  gate-01: {zone: mgmt}
services:
  gate: {capability: inference, impl: gate-impl, host: gate-01, protocol: http, port: 4100,
         tls: none}
  search: {capability: web-search, impl: metasearch, host: gate-01, protocol: http, port: 8095,
           tls: none}
"""


def research_vars(tmp_path: Path) -> dict:
    (tmp_path / "registry.yml").write_text(REGISTRY)
    return {
        "hnx_registry_file": str(tmp_path / "registry.yml"),
        f"{RESEARCH}_gateway_id": "gate",
        f"{RESEARCH}_gateway_impls": ["gate-impl"],
        f"{RESEARCH}_search_id": "search",
        f"{RESEARCH}_bind": GUEST,
        f"{RESEARCH}_app_uid": os.getuid(),
        f"{RESEARCH}_app_gid": os.getgid(),
    }


def research_env() -> dict:
    names = {"gateway/key-research": "g" * 40}
    names |= {f"{RESEARCH}/username": "lab-user", f"{RESEARCH}/password": "p" * 20}
    return {env_name(k): v for k, v in names.items()}


def env_name(secret: str) -> str:
    return "HNX_SECRET_" + re.sub(r"[^A-Za-z0-9]", "_", secret).upper()


def provider(slot: str) -> str:
    """The id of the module that provides ``slot``: the tests name the slot, never the product."""
    (hit,) = [
        p.parent.name
        for p in (ROOT / "modules").glob("*/module.yml")
        if slot in (yaml.safe_load(p.read_text()).get("provides") or {}).get("slots", {})
    ]
    return hit


ENRICH = provider("enrichment")


def enrich_vars(tmp_path: Path) -> dict:
    ids = {
        f"{ENRICH}_{k}_{i}": v
        for k in ("db", "app")
        for i, v in (("uid", os.getuid()), ("gid", os.getgid()))
    }
    ids |= {f"{ENRICH}_broker_uid": os.getuid() + 1, f"{ENRICH}_broker_gid": os.getgid() + 1}
    return {
        **ids,
        f"{ENRICH}_required_analyzers": {"ip": ["Abusix"]},
        "hnx_module_slice": f"hnx-{ENRICH}-server.slice",
    }


def enrich_env() -> dict:
    values = {"db-password": "a" * 30, "django-secret": "d" * 50}
    values |= {"admin-password": "b" * 20, "api-token": "c" * 40}
    return {env_name(f"{ENRICH}/{k}"): v for k, v in values.items()}


class Module:
    def __init__(self, mid: str, services: list[str], extra, env, older: str, newer: str):
        self.mid, self.services, self.extra, self.env = mid, services, extra, env
        self.older, self.newer = older, newer
        self.dir = ROOT / "modules" / mid
        self.role = str(self.dir / "roles" / mid)
        self.defaults = yaml.safe_load((self.dir / "roles" / mid / "defaults/main.yml").read_text())
        self.image_var = f"{mid}_image"
        self.upstream = self.defaults[self.image_var]
        self.upstream_repo = self.upstream.split("@")[0].rsplit(":", 1)[0]
        self.app_version = self.upstream.split("@")[0].rsplit(":", 1)[1]
        self.own_repo = f"localhost/hnx-{mid}"
        self.derived = f"{self.own_repo}:{self.app_version}-brotli{BROTLI}@{DIGEST}"

    def var(self, name: str) -> str:
        return f"{self.mid}_{name}"

    def vars(self, tmp_path: Path, **kw) -> dict:
        v = {
            "ansible_host": GUEST,
            self.var("logical_id"): "svc",
            self.var("dir"): str(tmp_path / "app"),
            self.var("owner"): USER,
            self.var("group"): GROUP,
            self.var("data_root"): str(tmp_path / "data"),
            self.var("start"): False,
            self.var("validate_with_docker"): False,
        }
        return {**v, **self.extra(tmp_path), **kw}

    def target(self, ref: str) -> dict:
        t = {self.var("target_image"): ref}
        front = self.defaults.get(self.var("nginx_image"))
        if front:  # the application's front moves with it: the same version
            version = ref.split("@")[0].rsplit(":", 1)[1].split("-brotli")[0]
            t[self.var("target_nginx_image")] = f"{front.split(':')[0]}:{version}@{DIGEST}"
        return t


MODULES = [
    Module(RESEARCH, ["app"], research_vars, research_env(), "0.0.1", "99.0.0"),
    Module(ENRICH, ["uwsgi", "daphne", "beat", "worker"], enrich_vars, enrich_env(),
           "v0.0.1", "v99.0.0"),
]  # fmt: skip
pytestmark = [
    pytest.mark.requires_tool("ansible-playbook"),
    pytest.mark.parametrize("m", MODULES, ids=lambda m: m.mid),
]


def docker(tmp_path: Path, loads: str = "") -> dict:
    """A fake docker: ``image inspect`` finds only the references in ``present``, to which ``load``
    adds ``loads``; no container runs.  Every call is logged."""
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
    return {"PATH": f"{bindir}:{os.environ['PATH']}"}


def loads(tmp_path: Path) -> list[str]:
    log = tmp_path / "docker.log"
    lines = log.read_text().splitlines() if log.exists() else []
    return [c for c in lines if c.startswith("load")]


def images(m: Module, tmp_path: Path) -> list[str]:
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    return [doc["services"][s]["image"] for s in m.services]


def main(m: Module, tmp_path: Path, v: dict, env: dict | None = None):
    return run_role(tmp_path, m.role, "main", v, env={**m.env, **(env or docker(tmp_path))})


def test_the_dockerfile_builds_on_the_image_the_role_pins(m):
    text = (m.dir / "image" / "Dockerfile").read_text()
    assert [x.split()[1] for x in text.splitlines() if x.startswith("FROM ")] == [m.upstream]
    # the upstream's user, entrypoint, command, ports and health check are left alone
    words = {x.split()[0] for x in text.splitlines() if x[:1].isalpha()}
    assert words == {"FROM", "ARG", "RUN"}
    assert f"ARG BROTLI_VERSION={BROTLI}\n" in text
    assert re.search(r"^ARG BROTLI_SHA256=[0-9a-f]{64}$", text, re.M)
    assert re.search(r"^ARG BROTLI_DEB_VERSION=\S+\+deb1[23]u1$", text, re.M)
    for flag in ("--require-hashes", "--no-deps", "--only-binary :all:"):
        assert flag in text


def test_without_the_new_settings_the_upstream_image_is_rendered(m, tmp_path):
    r = main(m, tmp_path, m.vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert set(images(m, tmp_path)) == {m.upstream}
    assert not (tmp_path / "docker.log").exists()


def test_the_derived_reference_is_accepted_and_rendered(m, tmp_path):
    r = main(m, tmp_path, m.vars(tmp_path, **{m.image_var: m.derived}))
    assert r.returncode == 0, r.stdout + r.stderr
    assert images(m, tmp_path) == [m.derived] * len(m.services)


@pytest.mark.parametrize(
    "bad",
    [
        "{own}:{app}-brotli1.2.1",  # not pinned by digest
        "{own}:{app}@" + DIGEST,  # the lab's repository without the Brotli version
        "{own}:latest@" + DIGEST,
        "{upstream}:{app}-brotli1.2.1@" + DIGEST,  # the upstream publishes no such tag
        "registry.example.test/other:{app}-brotli1.2.1@" + DIGEST,
    ],
)
def test_an_unpinned_or_foreign_derived_reference_is_refused_and_nothing_written(m, tmp_path, bad):
    ref = bad.format(own=m.own_repo, app=m.app_version, upstream=m.upstream_repo)
    r = main(m, tmp_path, m.vars(tmp_path, **{m.image_var: ref}))
    assert r.returncode != 0 and "pinned by tag and digest" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "app").exists() and not (tmp_path / "data").exists()


def archive_vars(m: Module, tmp_path: Path, sha: str | None = None) -> dict:
    tar = tmp_path / "image.tar"
    tar.write_bytes(b"not really an image")
    return m.vars(
        tmp_path,
        **{
            m.image_var: m.derived,
            f"{m.image_var}_archive": str(tar),
            f"{m.image_var}_archive_sha256": hashlib.sha256(tar.read_bytes()).hexdigest()
            if sha is None
            else sha,
        },
    )


def test_the_archive_is_loaded_once_and_only_when_its_sha256_is_the_pinned_one(m, tmp_path):
    env = docker(tmp_path, f"{m.own_repo}@{DIGEST}")
    r = main(m, tmp_path, archive_vars(m, tmp_path, "0" * 64), env)
    assert r.returncode != 0 and "is not a regular file whose sha256" in r.stdout, r.stdout
    assert loads(tmp_path) == []
    v = archive_vars(m, tmp_path)
    r = main(m, tmp_path, v, env)
    assert r.returncode == 0, r.stdout + r.stderr
    r = main(m, tmp_path, v, env)
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout + r.stderr
    assert loads(tmp_path) == [f"load -i {tmp_path}/image.tar"]


def test_a_load_that_does_not_provide_the_pinned_digest_fails_and_renders_nothing(m, tmp_path):
    env = docker(tmp_path, f"{m.own_repo}@sha256:{'e' * 64}")
    r = main(m, tmp_path, archive_vars(m, tmp_path), env)
    assert r.returncode != 0 and "the daemon still lacks" in r.stdout, r.stdout + r.stderr
    assert loads(tmp_path) and not (tmp_path / "app").exists()


def test_an_archive_without_its_sha256_is_refused(m, tmp_path):
    r = main(m, tmp_path, archive_vars(m, tmp_path, ""))
    assert r.returncode != 0 and not (tmp_path / "app").exists(), r.stdout


def upgrade(m: Module, tmp_path: Path, ref: str, env: dict | None = None, **kw):
    (tmp_path / "app").mkdir(exist_ok=True)
    v = m.vars(tmp_path, **kw, **m.target(ref))
    return run_role(tmp_path, m.role, "upgrade", v, env={**m.env, **(env or docker(tmp_path))})


def pending(tmp_path: Path) -> dict | None:
    p = tmp_path / "app" / "pending-upgrade.json"
    return json.loads(p.read_text()) if p.exists() else None


def test_upgrade_records_a_derived_target_and_loads_its_archive(m, tmp_path):
    v = archive_vars(m, tmp_path)
    archive = {k: v[k] for k in (f"{m.image_var}_archive", f"{m.image_var}_archive_sha256")}
    env = docker(tmp_path, f"{m.own_repo}@{DIGEST}")
    r = upgrade(m, tmp_path, m.derived, env=env, **archive)
    assert r.returncode == 0, r.stdout + r.stderr
    assert loads(tmp_path) == [f"load -i {tmp_path}/image.tar"]
    assert pending(tmp_path) == {
        "service": m.services[0],
        "tag": f"{m.app_version}-brotli{BROTLI}",
        "digest": DIGEST,
    }


def test_upgrade_to_an_own_image_that_is_nowhere_is_refused_before_the_stop(m, tmp_path):
    r = upgrade(m, tmp_path, m.derived)
    assert r.returncode != 0 and "_image_archive (not set)" in r.stdout, r.stdout + r.stderr
    assert loads(tmp_path) == [] and pending(tmp_path) is None


@pytest.mark.parametrize("to", ["derived", "upstream"])
def test_upgrade_from_a_derived_pin_compares_the_applications_version(m, tmp_path, to):
    repo, suffix = (m.own_repo, f"-brotli{BROTLI}") if to == "derived" else (m.upstream_repo, "")
    pin = {m.image_var: m.derived}
    (tmp_path / "present").write_text(f"{m.own_repo}@{DIGEST}\n")
    older = m.older
    r = upgrade(m, tmp_path, f"{repo}:{older}{suffix}@{DIGEST}", **pin)
    assert r.returncode != 0 and re.search("equal to or newer than|is older than", r.stdout), (
        r.stdout
    )
    assert pending(tmp_path) is None
    for version in (m.app_version, m.newer):
        r = upgrade(m, tmp_path, f"{repo}:{version}{suffix}@{DIGEST}", **pin)
        assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "bad",
    [
        "{own}:{app}-brotli1.2.1",
        "{own}:{app}@" + DIGEST,
        "{own}:{older}-brotli1.2.1@" + DIGEST,  # an older application
        "{upstream}:{app}-brotli1.2.1@" + DIGEST,
        "registry.example.test/other:{app}-brotli1.2.1@" + DIGEST,
    ],
)
def test_upgrade_refuses_the_rest(m, tmp_path, bad):
    ref = bad.format(own=m.own_repo, app=m.app_version, older=m.older, upstream=m.upstream_repo)
    r = upgrade(m, tmp_path, ref)
    assert r.returncode != 0 and pending(tmp_path) is None, r.stdout + r.stderr
