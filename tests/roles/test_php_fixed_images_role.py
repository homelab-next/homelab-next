# SPDX-License-Identifier: Apache-2.0
"""The lab's own images with a newer PHP (the threat-intel and feed-reader
modules' image/Dockerfile) and the two
roles that run them, on localhost against a fake docker: the derived reference is accepted and
rendered, an unpinned or foreign one is refused, a running container is never replaced by an image
with an older PHP (a first install has none and passes), the archive is checked before it is loaded,
and the upgrade hook records a derived target and refuses the same things."""

from __future__ import annotations

import grp
import hashlib
import json
import os
import pwd
import re
import shutil
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

from tests.modules.feed_reader_module import MID as FEEDS
from tests.modules.feed_reader_module import env_for
from tests.modules.threat_intel_module import MID as INTEL

ROOT = Path(__file__).resolve().parents[2]
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
GUEST = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())["hosts"]["edge-core"][
    "address"
]
NEW, OLD = "8.4.29", "8.4.23"
DIGEST = "sha256:" + "d" * 64


class Module:
    def __init__(self, mid: str, image_var: str, repos_var: str, service: str, own: str, v: str):
        self.mid, self.image_var, self.repos_var, self.service = mid, image_var, repos_var, service
        self.dir = ROOT / "modules" / mid
        self.role = str(self.dir / "roles" / mid)
        self.defaults = yaml.safe_load((self.dir / "roles" / mid / "defaults/main.yml").read_text())
        self.upstream = self.defaults[image_var]
        self.upstream_repo = self.upstream.split("@")[0].rsplit(":", 1)[0]
        self.app_version = self.upstream.split("@")[0].rsplit(":", 1)[1]
        self.own_repo = own
        self.newer_app = v
        self.derived = f"{own}:{self.app_version}-php{NEW}@{DIGEST}"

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
        if self.mid == FEEDS:
            v[self.var("app_uid")], v[self.var("app_gid")] = os.getuid(), os.getgid()
        else:
            v[self.var("admin_email")] = "admin@example.test"
            v[self.var("admin_org")] = "Example"
            v[self.var("web_gid")] = os.getgid()  # unprivileged: only its own group
        v.update(kw)
        return v

    def env(self) -> dict:
        names = ["admin-password", "admin-api-key", "mysql-password", "mysql-root-password"]
        names += ["redis-password", "encryption-key", "gpg-passphrase"]
        # distinct values; an API key is exactly 40 letters and digits
        return {
            env_for(f"secret:{self.mid}/{n}"): f"Fake{i}".ljust(40, "x")
            for i, n in enumerate(names)
        }

    def target(self, ref: str) -> dict:
        if self.mid == FEEDS:
            return {self.var("target_image"): ref}
        version = ref.split("@")[0].rsplit(":", 1)[-1].split("-php")[0]
        nginx = self.defaults[self.var("nginx_image")].split("@")[0].rsplit(":", 1)[0]
        return {
            self.var("target_core_image"): ref,
            self.var("target_nginx_image"): f"{nginx}:{version}@{DIGEST}",
            self.var("target_modules_image"): self.defaults[self.var("modules_image")],
        }


MODULES = [
    Module(FEEDS, f"{FEEDS}_image", f"{FEEDS}_build_repositories", "app",
           f"localhost/hnx-{FEEDS}", "99.0.0"),
    Module(INTEL, f"{INTEL}_core_image", f"{INTEL}_core_build_repositories", f"{INTEL}-core",
           f"localhost/hnx-{INTEL}-core", "v99.0.0"),
]  # fmt: skip
pytestmark = pytest.mark.parametrize("m", MODULES, ids=lambda m: m.mid)


def docker(
    tmp_path: Path,
    running: str | None = None,
    target: str = NEW,
    state: str = "running",
    loads: str = "",
    changed: str = "",
) -> dict:
    """A fake docker: ``ps`` lists a container in ``state`` when ``running`` (its PHP version) is set,
    a stopped one only with ``--all``; ``exec`` answers ``php -v`` in a running one, ``run`` in the
    target; ``image inspect`` finds only the references in ``present``, to which ``load`` adds
    ``loads``.  Every call is logged."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    body = f"""
import os, sys
a = sys.argv[1:]
open({str(tmp_path / "docker.log")!r}, "a").write(" ".join(a) + "\\n")
present = {str(tmp_path / "present")!r}
def php(v):
    print("PHP " + v + " (cli) (built: x) (NTS)")
if a[0] == "ps":
    if {running!r} and ({state!r} not in ("exited", "created") or "--all" in a):
        print("abc123 " + {state!r})
elif a[0] == "diff":
    sys.stdout.write({changed!r})
elif a[0] == "inspect":
    print("sha256:of-the-container")
elif a[0] == "run" and "sha256:of-the-container" in a:
    php({running!r})
elif a[0] == "exec":
    if {state!r} != "running":
        sys.exit(1)
    php({running!r})
elif a[0] == "run":
    php({target!r})
elif a[0] == "load":
    open(present, "a").write({loads!r} + "\\n")
elif a[:2] == ["image", "inspect"]:
    refs = open(present).read().split() if os.path.exists(present) else []
    sys.exit(0 if a[-1] in refs else 1)
"""
    fake(bindir / "docker", body)
    return {"PATH": f"{bindir}:{os.environ['PATH']}"}


def calls(tmp_path: Path) -> list[str]:
    log = tmp_path / "docker.log"
    return log.read_text().splitlines() if log.exists() else []


def rendered(m: Module, tmp_path: Path) -> dict:
    return yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"][
        m.service
    ]


def test_the_dockerfile_builds_on_the_image_the_role_pins(m):
    text = (m.dir / "image" / "Dockerfile").read_text()
    named = dict(
        re.findall(r"^ARG (BASE)=(\S+)$", text, re.M)
    )  # an ARG where the base can be given
    bases = [x.split()[1] for x in text.splitlines() if x.startswith("FROM ")]
    assert [named["BASE"] if x == "${BASE}" else x for x in bases] == [m.upstream]
    # the upstream's user, entrypoint, command, ports and health check are left alone
    words = {x.split()[0] for x in text.splitlines() if x[:1].isalpha()}
    if m.mid == INTEL:
        # its own two files, which patch the start scripts (test_threat_intel_off_argv.py)
        assert [x for x in text.splitlines() if x.startswith("COPY ")] == [
            "COPY set_setting.php keep_secrets_off_argv.py /usr/local/share/off-argv/"
        ]
        words -= {"COPY"}
    assert words - {"USER"} == {"FROM", "ARG", "RUN"}
    # an upstream that runs unprivileged needs root for apt, and gets its own user back at the end
    users = [x for x in text.splitlines() if x.startswith("USER ")]
    assert users == (["USER 0", "USER 33"] if m.mid == INTEL else [])


def test_the_derived_reference_is_accepted_and_rendered(m, tmp_path):
    v = m.vars(tmp_path, **{m.image_var: m.derived})
    r = run_role(tmp_path, m.role, "main", v, env=m.env())
    assert r.returncode == 0, r.stdout + r.stderr
    app = rendered(m, tmp_path)
    assert app["image"] == m.derived
    if m.mid == INTEL:  # the application's own version, not the image's tag
        assert app["environment"]["CORE_RUNNING_TAG"] == m.app_version


@pytest.mark.parametrize(
    "bad",
    [
        "{own}:{app}-php8.4.29",  # not pinned by digest
        "{own}:{app}@" + DIGEST,  # the lab's repository without the PHP version
        "{own}:latest@" + DIGEST,
        "{upstream}:{app}-php8.4.29@" + DIGEST,  # the upstream publishes no such tag
        "registry.example.test/other:{app}-php8.4.29@" + DIGEST,
    ],
)
def test_an_unpinned_or_foreign_derived_reference_is_refused_and_nothing_written(m, tmp_path, bad):
    ref = bad.format(own=m.own_repo, app=m.app_version, upstream=m.upstream_repo)
    r = run_role(tmp_path, m.role, "main", m.vars(tmp_path, **{m.image_var: ref}), env=m.env())
    assert r.returncode != 0 and "pinned by tag and digest" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "app").exists() and not (tmp_path / "data").exists()


@pytest.mark.parametrize(("running", "target"), [(NEW, OLD), ("8.4.100", "8.4.99")])
def test_an_older_php_never_replaces_the_running_container(m, tmp_path, running, target):
    v = m.vars(tmp_path, **{m.var("start"): True})
    r = run_role(tmp_path, m.role, "main", v, env={**m.env(), **docker(tmp_path, running, target)})
    assert r.returncode != 0 and "refused to replace the running container" in r.stdout, r.stdout
    assert running in r.stdout and target in r.stdout
    assert not (tmp_path / "app").exists()  # nothing rendered, so nothing started
    assert not [c for c in calls(tmp_path) if "up -d" in c]


@pytest.mark.parametrize(
    ("running", "target", "allow"),
    [(None, OLD, False), (NEW, NEW, False), (OLD, NEW, False), (NEW, OLD, True)],
    ids=["first-install", "same", "newer", "older-on-purpose"],
)
def test_the_guard_lets_the_rest_through(m, tmp_path, running, target, allow):
    v = m.vars(tmp_path, **{m.var("allow_older_php"): allow})
    r = run_role(tmp_path, m.role, "php_guard", v, env=docker(tmp_path, running, target))
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout + r.stderr
    ran = [c for c in calls(tmp_path) if c.startswith("run ")]
    if running is None or allow:
        assert ran == []  # no container to lose: the target is not even read
    else:
        repo, digest = m.upstream_repo, m.upstream.split("@")[1]
        assert ran == [f"run --rm --network none --entrypoint php {repo}@{digest} -v"]
    assert f"label=com.docker.compose.service={m.service}" in calls(tmp_path)[0]


@pytest.mark.parametrize("state", ["exited", "restarting"])
def test_a_container_that_cannot_answer_is_replaced_only_by_the_labs_own_image(m, tmp_path, state):
    env = docker(tmp_path, NEW, NEW, state)
    if m.mid == INTEL and state == "exited":
        # a run that failed after stopping it: its image says what it has, older or not
        r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path), env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        env = docker(tmp_path, NEW, OLD, state)
        r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path), env=env)
        assert r.returncode != 0 and "refused to replace" in r.stdout, r.stdout
        return
    r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path), env=env)
    assert r.returncode != 0 and f"it is {state} and its PHP could not be" in r.stdout, r.stdout
    assert f"{m.var('allow_older_php')}=true" in r.stdout
    for over, said in (
        ({m.image_var: m.derived}, "could not be read; going on"),
        ({m.var("allow_older_php"): True}, ""),
    ):
        r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path, **over), env=env)
        assert r.returncode == 0 and said in r.stdout, r.stdout + r.stderr
    assert not [c for c in calls(tmp_path) if c.startswith("run ")]


def test_a_stopped_container_whose_php_was_upgraded_inside_it_is_not_judged_by_its_image(
    m, tmp_path
):
    if m.mid != INTEL:
        return  # only this role judges a stopped container by its image
    by_hand = "C /usr/lib/php\nA /usr/lib/php/20240924/opcache.so\nC /usr/sbin/php-fpm8.4\n"
    env = docker(tmp_path, NEW, NEW, "exited", changed=by_hand)
    r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path), env=env)
    assert r.returncode != 0 and "changed inside it" in r.stdout, r.stdout + r.stderr
    # what a run of the application writes is not PHP
    usual = f"C /etc/php/8.4/fpm/php.ini\nC /var/www/{m.mid.upper()}/app/Config\nC /usr/bin\n"
    env = docker(tmp_path, NEW, NEW, "exited", changed=usual)
    r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path), env=env)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("state", ["running", "exited"])
def test_nothing_is_written_over_a_newer_php_although_nothing_is_started(m, tmp_path, state):
    v = m.vars(tmp_path)
    assert v[m.var("start")] is False
    env = {**m.env(), **docker(tmp_path, NEW, OLD, state)}
    r = run_role(tmp_path, m.role, "main", v, env=env)
    assert r.returncode != 0 and "refused to replace" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "app").exists()
    r = upgrade(m, tmp_path, f"{m.upstream_repo}:{m.newer_app}@{DIGEST}", env=env)
    assert r.returncode != 0 and pending(tmp_path) is None, r.stdout + r.stderr


def test_a_host_with_no_docker_command_has_no_container_to_lose(m, tmp_path):
    bindir = tmp_path / "nodocker"
    bindir.mkdir()
    (bindir / "ansible-playbook").symlink_to(shutil.which("ansible-playbook"))
    env = {**m.env(), "PATH": str(bindir)}
    for check in (True, False):
        r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path), env=env, check=check)
        assert r.returncode == 0, r.stdout + r.stderr


def test_a_daemon_that_does_not_answer_stops_the_run(m, tmp_path):
    env = docker(tmp_path)
    fake(tmp_path / "bin" / "docker", "import sys\nsys.exit(1)\n")
    r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path), env=env)
    assert r.returncode != 0, r.stdout + r.stderr


def test_a_dry_run_pulls_nothing(m, tmp_path):
    env = docker(tmp_path, NEW, OLD)
    r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path), env=env, check=True)
    assert r.returncode == 0 and "does not compare PHP versions" in r.stdout, r.stdout + r.stderr
    assert not [c for c in calls(tmp_path) if c.startswith("run ")]
    (tmp_path / "present").write_text(f"{m.upstream_repo}@{m.upstream.split('@')[1]}\n")
    r = run_role(tmp_path, m.role, "php_guard", m.vars(tmp_path), env=env, check=True)
    assert r.returncode != 0 and "refused to replace" in r.stdout, r.stdout + r.stderr


def archive_vars(m: Module, tmp_path: Path, sha: str | None = None) -> dict:
    tar = tmp_path / "image.tar"
    tar.write_bytes(b"not really an image")
    return m.vars(
        tmp_path,
        **{
            m.image_var: m.derived,
            f"{m.image_var}_archive": str(tar),
            f"{m.image_var}_archive_sha256": sha or hashlib.sha256(tar.read_bytes()).hexdigest(),
        },
    )


def test_the_archive_is_loaded_once_and_only_when_its_sha256_is_the_pinned_one(m, tmp_path):
    env = {**m.env(), **docker(tmp_path, loads=f"{m.own_repo}@{DIGEST}")}
    r = run_role(tmp_path, m.role, "main", archive_vars(m, tmp_path, "0" * 64), env=env)
    assert r.returncode != 0 and "is not a regular file whose sha256" in r.stdout, r.stdout
    assert not [c for c in calls(tmp_path) if c.startswith("load")]
    v = archive_vars(m, tmp_path)
    r = run_role(tmp_path, m.role, "main", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    r = run_role(tmp_path, m.role, "main", v, env=env)
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout + r.stderr
    assert [c for c in calls(tmp_path) if c.startswith("load")] == [f"load -i {tmp_path}/image.tar"]


def test_a_load_that_does_not_provide_the_pinned_digest_fails_and_renders_nothing(m, tmp_path):
    env = {**m.env(), **docker(tmp_path, loads=f"{m.own_repo}@sha256:{'e' * 64}")}
    v = archive_vars(m, tmp_path)
    r = run_role(tmp_path, m.role, "main", v, env=env)
    assert r.returncode != 0 and "the daemon still lacks" in r.stdout, r.stdout + r.stderr
    assert "containerd snapshotter" in r.stdout
    assert [c for c in calls(tmp_path) if c.startswith("load")]
    assert not (tmp_path / "app").exists()
    r = run_role(tmp_path, m.role, "image", v, env=env, check=True)  # a dry run loads nothing
    assert r.returncode == 0, r.stdout + r.stderr


def test_an_archive_without_its_sha256_is_refused(m, tmp_path):
    v = archive_vars(m, tmp_path)
    v[f"{m.image_var}_archive_sha256"] = ""
    r = run_role(tmp_path, m.role, "main", v, env=m.env())
    assert r.returncode != 0 and not (tmp_path / "app").exists(), r.stdout


def upgrade(m: Module, tmp_path: Path, ref: str, env: dict | None = None, **kw):
    (tmp_path / "app").mkdir(exist_ok=True)
    v = m.vars(tmp_path, **kw, **m.target(ref))
    env = env or docker(tmp_path)  # no container, and never this machine's docker
    return run_role(tmp_path, m.role, "upgrade", v, env={**m.env(), **env})


def pending(tmp_path: Path) -> dict | None:
    p = tmp_path / "app" / "pending-upgrade.json"
    return json.loads(p.read_text()) if p.exists() else None


def test_upgrade_records_a_derived_target(m, tmp_path):
    r = upgrade(m, tmp_path, m.derived)
    assert r.returncode == 0, r.stdout + r.stderr
    assert pending(tmp_path) == {
        "service": m.service,
        "tag": f"{m.app_version}-php{NEW}",
        "digest": DIGEST,
    }


@pytest.mark.parametrize("to", ["derived", "upstream"])
def test_upgrade_moves_on_from_a_derived_image(m, tmp_path, to):
    repo, suffix = (m.own_repo, f"-php{NEW}") if to == "derived" else (m.upstream_repo, "")
    r = upgrade(m, tmp_path, f"{repo}:{m.newer_app}{suffix}@{DIGEST}", **{m.image_var: m.derived})
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("to", ["derived", "upstream"])
def test_upgrade_from_a_derived_pin_compares_the_applications_version(m, tmp_path, to):
    repo, suffix = (m.own_repo, f"-php{NEW}") if to == "derived" else (m.upstream_repo, "")
    older = re.sub(r"\d+$", lambda g: str(int(g[0]) - 1), m.app_version)
    pin = {m.image_var: m.derived}
    r = upgrade(m, tmp_path, f"{repo}:{older}{suffix}@{DIGEST}", **pin)
    assert r.returncode != 0 and "equal to or newer than" in r.stdout, r.stdout + r.stderr
    assert pending(tmp_path) is None
    r = upgrade(m, tmp_path, f"{repo}:{m.app_version}{suffix}@{DIGEST}", **pin)  # the same is fine
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "bad",
    [
        "{own}:{app}-php8.4.29",
        "{own}:{app}@" + DIGEST,
        "{own}:{older}-php8.4.29@" + DIGEST,  # an older application
        "registry.example.test/other:{app}-php8.4.29@" + DIGEST,
    ],
)
def test_upgrade_refuses_the_rest(m, tmp_path, bad):
    older = "v0.0.1" if m.app_version.startswith("v") else "0.0.1"
    r = upgrade(m, tmp_path, bad.format(own=m.own_repo, app=m.app_version, older=older))
    assert r.returncode != 0 and pending(tmp_path) is None, r.stdout + r.stderr


def test_upgrade_refuses_an_older_php_before_it_records_anything(m, tmp_path):
    env = docker(tmp_path, NEW, OLD)
    r = upgrade(m, tmp_path, m.derived, env=env, **{m.var("start"): True})
    assert r.returncode != 0 and "refused to replace" in r.stdout, r.stdout + r.stderr
    assert pending(tmp_path) is None
