# SPDX-License-Identifier: Apache-2.0
"""The case-management module's role (modules/<id>/roles/<role>), run on localhost against fakes (CI
is unprivileged): main renders the broker, the database, the app, the worker and the TLS front through
compose_app with every credential only in the env_files and a second run is ``changed=0``; a reference
with no value in the secret store, or a malformed input or credential, is refused by name before
anything is written; with the containers "started" (a fake docker) main waits for the API, health
passes against a stand-in HTTPS service and fails on an open API, a refused key, another version, an
unverifiable certificate and an unhealthy container, and the API key reaches curl on its standard
input, never in an argument; export writes an object-tree with a sha256 listing, restore refuses a
tampered one and, on an intact one, stops the app, restores and starts it again (a second restore
replaces the first: the final delta); upgrade records only a pinned target that is not older."""

from __future__ import annotations

import contextlib
import grp
import hashlib
import json
import os
import pwd
import shutil
import sqlite3
from pathlib import Path

import pytest
import yaml
from broker_step_fakes import EMPTY, Broker, queues
from case_management_front import Front
from forge_front import LOOPBACK, make_pki, pem
from rolerun import fake, first_run, run_role

from tests.modules.case_management_module import ROLE_DIR, P, defaults, env_for, ref

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROLE_DIR)
USER = pwd.getpwuid(os.getuid()).pw_name
DEFAULTS = defaults()
#: the role's fixed values: the product's module and setting names live there only
FIXED = yaml.safe_load((ROLE_DIR / "vars" / "main.yml").read_text())
SET = FIXED[P + "intel_settings"]
#: the example registry's edge address (a documentation-range address, never connected to)
GUEST = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())["hosts"]["edge-core"][
    "address"
]
HOSTNAME = "cases.example.internal"
DB_LOGIN = "p" * 30
DB_ADMIN_LOGIN = "q" * 30
SESSION_KEY = "s" * 40
SALT = "t" * 40
ADMIN_LOGIN = "Admin-" + "x" * 12 + "-01"
ACCESS = "k" * 48
CERT = pem("CERTIFICATE")
KEY = pem("PRIVATE|KEY")
VALUES = {
    "db-password": DB_LOGIN,
    "db-admin-password": DB_ADMIN_LOGIN,
    "session-key": SESSION_KEY,
    "password-salt": SALT,
    "admin-password": ADMIN_LOGIN,
    "api-key": ACCESS,
    "tls-cert": CERT,
    "tls-key": KEY,
    "ca": CERT,
}
SECRETS = {env_for(ref(n)): v for n, v in VALUES.items()}
PLAIN = [DB_LOGIN, DB_ADMIN_LOGIN, SESSION_KEY, SALT, ADMIN_LOGIN, ACCESS]
SERVICES = ["app", "broker", "db", "nginx", "worker"]
VERSION = DEFAULTS[P + "app_image"].split("@")[0].rsplit(":", 1)[1]


def pv(tmp_path: Path, **kw) -> dict:
    v = {
        "logical_id": "cases",
        "hostname": HOSTNAME,
        "dir": str(tmp_path / "app"),
        "owner": USER,
        "group": grp.getgrgid(os.getgid()).gr_name,
        "data_root": str(tmp_path / "data"),
        # the unprivileged test's own ids: it can chown to no other
        "app_uid": os.getuid(),
        "app_gid": os.getgid(),
        "db_uid": os.getuid(),
        "db_gid": os.getgid(),
        "broker_uid": os.getuid(),
        "broker_gid": os.getgid(),
        "front_uid": os.getuid(),
        "front_gid": os.getgid(),
        "start": False,
        "validate_with_docker": False,
    }
    v.update(kw)
    out = {"ansible_host": GUEST}
    out.update({k if k.startswith(("hnx_", "ansible_")) else P + k: x for k, x in v.items()})
    return out


# ----------------------------------------------------------------------------- render


def _first_main_renders_five_containers_with_the_credentials_only_in_the_env_files(tmp_path):
    v = pv(tmp_path)
    return {"role": ROLE, "tasks_from": "main", "extra_vars": v, "env": SECRETS, "setup": {"v": v}}


@first_run(_first_main_renders_five_containers_with_the_credentials_only_in_the_env_files)
def test_main_renders_five_containers_with_the_credentials_only_in_the_env_files(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "app" / "docker-compose.yml").read_text()
    svc = yaml.safe_load(text)["services"]
    assert sorted(svc) == SERVICES
    for name in ("app", "worker", "db", "nginx"):
        assert "@sha256:" in svc[name]["image"]
    assert svc["app"]["image"] == svc["worker"]["image"]  # one image, two commands
    assert svc["app"]["command"][-2:] == ["./iris-entrypoint.sh", "iriswebapp"]
    assert svc["worker"]["command"][-1] == "iris-worker"
    # only the TLS front publishes a port, on the guest's own address
    assert svc["nginx"]["ports"] == [f"{GUEST}:8443:8443"]
    for name in ("app", "worker", "db", "broker"):
        assert "ports" not in svc[name]
    for s in svc.values():
        assert s["cap_drop"] == ["ALL"] and s["security_opt"] == ["no-new-privileges:true"]
        assert s["user"].split(":")[0] != "0"  # no container runs as root
    assert svc["nginx"]["environment"]["SERVER_NAME"] == HOSTNAME
    assert svc["nginx"]["volumes"] == [f"{tmp_path}/data/tls:/www/certs:ro"]
    # the worker is not told it is a worker: the product would skip its start-up and its keys
    assert "IRIS_WORKER" not in svc["worker"]["environment"]
    assert svc["worker"]["environment"]["CELERY_BROKER"] == "amqp://broker"
    for value in PLAIN:
        assert value not in text and value not in r.stdout
    secrets = tmp_path / "app" / "secrets"
    envs = {n: (secrets / f"{n}.env").read_text() for n in ("app", "db", "worker")}
    assert f"POSTGRES_PASSWORD='{DB_LOGIN}'" in envs["db"] and "IRIS_" not in envs["db"]
    # the real administrator password is in no file: the first start gets a throwaway one
    assert "IRIS_ADM_PASSWORD='" in envs["app"] and ADMIN_LOGIN not in envs["app"]
    assert all(ADMIN_LOGIN not in text for text in envs.values())
    # the API key reaches no container: the role sets it in the database (see below)
    assert all(ACCESS not in text for text in envs.values())
    assert f"IRIS_SECRET_KEY='{SESSION_KEY}'" in envs["worker"]
    # the worker never holds an administrator credential
    assert "IRIS_ADM" not in envs["worker"]
    for n in envs:
        assert oct((secrets / f"{n}.env").stat().st_mode & 0o777) == "0o600", n
    tls = tmp_path / "data" / "tls"
    assert (tls / "chain.pem").read_text().startswith("-----BEGIN CERTIFICATE-----")
    assert oct((tls / "server.key").stat().st_mode & 0o777) == "0o440"
    assert oct((tmp_path / "data" / "pgdata").stat().st_mode & 0o777) == "0o700"
    for sub in ("server_data", "user_templates", "downloads"):
        assert (tmp_path / "data" / "files" / sub).is_dir()
    again = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def _first_main_puts_the_containers_in_the_role_slice_the_module_play_names(tmp_path):
    v = pv(tmp_path, hnx_module_slice="hnx-case-server.slice")
    return {"role": ROLE, "tasks_from": "main", "extra_vars": v, "env": SECRETS}


@first_run(_first_main_puts_the_containers_in_the_role_slice_the_module_play_names)
def test_main_puts_the_containers_in_the_role_slice_the_module_play_names(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    assert {s["cgroup_parent"] for s in doc["services"].values()} == {"hnx-case-server.slice"}


SECRET_NAMES = sorted(VALUES)


def _first_main_refuses_an_unset_secret_naming_the_reference_and_writes_nothing(tmp_path, name):
    env = {**SECRETS, env_for(ref(name)): ""}
    return {"role": ROLE, "tasks_from": "main", "extra_vars": pv(tmp_path), "env": env}


@pytest.mark.parametrize("name", SECRET_NAMES)
@first_run(_first_main_refuses_an_unset_secret_naming_the_reference_and_writes_nothing)
def test_main_refuses_an_unset_secret_naming_the_reference_and_writes_nothing(first, name):
    """Review Focus 3: a module deployed before its secret exists is refused, by name."""
    r, tmp_path = first
    assert r.returncode != 0, r.stdout
    assert ref(name) in r.stdout + r.stderr
    assert not (tmp_path / "app").exists() and not (tmp_path / "data").exists()
    for value in PLAIN:
        assert value not in r.stdout + r.stderr


def _first_main_refuses_bad_inputs_and_credentials(tmp_path, over, env):
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": pv(tmp_path, **over),
        "env": {**SECRETS, **{env_for(ref(n)): v for n, v in env.items()}},
    }


PINNED = "ghcr.io/example/app:v1.2.3@sha256:" + "a" * 64


@pytest.mark.parametrize(
    "over, env",
    [
        ({"app_image": PINNED.replace("@sha256:" + "a" * 64, "")}, {}),
        ({"app_image": PINNED.replace("v1.2.3", "latest")}, {}),
        ({"db_image": "ghcr.io/example/db:v1.2.3"}, {}),
        ({"nginx_image": "ghcr.io/example/front:main@sha256:" + "a" * 64}, {}),
        ({"broker_image": "docker.io/library/broker:3"}, {}),
        ({"ansible_host": "0.0.0.0"}, {}),
        ({"ansible_host": "cases.example.internal"}, {}),
        ({"hostname": "Cases"}, {}),
        ({"logical_id": "Cases"}, {}),
        ({"db_login_ref": ref("admin-password")}, {}),
        ({"data_root": "/var/lib/../etc"}, {}),
        ({"dir": "relative/dir"}, {}),
        ({"app_uid": 0}, {}),
        ({"front_gid": 0}, {}),
        ({"admin_email": "not an address"}, {}),
        ({"worker_mem_limit": "lots"}, {}),
        ({}, {"db-password": "short"}),
        ({}, {"db-password": "has'quote-0123456789abcdefgh"}),
        ({}, {"db-password": "has@at-sign-0123456789abcdef"}),
        ({}, {"api-key": "short"}),
        ({}, {"session-key": "short"}),
        ({}, {"password-salt": "has a space in the salt value"}),
        ({}, {"admin-password": "a" * 20 + "-01"}),
        ({}, {"admin-password": "Aa1" * 7}),
        ({}, {"admin-password": "p" * 30}),
        ({}, {"tls-cert": "not a certificate"}),
        ({}, {"tls-key": CERT}),
        ({}, {"ca": "not a certificate"}),
    ],
)  # fmt: skip
@first_run(_first_main_refuses_bad_inputs_and_credentials)
def test_main_refuses_bad_inputs_and_credentials(first, over, env):
    r, tmp_path = first
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


# ----------------------------------------------------------------------------- started

PKI: dict = {}


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    if not PKI:
        d = tmp_path_factory.mktemp("pki")
        PKI["chain"], PKI["key"], PKI["ca"] = make_pki(d, HOSTNAME)
        PKI["other_ca"] = make_pki(tmp_path_factory.mktemp("pki2"), HOSTNAME)[2]
    return PKI


def _env(pki, **extra):
    return {
        **SECRETS,
        env_for(ref("tls-cert")): pki["chain"],
        env_for(ref("tls-key")): pki["key"],
        env_for(ref("ca")): pki["ca"],
        **extra,
    }


def _front(tmp_path, pki, **kw):
    return Front(
        pki["chain"],
        pki["key"],
        tmp_path,
        **{
            "api_key": ACCESS,
            "version": VERSION,
            "settings": list(SET.values()),
            "human_name": FIXED[P + "intel_module_human_name"],
            **kw,
        },
    )


def _docker(tmp_path: Path, health: str = "healthy") -> dict:
    """A fake docker: ``compose ps`` lists the five services in ``health``; ``exec ... psql`` logs its
    standard input and answers one updated row the first time only (for a reader's customers: 3 missing
    until the statement that assigns them ran, then 0); ``exec ... pg_dump -f F``
    writes a dump at F's host path (the export mount) unless ``dump.empty`` exists, ``mv`` moves
    it, ``pg_restore`` needs the staged file; everything else succeeds.  Every call is logged. A
    fake curl logs its arguments and standard input, then runs the real one."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    rows = "".join(
        json.dumps({"Service": s, "State": "running", "Health": health}) + "\n" for s in SERVICES
    )
    export = tmp_path / "data" / "export" / "db"
    body = f"""
import os, shutil, sys
a = sys.argv[1:]
open({str(tmp_path / "docker.log")!r}, "a").write(" ".join(a) + "\\n")
def host(p):
    return os.path.join({str(export)!r}, os.path.basename(p))
if "ps" in a:
    sys.stdout.write({rows!r})
elif "up" in a and os.path.exists({str(tmp_path / "app" / "secrets" / "app.env")!r}):
    open({str(tmp_path / "appenv.log")!r}, "a").write(
        "--force-recreate " if "--force-recreate" in a else "")
    open({str(tmp_path / "appenv.log")!r}, "a").write(
        open({str(tmp_path / "app" / "secrets" / "app.env")!r}).read() + "----\\n")
elif "psql" in a and "-c" in a:
    sys.stdout.write("t\\n")
elif "psql" in a:
    sql = sys.stdin.read()
    open({str(tmp_path / "psql.stdin.log")!r}, "a").write(sql)
    marker = {str(tmp_path / "key.set")!r}
    if sql.startswith("-- closer"):
        # the closers' statements run for real, against the stand-in's tables
        import sqlite3

        db = sqlite3.connect({str(tmp_path / "product.db")!r}, isolation_level=None)
        if "BEGIN;" in sql:
            db.executescript(sql)
        else:
            sys.stdout.write("".join(str(row[0]) + "\\n" for row in db.execute(sql)))
    elif "user_client" in sql:
        marker = {str(tmp_path / "customers.set")!r}
        sys.stdout.write("0\\n" if os.path.exists(marker) else "3\\n")
        if "INSERT INTO" in sql:
            open(marker, "w").write("")
    elif not os.path.exists(marker):
        open(marker, "w").write("")
        sys.stdout.write("1\\n")
elif "pg_dump" in a:
    path = host(a[len(a) - 1 - a[::-1].index("-f") + 1])
    open(path, "wb").write(b"" if os.path.exists({str(tmp_path / "dump.empty")!r}) else b"PGDMP fake dump")
elif "mv" in a:
    shutil.move(host(a[-2]), host(a[-1]))
elif "pg_restore" in a:
    sys.exit(0 if os.path.exists(host(a[-1])) else 3)
"""
    fake(bindir / "docker", body)
    real = shutil.which("curl")
    fake(
        bindir / "curl",
        f"""
import os, sys
open({str(tmp_path / "curl.log")!r}, "a").write(" ".join(sys.argv[1:]) + "\\n")
os.execv({real!r}, [{real!r}] + sys.argv[1:])
""",
    )
    return {"PATH": f"{bindir}:{os.environ['PATH']}"}


def _installed_ca(tmp_path: Path, ca: str) -> None:
    """The CA file an install (main) leaves in the data root, for a hook run on its own."""
    (tmp_path / "data" / "tls").mkdir(parents=True, exist_ok=True)
    (tmp_path / "data" / "tls" / "ca.pem").write_text(ca)


def _calls(tmp_path: Path) -> list[str]:
    log = tmp_path / "docker.log"
    return log.read_text().splitlines() if log.exists() else []


def _live(tmp_path, front, **kw):
    # the name resolves to the stand-in by curl's --resolve: the guest's address is the loopback one
    over = {"ansible_host": LOOPBACK, "port": front.port, "start": True, "ready_timeout": 10}
    return pv(tmp_path, **{**over, **kw})


def test_main_waits_for_the_api_and_a_second_run_changes_nothing(tmp_path, pki):
    with _front(tmp_path, pki) as front:
        env = _env(pki, **_docker(tmp_path))
        v = _live(tmp_path, front)
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        calls = _calls(tmp_path)
        assert (
            len([c for c in calls if "--remove-orphans" in c]) == 2
        )  # the start and the re-render
        assert ("/api/ping", f"Bearer {ACCESS}") in front.requests
        again = run_role(tmp_path, ROLE, "main", v, env=env)
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def test_the_api_key_is_set_in_the_database_through_standard_input_only(tmp_path, pki):
    with _front(tmp_path, pki) as front:
        env = _env(pki, **_docker(tmp_path))
        v = _live(tmp_path, front)
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        sql = (tmp_path / "psql.stdin.log").read_text()
        assert f"SET api_key = '{ACCESS}'" in sql and "IS DISTINCT FROM" in sql
        assert "WHERE \"user\" = 'administrator'" in sql
        # in no argument, no environment file, no output
        assert ACCESS not in " ".join(_calls(tmp_path))
        assert ACCESS not in r.stdout + r.stderr
        calls = _calls(tmp_path)
        order = [
            next(i for i, c in enumerate(calls) if k in c) for k in ("--remove-orphans", " psql ")
        ]
        assert order == sorted(order)
        # the key is set once; the second run finds it already so and changes nothing
        again = run_role(tmp_path, ROLE, "main", v, env=env)
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def test_the_real_administrator_password_never_reaches_the_app_or_its_log(tmp_path, pki):
    with _front(tmp_path, pki) as front:
        env = _env(pki, **_docker(tmp_path))
        v = _live(tmp_path, front)
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        snaps = (tmp_path / "appenv.log").read_text().split("----\n")
        snaps = [x for x in snaps if x.strip()]
        # the first start carries a throwaway password, the later render none; the real one is in neither
        assert "IRIS_ADM_PASSWORD=" in snaps[0] and ADMIN_LOGIN not in "".join(snaps)
        assert "IRIS_ADM_PASSWORD" not in snaps[-1] and snaps[-1].startswith("--force-recreate ")
        assert "IRIS_ADM_PASSWORD" not in (tmp_path / "app" / "secrets" / "app.env").read_text()
        calls = _calls(tmp_path)
        assert [c for c in calls if "--force-recreate --no-deps app" in c]
        assert ADMIN_LOGIN not in " ".join(calls)
        # the real password was set through the API, on curl's standard input
        assert [p for p, _ in front.posts] == ["/manage/users/update/1"]
        assert json.loads(front.posts[0][1]) == {"user_password": ADMIN_LOGIN}
        assert ADMIN_LOGIN not in (tmp_path / "curl.log").read_text()
        assert (tmp_path / "data" / "bootstrapped").exists()
        # a second run does none of it
        (tmp_path / "docker.log").write_text("")
        again = run_role(tmp_path, ROLE, "main", v, env=env)
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
        assert not [c for c in _calls(tmp_path) if "--force-recreate" in c]
        assert len(front.posts) == 1


def test_a_refused_password_stops_main_before_the_marker(tmp_path, pki):
    with _front(tmp_path, pki) as front:
        env = _env(pki, **_docker(tmp_path))
        (tmp_path / "data").mkdir()
        v = _live(tmp_path, front, ready_timeout=5)
        # a front that refuses the update: nothing is recorded as set up
        front.httpd.RequestHandlerClass.do_POST = lambda h: h._send(500, {"status": "error"})
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode != 0 and "refused the administrator's password" in r.stdout + r.stderr
        assert not (tmp_path / "data" / "bootstrapped").exists()


def test_a_service_that_never_answers_stops_main_naming_the_wait(tmp_path, pki):
    with _front(tmp_path, pki, ping_status=503) as front:
        env = _env(pki, **_docker(tmp_path))
        r = run_role(tmp_path, ROLE, "main", _live(tmp_path, front, ready_timeout=5), env=env)
        assert r.returncode != 0
        assert "did not answer its ping" in r.stdout + r.stderr


def test_a_changed_certificate_restarts_the_front(tmp_path, pki):
    with _front(tmp_path, pki) as front:
        env = _env(pki, **_docker(tmp_path))
        v = _live(tmp_path, front)
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        (tmp_path / "docker.log").write_text("")
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        assert not [c for c in _calls(tmp_path) if " restart " in f" {c} "]
        env2 = {**env, env_for(ref("tls-cert")): pki["chain"].replace("MII", "MIJ", 1)}
        r = run_role(tmp_path, ROLE, "main", v, env=env2)
        assert [c for c in _calls(tmp_path) if " restart nginx" in c], r.stdout


def test_health_passes_and_the_key_reaches_curl_on_its_standard_input_only(tmp_path, pki):
    env = _env(pki, **_docker(tmp_path))
    with _front(tmp_path, pki) as front:
        v = _live(tmp_path, front)
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        ok = run_role(tmp_path, ROLE, "health", v, env=env)
        assert ok.returncode == 0, ok.stdout + ok.stderr
        paths = [p for p, _ in front.requests]
        assert "/api/ping" in paths and "/api/versions" in paths
        # one call with no key was made, and refused
        assert ("/api/ping", None) in front.requests
        argv = (tmp_path / "curl.log").read_text()
        assert ACCESS not in argv and "--config -" in argv
        assert "--cacert" in argv and f"--resolve {HOSTNAME}:{front.port}:{LOOPBACK}" in argv
        assert "-k" not in argv.split() and "--insecure" not in argv
        for out in (ok.stdout, ok.stderr):
            assert ACCESS not in out
        assert ACCESS not in " ".join(_calls(tmp_path))


@pytest.mark.parametrize(
    "front_kw, health, want",
    [
        ({"open_api": True}, "healthy", "refuse"),
        ({"refuse_key": True}, "healthy", "401"),
        ({"version": "v0.0.1"}, "healthy", "must report"),
        ({}, "unhealthy", "unhealthy"),
    ],
)  # fmt: skip
def test_health_fails_on_an_open_api_a_refused_key_another_version_and_an_unhealthy_container(
    tmp_path, pki, front_kw, health, want
):
    env = _env(pki, **_docker(tmp_path, health=health))
    _installed_ca(tmp_path, pki["ca"])
    with _front(tmp_path, pki, **front_kw) as front:
        bad = run_role(tmp_path, ROLE, "health", _live(tmp_path, front), env=env)
        assert bad.returncode != 0
        assert want in bad.stdout + bad.stderr, bad.stdout


def test_health_fails_when_the_certificate_does_not_verify_against_the_ca(tmp_path, pki):
    env = _env(pki, **_docker(tmp_path))
    _installed_ca(tmp_path, pki["other_ca"])
    with _front(tmp_path, pki) as front:
        bad = run_role(tmp_path, ROLE, "health", _live(tmp_path, front), env=env)
        assert bad.returncode != 0
        assert "certificate must verify" in bad.stdout + bad.stderr


# ----------------------------------------------------------------------------- export, restore


def _export(tmp_path, env, v):
    (tmp_path / "data" / "files" / "server_data").mkdir(parents=True, exist_ok=True)
    (tmp_path / "data" / "files" / "server_data" / "a.txt").write_text("evidence")
    r = run_role(tmp_path, ROLE, "export", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    return tmp_path / "data" / "export"


def test_export_writes_an_object_tree_with_a_sha256_listing(tmp_path):
    env = {**SECRETS, **_docker(tmp_path)}
    exp = _export(tmp_path, env, pv(tmp_path))
    assert (exp / "db" / "iris.dump").read_bytes() == b"PGDMP fake dump"
    assert (exp / "files.tar").stat().st_size > 0
    rows = [json.loads(line) for line in (exp / "listing.jsonl").read_text().splitlines()]
    assert sorted(r["key"] for r in rows) == ["db/iris.dump", "files.tar", "version.txt"]
    assert (exp / "version.txt").read_text().strip() == VERSION
    for r in rows:
        data = (exp / r["key"]).read_bytes()
        assert r["size"] == len(data) and r["sha256"] == hashlib.sha256(data).hexdigest()
    dump = next(c for c in _calls(tmp_path) if "pg_dump" in c)
    assert "-Fc" in dump and "--no-owner" in dump
    assert oct((exp).stat().st_mode & 0o777) == "0o700"
    assert not list(Path("/tmp").glob("*iris*dump*"))  # nothing staged in /tmp


def test_export_refuses_an_empty_dump_and_lists_nothing(tmp_path):
    env = {**SECRETS, **_docker(tmp_path)}
    (tmp_path / "dump.empty").write_text("")
    r = run_role(tmp_path, ROLE, "export", pv(tmp_path), env=env)
    assert r.returncode != 0 and "dump is empty" in r.stdout + r.stderr
    assert not (tmp_path / "data" / "export" / "listing.jsonl").exists()


def _first_restore_refuses_a_tampered_export_and_writes_nothing(tmp_path):
    env = {**SECRETS, **_docker(tmp_path)}
    v = pv(tmp_path)
    exp = _export(tmp_path, env, v)
    (exp / "db" / "iris.dump").write_bytes(b"PGDMP tampered")
    (tmp_path / "docker.log").unlink()
    return {
        "role": ROLE,
        "tasks_from": "restore",
        "extra_vars": {**v, P + "restore_source": str(exp)},
        "env": env,
    }


@first_run(_first_restore_refuses_a_tampered_export_and_writes_nothing)
def test_restore_refuses_a_tampered_export_and_writes_nothing(first):
    r, tmp_path = first
    assert r.returncode != 0 and "not an intact export" in r.stdout + r.stderr
    assert not [c for c in _calls(tmp_path) if "pg_restore" in c or " stop " in f" {c} "]


def test_restore_stops_the_app_restores_and_starts_it_again_and_can_be_repeated(tmp_path, pki):
    with _front(tmp_path, pki) as front:
        env = _env(pki, **_docker(tmp_path))
        v = _live(tmp_path, front)
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0  # an installed service
        exp = _export(tmp_path, env, v)
        # a later file on the target that the export does not hold: the restore replaces
        (tmp_path / "data" / "files" / "server_data" / "stale.txt").write_text("deleted at source")
        for _ in range(2):  # the second is the final delta after a freeze
            (tmp_path / "docker.log").write_text("")
            r = run_role(tmp_path, ROLE, "restore", {**v, P + "restore_source": str(exp)}, env=env)
            assert r.returncode == 0, r.stdout + r.stderr
            calls = _calls(tmp_path)
            order = [next(i for i, c in enumerate(calls) if k in c)
                     for k in (" stop nginx worker app", "pg_restore", " up -d app worker nginx", "--file -")]  # fmt: skip
            assert order == sorted(order), calls
            # a safety export of the populated database came first, beside the source
            safety = next(i for i, c in enumerate(calls) if "pre-restore-iris.dump.tmp" in c)
            assert safety < order[0]
            assert (tmp_path / "data" / "export" / "pre-restore-listing.jsonl").is_file()
            assert (tmp_path / "data" / "export" / "db" / "pre-restore-iris.dump").is_file()
            assert (tmp_path / "data" / "export" / "pre-restore-version.txt").is_file()
            assert "--clean" in next(c for c in calls if "pg_restore" in c)
            assert "--single-transaction" in next(c for c in calls if "pg_restore" in c)
            assert not (tmp_path / "data" / "export" / "db" / ".restore.dump").exists()
            assert (tmp_path / "data" / "files" / "server_data" / "a.txt").read_text() == "evidence"
            assert not (tmp_path / "data" / "files" / "server_data" / "stale.txt").exists()


def _relist(exp: Path) -> None:
    """Rewrite the listing so it matches the files as they are now (a source made by hand)."""
    rows = []
    for key in ("db/iris.dump", "files.tar", "version.txt"):
        data = (exp / key).read_bytes()
        rows.append({"key": key, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    (exp / "listing.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))


@pytest.mark.parametrize(
    "newer", ["v99.0.0", "v" + VERSION[1:].rsplit(".", 1)[0] + ".99", "latest"]
)
def test_restore_refuses_a_dump_from_a_newer_version_and_writes_nothing(tmp_path, newer):
    env = {**SECRETS, **_docker(tmp_path)}
    v = pv(tmp_path)
    exp = _export(tmp_path, env, v)
    (exp / "version.txt").write_text(newer + "\n")
    _relist(exp)  # a listing that is intact: only the version is wrong
    (tmp_path / "docker.log").unlink()
    r = run_role(tmp_path, ROLE, "restore", {**v, P + "restore_source": str(exp)}, env=env)
    assert r.returncode != 0 and "newer than" in r.stdout + r.stderr
    assert not [
        c for c in _calls(tmp_path) if "pg_restore" in c or " stop " in f" {c} " or "pg_dump" in c
    ]


def test_restore_accepts_an_older_version_and_a_fresh_database_takes_no_safety_export(
    tmp_path, pki
):
    with _front(tmp_path, pki) as front:
        env = _env(pki, **_docker(tmp_path))
        v = _live(tmp_path, front)
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        exp = _export(tmp_path, env, v)
        (exp / "version.txt").write_text("v0.0.1\n")
        _relist(exp)
        # no schema yet: the database answers f to the schema question
        docker = tmp_path / "bin" / "docker"
        docker.write_text(
            docker.read_text().replace('sys.stdout.write("t\\n")', 'sys.stdout.write("f\\n")')
        )
        shutil.rmtree(exp / "db" / "pre-restore-iris.dump", ignore_errors=True)
        (tmp_path / "docker.log").write_text("")
        r = run_role(tmp_path, ROLE, "restore", {**v, P + "restore_source": str(exp)}, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        assert not [c for c in _calls(tmp_path) if "pre-restore" in c]
        assert any("pg_restore" in c for c in _calls(tmp_path))


# ----------------------------------------------------------------------------- upgrade


def _first_upgrade_records_only_a_pinned_target_that_is_not_older(tmp_path):
    v = pv(tmp_path)
    return {"role": ROLE, "tasks_from": "main", "extra_vars": v, "env": SECRETS, "setup": {"v": v}}


@first_run(_first_upgrade_records_only_a_pinned_target_that_is_not_older)
def test_upgrade_records_only_a_pinned_target_that_is_not_older(first):
    first_result, tmp_path = first
    v = first.setup["v"]
    assert first_result.returncode == 0
    app = DEFAULTS[P + "app_image"]
    repo, tag = app.split("@")[0].rsplit(":", 1)
    major, minor, patch = tag[1:].split(".")
    newer = f"{repo}:v{major}.{minor}.{int(patch) + 1}@sha256:" + "c" * 64
    r = run_role(tmp_path, ROLE, "upgrade", {**v, P + "target_image": newer}, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    rec = json.loads((tmp_path / "app" / "pending-upgrade.json").read_text())
    assert rec == {
        "service": "app",
        "tag": f"v{major}.{minor}.{int(patch) + 1}",
        "digest": "sha256:" + "c" * 64,
    }
    older = f"{repo}:v{major}.{minor}.{max(int(patch) - 1, 0)}@sha256:" + "d" * 64
    for bad in (
        {P + "target_image": older},
        {P + "target_image": newer.split("@")[0]},
        {P + "target_image": "ghcr.io/example/other:v9.9.9@sha256:" + "c" * 64},
        {
            P + "target_nginx_image": f"{DEFAULTS[P + 'nginx_image'].split(':')[0]}:v0.0.1@sha256:"
            + "e" * 64
        },
        {P + "target_broker_image": "docker.io/library/broker:9.0.0@sha256:" + "e" * 64},
        {P + "target_broker_image": _broker(tmp_path).image("3.14.0")},
        {P + "target_broker_image": _broker(tmp_path).image("3.12.14")},
        {P + "target_broker_image": _broker(tmp_path).image("3.13.1")},
        {P + "target_image": newer, P + "target_db_image": newer},
        {},
    ):
        (tmp_path / "app" / "pending-upgrade.json").unlink(missing_ok=True)
        r = run_role(tmp_path, ROLE, "upgrade", {**v, **bad}, env=SECRETS)
        assert r.returncode != 0, bad
        assert not (tmp_path / "app" / "pending-upgrade.json").exists()


# ----------------------------------------------------------------------------- the broker's step


def _broker(tmp_path: Path) -> Broker:
    return Broker(
        tmp_path,
        DEFAULTS[P + "broker_image"],
        FIXED[P + "broker_hostname"],
        "broker",
        FIXED[P + "broker_producers"],
        FIXED[P + "broker_consumers"],
        {"db": {"image": "db"}},
    )


def _step(
    tmp_path: Path,
    broker: Broker,
    answer: str = EMPTY,
    rc: int = 0,
    fakes: dict | None = None,
    **kw,
):
    env = {**SECRETS, "PATH": broker.path_with_fakes(answer, rc, **(fakes or {}))}
    v = pv(tmp_path, start=True, broker_drain_retries=1, broker_drain_delay=0, **kw)
    return run_role(tmp_path, ROLE, "broker_step", v, env=env)


def test_main_drains_and_copies_the_broker_before_the_new_image_and_only_once(tmp_path, pki):
    broker = _broker(tmp_path)
    with _front(tmp_path, pki) as front:
        env = _env(pki, **_docker(tmp_path))
        v = _live(tmp_path, front)
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        assert not [c for c in broker.calls() if "list_queues" in c]  # a first install: no step
        compose = tmp_path / "app" / "docker-compose.yml"
        assert yaml.safe_load(compose.read_text())["services"][broker.service]["hostname"]
        # the stack as an earlier release left it: the older line, no hostname
        broker.rendered("3.12.14")
        (tmp_path / "docker.log").write_text("")
        busy = queues(("tasks", 0, True), ("control", 5, False))  # only durable queues count
        fakes = broker.path_with_fakes(busy)
        rows = "".join(
            json.dumps({"Service": s, "State": "running", "Health": "healthy"}) + "\n"
            for s in SERVICES
        )
        docker = tmp_path / "brokerbin" / "docker"
        docker.write_text(docker.read_text() + f'if "ps" in sys.argv:\n    print({rows!r})\n')
        r = run_role(tmp_path, ROLE, "main", v, env={**env, "PATH": fakes})
        assert r.returncode == 0, r.stdout + r.stderr
        broker.assert_stepped("3.12.14")
        calls = broker.calls()
        started = next(i for i, c in enumerate(calls) if "--remove-orphans" in c)
        assert started > next(i for i, c in enumerate(calls) if "tar --compare" in c)
        (tmp_path / "docker.log").write_text("")
        again = run_role(tmp_path, ROLE, "main", v, env={**env, "PATH": fakes})
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
        assert not [c for c in broker.calls() if "list_queues" in c or " stop " in c]


@pytest.mark.parametrize(
    "answer, rc, tries, said",
    [
        (queues(("tasks", 3, True), ("other", 0, True)), 0, 2, "3 messages still wait"),
        ("not a list", 0, 1, "no readable list"),
        ("", 0, 2, "no readable list"),
        ("{}", 0, 2, "no readable list"),
        ('[{"name": "tasks", "durable": true}]', 0, 2, "not upgraded"),
        (EMPTY, 69, 2, "no readable list"),
    ],
    ids=["waiting", "unparsable", "empty", "not-a-list", "no-count", "failed"],
)
def test_a_broker_that_does_not_show_empty_queues_is_started_again(
    tmp_path, answer, rc, tries, said
):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker, answer, rc)
    assert r.returncode != 0 and said in r.stdout, r.stdout
    assert "the broker's data are unchanged" in r.stdout
    # bounded: the first try and the one retry asked for (an unparsable answer stops at once)
    assert len([c for c in broker.calls() if "list_queues" in c]) == tries, broker.calls()
    if "still wait" in said:
        assert "(tasks: 3)" in r.stdout and f"consumers are {broker.consumers[0]}" in r.stdout
    assert broker.services_of("stop") == [broker.producers]
    assert not [c for c in broker.calls() if c.startswith("tar ")]
    broker.assert_kept()


def test_a_message_published_while_the_consumers_finished_stops_the_step(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker, fakes={"later": queues(("results", 1, True))})
    assert r.returncode != 0 and "(results: 1)" in r.stdout, r.stdout
    assert broker.readings() == 2
    assert broker.services_of("stop") == [broker.producers, broker.consumers]
    assert not [c for c in broker.calls() if c.startswith("tar ")]
    broker.assert_kept()


def test_removed_containers_do_not_hold_up_the_step(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "removed").write_text("")
    r = _step(tmp_path, broker)
    assert r.returncode == 0, r.stdout + r.stderr
    broker.assert_stepped("3.12.14")


@pytest.mark.parametrize("fails", [False, True], ids=["fetched", "pull-fails"])
def test_the_new_image_is_fetched_before_anything_is_stopped(tmp_path, fails):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "image.absent").write_text("")
    if fails:
        (tmp_path / "pull.fails").write_text("")
    r = _step(tmp_path, broker)
    calls = broker.calls()
    assert f"pull {broker.pin}" in calls, calls
    if fails:
        assert r.returncode != 0 and not [c for c in calls if " compose " in f" {c} "], calls
    else:
        assert r.returncode == 0, r.stdout + r.stderr
        stop = next(i for i, c in enumerate(calls) if " stop " in c)
        assert calls.index(f"pull {broker.pin}") < stop


def test_stopped_services_are_brought_up_so_the_queues_can_drain(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "running").write_text("")
    r = _step(tmp_path, broker, fakes={"stuck": queues(("tasks", 2, True))})
    assert r.returncode == 0, r.stdout + r.stderr
    broker.assert_stepped("3.12.14")
    assert "--no-recreate" in broker.first_up()


def test_a_refused_step_leaves_a_stopped_stack_stopped(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "running").write_text("")
    r = _step(tmp_path, broker, queues(("tasks", 1, True)))
    assert r.returncode != 0 and "are stopped again" in r.stdout, r.stdout
    broker.assert_left_stopped(FIXED[P + "broker_started_here"])


def test_a_copy_that_does_not_compare_starts_the_old_broker_again(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "tar.differs").write_text("")
    r = _step(tmp_path, broker)
    assert r.returncode != 0 and "Check the copy" in r.stdout, r.stdout
    broker.assert_kept()


def test_an_earlier_copy_is_never_overwritten(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    broker.copies.mkdir(parents=True)
    (broker.copies / "broker-3.12.14.tar").write_text("earlier")
    (broker.copies / "listing.jsonl").write_text(
        json.dumps({"key": "broker-3.12.14" + ".tar"}) + "\n"
    )
    r = _step(tmp_path, broker)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (broker.copies / "broker-3.12.14.tar").read_text() == "earlier"
    second = "broker-3.12.14" + ".1.tar"  # written whole it reads as an address to the leak scan
    broker.assert_stepped("3.12.14", second)
    assert len((broker.copies / "listing.jsonl").read_text().splitlines()) == 2


@pytest.mark.parametrize(
    "running, pin",
    [("3.13.7", "3.12.14"), ("3.11.28", ""), ("3.13.9", ""), ("3.13.7", "4.0.1")],
    ids=["downgrade", "skipped-line", "older-patch", "next-major"],
)
def test_an_unsupported_broker_step_is_refused_naming_both_versions(tmp_path, running, pin):
    broker = _broker(tmp_path)
    broker.rendered(running, broker.service)
    r = _step(tmp_path, broker, **({"broker_image": broker.image(pin)} if pin else {}))
    assert r.returncode != 0, r.stdout
    assert running in r.stdout and (pin or broker.tag) in r.stdout
    assert broker.calls() == []


def test_a_site_that_stays_on_the_old_line_still_gets_the_hostname_through_the_step(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker, broker_image=broker.image("3.12.14"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "data/export/broker-before-3.12.14/broker-3.12.14.tar").is_file()


def _busy(args: str) -> str:
    task = {"id": "0a1b-task", "name": "trial.slow", "args": [args]}
    return json.dumps({"celery@broker": [task]})


def test_the_worker_is_asked_after_the_queues_and_before_it_is_stopped(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker)
    assert r.returncode == 0, r.stdout + r.stderr
    calls = broker.calls()
    asked = next(i for i, c in enumerate(calls) if "inspect active" in c)
    assert next(i for i, c in enumerate(calls) if "list_queues" in c) < asked
    assert asked < next(i for i, c in enumerate(calls) if " stop app worker" in c)


def test_a_task_still_in_the_workers_hand_stops_the_step_without_showing_its_arguments(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    marker = "case-" + "evidence-marker"
    r = _step(tmp_path, broker, fakes={"active": _busy(marker)})
    assert r.returncode != 0 and "trial.slow 0a1b-task" in r.stdout, r.stdout
    assert "restart the worker" in r.stdout and marker not in r.stdout + r.stderr
    assert len([c for c in broker.calls() if "inspect active" in c]) == 2
    assert broker.services_of("stop") == [broker.producers]
    broker.assert_kept()


@pytest.mark.parametrize(
    "answer, rc",
    [("Error: No nodes replied within time constraint", 69), ("{}", 0), ("", 0)],
    ids=["no-node", "no-worker-listed", "empty"],
)
def test_a_worker_that_does_not_answer_is_not_idle(tmp_path, answer, rc):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker, fakes={"active": answer, "active_rc": rc})
    assert r.returncode != 0 and "did not say that it is idle" in r.stdout, r.stdout
    broker.assert_kept()


def test_services_that_could_not_be_put_back_are_said_to_be_down(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "up.fails").write_text("")
    r = _step(tmp_path, broker, queues(("tasks", 1, True)))
    assert r.returncode != 0 and "THE SERVICES WERE NOT PUT BACK" in r.stdout, r.stdout
    assert "port is already allocated" in r.stdout


@pytest.mark.parametrize("left", ["", "0123abcd\n"], ids=["no-container", "container-left"])
def test_a_removed_env_file_skips_the_step_only_without_containers(tmp_path, left):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14", env_file=str(tmp_path / "app" / "gone.env"))
    (tmp_path / "containers").write_text(left)
    r = _step(tmp_path, broker)
    assert (r.returncode != 0) is bool(left), r.stdout + r.stderr
    # the path is in the task output either way, so the refusal's own words are read
    assert ("lists are missing" in r.stdout) is bool(left), r.stdout
    assert [c.split()[0] for c in broker.calls()] == ["ps"], broker.calls()


def test_an_env_file_that_is_there_does_not_skip_the_step(tmp_path):
    broker = _broker(tmp_path)
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "here.env").write_text("")
    broker.rendered("3.12.14", env_file=str(tmp_path / "app" / "here.env"))
    r = _step(tmp_path, broker)
    assert r.returncode == 0, r.stdout + r.stderr
    broker.assert_stepped("3.12.14")


@pytest.mark.parametrize(
    "start, check", [(False, False), (True, True)], ids=["not-started", "check"]
)
def test_main_does_not_step_a_broker_it_will_not_start(tmp_path, pki, start, check):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    with _front(tmp_path, pki) as front:
        env = _env(pki, **_docker(tmp_path))
        env["PATH"] = broker.path_with_fakes(queues(("tasks", 1, True)))
        v = {**_live(tmp_path, front), P + "start": start}
        r = run_role(tmp_path, ROLE, "main", v, env=env, check=check)
    assert "Get a running broker ready" in r.stdout and "Refuse a broker step" not in r.stdout, (
        r.stdout
    )
    assert not [c for c in broker.calls() if "list_queues" in c or " stop " in c]


# ----------------------------------------------------------------------------- the enrichment wiring

INTEL_URL = "https://threat-intel.example.internal"
INTEL_KEY = "m" * 20 + "7" * 20  # a platform key: 40 letters and digits (built here, not a literal)
INTEL_ENV = {env_for(ref("threat-intel-key")): INTEL_KEY}


def intel_vars(tmp_path: Path, **kw) -> dict:
    return pv(tmp_path, **{"intel_enabled": True, "intel_url": INTEL_URL, **kw})


def _first_main_mounts_the_platform_ca_into_the_app_and_the_worker_only(tmp_path):
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": intel_vars(tmp_path),
        "env": {**SECRETS, **INTEL_ENV},
    }


@first_run(_first_main_mounts_the_platform_ca_into_the_app_and_the_worker_only)
def test_main_mounts_the_platform_ca_into_the_app_and_the_worker_only(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    svc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"]
    want = f"{tmp_path}/data/trust:/etc/hnx-trust:ro"
    assert want in svc["app"]["volumes"] and want in svc["worker"]["volumes"]
    for name in ("db", "broker", "nginx"):
        assert all("/trust" not in v for v in svc[name]["volumes"]), name
    ca = tmp_path / "data" / "trust" / "threat-intel-ca.pem"
    assert ca.read_text().startswith("-----BEGIN CERTIFICATE-----")
    # the platform's key is a secret of the module's own: in no file and no output
    text = (tmp_path / "app" / "docker-compose.yml").read_text()
    assert INTEL_KEY not in text + r.stdout + r.stderr
    assert all(INTEL_KEY not in p.read_text() for p in (tmp_path / "app" / "secrets").iterdir())


def _first_main_without_the_wiring_mounts_nothing(tmp_path):
    return {"role": ROLE, "tasks_from": "main", "extra_vars": pv(tmp_path), "env": SECRETS}


@first_run(_first_main_without_the_wiring_mounts_nothing)
def test_main_without_the_wiring_mounts_nothing(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    svc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"]
    assert all("/trust" not in v for s in svc.values() for v in s.get("volumes", []))
    assert not (tmp_path / "data" / "trust").exists()


def _first_main_refuses_a_bad_wiring(tmp_path, over, env):
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": intel_vars(tmp_path, **over),
        "env": {**SECRETS, **INTEL_ENV, **{env_for(ref(n)): v for n, v in env.items()}},
    }


@pytest.mark.parametrize(
    "over, env",
    [
        ({"intel_url": "http://threat-intel.example.internal"}, {}),
        ({"intel_url": f"https://{GUEST}"}, {}),
        ({"intel_url": ""}, {}),
        ({"intel_key_ref": ref("api-key")}, {}),  # the module's own administrator key
        ({"intel_key_ref": ref("ca")}, {}),
        ({"intel_name": "has a space"}, {}),
        ({}, {"threat-intel-key": "short"}),
        ({}, {"threat-intel-key": SESSION_KEY}),  # the same value as another credential
        ({}, {"threat-intel-key": ""}),
    ],
)  # fmt: skip
@first_run(_first_main_refuses_a_bad_wiring)
def test_main_refuses_a_bad_wiring(first, over, env):
    r, tmp_path = first
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()
    assert INTEL_KEY not in r.stdout + r.stderr


def _wired(tmp_path, pki, **front_kw):
    env = _env(pki, **INTEL_ENV, **_docker(tmp_path))
    front = _front(tmp_path, pki, **front_kw)
    return env, front


def test_main_wires_the_module_and_a_second_run_changes_nothing(tmp_path, pki):
    env, front = _wired(tmp_path, pki)
    with front:
        v = intel_vars(tmp_path, **{"ansible_host": LOOPBACK, "port": front.port, "start": True, "ready_timeout": 10})  # fmt: skip
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        cfg = json.loads(front.settings[SET["config"]])
        assert cfg == {
            "name": "threat-intel",
            "type": "public",
            "url": [INTEL_URL],
            "key": [INTEL_KEY],
            "ssl": ["/etc/hnx-trust/threat-intel-ca.pem"],
        }
        assert front.settings[SET["on_create"]] is True
        assert front.settings[SET["on_update"]] is False
        assert front.settings[SET["manual"]] is True
        assert front.module_active is True
        # one write a setting, then one enable, every call keyed with the administrator's key
        posts = [p for p, _ in front.posts if p.startswith("/manage/modules/")]
        assert posts.count("/manage/modules/enable/7") == 1 and len(posts) == 6, posts
        assert posts[-1] == "/manage/modules/enable/7"
        # no secret in an argument, an output or a log line
        for out in (r.stdout, r.stderr, " ".join(_calls(tmp_path)), (tmp_path / "curl.log").read_text()):  # fmt: skip
            assert INTEL_KEY not in out
        before = len(front.posts)
        again = run_role(tmp_path, ROLE, "main", v, env=env)
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
        assert [p for p, _ in front.posts[before:] if p.startswith("/manage/modules/")] == []


def test_main_registers_a_module_the_product_does_not_list(tmp_path, pki):
    env, front = _wired(tmp_path, pki, module_listed=False)
    with front:
        v = intel_vars(tmp_path, **{"ansible_host": LOOPBACK, "port": front.port, "start": True, "ready_timeout": 10})  # fmt: skip
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        adds = [b for p, b in front.posts if p == "/manage/modules/add"]
        assert [json.loads(b) for b in adds] == [{"module_name": FIXED[P + "intel_module_name"]}]
        assert front.module_active is True


def test_health_checks_the_module_when_the_wiring_is_on(tmp_path, pki):
    env, front = _wired(tmp_path, pki)
    with front:
        v = intel_vars(tmp_path, **{"ansible_host": LOOPBACK, "port": front.port, "start": True, "ready_timeout": 10})  # fmt: skip
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        ok = run_role(tmp_path, ROLE, "health", v, env=env)
        assert ok.returncode == 0, ok.stdout + ok.stderr
        assert INTEL_KEY not in ok.stdout + ok.stderr
        front.module_active = False  # the product disabled it
        bad = run_role(tmp_path, ROLE, "health", v, env=env)
        assert bad.returncode != 0
        assert "configured and enabled" in bad.stdout + bad.stderr


# ----------------------------------------------------------------------------- the read-only accounts

READER = "agent-ro"
READER_KEY = "r" * 20 + "9" * 20  # a reader's key: 32 to 128 of A-Z a-z 0-9 . _ ~ - (built here)
READER_REF = ref("reader-agent")
READER_ENV = {env_for(READER_REF): READER_KEY}
GROUP = FIXED[P + "reader_group"]
ADMINS = {"group_name": "Administrators", "group_permissions": 2}


def reader_vars(tmp_path, front, **kw):
    readers = [{"name": READER, "key_ref": READER_REF}]
    return _live(tmp_path, front, readers=readers, **kw)


def _readers_front(tmp_path, pki, **kw):
    kw.setdefault("groups", {1: ADMINS})
    return _front(tmp_path, pki, reader_keys={READER_KEY: READER}, **kw)


def test_main_sets_up_a_key_only_reader_in_a_read_only_group_and_a_second_run_changes_nothing(
    tmp_path, pki
):
    env = _env(pki, **READER_ENV, **_docker(tmp_path))
    with _readers_front(tmp_path, pki) as front:
        v = reader_vars(tmp_path, front)
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        gid = next(i for i, g in front.groups.items() if g["group_name"] == GROUP)
        # ONE permission bit, alerts_read (0x4): not standard_user, no write, no administrator
        assert front.groups[gid]["group_permissions"] == 4 == FIXED[P + "reader_permissions"]
        # read-only access (CaseAccessLevel.read_only, 0x2) to every case, now and as they are created
        assert front.case_access == [
            (gid, {"access_level": 2, "auto_follow_cases": True, "cases_list": []})
        ]
        u = front.users[READER]
        assert u["svc"] is True and u["active"] is True and u["groups"] == [gid]
        added = [json.loads(b) for p, b in front.posts if p == "/manage/users/add"]
        assert (
            # key-only: the password is present and EMPTY (the product requires the key; empty = no password on a service account)
            len(added) == 1
            and added[0].get("user_password") == ""
            and "user_isadmin" not in added[0]
        )
        # the key: the same UPDATE as the administrator's, on psql's standard input only
        sql = (tmp_path / "psql.stdin.log").read_text()
        assert f"SET api_key = '{READER_KEY}'" in sql and f"WHERE \"user\" = '{READER}'" in sql
        assert "IS DISTINCT FROM" in sql
        # every customer, read-only (0x2; 0x4 is full access), and not through the product's own call,
        # which always stores full access
        assert "SELECT reader.id, c.client_id, 2, true FROM reader CROSS JOIN client c" in sql
        assert "SET access_level = 2, allow_alerts = true" in sql
        assert not [p for p, _ in front.posts if "customers" in p]
        # its key answers, and its write is refused
        assert ("/api/versions", f"Bearer {READER_KEY}") in front.requests
        assert ("/alerts/add", "{}") in [(p, b) for p, b in front.posts if p == "/alerts/add"]
        for out in (
            r.stdout,
            r.stderr,
            " ".join(_calls(tmp_path)),
            (tmp_path / "curl.log").read_text(),
        ):
            assert READER_KEY not in out
        # a second run changes nothing in the product (the case access is re-applied, quietly)
        before = [
            p
            for p, _ in front.posts
            if p.startswith("/manage/users/") or p.startswith("/manage/groups/add")
        ]
        again = run_role(tmp_path, ROLE, "main", v, env=env)
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
        assert [
            p
            for p, _ in front.posts
            if p.startswith("/manage/users/") or p.startswith("/manage/groups/add")
        ] == before
        assert len(front.case_access) == 2


def test_main_puts_a_widened_group_and_a_reader_in_another_group_back(tmp_path, pki):
    env = _env(pki, **READER_ENV, **_docker(tmp_path))
    groups = {1: ADMINS, 7: {"group_name": GROUP, "group_permissions": 4 | 8 | 1}}
    users = {READER: {"id": 3, "svc": True, "active": True, "groups": [1, 7]}}
    with _readers_front(tmp_path, pki, groups=groups, users=users) as front:
        r = run_role(tmp_path, ROLE, "main", reader_vars(tmp_path, front), env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        assert front.groups[7]["group_permissions"] == 4
        assert front.users[READER]["groups"] == [7]  # no longer an administrator
        assert not [p for p, _ in front.posts if p in ("/manage/users/add", "/manage/groups/add")]


@pytest.mark.parametrize("user", [{"svc": False, "active": True}, {"svc": True, "active": False}])
def test_main_refuses_a_login_that_is_a_person_or_switched_off(tmp_path, pki, user):
    env = _env(pki, **READER_ENV, **_docker(tmp_path))
    users = {READER: {"id": 3, "groups": [1], **user}}
    with _readers_front(tmp_path, pki, users=users) as front:
        r = run_role(tmp_path, ROLE, "main", reader_vars(tmp_path, front), env=env)
        assert r.returncode != 0
        assert "not an active key-only" in r.stdout + r.stderr
        assert front.users[READER]["groups"] == [1]  # untouched
        assert READER_KEY not in r.stdout + r.stderr


def test_main_stops_when_the_readers_write_is_not_refused(tmp_path, pki):
    env = _env(pki, **READER_ENV, **_docker(tmp_path))
    with _readers_front(tmp_path, pki, reader_writes=True) as front:
        r = run_role(tmp_path, ROLE, "main", reader_vars(tmp_path, front), env=env)
        assert r.returncode != 0
        assert "not 403" in r.stdout + r.stderr


def test_readers_in_check_mode_report_the_changes_and_write_nothing(tmp_path, pki):
    env = _env(pki, **READER_ENV, **_docker(tmp_path))
    _installed_ca(tmp_path, pki["ca"])
    with _readers_front(tmp_path, pki) as front:
        v = reader_vars(tmp_path, front)
        r = run_role(tmp_path, ROLE, "readers", v, env=env, check=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert front.posts == [] and front.users == {} and list(front.groups) == [1]
        assert f"create the group {GROUP}" in r.stdout and f"create the reader {READER}" in r.stdout
        # the customers and the key are only SELECTed in check mode: nothing is updated
        sql = (tmp_path / "psql.stdin.log").read_text()
        assert sql.startswith("SELECT count(*)") and "SELECT 1 FROM" in sql
        assert "UPDATE" not in sql and "INSERT" not in sql
        assert not (tmp_path / "customers.set").exists()
        assert READER_KEY in sql and READER_KEY not in r.stdout + r.stderr


def test_health_checks_each_reader_key_and_its_refused_write(tmp_path, pki):
    env = _env(pki, **READER_ENV, **_docker(tmp_path))
    with _readers_front(tmp_path, pki) as front:
        v = reader_vars(tmp_path, front)
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        ok = run_role(tmp_path, ROLE, "health", v, env=env)
        assert ok.returncode == 0, ok.stdout + ok.stderr
        assert READER_KEY not in ok.stdout + ok.stderr + (tmp_path / "curl.log").read_text()
        front.reader_writes = True  # the account was widened
        bad = run_role(tmp_path, ROLE, "health", v, env=env)
        assert bad.returncode != 0 and "not 403" in bad.stdout + bad.stderr
        front.reader_keys.clear()  # the key is not the product's
        gone = run_role(tmp_path, ROLE, "health", v, env=env)
        assert gone.returncode != 0 and "answered status 401" in gone.stdout + gone.stderr


def test_health_fails_a_reader_that_is_not_shown_every_alert(tmp_path, pki):
    """The product answers an account with no customer an empty list and status 200: an agent then
    reported that nothing was waiting while four alerts were."""
    env = _env(pki, **READER_ENV, **_docker(tmp_path))
    with _readers_front(tmp_path, pki) as front:
        v = reader_vars(tmp_path, front)
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0

        def health():
            r = run_role(tmp_path, ROLE, "health", v, env=env)
            return r.returncode == 0, r.stdout + r.stderr

        front.reader_alerts = front.alerts + 1  # one arrived between the two calls
        assert health()[0]
        for seen in (0, front.alerts - 1):
            front.reader_alerts = seen
            ok, out = health()
            assert not ok and f"is told of {seen} alerts" in out
        # no alert in the product yet: the numbers agree, the missing customers still show
        front.alerts = front.reader_alerts = 0
        assert health()[0]
        (tmp_path / "customers.set").unlink()
        ok, out = health()
        assert not ok and "lacks 3 customer(s)" in " ".join(out.split())


@pytest.mark.parametrize(
    "readers, env",
    [
        ([{"name": "Agent", "key_ref": READER_REF}], {}),
        ([{"name": "administrator", "key_ref": READER_REF}], {}),
        ([{"name": READER, "key_ref": ref("api-key")}], {}),
        ([{"name": READER, "key_ref": READER_REF}, {"name": READER, "key_ref": ref("reader-b")}], {}),
        ([{"name": READER, "key_ref": READER_REF}, {"name": "b", "key_ref": READER_REF}], {}),
        ([{"name": READER, "key_ref": READER_REF}], {env_for(READER_REF): "short"}),
        ([{"name": READER, "key_ref": READER_REF}], {env_for(READER_REF): ACCESS}),
    ],
)  # fmt: skip
def test_main_refuses_bad_readers(tmp_path, readers, env):
    v = pv(tmp_path, readers=readers)
    r = run_role(
        tmp_path,
        ROLE,
        "main",
        v,
        env={**SECRETS, **READER_ENV, **env, env_for(ref("reader-b")): "z" * 40},
    )
    assert r.returncode != 0
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def test_main_refuses_a_reader_with_no_key_naming_the_reference(tmp_path):
    v = pv(tmp_path, readers=[{"name": READER, "key_ref": READER_REF}])
    r = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert r.returncode != 0 and READER_REF in r.stdout + r.stderr
    assert not (tmp_path / "app").exists()


# ----------------------------------------------------------------------------- the closing accounts

CLOSER = "hub-closer"
CLOSER_KEY = "c" * 20 + "7" * 20  # a closer's key (built here)
CLOSER_REF = ref("closer-hub")
CLOSER_ENV = {env_for(CLOSER_REF): CLOSER_KEY}
CLOSERS = FIXED[P + "closer_group"]
TABLES = """
CREATE TABLE "user" (id INTEGER, "user" TEXT, api_key TEXT);
CREATE TABLE client (client_id INTEGER);
CREATE TABLE groups (group_id INTEGER, group_name TEXT, group_permissions INTEGER, group_auto_follow INTEGER);
CREATE TABLE user_group (user_id INTEGER, group_id INTEGER);
CREATE TABLE user_client (user_id INTEGER, client_id INTEGER, access_level INTEGER, allow_alerts INTEGER);
CREATE TABLE group_case_access (group_id INTEGER, case_id INTEGER, access_level INTEGER);
CREATE TABLE user_case_access (user_id INTEGER, case_id INTEGER, access_level INTEGER);
CREATE TABLE user_case_effective_access (user_id INTEGER, case_id INTEGER, access_level INTEGER);
INSERT INTO client VALUES (1), (2), (3);
"""


class CloserFront(Front):
    """The stand-in, with its accounts and groups mirrored into the tables the closers' SQL reads."""

    def __init__(self, tmp_path, pki, **kw):
        self.db = tmp_path / "product.db"
        self.run_sql(TABLES, script=True)
        kw.setdefault("groups", {1: ADMINS})
        super().__init__(
            pki["chain"], pki["key"], tmp_path, api_key=ACCESS, version=VERSION,
            closer_keys={CLOSER_KEY: CLOSER}, **kw,
        )  # fmt: skip
        self.mirror()

    def run_sql(self, sql, script=False):
        with contextlib.closing(sqlite3.connect(self.db, isolation_level=None)) as db:
            return db.executescript(sql) if script else db.execute(sql).fetchall()

    def mirror(self):
        for table in ('"user"', "user_group"):
            self.run_sql(f"DELETE FROM {table}")
        for login, u in self.users.items():
            self.run_sql(f"""INSERT INTO "user" VALUES ({u["id"]}, '{login}', NULL)""")
            for gid in u["groups"]:
                self.run_sql(f"INSERT INTO user_group VALUES ({u['id']}, {gid})")
        for gid, g in self.groups.items():
            name, perms = g["group_name"], g["group_permissions"]
            if self.run_sql(f"SELECT 1 FROM groups WHERE group_id = {gid}"):
                self.run_sql(
                    f"UPDATE groups SET group_permissions = {perms} WHERE group_id = {gid}"
                )
            else:
                self.run_sql(f"INSERT INTO groups VALUES ({gid}, '{name}', {perms}, 0)")

    def admin_post(self, path, body):
        answer = super().admin_post(path, body)
        self.mirror()
        return answer

    def customers(self):
        return self.run_sql(
            "SELECT client_id, access_level, allow_alerts FROM user_client ORDER BY client_id"
        )


def closer_vars(tmp_path, front, customers=(2,), **kw):
    closers = [{"name": CLOSER, "key_ref": CLOSER_REF, "customers": list(customers)}]
    return _live(tmp_path, front, closers=closers, **kw)


def _closer_env(tmp_path, pki):
    return _env(pki, **CLOSER_ENV, **READER_ENV, **_docker(tmp_path))


def _product_writes(front):
    """The posts that change groups or accounts (not main's own password step for the administrator)."""
    return [p for p, _ in front.posts if p.startswith(("/manage/groups/", "/manage/users/add"))
            or p.endswith("/groups/update")]  # fmt: skip


def test_main_makes_a_closer_with_two_rights_its_customers_and_no_case(tmp_path, pki):
    env = _closer_env(tmp_path, pki)
    with CloserFront(tmp_path, pki) as front:
        v = closer_vars(tmp_path, front, customers=(2, 3))
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        gid = next(i for i, g in front.groups.items() if g["group_name"] == CLOSERS)
        # alerts_read (0x4) and alerts_write (0x8), nothing else
        assert front.groups[gid]["group_permissions"] == 12 == FIXED[P + "closer_permissions"]
        u = front.users[CLOSER]
        assert u["svc"] is True and u["active"] is True and u["groups"] == [gid]
        added = [json.loads(b) for p, b in front.posts if p == "/manage/users/add"]
        assert len(added) == 1 and added[0]["user_password"] == ""
        # exactly its customers, each at deny_all (0x1) so that no case of theirs opens
        assert front.customers() == [(2, 1, 1), (3, 1, 1)]
        # no case access is ever given, and not through the product's full-access customer call
        assert front.case_access == []
        assert not [p for p, _ in front.posts if "customers" in p]
        assert front.run_sql(
            "SELECT group_auto_follow FROM groups WHERE group_name LIKE 'hnx-%'"
        ) == [(0,)]
        assert "set, for the closer hub-closer: its customers (to 2, 3)" in r.stdout
        sql = (tmp_path / "psql.stdin.log").read_text()
        assert f"SET api_key = '{CLOSER_KEY}'" in sql and f"WHERE \"user\" = '{CLOSER}'" in sql
        # it was tried with its own key: an empty alert and a delete of alert 0
        assert [p for p, _ in front.posts if p.startswith("/alerts/")] == [
            "/alerts/add",
            "/alerts/delete/0",
        ]
        outputs = (
            r.stdout,
            r.stderr,
            " ".join(_calls(tmp_path)),
            (tmp_path / "curl.log").read_text(),
        )
        assert not [o for o in outputs if CLOSER_KEY in o]
        before = _product_writes(front)
        again = run_role(tmp_path, ROLE, "main", v, env=env)
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
        assert _product_writes(front) == before
        assert (tmp_path / "psql.stdin.log").read_text().count("-- closer: put back") == 1


def _gid(front):
    return next(i for i, g in front.groups.items() if g["group_name"] == CLOSERS)


def _widened_group(front):
    front.groups[_gid(front)]["group_permissions"] = 12 | 16
    front.mirror()


def _another_group(front):
    front.users[CLOSER]["groups"].append(1)
    front.mirror()


def _sql(statement):
    def drift(front):
        uid, gid = front.users[CLOSER]["id"], _gid(front)
        front.run_sql(statement.format(uid=uid, gid=gid))

    return drift


DRIFT = {
    "rights": (_widened_group, "set the permissions of hnx-closers to 12"),
    "membership": (_another_group, "make hnx-closers the only group of hub-closer"),
    "group-follows-cases": (
        _sql("UPDATE groups SET group_auto_follow = 1 WHERE group_id = {gid}"),
        "the group's access to cases (to none)",
    ),
    "group-case": (
        _sql("INSERT INTO group_case_access VALUES ({gid}, 5, 4)"),
        "the group's access to cases (to none)",
    ),
    "own-case": (
        _sql("INSERT INTO user_case_access VALUES ({uid}, 5, 4)"),
        "the account's own access to cases (to none)",
    ),
    "effective-case": (
        _sql("INSERT INTO user_case_effective_access VALUES ({uid}, 5, 4)"),
        "the account's own access to cases (to none)",
    ),
    "extra-customer": (
        _sql("INSERT INTO user_client VALUES ({uid}, 3, 1, 1)"),
        "its customers (to 2)",
    ),
    "full-access-customer": (
        _sql("UPDATE user_client SET access_level = 4 WHERE user_id = {uid}"),
        "its customers (to 2)",
    ),
    "lost-customer": (
        _sql("DELETE FROM user_client WHERE user_id = {uid}"),
        "its customers (to 2)",
    ),
}


def _state(front):
    tables = ("user_group", "user_client", "group_case_access", "user_case_access",
              "user_case_effective_access", "groups")  # fmt: skip
    return {t: sorted(front.run_sql(f"SELECT * FROM {t}")) for t in tables}


@pytest.mark.parametrize("kind", DRIFT)
def test_a_closers_drift_fails_health_is_said_in_check_mode_and_is_put_back(tmp_path, pki, kind):
    drift, said = DRIFT[kind]
    env = _closer_env(tmp_path, pki)
    with CloserFront(tmp_path, pki) as front:
        v = closer_vars(tmp_path, front)
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        good = _state(front)
        drift(front)
        drifted, posts = _state(front), len(front.posts)
        assert drifted != good
        sick = run_role(tmp_path, ROLE, "health", v, env=env)
        assert sick.returncode != 0 and "differs in" in sick.stdout + sick.stderr
        dry = run_role(tmp_path, ROLE, "closers", v, env=env, check=True)
        assert dry.returncode == 0 and said in dry.stdout and "changed=0" not in dry.stdout, (
            dry.stdout
        )
        assert _state(front) == drifted and len(front.posts) == posts
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0 and said in r.stdout, r.stdout + r.stderr
        # the case rows the product cached are left at deny_all, the rest is as it was
        after = _state(front)
        assert {row[2] for row in after.pop("user_case_effective_access")} <= {1}
        good.pop("user_case_effective_access")
        assert after == good


def test_closers_in_check_mode_report_a_new_account_and_write_nothing(tmp_path, pki):
    env = _closer_env(tmp_path, pki)
    _installed_ca(tmp_path, pki["ca"])
    with CloserFront(tmp_path, pki) as front:
        v = closer_vars(tmp_path, front)
        r = run_role(tmp_path, ROLE, "closers", v, env=env, check=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert front.posts == [] and front.users == {} and front.customers() == []
        assert (
            f"create the group {CLOSERS}" in r.stdout and f"create the closer {CLOSER}" in r.stdout
        )
        assert "its customers (to 2)" in r.stdout
        sql = (tmp_path / "psql.stdin.log").read_text()
        assert "UPDATE" not in sql and "INSERT" not in sql and "DELETE" not in sql
        assert CLOSER_KEY not in r.stdout + r.stderr


@pytest.mark.parametrize(
    "login, why",
    [
        ({"svc": False, "active": True, "groups": []}, "a person"),
        ({"svc": True, "active": False, "groups": []}, "switched off"),
        ({"svc": True, "active": True, "groups": [1]}, "in other groups only"),
    ],
)
def test_main_refuses_a_closers_login_that_is_somebodys_before_any_write(tmp_path, pki, login, why):
    env = _closer_env(tmp_path, pki)
    with CloserFront(tmp_path, pki, users={CLOSER: {"id": 3, **login}}) as front:
        # with a reader listed too: its account is not made either
        v = closer_vars(tmp_path, front, readers=[{"name": READER, "key_ref": READER_REF}])
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode != 0 and "is not a closer's" in " ".join(r.stdout.split()), why
        assert _product_writes(front) == [] and front.customers() == []
        assert front.users[CLOSER]["groups"] == login["groups"]
        assert CLOSER_KEY not in r.stdout + r.stderr


def test_main_refuses_an_unknown_customer_before_any_write(tmp_path, pki):
    env = _closer_env(tmp_path, pki)
    with CloserFront(tmp_path, pki) as front:
        v = closer_vars(tmp_path, front, customers=(2, 9))
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode != 0
        assert "lists customer number 9, which the product does not have" in " ".join(
            r.stdout.split()
        )
        assert _product_writes(front) == [] and front.users == {} and front.customers() == []


def test_health_passes_a_closer_and_fails_what_its_key_may_do(tmp_path, pki):
    env = _closer_env(tmp_path, pki)
    with CloserFront(tmp_path, pki) as front:
        v = closer_vars(tmp_path, front)
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        ok = run_role(tmp_path, ROLE, "health", v, env=env)
        assert ok.returncode == 0, ok.stdout + ok.stderr
        assert CLOSER_KEY not in ok.stdout + ok.stderr + (tmp_path / "curl.log").read_text()
        for attr, value, said in (
            ("closer_add", 403, "not 400"),
            ("closer_delete", 200, "it may delete"),
            ("closer_keys", {}, "answered status 401"),
        ):
            was = getattr(front, attr)
            setattr(front, attr, value)
            bad = run_role(tmp_path, ROLE, "health", v, env=env)
            assert bad.returncode != 0 and said in " ".join((bad.stdout + bad.stderr).split()), attr
            setattr(front, attr, was)


def _closer(**over):
    return {"name": CLOSER, "key_ref": CLOSER_REF, "customers": [2], **over}


@pytest.mark.parametrize(
    "closers, readers, env",
    [
        ([_closer(name="Agent")], [], {}),
        ([_closer(name="administrator")], [], {}),
        ([_closer(name=READER)], [{"name": READER, "key_ref": READER_REF}], {}),
        ([_closer(key_ref=READER_REF)], [{"name": READER, "key_ref": READER_REF}], {}),
        ([_closer(key_ref=ref("api-key"))], [], {}),
        ([_closer(), _closer(key_ref=ref("reader-b"))], [], {}),
        ([{"name": CLOSER, "key_ref": CLOSER_REF}], [], {}),
        ([_closer(customers=[])], [], {}),
        ([_closer(customers="2")], [], {}),
        ([_closer(customers=["2"])], [], {}),
        ([_closer(customers=["Example"])], [], {}),
        ([_closer(customers=[0])], [], {}),
        ([_closer(customers=[-2])], [], {}),
        ([_closer(customers=[True])], [], {}),
        ([_closer(customers=[None])], [], {}),
        ([_closer()], [], {env_for(CLOSER_REF): "short"}),
        ([_closer()], [], {env_for(CLOSER_REF): ACCESS}),
        ([_closer()], [{"name": READER, "key_ref": READER_REF}], {env_for(CLOSER_REF): READER_KEY}),
    ],
)  # fmt: skip
def test_main_refuses_bad_closers(tmp_path, closers, readers, env):
    v = pv(tmp_path, closers=closers, readers=readers)
    secrets = {**SECRETS, **READER_ENV, **CLOSER_ENV, env_for(ref("reader-b")): "z" * 40, **env}
    r = run_role(tmp_path, ROLE, "main", v, env=secrets)
    assert r.returncode != 0
    assert not (tmp_path / "app" / "docker-compose.yml").exists()
    assert CLOSER_KEY not in r.stdout + r.stderr
