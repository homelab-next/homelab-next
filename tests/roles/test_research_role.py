# SPDX-License-Identifier: Apache-2.0
"""The research module's role (modules/<id>/roles/<id>), run on localhost against fakes (CI is
unprivileged): main renders the container through compose_app, wired to the gateway and the search
service by their registry rows (never an address), with the gateway key only in the 0600 env_file,
sign-up closed and the sign-in rate limit set; a second run is ``changed=0``; with sign-up open the
account is created from the secrets once and a second run signs in and creates nothing; no task that
touches a credential logs it; a reference with no value, a malformed credential, an id that is not
the gateway or a search row and every malformed input are refused before anything is written; health
passes against a stand-in only when the account signs in, and fails on a wrong password, a locked
account, a refused session, a health path that is not ok and a container that is not healthy; upgrade
refuses an unpinned, foreign or older target; export and restore carry the data directory."""

from __future__ import annotations

import grp
import json
import os
import pwd
import socket
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

from tests.modules.research_front import Server
from tests.modules.research_module import MID, ROLE_DIR, P, defaults, env_for, ref

pytestmark = pytest.mark.requires_tool("ansible-playbook")

# the search row's impl in REGISTRY: the engine key the module selects and fills
SEARCH_ENGINE = "metasearch"
LOOPBACK = socket.gethostbyname("localhost")  # the stand-in listens here; resolved, never a literal
ROLE = str(ROLE_DIR)
USER = pwd.getpwuid(os.getuid()).pw_name
DEFAULTS = defaults()
DEFAULT_IMAGE = DEFAULTS[P + "image"]
REPO = DEFAULT_IMAGE.split("@")[0].rsplit(":", 1)[0]
TAG = DEFAULT_IMAGE.split("@")[0].rsplit(":", 1)[1]

REGISTRY = """\
lab: {name: demo, domain: example.internal, svc_label: svc, owner: platform-team}
hosts:
  res-01: {zone: mgmt}
  gate-01: {zone: mgmt}
services:
  research: {capability: research, impl: research-impl, host: res-01, protocol: http,
             port: 8087, tls: none, auth: own}
  gate: {capability: inference, impl: gate-impl, host: gate-01, protocol: http, port: 4100,
         tls: none}
  engine: {capability: inference, impl: engine-impl, host: gate-01, protocol: http, port: 8001,
           tls: none}
  search: {capability: web-search, impl: metasearch, host: gate-01, protocol: http, port: 8095,
           tls: none}
  other: {capability: notify, impl: x, host: gate-01, protocol: http, port: 80, tls: none}
"""
# every credential is built at run time (never a literal that looks like a key to a scanner)
GW_KEY = "g" * 40
NAME = "lab-user"
PASS = "p" * 20
ENV = {
    env_for("secret:gateway/key-research"): GW_KEY,
    env_for(ref("username")): NAME,
    env_for(ref("password")): PASS,
}


def dv(tmp_path: Path, **kw) -> dict:
    """The role's variables for a test: ``kw`` names the role's own variables without their prefix
    (``hnx_`` and ``ansible_`` ones as they are)."""
    (tmp_path / "registry.yml").write_text(REGISTRY)
    v = {
        "logical_id": "research",
        "gateway_id": "gate",
        "gateway_impls": ["gate-impl"],
        "search_id": "search",
        "bind": LOOPBACK,
        "dir": str(tmp_path / "app"),
        "owner": USER,
        "group": grp.getgrgid(os.getgid()).gr_name,
        "data_root": str(tmp_path / "data"),
        # the unprivileged test's own ids: it can chown to no other
        "app_uid": os.getuid(),
        "app_gid": os.getgid(),
        "start": False,
        "validate_with_docker": False,
    }
    v.update(kw)
    out = {"hnx_registry_file": str(tmp_path / "registry.yml")}
    out.update({k if k.startswith(("hnx_", "ansible_")) else P + k: x for k, x in v.items()})
    return out


def compose(tmp_path: Path) -> dict:
    return yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())


def run(tmp_path, hook, front=None, env=ENV, **kw):
    extra = {"bind": LOOPBACK, "port": front.addr[1], "start": True} if front else {}
    extra.update(kw)
    return run_role(tmp_path, ROLE, hook, dv(tmp_path, **extra), env=env)


# ----------------------------------------------------------------------------- render


def test_main_renders_one_container_wired_to_the_rows_with_the_key_only_in_the_env_file(tmp_path):
    r = run_role(tmp_path, ROLE, "main", dv(tmp_path), env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    doc = compose(tmp_path)
    assert sorted(doc["services"]) == ["app"]
    app = doc["services"]["app"]
    assert app["image"] == DEFAULT_IMAGE and "@sha256:" in app["image"]
    assert app["cap_drop"] == ["ALL"]
    assert sorted(app["cap_add"]) == ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"]
    assert app["security_opt"] == ["no-new-privileges:true"] and "privileged" not in app
    assert app["ports"] == [f"{LOOPBACK}:8087:5000"]
    assert app["volumes"] == [
        f"{tmp_path}/data/state/data:/data",
        f"{tmp_path}/data/state/hf-cache:/home/ldruser/.cache/huggingface",
        f"{tmp_path}/data/state/nltk-data:/home/ldruser/nltk_data",
    ]
    env = app["environment"]
    # the model is the gateway row's URL and the search the search row's, from the registry
    assert env["LDR_LLM_PROVIDER"] == "openai_endpoint"
    gateway, search = (
        ("inference.svc.example.internal", 4100),
        ("web-search.svc.example.internal", 8095),
    )
    assert env["LDR_LLM_OPENAI_ENDPOINT_URL"] == f"http://{gateway[0]}:{gateway[1]}/v1"
    assert env["LDR_LLM_MODEL"] == DEFAULTS[P + "gateway_model"]
    instance_key = f"LDR_SEARCH_ENGINE_WEB_{SEARCH_ENGINE.upper()}_DEFAULT_PARAMS_INSTANCE_URL"
    search_url = env[instance_key]
    assert search_url == f"http://{search[0]}:{search[1]}"
    assert env["LDR_APP_ALLOW_REGISTRATIONS"] == "false"  # sign-up is closed by default
    assert env["LDR_SECURITY_RATE_LIMIT_LOGIN"] == "5 per 15 minutes"
    # no key, secret or password in the compose file; the gateway key only in the 0600 env_file
    assert not any(w in k for k in env for w in ("KEY", "SECRET", "PASSWORD"))
    stored = tmp_path / "app" / "secrets" / "app.env"
    assert f"LDR_LLM_OPENAI_ENDPOINT_API_KEY='{GW_KEY}'" in stored.read_text()
    assert oct(stored.stat().st_mode & 0o777) == "0o600"
    for p in (tmp_path / "app").rglob("*"):
        if p.is_file() and p != stored:
            text = p.read_text(errors="ignore")
            assert GW_KEY not in text and PASS not in text, p
    for secret in (GW_KEY, PASS, NAME):
        assert secret not in r.stdout + r.stderr
    again = run_role(tmp_path, ROLE, "main", dv(tmp_path), env=ENV)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def test_the_data_directories_belong_to_the_product_account_and_export_to_root(tmp_path):
    v = dv(tmp_path)
    assert run_role(tmp_path, ROLE, "main", v, env=ENV).returncode == 0
    root = tmp_path / "data"
    assert sorted(p.name for p in root.iterdir()) == ["export", "state"]
    assert sorted(p.name for p in (root / "state").iterdir()) == ["data", "hf-cache", "nltk-data"]
    assert oct(root.stat().st_mode & 0o777) == "0o750"
    assert oct((root / "export").stat().st_mode & 0o777) == "0o750"


def test_the_sign_up_and_the_rate_limit_are_the_sites_variables(tmp_path):
    v = dv(tmp_path, allow_registrations=True, login_rate_limit="30 per 15 minutes;100 per day")
    assert run_role(tmp_path, ROLE, "main", v, env=ENV).returncode == 0
    env = compose(tmp_path)["services"]["app"]["environment"]
    assert env["LDR_APP_ALLOW_REGISTRATIONS"] == "true"
    assert env["LDR_SECURITY_RATE_LIMIT_LOGIN"] == "30 per 15 minutes;100 per day"


def test_the_containers_join_the_role_slice_the_module_play_names(tmp_path):
    v = dv(tmp_path, hnx_module_slice=f"hnx-{MID}-server.slice")
    assert run_role(tmp_path, ROLE, "main", v, env=ENV).returncode == 0
    assert compose(tmp_path)["services"]["app"]["cgroup_parent"] == f"hnx-{MID}-server.slice"


def test_a_started_service_with_the_account_in_place_changes_nothing_on_a_second_run(tmp_path):
    env = {**ENV, **_docker(tmp_path)}
    with Server(users={NAME: PASS}) as front:
        first = run(tmp_path, "main", front, env=env)
        assert first.returncode == 0, first.stdout + first.stderr
        second = run(tmp_path, "main", front, env=env)
        assert second.returncode == 0 and "changed=0" in second.stdout, second.stdout
        assert front.registered == []  # sign-up is closed: nothing is ever created
        assert front.logins == 2  # one sign-in per run


def test_with_sign_up_open_the_account_is_created_once_from_the_secrets(tmp_path):
    env = {**ENV, **_docker(tmp_path)}
    with Server(open_signup=True) as front:
        first = run(tmp_path, "main", front, env=env, allow_registrations=True)
        assert first.returncode == 0, first.stdout + first.stderr
        assert front.registered == [NAME] and front.users == {NAME: PASS}
        second = run(tmp_path, "main", front, env=env, allow_registrations=True)
        assert second.returncode == 0 and "changed=0" in second.stdout, second.stdout
        assert front.registered == [NAME]  # the second run signed in and created nothing
    assert PASS not in first.stdout + first.stderr


def test_with_sign_up_closed_a_missing_account_is_not_created_and_main_names_it(tmp_path):
    env = {**ENV, **_docker(tmp_path)}
    with Server(users={NAME: "another-pass-123"}) as front:  # the account has another password
        r = run(tmp_path, "main", front, env=env)
        assert front.registered == []
    assert r.returncode != 0 and "sign-up is closed" in r.stdout and "status 401" in r.stdout
    assert PASS not in r.stdout + r.stderr


@pytest.mark.parametrize("status", [429, 503, 400])
@pytest.mark.parametrize("signup", [True, False])
def test_a_refusal_that_is_not_no_such_account_creates_nothing_and_is_named(
    tmp_path, status, signup
):
    """Only a 401 means "no such account": a locked or rate-limited sign-in (429), a database the
    product could not open (503) and a malformed request (400) never register, sign-up open or not."""
    env = {**ENV, **_docker(tmp_path)}
    with Server(open_signup=True, login_status=status) as front:
        r = run(tmp_path, "main", front, env=env, allow_registrations=signup)
        assert front.registered == [] and front.users == {}
        assert "/auth/register" not in front.paths
    assert r.returncode != 0 and f"refused with status {status}" in r.stdout
    assert "no account was" in r.stdout and PASS not in r.stdout + r.stderr


def test_a_registration_the_product_did_not_accept_is_named(tmp_path):
    env = {**ENV, **_docker(tmp_path)}
    with Server(open_signup=False) as front:  # the product closed sign-up under the role
        r = run(tmp_path, "main", front, env=env, allow_registrations=True)
    assert r.returncode != 0 and "was not created" in r.stdout and PASS not in r.stdout + r.stderr


@pytest.mark.static
def test_every_task_that_touches_a_credential_hides_it():
    """The account's name and password and the gateway key are read by name: a task that looks one up
    logs nothing (no_log), so neither the run output nor a callback can carry it."""
    seen = 0
    for path in sorted((ROLE_DIR / "tasks").glob("*.yml")):
        for task in _tasks(yaml.safe_load(path.read_text())):
            text = json.dumps(task)
            if "hnx_secret" in text and "set_fact" in text and "probe" in text:
                continue  # the probe keeps only whether a reference resolved; it is no_log too
            if "hnx_secret" in text:
                seen += 1
                assert task.get("no_log") is True, (path.name, task.get("name"))
    assert seen >= 4


def _tasks(doc):
    for t in doc or []:
        if "block" in t:
            yield from _tasks(t["block"])
        else:
            yield t


BAD = [
    ({"logical_id": "Research"}, "registry id"),
    ({"gateway_id": "Gate"}, "registry id"),
    ({"search_id": "gate"}, "another for the search"),
    ({"image": REPO + ":" + TAG}, "pinned"),
    ({"image": REPO + ":latest@sha256:" + "a" * 64}, "pinned"),
    ({"bind": "0.0.0.0"}, "not all interfaces"),
    ({"bind": "research.example.internal"}, "not all interfaces"),
    ({"port": 0}, "a port"),
    ({"app_uid": 0}, "never root"),
    ({"data_root": "/srv"}, "canonical"),
    ({"data_root": "/var/lib/../etc/x"}, "canonical"),
    ({"gateway_key_ref": "not-a-ref"}, "secret: references"),
    ({"username_ref": ref("password")}, "distinct"),
    ({"allow_registrations": "yes please"}, "sign-up"),
    ({"login_rate_limit": "often"}, "rate limit"),
    ({"login_rate_limit": "5 per 15 minutes; rm -rf"}, "rate limit"),
    ({"mem_limit": "lots"}, "memory limit"),
    ({"agent_engines": "github"}, "stay on as tools"),  # a list, not one name
    ({"agent_engines": ["github", "github"]}, "stay on as tools"),
    ({"agent_engines": ["brave"]}, "stay on as tools"),  # needs a key the module does not hold
    ({"agent_engines": ["no-such-engine"]}, "stay on as tools"),
    ({"agent_engines": [SEARCH_ENGINE]}, "stay on as tools"),  # it is the primary engine already
    ({"search_delay_s": -1}, "search delay"),
    ({"search_delay_s": 61}, "search delay"),
    ({"search_delay_s": True}, "search delay"),
    ({"gateway_model": "bad model"}, "model role"),
    ({"gateway_id": "engine"}, "never an engine"),
    ({"gateway_id": "other"}, "never an engine"),
    ({"search_id": "other"}, "web-search"),
]


@pytest.mark.parametrize(("over", "why"), BAD, ids=[str(i) for i in range(len(BAD))])
def test_main_refuses_bad_inputs_and_writes_nothing(tmp_path, over, why):
    r = run_role(tmp_path, ROLE, "main", dv(tmp_path, **over), env=ENV)
    assert r.returncode != 0 and why in r.stdout + r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "app").exists() and not (tmp_path / "data").exists()


def test_a_reference_with_no_value_is_named_and_nothing_is_written(tmp_path):
    r = run_role(tmp_path, ROLE, "main", dv(tmp_path), env={})
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    for name in ("secret:gateway/key-research", ref("username"), ref("password")):
        assert name in out, out
    assert not (tmp_path / "app").exists() and not (tmp_path / "data").exists()


@pytest.mark.parametrize(
    ("which", "value"),
    [
        ("secret:gateway/key-research", "g" * 31),
        ("secret:gateway/key-research", "has space " + "g" * 30),
        (ref("username"), "bad name"),
        (ref("username"), "-leading"),
        (ref("password"), "short-one"),
        (ref("password"), "has space " + "p" * 20),
        (ref("password"), "q" * 10 + '"' + "q" * 10),
    ],
)
def test_a_malformed_credential_is_refused_and_never_printed(tmp_path, which, value):
    env = {**ENV, env_for(which): value}
    r = run_role(tmp_path, ROLE, "main", dv(tmp_path), env=env)
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert not (tmp_path / "app").exists() and not (tmp_path / "data").exists()
    assert value not in out


def test_the_credentials_are_in_no_output_of_a_run(tmp_path):
    env = {**ENV, **_docker(tmp_path)}
    with Server(users={NAME: PASS}) as front:
        r = run_role_verbose(tmp_path, front, env)
    assert r.returncode == 0, r.stdout + r.stderr
    for secret in (GW_KEY, PASS):
        assert secret not in r.stdout + r.stderr


def run_role_verbose(tmp_path, front, env):
    v = dv(tmp_path, bind=LOOPBACK, port=front.addr[1], start=True)
    return run_role(tmp_path, ROLE, "main", v, env=env, verbose=True)


def test_readiness_credentials_pass_and_name_a_missing_reference(tmp_path):
    ok = run_role(tmp_path, ROLE, "credentials", dv(tmp_path), env=ENV)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    bad = run_role(
        tmp_path,
        ROLE,
        "credentials",
        dv(tmp_path),
        env={k: v for k, v in ENV.items() if "USERNAME" not in k},
    )
    assert bad.returncode != 0 and ref("username") in bad.stdout + bad.stderr


# ----------------------------------------------------------------------------- health


def _docker(tmp_path: Path, health: str = "healthy", running: bool = True) -> dict:
    """A fake docker whose ``compose ps`` lists the service in ``health`` (nothing when it is not
    ``running``)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    rows = json.dumps({"Service": "app", "State": "running", "Health": health}) + "\n"
    rows = rows if running else ""
    log = str(tmp_path / "docker.log")
    body = (
        f"import sys\nopen({log!r}, 'a').write(' '.join(sys.argv[1:]) + chr(10))\n"
        f"if 'ps' in sys.argv:\n    sys.stdout.write({rows!r})\n"
    )
    fake(bindir / "docker", body)
    return {"PATH": f"{bindir}:{os.environ['PATH']}"}


def _health(tmp_path, front, health="healthy", **kw):
    v = dv(tmp_path, bind=LOOPBACK, port=front.addr[1], **kw)
    assert run_role(tmp_path, ROLE, "main", v, env=ENV).returncode == 0  # rendered, not started
    return run_role(tmp_path, ROLE, "health", v, env={**ENV, **_docker(tmp_path, health)})


def test_health_polls_the_unauthenticated_path_and_never_signs_in(tmp_path):
    """A sign-in per poll would count against the product's login limit and could lock the jobs'
    account out: the default health hook reads the container and the health path only."""
    with Server(users={NAME: "another-pass-123"}) as front:  # even a wrong password is not touched
        r = _health(tmp_path, front)
        paths, logins = list(front.paths), front.logins
    assert r.returncode == 0, r.stdout + r.stderr
    assert paths == ["/api/v1/health"] and logins == 0


def test_health_passes_when_the_account_signs_in_and_only_reads(tmp_path):
    with Server(users={NAME: PASS}) as front:
        r = _health(tmp_path, front, health_signin=True)
        paths, logins, registered = list(front.paths), front.logins, front.registered
    assert r.returncode == 0, r.stdout + r.stderr
    assert paths == ["/api/v1/health", "/auth/csrf-token", "/auth/login", "/auth/check"]
    assert logins == 1 and registered == []
    assert PASS not in r.stdout + r.stderr


def test_health_fails_on_a_wrong_password_and_says_401(tmp_path):
    with Server(users={NAME: "another-pass-123"}) as front:
        r = _health(tmp_path, front, health_signin=True)
    assert r.returncode != 0 and "status 401" in r.stdout and "wrong name or password" in r.stdout
    assert PASS not in r.stdout + r.stderr


def test_health_fails_on_an_unknown_account(tmp_path):
    with Server(users={}) as front:
        r = _health(tmp_path, front, health_signin=True)
    assert r.returncode != 0 and "status 401" in r.stdout


@pytest.mark.parametrize("status", [429, 503, 400])
def test_health_names_a_refusal_that_is_not_a_wrong_password(tmp_path, status):
    with Server(users={NAME: PASS}, login_status=status) as front:
        r = _health(tmp_path, front, health_signin=True)
    assert r.returncode != 0 and f"status {status}" in r.stdout


def test_health_fails_when_the_session_is_not_signed_in(tmp_path):
    with Server(users={NAME: PASS}, session_ok=False) as front:
        r = _health(tmp_path, front, health_signin=True)
    assert r.returncode != 0 and "session is not signed in" in r.stdout


@pytest.mark.parametrize(
    "kw",
    [{"health_status": 500}, {"health_body": "not json"}, {"health_body": {"status": "down"}}],
)
def test_health_fails_when_the_health_path_is_not_ok(tmp_path, kw):
    with Server(users={NAME: PASS}, **kw) as front:
        r = _health(tmp_path, front)
    assert r.returncode != 0


def test_health_fails_when_the_container_is_unhealthy(tmp_path):
    with Server(users={NAME: PASS}) as front:
        r = _health(tmp_path, front, health="unhealthy")
    assert r.returncode != 0 and "unhealthy" in r.stdout + r.stderr


# ----------------------------------------------------------------------------- upgrade, data


def test_upgrade_records_a_pinned_newer_target_and_refuses_the_rest(tmp_path):
    v = dv(tmp_path)
    assert run_role(tmp_path, ROLE, "main", v, env=ENV).returncode == 0
    major, minor, patch = (int(x) for x in TAG.split("."))
    newer = f"{REPO}:{major}.{minor}.{patch + 1}@sha256:" + "b" * 64
    same = f"{REPO}:{TAG}@sha256:" + "c" * 64
    for ok in (newer, same):
        r = run_role(tmp_path, ROLE, "upgrade", {**v, P + "target_image": ok}, env=ENV)
        assert r.returncode == 0, r.stdout + r.stderr
    older = (
        f"{REPO}:{major}.{minor}.{max(patch - 1, 0)}@sha256:" + "b" * 64
        if patch
        else (f"{REPO}:{major}.{max(minor - 1, 0)}.9@sha256:" + "b" * 64)
    )
    for bad in (
        f"{REPO}:{major}.{minor}.{patch + 1}",  # not pinned
        f"{REPO}:{major}.{minor}.{patch + 1}@sha256:" + "b" * 63,  # a short digest
        "docker.io/other/app:9.9.9@sha256:" + "b" * 64,  # another repository
        f"{REPO}:latest@sha256:" + "b" * 64,  # not a version
        older,  # the databases cannot go back
    ):
        r = run_role(tmp_path, ROLE, "upgrade", {**v, P + "target_image": bad}, env=ENV)
        assert r.returncode != 0, bad


def test_export_writes_the_data_directory_as_one_archive_and_restore_puts_it_back(tmp_path):
    v = dv(tmp_path)
    assert run_role(tmp_path, ROLE, "main", v, env=ENV).returncode == 0
    data = tmp_path / "data" / "state" / "data"
    (data / "encrypted_databases").mkdir()
    (data / "encrypted_databases" / "ldr_user_x.db").write_bytes(b"opaque")
    (data / "ldr_auth.db").write_bytes(b"registry")
    r = run_role(tmp_path, ROLE, "export", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    archive = tmp_path / "data" / "export" / "research.tar.gz"
    assert archive.is_file()
    import tarfile

    with tarfile.open(archive) as t:
        names = sorted(n.lstrip("./") for n in t.getnames())
    assert "data/ldr_auth.db" in names and "data/encrypted_databases/ldr_user_x.db" in names
    # restore from a copied tree
    src = tmp_path / "copy"
    (src / "data" / "encrypted_databases").mkdir(parents=True)
    (src / "data" / "encrypted_databases" / "ldr_user_y.db").write_bytes(b"restored")
    stopped = {**ENV, **_docker(tmp_path, running=False)}
    # the data directory holds files, so the restore is forced
    over = {**v, P + "restore_source": str(src), P + "restore_force": True}
    r = run_role(tmp_path, ROLE, "restore", over, env=stopped)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (data / "encrypted_databases" / "ldr_user_y.db").read_bytes() == b"restored"
    relative = {**v, P + "restore_source": "relative/dir"}
    bad = run_role(tmp_path, ROLE, "restore", relative, env=stopped)
    assert bad.returncode != 0 and "canonical" in bad.stdout + bad.stderr


def test_backup_names_the_data_root(tmp_path):
    r = run_role(tmp_path, ROLE, "backup", dv(tmp_path), env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    manifest = json.loads((tmp_path / "app" / "backup-manifest.json").read_text())
    assert manifest == {"app": "research", "paths": [str(tmp_path / "data")]}


# ----------------------------------------------------------------------------- search, restore, playbooks


# what the pinned release registers and can ask the open internet (or a server) with, the search
# row's engine aside: a run may be offered none of them unless the site names it
OTHER_ENGINES = {
    *("arxiv", "brave", "elasticsearch", "exa", "github", "google_pse", "gutenberg", "mojeek"),
    *("openalex", "openlibrary", "pubchem", "pubmed", "semantic_scholar", "serpapi", "sofya"),
    *("stackexchange", "tavily", "tinyfish", "wayback", "wikinews", "wikipedia", "zenodo"),
}
# the ones with no agent_enabled setting of their own in that release: "needs a key" keeps them out
UNSWITCHED = {"gutenberg", "openlibrary", "pubchem", "stackexchange", "zenodo"}


def _engine_switches(tmp_path, **kw) -> tuple[dict, dict, dict]:
    """The container's environment, the engines' agent switches in it and the env_file's
    "needs a key" switches, by engine."""
    r = run_role(tmp_path, ROLE, "main", dv(tmp_path, **kw), env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    env = compose(tmp_path)["services"]["app"]["environment"]
    stored = (tmp_path / "app" / "secrets" / "app.env").read_text()
    lines = dict(x.split("=", 1) for x in stored.splitlines() if "=" in x)

    def by_engine(source, end):
        head = "LDR_SEARCH_ENGINE_WEB_"
        return {
            k[len(head) : -len(end)].lower(): v.strip("'")
            for k, v in source.items()
            if k.startswith(head) and k.endswith(end)
        }

    return env, by_engine(env, "_AGENT_ENABLED"), by_engine(lines, "_REQUIRES_API_KEY")


def test_the_egress_scope_follows_the_metasearch_service_and_is_locked(tmp_path):
    """The primary engine is the product's own setting (search.tool), not implied by the instance
    URL: the env selects the search row's engine (its impl). The scope is adaptive: that engine is a
    public one, so a run reads public pages and public collections and is refused private addresses
    and private collections. strict is the wrong way round: it refuses every public page and every
    collection, and its policy lets a private address through."""
    env, _, _ = _engine_switches(tmp_path)
    assert env["LDR_SEARCH_TOOL"] == SEARCH_ENGINE
    assert env["LDR_POLICY_EGRESS_SCOPE"] == "adaptive"


@pytest.mark.parametrize(("over", "seconds"), [({}, "5"), ({"search_delay_s": 0}, "0")])
def test_the_searches_are_spaced_by_the_products_own_setting(tmp_path, over, seconds):
    """A burst of searches gets the metasearch service's engines to refuse it, for every caller. The
    setting is the selected engine's, by the product's name for it."""
    env, _, _ = _engine_switches(tmp_path, **over)
    head = f"LDR_SEARCH_ENGINE_WEB_{SEARCH_ENGINE.upper()}_DEFAULT_PARAMS_"
    assert env[head + "DELAY_BETWEEN_REQUESTS"] == seconds
    assert env[head + "INSTANCE_URL"].startswith("http://")  # beside it, not instead of it


def test_no_other_engine_is_offered_by_default(tmp_path):
    """The adaptive scope lets the agent have every public engine, so each one is switched off."""
    env, agent, needs_key = _engine_switches(tmp_path)
    assert agent == dict.fromkeys(OTHER_ENGINES, "false")  # the selected engine has no switch here
    assert needs_key == dict.fromkeys(UNSWITCHED, "true")
    auto = {k: v for k, v in env.items() if k.endswith("_USE_IN_AUTO_SEARCH")}
    assert len(auto) == 7 and set(auto.values()) == {"false"}


def test_the_engines_the_site_names_stay_on_as_tools_and_no_other(tmp_path):
    named = ["github", "arxiv", "stackexchange"]
    env, agent, needs_key = _engine_switches(tmp_path, agent_engines=named)
    assert {e for e, v in agent.items() if v == "true"} == set(named)
    assert {e for e, v in agent.items() if v == "false"} == OTHER_ENGINES - set(named)
    # github works without a key, which the product must be told; an engine that is on is not
    # told that it needs one
    assert needs_key == {"github": "false", **dict.fromkeys(UNSWITCHED - set(named), "true")}
    # the scope and the automatic choice do not depend on it
    assert env["LDR_POLICY_EGRESS_SCOPE"] == "adaptive"
    assert env["LDR_SEARCH_ENGINE_WEB_GITHUB_USE_IN_AUTO_SEARCH"] == "false"


def _restore_fixture(tmp_path):
    v = dv(tmp_path)
    assert run_role(tmp_path, ROLE, "main", v, env=ENV).returncode == 0
    src = tmp_path / "copy"
    (src / "data").mkdir(parents=True)
    (src / "data" / "ldr_auth.db").write_bytes(b"restored")
    return {**v, P + "restore_source": str(src)}, tmp_path / "data" / "state" / "data"


def test_restore_refuses_a_running_container(tmp_path):
    v, data = _restore_fixture(tmp_path)
    r = run_role(tmp_path, ROLE, "restore", v, env={**ENV, **_docker(tmp_path)})
    assert r.returncode != 0 and "is running" in r.stdout
    assert not (data / "ldr_auth.db").exists()  # nothing was copied


def test_restore_refuses_a_data_directory_that_holds_data_unless_forced(tmp_path):
    v, data = _restore_fixture(tmp_path)
    (data / "ldr_auth.db").write_bytes(b"live")
    stopped = {**ENV, **_docker(tmp_path, running=False)}
    r = run_role(tmp_path, ROLE, "restore", v, env=stopped)
    assert r.returncode != 0 and "research_restore_force" in r.stdout
    assert (data / "ldr_auth.db").read_bytes() == b"live"
    assert not (tmp_path / "data" / "export" / "research.tar.gz").exists()
    # forced: the current state is exported first, then the copy goes in
    r = run_role(tmp_path, ROLE, "restore", {**v, P + "restore_force": True}, env=stopped)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "data" / "export" / "research.tar.gz").is_file()
    assert (data / "ldr_auth.db").read_bytes() == b"restored"


def test_restore_into_an_empty_data_directory_needs_no_force(tmp_path):
    v, data = _restore_fixture(tmp_path)
    r = run_role(tmp_path, ROLE, "restore", v, env={**ENV, **_docker(tmp_path, running=False)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert (data / "ldr_auth.db").read_bytes() == b"restored"


@pytest.mark.static
def test_remove_and_upgrade_stop_the_container_before_they_export():
    for name, stop in (("remove", "down"), ("upgrade", "stop")):
        doc = yaml.safe_load((ROLE_DIR.parents[1] / "playbooks" / f"{name}.yml").read_text())
        tasks = doc[0]["tasks"]
        stops = [
            i
            for i, t in enumerate(tasks)
            if "ansible.builtin.command" in t and stop in t["ansible.builtin.command"]["argv"]
        ]
        exports = [
            i
            for i, t in enumerate(tasks)
            if (t.get("ansible.builtin.include_role") or {}).get("tasks_from") == "export"
        ]
        assert stops and exports and stops[0] < exports[0], name
