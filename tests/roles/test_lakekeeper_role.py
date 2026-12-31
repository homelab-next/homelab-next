# SPDX-License-Identifier: Apache-2.0
"""The lakekeeper role (modules/lakekeeper), run on localhost against fakes (CI is unprivileged).

* main renders the compose project (the database and the catalog, both pinned by digest) with no
  secret in it, the credentials only in the 0600 env_files, and a second run is ``changed=0``;
* a malformed input, or a malformed or UNSET credential, is refused before anything is rendered,
  naming the ``secret:`` reference;
* started, the order is: database healthy, migration only when the binary says the database is
  behind, then the catalog; the catalog is bootstrapped once and the warehouse created once, with
  the bucket ROOT as its base (no key prefix), an access-key credential, remote signing and soft
  deletes; a warehouse that exists with another base is refused, never changed;
* the backup hook dumps and lists, and the restore refuses a source that is not what the listing says.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import pwd
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import ClassVar

import pytest
import yaml
from rolerun import fake, first_run, run_role, tree

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "lakekeeper" / "roles" / "lakekeeper")
USER = pwd.getpwuid(os.getuid()).pw_name
LOOPBACK = socket.gethostbyname("localhost")  # the stand-in API's address: by resolution
GUEST = LOOPBACK  # the address the ports are published on
# built at run time from short pieces: nothing here looks like a key to a secret scanner
KEY_ID = "GK" + "ab12" * 6
KEY_SECRET = "c0de" * 16
DB_PW = "-".join(["dbpw", "x1y2z3"] * 4)
ENC_KEY = "-".join(["enc", "q9w8e7"] * 6)
SECRETS = {
    "HNX_SECRET_LAKEKEEPER_PG_PASSWORD": DB_PW,
    "HNX_SECRET_LAKEKEEPER_ENCRYPTION_KEY": ENC_KEY,
    "HNX_SECRET_LAKEKEEPER_S3_ACCESS_KEY": KEY_ID,
    "HNX_SECRET_LAKEKEEPER_S3_SECRET_KEY": KEY_SECRET,
}


def role_vars(tmp: Path, **kw) -> dict:
    # the object store's address comes from a registry row, as in a lab (no URL is written here)
    (tmp / "registry.yml").write_text(
        yaml.safe_dump(
            {
                "services": {
                    "object-store": {
                        "capability": "object-store",
                        "host": "store.example.internal",
                        "port": 3900,
                        "scheme": "http",
                    }
                }
            }
        )
    )
    v = {
        "lakekeeper_logical_id": "lake-catalog",
        "ansible_host": GUEST,
        "lakekeeper_dir": str(tmp / "app"),
        "lakekeeper_data_root": str(tmp / "data"),
        "lakekeeper_export_dir": str(tmp / "export"),
        "lakekeeper_owner": USER,
        "lakekeeper_group": pwd.getpwuid(os.getuid()).pw_name,
        # the database's directories are chowned to its user: an unprivileged run can only give them
        # to itself; the catalog's user owns no directory
        "lakekeeper_db_uid": os.getuid(),
        "lakekeeper_db_gid": os.getgid(),
        "lakekeeper_uid": os.getuid() + 1,
        "lakekeeper_gid": os.getgid() + 1,
        "hnx_registry_file": str(tmp / "registry.yml"),
        "lakekeeper_start": False,
        "lakekeeper_validate_with_docker": False,
    }
    v.update(kw)
    return v


def _store_url(tmp: Path) -> str:
    row = yaml.safe_load((tmp / "registry.yml").read_text())["services"]["object-store"]
    return f"{row['scheme']}://{row['host']}:{row['port']}"


# ----------------------------------------------------------------------------- render


def _first_main_renders_both_containers_pinned_with_no_secret_in_the_compose_file(tmp_path):
    v = role_vars(tmp_path)
    return {"role": ROLE, "tasks_from": "main", "extra_vars": v, "env": SECRETS, "setup": {"v": v}}


@first_run(_first_main_renders_both_containers_pinned_with_no_secret_in_the_compose_file)
def test_main_renders_both_containers_pinned_with_no_secret_in_the_compose_file(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "app" / "docker-compose.yml").read_text()
    svcs = yaml.safe_load(text)["services"]
    assert sorted(svcs) == ["lakekeeper", "postgres"]
    assert "sha256:44c71546537d905e6b0a4c4e0b754998e0f8c65b6eab0b7b3c40849082dfb628" in text
    assert "sha256:7958605b474b3d264a969cb3a123d6aa00ad1e1fe9da8a69984dabb704d93317" in text
    assert svcs["lakekeeper"]["command"] == ["serve"]
    assert svcs["lakekeeper"]["environment"] == {"RUST_LOG": "warn"}  # no sign-in by default
    assert "OPENID" not in text
    assert svcs["lakekeeper"]["ports"] == [GUEST + ":8181:8181"]  # the guest's address, never all
    assert "ports" not in svcs["postgres"]  # the database is on the project's own network only
    assert svcs["lakekeeper"]["depends_on"] == {"postgres": {"condition": "service_healthy"}}
    # PostgreSQL 17 keeps its cluster at the data directory itself
    assert any(x.endswith(":/var/lib/postgresql/data") for x in svcs["postgres"]["volumes"])
    for secret in (DB_PW, ENC_KEY, KEY_SECRET):
        assert secret not in text
    senv = (tmp_path / "app" / "secrets" / "lakekeeper.env").read_text()
    assert "LAKEKEEPER__PG_ENCRYPTION_KEY=" in senv and "LAKEKEEPER__PG_DATABASE_URL_WRITE=" in senv
    assert (
        KEY_SECRET not in senv
    )  # the object store key goes to the warehouse (the API), not a file
    assert "POSTGRES_PASSWORD=" in (tmp_path / "app" / "secrets" / "postgres.env").read_text()
    assert oct((tmp_path / "data" / "pgdata").stat().st_mode & 0o777) == "0o700"
    again = run_role(tmp_path, ROLE, "main", v, env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    # https is off by default: no third container, neither service gains a key, no file of it
    assert sorted(svcs["lakekeeper"]) == ["cap_drop", "command", "depends_on", "env_file",
        "environment", "healthcheck", "image", "logging", "mem_limit", "ports", "restart",
        "security_opt", "user"]  # fmt: skip
    assert (
        not (tmp_path / "app" / "tls").exists()
        and not (tmp_path / "app" / "tls-front.conf").exists()
    )


def _first_main_refuses_bad_inputs_and_credentials(tmp_path, over, env):
    return {"role": ROLE, "tasks_from": "main", "extra_vars": role_vars(tmp_path, **over),
            "env": {**SECRETS, **env}}  # fmt: skip


@pytest.mark.parametrize(
    "over, env",
    [
        ({"lakekeeper_image": "quay.io/lakekeeper/catalog:latest"}, {}),
        ({"lakekeeper_image": "quay.io/lakekeeper/catalog:v0.15.3"}, {}),
        ({"lakekeeper_bind": "0.0.0.0"}, {}),
        ({"lakekeeper_bind": "lake.example.internal"}, {}),
        ({"lakekeeper_port": 0}, {}),
        ({"lakekeeper_warehouse_name": "Bad Name"}, {}),
        ({"lakekeeper_bucket": "B"}, {}),
        ({"lakekeeper_soft_delete_seconds": 60}, {}),
        ({"lakekeeper_s3_url": "store.example.internal"}, {}),
        ({"lakekeeper_uid": 0}, {}),
        ({"lakekeeper_uid": 61061, "lakekeeper_db_uid": 61061}, {}),
        ({"lakekeeper_access_key_ref": "secret:lakekeeper/pg-password"}, {}),
        ({}, {"HNX_SECRET_LAKEKEEPER_PG_PASSWORD": "short"}),
        # a character a connection URL would read as syntax
        ({}, {"HNX_SECRET_LAKEKEEPER_PG_PASSWORD": "p@" + "a" * 30}),
        # the encryption key is not the database password
        ({}, {"HNX_SECRET_LAKEKEEPER_ENCRYPTION_KEY": DB_PW}),
        ({}, {"HNX_SECRET_LAKEKEEPER_S3_SECRET_KEY": "short"}),
        ({}, {"HNX_SECRET_LAKEKEEPER_S3_ACCESS_KEY": "not-a-key"}),
    ],
)
@first_run(_first_main_refuses_bad_inputs_and_credentials)
def test_main_refuses_bad_inputs_and_credentials(first, over, env):
    r, tmp_path = first
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def _first_main_refuses_an_unset_secret_naming_its_reference(tmp_path):
    return {"role": ROLE, "tasks_from": "main", "extra_vars": role_vars(tmp_path), "env": {}}


@first_run(_first_main_refuses_an_unset_secret_naming_its_reference)
def test_main_refuses_an_unset_secret_naming_its_reference(first):
    r, tmp_path = first
    assert r.returncode != 0
    assert "secret:lakekeeper/pg-password" in r.stdout + r.stderr
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


# ----------------------------------------------------------------------------- start, migrate, bootstrap


class _Api(http.server.ThreadingHTTPServer):
    """A stand-in for the catalog's own API: health, info, bootstrap and the warehouse calls."""

    def __init__(self, bootstrapped=False, warehouses=None):
        super().__init__((LOOPBACK, 0), _Handler)
        self.bootstrapped, self.warehouses, self.calls = bootstrapped, list(warehouses or []), []
        # set: the token every catalog call must carry; forms: what the token endpoint was sent
        self.token, self.forms = None, []


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, doc=None):
        raw = json.dumps(doc).encode() if doc is not None else b""
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(raw)

    def _signed_in(self):
        """A catalog with a sign-in takes only the token its provider issued (``/health`` is open)."""
        want = self.server.token and f"Bearer {self.server.token}"
        if not want or self.path == "/health" or self.headers.get("Authorization") == want:
            return True
        self._send(401)
        return False

    def do_GET(self):
        self.server.calls.append(("GET", self.path, None))
        if not self._signed_in():
            return None
        if self.path == "/health":
            ok = [{"name": "read_pool", "status": "ok"}, {"name": "write_pool", "status": "ok"}]
            return self._send(200, {"health": "ok", "services": {"catalog": ok, "secrets": ok}})
        if self.path == "/management/v1/info":
            return self._send(200, {"bootstrapped": self.server.bootstrapped})
        if self.path == "/management/v1/warehouse":
            return self._send(200, {"warehouses": self.server.warehouses})
        self._send(404)

    def do_POST(self):
        if self.path == "/token":
            raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
            self.server.forms.append(dict(urllib.parse.parse_qsl(raw)))
            return self._send(200, {"access_token": ISSUED, "expires_in": 300})
        if not self._signed_in():
            return None
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"null")
        self.server.calls.append(("POST", self.path, body))
        if self.path == "/management/v1/bootstrap":
            self.server.bootstrapped = True
            return self._send(204)
        if self.path == "/management/v1/warehouse":
            p = body["storage-profile"]
            self.server.warehouses.append({"name": body["warehouse-name"], "storage-profile": {
                **p, "key-prefix": None, "endpoint": p["endpoint"] + "/"},
                "delete-profile": body["delete-profile"]})  # fmt: skip
            return self._send(201, {"warehouse-id": "w1"})
        self._send(404)


def _docker(tmp: Path, migrated: bool) -> dict:
    """A docker that logs every call; `wait-for-db` answers 0 (migrated) or 1 (behind)."""
    bindir = tmp / "dbin"
    bindir.mkdir(exist_ok=True)
    log = tmp / "docker.log"
    fake(
        bindir / "docker",
        "import sys\n"
        f"open({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        f"sys.exit(0 if ('wait-for-db' not in sys.argv or {migrated!r}) else 1)\n",
    )
    return {"PATH": f"{bindir}:{os.environ['PATH']}"}


def _started(tmp_path, migrated, api, **kw):
    t = threading.Thread(target=api.serve_forever, daemon=True)
    t.start()
    v = role_vars(tmp_path, lakekeeper_start=True, lakekeeper_bind=LOOPBACK,
                  lakekeeper_port=api.server_address[1], **kw)  # fmt: skip
    env = {**SECRETS, **_docker(tmp_path, migrated)}
    try:
        return run_role(tmp_path, ROLE, "main", v, env=env), v, env
    finally:
        api.shutdown()


def _sequence(tmp_path):
    return [
        line.split(" ", 4)[-1] if " compose " in f" {line}" else line
        for line in (tmp_path / "docker.log").read_text().splitlines()
    ]


def test_a_database_that_is_behind_is_migrated_before_the_catalog_starts_and_the_warehouse_is_made(
    tmp_path,
):
    api = _Api()
    r, _v, _env = _started(tmp_path, migrated=False, api=api)
    assert r.returncode == 0, r.stdout + r.stderr
    log = (tmp_path / "docker.log").read_text().splitlines()
    idx = {k: next(i for i, line in enumerate(log) if k in line)
           for k in ("up -d --wait postgres", "wait-for-db", " migrate", "up -d --remove-orphans")}  # fmt: skip
    assert (
        idx["up -d --wait postgres"]
        < idx["wait-for-db"]
        < idx[" migrate"]
        < idx["up -d --remove-orphans"]
    )
    posts = [(p, b) for m, p, b in api.calls if m == "POST"]
    assert [p for p, _ in posts] == ["/management/v1/bootstrap", "/management/v1/warehouse"]
    assert posts[0][1] == {"accept-terms-of-use": True}
    wh = posts[1][1]
    prof = wh["storage-profile"]
    # the BUCKET ROOT is the base: no key prefix, so every existing table location is inside it
    assert wh["warehouse-name"] == "lake" and prof["bucket"] == "iceberg-warehouse"
    assert "key-prefix" not in prof
    assert prof["endpoint"] == _store_url(tmp_path)
    assert prof["path-style-access"] is True
    assert prof["sts-enabled"] is False and prof["remote-signing-enabled"] is True
    assert wh["storage-credential"]["credential-type"] == "access-key"
    assert (
        wh["delete-profile"]["type"] == "soft"
        and wh["delete-profile"]["expiration-seconds"] >= 86400
    )


def test_a_migrated_database_is_not_migrated_again_and_a_made_warehouse_is_not_made_again(tmp_path):
    api = _Api()
    r, v, env = _started(tmp_path, migrated=True, api=api)
    assert r.returncode == 0, r.stdout + r.stderr
    assert " migrate" not in (tmp_path / "docker.log").read_text()
    # second converge against what the first one made: no write at all
    api.calls.clear()
    t = threading.Thread(target=api.serve_forever, daemon=True)
    t.start()
    try:
        again = run_role(tmp_path, ROLE, "main", v, env=env)
    finally:
        api.shutdown()
    assert again.returncode == 0, again.stdout + again.stderr
    assert [c for c in api.calls if c[0] == "POST"] == []


def test_a_warehouse_with_a_key_prefix_is_refused_and_left_as_it_is(tmp_path):
    role_vars(tmp_path)  # writes the registry the object store's address is read from
    wrong = {"name": "lake", "storage-profile": {
        "type": "s3", "bucket": "iceberg-warehouse", "key-prefix": "warehouse", "region": "garage",
        "endpoint": _store_url(tmp_path) + "/", "path-style-access": True, "sts-enabled": False,
        "remote-signing-enabled": True}, "delete-profile": {"type": "soft"}}  # fmt: skip
    api = _Api(bootstrapped=True, warehouses=[wrong])
    r, _v, _env = _started(tmp_path, migrated=True, api=api)
    assert r.returncode != 0
    assert "differs from the module's settings" in r.stdout + r.stderr
    assert [c for c in api.calls if c[0] == "POST"] == []  # nothing was changed


def _dry_run(tmp_path, api=None):
    """The whole role under --check, against ``api`` or (None) a port nothing listens on."""
    with socket.socket() as free:
        free.bind((LOOPBACK, 0))
        port = free.getsockname()[1]
    if api:
        threading.Thread(target=api.serve_forever, daemon=True).start()
        port = api.server_address[1]
    v = role_vars(tmp_path, lakekeeper_start=True, lakekeeper_bind=LOOPBACK, lakekeeper_port=port)
    env = {**SECRETS, **_docker(tmp_path, True)}
    try:
        return run_role(tmp_path, ROLE, "main", v, env=env, check=True)
    finally:
        if api:
            api.shutdown()


def test_a_dry_run_of_a_first_install_ends_with_no_catalog_to_ask(tmp_path):
    r = _dry_run(tmp_path)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    assert "Bootstrap the catalog (once)" in r.stdout
    assert "needs a migration was not looked at" in r.stdout


def test_a_dry_run_reads_the_running_catalog_and_writes_nothing(tmp_path):
    api = _Api()
    r = _dry_run(tmp_path, api)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    assert [path for _, path, _ in api.calls] == [
        "/management/v1/info",
        "/management/v1/warehouse",
        "/management/v1/warehouse",
    ]
    assert [c for c in api.calls if c[0] == "POST"] == []


def test_a_dry_run_still_refuses_a_warehouse_that_differs(tmp_path):
    api = _Api(bootstrapped=True, warehouses=[{"name": "lake", "storage-profile": {"type": "gcs"}}])
    r = _dry_run(tmp_path, api)
    assert r.returncode != 0
    assert "differs from the module's settings" in r.stdout + r.stderr


# ----------------------------------------------------------------------------- sign-in

ISSUED = "-".join(["t0ken"] * 4)
CLIENT_VALUE = "v" * 24


def _sign_in(api) -> dict:
    url = f"http://{LOOPBACK}:{api.server_address[1]}"
    return {
        "lakekeeper_openid_provider_uri": url + "/realms/lab",
        "lakekeeper_openid_audience": "lake-catalog",
        "lakekeeper_token_url": url + "/token",
        "lakekeeper_client_id": "lake-admin",
        "lakekeeper_client_secret_ref": "secret:lakekeeper/client-secret",
    }


def _signed_run(tmp_path, api, tasks_from, v):
    env = {**SECRETS, "HNX_SECRET_LAKEKEEPER_CLIENT_SECRET": CLIENT_VALUE}
    env.update(_docker(tmp_path, True))
    fake(
        tmp_path / "dbin" / "docker",
        "import json, sys\n"
        "if 'ps' in sys.argv:\n"
        "    print(json.dumps([{'Service': s, 'State': 'running', 'Health': 'healthy'}\n"
        "                      for s in ('postgres', 'lakekeeper')]))\n",
    )
    t = threading.Thread(target=api.serve_forever, daemon=True)
    t.start()
    try:
        return run_role(tmp_path, ROLE, tasks_from, v, env=env)
    finally:
        api.shutdown()


def test_with_a_provider_the_catalog_gets_it_and_the_roles_own_calls_carry_a_token(tmp_path):
    api = _Api()
    api.token = ISSUED
    v = role_vars(tmp_path, lakekeeper_start=True, lakekeeper_bind=LOOPBACK,
                  lakekeeper_port=api.server_address[1], **_sign_in(api))  # fmt: skip
    r = _signed_run(tmp_path, api, "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert [p for m, p, _ in api.calls if m == "POST"] == [
        "/management/v1/bootstrap",
        "/management/v1/warehouse",
    ]
    assert api.forms == [{"grant_type": "client_credentials", "client_id": "lake-admin",
                          "client_secret": CLIENT_VALUE}]  # fmt: skip
    svc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"]
    env = svc["lakekeeper"]["environment"]
    assert env["LAKEKEEPER__OPENID_PROVIDER_URI"] == v["lakekeeper_openid_provider_uri"]
    assert env["LAKEKEEPER__OPENID_AUDIENCE"] == "lake-catalog"
    for f in (tmp_path / "app", tmp_path / "data"):
        for p in f.rglob("*"):
            if p.is_file():
                assert CLIENT_VALUE.encode() not in p.read_bytes(), p
    assert CLIENT_VALUE not in r.stdout + r.stderr and ISSUED not in r.stdout + r.stderr


@pytest.mark.parametrize("anonymous_answered", [False, True])
def test_health_fails_when_a_catalog_with_a_sign_in_answers_a_stranger(
    tmp_path, anonymous_answered
):
    role_vars(tmp_path)  # writes the registry the object store's address is read from
    made = {"name": "lake", "storage-profile": {
        "type": "s3", "bucket": "iceberg-warehouse", "key-prefix": None, "region": "garage",
        "endpoint": _store_url(tmp_path) + "/", "path-style-access": True, "sts-enabled": False,
        "remote-signing-enabled": True}, "delete-profile": {"type": "soft"}}  # fmt: skip
    api = _Api(bootstrapped=True, warehouses=[made])
    api.token = None if anonymous_answered else ISSUED
    v = role_vars(tmp_path, lakekeeper_bind=LOOPBACK, lakekeeper_port=api.server_address[1],
                  **_sign_in(api))  # fmt: skip
    r = _signed_run(tmp_path, api, "health", v)
    if anonymous_answered:
        assert r.returncode != 0
        assert "was not refused with 401" in r.stdout + r.stderr
    else:
        assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "missing",
    [
        "lakekeeper_openid_audience",
        "lakekeeper_token_url",
        "lakekeeper_client_id",
        "lakekeeper_client_secret_ref",
    ],
)
def test_a_provider_without_the_rest_of_the_sign_in_is_refused(tmp_path, missing):
    api = _Api()
    api.server_close()
    over = {**_sign_in(api), missing: ""}
    env = {**SECRETS, "HNX_SECRET_LAKEKEEPER_CLIENT_SECRET": CLIENT_VALUE}
    r = run_role(tmp_path, ROLE, "main", role_vars(tmp_path, **over), env=env)
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


# ----------------------------------------------------------------------------- https

TLS_ENV = "HNX_SECRET_LAKEKEEPER_TLS_"
UPSTREAM = "lakekeeper:8181"  # the catalog's service name in the compose project


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> dict:
    """A throwaway self-signed certificate for the stand-in's address, made at run time."""
    d = tmp_path_factory.mktemp("pki")
    out = {}
    for name in ("cert", "other"):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", f"/CN={name}", "-addext", f"subjectAltName=IP:{LOOPBACK}",
                        "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
                        "-keyout", str(d / f"{name}.key"), "-out", str(d / f"{name}.pem")],
                       check=True, capture_output=True)  # fmt: skip
        out[name], out[name + "_key"] = d / f"{name}.pem", d / f"{name}.key"
    return out


def _tls_env(pki, cert="cert") -> dict:
    return {
        TLS_ENV + "CERT": pki[cert].read_text(),
        TLS_ENV + "KEY": pki[cert + "_key"].read_text(),
        TLS_ENV + "CA": pki[cert].read_text(),
    }


def _https(**kw) -> dict:
    return {
        "lakekeeper_tls_cert_ref": "secret:lakekeeper/tls-cert",
        "lakekeeper_tls_key_ref": "secret:lakekeeper/tls-key",
        "lakekeeper_tls_ca_ref": "secret:lakekeeper/tls-ca",
        # an unprivileged run can only give the files to its own group
        "lakekeeper_tls_gid": os.getgid(),
        "lakekeeper_tls_uid": 61062,
        **kw,
    }


@pytest.mark.requires_tool("openssl")
@pytest.mark.parametrize("plain", [True, False])
def test_with_a_certificate_a_third_container_ends_tls_and_the_plain_port_can_be_closed(
    tmp_path, pki, plain
):
    v = role_vars(tmp_path, **_https(lakekeeper_plain_published=plain))
    env = {**SECRETS, **_tls_env(pki)}
    r = run_role(tmp_path, ROLE, "main", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    app = tmp_path / "app"
    svcs = yaml.safe_load((app / "docker-compose.yml").read_text())["services"]
    assert sorted(svcs) == ["lakekeeper", "postgres", "tls"]
    assert svcs["lakekeeper"].get("ports") == ([GUEST + ":8181:8181"] if plain else None)
    front = svcs["tls"]
    assert front["ports"] == [GUEST + ":8444:8443"]
    assert front["read_only"] is True and front["cap_drop"] == ["ALL"]
    assert front["security_opt"] == ["no-new-privileges:true"] and "cap_add" not in front
    assert front["user"] == f"61062:{os.getgid()}" and front["mem_limit"] == "64m"
    assert "20FB" in front["healthcheck"]["test"][-1]
    *binds, scratch = front["volumes"]
    assert all(x.endswith(":ro") for x in binds) and scratch["target"] == "/tmp"

    conf = (app / "tls-front.conf").read_text()
    for line in (
        "listen 8443 ssl;",
        "ssl_protocols TLSv1.2 TLSv1.3;",
        "access_log off;",
        "client_max_body_size 0;",
        "proxy_request_buffering off;",
        "proxy_buffering off;",
        "proxy_pass $catalog;",  # no path of its own: the request's goes as sent
        f"set $catalog http://{UPSTREAM};",
        "proxy_set_header Host $http_host;",
        "proxy_set_header X-Forwarded-Host $http_host;",
        "proxy_set_header X-Forwarded-Proto https;",
        "proxy_set_header X-Forwarded-Port 8444;",
    ):
        assert line in conf, line
    key = app / "tls" / "server.key"
    assert key.read_text().strip() == pki["cert_key"].read_text().strip()
    assert oct(key.stat().st_mode & 0o777) == "0o440"
    assert pki["cert_key"].read_text().split()[-4] not in r.stdout + r.stderr
    # the key is not in the data root, which the backup takes whole
    assert not list((tmp_path / "data").rglob("*.key"))
    again = run_role(tmp_path, ROLE, "main", v, env=env)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


@pytest.mark.parametrize(
    "over",
    [
        {"lakekeeper_tls_cert_ref": "secret:lakekeeper/tls-cert"},
        {"lakekeeper_tls_key_ref": "secret:lakekeeper/tls-key"},
        {"lakekeeper_plain_published": False},
        _https(lakekeeper_tls_port=8181),
        _https(lakekeeper_tls_key_ref="secret:lakekeeper/tls-cert"),
        _https(lakekeeper_tls_cert_ref="not-a-reference"),
        _https(lakekeeper_tls_url=f"http://lake.example.com:{8444}"),
        _https(lakekeeper_tls_image="docker.io/nginxinc/nginx-unprivileged:alpine"),
    ],
)
def test_https_settings_that_do_not_fit_are_refused(tmp_path, over):
    r = run_role(tmp_path, ROLE, "main", role_vars(tmp_path, **over), env=SECRETS)
    assert r.returncode != 0, r.stdout
    assert "lakekeeper: https takes both" in r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def test_a_certificate_that_is_not_pem_is_refused(tmp_path):
    env = {**SECRETS, TLS_ENV + "CERT": "no", TLS_ENV + "KEY": "no", TLS_ENV + "CA": "no"}
    r = run_role(tmp_path, ROLE, "main", role_vars(tmp_path, **_https()), env=env)
    assert r.returncode != 0 and "must be a PEM" in r.stdout, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def _serve(api, pki=None):
    """Start a stand-in (over TLS with ``pki``: what the front would show of the catalog)."""
    if pki:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(pki["cert"], pki["cert_key"])
        api.socket = ctx.wrap_socket(api.socket, server_side=True)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    return api.server_address[1]


@pytest.mark.requires_tool("openssl")
def test_https_only_the_roles_own_calls_use_https_and_a_new_certificate_restarts_only_the_front(
    tmp_path, pki
):
    api = _Api()
    api.token = ISSUED
    plain = _Api()  # the token endpoint
    idp = _serve(plain)
    port = _serve(api, pki)
    v = role_vars(tmp_path, lakekeeper_start=True, lakekeeper_bind=LOOPBACK,
                  **_https(lakekeeper_tls_port=port, lakekeeper_plain_published=False),
                  **{**_sign_in(plain), "lakekeeper_token_url": f"http://{LOOPBACK}:{idp}/token"})  # fmt: skip
    env = {**SECRETS, "HNX_SECRET_LAKEKEEPER_CLIENT_SECRET": CLIENT_VALUE, **_tls_env(pki),
           **_docker(tmp_path, True)}  # fmt: skip
    log = tmp_path / "docker.log"

    def restarts():
        return [x for x in log.read_text().splitlines() if " restart " in f"{x} "]

    try:
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        assert [p for m, p, _ in api.calls if m == "POST"] == [
            "/management/v1/bootstrap",
            "/management/v1/warehouse",
        ]
        assert [x.split(" restart ")[1] for x in restarts()] == ["tls"]
        log.write_text("")
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        assert restarts() == []
        # a changed key file (the front reads it at its start only)
        (tmp_path / "app" / "tls" / "server.key").chmod(0o600)
        (tmp_path / "app" / "tls" / "server.key").write_text("old")
        r = run_role(tmp_path, ROLE, "main", v, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        assert [x.split(" restart ")[1] for x in restarts()] == ["tls"]
    finally:
        api.shutdown()
        plain.shutdown()


@pytest.mark.requires_tool("openssl")
@pytest.mark.parametrize(
    "plain_published, trusted", [(True, "cert"), (False, "cert"), (True, "other")]
)
def test_health_asks_over_https_with_the_ca_and_over_the_plain_port_while_it_is_published(
    tmp_path, pki, plain_published, trusted
):
    role_vars(tmp_path)  # writes the registry the object store's address is read from
    made = {"name": "lake", "storage-profile": {
        "type": "s3", "bucket": "iceberg-warehouse", "key-prefix": None, "region": "garage",
        "endpoint": _store_url(tmp_path) + "/", "path-style-access": True, "sts-enabled": False,
        "remote-signing-enabled": True}, "delete-profile": {"type": "soft"}}  # fmt: skip
    api, front = _Api(True, [made]), _Api(True, [made])
    port, tls_port = _serve(api), _serve(front, pki)
    v = role_vars(tmp_path, lakekeeper_bind=LOOPBACK, lakekeeper_port=port,
                  **_https(lakekeeper_tls_port=tls_port, lakekeeper_plain_published=plain_published))  # fmt: skip
    env = {**SECRETS, **_tls_env(pki), **_docker(tmp_path, True)}
    fake(
        tmp_path / "dbin" / "docker",
        "import json, sys\n"
        "if 'ps' in sys.argv:\n"
        "    print(json.dumps([{'Service': s, 'State': 'running', 'Health': 'healthy'}\n"
        "                      for s in ('postgres', 'lakekeeper', 'tls')]))\n",
    )
    try:
        assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
        # the CA the health check trusts is the one in the project directory
        (tmp_path / "app" / "tls" / "ca.pem").write_text(pki[trusted].read_text())
        r = run_role(tmp_path, ROLE, "health", v, env=env)
    finally:
        api.shutdown()
        front.shutdown()
    if trusted == "other":
        assert r.returncode != 0 and "CERTIFICATE_VERIFY_FAILED" in r.stdout, r.stdout
        return
    assert r.returncode == 0, r.stdout + r.stderr
    over_https = [p for _, p, _ in front.calls]
    over_http = [p for _, p, _ in api.calls]
    if plain_published:
        assert over_https == ["/health"] and "/management/v1/warehouse" in over_http
    else:
        assert over_http == [] and "/management/v1/warehouse" in over_https
        assert over_https.count("/health") == 2


def test_a_dry_run_of_a_first_install_with_https_ends(tmp_path, pki):
    with socket.socket() as free:
        free.bind((LOOPBACK, 0))
        port = free.getsockname()[1]
    v = role_vars(tmp_path, lakekeeper_start=True, lakekeeper_bind=LOOPBACK,
                  **_https(lakekeeper_tls_port=port, lakekeeper_plain_published=False))  # fmt: skip
    env = {**SECRETS, **_tls_env(pki), **_docker(tmp_path, True)}
    r = run_role(tmp_path, ROLE, "main", v, env=env, check=True)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    assert not (tmp_path / "app" / "tls").exists()


class _Echo(http.server.BaseHTTPRequestHandler):
    """The catalog behind the front: it keeps what arrived."""

    protocol_version = "HTTP/1.1"
    seen: ClassVar[list] = []

    def log_message(self, *a):
        pass

    def do_DELETE(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        _Echo.seen.append((self.command, self.path, dict(self.headers), body))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_POST = do_DELETE


@pytest.mark.requires_tool("nginx", "openssl")
def test_the_rendered_front_passes_method_path_body_and_headers_and_logs_no_token(tmp_path, pki):
    v = role_vars(tmp_path, **_https())
    r = run_role(tmp_path, ROLE, "main", v, env={**SECRETS, **_tls_env(pki)})
    assert r.returncode == 0, r.stdout + r.stderr
    echo = http.server.ThreadingHTTPServer((LOOPBACK, 0), _Echo)
    upstream = _serve(echo)
    with socket.socket() as free:
        free.bind((LOOPBACK, 0))
        port = free.getsockname()[1]
    conf = (tmp_path / "app" / "tls-front.conf").read_text()
    for old, new in (
        ("listen 8443 ssl;", f"listen {LOOPBACK}:{port} ssl;"),
        (
            f"http://{UPSTREAM}",
            f"http://{LOOPBACK}:{upstream}",
        ),
        ("/etc/nginx/tls/", f"{tmp_path}/app/tls/"),
    ):
        assert old in conf, old
        conf = conf.replace(old, new)
    (tmp_path / "app" / "tls" / "server.key").chmod(0o600)
    temps = "".join(
        f"  {k}_temp_path {tmp_path}/{k};\n"
        for k in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    )
    main = tmp_path / "nginx.conf"
    main.write_text(
        f"daemon off;\npid {tmp_path}/nginx.pid;\nerror_log stderr warn;\nevents {{}}\nhttp {{\n"
        f"  access_log {tmp_path}/access.log;\n{temps}{conf}}}\n"
    )
    nginx = [shutil.which("nginx"), "-e", "stderr", "-p", str(tmp_path), "-c", str(main)]
    check = subprocess.run([*nginx, "-t"], capture_output=True, text=True)
    assert check.returncode == 0, check.stderr
    errors = tmp_path / "errors.log"
    with errors.open("w") as out:
        proc = subprocess.Popen(nginx, stderr=out, stdout=out)
    try:
        ctx = ssl.create_default_context(cafile=str(pki["cert"]))
        body = bytes(range(256)) * 131072  # 32 MiB, over nginx's default limit of 1 MB
        path = "/catalog/v1/x/namespaces/a%1Fb/tables//t?purgeRequested=true"
        token = "-".join(["b3arer"] * 900)  # longer than nginx's default header buffer
        deadline = 50
        while True:
            try:
                socket.create_connection((LOOPBACK, port), timeout=1).close()
                break
            except OSError:
                deadline -= 1
                assert deadline, errors.read_text()
                time.sleep(0.1)
        for method in ("POST", "DELETE"):
            req = urllib.request.Request(
                f"https://{LOOPBACK}:{port}{path}", data=body, method=method,
                headers={"Authorization": f"Bearer {token}", "X-Forwarded-Proto": "http",
                         "X-Forwarded-Host": "elsewhere.example.com", "X-Forwarded-Prefix": "p",
                         "X-Iceberg-Access-Delegation": "remote-signing"},
            )  # fmt: skip
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
            )
            assert opener.open(req, timeout=30).read() == b"ok"
            got_method, got_path, headers, got = _Echo.seen[-1]
            assert (got_method, got_path, got == body) == (method, path, True)
            headers = {k.lower(): x for k, x in headers.items()}
            assert headers["authorization"] == f"Bearer {token}"
            assert headers["host"] == headers["x-forwarded-host"] == f"{LOOPBACK}:{port}"
            assert headers["x-forwarded-proto"] == "https"
            assert headers["x-forwarded-port"] == "8444" and "x-forwarded-prefix" not in headers
            assert headers["x-iceberg-access-delegation"] == "remote-signing"
        # the catalog gone: an error is logged, without the token
        echo.shutdown()
        echo.server_close()
        with pytest.raises(urllib.error.HTTPError):
            opener.open(req, timeout=30)
    finally:
        proc.terminate()
        proc.wait(timeout=20)
        echo.shutdown()
    logs = errors.read_text() + (tmp_path / "access.log").read_text()
    assert "b3arer" not in logs
    assert path.split("?")[0] not in (tmp_path / "access.log").read_text()


# ----------------------------------------------------------------------------- backup and restore


def _script(name: str) -> str:
    return str(Path(ROLE) / "files" / name)


def _export(tmp: Path, payload=b"dump-bytes", tamper=False) -> Path:
    d = tmp / "export"
    (d / "db").mkdir(parents=True)
    (d / "db" / "lakekeeper.dump").write_bytes(payload)
    row = {
        "key": "db/lakekeeper.dump",
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    (d / "listing.jsonl").write_text(json.dumps(row) + "\n")
    for p in (d, d / "db"):
        p.chmod(0o700)
    for p in (d / "db" / "lakekeeper.dump", d / "listing.jsonl"):
        p.chmod(0o600)
    if tamper:
        (d / "db" / "lakekeeper.dump").write_bytes(b"dump-bytez")
    return d


def _run_script(*args) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", _script("lakekeeper_backup.py"), *args],
                          capture_output=True, text=True)  # fmt: skip


def test_the_listing_names_the_dump_with_its_size_and_sha256(tmp_path):
    d = _export(tmp_path)
    r = _run_script("listing", str(d))
    row = json.loads(r.stdout)[0]
    assert (
        r.returncode == 0
        and row["key"] == "db/lakekeeper.dump"
        and row["size"] == len(b"dump-bytes")
    )


def test_a_restore_source_is_checked_and_a_tampered_one_is_refused(tmp_path):
    uid = str(os.getuid())
    assert _run_script("check", str(_export(tmp_path / "a")), uid).returncode == 0
    bad = _run_script("check", str(_export(tmp_path / "b", tamper=True)), uid)
    assert bad.returncode != 0 and "differs from the listing" in bad.stderr + bad.stdout


def test_a_restore_source_with_an_extra_file_or_a_link_is_refused(tmp_path):
    uid = str(os.getuid())
    d = _export(tmp_path / "a")
    (d / "extra").write_text("x")
    assert _run_script("check", str(d), uid).returncode != 0
    d2 = _export(tmp_path / "b")
    link = tmp_path / "link"
    link.symlink_to(d2)
    assert _run_script("check", str(link), uid).returncode != 0  # the source directory is a link


def test_stage_copies_the_checked_dump_and_leaves_nothing_when_the_hash_differs(tmp_path):
    uid, gid = str(os.getuid()), str(os.getgid())
    good = _export(tmp_path / "a")
    dest = tmp_path / "staged.dump"
    assert _run_script("stage", str(good), str(dest), uid, gid).returncode == 0
    assert dest.read_bytes() == b"dump-bytes" and oct(dest.stat().st_mode & 0o777) == "0o600"
    # a copy of the same size with other bytes: refused, and the staged file is removed again
    bad = _export(tmp_path / "b", tamper=True)
    dest2 = tmp_path / "staged2.dump"
    r = _run_script("stage", str(bad), str(dest2), uid, gid)
    assert r.returncode != 0 and not dest2.exists()


def test_a_dry_run_of_an_export_makes_no_dump_and_no_listing(tmp_path):
    env = {**SECRETS, **_docker(tmp_path, True)}
    v = role_vars(tmp_path)
    assert run_role(tmp_path, ROLE, "main", v, env=env).returncode == 0
    (tmp_path / "docker.log").write_text("")
    before = tree(tmp_path / "data")
    r = run_role(tmp_path, ROLE, "export", v, env=env, check=True)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    assert "no dump was made" in r.stdout
    assert tree(tmp_path / "data") == before
    assert "pg_dump" not in (tmp_path / "docker.log").read_text()
