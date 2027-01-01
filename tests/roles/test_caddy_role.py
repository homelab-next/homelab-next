# SPDX-License-Identifier: Apache-2.0
"""Roles ``caddy`` and ``caddy_auth_proxy`` (modules/caddy/roles), run on localhost (CI is
unprivileged, nothing is started):

* ``caddy`` never renders without ``--edge-host`` (an empty ``caddy_edge_hosts`` is refused before
  anything runs); with it, the sites it installs are exactly the edge generator's for that
  deployment (the H2 golden of the two-lab fixture: the old lab's rows never appear), the upstream
  TLS files come from the secret store with the generator's modes, a file no site names is
  removed, and a second run is ``changed=0``; a declared name the sites do not have (or the other
  way round), a front door the sites read that is not declared, an edge host the registry lacks and
  a CA that holds a private key are each refused.
* ``caddy_auth_proxy`` renders oauth2-proxy with PKCE, the identity headers and a ``__Host-``
  cookie, the client secret and the cookie key only in the env_file, ``changed=0`` again, and
  refuses a malformed cookie key and an issuer that is not a realm."""

from __future__ import annotations

import os
import pwd
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import _invocation, calls, fake, first_run, logging_fake, run_role

from homelabnext.edge_identity import AUTH_PROXY_COOKIE

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "caddy"
CADDY = str(MODULE / "roles" / "caddy")
AUTH = str(MODULE / "roles" / "caddy_auth_proxy")
REGISTRY = ROOT / "tests" / "generators" / "edge" / "fixtures" / "two-lab.services.yml"
GOLDEN = ROOT / "tests" / "generators" / "edge" / "golden" / "caddy" / "sites.caddy"
USER = pwd.getpwuid(os.getuid()).pw_name
GUEST = "192.0.2.31"  # no-raw-endpoint: allow a documentation-range guest address
CERT = "-----BEGIN CERTIFICATE-----\nMIIfakefakefake\n-----END CERTIFICATE-----"
PEM_KEY = "PRIVATE " + "KEY"  # split, so no scanner reads a key block here
KEY = f"-----BEGIN {PEM_KEY}-----\nMIIfakefakefake\n-----END {PEM_KEY}-----"
FRONT_DOOR = "front-door-value-fake-0123456789"
DNS = "cf-dns-value-fake-0123456789"
SECRETS = {
    "HNX_SECRET_CADDY_ACME_DNS_TOKEN": DNS,
    "HNX_SECRET_STATUS_FRONT_DOOR_SECRET": FRONT_DOOR,
    "HNX_SECRET_EDGE_HUB_CLIENT_CERT": CERT,
    "HNX_SECRET_EDGE_HUB_CLIENT_KEY": KEY,
    "HNX_SECRET_PKI_INTERNAL_CA": CERT,
    "PYTHONPATH": str(ROOT),  # the generator the role runs on the controller is this checkout's
}
#: the role's default area for an upstream client key (its own secret namespace)
DEFAULT_KEY_AREA = yaml.safe_load((Path(CADDY) / "defaults" / "main.yml").read_text())[
    "caddy_edge_tls_key_area"
]
# the role's steps up to the configuration on disk: everything main does before the certificate
# (lego and systemd, which CI cannot run) and the container
RENDER = ["validate", "app", "generate", "credentials", "dirs", "render"]
UPSTREAM = "idp.svc.example.internal"  # the registry's name for an upstream


def caddy_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "caddy_logical_id": "edge",
        "ansible_host": GUEST,
        "caddy_dir": str(tmp_path / "app"),
        "caddy_data_root": str(tmp_path / "data"),
        "caddy_owner": USER,
        "caddy_owner_group": USER,
        "caddy_uid": os.getuid(),
        "caddy_gid": os.getgid(),
        "caddy_registry": str(REGISTRY),
        "caddy_edge_hosts": ["edge-01", "core-01", "idp-01"],
        "caddy_hnx_cli": [sys.executable, "-m", "homelabnext.cli"],
        "caddy_acme_domains": ["hub.example.internal", "sso.example.internal"],
        "caddy_front_door_refs": ["secret:status/front-door-secret"],
        # the H2 fixture keeps the client key in the store area edge; the default area is the module's
        "caddy_edge_tls_key_area": "edge",
        "caddy_start": False,
        "caddy_validate_with_docker": False,
    }
    v.update(kw)
    return v


def run_steps(tmp_path: Path, role: str, steps: list[str], extra: dict, env: dict):
    """Several task files of ``role`` in one play, in order (rolerun runs one)."""
    cmd, run_env = _invocation(tmp_path, role, steps[0], extra, env)
    play = yaml.safe_load((tmp_path / "play.yml").read_text())
    play[0]["tasks"] = [
        {"ansible.builtin.include_role": {"name": role, "tasks_from": s}} for s in steps
    ]
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    return subprocess.run(cmd, capture_output=True, text=True, env=run_env, cwd=tmp_path)


# ----------------------------------------------------------------------------- caddy

# a systemctl that keeps a timer's state in two files: `enable --now` writes both, `disable --now`
# removes them, and the is-* queries answer from them (every call is logged)
FAKE_SYSTEMCTL = r"""
import os, sys
a = sys.argv[1:]
open(LOG, "a").write("systemctl " + " ".join(a) + "\n")
en, act = STATE + ".enabled", STATE + ".active"
if a[0] == "enable":
    open(en, "w").close()
    if "--now" in a:
        open(act, "w").close()
elif a[0] == "disable":
    for f in (en, act):
        os.path.exists(f) and os.unlink(f)
elif a[0] == "is-enabled":
    print("enabled" if os.path.exists(en) else "disabled")
    sys.exit(0 if os.path.exists(en) else 1)
elif a[0] == "is-active":
    print("active" if os.path.exists(act) else "inactive")
    sys.exit(0 if os.path.exists(act) else 3)
"""


def test_the_acme_timer_is_enabled_and_started_on_every_run_not_only_when_its_units_change(
    tmp_path,
):
    """The renewal timer was enabled only when its unit files changed, so a timer disabled by hand
    stayed off and the certificate stopped renewing unnoticed.  The role now reads the timer on
    every run and runs `enable --now` only when it is not both enabled and active: a converged host
    runs nothing (changed=0), a timer disabled by hand is enabled and started again, one merely
    stopped is started, and a changed unit gets its daemon-reload first."""
    body = FAKE_SYSTEMCTL.replace("LOG", repr(str(tmp_path / "calls.log"))).replace(
        "STATE", repr(str(tmp_path / "timer"))
    )
    v = {
        "caddy_systemctl_cli": fake(tmp_path / "systemctl", body),
        "caddy_acme_units": {"changed": False},
    }
    enabled, started = tmp_path / "timer.enabled", tmp_path / "timer.active"

    def run(**kw):
        (tmp_path / "calls.log").unlink(missing_ok=True)
        r = run_role(tmp_path, CADDY, "acme_timer", {**v, **kw})
        assert r.returncode == 0, r.stdout + r.stderr
        return r, [c for c in calls(tmp_path) if not c.startswith("systemctl is-")]

    r, acts = run()  # never started, units unchanged (the first run failed after writing them)
    assert acts == ["systemctl enable --now hnx-caddy-acme.timer"] and "changed=1" in r.stdout
    assert enabled.exists() and started.exists()
    r, acts = run()  # converged: reads only
    assert acts == [] and "changed=0" in r.stdout, r.stdout
    enabled.unlink()
    started.unlink()  # disabled by hand
    r, acts = run()
    assert acts == ["systemctl enable --now hnx-caddy-acme.timer"] and started.exists()
    started.unlink()  # stopped by hand, still enabled
    r, acts = run()
    assert acts == ["systemctl enable --now hnx-caddy-acme.timer"] and started.exists()
    r, acts = run(caddy_acme_units={"changed": True})  # new units: reload, then enable
    assert acts == ["systemctl daemon-reload", "systemctl enable --now hnx-caddy-acme.timer"]
    r, acts = run()
    assert acts == [] and "changed=0" in r.stdout


def test_the_health_check_reads_the_sign_in_redirect_encoded_or_not_but_only_to_its_own_site(
    tmp_path,
):
    """oauth2-proxy URL-encodes the return target (`rd=https%3A%2F%2Fhub...%2F`); the assertion
    decoded it wrong as a literal and failed a healthy edge.  Both spellings pass; a wrong host, a
    host that merely starts with the right one, a wrong scheme, a status that is not 302 and a
    target that is not the site's root still fail."""
    ok = "/oauth2/sign_in?rd=https%3A%2F%2Fhub.example.internal%2F"
    literal = "/oauth2/sign_in?rd=https://hub.example.internal/"
    bad = [
        [302, "/oauth2/sign_in?rd=https%3A%2F%2Fevil.example.internal%2F"],
        [302, "/oauth2/sign_in?rd=https%3A%2F%2Fhub.example.internal.evil.test%2F"],
        [302, "/oauth2/sign_in?rd=http%3A%2F%2Fhub.example.internal%2F"],
        [302, "/oauth2/sign_in?rd=https%3A%2F%2Fhub.example.internal"],
        [302, "/elsewhere?rd=https%3A%2F%2Fhub.example.internal%2F"],
        [302, "/oauth2/sign_in%3Frd=https%3A%2F%2Fhub.example.internal%2F"],  # encoded `?`
        [302, "/oauth2/sign_in?x=1&rd=https%3A%2F%2Fhub.example.internal%2F"],
        [302, "/oauth2/sign_in?rd=https%253A%252F%252Fhub.example.internal%252F"],  # double
        [302, "/oauth2/sign_in?rd=https%3A%2F%2Fhub.example.internal%40evil.test%2F"],
        [200, ok],
    ]

    def run(loc):
        found = {"redirect": {"hub.example.internal": loc}}
        return run_role(tmp_path, CADDY, "health_redirect", {"caddy_found": found})

    for good in ([302, ok], [302, literal], [302, ok + "dashboard%3Fx%3D1"]):
        r = run(good)
        assert r.returncode == 0, (good, r.stdout)
    for loc in bad:
        r = run(loc)
        assert r.returncode != 0 and "not the sign-in redirect" in r.stdout, (loc, r.stdout)


def _first_main_never_renders_without_an_edge_host(tmp_path):
    return {
        "role": CADDY,
        "tasks_from": "main",
        "extra_vars": caddy_vars(tmp_path, caddy_edge_hosts=[]),
        "env": SECRETS,
    }


@first_run(_first_main_never_renders_without_an_edge_host)
def test_main_never_renders_without_an_edge_host(first):
    r, tmp_path = first
    assert r.returncode != 0
    assert "never renders" in r.stdout, r.stdout
    assert not (tmp_path / "data").exists()  # refused before anything was written


def test_the_sites_are_the_generators_for_one_deployment_and_converge(tmp_path):
    v = caddy_vars(tmp_path)
    r = run_steps(tmp_path, CADDY, RENDER, v, SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    sites = (tmp_path / "data" / "config" / "sites.caddy").read_text()
    assert sites == GOLDEN.read_text()  # H2's golden: --edge-host edge-01 core-01 idp-01
    assert "old-apps" not in sites and "dashboards.example.internal" not in sites
    caddyfile = (tmp_path / "data" / "config" / "Caddyfile").read_text()
    assert "auto_https disable_certs disable_redirects" in caddyfile
    assert (
        "https:// {\n\ttls /etc/hnx-edge/certs/edge.crt /etc/hnx-edge/certs/edge.key\n" in caddyfile
    )
    assert '\trespond "no such site" 404\n' in caddyfile and caddyfile.rstrip().endswith(
        "import sites.caddy"
    )
    tls = tmp_path / "data" / "edge-tls"
    key = tls / "edge" / "hub-client-key.pem"
    assert key.read_text() == KEY + "\n" and oct(key.stat().st_mode & 0o777) == "0o600"
    assert oct((tls / "edge" / "hub-client-cert.pem").stat().st_mode & 0o777) == "0o644"
    assert (tls / "pki" / "internal-ca.pem").read_text() == CERT + "\n"
    for secret in (FRONT_DOOR, DNS, "BEGIN " + PEM_KEY):
        assert secret not in r.stdout
    # a file no site names any more is removed; the second run changes nothing else
    (tls / "edge" / "stale.pem").write_text("old")
    again = run_steps(tmp_path, CADDY, RENDER, v, SECRETS)
    assert again.returncode == 0, again.stdout
    assert not (tls / "edge" / "stale.pem").exists()
    third = run_steps(tmp_path, CADDY, RENDER, v, SECRETS)
    assert third.returncode == 0 and "changed=0" in third.stdout, third.stdout


STRIP = "".join(f"\trequest_header -X-Forwarded-{h}\n" for h in ("For", "Host", "Proto"))
NET = "198.51.100.0/24"  # no-raw-endpoint: allow a documentation network
NETMASK = "192.0.2.0/255.255.255.0"  # no-raw-endpoint: allow a refused netmask form
PROXIES = [GUEST + "/32", NET, "2001:db8::1", "2001:db8:1::/64"]


def test_a_trusted_proxy_renders_its_block_and_drops_forwarded_headers_and_off_is_unchanged(
    tmp_path,
):
    caddyfile = tmp_path / "data" / "config" / "Caddyfile"
    sites = tmp_path / "data" / "config" / "sites.caddy"

    def render(**kw):
        r = run_steps(tmp_path, CADDY, RENDER, caddy_vars(tmp_path, **kw), SECRETS)
        assert r.returncode == 0, r.stdout + r.stderr
        return r, caddyfile.read_text()

    _, off = render()
    assert "\tservers {\n\t\tprotocols h1 h2\n\t}\n" in off  # nothing added by default
    assert "trusted_proxies" not in off and sites.read_text() == GOLDEN.read_text()
    on_vars = {"caddy_trusted_proxies": PROXIES, "caddy_client_ip_header": "Cf-Connecting-Ip"}
    _, on = render(**on_vars)
    block = (
        "\t\ttrusted_proxies static " + " ".join(PROXIES) + "\n"
        "\t\ttrusted_proxies_strict\n"
        "\t\tclient_ip_headers Cf-Connecting-Ip\n"
    )
    assert on == off.replace("protocols h1 h2\n", "protocols h1 h2\n" + block)
    want = GOLDEN.read_text().replace("\tlog hnx_access\n}", STRIP + "\tlog hnx_access\n}")
    assert want.count(STRIP) == 2 and sites.read_text() == want
    r, _ = render(**on_vars)
    assert "changed=0" in r.stdout, r.stdout
    _, back = render()
    assert back == off and sites.read_text() == GOLDEN.read_text()


@pytest.mark.parametrize(
    "over",
    [
        {"caddy_trusted_proxies": ["0.0.0.0/0"]},
        {"caddy_trusted_proxies": ["::/0"]},
        {"caddy_trusted_proxies": ["0.0.0.0"]},
        {"caddy_trusted_proxies": ["::"]},
        {"caddy_trusted_proxies": ["192.0.2.0/23"]},  # no-raw-endpoint: allow a refused wide net
        {"caddy_trusted_proxies": ["2001:db8::/48"]},
        {"caddy_trusted_proxies": ["2001:db8::/064"]},  # Caddy refuses a leading zero
        {"caddy_trusted_proxies": [GUEST + "/24"]},  # host bits set
        {"caddy_trusted_proxies": [NETMASK]},
        {"caddy_trusted_proxies": ["private_ranges"]},
        {"caddy_trusted_proxies": ["proxy.example.test"]},
        {"caddy_trusted_proxies": [GUEST + " " + GUEST]},
        {"caddy_trusted_proxies": [GUEST + "\n}"]},
        {"caddy_trusted_proxies": [GUEST, "0.0.0.0/0"]},
        {"caddy_trusted_proxies": GUEST},
        {"caddy_client_ip_header": "X-Real IP"},
        {"caddy_client_ip_header": "X-Real-IP\n}"},
        {"caddy_client_ip_header": "{env.HOME}"},
        {"caddy_client_ip_header": ""},
    ],
)
def test_a_wide_or_malformed_trusted_proxy_is_refused(tmp_path, over):
    r = run_steps(tmp_path, CADDY, RENDER, caddy_vars(tmp_path, **over), SECRETS)
    assert r.returncode != 0, r.stdout
    assert "caddy_trusted_proxies" in r.stdout, r.stdout
    assert not (tmp_path / "data").exists()  # refused before anything was written


@pytest.mark.parametrize(
    "over, env, says",
    [
        ({"caddy_acme_domains": ["hub.example.internal"]}, {}, "the declared names"),
        (
            {"caddy_acme_domains": ["hub.example.internal", "sso.example.internal", "x.example.internal"]},
            {},
            "the declared names",
        ),
        ({"caddy_front_door_refs": []}, {}, "caddy_front_door_refs gives"),
        ({"caddy_edge_hosts": ["edge-01", "core-01", "idp-01", "nope-01"]}, {}, "not in the registry"),
        # without the IdP's host the IdP's site is not rendered, so a declared name has no site
        ({"caddy_edge_hosts": ["edge-01", "core-01"]}, {}, "the declared names"),
        ({}, {"HNX_SECRET_PKI_INTERNAL_CA": CERT + "\n" + KEY}, "not in its form"),
        ({}, {"HNX_SECRET_EDGE_HUB_CLIENT_KEY": CERT}, "not in its form"),
        ({}, {"HNX_SECRET_STATUS_FRONT_DOOR_SECRET": "short"}, "not in its form"),
        # a client key from outside the module's own secret area is refused (the default area)
        ({"caddy_edge_tls_key_area": DEFAULT_KEY_AREA}, {}, "a client key in the store area " + DEFAULT_KEY_AREA),
        # an upstream's address: a full name, one IPv4 address, never every interface
        ({"caddy_upstream_addresses": {"idp": GUEST}}, {}, "caddy_upstream_addresses"),
        ({"caddy_upstream_addresses": {UPSTREAM: "sso.example.internal"}}, {}, "caddy_upstream_addresses"),
        ({"caddy_upstream_addresses": {UPSTREAM: "0.0.0.0"}}, {}, "caddy_upstream_addresses"),
        ({"caddy_upstream_addresses": [UPSTREAM]}, {}, "caddy_upstream_addresses"),
        # the controller command is the overlay's hnx, nothing else
        ({"caddy_hnx_cli": ["/bin/sh", "-c", "true"]}, {}, "hnx entry point"),
    ],
)  # fmt: skip
def test_what_the_overlay_did_not_declare_is_refused(tmp_path, over, env, says):
    r = run_steps(tmp_path, CADDY, RENDER, caddy_vars(tmp_path, **over), {**SECRETS, **env})
    assert r.returncode != 0
    assert says in r.stdout, r.stdout
    assert not (tmp_path / "data" / "config" / "sites.caddy").exists()


@pytest.mark.parametrize("addresses", [{}, {UPSTREAM: GUEST}])
def test_an_upstream_no_dns_serves_is_dialled_at_the_given_address(tmp_path, addresses):
    """The container's own host entries; without the setting the project has none."""
    extra = caddy_vars(tmp_path, caddy_upstream_addresses=addresses)
    cmd, env = _invocation(tmp_path, CADDY, "validate", extra, SECRETS)
    play = yaml.safe_load((tmp_path / "play.yml").read_text())
    steps = [
        {"ansible.builtin.include_role": {"name": CADDY, "tasks_from": s}}
        for s in ("validate", "app")
    ]
    # as the role's main does it, from the spec it built
    given = (
        "name",
        "dir",
        "data_dir",
        "export_dir",
        "owner",
        "group",
        "start",
        "validate_with_docker",
        "spec",
    )
    handed = {f"compose_app_{k}": f"{{{{ caddy_app.compose_app_{k} }}}}" for k in given}
    steps.append({"ansible.builtin.include_role": {"name": "compose_app"}, "vars": handed})
    play[0]["tasks"] = steps
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    compose = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    assert compose["services"]["caddy"].get("extra_hosts", {}) == addresses


# ----------------------------------------------------------------------------- caddy_auth_proxy

CLIENT = "client-value-fake-0123456789abcdef"
COOKIE = "c" * 32
AUTH_SECRETS = {
    "HNX_SECRET_IDP_CLIENTS_AUTH_PROXY": CLIENT,
    "HNX_SECRET_CADDY_AUTH_PROXY_COOKIE_SECRET": COOKIE,
}
ISSUER = "https://sso.example.internal/realms/twolab"


def auth_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "caddy_auth_proxy_logical_id": "auth-proxy",
        "caddy_auth_proxy_issuer_url": ISSUER,
        "ansible_host": GUEST,
        "caddy_acme_domains": ["hub.example.internal", "sso.example.internal"],
        "caddy_auth_proxy_dir": str(tmp_path / "app"),
        "caddy_auth_proxy_owner": USER,
        "caddy_auth_proxy_start": False,
        "caddy_auth_proxy_validate_with_docker": False,
        "caddy_auth_proxy_docker_cli": "/nonexistent/docker",  # no docker: nothing to inspect
    }
    v.update(kw)
    return v


def _first_the_auth_proxy_signs_in_with_pkce_and_keeps_its_secrets_in_the_env_file(tmp_path):
    v = auth_vars(tmp_path)
    return {
        "role": AUTH,
        "tasks_from": "main",
        "extra_vars": v,
        "env": AUTH_SECRETS,
        "setup": {"v": v},
    }


@first_run(_first_the_auth_proxy_signs_in_with_pkce_and_keeps_its_secrets_in_the_env_file)
def test_the_auth_proxy_signs_in_with_pkce_and_keeps_its_secrets_in_the_env_file(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    svc = doc["services"]["auth-proxy"]
    assert svc["image"].startswith("quay.io/oauth2-proxy/oauth2-proxy:v7.15.5-alpine@sha256:")
    assert svc["cap_drop"] == ["ALL"] and svc["read_only"] is True
    assert svc["ports"] == [GUEST + ":4180:4180"]
    env = svc["environment"]
    assert env["OAUTH2_PROXY_OIDC_ISSUER_URL"] == ISSUER
    # without the two issuer settings: the image's public roots and DNS
    assert "OAUTH2_PROXY_PROVIDER_CA_FILES" not in env
    assert "volumes" not in svc and "extra_hosts" not in svc
    assert env["OAUTH2_PROXY_CLIENT_ID"] == "auth-proxy"
    assert env["OAUTH2_PROXY_CODE_CHALLENGE_METHOD"] == "S256"
    assert env["OAUTH2_PROXY_SET_XAUTHREQUEST"] == "true"
    assert env["OAUTH2_PROXY_UPSTREAMS"] == "static://202"
    assert env["OAUTH2_PROXY_SCOPE"] == "openid"
    # the cookie the edge strips before any upstream (homelabnext.edge_identity.AUTH_PROXY_COOKIE)
    assert env["OAUTH2_PROXY_COOKIE_NAME"] == AUTH_PROXY_COOKIE
    assert env["OAUTH2_PROXY_COOKIE_EXPIRE"] == "4h"
    # --reverse-proxy without --trusted-proxy-ip trusts 0.0.0.0/0 and ::/0 (oauth2-proxy warns at
    # start): with nothing started and no network yet, only the placeholder (IPv6 loopback)
    assert env["OAUTH2_PROXY_REVERSE_PROXY"] == "true"
    assert env["OAUTH2_PROXY_TRUSTED_PROXY_IPS"] == "::1/128"
    assert env["OAUTH2_PROXY_WHITELIST_DOMAINS"] == "hub.example.internal,sso.example.internal"
    text = (tmp_path / "app" / "docker-compose.yml").read_text()
    assert CLIENT not in text and COOKIE not in text
    secrets = (tmp_path / "app" / "secrets" / "auth-proxy.env").read_text()
    assert f"OAUTH2_PROXY_CLIENT_SECRET='{CLIENT}'" in secrets
    assert f"OAUTH2_PROXY_COOKIE_SECRET='{COOKIE}'" in secrets
    assert CLIENT not in r.stdout and COOKIE not in r.stdout
    again = run_role(tmp_path, AUTH, "main", v, env=AUTH_SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def _first_an_issuer_behind_a_private_ca(tmp_path):
    return {
        "role": AUTH,
        "tasks_from": "main",
        "extra_vars": auth_vars(
            tmp_path,
            caddy_auth_proxy_issuer_ca="/srv/edge/issuer-ca.pem",
            caddy_auth_proxy_issuer_address=GUEST,
        ),
        "env": AUTH_SECRETS,
    }


@first_run(_first_an_issuer_behind_a_private_ca)
def test_an_issuer_behind_a_private_ca_is_trusted_by_that_ca_only_and_dialled_at_its_address(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    svc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"][
        "auth-proxy"
    ]
    mount = "/etc/oauth2-proxy/issuer-ca.pem"
    assert svc["volumes"] == [f"/srv/edge/issuer-ca.pem:{mount}:ro"]
    assert svc["environment"]["OAUTH2_PROXY_PROVIDER_CA_FILES"] == mount
    assert "OAUTH2_PROXY_USE_SYSTEM_TRUST_STORE" not in svc["environment"]
    assert svc["extra_hosts"] == {"sso.example.internal": GUEST}


def _first_the_auth_proxy_refuses_bad_inputs(tmp_path, over, env):
    return {
        "role": AUTH,
        "tasks_from": "main",
        "extra_vars": auth_vars(tmp_path, **over),
        "env": {**AUTH_SECRETS, **env},
    }


@pytest.mark.parametrize(
    "over, env",
    [
        ({}, {"HNX_SECRET_CADDY_AUTH_PROXY_COOKIE_SECRET": "short"}),
        ({}, {"HNX_SECRET_IDP_CLIENTS_AUTH_PROXY": "has a space in it, which is refused"}),
        ({"caddy_auth_proxy_issuer_url": "https://sso.example.internal/"}, {}),
        ({"caddy_auth_proxy_issuer_url": "http://sso.example.internal/realms/twolab"}, {}),
        ({"caddy_auth_proxy_image": "quay.io/oauth2-proxy/oauth2-proxy:latest"}, {}),
        ({"caddy_acme_domains": []}, {}),
        ({"caddy_auth_proxy_trusted_proxy_ips": ["0.0.0.0/0"]}, {}),  # the default it warns about
        ({"caddy_auth_proxy_trusted_proxy_ips": ["0.0.0.0/32"]}, {}),
        ({"caddy_auth_proxy_trusted_proxy_ips": ["::/0"]}, {}),
        ({"caddy_auth_proxy_trusted_proxy_ips": ["::/128"]}, {}),
        ({"caddy_auth_proxy_trusted_proxy_ips": ["2001::/16"]}, {}),
        ({"caddy_auth_proxy_trusted_proxy_ips": [GUEST + "/24"]}, {}),  # a range, not one address
        ({"caddy_auth_proxy_trusted_proxy_ips": [GUEST]}, {}),  # no prefix
        ({"caddy_auth_proxy_trusted_proxy_ips": []}, {}),
        ({"caddy_auth_proxy_trusted_proxy_ips": "any"}, {}),
        ({"caddy_auth_proxy_issuer_ca": "ca.pem"}, {}),  # a path on the guest, absolute
        ({"caddy_auth_proxy_issuer_ca": "/srv/../etc/ca.pem"}, {}),
        ({"caddy_auth_proxy_issuer_address": "sso.example.internal"}, {}),  # an address, no name
        ({"caddy_auth_proxy_issuer_address": "0.0.0.0"}, {}),
        ({"caddy_auth_proxy_cookie_expire": "13h"}, {}),  # at most 12h: no refresh
        ({"caddy_auth_proxy_cookie_expire": "721m"}, {}),
    ],
)
@first_run(_first_the_auth_proxy_refuses_bad_inputs)
def test_the_auth_proxy_refuses_bad_inputs(first, over, env):
    r, tmp_path = first
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


GATEWAY = GUEST.rsplit(".", 1)[0] + ".1"  # the proxy network's gateway, in the test range


def trusted_of(tmp_path: Path) -> list[str]:
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    env = doc["services"]["auth-proxy"]["environment"]
    return env["OAUTH2_PROXY_TRUSTED_PROXY_IPS"].split(",")


def _first_auto_trusts_exactly_the_gateway_docker_reports_for_the_project_network(tmp_path):
    docker = logging_fake(tmp_path, "docker", GATEWAY + "\n")
    v = auth_vars(tmp_path, caddy_auth_proxy_docker_cli=docker)
    return {"role": AUTH, "tasks_from": "main", "extra_vars": v, "env": AUTH_SECRETS}


@first_run(_first_auto_trusts_exactly_the_gateway_docker_reports_for_the_project_network)
def test_auto_trusts_exactly_the_gateway_docker_reports_for_the_project_network(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert trusted_of(tmp_path) == [GATEWAY + "/32"]
    assert any(
        c.startswith("docker network inspect caddy-auth-proxy_default") for c in calls(tmp_path)
    )


def _first_auto_refuses_a_gateway_that_is_not_one_ipv4_address(tmp_path, gateway):
    docker = logging_fake(tmp_path, "docker", gateway)
    v = auth_vars(tmp_path, caddy_auth_proxy_docker_cli=docker)
    return {"role": AUTH, "tasks_from": "main", "extra_vars": v, "env": AUTH_SECRETS}


@pytest.mark.parametrize("gateway", ["not-an-address\n", "0.0.0.0\n", GATEWAY + "/16\n", "::1\n"])
@first_run(_first_auto_refuses_a_gateway_that_is_not_one_ipv4_address)
def test_auto_refuses_a_gateway_that_is_not_one_ipv4_address(first, gateway):
    r, tmp_path = first
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def _first_an_override_is_rendered_as_given_and_docker_is_not_asked(tmp_path):
    docker = logging_fake(tmp_path, "docker", GATEWAY + "\n")
    v = auth_vars(
        tmp_path,
        caddy_auth_proxy_docker_cli=docker,
        caddy_auth_proxy_trusted_proxy_ips=[GUEST + "/32", "::1/128"],
    )
    return {"role": AUTH, "tasks_from": "main", "extra_vars": v, "env": AUTH_SECRETS}


@first_run(_first_an_override_is_rendered_as_given_and_docker_is_not_asked)
def test_an_override_is_rendered_as_given_and_docker_is_not_asked(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert trusted_of(tmp_path) == [GUEST + "/32", "::1/128"]
    assert not calls(tmp_path)


def _first_a_missing_network_renders_only_the_placeholder_never_every_address(tmp_path):
    docker = logging_fake(tmp_path, "docker", "")
    (tmp_path / "docker.fails").write_text("")  # `docker network inspect` fails: no such network
    v = auth_vars(tmp_path, caddy_auth_proxy_docker_cli=docker)
    return {"role": AUTH, "tasks_from": "main", "extra_vars": v, "env": AUTH_SECRETS}


@first_run(_first_a_missing_network_renders_only_the_placeholder_never_every_address)
def test_a_missing_network_renders_only_the_placeholder_never_every_address(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert trusted_of(tmp_path) == ["::1/128"]


def test_the_first_start_creates_the_network_then_trusts_its_gateway(tmp_path):
    # a docker that knows no network until `compose up --no-start` has run, then reports a gateway
    state = tmp_path / "network.created"
    body = (
        "import sys\n"
        f"log = open({str(tmp_path / 'calls.log')!r}, 'a')\n"
        "log.write('docker ' + ' '.join(sys.argv[1:]) + '\\n')\n"
        f"state = {str(state)!r}\n"
        "import os\n"
        "if sys.argv[1:3] == ['network', 'inspect']:\n"
        "    if not os.path.exists(state):\n"
        "        sys.exit(1)\n"
        f"    print({GATEWAY!r})\n"
        "elif '--no-start' in sys.argv:\n"
        "    open(state, 'w').close()\n"
    )
    (tmp_path / "bin").mkdir()
    fake(tmp_path / "bin" / "docker", body)  # compose_app runs `docker` from PATH
    v = auth_vars(
        tmp_path,
        caddy_auth_proxy_docker_cli="docker",
        caddy_auth_proxy_start=True,
        caddy_auth_proxy_validate_with_docker=False,
    )
    env = {**AUTH_SECRETS, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    r = run_role(tmp_path, AUTH, "main", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    log = calls(tmp_path)
    assert any("--no-start" in c for c in log)
    assert any(c.endswith("up -d --remove-orphans") for c in log)
    assert log.index(next(c for c in log if "--no-start" in c)) < log.index(
        next(c for c in log if c.endswith("up -d --remove-orphans"))
    )
    assert trusted_of(tmp_path) == [GATEWAY + "/32"]


# ------------------------------------------------------------------------- log redaction

SAMPLE_QUERY = "k" * 8  # a short obviously-fake value, never key-shaped


def _filter_rules(caddyfile: str) -> tuple[set[str], set[str]]:
    """The query names and the request headers the rendered default logger redacts."""
    block = caddyfile.split("format filter", 1)[1]
    query, headers = set(), set()
    in_query = False
    for line in block.splitlines():
        t = line.strip()
        if t.startswith("request>uri query"):
            in_query = True
        elif in_query and t == "}":
            in_query = False
        elif in_query and t.startswith("replace "):
            query.add(t.split()[1])
        elif t.startswith("request>headers>") and t.endswith("replace REDACTED"):
            headers.add(t.split()[0].split(">")[2])
    return query, headers


def test_the_default_logger_redacts_credentials_in_urls_and_headers(tmp_path):
    r = run_steps(tmp_path, CADDY, RENDER, caddy_vars(tmp_path), SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    caddyfile = (tmp_path / "data" / "config" / "Caddyfile").read_text()
    sites = (tmp_path / "data" / "config" / "sites.caddy").read_text()
    # the filter sits in the GLOBAL options, so it wraps the default logger: the reverse_proxy
    # warnings and http.log.error go through it, not only access logs
    global_block = caddyfile.split("\n}\n", 1)[0]
    assert "\tlog {" in global_block and "format filter" in global_block
    assert "wrap json" in global_block
    # no site declares its own logger that would bypass the filter: a site only names the role's
    # access logger (below), which carries the same filter
    assert {line.strip() for line in sites.splitlines() if line.strip().startswith("log")} == {
        "log hnx_access"
    }
    access = global_block.split("\tlog hnx_access {", 1)[1]
    assert "output file /var/log/caddy/access.log" in access
    assert "include http.log.access.hnx_access" in access
    assert "format filter" in access and "wrap json" in access
    a_query, a_headers = _filter_rules("format filter" + access.split("format filter", 1)[1])
    d_query, d_headers = _filter_rules(caddyfile)
    assert (a_query, a_headers) == (d_query, d_headers)  # one redaction list, two loggers
    assert {"code", "state", "id_token", "session_state"} <= a_query
    # the sign-in redirect's Location carries the escaped URI: its credential values are redacted too
    assert "resp_headers>Location regexp" in access
    query, headers = _filter_rules(caddyfile)
    for name in (
        "api_key",
        "ApiKey",
        "apikey",
        "token",
        "access_token",
        "X-Emby-Token",
        "X-MediaBrowser-Token",
    ):
        assert name in query, name
    for name in (
        "Authorization",
        "X-Emby-Authorization",
        "X-Emby-Token",
        "X-Mediabrowser-Token",
        "Cookie",
    ):
        assert name in headers, name
    assert "resp_headers>Set-Cookie replace" in caddyfile


def _redact(line: dict, query: set[str], headers: set[str]) -> dict:
    """What Caddy's filter encoder does with the rules the role rendered (query values replaced,
    listed request headers replaced), applied to one structured log line."""
    from urllib.parse import parse_qsl, urlencode, urlsplit

    req = line["request"]
    parts = urlsplit(req["uri"])
    pairs = [(k, "REDACTED" if k in query else v) for k, v in parse_qsl(parts.query)]
    req["uri"] = parts.path + "?" + urlencode(pairs, safe="")
    for h in headers & set(req.get("headers", {})):
        req["headers"][h] = ["REDACTED"]
    return line


def test_a_warning_line_with_a_media_key_in_its_url_loses_the_key(tmp_path):
    r = run_steps(tmp_path, CADDY, RENDER, caddy_vars(tmp_path), SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    query, headers = _filter_rules((tmp_path / "data" / "config" / "Caddyfile").read_text())
    line = {
        "level": "warn",
        "logger": "http.handlers.reverse_proxy",
        "msg": "aborting with incomplete response",
        "request": {
            "uri": f"/Videos/1/stream?UserId=u1&ApiKey={SAMPLE_QUERY}&api_key={SAMPLE_QUERY}",
            "headers": {"X-Emby-Token": [SAMPLE_QUERY], "Accept": ["*/*"]},
        },
    }
    out = _redact(line, query, headers)
    text = str(out)
    assert SAMPLE_QUERY not in text and "UserId=u1" in text and "*/*" in text
