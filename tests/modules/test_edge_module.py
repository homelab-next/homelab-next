# SPDX-License-Identifier: Apache-2.0
"""The edge provider module, ``modules/caddy`` (modules/caddy/README.md).

* The public tree loads clean; ``roles/`` holds only the two contributed roles; the image pin is
  the product's version, the auth proxy's 7.15.5.
* A fictional overlay that places it on a guest (``idp`` and every other required core slot an
  incumbent) passes ``hnx modules check --overlay`` with its egress grant, and renders a play on
  ``mod_caddy_edge`` with both roles and both preflights; without the grant, with a row that
  differs, or with a guest whose capability is not ``cap:edge`` it is refused.
* The ``edge`` suite through the module's target against a real Caddy (``$HNX_CADDY`` or
  ``caddy``; CI's ``precheck`` job installs the pinned release and requires it, HNX_EDGE_SERVER_REQUIRED=1): every MUST passes,
  ``forwarded-for-appended`` (SHOULD) is the documented finding, and the same configuration
  without the identity strip fails ``spoofed-identity-header-stripped``.
* The generated forward-auth snippet on the same binary: signed out, a page load is sent to sign
  in and a script gets a 401 it can read; signed in, ``Sec-Fetch-Mode`` changes nothing.
* The role's Caddyfile with the generator's sites for the two-lab fixture is what Caddy adapts:
  one HTTPS server whose only certificate is the loaded one, no certificate automation, every
  site's first handlers deleting every spelling of the identity headers, the catch-all last.
* role_lint passes both roles and the lifecycle playbooks.
"""

from __future__ import annotations

import copy
import http.client
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, quote_plus, urlsplit

import jinja2
import pytest
import yaml

from conformance.protocols.edge import Request, Response
from conformance.suites import edge as edge_suite
from homelabnext.conform.core import run_checks
from homelabnext.conform.runner import claimed_checks
from homelabnext.conform.target import load_target, make_factory
from homelabnext.edge_identity import AUTH_PROXY_COOKIE, IDENTITY_HEADERS
from homelabnext.generators import generate
from homelabnext.generators.builtin import SIGNED_OUT_BODY
from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from homelabnext.registry import load as load_registry
from tests.modules.play_vars import without_footprint
from tests.suite_policy import require_tool

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "caddy"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
TWO_LAB = ROOT / "tests" / "generators" / "edge" / "fixtures" / "two-lab.services.yml"
GUEST = "192.0.2.41"  # no-raw-endpoint: allow a documentation-range guest address
LOOPBACK = "127.0.0.1"  # no-raw-endpoint: allow the health site and the probe's stand-ins are local
HUB = "status-hub.svc.example.internal"  # the golden's hub (H2): the probe dials a stand-in instead
REQUIRED = sorted(
    s for s, d in ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"].items()
    if d.get("required_in_core")
)  # fmt: skip


def caddy_binary() -> str:
    """The real Caddy (``$HNX_CADDY``, else ``caddy`` on PATH), or a skip; a failure under
    HNX_REQUIRE_TOOLS=caddy or HNX_EDGE_SERVER_REQUIRED=1 (CI's precheck job, which installs the
    pinned release: a skip there would hide the edge's conformance run)."""
    path = os.environ.get("HNX_CADDY")
    if path:
        return path
    if os.environ.get("HNX_EDGE_SERVER_REQUIRED") == "1" and not shutil.which("caddy"):
        pytest.fail(
            "caddy is not on PATH, and HNX_EDGE_SERVER_REQUIRED=1 requires it", pytrace=False
        )
    return require_tool("caddy")


class _NoAliases(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def _dump(doc) -> str:
    return yaml.dump(doc, Dumper=_NoAliases, sort_keys=False)


def bound_row() -> dict:
    row = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]["edge"]
    version = str(ld.load_yaml(MODULE / "module.yml")["product"]["version"])
    return {**copy.deepcopy(row), "host": "edge-1", "version": version}


def overlay(tmp: Path, *, grant: bool = True, capability: str = "cap:edge") -> Path:
    """A fictional overlay adopting the module: the example registry with the bound row (and one
    incumbent row for each required core slot it has none for), one guest, and a selection
    placing caddy on it, every other required core slot an incumbent."""
    lab = tmp / "lab"
    (lab / "guests").mkdir(parents=True)
    reg = ld.load_yaml(ROOT / "examples" / "services.yml")
    reg["hosts"]["edge-1"] = {"address": GUEST, "zone": "mgmt", "role": "edge"}
    reg["services"]["edge"] = bound_row()
    hosts = {"agent-runtime": "runtime-core", "backup": "secrets-core", "broker": "idp-core",
             "notify": "lake-core", "records": "lake-core"}  # fmt: skip
    for i, (slot, host) in enumerate(sorted(hosts.items())):
        reg["services"][f"{slot}-incumbent"] = {
            "capability": slot, "impl": "example", "host": host, "protocol": "tcp",
            "port": 7001 + i, "health": {"kind": "none"}, "owner": "platform-team",
            "version": "1.0", "tls": "none",
        }  # fmt: skip
    (lab / "services.yml").write_text(_dump(reg))
    shutil.copy(FIXTURES / "guests" / "_baselines.yml", lab / "guests" / "_baselines.yml")
    (lab / "guests" / "edge-1.yml").write_text(
        "# SPDX-License-Identifier: Apache-2.0\n"
        "id: guest:edge-1\nkind: vm\nprovisioning: terraform\nstatus: planned\n"
        "placement: {node: hv-01, vmid: 241, vmid_scheme: freeform}\n"
        "resources:\n  cpu: {cores: 2}\n  memory: {size_mb: 2048}\n"
        "  disks: [{name: rootfs, size_gb: 16, pool: fast}]\n"
        "image: {logical: debian-13-cloudinit, kind: template-clone, os_type: linux-6}\n"
        "cloudinit: {user: ansible, ssh_authorized_keys: [operator]}\n"
        f"network: {{zone: mgmt, ip: {GUEST}}}\n"
        f"capability: {capability}\nbackup: {{policy: none}}\n"
        "owners: {primary: platform-team}\nbaseline: {names: [base]}\n"
    )
    rows = {n: r["capability"] for n, r in reg["services"].items()}
    incumbents = {
        slot: {"service": next(n for n, c in rows.items() if c == slot), "why": "fictional"}
        for slot in REQUIRED
        if slot != "edge"
    }
    sel = {
        "profile": "edge-pilot",
        "hosts": {"edge-1": {"guest": "guest:edge-1"}},
        "slots": {"edge": [{"provider": "caddy", "instance": "edge",
                            "placement": {"edge": "edge-1"}}]},
        "incumbents": incumbents,
    }  # fmt: skip
    if grant:
        sel["grants"] = {"egress": {"caddy": {"edge": ["internet"]}}}
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


def _args(ov: Path) -> list[str]:
    return ["--root", str(ROOT), "--overlay", str(ov),
            "--keyring", str(ROOT / "examples" / "keyring" / "keyring.json"),
            "--mcp-catalog", str(ROOT / "examples" / "mcp")]  # fmt: skip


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
def test_roles_holds_only_the_contributed_roles():
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["caddy", "caddy_auth_proxy"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))
    manifest = ld.load_yaml(MODULE / "module.yml")
    files = [c["file"] for c in manifest["contributes"]["roles"]]
    assert files == ["roles/caddy", "roles/caddy_auth_proxy"]
    (host,) = manifest["requires"]["hosts"]
    assert host["roles"] == ["role:caddy", "role:caddy_auth_proxy"]  # Caddy first


def test_the_manifest_fills_edge_reaches_only_the_internet_and_publishes_nothing():
    manifest = ld.load_yaml(MODULE / "module.yml")
    assert list(manifest["provides"]["slots"]) == ["edge"]
    assert manifest["egress"] == [
        {"host": "edge", "to": ["internet"], "purpose": manifest["egress"][0]["purpose"]}
    ]
    rows = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]
    assert list(rows) == ["edge"]  # auth-proxy is no slot: the overlay keeps that row
    assert "public_hostname" not in rows["edge"] and "version" not in rows["edge"]
    assert {c["secret"] for c in manifest["credentials"]} == {
        "secret:caddy/acme-dns-token", "secret:caddy/auth-proxy-cookie-secret",
        "secret:caddy/hub-client-cert", "secret:caddy/hub-client-key",
    }  # fmt: skip


def test_the_pins():
    manifest = ld.load_yaml(MODULE / "module.yml")
    caddy = ld.load_yaml(MODULE / "roles" / "caddy" / "defaults" / "main.yml")
    auth = ld.load_yaml(MODULE / "roles" / "caddy_auth_proxy" / "defaults" / "main.yml")
    ref = caddy["caddy_image"]
    assert ref.split("@")[0] == f"docker.io/library/caddy:{manifest['product']['version']}-alpine"
    assert ref.split("@")[1].startswith("sha256:") and len(ref.split("@")[1]) == 71
    assert auth["caddy_auth_proxy_image"].split("@")[0].endswith(":v7.15.5-alpine")
    assert caddy["caddy_lego_checksums_release"] == caddy["caddy_lego_version"]
    # the ACME client's pin equal to the secrets role's, and CI's Caddy equal to the product:
    # tools/tests/test_pin_consistency.py


# ----------------------------------------------------------------------------- an overlay


def test_an_overlay_placing_caddy_on_a_guest_checks_clean_and_renders(tmp_path, capsys):
    ov = overlay(tmp_path / "ov")
    code, out = _check(ov, capsys)
    assert code == 0, out
    assert "warning: caddy/edge on edge-1: egress to internet is NOT enforced" in out, out
    dest = tmp_path / "out"
    code = mcli.main(["render", *_args(ov), "--out", str(dest)])
    out = capsys.readouterr().out
    assert code == 0, out
    books = yaml.safe_load((dest / "modules.yml").read_text())
    (play,) = [p for p in books if p["hosts"] == "mod_caddy_edge"]
    assert play["become"] is True
    assert [r["role"].rsplit("/", 1)[1] for r in play["roles"]] == ["caddy", "caddy_auth_proxy"]
    pre = [t["ansible.builtin.include_role"] for t in play["pre_tasks"]]
    assert [(p["name"].rsplit("/", 1)[1], p["tasks_from"]) for p in pre] == [
        ("caddy", "readiness"), ("caddy_auth_proxy", "readiness")
    ]  # fmt: skip
    assert without_footprint(play["vars"]) == {"hnx_module_slice": "hnx-caddy-edge.slice"}
    assert (dest / "checks" / "caddy.yml").is_file()


def test_without_the_egress_grant_it_is_refused(tmp_path, capsys):
    code, out = _check(overlay(tmp_path, grant=False), capsys)
    assert code == 1 and "site: caddy: host edge egresses to internet without a grant" in out, out


def test_a_guest_that_is_not_an_edge_is_refused(tmp_path, capsys):
    code, out = _check(overlay(tmp_path, capability="cap:notify"), capsys)
    assert code == 1 and "cap:edge" in out, out


def test_a_registry_row_that_differs_is_named(tmp_path, capsys):
    ov = overlay(tmp_path)
    reg = ld.load_yaml(ov / "lab" / "services.yml")
    reg["services"]["edge"]["port"] = 8443
    (ov / "lab" / "services.yml").write_text(_dump(reg))
    code, out = _check(ov, capsys)
    assert code == 1
    assert "registry: services.edge.port: caddy (instance edge) contributes 443" in out, out


# ----------------------------------------------------------------------------- conformance


def _factory():
    target = load_target(str(MODULE / "conformance" / "target.yml"), root=ROOT)
    binding = target.binding("edge")
    assert binding.adapter == "homelabnext.conform.adapters.caddy:make"
    assert binding.config == {"caddy_env": "HNX_CADDY"}
    return make_factory(binding, root=ROOT)


def test_the_edge_suite_passes_through_the_target_against_a_real_caddy(monkeypatch):
    monkeypatch.setenv("HNX_CADDY", caddy_binary())
    results = claimed_checks(MODULE / "conformance" / "target.yml", "edge", _factory())
    failed = sorted(r.check for r in results if r.status != "pass")
    assert failed == ["forwarded-for-appended"], results  # SHOULD: Caddy replaces a client's XFF
    assert next(r for r in results if r.check == "forwarded-for-appended").severity == "should"


@pytest.mark.parametrize("dropped", ["request_header -*auth", "import hnx_strip_foreign_identity"])
def test_without_a_strip_the_spoof_check_fails(monkeypatch, dropped):
    """The platform's strip and the foreign-identity strip each matter: drop either from the
    configuration and the forgery reaches the upstream."""
    from homelabnext.conform.adapters import caddy as adapter

    monkeypatch.setenv("HNX_CADDY", caddy_binary())
    real = adapter.CaddyEdge.caddyfile

    def unstripped(self):
        return "\n".join(line for line in real(self).split("\n") if dropped not in line)

    monkeypatch.setattr(adapter.CaddyEdge, "caddyfile", unstripped)
    results = run_checks(edge_suite.SUITE, _factory())
    failed = {r.check for r in results if r.status != "pass"}
    assert "spoofed-identity-header-stripped" in failed, results


# ------------------------------------------------- signed out: a page load, or a script's request
APP = "app.example.test"
URI = "/reports/view?id=7&tab=a+b&next=/x?y=1"
MODE = "Sec-Fetch-Mode"
SIGN_IN = f"/oauth2/sign_in?rd=http://{APP}{quote_plus(URI)}"
#: what a browser sends for a request that is not a page load
SCRIPT_MODES = ("cors", "same-origin", "no-cors", "websocket")


class _Front:
    """The generated ``hnx_forward_auth`` on the real binary (the conformance adapter's Caddy),
    before one app, with a stand-in that answers the check as the auth proxy does: 401 with no
    session, 403 for a signed-in user in none of the site's groups, else 202 with the identity
    headers."""

    def __init__(self):
        from homelabnext.conform.adapters import caddy as adapter

        self.reached: list[Request] = []  # what the app received
        self.asked: list[str] = []  # the paths the auth proxy was asked
        self.edge = adapter.CaddyEdge(caddy_binary())
        self.edge.add_upstream("app", self._app)
        self.edge.add_route(APP, "app", auth=True)

        def auth_proxy(h):
            self.asked.append(h.path)
            url = urlsplit(h.path)
            if url.path != "/oauth2/auth":
                return adapter._reply(h, Response(200, "the auth proxy's own page"))
            user, _, group = h.headers.get("Cookie", "").partition("=")[2].partition(":")
            if not user:
                return adapter._reply(h, Response(401, "Unauthorized"))
            if group not in parse_qs(url.query)["allowed_groups"][0].split(","):
                return adapter._reply(h, Response(403, "Forbidden"))
            return adapter._reply(
                h, Response(202, "", dict.fromkeys(IDENTITY_HEADERS.headers, user))
            )

        self.edge._auth_server.respond = auth_proxy
        self.edge._load()
        self.group = adapter._GROUPS

    def _app(self, request: Request) -> Response:
        self.reached.append(request)
        return Response(200, "the app")

    def session(self, user: str, group: str) -> tuple[str, str]:
        return "Cookie", f"{AUTH_PROXY_COOKIE}={user}:{group}"

    def ask(self, *headers: tuple[str, str], method: str = "GET", uri: str = URI):
        """One request with exactly these headers, repeated and empty ones included."""
        self.reached.clear()
        self.asked.clear()
        conn = http.client.HTTPConnection(LOOPBACK, self.edge._port, timeout=10)
        try:
            conn.putrequest(method, uri, skip_host=True, skip_accept_encoding=True)
            for k, v in (("Host", APP), *headers):
                conn.putheader(k, v)
            conn.endheaders()
            r = conn.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read().decode()
        finally:
            conn.close()


@pytest.fixture(scope="module")
def front():
    f = _Front()
    yield f
    f.edge.close()


@pytest.mark.parametrize(
    "sent",
    [
        pytest.param([], id="no-header"),  # curl, an app, an old browser, the health probe
        pytest.param(["navigate"], id="page-load"),
        pytest.param(["Navigate"], id="other-case"),
        pytest.param(["NAVIGATE"], id="upper-case"),
        pytest.param([""], id="empty"),  # says nothing: treated as no header
        pytest.param(["navigate", "cors"], id="navigate-first-of-two"),
        pytest.param(["cors", "navigate"], id="navigate-second-of-two"),
    ],
)
def test_signed_out_a_page_load_is_sent_to_sign_in_with_its_whole_address(front, sent):
    """Where the header leaves it open, the redirect of before: a script then sees the error it
    saw before, while a person who got the 401 would be stranded on a line of text."""
    status, headers, _ = front.ask(*((MODE, v) for v in sent))
    assert (status, headers["location"]) == (302, SIGN_IN)
    assert parse_qs(urlsplit(headers["location"]).query)["rd"] == [f"http://{APP}{URI}"]
    assert front.reached == []


@pytest.mark.parametrize("method", ["GET", "POST", "HEAD", "OPTIONS"])
@pytest.mark.parametrize(
    "sent",
    [
        *(pytest.param([m], id=m) for m in SCRIPT_MODES),
        pytest.param(["CORS"], id="upper-case"),
        pytest.param(["cors", "no-cors"], id="two-and-neither-a-page"),
        pytest.param(["navigate-x"], id="longer-than-navigate"),
        pytest.param(["x-navigate"], id="ends-in-navigate"),
    ],
)
def test_signed_out_a_script_gets_a_401_it_can_read_and_no_redirect(front, sent, method):
    """A redirect to the sign-in page's host is a network error to ``fetch``: the script could not
    tell "signed out" from "no answer".  No ``WWW-Authenticate``: a browser would open its own
    password box on it."""
    status, headers, body = front.ask(*((MODE, v) for v in sent), method=method)
    assert status == 401
    assert "location" not in headers and "www-authenticate" not in headers
    assert headers["cache-control"] == "no-store"
    assert headers["content-type"] == "text/plain; charset=utf-8"
    assert body == ("" if method == "HEAD" else SIGNED_OUT_BODY)
    assert front.reached == []


@pytest.mark.parametrize("mode", [None, "navigate", "", *SCRIPT_MODES])
def test_signed_in_the_fetch_mode_changes_nothing(front, mode):
    """The header only chooses between two refusals: a member is let in and a person outside the
    site's groups gets the auth proxy's 403, whatever it says."""
    sent = [] if mode is None else [(MODE, mode)]
    status, headers, body = front.ask(front.session("alice", front.group), *sent)
    assert (status, body) == (200, "the app") and "location" not in headers
    (got,) = front.reached
    assert got.headers.get("cookie", "") == ""  # the session stays the auth proxy's
    status, headers, _ = front.ask(front.session("mallory", "elsewhere"), *sent)
    assert status == 403 and "location" not in headers
    assert front.reached == []


@pytest.mark.parametrize("mode", ["navigate", *SCRIPT_MODES])
def test_a_forged_identity_gets_no_further_with_a_fetch_mode(front, mode):
    from homelabnext.conform.adapters import caddy as adapter

    forged = [(name, "root") for name in adapter._forged_names()]
    status, _, _ = front.ask((MODE, mode), *forged)
    assert status == (302 if mode == "navigate" else 401) and front.reached == []
    status, _, _ = front.ask((MODE, mode), *forged, front.session("alice", front.group))
    (got,) = front.reached
    # every identity header the app received, in any spelling, holds the auth proxy's user alone
    assert status == 200 and got.headers["x-auth-user"] == "alice"


@pytest.mark.parametrize("mode", ["navigate", "cors"])
def test_the_auth_proxys_own_paths_are_not_checked(front, mode):
    status, _, body = front.ask((MODE, mode), uri="/oauth2/sign_in?rd=x")
    assert (status, body) == (200, "the auth proxy's own page")
    assert front.asked == ["/oauth2/sign_in?rd=x"]


# ----------------------------------------------------------------------------- the Caddyfile
# documentation addresses: a proxy, the client it names, and an address a client forges
PROXY = "192.0.2.1"  # no-raw-endpoint: allow a documentation-range proxy
CLIENT = "203.0.113.7"  # no-raw-endpoint: allow a documentation-range client
FORGED = "198.51.100.9"  # no-raw-endpoint: allow a documentation-range forged entry


def _role_vars(**over) -> dict:
    role = MODULE / "roles" / "caddy"
    v = {**ld.load_yaml(role / "defaults" / "main.yml"), **ld.load_yaml(role / "vars" / "main.yml")}
    v.update(caddy_logical_id="edge", **over)
    # the one Jinja expression among them, rendered as Ansible does
    env = jinja2.Environment(autoescape=jinja2.select_autoescape(default_for_string=False))
    block = env.from_string(v["caddy_trusted_proxies_block"]).render(v)
    v["caddy_trusted_proxies_block"] = block
    return v


def _role_caddyfile(**over) -> str:
    role = MODULE / "roles" / "caddy"
    v = _role_vars(**over)
    text = (role / "templates" / "Caddyfile.j2").read_text()
    assert "{%" not in text  # plain substitutions only, so no Jinja is needed to render it here
    return re.sub(r"\{\{ ([a-z_]+) \}\}", lambda m: str(v[m[1]]), text)


@pytest.mark.parametrize("trusted", [[], [f"{PROXY}/32"]], ids=["default", "trusted-proxy"])
def test_caddy_adapts_the_role_caddyfile_with_the_generated_sites(tmp_path, trusted):
    binary = caddy_binary()
    files = generate(
        load_registry(TWO_LAB), ["caddy"], {"edge_hosts": ["edge-01", "core-01", "idp-01"]}
    )
    sites = files["caddy"]["caddy/sites.caddy"]
    over = {"caddy_trusted_proxies": trusted, "caddy_client_ip_header": "Cf-Connecting-Ip"}
    if trusted:  # what tasks/render.yml does to the sites then
        v = _role_vars(**over)
        sites = re.sub(
            v["caddy_site_log_pattern"], lambda _: v["caddy_site_forwarded_strip"], sites
        )
    (tmp_path / "Caddyfile").write_text(_role_caddyfile(**over))
    (tmp_path / "sites.caddy").write_text(sites)
    r = subprocess.run(
        [binary, "adapt", "--config", str(tmp_path / "Caddyfile"), "--adapter", "caddyfile"],
        capture_output=True, text=True, env={"PATH": os.environ.get("PATH", ""),
                                             "HOME": str(tmp_path), "HNX_SECRET_STATUS_FRONT_DOOR_SECRET": "x"},
    )  # fmt: skip
    assert r.returncode == 0, r.stderr
    doc = json.loads(r.stdout)
    assert doc["apps"]["tls"]["certificates"]["load_files"] == [
        {"certificate": "/etc/hnx-edge/certs/edge.crt", "key": "/etc/hnx-edge/certs/edge.key",
         "tags": ["cert0"]}
    ]  # fmt: skip
    assert "automation" not in doc["apps"]["tls"]  # Caddy obtains no certificate itself
    servers = doc["apps"]["http"]["servers"]
    (https,) = [s for s in servers.values() if s["listen"] == [":8443"]]
    assert https["automatic_https"] == {"disable_certificates": True, "disable_redirects": True}
    assert https["tls_connection_policies"] == [{"certificate_selection": {"any_tag": ["cert0"]}}]
    assert https["protocols"] == ["h1", "h2"]
    # nothing decides on the address a header names
    assert '"client_ip"' not in json.dumps(https["routes"])
    if trusted:
        assert https["trusted_proxies"] == {"source": "static", "ranges": trusted}
        assert https["trusted_proxies_strict"] == 1
        assert https["client_ip_headers"] == ["Cf-Connecting-Ip"]
    else:
        assert not {"trusted_proxies", "trusted_proxies_strict", "client_ip_headers"} & set(https)
    hosts = [h for r_ in https["routes"] for m in r_.get("match", []) for h in m.get("host", [])]
    assert sorted(hosts) == ["hub.example.internal", "sso.example.internal"]
    for route in https["routes"]:
        if not route.get("match"):
            continue
        first = route["handle"][0]["routes"][0]
        assert "match" not in first
        deleted = {d for h in first["handle"] if h["handler"] == "headers"
                   for d in h["request"]["delete"]}  # fmt: skip
        assert {"*auth-request*", "*auth_request*", "*remote-user*"} <= deleted
    catch_all = https["routes"][-1]
    assert "match" not in catch_all  # the last route: every name no site has
    assert catch_all["handle"][0]["routes"][0]["handle"] == [
        {"handler": "static_response", "status_code": 404, "body": "no such site"}
    ]
    (health,) = [s for s in servers.values() if s["listen"] == [f"{LOOPBACK}:8081"]]
    assert health["routes"][0]["match"] == [{"host": [LOOPBACK]}]
    # the default logger redacts credentials in the request's query and headers
    enc = doc["logging"]["logs"]["default"]["encoder"]
    assert enc["format"] == "filter" and enc["wrap"]["format"] == "json"
    assert enc["fields"]["request>uri"]["filter"] == "query"
    assert {"type": "replace", "parameter": "ApiKey", "value": "REDACTED"} in enc["fields"][
        "request>uri"
    ]["actions"]
    assert enc["fields"]["request>headers>Cookie"]["filter"] == "replace"


@pytest.mark.parametrize("trusted", [True, False], ids=["from-the-proxy", "from-anyone-else"])
def test_only_a_trusted_peer_names_the_client_and_upstreams_get_the_same_headers(tmp_path, trusted):
    """The role's own `servers` lines and header strip on the real binary, on loopback: the log's
    client_ip is Cf-Connecting-Ip only when the direct peer is trusted (else the spoofed headers
    are ignored), remote_ip stays the peer, and the upstream sees no client-chosen X-Forwarded-*."""
    binary = caddy_binary()
    seen: list[dict] = []

    class Upstream(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    upstream = http.server.HTTPServer((LOOPBACK, 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    with socket.socket() as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    # the client connects from loopback: trusted itself, or only a documentation address is
    proxy = f"{LOOPBACK}/32" if trusted else f"{PROXY}/32"
    v = _role_vars(caddy_trusted_proxies=[proxy], caddy_client_ip_header="Cf-Connecting-Ip")
    log = tmp_path / "access.log"
    (tmp_path / "Caddyfile").write_text(
        "{\n\tadmin off\n\tauto_https off\n\tpersist_config off\n"
        "\tservers {\n\t\tprotocols h1" + v["caddy_trusted_proxies_block"] + "\n\t}\n}\n"
        f"http://:{port} {{\n\tbind {LOOPBACK}\n{v['caddy_site_forwarded_strip']}"
        f"\treverse_proxy {LOOPBACK}:{upstream.server_port}\n"
        f"\tlog {{\n\t\toutput file {log}\n\t}}\n}}\n"
    )
    headers = {
        "Cf-Connecting-Ip": CLIENT,
        "X-Forwarded-For": f"{FORGED}, {CLIENT}",
        "X-Forwarded-Host": "evil.example.test",
        "X-Forwarded-Proto": "gopher",
    }
    proc = subprocess.Popen(
        [binary, "run", "--config", str(tmp_path / "Caddyfile"), "--adapter", "caddyfile"],
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            try:
                c = http.client.HTTPConnection(LOOPBACK, port, timeout=5)
                c.request("GET", "/", headers=headers)
                assert c.getresponse().status == 204
                break
            except ConnectionRefusedError:
                assert proc.poll() is None, "caddy stopped"
                time.sleep(0.1)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        upstream.shutdown()
        upstream.server_close()
    (line,) = [json.loads(x) for x in log.read_text().splitlines()]
    assert line["request"]["remote_ip"] == LOOPBACK
    assert line["request"]["client_ip"] == (CLIENT if trusted else LOOPBACK)
    (got,) = seen
    assert got["x-forwarded-for"] == LOOPBACK
    assert got["x-forwarded-host"] == f"{LOOPBACK}:{port}"
    assert got["x-forwarded-proto"] == "http"


# ----------------------------------------------------------------------------- lint


def test_role_lint_passes_the_roles_and_the_lifecycle_playbooks():
    lint = [sys.executable, str(ROOT / "tools" / "role_lint.py")]
    r = subprocess.run(
        [*lint, str(MODULE / "roles" / "caddy"), str(MODULE / "roles" / "caddy_auth_proxy")],
        capture_output=True, text=True,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    r = subprocess.run([*lint, "--playbook", *books, "--inventory", inv],
                       capture_output=True, text=True)  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "script", ["caddy_export_script", "caddy_restore_script", "caddy_probe_script"]
)
def test_the_roles_scripts_compile(script):
    v = ld.load_yaml(MODULE / "roles" / "caddy" / "vars" / "main.yml")
    compile(v[script], script, "exec")


# ----------------------------------------------------------------------------- the health probe


def _pki(tmp: Path) -> dict[str, Path]:
    """A throwaway CA, a server certificate for the hub's name and a client certificate."""
    openssl = require_tool("openssl")

    def run(*args):
        subprocess.run([openssl, *args], check=True, capture_output=True, cwd=tmp)

    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", "ca.key", "-out", "ca.pem", "-days", "1", "-subj", "/CN=test-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")  # fmt: skip
    for name, ext, use in (("server", "status-hub.svc.example.internal", "serverAuth"),
                           ("client", "edge-01", "clientAuth")):  # fmt: skip
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={ext}")  # fmt: skip
        (tmp / f"{name}.ext").write_text(
            f"subjectAltName=DNS:{ext}\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={use}\n"
        )
        run("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", f"{name}.pem", "-days", "1", "-extfile", f"{name}.ext")  # fmt: skip
    return {k: tmp / k for k in ("ca.pem", "server.pem", "server.key", "client.pem", "client.key")}


class _Upstream:
    """A loopback TLS server answering 403 (the hub without a front door), optionally requiring
    a client certificate from the CA."""

    def __init__(self, pki: dict[str, Path], require: bool):
        import socket
        import ssl
        import threading

        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(pki["server.pem"], pki["server.key"])
        if require:
            self.ctx.load_verify_locations(pki["ca.pem"])
            self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.sock = socket.create_server((LOOPBACK, 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        import contextlib
        import ssl

        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with (
                contextlib.suppress(OSError, ssl.SSLError),
                conn,
                self.ctx.wrap_socket(conn, server_side=True) as s,
            ):
                s.recv(1024)
                s.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")

    def close(self):
        self.sock.close()


def _probe(tmp: Path, pki: dict[str, Path], port: int) -> dict:
    v = ld.load_yaml(MODULE / "roles" / "caddy" / "vars" / "main.yml")
    tls = tmp / "edge-tls"
    (tls / "edge").mkdir(parents=True)
    (tls / "pki").mkdir()
    shutil.copy(pki["client.pem"], tls / "edge" / "hub-client-cert.pem")
    shutil.copy(pki["client.key"], tls / "edge" / "hub-client-key.pem")
    shutil.copy(pki["ca.pem"], tls / "pki" / "internal-ca.pem")
    sites = (
        GOLDEN_SITES.read_text()
        .replace(f"https://{HUB}:8099", f"https://{LOOPBACK}:{port}")
    )  # fmt: skip
    spec = {"bind": LOOPBACK, "port": 1, "names": [], "bundle": str(pki["ca.pem"]),
            "timeout": 5, "sites": sites, "tls_dir": "/etc/hnx/edge-tls", "tls_root": str(tls),
            "marks": v["caddy_identity_marks"]}  # fmt: skip
    r = subprocess.run([sys.executable, "-I", "-c", v["caddy_probe_script"], json.dumps(spec)],
                       input="null", capture_output=True, text=True, timeout=60)  # fmt: skip
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


GOLDEN_SITES = ROOT / "tests" / "generators" / "edge" / "golden" / "caddy" / "sites.caddy"


@pytest.mark.parametrize(("require", "without"), [(True, "refused"), (False, "answered")])
def test_the_health_probe_tells_an_mtls_upstream_that_refuses_from_one_that_does_not(
    tmp_path, require, without
):
    pki = _pki(tmp_path)
    up = _Upstream(pki, require)
    try:
        found = _probe(tmp_path, pki, up.port)
    finally:
        up.close()
    # the hub's site: refused without the edge's client certificate (only when the upstream
    # requires one), answered with it, verified against the lab CA by the hub's name
    assert found["mtls"] == {"hub.example.internal": {"without": without, "with": "answered"}}
    assert set(found["upstream_tls"]) == {"sso.example.internal"}  # the IdP: TLS, no client cert


@pytest.mark.static
def test_the_access_log_redacts_the_header_and_query_credentials_the_public_products_take():
    """F27: X-Api-Key (the request manager's admin key), key= and ical_token= (project feeds) and
    id_token_hint= (the IdP's logout) were logged verbatim, to the SIEM and the lake for a year."""
    vars_ = yaml.safe_load((MODULE / "roles" / "caddy" / "vars" / "main.yml").read_text())
    fields = vars_["caddy_access_log_redact_fields"]
    for header in ("X-Api-Key", "Authorization", "Cookie"):
        assert f"request>headers>{header} replace REDACTED" in fields, header
    # auth= and authorization=: ntfy takes the whole credential as a query (websocket clients)
    for param in (
        "key",
        "ical_token",
        "id_token_hint",
        "secret",
        "password",
        "auth",
        "authorization",
    ):
        assert f"\t\treplace {param} REDACTED\n" in fields, param
    assert "ical_token" in fields.split("resp_headers>Location regexp")[1]


def test_the_conformance_adapters_caddy_admin_api_is_a_private_unix_socket(
    short_sock_dir, monkeypatch
):
    """F14: the admin API (``POST /load`` with no credential) was on a loopback TCP port, so any
    local process could replace the running configuration and serve the operator's files."""
    import http.server
    import socketserver
    import tempfile
    import threading

    from homelabnext.conform.adapters import caddy as adapter

    monkeypatch.setattr(tempfile, "tempdir", str(short_sock_dir))  # where the adapter's folder goes
    edge = adapter.CaddyEdge("caddy")
    got: list[tuple[str, bytes]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    try:
        text = edge.caddyfile()
        admin = next(x for x in text.splitlines() if x.strip().startswith("admin "))
        assert admin.strip() == f"admin unix//{edge._admin_socket()}|0600"
        assert adapter._LOOPBACK not in admin  # no TCP admin listener
        assert os.stat(edge._tmp.name).st_mode & 0o077 == 0  # the socket's directory is private
        srv = socketserver.UnixStreamServer(edge._admin_socket(), Handler)
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        try:
            edge._post_load("{ }\n")
        finally:
            srv.shutdown()
            srv.server_close()
        assert got == [("/load", b"{ }\n")]
    finally:
        edge.close()
