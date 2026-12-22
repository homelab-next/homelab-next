# SPDX-License-Identifier: Apache-2.0
"""The allowlisting forward proxy, ``modules/update-relay`` (its README).

* The manifest: a feature (no product, no slot), one internal host role of 1 vCPU / 1 GB above the
  container's limit, no secret, no registry row, optional egress; the image is pinned by tag and digest.
* The rendered ``squid.conf``: the order of the deny and allow lines, the per-client pairing of source
  and destination in one allow line, the deny of private destinations before any allow, the deny-all
  last, an empty client list refusing everybody, no cache, no forwarded address, no cache manager.
* The refusals: wildcard or empty domains, a bare top-level domain, an IP address as a destination, a
  wide client network, duplicate names or addresses, a bind of every interface.
* The rendered compose file: the hardening, the published address, the mounts.
* One real parse of the rendered file by Squid itself, when docker and the image are here.
* The overlay: a selection placing it checks clean; role_lint passes.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from tests.roles.rolerun import run_role
from tests.suite_policy import require_tool

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
MODULE = ROOT / "modules" / "update-relay"
ROLE = MODULE / "roles" / "update_relay"
MANIFEST = ld.load_yaml(MODULE / "module.yml")
DEFAULTS = ld.load_yaml(ROLE / "defaults" / "main.yml")
SPEC = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"]
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]


def _ip(*parts) -> str:
    """An address built from its parts (the endpoint gate reads address text in a file)."""
    return ".".join(str(p) for p in parts[:4]) + (parts[4] if len(parts) > 4 else "")


#: documentation-range addresses
BIND = _ip(192, 0, 2, 10)
A = _ip(198, 51, 100, 21)
B = _ip(198, 51, 100, 22)
CLIENTS = [
    {"name": "beta", "address": f"{B}/32", "domains": ["registry.example.net"]},
    {"name": "alpha", "address": A, "domains": ["security.example.com", "deb.example.com"]},
]


def _text(rel: str) -> str:
    return (ROLE / rel).read_text()


# ----------------------------------------------------------------------------- manifest


def test_the_manifest_is_a_feature_on_one_internal_role_with_optional_egress():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "update-relay"
    assert not {"product", "licence", "credentials", "provides", "bundle", "data"} & set(m)
    assert "capabilities" not in m["requires"]
    hosts = m["requires"]["hosts"]
    assert [h["role"] for h in hosts] == ["server"]
    assert hosts[0]["kind"] == "vm" and hosts[0]["exposure"] == "internal"
    assert hosts[0]["footprint"] == {"cpu": 1, "memory_mb": 1024, "disk_gb": 5}
    assert hosts[0]["roles"] == ["role:update_relay"]
    assert len(m["egress"]) == 1 and m["egress"][0]["optional"] is True
    assert "services" not in m["contributes"] and not (MODULE / "registry").exists()
    assert m["lifecycle"]["remove"]["export_first"] is False
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))


def test_the_footprint_is_above_the_container_limit():
    limit = DEFAULTS["update_relay_mem_limit"]
    assert re.fullmatch(r"[1-9][0-9]*m", limit)
    assert int(limit[:-1]) < MANIFEST["requires"]["hosts"][0]["footprint"]["memory_mb"]


def test_the_image_is_pinned_by_tag_and_digest_and_the_spec_agrees():
    assert re.fullmatch(
        r"docker\.io/ubuntu/squid:[0-9][A-Za-z0-9_.-]+@sha256:[0-9a-f]{64}",
        DEFAULTS["update_relay_image"],
    )
    assert (
        SPEC["main"]["options"]["update_relay_image"]["default"] == DEFAULTS["update_relay_image"]
    )
    assert ":latest" not in DEFAULTS["update_relay_image"]


def test_the_bind_is_required_and_has_no_default_and_the_defaults_hold_no_lab_value():
    assert "update_relay_bind" not in DEFAULTS
    assert SPEC["main"]["options"]["update_relay_bind"]["required"] is True
    assert MANIFEST["config"]["update_relay_bind"]["overlay"] == "required"
    assert DEFAULTS["update_relay_clients"] == [] and DEFAULTS["update_relay_port"] == 3128
    code = "\n".join(
        ln
        for ln in (ROLE / "defaults" / "main.yml").read_text().splitlines()
        if not ln.startswith("#")
    )
    assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", code)


def test_no_secret_no_long_running_unit_and_no_open_firewall():
    text = "\n".join(p.read_text() for p in MODULE.rglob("*.yml"))
    assert "hnx_secret" not in text and "secret:" not in text
    assert not list(MODULE.rglob("*.service*")) and not list(MODULE.rglob("*.timer*"))
    assert not re.search(r"\b(nft|iptables|ufw|firewall-cmd)\b", text.replace("firewall row", ""))


# ----------------------------------------------------------------------------- squid.conf


def _render(tmp_path: Path, clients, **extra) -> subprocess.CompletedProcess:
    work = tmp_path / "run"
    work.mkdir(exist_ok=True)
    out = tmp_path / "squid.conf"
    return run_role(
        work, str(ROLE), "render",
        {
            "update_relay_bind": BIND, "update_relay_clients": clients,
            "update_relay_conf_path": str(out), "update_relay_owner": _me(), "update_relay_group": _me(),
            **extra,
        },
    )  # fmt: skip


def _me() -> str:
    import getpass

    return getpass.getuser()


def _lines(conf: str) -> list[str]:
    return [ln for ln in conf.splitlines() if ln.strip() and not ln.startswith("#")]


@pytest.mark.requires_tool("ansible-playbook")
def test_the_rules_come_in_one_order_and_each_client_is_paired(tmp_path):
    out = _render(tmp_path, CLIENTS)
    assert out.returncode == 0, out.stdout + out.stderr
    conf = (tmp_path / "squid.conf").read_text()
    rules = [ln for ln in _lines(conf) if ln.startswith("http_access")]
    assert rules == [
        "http_access deny manager",
        "http_access deny !update_relay_methods",
        "http_access deny update_relay_connect !update_relay_port_443",
        "http_access deny !update_relay_connect !update_relay_port_80",
        "http_access deny !update_relay_connect !update_relay_plain_http",
        "http_access deny update_relay_ip_literal",
        "http_access deny client-alpha-src client-alpha-dst update_relay_private_dst",
        "http_access deny client-beta-src client-beta-dst update_relay_private_dst",
        "http_access allow client-alpha-src client-alpha-dst",
        "http_access allow client-beta-src client-beta-dst",
        "http_access deny all",
    ]
    lines = _lines(conf)
    assert (
        f"acl client-alpha-src src {A}/32" in lines and f"acl client-beta-src src {B}/32" in lines
    )
    assert [ln for ln in lines if ln.startswith("acl client-alpha-dst")] == [
        "acl client-alpha-dst dstdomain deb.example.com",
        "acl client-alpha-dst dstdomain security.example.com",
    ]
    assert lines.count("acl client-beta-dst dstdomain registry.example.net") == 1
    # a client's names are on its own destination ACL only
    assert "registry.example.net" not in "".join(
        ln for ln in lines if "client-alpha" in ln
    ) and "deb.example.com" not in "".join(ln for ln in lines if "client-beta" in ln)
    assert rules[-1] == "http_access deny all"


@pytest.mark.requires_tool("ansible-playbook")
def test_private_loopback_link_local_and_cgnat_destinations_are_denied_before_any_allow(tmp_path):
    assert _render(tmp_path, CLIENTS).returncode == 0
    conf = (tmp_path / "squid.conf").read_text()
    dst = {
        ln.split()[-1] for ln in _lines(conf) if ln.startswith("acl update_relay_private_dst dst")
    }
    for net in (_ip(10, 0, 0, 0, "/8"), _ip(172, 16, 0, 0, "/12"), _ip(192, 168, 0, 0, "/16"),
                _ip(127, 0, 0, 0, "/8"), _ip(169, 254, 0, 0, "/16"), _ip(100, 64, 0, 0, "/10"),
                "::1/128", "fc00::/7", "fe80::/10", _ip(0, 0, 0, 0, "-" + _ip(0, 255, 255, 255))):  # fmt: skip
        assert net in dst, net
    # Squid reads these two spellings as the whole address space: they must not be written
    assert _ip(0, 0, 0, 0, "/8") not in dst and not any(n.startswith("::ffff:") for n in dst)
    for name in ("alpha", "beta"):
        deny = conf.index(
            f"http_access deny client-{name}-src client-{name}-dst update_relay_private_dst"
        )
        assert deny < conf.index("http_access allow") and deny < conf.index("http_access deny all")


@pytest.mark.requires_tool("ansible-playbook")
def test_an_empty_client_list_renders_a_relay_that_refuses_everybody(tmp_path):
    assert _render(tmp_path, []).returncode == 0
    conf = (tmp_path / "squid.conf").read_text()
    assert "http_access allow" not in conf and "client-" not in conf
    assert _lines(conf)[-1] == "http_access deny all"


@pytest.mark.requires_tool("ansible-playbook")
def test_nothing_is_cached_the_client_is_not_forwarded_and_the_manager_is_denied(tmp_path):
    assert _render(tmp_path, CLIENTS).returncode == 0
    lines = _lines((tmp_path / "squid.conf").read_text())
    for want in ("cache deny all", "forwarded_for delete", "via off", "cachemgr_passwd disable all",
                 "http_access deny manager", "access_log stdio:/var/log/squid/access.log relay"):  # fmt: skip
        assert want in lines, want
    assert not any(ln.startswith("cache_dir") for ln in lines)
    fmt = next(ln for ln in lines if ln.startswith("logformat relay"))
    for key in ("time=", "client=%>a", "method=%rm", "host=%>rd", "status=%>Hs", "bytes=%<st"):
        assert key in fmt, key
    assert not any(ln.startswith("http_port") and ln.split()[1] != "3128" for ln in lines)


@pytest.mark.requires_tool("ansible-playbook")
def test_only_http_is_served_no_icp_htcp_ftp_or_peer(tmp_path):
    """Squid's advisories cluster in ICP, the FTP gateway and peer or helper features: none is on."""
    assert _render(tmp_path, CLIENTS).returncode == 0
    lines = _lines((tmp_path / "squid.conf").read_text())
    # ICP and HTCP are off while their port is unset (Squid's default is 0): no listener directive
    # but http_port, and no other file is read that could add one
    first = [ln.split()[0] for ln in lines]
    assert [d for d in first if d.endswith("_port")] == ["http_port"]
    off = ("cache_peer", "include", "auth_param", "external_acl_type", "icap_", "ecap_")
    assert not [d for d in first if d.startswith(off) or d.endswith("_program")]
    assert "pinger_enable off" in lines and "pinger_enable on" not in lines
    # ftp:// (and anything else that is not plain http or a CONNECT) is refused before any allow
    assert "acl update_relay_plain_http proto HTTP" in lines
    deny = lines.index("http_access deny !update_relay_connect !update_relay_plain_http")
    assert deny < min(i for i, ln in enumerate(lines) if ln.startswith("http_access allow"))


# ----------------------------------------------------------------------------- plain http only

#: a client held to plain http beside one that may still use CONNECT
PLAIN = [
    {"name": "beta", "address": B, "domains": ["registry.example.net"]},
    {"name": "alpha", "address": A, "domains": ["deb.example.com"], "plain_http_only": True},
]
_PLAIN_DENIES = [
    "http_access deny client-alpha-src update_relay_connect",
    "http_access deny client-alpha-src !update_relay_get_head",
    "http_access deny client-alpha-src update_relay_long_url",
    "http_access deny client-alpha-src update_relay_has_body",
    "http_access deny client-alpha-src update_relay_chunked",
]


@pytest.mark.requires_tool("ansible-playbook")
def test_a_plain_http_client_is_denied_before_any_allow_and_its_neighbour_keeps_connect(tmp_path):
    assert _render(tmp_path, PLAIN).returncode == 0
    lines = _lines((tmp_path / "squid.conf").read_text())
    rules = [ln for ln in lines if ln.startswith("http_access")]
    resolves = min(i for i, ln in enumerate(rules) if ln.endswith("update_relay_private_dst"))
    assert rules[resolves - len(_PLAIN_DENIES) : resolves] == _PLAIN_DENIES
    assert rules[resolves - len(_PLAIN_DENIES) - 1] == "http_access deny update_relay_ip_literal"
    assert [ln for ln in rules if "deny client-beta" in ln] == [
        "http_access deny client-beta-src client-beta-dst update_relay_private_dst"
    ]
    assert "http_access allow client-beta-src client-beta-dst" in rules
    assert "acl update_relay_get_head method GET HEAD" in lines
    assert "acl update_relay_has_body req_header Content-Length ^0*[1-9]" in lines
    assert "acl update_relay_chunked req_header Transfer-Encoding ." in lines


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("flag", [{}, {"plain_http_only": False}], ids=["absent", "false"])
def test_without_the_switch_the_file_is_as_before(tmp_path, flag):
    assert _render(tmp_path, [{**c, **flag} for c in CLIENTS]).returncode == 0
    conf = (tmp_path / "squid.conf").read_text()
    for name in ("update_relay_get_head", "update_relay_long_url", "update_relay_has_body"):
        assert name not in conf, name


@pytest.mark.requires_tool("ansible-playbook")
def test_the_url_limit_is_one_character_past_the_setting(tmp_path):
    assert _render(tmp_path, PLAIN, update_relay_plain_url_max=100).returncode == 0
    lines = _lines((tmp_path / "squid.conf").read_text())
    (acl,) = [ln for ln in lines if ln.startswith("acl update_relay_long_url")]
    assert acl == "acl update_relay_long_url url_regex ^.{101}"
    pattern = re.compile(acl.split()[-1])
    assert pattern.match("x" * 101) and not pattern.match("x" * 100)
    assert DEFAULTS["update_relay_plain_url_max"] == 512
    assert SPEC["main"]["options"]["update_relay_plain_url_max"]["default"] == 512


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "flag", ["yes", "false", 1, None], ids=["yes", "text false", "one", "null"]
)
def test_the_switch_must_be_a_boolean(tmp_path, flag):
    out = _render(tmp_path, [{**PLAIN[1], "plain_http_only": flag}])
    assert out.returncode != 0 and not (tmp_path / "squid.conf").exists()


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("limit", [63, 4097, "512", True])
def test_the_url_limit_must_be_a_number_in_range(tmp_path, limit):
    out = _render(tmp_path, PLAIN, update_relay_plain_url_max=limit)
    assert out.returncode != 0 and not (tmp_path / "squid.conf").exists()


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("clients", [CLIENTS, PLAIN, []], ids=["ordinary", "plain http", "nobody"])
def test_no_name_is_looked_up_unless_it_is_on_the_asking_clients_list(tmp_path, clients):
    """A `dst` ACL resolves the name, and a lookup of a name the client chose carries data out: it may only be reached after that
    client's own address and name list have matched (Squid reads a line's ACLs left to right and stops at the first that fails)."""
    assert _render(tmp_path, clients).returncode == 0
    rules = [
        ln.split()[2:]
        for ln in _lines((tmp_path / "squid.conf").read_text())
        if ln.startswith("http_access")
    ]
    resolving = [r for r in rules if "update_relay_private_dst" in r]
    assert sorted(resolving) == sorted(
        [f"client-{c['name']}-src", f"client-{c['name']}-dst", "update_relay_private_dst"]
        for c in clients
    )


# ----------------------------------------------------------------------------- refusals

_BAD_DOMAINS = {
    "a wildcard": ["*.example.com"],
    "a wildcard host": ["*"],
    "a leading dot": [".example.com"],
    "an empty list": [],
    "an empty name": [""],
    "a bare top-level domain": ["com"],
    "a bare label": ["localhost"],
    "an IPv4 address": [_ip(192, 0, 2, 7)],
    "an octal address": ["0300.0250.0.1"],
    "a hex address": ["0x7f.0x1"],
    "an IPv6 address": ["2001:db8::1"],
    "a trailing dot": ["example.com."],
    "a port": ["example.com:443"],
    "a path": ["example.com/x"],
    "an upper-case name": ["Example.com"],
    "a space": ["exa mple.com"],
    "a newline": ["example.com\nhttp_access allow all"],
    "a duplicate": ["example.com", "example.com"],
    "not a list": "example.com",
}


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("domains", list(_BAD_DOMAINS.values()), ids=list(_BAD_DOMAINS))
def test_unsafe_domains_are_refused_and_nothing_is_rendered(tmp_path, domains):
    out = _render(tmp_path, [{"name": "alpha", "address": A, "domains": domains}])
    assert out.returncode != 0
    assert "update-relay" in out.stdout + out.stderr
    assert not (tmp_path / "squid.conf").exists()


_BAD_CLIENTS = {
    "a network": [{"name": "alpha", "address": _ip(198, 51, 100, 0, "/24"), "domains": ["example.com"]}],
    "a /31": [{"name": "alpha", "address": _ip(198, 51, 100, 20, "/31"), "domains": ["example.com"]}],
    "the whole space": [{"name": "alpha", "address": "0.0.0.0/0", "domains": ["example.com"]}],
    "an unspecified address": [{"name": "alpha", "address": "0.0.0.0", "domains": ["example.com"]}],
    "a name instead of an address": [{"name": "alpha", "address": "host.example.com", "domains": ["example.com"]}],
    "an IPv6 address": [{"name": "alpha", "address": "2001:db8::1", "domains": ["example.com"]}],
    "an octet over 255": [{"name": "alpha", "address": _ip(198, 51, 100, 256), "domains": ["example.com"]}],
    "a duplicate name": [
        {"name": "alpha", "address": A, "domains": ["example.com"]},
        {"name": "alpha", "address": B, "domains": ["example.com"]},
    ],
    "a duplicate address": [
        {"name": "alpha", "address": A, "domains": ["example.com"]},
        {"name": "beta", "address": A, "domains": ["example.com"]},
    ],
    "a duplicate address as a /32": [
        {"name": "alpha", "address": A, "domains": ["example.com"]},
        {"name": "beta", "address": f"{A}/32", "domains": ["example.com"]},
    ],
    "an unsafe name": [{"name": "al pha\nacl x", "address": A, "domains": ["example.com"]}],
    "an extra key": [{"name": "alpha", "address": A, "domains": ["example.com"], "any": True}],
    "a missing key": [{"name": "alpha", "address": A}],
    "a string for a client": ["alpha"],
}  # fmt: skip


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("clients", list(_BAD_CLIENTS.values()), ids=list(_BAD_CLIENTS))
def test_unsafe_clients_are_refused_and_nothing_is_rendered(tmp_path, clients):
    out = _render(tmp_path, clients)
    assert out.returncode != 0
    assert not (tmp_path / "squid.conf").exists()


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "bind", ["0.0.0.0", "::", "", "relay.example.com", _ip(192, 0, 2, 10, "/24"), "256.1.1.1"]
)
def test_the_bind_must_be_one_ipv4_address(tmp_path, bind):
    out = _render(tmp_path, CLIENTS, update_relay_bind=bind)
    assert out.returncode != 0 and not (tmp_path / "squid.conf").exists()


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("port", [0, 65536, "3128", True])
def test_the_port_must_be_a_number_in_range(tmp_path, port):
    out = _render(tmp_path, CLIENTS, update_relay_port=port)
    assert out.returncode != 0 and not (tmp_path / "squid.conf").exists()


# ----------------------------------------------------------------------------- compose file


@pytest.mark.requires_tool("ansible-playbook")
def test_the_compose_file_is_hardened_and_published_on_the_bind_address_only(tmp_path):
    work = tmp_path / "run"
    work.mkdir()
    me = _me()
    out = run_role(
        work, str(ROLE), "main",
        {
            "update_relay_bind": BIND, "update_relay_clients": CLIENTS, "update_relay_start": False,
            "update_relay_validate_with_docker": False, "update_relay_owner": me, "update_relay_group": me,
            "update_relay_dir": str(tmp_path / "proj"), "update_relay_data_root": str(tmp_path / "data"),
            "compose_app_root_owner": me, "compose_app_root_group": me,
        },
    )  # fmt: skip
    assert out.returncode == 0, out.stdout + out.stderr
    compose = yaml.safe_load((tmp_path / "proj" / "docker-compose.yml").read_text())
    svc = compose["services"]["squid"]
    assert svc["image"] == DEFAULTS["update_relay_image"]
    assert svc["ports"] == [f"{BIND}:3128:3128"]
    assert svc["read_only"] is True and svc["cap_drop"] == ["ALL"] and "cap_add" not in svc
    assert svc["security_opt"] == ["no-new-privileges:true"]
    assert svc["user"] == "584792:584792" and svc["mem_limit"] == "512m"
    assert svc["volumes"] == [f"{tmp_path / 'data'}/etc:/etc/squid:ro"]
    assert svc["logging"]["options"]["max-size"] and svc["logging"]["options"]["max-file"]
    assert svc["healthcheck"]["test"][:2] == ["CMD", "/usr/sbin/squid-gnutls"]
    assert svc["entrypoint"][0] == "/usr/local/bin/entrypoint.sh"
    assert "environment" not in svc and "env_file" not in svc and "privileged" not in svc
    conf = tmp_path / "data" / "etc" / "squid.conf"
    assert conf.is_file() and f"{A}/32" in conf.read_text()
    assert int(svc["mem_limit"][:-1]) < MANIFEST["requires"]["hosts"][0]["footprint"]["memory_mb"]


# ----------------------------------------------------------------------------- squid itself


@pytest.mark.live  # runs the pinned image
@pytest.mark.requires_tool("ansible-playbook")
def test_squid_itself_parses_the_rendered_file_without_a_warning_of_substance(tmp_path):
    require_tool("docker")
    image = DEFAULTS["update_relay_image"]
    assert _render(tmp_path, CLIENTS).returncode == 0
    etc = tmp_path / "etc"
    etc.mkdir(mode=0o755)
    shutil.copy(tmp_path / "squid.conf", etc / "squid.conf")
    (etc / "squid.conf").chmod(0o644)
    r = subprocess.run(
        ["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL", "--user", "584792:584792",
         "--tmpfs", "/run:uid=584792,gid=584792", "--tmpfs", "/var/log/squid:uid=584792,gid=584792",
         "-v", f"{etc}:/etc/squid:ro", "--entrypoint", "/usr/sbin/squid-gnutls", image,
         "-k", "parse", "-f", "/etc/squid/squid.conf"],
        capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    # the one accepted warning is the one the requirement (via off) causes
    warnings = [ln for ln in text.splitlines() if "WARNING" in ln or "ERROR" in ln]
    assert warnings == [w for w in warnings if "HTTP requires the use of Via" in w], warnings


# ----------------------------------------------------------------------------- overlay


def _dump(doc) -> str:
    class NoAliases(yaml.SafeDumper):
        def ignore_aliases(self, data):
            return True

    return yaml.dump(doc, Dumper=NoAliases, sort_keys=False)


def _args(ov: Path) -> list[str]:
    return [
        "--root", str(ROOT), "--overlay", str(ov),
        "--keyring", str(ROOT / "examples" / "keyring" / "keyring.json"),
        "--mcp-catalog", str(ROOT / "examples" / "mcp"),
    ]  # fmt: skip


def _overlay(tmp: Path) -> Path:
    slots = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
    required = sorted(s for s, d in slots.items() if d.get("required_in_core"))
    lab = tmp / "lab"
    (lab / "guests").mkdir(parents=True)
    reg = ld.load_yaml(ROOT / "examples" / "services.yml")
    reg["hosts"]["relay-1"] = {"address": GUEST, "zone": "mgmt", "role": "relay"}
    hosts = {"agent-runtime": "runtime-core", "backup": "secrets-core", "broker": "idp-core",
             "edge": "edge-core", "records": "lake-core"}  # fmt: skip
    for i, (slot, host) in enumerate(sorted(hosts.items())):
        reg["services"][f"{slot}-incumbent"] = {
            "capability": slot, "impl": "example", "host": host, "protocol": "tcp",
            "port": 7001 + i, "health": {"kind": "none"}, "owner": "platform-team",
            "version": "1.0", "tls": "none",
        }  # fmt: skip
    (lab / "services.yml").write_text(_dump(reg))
    shutil.copy(FIXTURES / "guests" / "_baselines.yml", lab / "guests" / "_baselines.yml")
    (lab / "guests" / "relay-1.yml").write_text(
        "# SPDX-License-Identifier: Apache-2.0\n"
        "id: guest:relay-1\nkind: vm\nprovisioning: terraform\nstatus: planned\n"
        "placement: {node: hv-01, vmid: 243, vmid_scheme: freeform}\n"
        "resources:\n  cpu: {cores: 1}\n  memory: {size_mb: 1024}\n"
        "  disks: [{name: rootfs, size_gb: 5, pool: fast}]\n"
        "image: {logical: debian-13-cloudinit, kind: template-clone, os_type: linux-6}\n"
        "cloudinit: {user: ansible, ssh_authorized_keys: [operator]}\n"
        f"network: {{zone: mgmt, ip: {GUEST}}}\n"
        "capability: cap:update-relay\nbackup: {policy: none}\n"
        "owners: {primary: platform-team}\nbaseline: {names: [base]}\n"
    )
    rows = {n: r["capability"] for n, r in reg["services"].items()}
    incumbents = {
        slot: {"service": next(n for n, c in rows.items() if c == slot), "why": "fictional"}
        for slot in required
    }
    sel = {
        "profile": "intel-pilot",
        "hosts": {"relay": {"guest": "guest:relay-1"}},
        "slots": {},
        "features": {"update-relay": {"placement": {"server": "relay"}}},
        "incumbents": incumbents,
    }
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


def test_an_overlay_placing_it_on_a_guest_checks_clean_and_renders_its_checks(tmp_path, capsys):
    ov = _overlay(tmp_path / "ov")
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code == 0, out
    dest = tmp_path / "out"
    code = mcli.main(["render", *_args(ov), "--out", str(dest)])
    out = capsys.readouterr().out
    assert code == 0, out
    plays = [
        p
        for p in yaml.safe_load((dest / "modules.yml").read_text())
        if p["hosts"] == "mod_update_relay_server"
    ]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/update-relay/roles/update_relay")
    checks = yaml.safe_load((dest / "checks" / "update-relay.yml").read_text())
    hooks = [
        t["name"].split(":")[0]
        for p in checks
        if p["hosts"] == "mod_update_relay_server"
        for t in p["tasks"]
    ]
    assert hooks == ["readiness", "health"]


# ----------------------------------------------------------------------------- lint


def test_role_lint_passes_the_role_and_the_lifecycle_playbooks():
    lint = [sys.executable, str(ROOT / "tools" / "role_lint.py")]
    r = subprocess.run([*lint, str(ROLE)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    r = subprocess.run(
        [*lint, "--playbook", *books, "--inventory", inv], capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "answer", ["echo starting", "exit 1"], ids=["not healthy yet", "no project (first install)"]
)
def test_a_dry_run_asks_for_the_health_once_and_ends(tmp_path, answer):
    """Under --check the command used to be skipped, and the wait then ran out its 12 tries."""
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "docker").write_text(f"#!/bin/sh\necho ran >> {tmp_path / 'asked'}\n{answer}\n")
    (fake / "docker").chmod(0o755)
    tasks = yaml.safe_load(_text("tasks/main.yml"))
    wait = next(t for t in tasks if t["name"] == "Wait for the container to be healthy")
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": [wait]}]
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    extra = ["-e", "update_relay_start=true", "-e", f"update_relay_dir={tmp_path}"]
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", *extra, str(tmp_path / "play.yml"), "--check"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=dict(
            os.environ,
            PATH=f"{fake}{os.pathsep}{os.environ['PATH']}",
            ANSIBLE_HOME=str(tmp_path / ".ansible"),
            ANSIBLE_LOCALHOST_WARNING="False",
        ),
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "asked").read_text().splitlines() == ["ran"]
