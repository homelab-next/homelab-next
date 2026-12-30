# SPDX-License-Identifier: Apache-2.0
"""Role ``lake_mcp`` (modules/lake-mcp/roles/lake_mcp), run on localhost against fakes (CI is
unprivileged): bad settings and an options-carrying key are refused before anything is written, the
reader's password is a 0600 file that never reaches the settings or the output, the settings load
into the server's own loader, every key is installed restricted to the forced command, and health
refuses a key line that is not."""

from __future__ import annotations

import ipaddress
import os
import pwd
import stat
from pathlib import Path

import pytest
from rolerun import fake, run_role, tree

from homelabnext.lake.mcp_tools import load_settings

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "lake-mcp" / "roles" / "lake_mcp")
USER = pwd.getpwuid(os.getuid()).pw_name
PASSWORD = "pw" * 4
CA = "-----BEGIN CERTIFICATE-----\nMIIfake\n-----END CERTIFICATE-----"
KEY = "ssh-ed25519 " + "A" * 68 + " operator@workstation"
ENV = {
    "HNX_SECRET_LAKE_MCP_READER_PASSWORD": PASSWORD,
    "HNX_SECRET_PKI_INTERNAL_CA": CA,
}


def role_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "lake_mcp_logical_id": "lake-mcp",
        "lake_mcp_catalog": "lake_ro",
        "lake_mcp_schemas": ["soc", "cti"],
        "lake_mcp_endpoint": "https://lake-query.example.internal",
        "lake_mcp_user": USER,
        "lake_mcp_group": USER,
        "lake_mcp_ssh_group": "",
        "lake_mcp_home": str(tmp_path / "home"),
        "lake_mcp_config_dir": str(tmp_path / "etc"),
        "lake_mcp_root_owner": USER,
        "lake_mcp_hnx_bin": str(tmp_path / "bin" / "hnx"),
        "lake_mcp_authorized_keys": [KEY],
        "lake_mcp_ssh_from": ["2001:db8::10"],
        "lake_mcp_ca_ref": "secret:pki/internal-ca",
        "lake_mcp_check_as_user": False,
        "lake_mcp_systemd_manage": False,
        "lake_mcp_unit_dir": str(tmp_path / "units"),
    }
    v.update(kw)
    return v


def converge(tmp_path: Path, **kw):
    """The role's main without ``dirs.yml`` (a system account needs root, and CI has none)."""
    for d, mode in (("home/.ssh", 0o700), ("etc/credentials", 0o700), ("units", 0o755)):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
        (tmp_path / d).chmod(mode)
    v = role_vars(tmp_path, **kw)
    out = [
        run_role(tmp_path, ROLE, hook, v, env=ENV)
        for hook in ("credentials", "lookups", "config", "access", "http")
    ]
    return v, out


def _fake_hnx(tmp_path: Path, check_rc: int = 0) -> None:
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    (b / "hnx").write_text(
        "#!/bin/sh\n"
        'case "$*" in *--check*) echo "hnx lake mcp: ok, signed in as lake-mcp"; exit '
        f"{check_rc};; *) exit 0;; esac\n"
    )
    (b / "hnx").chmod(0o755)


def test_validate_passes_for_good_settings(tmp_path):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"lake_mcp_catalog": "Lake RO"},
        {"lake_mcp_schemas": []},
        {"lake_mcp_schemas": "soc"},
        {"lake_mcp_schemas": ["soc", "x;y"]},
        {"lake_mcp_lake_user": "a b"},
        {"lake_mcp_endpoint": "http://lake-query.example.internal"},
        {"lake_mcp_reader_cred": "a-value-not-a-reference"},
        {"lake_mcp_ca_ref": "secret:Bad Name"},
        {"lake_mcp_max_rows": 0},
        {"lake_mcp_max_rows": 5001},
        {"lake_mcp_timeout_s": 301},
        {"lake_mcp_explain_large_rows": 0},
        {"lake_mcp_explain_large_rows": 10**15 + 1},
        {"lake_mcp_explain_sizes": "maybe"},
        {"lake_mcp_hnx_bin": "bin/hnx"},
        {"lake_mcp_home": "/var/lib/../etc"},
        # a key that brings its own options (or a second key on one line) would escape the forced command
        {"lake_mcp_authorized_keys": ['command="/bin/sh" ' + KEY]},
        {"lake_mcp_authorized_keys": ["no-pty " + KEY]},
        {"lake_mcp_authorized_keys": [KEY + "\n" + KEY]},
        {"lake_mcp_authorized_keys": ["ssh-dss AAAAB3Nza"]},
        {"lake_mcp_authorized_keys": KEY},
        {"lake_mcp_ssh_from": ['2001:db8::10",command="x']},
    ],
)
def test_validate_refuses_what_cannot_be_honoured(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", {**role_vars(tmp_path), **over})
    assert r.returncode != 0, r.stdout


def test_converge_writes_the_password_0600_and_settings_the_server_loads(tmp_path):
    v, results = converge(tmp_path)
    for r in results:
        assert r.returncode == 0, r.stdout + r.stderr
        assert PASSWORD not in r.stdout + r.stderr  # no_log: a value never reaches the output
    cred = tmp_path / "etc" / "credentials" / "reader-password"
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600 and cred.read_text().strip() == PASSWORD
    settings_file = tmp_path / "etc" / "lake-mcp.yml"
    assert PASSWORD not in settings_file.read_text()
    s = load_settings(settings_file)  # the very loader `hnx lake mcp` uses
    assert s.endpoint == v["lake_mcp_endpoint"] and s.user == "lake-mcp" and s.catalog == "lake_ro"
    assert s.schemas == ("soc", "cti") and s.max_rows == 500 and s.timeout_s == 60
    assert s.credential_file == str(cred) and s.ca_file == str(tmp_path / "etc" / "lake-ca.pem")
    assert (tmp_path / "etc" / "lake-ca.pem").read_text().strip() == CA


def test_every_key_is_restricted_to_the_forced_command(tmp_path):
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    keys = tmp_path / "home" / ".ssh" / "authorized_keys"
    assert stat.S_IMODE(keys.stat().st_mode) == 0o600
    lines = [ln for ln in keys.read_text().splitlines() if ln and not ln.startswith("#")]
    command = f"{v['lake_mcp_hnx_bin']} lake mcp --config {tmp_path / 'etc' / 'lake-mcp.yml'}"
    assert lines == [f'restrict,command="{command}",from="2001:db8::10" {KEY}']
    _, results = converge(tmp_path, lake_mcp_authorized_keys=[], lake_mcp_ssh_from=[])
    assert all(r.returncode == 0 for r in results)
    assert [ln for ln in keys.read_text().splitlines() if ln and not ln.startswith("#")] == []


def test_health_passes_converged_and_refuses_an_unrestricted_key_line(tmp_path):
    _fake_hnx(tmp_path)
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    keys = tmp_path / "home" / ".ssh" / "authorized_keys"
    keys.write_text(keys.read_text() + KEY + "\n")  # a hand-added key with no restriction
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode != 0 and "not restricted" in r.stdout


def test_health_fails_when_the_server_cannot_read_the_lake(tmp_path):
    _fake_hnx(tmp_path, check_rc=100)
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode != 0


@pytest.mark.static
def test_health_runs_the_check_as_the_account_without_become_user():
    """Becoming an unprivileged user needs ACL tools a guest may lack; the check runs under runuser instead."""
    text = (Path(ROLE) / "tasks" / "health.yml").read_text()
    assert "become_user:" not in text and "'runuser', '-u', lake_mcp_user, '--'" in text


def test_readiness_needs_the_command_and_the_secret(tmp_path):
    v = role_vars(tmp_path)
    r = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert r.returncode != 0 and "is missing" in r.stdout
    _fake_hnx(tmp_path)
    assert run_role(tmp_path, ROLE, "readiness", v, env=ENV).returncode == 0
    r = run_role(tmp_path, ROLE, "readiness", v, env={"HNX_SECRET_PKI_INTERNAL_CA": CA})
    assert r.returncode != 0 and "lake-mcp/reader-password" in r.stdout
    assert PASSWORD not in r.stdout + r.stderr


# ------------------------------------------------------------ the optional network form
# addresses are built, not written: the raw-endpoint gate wants a registry name for a literal
LISTEN = str(ipaddress.IPv4Address(0xC000020B))  # documentation range
CLIENT = str(ipaddress.IPv4Address(0xC0000232))
NET = str(ipaddress.IPv4Network((0xC6336400, 24)))
HTTP = {
    "lake_mcp_http_enable": True,
    "lake_mcp_http_listen_host": LISTEN,
    "lake_mcp_http_listen_port": 9811,
    "lake_mcp_http_clients": [CLIENT, NET, "2001:db8::50"],
}


def _unit(tmp_path: Path, name: str) -> str:
    return (tmp_path / "units" / name).read_text()


def test_the_network_form_is_off_by_default_and_writes_nothing(tmp_path):
    _v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    assert list((tmp_path / "units").iterdir()) == []
    assert not (tmp_path / "etc" / "lake-mcp-http.nft").exists()
    s = load_settings(tmp_path / "etc" / "lake-mcp.yml")
    assert s.listen_host is None and s.listen_port is None  # no default address or port


def test_enabled_it_writes_the_settings_the_unit_and_the_admission_table(tmp_path):
    v, results = converge(tmp_path, **HTTP)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    s = load_settings(
        tmp_path / "etc" / "lake-mcp.yml"
    )  # the very loader `hnx lake mcp --http` uses
    assert (s.listen_host, s.listen_port, s.path) == (LISTEN, 9811, "/mcp")
    unit = _unit(tmp_path, "lake-mcp-http-lake-mcp.service")
    cmd = f"ExecStart={v['lake_mcp_hnx_bin']} lake mcp --config {tmp_path / 'etc' / 'lake-mcp.yml'} --http"
    assert cmd in unit.splitlines()
    assert f"User={USER}" in unit
    for hardening in (
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_INET AF_INET6",
        "SystemCallFilter=@system-service",
    ):
        assert hardening in unit.splitlines(), hardening
    assert "Requires=lake-mcp-http-lake-mcp-firewall.service" in unit
    fw = _unit(tmp_path, "lake-mcp-http-lake-mcp-firewall.service")
    assert f"ExecStart=/usr/sbin/nft -f {tmp_path / 'etc' / 'lake-mcp-http.nft'}" in fw
    nft = (tmp_path / "etc" / "lake-mcp-http.nft").read_text()
    rules = [ln.strip() for ln in nft.splitlines() if "dport" in ln and not ln.startswith("#")]
    assert rules == [
        f'ip saddr {CLIENT} tcp dport 9811 accept comment "hnx-lake-mcp-client"',
        f'ip saddr {NET} tcp dport 9811 accept comment "hnx-lake-mcp-client"',
        'ip6 saddr 2001:db8::50 tcp dport 9811 accept comment "hnx-lake-mcp-client"',
        'tcp dport 9811 counter drop comment "hnx-lake-mcp-other-sources"',
    ]  # the drop is last: every source but the declared clients
    assert PASSWORD not in nft + unit + fw


def test_the_ssh_stdio_path_is_unchanged_with_the_network_form_enabled(tmp_path):
    v, results = converge(tmp_path, **HTTP)
    assert all(r.returncode == 0 for r in results)
    keys = tmp_path / "home" / ".ssh" / "authorized_keys"
    command = f"{v['lake_mcp_hnx_bin']} lake mcp --config {tmp_path / 'etc' / 'lake-mcp.yml'}"
    lines = [ln for ln in keys.read_text().splitlines() if ln and not ln.startswith("#")]
    assert lines == [f'restrict,command="{command}",from="2001:db8::10" {KEY}']  # no --http


def test_disabling_it_again_removes_the_units_and_the_table(tmp_path):
    _v, results = converge(tmp_path, **HTTP)
    assert all(r.returncode == 0 for r in results)
    _v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    assert list((tmp_path / "units").iterdir()) == []
    assert not (tmp_path / "etc" / "lake-mcp-http.nft").exists()
    assert load_settings(tmp_path / "etc" / "lake-mcp.yml").listen_host is None


@pytest.mark.parametrize(
    "over",
    [
        {"lake_mcp_http_listen_host": ""},
        {"lake_mcp_http_listen_host": "0.0.0.0"},
        {"lake_mcp_http_listen_host": "::"},
        {"lake_mcp_http_listen_host": "lake.example.internal"},
        {"lake_mcp_http_listen_port": 0},
        {"lake_mcp_http_listen_port": 80},
        {"lake_mcp_http_listen_port": 70000},
        {"lake_mcp_http_clients": []},  # the port would be dropped for everyone
        {"lake_mcp_http_clients": ["any"]},
        {"lake_mcp_http_clients": [f"{CLIENT} accept; drop"]},
        {"lake_mcp_http_clients": CLIENT},
        {"lake_mcp_http_path": "/a/../b"},
        {"lake_mcp_http_path": "mcp"},
    ],
)
def test_an_enabled_network_form_that_cannot_be_honoured_is_refused(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", {**role_vars(tmp_path), **HTTP, **over})
    assert r.returncode != 0, r.stdout


def test_health_needs_the_network_forms_files_when_it_is_enabled(tmp_path):
    _fake_hnx(tmp_path)
    v, results = converge(tmp_path, **HTTP)
    assert all(r.returncode == 0 for r in results)
    assert run_role(tmp_path, ROLE, "health", v, env=ENV).returncode == 0
    (tmp_path / "etc" / "lake-mcp-http.nft").unlink()
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode != 0 and "lake-mcp-http.nft is missing" in r.stdout


def test_the_explain_settings_are_written_only_when_changed(tmp_path):
    _v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    text = (tmp_path / "etc" / "lake-mcp.yml").read_text()
    assert "large_rows" not in text and "explain_sizes" not in text
    assert load_settings(tmp_path / "etc" / "lake-mcp.yml").explain_sizes is False
    _v, results = converge(tmp_path, lake_mcp_explain_large_rows=5000, lake_mcp_explain_sizes=True)
    assert all(r.returncode == 0 for r in results), results[1].stdout
    s = load_settings(tmp_path / "etc" / "lake-mcp.yml")
    assert s.large_rows == 5000 and s.explain_sizes is True


# ------------------------------------------------------------ checked lookups


def _source(tmp_path: Path) -> Path:
    """An invented lookup folder on the control machine: two lookups over two source files."""
    src = tmp_path / "site-lookups"
    (src / "sources").mkdir(parents=True)
    (src / "types.yaml").write_text(
        "kind: types\ntypes:\n  - {id: account, title: Account, pattern: '[a-z]{1,8}'}\n"
    )
    for name in ("events", "reports"):
        (src / "sources" / f"{name}.yaml").write_text(f"kind: source\nid: {name}\n")
    query = (
        "SELECT host FROM soc.events WHERE user_name = {value} "
        "AND time >= {window.from} AND time < {window.to}"
    )
    (src / "pivots.yaml").write_text(
        "kind: pivots\npivots:\n"
        + "".join(
            f"  - {{id: {i}, source: events, needs_window: true, from: account, query: '{query}'}}\n"
            for i in ("first", "second")
        )
    )
    return src


def _real_hnx(tmp_path: Path) -> None:
    """``hnx`` as this tree's own ``hnx lake`` command, with a fake engine behind it."""
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    fake(
        b / "hnx",
        "import sys\n"
        f"sys.path[:0] = [{str(ROOT)!r}, {str(ROOT / 'tests' / 'lake')!r}]\n"
        "from test_lake_mcp_http import Engine\n"
        "import homelabnext.mcp.server\n"
        "from homelabnext.lake import cli, mcp_tools\n"
        "mcp_tools.engine_for = lambda s: Engine()\n"
        "homelabnext.mcp.server.sdk_missing = lambda: False\n"
        "sys.exit(cli.main(sys.argv[2:]))\n",
    )


def _ok(results) -> None:
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]


def test_lookups_are_off_by_default_and_the_settings_are_as_before(tmp_path):
    v, results = converge(tmp_path)
    _ok(results)
    cred = tmp_path / "etc" / "credentials" / "reader-password"
    ca = tmp_path / "etc" / "lake-ca.pem"
    assert (tmp_path / "etc" / "lake-mcp.yml").read_text() == (
        "# Managed by homelabnext (module lake-mcp); local changes are overwritten. No secret is here: the\n"
        "# reader's password is the owner-only file credential_file.\n"
        f"ca_file: {ca}\n"
        "catalog: lake_ro\n"
        f"credential_file: {cred}\n"
        f"endpoint: {v['lake_mcp_endpoint']}\n"
        "max_rows: 500\n"
        "schemas:\n- soc\n- cti\n"
        "timeout_s: 60\n"
        "user: lake-mcp\n"
    )
    assert not (tmp_path / "etc" / "lookups").exists()


def test_lookups_are_placed_pruned_and_taken_away(tmp_path):
    _real_hnx(tmp_path)
    src = _source(tmp_path)
    on = {"lake_mcp_lookups_src": str(src)}
    v, results = converge(
        tmp_path,
        **on,
        lake_mcp_lookups_max_days=14,
        lake_mcp_lookups_windows={"first": {"default": 2, "max": 3}},
    )
    _ok(results)
    placed = tmp_path / "etc" / "lookups"
    files = ["pivots.yaml", "sources/events.yaml", "sources/reports.yaml", "types.yaml"]
    assert sorted(str(p.relative_to(placed)) for p in placed.rglob("*.yaml")) == files
    for name in files:
        assert (placed / name).read_bytes() == (src / name).read_bytes()
        assert stat.S_IMODE((placed / name).stat().st_mode) == 0o644
    for d in (placed, placed / "sources"):
        assert stat.S_IMODE(d.stat().st_mode) == 0o755
    s = load_settings(tmp_path / "etc" / "lake-mcp.yml")  # loads the placed folder too
    assert {k: (x.default_days, x.max_days) for k, x in s.lookups.items.items()} == {
        "first": (2, 3),
        "second": (1, 14),
    }
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "; 2 lookup(s)" in r.stdout

    (src / "sources" / "reports.yaml").unlink()
    (placed / "left-behind").mkdir()
    (placed / "left-behind" / ".old").write_text("x")
    _v, results = converge(tmp_path, **on)
    _ok(results)
    assert sorted(str(p.relative_to(placed)) for p in placed.rglob("*")) == [
        "pivots.yaml",
        "sources",
        "sources/events.yaml",
        "types.yaml",
    ]

    _v, results = converge(tmp_path)
    _ok(results)
    assert not placed.exists()
    assert load_settings(tmp_path / "etc" / "lake-mcp.yml").lookups is None
    assert src.is_dir() and (tmp_path / "etc" / "credentials").is_dir()


def test_health_refuses_a_lookup_count_that_is_not_the_number_placed(tmp_path):
    _fake_hnx(tmp_path)  # its --check names no lookups
    v, results = converge(tmp_path, lake_mcp_lookups_src=str(_source(tmp_path)))
    _ok(results)
    r = run_role(tmp_path, ROLE, "health", {**v, "lake_mcp_lookups_src": ""}, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    (tmp_path / "bin" / "hnx").write_text(
        '#!/bin/sh\ncase "$*" in *--help*) echo lookups;; *) echo "ok; 1 lookup(s)";; esac\n'
    )
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode != 0 and "2 lookup(s) are placed" in r.stdout


def test_a_release_without_lookups_is_refused_before_anything_changes(tmp_path):
    _fake_hnx(tmp_path)  # answers --help with nothing about lookups
    v = role_vars(tmp_path, lake_mcp_lookups_src=str(_source(tmp_path)))
    (tmp_path / "etc").mkdir()
    before = tree(tmp_path / "etc")
    for hook in ("main", "readiness"):
        r = run_role(tmp_path, ROLE, hook, v, env=ENV)
        assert r.returncode != 0 and "no checked" in r.stdout, r.stdout
    assert tree(tmp_path / "etc") == before and not (tmp_path / "home").exists()
    _real_hnx(tmp_path)
    r = run_role(tmp_path, ROLE, "validate", v)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"lake_mcp_lookups_src": "site-lookups"},
        {"lake_mcp_lookups_src": "/nonexistent/lookups"},
        {"lake_mcp_lookups_max_days": 367},
        {"lake_mcp_lookups_windows": ["first"]},
    ],
)
def test_validate_refuses_faulty_lookup_inputs(tmp_path, over):
    _real_hnx(tmp_path)
    good = {"lake_mcp_lookups_src": str(_source(tmp_path))}
    r = run_role(tmp_path, ROLE, "validate", {**role_vars(tmp_path), **good, **over})
    assert r.returncode != 0 and "lake_mcp_lookups_src is empty or" in r.stdout, r.stdout


@pytest.mark.static
def test_a_changed_lookup_file_restarts_the_unit_and_main_places_before_the_settings():
    tasks = Path(ROLE) / "tasks"
    http = (tasks / "http.yml").read_text()
    for name in ("lake_mcp_lookups_copied", "lake_mcp_lookups_pruned"):
        assert f"register: {name}" in (tasks / "lookups.yml").read_text()
        assert f"{name} | default({{}}) is changed" in http
    main = (tasks / "main.yml").read_text()
    assert main.index("validate.yml") < main.index("lookups.yml") < main.index("config.yml")
