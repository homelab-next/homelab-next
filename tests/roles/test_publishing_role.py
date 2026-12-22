# SPDX-License-Identifier: Apache-2.0
"""Role ``publishing_gate`` (modules/publishing/roles/publishing_gate), run on localhost against
fakes (CI is unprivileged): the pin is enforced by the role (an exact version, a lockfile pinned by
sha256), mode and TLP combinations that cannot be honoured are refused, credentials are written by
name as 0600 files and only the ones the mode needs, and the configuration holds no secret."""

from __future__ import annotations

import json
import os
import pwd
from pathlib import Path

import pytest
from rolerun import run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "publishing" / "roles" / "publishing_gate")
USER = pwd.getpwuid(os.getuid()).pw_name
SECRET_VALUE = "dv" * 3
LOCK_PIN = (
    "a" * 64
)  # a well-formed pin for the validate hook (the hash is only compared in wrangler.yml)


def role_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "publishing_gate_logical_id": "publisher",
        "publishing_gate_user": USER,
        "publishing_gate_group": USER,
        "publishing_gate_root": str(tmp_path / "var"),
        "publishing_gate_config_dir": str(tmp_path / "etc"),
        "publishing_gate_cred_src_dir": str(tmp_path / "etc" / "credentials"),
        "publishing_gate_export_dir": str(tmp_path / "export"),
        "publishing_gate_root_owner": USER,
        "publishing_gate_textfile_dir": str(tmp_path / "textfile"),
    }
    v.update(kw)
    return v


def good(tmp_path: Path) -> dict:
    return role_vars(tmp_path)


def test_validate_passes_for_the_defaults(tmp_path):
    r = run_role(tmp_path, ROLE, "validate", good(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"publishing_gate_wrangler_version": "latest"},
        {"publishing_gate_wrangler_version": "^4.157.0"},
        {"publishing_gate_wrangler_version": "4.157"},
        {"publishing_gate_wrangler_version": "4.157.0-beta.1"},
        {"publishing_gate_wrangler_version": "@latest"},
        {"publishing_gate_pages_project": "site-x"},  # a Pages project needs the pinned lockfile
        {
            "publishing_gate_pages_project": "site-x",
            "publishing_gate_wrangler_lock_src": "/x/package-lock.json",
            "publishing_gate_wrangler_lock_sha256": "not-hex",
        },
        {"publishing_gate_mode": "yolo"},
        {"publishing_gate_tlp_allowed": "amber"},
        {"publishing_gate_tlp_allowed": "green"},  # green needs community and an access control
        {"publishing_gate_tlp_allowed": "green", "publishing_gate_audience": "community"},
        {"publishing_gate_deny_list_ref": "a-value-not-a-reference"},
        {"publishing_gate_pages_cred": "secret:Bad Name"},
        {"publishing_gate_feed_public_base_url": "http://cdn.example.test"},
        {"publishing_gate_root": "/var/lib/../etc"},
        {"publishing_gate_pages_branch": ""},
        {"publishing_gate_mode": "live"},  # live with no destination
        {"publishing_gate_posture_rules_disabled": ["nope"]},
        {
            "publishing_gate_posture_rules_disabled": ["deny-list"]
        },  # only posture rules are nameable
        {"publishing_gate_posture_rules_disabled": "we-run"},
    ],
)
def test_validate_refuses_what_cannot_be_honoured(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", {**good(tmp_path), **over})
    assert r.returncode != 0, r.stdout


def test_validate_accepts_a_pinned_pages_project_and_a_community_green_publication(tmp_path):
    v = {
        **good(tmp_path),
        "publishing_gate_pages_project": "site-x",
        "publishing_gate_wrangler_lock_src": "/x/package-lock.json",
        "publishing_gate_wrangler_lock_sha256": LOCK_PIN,
        "publishing_gate_tlp_allowed": "green",
        "publishing_gate_audience": "community",
        "publishing_gate_access_control": "members-only",
        "publishing_gate_mode": "live",
        "publishing_gate_hosting_provider": "site-hosting",
    }
    r = run_role(tmp_path, ROLE, "validate", v)
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_upgrade_hook_refuses_latest_and_the_same_version(tmp_path):
    for target in ("latest", "4.157.0", "^5.0.0"):
        v = {**good(tmp_path), "publishing_gate_target_wrangler_version": target}
        (tmp_path / "var" / "state").mkdir(parents=True, exist_ok=True)
        assert run_role(tmp_path, ROLE, "upgrade", v).returncode != 0, target


def test_credentials_are_written_by_name_0600_and_only_what_the_mode_needs(tmp_path):
    env = {
        "HNX_SECRET_PUBLISHING_DENY_LIST": "internal.example.test\n",
        "HNX_SECRET_PUBLISHING_CLOUDFLARE_API_TOKEN": "t" * 12,
        "HNX_SECRET_PUBLISHING_R2_ACCESS_KEY_ID": "i" * 8,
        "HNX_SECRET_PUBLISHING_R2_SECRET_ACCESS_KEY": "s" * 12,
    }
    creds = tmp_path / "etc" / "credentials"
    creds.mkdir(parents=True)
    r = run_role(tmp_path, ROLE, "credentials", good(tmp_path), env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in creds.iterdir()) == ["deny-list"]  # stage: the deny-list alone
    assert oct((creds / "deny-list").stat().st_mode & 0o777) == "0o600"
    assert "t" * 12 not in r.stdout

    live = {
        **good(tmp_path),
        "publishing_gate_mode": "live",
        "publishing_gate_hosting_provider": "site-hosting",
    }
    r = run_role(tmp_path, ROLE, "credentials", live, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in creds.iterdir()) == [
        "cloudflare-api-token",
        "deny-list",
        "r2-access-key-id",
        "r2-secret-access-key",
    ]
    assert {oct(p.stat().st_mode & 0o777) for p in creds.iterdir()} == {"0o600"}
    again = run_role(tmp_path, ROLE, "credentials", live, env=env)
    assert "changed=0" in again.stdout, again.stdout


def test_the_configuration_holds_no_secret_and_names_the_pin(tmp_path):
    v = {
        **good(tmp_path),
        "publishing_gate_pages_project": "site-x",
        "publishing_gate_wrangler_lock_sha256": LOCK_PIN,
        "publishing_gate_wrangler_lock_src": "/x/package-lock.json",
        "publishing_gate_r2_bucket": "podcast",
        "publishing_gate_cloudflare_account_id": "acct1",
        "publishing_gate_feed_public_base_url": "https://cdn.example.test",
        "publishing_gate_feed_title": "T",
        "publishing_gate_feed_description": "D",
        "publishing_gate_feed_author": "A",
        "publishing_gate_feed_owner_email": "a@example.test",
    }
    (tmp_path / "etc").mkdir()
    r = run_role(tmp_path, ROLE, "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = json.loads((tmp_path / "etc" / "publishing.json").read_text())
    assert cfg["mode"] == "stage" and cfg["pages"]["branch"] == "pages"
    assert cfg["pages"]["wrangler_version"] == "4.157.0" and cfg["pages"]["lock_sha256"] == LOCK_PIN
    assert cfg["credentials_dir"] == str(tmp_path / "etc" / "credentials")
    text = json.dumps(cfg).lower()
    assert "token" not in text and "secret" not in text and "password" not in text


def test_the_export_restore_pair_round_trips_and_never_overwrites_history(tmp_path):
    state = tmp_path / "var" / "state"
    state.mkdir(parents=True)
    (tmp_path / "export").mkdir()
    (state / "published-manifest.jsonl").write_text('{"adapter": "pages"}\n')
    r = run_role(tmp_path, ROLE, "export", good(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "export" / "published-manifest.sha256").exists()
    # restore onto a live, non-empty manifest is refused
    v = {**good(tmp_path), "publishing_gate_restore_source": str(tmp_path / "export")}
    assert run_role(tmp_path, ROLE, "restore", v).returncode != 0
    # onto an empty one it succeeds, and a tampered export is refused
    (state / "published-manifest.jsonl").unlink()
    assert run_role(tmp_path, ROLE, "restore", v).returncode == 0
    assert (state / "published-manifest.jsonl").read_text() == '{"adapter": "pages"}\n'
    (state / "published-manifest.jsonl").unlink()
    (tmp_path / "export" / "published-manifest.jsonl").write_text("tampered\n")
    assert run_role(tmp_path, ROLE, "restore", v).returncode != 0


def _lock(tmp_path: Path, version: str = "4.157.0") -> tuple[Path, str]:
    import hashlib

    path = tmp_path / "lock" / "package-lock.json"
    path.parent.mkdir(exist_ok=True)
    text = json.dumps({"packages": {"node_modules/wrangler": {"version": version}}})
    path.write_text(text)
    return path, hashlib.sha256(text.encode()).hexdigest()


def _tools(tmp_path: Path) -> tuple[dict, dict]:
    """Fake npm (it lays down what `npm ci` would) and fake node (it prints what wrangler would)."""
    from rolerun import fake

    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    fake(
        bindir / "npm",
        "import json, os, sys\n"
        "assert sys.argv[1:2] == ['ci'] and '--ignore-scripts' in sys.argv, sys.argv\n"
        "os.makedirs('node_modules/wrangler', exist_ok=True)\n"
        "open('node_modules/wrangler/package.json', 'w').write(json.dumps({'version': '4.157.0'}))\n",
    )
    fake(bindir / "node", "print('wrangler 4.157.0')\n")
    return {
        "publishing_gate_npm": str(bindir / "npm"),
        "publishing_gate_node": str(bindir / "node"),
    }, {"PATH": f"{bindir}:{os.environ['PATH']}"}


def test_the_role_installs_only_the_pinned_lockfile_and_reads_the_version_back(tmp_path):
    lock, pin = _lock(tmp_path)
    tools, env = _tools(tmp_path)
    (tmp_path / "var" / "tools").mkdir(parents=True)
    v = {
        **good(tmp_path),
        **tools,
        "publishing_gate_pages_project": "site-x",
        "publishing_gate_wrangler_lock_src": str(lock),
        "publishing_gate_wrangler_lock_sha256": pin,
    }
    r = run_role(tmp_path, ROLE, "wrangler", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    tools_dir = tmp_path / "var" / "tools"
    assert (tools_dir / "package-lock.json").read_text() == lock.read_text()
    manifest = json.loads((tools_dir / "package.json").read_text())
    assert manifest["dependencies"] == {"wrangler": "4.157.0"}  # exact, never a range or latest
    again = run_role(tmp_path, ROLE, "wrangler", v, env=env)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout  # no reinstall


def test_the_role_refuses_a_lockfile_that_is_not_the_pinned_one_before_installing_anything(
    tmp_path,
):
    lock, _pin = _lock(tmp_path)
    tools, env = _tools(tmp_path)
    (tmp_path / "var" / "tools").mkdir(parents=True)
    base = {**good(tmp_path), **tools, "publishing_gate_pages_project": "site-x"}
    base["publishing_gate_wrangler_lock_src"] = str(lock)
    # the file's bytes do not hash to the pin (a swapped dependency)
    r = run_role(
        tmp_path,
        ROLE,
        "wrangler",
        {**base, "publishing_gate_wrangler_lock_sha256": "b" * 64},
        env=env,
    )
    assert r.returncode != 0 and not (tmp_path / "var" / "tools" / "package-lock.json").exists()
    # the right bytes, but a lockfile that pins another wrangler than the configured version
    (tmp_path / "o").mkdir()
    other, other_pin = _lock(tmp_path / "o", version="4.160.0")
    r = run_role(
        tmp_path,
        ROLE,
        "wrangler",
        {
            **base,
            "publishing_gate_wrangler_lock_src": str(other),
            "publishing_gate_wrangler_lock_sha256": other_pin,
        },
        env=env,
    )
    assert r.returncode != 0 and not (tmp_path / "var" / "tools" / "package-lock.json").exists()


def _readiness_bins(tmp_path: Path) -> dict:
    from rolerun import fake

    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    fake(b / "hnx", "pass\n")
    fake(b / "node", "print('v22.4.0')\n")
    fake(b / "npm", "pass\n")
    return {
        "publishing_gate_hnx_bin": str(b / "hnx"),
        "publishing_gate_node": str(b / "node"),
        "publishing_gate_npm": str(b / "npm"),
    }


def test_readiness_names_the_unset_secret_reference_and_never_a_value(tmp_path):
    v = {
        **good(tmp_path),
        **_readiness_bins(tmp_path),
        "publishing_gate_mode": "live",
        "publishing_gate_hosting_provider": "site-hosting",
        "publishing_gate_r2_bucket": "podcast",
        "publishing_gate_cloudflare_account_id": "acct1",
        "publishing_gate_feed_public_base_url": "https://cdn.example.test",
        "publishing_gate_feed_title": "T",
        "publishing_gate_feed_description": "D",
        "publishing_gate_feed_author": "A",
        "publishing_gate_feed_owner_email": "a@example.test",
    }
    env = {"HNX_SECRET_PUBLISHING_DENY_LIST": SECRET_VALUE}  # the others are unset
    r = run_role(tmp_path, ROLE, "readiness", v, env=env)
    assert r.returncode != 0
    out = r.stdout + r.stderr
    assert (
        "secret:publishing/cloudflare-api-token" in out
        and "secret:publishing/r2-access-key-id" in out
    )
    assert (
        "secret:publishing/deny-list"
        not in out.split("not set in the secret store:")[1].split("\n")[0]
    )
    assert SECRET_VALUE not in out
    # with every one set it passes
    env.update(
        HNX_SECRET_PUBLISHING_CLOUDFLARE_API_TOKEN="t" * 12,
        HNX_SECRET_PUBLISHING_R2_ACCESS_KEY_ID="i" * 8,
        HNX_SECRET_PUBLISHING_R2_SECRET_ACCESS_KEY="s" * 12,
    )
    r = run_role(tmp_path, ROLE, "readiness", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_stage_mode_readiness_needs_only_the_deny_list(tmp_path):
    v = {**good(tmp_path), **_readiness_bins(tmp_path)}
    r = run_role(tmp_path, ROLE, "readiness", v, env={})
    assert r.returncode != 0 and "secret:publishing/deny-list" in r.stdout + r.stderr
    r = run_role(tmp_path, ROLE, "readiness", v, env={"HNX_SECRET_PUBLISHING_DENY_LIST": "x"})
    assert r.returncode == 0, r.stdout + r.stderr


# ---- producer lanes (lane_sources, extra_groups) and the host preconditions ----------------------


LANES = [{"lane": "shadow", "dir": "/var/lib/hnx-handoff/pipeline/shadow"}]


def test_the_configuration_names_each_lane_source_and_a_lane_less_lab_has_none(tmp_path):
    (tmp_path / "etc").mkdir()
    run_role(tmp_path, ROLE, "config", {**good(tmp_path), "publishing_gate_lane_sources": LANES})
    doc = json.loads((tmp_path / "etc" / "publishing.json").read_text())
    assert doc["lane_sources"] == LANES
    run_role(tmp_path, ROLE, "config", good(tmp_path))
    assert "lane_sources" not in json.loads((tmp_path / "etc" / "publishing.json").read_text())


@pytest.mark.parametrize(
    "over",
    [
        {"publishing_gate_lane_sources": "shadow"},
        {"publishing_gate_lane_sources": ["shadow"]},
        {"publishing_gate_lane_sources": [{"lane": "Shadow", "dir": "/var/lib/x/y"}]},
        {"publishing_gate_lane_sources": [{"lane": "shadow", "dir": "relative/dir"}]},
        {"publishing_gate_lane_sources": [{"lane": "shadow", "dir": "/var/lib/../etc"}]},
        {"publishing_gate_lane_sources": [{"lane": "shadow"}]},
        # always stage-only: there is no "live" key to set
        {"publishing_gate_lane_sources": [{**LANES[0], "live": True}]},
        {"publishing_gate_lane_sources": [*LANES, {"lane": "shadow", "dir": "/var/lib/x/y"}]},
        {"publishing_gate_lane_sources": [*LANES, {"lane": "other", "dir": LANES[0]["dir"]}]},
        {"publishing_gate_extra_groups": "hnx-out"},
        {"publishing_gate_extra_groups": ["Bad Group"]},
    ],
)
def test_validate_refuses_a_malformed_lane_source_or_group(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", {**good(tmp_path), **over})
    assert r.returncode != 0, r.stdout


def test_a_lane_source_may_not_be_the_publishable_directory(tmp_path):
    v = good(tmp_path)
    own = {"lane": "shadow", "dir": str(tmp_path / "var" / "publishable")}
    r = run_role(tmp_path, ROLE, "validate", {**v, "publishing_gate_lane_sources": [own]})
    assert r.returncode != 0


def test_validate_accepts_lanes_and_a_read_group(tmp_path):
    v = {
        **good(tmp_path),
        "publishing_gate_lane_sources": [*LANES, {"lane": "real", "dir": "/var/lib/x/real"}],
        "publishing_gate_extra_groups": ["hnx-pipeline-out"],
    }
    r = run_role(tmp_path, ROLE, "validate", v)
    assert r.returncode == 0, r.stdout + r.stderr


def test_readiness_names_a_missing_runtime_release_and_how_to_supply_it(tmp_path):
    v = {**good(tmp_path), "publishing_gate_hnx_bin": str(tmp_path / "nowhere" / "hnx")}
    r = run_role(tmp_path, ROLE, "readiness", v, env={"HNX_SECRET_PUBLISHING_DENY_LIST": "x"})
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "hnx_runtime" in out and "no module installs it" in out


def test_readiness_names_a_runtime_without_the_publishing_package(tmp_path):
    from rolerun import fake

    b = tmp_path / "bin"
    b.mkdir()
    fake(b / "hnx", "import sys\nsys.exit(2)\n")
    v = {**good(tmp_path), "publishing_gate_hnx_bin": str(b / "hnx")}
    r = run_role(tmp_path, ROLE, "readiness", v, env={"HNX_SECRET_PUBLISHING_DENY_LIST": "x"})
    assert r.returncode != 0 and "does not carry the publishing package" in r.stdout + r.stderr


def test_stage_and_dry_run_need_neither_node_nor_npm_but_live_with_pages_does(tmp_path):
    bins = _readiness_bins(tmp_path)
    nothing = {
        "publishing_gate_node": str(tmp_path / "no" / "node"),
        "publishing_gate_npm": str(tmp_path / "no" / "npm"),
    }
    env = {"HNX_SECRET_PUBLISHING_DENY_LIST": "x"}
    lock, pin = _lock(tmp_path)
    pages = {
        "publishing_gate_pages_project": "site-x",
        "publishing_gate_wrangler_lock_src": str(lock),
        "publishing_gate_wrangler_lock_sha256": pin,
    }
    # stage with a Pages project and no node/npm at all: ready
    v = {**good(tmp_path), **bins, **nothing, **pages}
    r = run_role(tmp_path, ROLE, "readiness", v, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    # dry-run reads only: still no node or npm
    dry = {**v, "publishing_gate_mode": "dry-run"}
    creds = {
        **env,
        "HNX_SECRET_PUBLISHING_CLOUDFLARE_API_TOKEN": "t" * 12,
        "HNX_SECRET_PUBLISHING_R2_ACCESS_KEY_ID": "i" * 8,
        "HNX_SECRET_PUBLISHING_R2_SECRET_ACCESS_KEY": "s" * 12,
    }
    r = run_role(tmp_path, ROLE, "readiness", dry, env=creds)
    assert r.returncode == 0, r.stdout + r.stderr
    # live with a Pages project: the missing node is named
    live = {**v, "publishing_gate_mode": "live", "publishing_gate_hosting_provider": "site-hosting"}
    env_live = {
        **env,
        "HNX_SECRET_PUBLISHING_CLOUDFLARE_API_TOKEN": "t" * 12,
        "HNX_SECRET_PUBLISHING_R2_ACCESS_KEY_ID": "i" * 8,
        "HNX_SECRET_PUBLISHING_R2_SECRET_ACCESS_KEY": "s" * 12,
    }
    r = run_role(tmp_path, ROLE, "readiness", live, env=env_live)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "node 22" in out and "stage and dry-run need" in out


def test_main_installs_wrangler_only_for_a_live_pages_project(tmp_path):
    text = (
        ROOT / "modules" / "publishing" / "roles" / "publishing_gate" / "tasks" / "main.yml"
    ).read_text()
    assert "publishing_gate_needs_wrangler | bool" in text
    vars_text = (
        ROOT / "modules" / "publishing" / "roles" / "publishing_gate" / "vars" / "main.yml"
    ).read_text()
    assert "publishing_gate_pages_project != '' and publishing_gate_mode == 'live'" in vars_text


def test_live_with_a_destination_and_credentials_but_no_provider_is_refused(tmp_path):
    """The loader sees only the selection's config.mode; a group_var live must fail closed here."""
    v = {
        **good(tmp_path),
        "publishing_gate_mode": "live",
        "publishing_gate_r2_bucket": "podcast",
        "publishing_gate_cloudflare_account_id": "acct1",
        "publishing_gate_feed_public_base_url": "https://cdn.example.test",
        "publishing_gate_feed_title": "T",
        "publishing_gate_feed_description": "D",
        "publishing_gate_feed_author": "A",
        "publishing_gate_feed_owner_email": "a@example.test",
    }
    r = run_role(tmp_path, ROLE, "validate", v)
    out = " ".join((r.stdout + r.stderr).split())
    assert (
        r.returncode != 0 and "publishing_gate_hosting_provider" in out and "static-hosting" in out
    )
    for bad in ("", "Bad Id", "a b"):
        r = run_role(tmp_path, ROLE, "validate", {**v, "publishing_gate_hosting_provider": bad})
        assert r.returncode != 0, bad
    ok = run_role(
        tmp_path, ROLE, "validate", {**v, "publishing_gate_hosting_provider": "site-hosting"}
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    # stage and dry-run need no provider
    for mode in ("stage", "dry-run"):
        r = run_role(tmp_path, ROLE, "validate", {**v, "publishing_gate_mode": mode})
        assert r.returncode == 0, (mode, r.stdout + r.stderr)


# ---- the live source ({lane, dir}) ----------------------------------------------------------------

LIVE = {
    "lane": "real",
    "dir": "/var/lib/hnx-handoff/pipeline/real",
    "root": "/var/lib/hnx-handoff/pipeline",
}


def test_the_configuration_names_the_live_source_and_a_lab_without_one_has_none(tmp_path):
    (tmp_path / "etc").mkdir()
    v = {
        **good(tmp_path),
        "publishing_gate_live_source": LIVE,
        "publishing_gate_lane_sources": LANES,
    }
    run_role(tmp_path, ROLE, "config", v)
    doc = json.loads((tmp_path / "etc" / "publishing.json").read_text())
    assert doc["live_source"] == LIVE and doc["lane_sources"] == LANES
    run_role(tmp_path, ROLE, "config", good(tmp_path))
    assert "live_source" not in json.loads((tmp_path / "etc" / "publishing.json").read_text())


@pytest.mark.parametrize(
    "live",
    [
        "real",
        {"lane": "real", "dir": LIVE["dir"]},
        {**LIVE, "extra": 1},
        {**LIVE, "lane": "Real"},
        {**LIVE, "dir": "relative/real"},
        {**LIVE, "dir": "/var/lib/../real"},
        {**LIVE, "lane": "shadow"},
        {**LIVE, "lane": "real-shadow"},
        {**LIVE, "dir": "/var/lib/hnx-handoff/pipeline/shadow"},
        {**LIVE, "dir": "/var/lib/hnx-handoff/pipeline/shadow/site"},
        # a positive list: any other lane or any dir that is not <root>/<lane> is refused
        {**LIVE, "lane": "shadows", "dir": "/var/lib/hnx-handoff/pipeline/shadows"},
        {**LIVE, "lane": "shdw", "dir": "/var/lib/hnx-handoff/pipeline/shdw"},
        {**LIVE, "lane": "shadow2", "dir": "/var/lib/hnx-handoff/pipeline/shadow2"},
        {**LIVE, "dir": "/var/lib/hnx-handoff/pipeline/other"},
        {**LIVE, "dir": "/var/lib/hnx-handoff/pipeline/real/site"},
    ],
)
def test_validate_refuses_a_malformed_or_shadow_live_source(tmp_path, live):
    r = run_role(
        tmp_path, ROLE, "validate", {**good(tmp_path), "publishing_gate_live_source": live}
    )
    assert r.returncode != 0, r.stdout


def test_validate_refuses_a_live_source_that_is_a_lane_source_or_an_own_directory(tmp_path):
    v = good(tmp_path)
    for dup in (
        {"publishing_gate_lane_sources": [{"lane": "other", "dir": LIVE["dir"]}]},
        {"publishing_gate_state_dir": LIVE["dir"]},
    ):
        r = run_role(tmp_path, ROLE, "validate", {**v, "publishing_gate_live_source": LIVE, **dup})
        assert r.returncode != 0, r.stdout


def test_validate_accepts_the_real_lane_live_beside_a_shadow_lane_source(tmp_path):
    v = {
        **good(tmp_path),
        "publishing_gate_live_source": LIVE,
        "publishing_gate_lane_sources": LANES,
        "publishing_gate_extra_groups": ["hnx-pipeline-out-real", "hnx-pipeline-out-shadow"],
    }
    r = run_role(tmp_path, ROLE, "validate", v)
    assert r.returncode == 0, r.stdout + r.stderr


def test_validate_refuses_a_live_source_lane_that_is_also_a_lane_source(tmp_path):
    v = {**good(tmp_path), "publishing_gate_live_source": LIVE}
    both = [{"lane": "real", "dir": "/var/lib/hnx-handoff/other/real"}]
    r = run_role(tmp_path, ROLE, "validate", {**v, "publishing_gate_lane_sources": both})
    assert r.returncode != 0, r.stdout


def _live_root(tmp_path, root_mode, parent_mode):
    parent = tmp_path / "ho"
    root = parent / "set"
    root.mkdir(parents=True)
    os.chmod(root, root_mode)
    os.chmod(parent, parent_mode)
    return {
        "lane": "real",
        "dir": str(root / "real"),
        "root": str(root),
    }


@pytest.mark.parametrize("root_mode, parent_mode", [(0o775, 0o755), (0o755, 0o777), (0o757, 0o755)])
def test_validate_refuses_a_live_root_or_parent_a_lane_user_could_write(
    tmp_path, root_mode, parent_mode
):
    live = _live_root(tmp_path, root_mode, parent_mode)
    r = run_role(
        tmp_path, ROLE, "validate", {**good(tmp_path), "publishing_gate_live_source": live}
    )
    assert r.returncode != 0, r.stdout


def test_validate_accepts_a_live_root_and_parent_only_the_owner_writes(tmp_path):
    live = _live_root(tmp_path, 0o711, 0o755)
    r = run_role(
        tmp_path, ROLE, "validate", {**good(tmp_path), "publishing_gate_live_source": live}
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_configuration_carries_the_named_disabled_posture_rules(tmp_path):
    v = {**good(tmp_path), "publishing_gate_posture_rules_disabled": ["affected-assets"]}
    (tmp_path / "etc").mkdir()
    assert run_role(tmp_path, ROLE, "validate", v).returncode == 0
    run_role(tmp_path, ROLE, "config", v)
    doc = json.loads((tmp_path / "etc" / "publishing.json").read_text())
    assert doc["posture_rules_disabled"] == ["affected-assets"] and doc["posture_rules"] is True


def test_the_run_has_a_textfile_the_exporter_reads_through_a_link(tmp_path):
    (tmp_path / "etc").mkdir()
    r = run_role(tmp_path, ROLE, "config", good(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    doc = json.loads((tmp_path / "etc" / "publishing.json").read_text())
    target = tmp_path / "var" / "metrics" / "publishing.prom"
    assert doc["metrics_file"] == str(target)
    seeded = target.read_text()
    assert "hnx_publishing_last_run_timestamp_seconds 0\n" in seeded
    assert "hnx_publishing_last_success_timestamp_seconds 0\n" in seeded
    link = tmp_path / "textfile" / "hnx_publishing.prom"
    assert link.is_symlink() and link.resolve() == target.resolve()
    # a second apply keeps what the last run wrote
    target.write_text("x 1\n")
    assert run_role(tmp_path, ROLE, "config", good(tmp_path)).returncode == 0
    assert target.read_text() == "x 1\n"


def test_an_empty_textfile_directory_turns_the_counts_off(tmp_path):
    (tmp_path / "etc").mkdir()
    v = {**good(tmp_path), "publishing_gate_textfile_dir": ""}
    r = run_role(tmp_path, ROLE, "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "metrics_file" not in json.loads((tmp_path / "etc" / "publishing.json").read_text())
    assert not (tmp_path / "textfile").exists()


def test_an_emptied_notify_credential_takes_its_file_away(tmp_path):
    creds = tmp_path / "etc" / "credentials"
    creds.mkdir(parents=True)
    (creds / "notify-token").write_text("old\n")
    v = {**good(tmp_path), "publishing_gate_credentials": []}
    r = run_role(tmp_path, ROLE, "credentials", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (creds / "notify-token").exists()


def test_a_first_dry_run_of_config_does_not_need_the_textfile_yet(tmp_path):
    # --check creates nothing, so the link's source does not exist on a first install
    (tmp_path / "textfile").mkdir()
    r = run_role(tmp_path, ROLE, "config", good(tmp_path), check=True)
    assert r.returncode == 0, r.stdout + r.stderr
