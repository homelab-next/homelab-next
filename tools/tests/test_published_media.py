# SPDX-License-Identifier: Apache-2.0
"""The published-media list (tools/published_media.json): its exact shape, and that every content
check skips a file under it, says so, and still flags the same content anywhere else."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import hygiene
import leak_scan
import no_raw_endpoints as gate
import private_leak_check as plc
import product_name_lint as pl

from homelabnext import published_media as pm

LIST = {
    "published_media": [
        {"prefix": "docs/explorer/", "reason": "explorers, published as-is"},
        {"prefix": "docs/video/", "reason": "videos, published as-is"},
    ]
}
INSIDE, OUTSIDE = "docs/explorer/page.html", "docs/guide/page.html"

# content each check flags; built in pieces so this file holds no literal of its own
ENDPOINT = "<a href='http://192.0.2" + ".7:8080/x'>x</a>\n"
SECRET = "db_pass" + "word: " + "Tr0ub4dor" + "&3\n"
SCOPE = "scope:\n  target: ['10.20.0" + ".0/16']\n"
PRODUCT = "we run zorbix here\n"


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def listed(root: Path) -> None:
    write(root, {pm.FILE: json.dumps(LIST)})


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=1+t@users.noreply.github.com",
         "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
        cwd=root, check=True, capture_output=True,
    )  # fmt: skip


# ---- the list itself ---------------------------------------------------------------------------


def test_the_list_has_exactly_the_documented_shape():
    doc = json.loads((ROOT / pm.FILE).read_text(encoding="utf-8"))
    assert set(doc) == {"_comment", "published_media"}
    items = doc["published_media"]
    assert [e["prefix"] for e in items] == ["docs/explorer/", "docs/video/"]
    for e in items:
        assert set(e) == {"prefix", "reason"} and e["reason"].strip()
    assert pm.prefixes(ROOT) == ("docs/explorer/", "docs/video/")


@pytest.mark.parametrize(
    "doc",
    [
        "[]",
        '{"published_media": "x"}',
        '{"published_media": [], "extra": 1}',
        '{"published_media": [{"prefix": "docs/x/"}]}',
        '{"published_media": [{"prefix": "docs/x/", "reason": " "}]}',
        '{"published_media": [{"prefix": "docs/x", "reason": "r"}]}',
        '{"published_media": [{"prefix": "/docs/x/", "reason": "r"}]}',
        '{"published_media": [{"prefix": "docs/*/", "reason": "r"}]}',
        '{"published_media": [{"prefix": "docs/../x/", "reason": "r"}]}',
        '{"published_media": [{"prefix": "docs/", "reason": "r"}]}',
        '{"published_media": [{"prefix": "x/", "reason": "r"}]}',
        '{"published_media": [{"prefix": "docs/x/", "reason": "r", "more": 1}]}',
        '{"published_media": [',
    ],
)
def test_a_malformed_list_is_refused(tmp_path, doc):
    write(tmp_path, {pm.FILE: doc})
    with pytest.raises(pm.PublishedMediaError):
        pm.prefixes(tmp_path)


def test_no_list_means_nothing_is_skipped(tmp_path):
    assert pm.prefixes(tmp_path) == ()
    assert pm.note("tool", ()) == ""
    assert not pm.is_published(INSIDE, ())


def test_a_prefix_matches_a_folder_not_a_name_that_starts_alike():
    assert pm.is_published(INSIDE, ("docs/explorer/",))
    assert pm.is_published("./" + INSIDE, ("docs/explorer/",))
    assert not pm.is_published("docs/explorer-notes/a.html", ("docs/explorer/",))


# ---- each check ---------------------------------------------------------------------------------


def run_gate(root: Path) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    rc = gate.main([str(root)], out=out, err=err)
    return rc, out.getvalue(), err.getvalue()


def test_no_raw_endpoints_skips_published_media_and_says_so(tmp_path):
    write(tmp_path, {INSIDE: ENDPOINT, OUTSIDE: ENDPOINT})
    listed(tmp_path)
    rc, out, err = run_gate(tmp_path)
    assert rc == 1 and OUTSIDE in err and INSIDE not in err
    assert "skipped published media under docs/explorer/" in out
    (tmp_path / OUTSIDE).unlink()
    rc, out, _ = run_gate(tmp_path)
    assert rc == 0 and "skipped published media" in out


def test_no_raw_endpoints_scans_everything_without_the_list(tmp_path):
    write(tmp_path, {INSIDE: ENDPOINT})
    assert run_gate(tmp_path)[0] == 1


def test_no_raw_endpoints_refuses_a_bad_list(tmp_path):
    write(tmp_path, {pm.FILE: "published_media: nope"})
    assert run_gate(tmp_path)[0] == 2


def leak_tree(root: Path) -> Path:
    write(root, {INSIDE: SECRET, OUTSIDE: SECRET})
    listed(root)
    git(root, "init")
    git(root, "add", "-A")
    return root


def run_leak(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "tools" / "leak_scan.py"), *args],
        cwd=root, capture_output=True, text=True, env={**os.environ, "HNX_DENYLIST": ""},
    )  # fmt: skip


def test_leak_scan_skips_published_media_and_says_so(tmp_path):
    leak_tree(tmp_path)
    r = run_leak(tmp_path, ".")
    assert r.returncode == 1 and OUTSIDE in r.stdout and INSIDE not in r.stdout
    assert "skipped published media under docs/explorer/" in r.stdout
    (tmp_path / OUTSIDE).unlink()
    r = run_leak(tmp_path, ".")
    assert r.returncode == 0 and "skipped published media" in r.stdout
    assert run_leak(tmp_path, "--groups", "secret", ".").returncode == 0


def test_leak_scan_skips_published_media_by_name(tmp_path):
    write(tmp_path, {INSIDE: SECRET})
    listed(tmp_path)
    assert run_leak(tmp_path, INSIDE).returncode == 0
    write(tmp_path, {OUTSIDE: SECRET})
    assert run_leak(tmp_path, OUTSIDE).returncode == 1


@pytest.mark.parametrize("target", [".", INSIDE])
def test_a_list_in_a_walked_folder_hides_nothing(tmp_path, target):
    write(tmp_path, {INSIDE: SECRET})
    listed(tmp_path)
    r = run_leak(tmp_path, "--groups", "secret", "--walk", target)
    assert r.returncode == 1 and f"{INSIDE}:1: [keyed-secret]" in r.stdout, r.stdout
    assert "published media" not in r.stdout


def test_a_broken_list_in_a_walked_folder_does_not_stop_the_scan(tmp_path):
    write(tmp_path, {pm.FILE: "{", OUTSIDE: SECRET})
    r = run_leak(tmp_path, "--walk", ".")
    assert r.returncode == 1 and OUTSIDE in r.stdout, r.stderr


def test_leak_scan_history_skips_added_lines_of_published_media(tmp_path):
    write(tmp_path, {"README.md": "x\n"})
    listed(tmp_path)
    git(tmp_path, "init")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "base")
    write(tmp_path, {INSIDE: SECRET})
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "media")
    r = run_leak(tmp_path, "--history", "HEAD~1..HEAD", "--groups", "secret")
    assert r.returncode == 0, r.stdout
    assert "skipped published media" in r.stdout
    write(tmp_path, {OUTSIDE: SECRET})
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "elsewhere")
    r = run_leak(tmp_path, "--history", "HEAD~2..HEAD", "--groups", "secret")
    assert r.returncode == 1 and OUTSIDE in r.stdout and INSIDE not in r.stdout


def test_leak_scan_history_hits_without_the_list(tmp_path):
    write(tmp_path, {"README.md": "x\n"})
    git(tmp_path, "init")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "base")
    write(tmp_path, {INSIDE: SECRET})
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "media")
    assert run_leak(tmp_path, "--history", "HEAD~1..HEAD", "--groups", "secret").returncode == 1


def test_leak_scan_reports_a_bad_list_as_a_configuration_error(tmp_path):
    write(tmp_path, {pm.FILE: "published_media: nope", "a.txt": "x\n"})
    assert run_leak(tmp_path, ".").returncode == leak_scan.EXIT_CONFIG


def test_private_overlay_check_skips_published_media_and_says_so(tmp_path):
    write(tmp_path, {INSIDE: SCOPE, OUTSIDE: SCOPE})
    listed(tmp_path)
    found = plc.check_public(tmp_path)
    assert {f.path for f in found} == {OUTSIDE}
    r = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "private_leak_check.py"), "public", str(tmp_path)],
        capture_output=True, text=True,
    )  # fmt: skip
    assert r.returncode == 1 and "skipped published media" in r.stdout
    (tmp_path / OUTSIDE).unlink()
    assert plc.check_public(tmp_path) == []


def product_tree(root: Path) -> Path:
    write(
        root,
        {
            "tools/product_names.yml": yaml.safe_dump(
                {"products": [{"name": "zorbix", "why": "no provider yet"}], "allow": []}
            ),
            "examples/model_roles.json": json.dumps({"roles": {}}),
            INSIDE: PRODUCT,
            OUTSIDE: PRODUCT,
        },
    )
    listed(root)
    return root


def test_product_name_lint_skips_published_media_and_says_so(tmp_path, capsys):
    product_tree(tmp_path)
    vocab = pl.vocabulary(tmp_path, None, tmp_path / pl.ROLES)
    hits = pl.scan(tmp_path, vocab, list(pl.ALWAYS_ALLOWED))
    assert OUTSIDE in hits and INSIDE not in hits
    assert not any(k.startswith("docs/explorer") for k in hits)
    assert pl.main([str(tmp_path)]) == 1
    assert "skipped published media under docs/explorer/" in capsys.readouterr().out


def test_product_name_lint_flags_the_same_page_without_the_list(tmp_path):
    product_tree(tmp_path)
    (tmp_path / pm.FILE).unlink()
    vocab = pl.vocabulary(tmp_path, None, tmp_path / pl.ROLES)
    assert INSIDE in pl.scan(tmp_path, vocab, list(pl.ALWAYS_ALLOWED))


def test_hygiene_skips_published_media_and_says_so(tmp_path, capsys):
    write(tmp_path, {INSIDE: "x" * (hygiene.LIMIT + 1), OUTSIDE: "x" * (hygiene.LIMIT + 1)})
    listed(tmp_path)
    git(tmp_path, "init")
    git(tmp_path, "add", "-A")
    assert hygiene.problems(tmp_path) == [f"{OUTSIDE}: larger than 512 KB"]
    assert hygiene.main([str(tmp_path)]) == 1
    assert "skipped published media" in capsys.readouterr().out
    (tmp_path / OUTSIDE).unlink()
    assert hygiene.main([str(tmp_path)]) == 0


def test_hygiene_flags_the_same_file_without_the_list(tmp_path):
    write(tmp_path, {INSIDE: "x" * (hygiene.LIMIT + 1)})
    git(tmp_path, "init")
    git(tmp_path, "add", "-A")
    assert hygiene.problems(tmp_path) == [f"{INSIDE}: larger than 512 KB"]


def test_leak_scan_reads_the_list_with_the_standard_library_only():
    """CI's leak-scan and packaging jobs run leak_scan.py with no third-party packages."""
    code = (
        "import runpy, sys; sys.modules['yaml'] = None; "
        "sys.argv = ['leak_scan', 'README.md']; "
        "runpy.run_path('tools/leak_scan.py', run_name='__main__')"
    )
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "No module named" not in r.stderr


# --- the secret group and the deny-list still run on published media (operator 2026-12-19) -----

#: a credential's own shape, built in pieces so this file holds no literal of its own
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP" + "\n"
PEM = "-----BEGIN RSA PRIVATE " + "KEY-----\n"


def run_leak_deny(root: Path, deny: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "tools" / "leak_scan.py"), "--denylist", str(deny), *args],
        cwd=root, capture_output=True, text=True,
    )  # fmt: skip


@pytest.mark.parametrize("shape", [AWS_KEY, PEM])
def test_a_credential_shape_in_published_media_is_still_a_hit(tmp_path, shape):
    write(tmp_path, {INSIDE: shape})
    listed(tmp_path)
    for args in ((".",), ("--groups", "secret", "."), ("--walk", "."), (INSIDE,)):
        r = run_leak(tmp_path, *args)
        assert r.returncode == 1 and INSIDE in r.stdout, args


def test_the_scrub_allow_marker_cannot_hide_a_credential_in_published_media(tmp_path):
    write(tmp_path, {INSIDE: AWS_KEY.rstrip() + "  <!-- scrub-allow: where keys are kept -->\n"})
    listed(tmp_path)
    assert run_leak(tmp_path, ".").returncode == 1


def test_prose_that_names_where_secrets_are_kept_is_not_a_hit_in_published_media(tmp_path):
    write(
        tmp_path, {INSIDE: "<code>secret:area/admin-api-key</code> and token_auth_enabled = yes\n"}
    )
    listed(tmp_path)
    assert run_leak(tmp_path, ".").returncode == 0


def test_the_deny_list_runs_on_published_media(tmp_path):
    write(tmp_path, {INSIDE: "the lab is called zorbexample here\n"})
    listed(tmp_path)
    deny = tmp_path.with_name(tmp_path.name + "-deny.txt")  # outside the scanned root
    deny.write_text("zorbexample\n")
    r = run_leak_deny(tmp_path, deny, ".")
    assert r.returncode == 1 and INSIDE in r.stdout and "denylist" in r.stdout
    # a published binary (a video) has no text to read: it is not a finding and not unscanned
    (tmp_path / "docs" / "video").mkdir(parents=True)
    (tmp_path / "docs" / "video" / "a.mp4").write_bytes(b"\x00\x01zorbexample")
    (tmp_path / INSIDE).write_text("fine\n")
    r = run_leak_deny(tmp_path, deny, ".")
    assert r.returncode == 0, r.stdout


def test_history_holds_published_media_to_credential_shapes_and_the_deny_list(tmp_path):
    write(tmp_path, {"README.md": "x\n"})
    listed(tmp_path)
    git(tmp_path, "init")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "base")
    write(tmp_path, {INSIDE: AWS_KEY})
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "media")
    r = run_leak(tmp_path, "--history", "HEAD~1..HEAD")  # the default groups: network, identity
    assert r.returncode == 1 and INSIDE in r.stdout
