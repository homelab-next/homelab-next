# SPDX-License-Identifier: Apache-2.0
"""Fixture tests for tools/leak_scan.py.

Planted values are assembled at run time so this file itself stays clean under the scanner.
"""

from __future__ import annotations

import random
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCAN = ROOT / "tools" / "leak_scan.py"
sys.path.insert(0, str(ROOT / "tools"))
import leak_scan


def dot(*parts: object) -> str:
    return ".".join(str(p) for p in parts)


PLANTED = {
    "private-ipv4": f"server = {dot(192, 168, 1, 50)}",
    "private-ipv4-10": f"gw: {dot(10, 0, 0, 1)}",
    "private-ipv4-172": f"net {dot(172, 20, 3, 4)}",
    "cgnat-tailnet-ipv4": f"peer {dot(100, 100, 100, 100)}",
    "public-ipv4": f"upstream {dot(11, 22, 33, 44)}",
    "ipv6-compressed": "addr " + ":".join(["2600", "abcd", "", "1"]),
    "private-tld": "url = https://wiki." + "lab" + "." + "ho" + "me" + "/x",
    "private-tld-lan": "host nas." + "la" + "n",
    "email": "contact: someone" + "@" + "mailhost." + "io",
    # locally administered (02:...) and synthetic; the documentation range is tested as clean
    "mac-address": "mac " + ":".join(["02", "00", "00", "aa", "bb", "cc"]),
    "aws-access-key": "key = " + "AKIA" + "ABCDEFGHIJKLMNOP",
    "private-key-block": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "github-token": "t = gh" + "p_" + "a1B2c3D4e5F6g7H8" + "i9J0k1L2m3N4o5P6q7R8",
    "slack-token": "x = xox" + "b-1234567890-abcdefghij",
    "workstation-path": "cd /mnt/c/" + "Users/someone/src",
    "secret-name": "pw: {{ vault" + "_db_password }}",
    "keyed-secret": "db_pass" + "word: " + "Tr0ub4dor" + "&3",
    "vault-blob": "$ANSIBLE" + "_VAULT;1.1;AES256",
    "age-secret-key": "AGE-SECRET-" + "KEY-1" + ("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" * 2)[:58],
    "high-entropy-string": "api_key_value " + "Zx9Qw3Rt7Yp2" + "Lk8Vb5Nm1Cd4Fg6Hj0sA",
    "lowercase-entropy-string": "key " + "k7x2m9q4w8" + "z3n6b1v5c0",
    "hex-secret": "auth key " + "9f86d081884c7d65" + "9a2feaa0c55ad015",
    "detection-rule-number": "fires rule id: 123" + "456",
    "aws-account-id": "account: 4321" + "09876543",
}


def run_scan(
    *args: str, env: dict[str, str] | None = None, stdin: str | None = None, cwd: Path | None = None
):
    import os

    e = {k: v for k, v in os.environ.items() if k != "HNX_DENYLIST"}
    e.update(env or {})
    return subprocess.run(
        [sys.executable, str(SCAN), *args],
        capture_output=True,
        text=True,
        input=stdin,
        env=e,
        cwd=cwd,
    )


@pytest.mark.parametrize(("name", "line"), sorted(PLANTED.items()))
def test_planted_example_is_flagged(tmp_path: Path, name: str, line: str):
    f = tmp_path / "sample.txt"
    f.write_text(line + "\n")
    r = run_scan(str(f))
    assert r.returncode == 1, (name, r.stdout, r.stderr)
    expected = name.rsplit("-10", 1)[0] if name.endswith(("-10", "-172", "-lan")) else name
    expected = {
        "private-ipv4-10": "private-ipv4",
        "private-ipv4-172": "private-ipv4",
        "private-tld-lan": "private-tld",
    }.get(name, expected)
    assert f"[{expected}]" in r.stdout


def test_clean_tree_exits_zero(tmp_path: Path):
    (tmp_path / "a.md").write_text(
        "Service at lake-query.svc.example.internal, addr 192.0.2.10 and 198.51.100.7.\n"
        "Mail ops@example.com or 123456+x@users.noreply.github.com. IPv6 2001:db8::1.\n"
        "MAC 00:00:5e:00:53:01. Account 123456789012. Rule det:auth-failure-burst id: 900001.\n"
        "Pinned action @" + "a" * 40 + " and sha " + "0123456789abcdef" * 4 + "\n"
    )
    r = run_scan(str(tmp_path))
    assert r.returncode == 0, r.stdout
    assert "clean" in r.stdout


@pytest.mark.static
def test_repo_scans_itself_clean():
    # the vendored brand fonts are binary; the Makefile's leak-scan names them in --allow-skip
    skips = [f"--allow-skip={p.name}" for p in (ROOT / "tools/brand/fonts").glob("*.ttf")]
    r = run_scan(*skips, str(ROOT / "tools"))
    assert r.returncode == 0, r.stdout


def test_example_internal_ok_but_other_internal_flagged(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text("a.svc.example.internal\n")
    assert run_scan(str(f)).returncode == 0
    f.write_text("db." + "corp" + "." + "internal\n")
    assert run_scan(str(f)).returncode == 1


def test_reserved_tld_emails_ok_but_lookalikes_flagged(tmp_path: Path):
    f = tmp_path / "x.txt"
    at = "@"
    f.write_text(f"user{at}status.lab.example ops{at}host.test bot{at}x.invalid\n")
    assert run_scan(str(f)).returncode == 0
    for addr in (f"user{at}lab.examples", f"user{at}example.co", f"user{at}tested.dev"):
        f.write_text(addr + "\n")
        assert run_scan(str(f)).returncode == 1, addr


def test_documentation_ipv4_and_public_dns_not_flagged(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text(f"{dot(203, 0, 113, 9)} {dot(8, 8, 8, 8)} version 1.2.3.4\n")
    assert run_scan(str(f)).returncode == 0
    # just below the CGNAT range: not a tailnet address (it is a public one, caught separately)
    pats = {h.pattern for h in leak_scan.scan_text(dot(100, 63, 0, 1), "t")}
    assert pats == {"public-ipv4"}


def test_settings_local_json_is_not_a_private_tld(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text("see settings.local.json and config.local.yml\n")
    assert run_scan(str(f)).returncode == 0


def test_suppression_marker_allows_line_and_is_reported(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text(f"ip {dot(10, 1, 2, 3)}  # scrub-allow: documented example in RFC discussion\n")
    r = run_scan(str(f))
    assert r.returncode == 0
    assert "suppressed" in r.stdout
    assert "documented example" in r.stdout


def test_suppression_without_reason_does_not_count(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text(f"ip {dot(10, 1, 2, 3)}  # scrub-allow:\n")
    assert run_scan(str(f)).returncode == 1


def test_secret_values_are_redacted_in_output(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text(PLANTED["aws-access-key"] + "\n")
    r = run_scan(str(f))
    assert "ABCDEFGHIJKLMNOP" not in r.stdout


def test_denylist_matches_without_echoing_term(tmp_path: Path):
    deny = tmp_path / "deny.txt"
    deny.write_text("# comment\nsecretcodename\nre:proj-\\d{3}\n")
    f = tmp_path / "x.txt"
    f.write_text("we call it SecretCodename here\n")
    r = run_scan(str(f), env={"HNX_DENYLIST": str(deny)})
    assert r.returncode == 1
    assert "[denylist]" in r.stdout
    assert "deny-list line 2" in r.stdout
    assert "ecretcodename" not in r.stdout.lower().replace("deny-list", "")
    f.write_text("see proj-123\n")
    assert run_scan(str(f), env={"HNX_DENYLIST": str(deny)}).returncode == 1
    f.write_text("nothing to see\n")
    assert run_scan(str(f), env={"HNX_DENYLIST": str(deny)}).returncode == 0


@pytest.mark.parametrize(("planted", "code"), [("nothing here\n", 0), ("host 10." + "1.2.3\n", 1)])
def test_a_scan_without_a_denylist_says_so_and_keeps_its_exit_status(
    tmp_path: Path, planted: str, code: int
):
    f = tmp_path / "x.txt"
    f.write_text(planted)
    deny = tmp_path / "deny"
    deny.write_text("zebrafish\n")
    for args, stdin in (((str(f),), None), (("--stdin",), planted)):
        bare = run_scan(*args, stdin=stdin)
        unset = run_scan(*args, stdin=stdin, env={"HNX_DENYLIST": ""})
        listed = run_scan(*args, stdin=stdin, env={"HNX_DENYLIST": str(deny)})
        assert bare.returncode == unset.returncode == listed.returncode == code, bare.stderr
        for r in (bare, unset):
            assert [ln for ln in r.stderr.splitlines() if "deny-list" in ln] == [
                "leak_scan: no deny-list (HNX_DENYLIST or --denylist):"
                " own names and terms were not checked"
            ]
        assert "deny-list" not in listed.stderr


def test_denylist_word_boundaries(tmp_path: Path):
    deny = tmp_path / "deny.txt"
    deny.write_text("acme\n")
    f = tmp_path / "x.txt"
    f.write_text("a pacmen and acmeless words\n")
    assert run_scan(str(f), env={"HNX_DENYLIST": str(deny)}).returncode == 0


@pytest.mark.parametrize(
    "text",
    [
        "ssh ops@fabrikam-core",  # a host name built on the term
        "fabrikam_core.example.test",
        "see x.fabrikam.example",
        "fabrikam2 and fabrikam-03",  # a numbered variant
        "the blue_falcon agent",  # the term's own separator swapped
        "the bluefalcon agent",
        "BLUE--FALCON",
    ],
)
def test_denylist_terms_match_their_separator_variants(tmp_path: Path, text: str):
    deny = tmp_path / "deny.txt"
    deny.write_text("fabrikam\nblue-falcon\n")
    f = tmp_path / "x.txt"
    f.write_text(text + "\n")
    r = run_scan(str(f), env={"HNX_DENYLIST": str(deny)})
    assert r.returncode == 1, r.stdout
    assert "[denylist]" in r.stdout


@pytest.mark.parametrize(
    "text",
    [
        "the blue falcon agent",  # an ordinary phrase is not the hyphenated name
        "fabrikam\tteam",  # a single-word term is not joined across whitespace
        "203.0.113.50 and 203.0.113.5001",  # a numeric term is not extended by digits
    ],
)
def test_denylist_terms_do_not_match_phrases_or_longer_numbers(tmp_path: Path, text: str):
    deny = tmp_path / "deny.txt"
    deny.write_text("blue-falcon\nfabrikamteam\n203.0.113.5\n")
    f = tmp_path / "x.txt"
    f.write_text(text + "\n")
    r = run_scan(str(f), env={"HNX_DENYLIST": str(deny)})
    assert r.returncode == 0, r.stdout


def test_a_term_written_with_a_space_matches_the_phrase(tmp_path: Path):
    deny = tmp_path / "deny.txt"
    deny.write_text("blue falcon\n")
    f = tmp_path / "x.txt"
    f.write_text("the Blue  Falcon agent\n")
    assert run_scan(str(f), env={"HNX_DENYLIST": str(deny)}).returncode == 1


@pytest.mark.parametrize("content", [None, ""])
def test_bad_denylist_is_exit_2(tmp_path: Path, content):
    f = tmp_path / "x.txt"
    f.write_text("clean\n")
    deny = tmp_path / "deny.txt"
    if content is not None:
        deny.write_text(content)
    assert run_scan(str(f), env={"HNX_DENYLIST": str(deny)}).returncode == 2


def test_missing_path_is_exit_2(tmp_path: Path):
    assert run_scan(str(tmp_path / "nope")).returncode == 2


def test_unknown_group_is_exit_2(tmp_path: Path):
    assert run_scan("--groups", "bogus", str(tmp_path)).returncode == 2


def test_groups_filter(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text(PLANTED["private-ipv4"] + "\n")
    assert run_scan("--groups", "secret", str(f)).returncode == 0
    assert run_scan("--groups", "network", str(f)).returncode == 1


def test_stdin_mode_for_commit_messages():
    assert run_scan("--stdin", stdin="fix: tidy docs\n").returncode == 0
    r = run_scan("--stdin", stdin=PLANTED["email"] + "\n")
    assert r.returncode == 1
    assert "<stdin>" in r.stdout


def test_skipped_dirs_ignored(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text(PLANTED["private-ipv4"])
    (tmp_path / "pkg" / "__pycache__").mkdir(parents=True)
    (tmp_path / "pkg" / "__pycache__" / "x.txt").write_text(PLANTED["private-ipv4"])
    assert run_scan(str(tmp_path)).returncode == 0


def test_json_string_values_scanned(tmp_path: Path):
    f = tmp_path / "x.json"
    f.write_text('{"endpoint": "' + dot(192, 168, 5, 5) + ':8443"}\n')
    assert run_scan(str(f)).returncode == 1


def test_list_shows_patterns():
    r = run_scan("--list")
    assert r.returncode == 0
    assert "private-ipv4" in r.stdout
    assert "high-entropy-string" in r.stdout


def test_every_builtin_pattern_has_a_planted_case():
    covered = {n.replace("-10", "").replace("-172", "").replace("-lan", "") for n in PLANTED}
    # patterns that need context-specific fixtures are covered by dedicated tests above
    optional = {
        "ipv6-nondoc",
        "ipv6-ula",
        "aws-secret-key",
        "google-api-key",
        "jwt",
        "gpu-uuid",
        "employer-term",
    }
    names = {p.name for p in leak_scan.PATTERNS}
    assert names - covered - optional == set()


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("addr " + ":".join(["fe80", "0", "0", "0", "1", "2", "3", "4"]), "ipv6-nondoc"),
        ("addr " + ":".join(["fd12", "3456", "", "1"]), "ipv6-ula"),
        ("k=AIza" + "SyA-12345678" + "90abcdefghijklmnopqrstu", "google-api-key"),
        ("GPU-" + "12345678-1234-1234-1234-123456789abc", "gpu-uuid"),
        ("aws_secret_access_key = " + "A" * 20 + "b" * 20, "aws-secret-key"),
    ],
)
def test_additional_patterns(text: str, name: str):
    hits = leak_scan.scan_text(text, "t")
    assert name in {h.pattern for h in hits}


def test_coauthor_trailer_address_allowed_but_other_addresses_at_that_domain_not():
    ok = "Co-Authored-By: Some Tool <noreply" + "@anthropic.com>"
    assert leak_scan.scan_text(ok, "t") == []
    bad = "Co-Authored-By: Person <person" + "@anthropic.com>"
    assert {h.pattern for h in leak_scan.scan_text(bad, "t")} == {"email"}


def test_dependabot_signoff_allowed_but_other_github_addresses_not():
    ok = "Signed-off-by: dependabot[bot] <support" + "@github.com>"
    assert leak_scan.scan_text(ok, "t") == []
    bad = "Signed-off-by: Person <person" + "@github.com>"
    assert {h.pattern for h in leak_scan.scan_text(bad, "t")} == {"email"}


def test_session_trailer_allowed_only_in_its_exact_shape():
    sid = "session_" + "01XRiJBb6qhT2AV6" + "CbxXnaWa"
    trailer = "Claude-Session: https://claude.ai/code/" + sid
    assert run_scan("--stdin", stdin="feat: x\n\n" + trailer + "\n").returncode == 0
    # same token with extra content on the line, or without the trailer key, is still flagged
    assert run_scan("--stdin", stdin=trailer + " extra\n").returncode == 1
    assert run_scan("--stdin", stdin="see https://claude.ai/code/" + sid + "\n").returncode == 1
    assert (
        run_scan("--stdin", stdin="X-Other: https://claude.ai/code/" + sid + "\n").returncode == 1
    )


# --- suppression cannot be abused --------------------------------------------------------------


def test_suppression_must_end_the_line(tmp_path: Path):
    """A marker in the middle of a line, with content after it, suppresses nothing."""
    f = tmp_path / "x.txt"
    f.write_text(f"# scrub-allow: ok {dot(10, 1, 2, 3)}\n")
    assert run_scan(str(f)).returncode == 1
    f.write_text(f"ip {dot(10, 1, 2, 3)} # scrub-allow: reviewed then {dot(10, 9, 9, 9)}\n")
    assert run_scan(str(f)).returncode == 1


def test_suppression_never_covers_secrets(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text(PLANTED["aws-access-key"] + "  # scrub-allow: test fixture\n")
    r = run_scan(str(f))
    assert r.returncode == 1
    assert "[aws-access-key]" in r.stdout


def test_suppression_note_does_not_echo_the_line(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text(f"ip {dot(10, 1, 2, 3)}  # scrub-allow: documented example\n")
    r = run_scan(str(f))
    assert r.returncode == 0
    assert dot(10, 1, 2, 3) not in r.stdout
    assert "[private-ipv4]" in r.stdout and "documented example" in r.stdout


def test_denylist_terms_are_never_suppressed(tmp_path: Path):
    deny = tmp_path / "deny.txt"
    deny.write_text("codenamex\n")
    f = tmp_path / "x.txt"
    f.write_text("see codenamex  # scrub-allow: reviewed\n")
    assert run_scan(str(f), env={"HNX_DENYLIST": str(deny)}).returncode == 1


# --- what gets scanned ---------------------------------------------------------------------------


def test_build_dirs_skipped_only_at_the_scan_root(tmp_path: Path):
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "out.txt").write_text(PLANTED["private-ipv4"] + "\n")
    assert run_scan(str(tmp_path)).returncode == 0
    nested = tmp_path / "src" / "dist"
    nested.mkdir(parents=True)
    (nested / "leak.txt").write_text(PLANTED["private-ipv4"] + "\n")
    r = run_scan(str(tmp_path))
    assert r.returncode == 1 and "leak.txt" in r.stdout


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=1+t@users.noreply.github.com",
         "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
        cwd=cwd, check=True, capture_output=True,
    )  # fmt: skip


def test_git_mode_scans_tracked_and_untracked_but_not_ignored(tmp_path: Path):
    _git(tmp_path, "init")
    (tmp_path / ".gitignore").write_text("ignored.txt\n")
    (tmp_path / "ignored.txt").write_text(PLANTED["private-ipv4"] + "\n")
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "tracked.txt").write_text("clean\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-m", "seed")
    assert run_scan(str(tmp_path)).returncode == 0  # the ignored file is not part of the tree
    (tmp_path / "build" / "tracked.txt").write_text(PLANTED["private-ipv4"] + "\n")
    r = run_scan(str(tmp_path))
    assert r.returncode == 1 and "tracked.txt" in r.stdout  # tracked, so scanned at any depth
    (tmp_path / "build" / "tracked.txt").write_text("clean\n")
    (tmp_path / "new.txt").write_text(PLANTED["email"] + "\n")
    assert run_scan(str(tmp_path)).returncode == 1  # untracked and not ignored: scanned


def test_walk_scans_git_ignored_files_but_never_dot_git(tmp_path: Path):
    _git(tmp_path, "init")
    (tmp_path / ".gitignore").write_text("*.dpkg-old\n")
    (tmp_path / "app.conf").write_text("clean\n")
    (tmp_path / "app.conf.dpkg-old").write_text(PLANTED["aws-access-key"] + "\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-m", "seed")
    (tmp_path / ".git" / "description").write_text(PLANTED["aws-access-key"] + "\n")
    assert run_scan("--groups", "secret", str(tmp_path)).returncode == 0  # git listing: ignored
    r = run_scan("--groups", "secret", "--walk", str(tmp_path))
    assert r.returncode == 1 and "app.conf.dpkg-old:1: [aws-access-key]" in r.stdout
    assert ".git" + "/" not in r.stdout  # .git stays excluded
    assert f"{tmp_path}/.git: [not-scanned] named .git" in r.stdout


def test_walk_applies_to_path_scans_only():
    assert run_scan("--walk", "--stdin", stdin="x\n").returncode == 2


def test_walk_prunes_nothing_but_dot_git(tmp_path: Path):
    for d in ("venv", "build", "node_modules", "__pycache__"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "creds").write_text(PLANTED["aws-access-key"] + "\n")
    assert run_scan("--groups", "secret", str(tmp_path)).returncode == 0  # pruned without --walk
    r = run_scan("--groups", "secret", "--walk", str(tmp_path))
    for d in ("venv", "build", "node_modules", "__pycache__"):
        assert f"{d}/creds:1: [aws-access-key]" in r.stdout, r.stdout


def _socket(path: Path):
    import socket

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(path))
    return s


def test_special_files_are_reported_never_opened(short_sock_dir: Path):
    import os

    os.mkfifo(short_sock_dir / "pipe")  # a read of it would block the scan forever
    sock = _socket(short_sock_dir / "app.sock")
    try:
        r = subprocess.run(
            [sys.executable, str(SCAN), "--groups", "secret", "--walk", str(short_sock_dir)],
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        sock.close()
    for name in ("pipe", "app.sock"):
        assert f"{name}: [not-scanned] {leak_scan.SPECIAL_FILE}" in r.stdout, r.stdout
    assert r.returncode == 1 and "unreadable" not in r.stdout


def test_read_text_file_refuses_a_file_swapped_for_a_fifo(tmp_path: Path, monkeypatch):
    import os
    import signal

    os.mkfifo(tmp_path / "pipe")
    real = os.lstat
    monkeypatch.setattr(os, "lstat", lambda p: real(tmp_path / "regular"))
    (tmp_path / "regular").write_text("x\n")

    def hung(*_):
        raise TimeoutError("read_text_file blocked on a FIFO")

    old = signal.signal(signal.SIGALRM, hung)
    signal.alarm(10)  # a blocking open or read fails the test instead of hanging the run
    try:
        got = leak_scan.read_text_file(tmp_path / "pipe")  # O_NONBLOCK: the open does not block
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)
    assert got == leak_scan.Skipped(str(tmp_path / "pipe"), leak_scan.SPECIAL_FILE)


@pytest.mark.parametrize("walk", [True, False])
def test_an_unlistable_directory_is_reported_not_skipped(tmp_path: Path, monkeypatch, walk):
    import os

    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "c").write_text(PLANTED["aws-access-key"] + "\n")
    real = os.scandir

    def scandir(path="."):
        if Path(path) == tmp_path / "sub":
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    monkeypatch.setattr(leak_scan, "_git_files", lambda _d: None)
    skipped: list = []
    hits = leak_scan.scan_paths([str(tmp_path)], skipped=skipped, walk=walk)
    assert hits == []
    assert skipped == [
        leak_scan.Skipped(str(tmp_path / "sub"), "unreadable directory (PermissionError)")
    ]


def test_an_unlistable_scan_root_is_reported(tmp_path: Path, monkeypatch):
    import os

    real = os.scandir

    def scandir(path="."):
        if Path(path) == tmp_path:
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    skipped: list = []
    leak_scan.scan_paths([str(tmp_path)], skipped=skipped, walk=True)
    assert [s.path for s in skipped] == [str(tmp_path)]


def test_a_control_character_in_a_path_cannot_forge_an_output_line(tmp_path: Path):
    forged = tmp_path / "x\n" / "etc" / "ssh"
    forged.mkdir(parents=True)
    (forged / "ssh_host_rsa_key").write_text(PLANTED["aws-access-key"] + "\n")
    (tmp_path / "y\r\x01").mkdir()
    (tmp_path / "y\r\x01" / "z").write_bytes(b"\x00bin")
    r = run_scan("--groups", "secret", "--walk", str(tmp_path))
    assert r.returncode == 1
    assert f"{tmp_path}/x\\n/etc/ssh/ssh_host_rsa_key:1: [aws-access-key]" in r.stdout
    assert f"{tmp_path}/y\\r\\x01/z: [not-scanned] binary" in r.stdout
    assert len(r.stdout.splitlines()) == 2


def test_symlink_is_not_followed(tmp_path: Path):
    outside = tmp_path / "outside.txt"
    outside.write_text(PLANTED["private-ipv4"] + "\n")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "link.txt").symlink_to(outside)
    assert run_scan(str(tree)).returncode == 0


def test_a_walk_says_what_it_does_not_scan(tmp_path: Path):
    outside, tree = tmp_path / "outside", tmp_path / "tree"
    for folder in (outside, tree / "real", tree / "sub" / ".git"):
        folder.mkdir(parents=True)
    (outside / "creds").write_text(PLANTED["aws-access-key"] + "\n")
    (tree / "sub" / ".git" / "creds").write_text(PLANTED["aws-access-key"] + "\n")
    (tree / "away").symlink_to(outside)
    (tree / "near").symlink_to(tree / "real")  # walked anyway: nothing to say
    (tree / "into-git").symlink_to(tree / "sub" / ".git")
    r = run_scan("--groups", "secret", "--walk", str(tree))
    said = sorted(x.split(": [not-scanned]")[0] for x in r.stdout.splitlines() if "[not-" in x)
    assert said == [f"{tree}/away", f"{tree}/into-git", f"{tree}/sub/.git"], r.stdout
    assert r.returncode == 1 and "0 hit(s), 3 unscanned" in r.stderr
    allow = [a for x in said for a in ("--allow-skip", x)]
    assert run_scan("--groups", "secret", "--walk", *allow, str(tree)).returncode == 0


@pytest.mark.parametrize("walk", [["--walk"], []], ids=["walk", "checkout"])
def test_a_link_the_caller_names_is_scanned_not_read_as_text(tmp_path: Path, walk):
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "creds").write_text(PLANTED["aws-access-key"] + "\n")
    (tmp_path / "folder").symlink_to(tmp_path / "real")
    (tmp_path / "file").symlink_to(tmp_path / "real" / "creds")
    for named in ("folder", "file"):
        r = run_scan("--groups", "secret", *walk, str(tmp_path / named))
        assert r.returncode == 1 and "[aws-access-key]" in r.stdout, (named, r.stdout)
    (tmp_path / "nothing").symlink_to(tmp_path / "gone")
    r = run_scan(*walk, str(tmp_path / "nothing"))
    assert r.returncode == 1 and "symbolic link to nothing" in r.stdout, r.stdout


def test_unscannable_files_fail_unless_allowed(tmp_path: Path):
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + PLANTED["private-ipv4"].encode())
    r = run_scan(str(tmp_path))
    assert r.returncode == 1 and "[not-scanned]" in r.stdout and "blob.bin" in r.stdout
    assert run_scan("--allow-skip", "*.bin", str(tmp_path)).returncode == 0


def test_large_file_is_reported(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(leak_scan, "MAX_BYTES", 10)
    (tmp_path / "big.txt").write_text("x" * 100)
    skipped: list = []
    leak_scan.scan_paths([str(tmp_path)], skipped=skipped)
    assert len(skipped) == 1 and skipped[0].reason.startswith("larger than")


def test_utf16_with_bom_is_decoded(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_bytes((PLANTED["private-ipv4"] + "\n").encode("utf-16"))  # writes a BOM
    r = run_scan(str(f))
    assert r.returncode == 1 and "[private-ipv4]" in r.stdout


# --- new shapes and their negatives --------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"version {dot(1, 2, 3, 4)}",
        f"pkg=={dot(11, 22, 33, 44)}",
        f"v{dot(11, 22, 33, 44)}",
        f"oid {dot(11, 22, 33, 44)}",
        f"date {dot(2024, '01', '02', 3)}",
        f"{dot(203, 0, 113, 5)} {dot(198, 18, 0, 1)} {dot(240, 0, 0, 1)} {dot(0, 0, 0, 0)}",
        f"{dot(1, 3, 6, 1, 4, 1, 2021)} is an OID",
        f"resolver {dot(1, 1, 1, 1)}",
    ],
)
def test_public_ipv4_negatives(text: str):
    assert "public-ipv4" not in {h.pattern for h in leak_scan.scan_text(text, "t")}


@pytest.mark.parametrize(
    "text",
    [
        # the end of a sentence or a clause is not part of the address
        "The WAN prefix is " + ":".join(["2a01", "4f8", "c17", "1", "", "1"]) + ".",
        "reach it at " + ":".join(["2600", "abcd", "", "1"]) + ". Then",
        "(" + ":".join(["2600", "abcd", "", "1"]) + ".)",
    ],
)
def test_compressed_ipv6_before_a_full_stop_is_found(text: str):
    assert "ipv6-compressed" in {h.pattern for h in leak_scan.scan_text(text, "t")}


@pytest.mark.parametrize(
    "text",
    [
        "router " + ":".join(["FD3C", "9A21", "77B0", "", "1"]) + "/64",
        "router " + ":".join(["Fd12", "3456", "", "1"]),
        "router " + ":".join(["FC00", "", "1"]),
        "sentence ends " + ":".join(["FD12", "3456", "789A", "", "1"]) + ".",
    ],
)
def test_upper_case_unique_local_ipv6_is_found(text: str):
    assert {h.pattern for h in leak_scan.scan_text(text, "t")} & {"ipv6-ula", "ipv6-compressed"}
    assert "ipv6-ula" in {h.pattern for h in leak_scan.scan_text(text, "t")}


@pytest.mark.parametrize(
    "text",
    [
        "doc " + ":".join(["2001", "db8", "", "1"]),
        "doc " + ":".join(["2001", "db8", "", "1"]) + ".",
        "mapped " + ":".join(["", "", "ffff", "1"]) + ".2.3.4",
        "doc " + ":".join(["3fff", "", "7"]),
        "loopback ::1 and any ::",
        "C++ std::vector and Foo::Bar and ab::cd",
        "time 12:30:45",
    ],
)
def test_compressed_ipv6_negatives(text: str):
    assert "ipv6-compressed" not in {h.pattern for h in leak_scan.scan_text(text, "t")}


@pytest.mark.parametrize(
    "text",
    [
        "token = self._token",
        "password: {{ lookup('env', 'DB_PASS') }}",
        'secret_ref: "secret:network/router/api-key"',
        "POSTGRES_PASSWORD_FILE: /run/secrets/db",
        "LAB_SECRETS_DEV_TOKEN=fake-dev-root-token-0000",
        "HNX_ENDPOINT_SECRETS=http://127.0.0.1:8200",
        "max_context_tokens: 131072",
        "token_logprobs: tuple[float, ...] = ()",
        "password = os.environ['DB_PASSWORD']",
        "secret: required-option",
        '{"password": "ALL=(ALL) ALL", "nopasswd": "ALL=(ALL) NOPASSWD:ALL"}',
        "master_key: secret:llm-gateway/master-key",
        'make(throttle_key="secret:llm-gateway/key-conformance-throttle")',
        "input_cost_per_token: 2.0e-06",
        "a key in `secret:llm-gateway/key-reader` (Markdown)",
        "key: secret:llm-gateway/key.private",
        "front_door: secret:status/front-door-secret2",
        "cost_per_token: 0.000002",
        "rate: 1.5e-3",
        '{secret: "secret:<name>", header?: <name>}',
        # a model's tokenizer is not a token
        "tokenizer-mode: ^(auto|slow|mistral)",
        '({"tokenizer": "org/remote"}, "--tokenizer is not an allowed")',
    ],
)
def test_keyed_secret_negatives(text: str):
    assert "keyed-secret" not in {h.pattern for h in leak_scan.scan_text(text, "t")}


@pytest.mark.parametrize(
    "text",
    [
        "master_key: secret:" + "Zq8vLx2mPw4tKr",  # no store path: a value, not a reference
        "master_key: secret:" + "zq8v/Lx2mPw4tKr",  # upper case: not a store name
        "tok" + "en: 2.0e-06xKq9",  # starts like a number, is not one
        # a store path whose segments are random or hex: a value wearing the secret: prefix
        "secret:" + "hx7k2mq9wz4p/r8tv3n6yb1cd",
        "sec" + "ret:llm-gateway/9f86d081884c7d65" + "9a2feaa0c55ad015",
        "master_key: secret:" + "hx7k2mq9wz4p/r8tv3n6yb1cd",
        'key = "sec' + "ret:llm-gateway/9f86d081884c7d65" + '9a2feaa0c55ad015"',
        # a long mantissa carries as many digits as a numeric secret
        "tok" + "en: 1.23456789e+99",
        "tok" + "en: -4.2424242e-7",
    ],
)
def test_keyed_secret_reference_and_number_exemptions_stay_narrow(text: str):
    assert "keyed-secret" in {h.pattern for h in leak_scan.scan_text(text, "t")}


def test_hex_only_flagged_next_to_a_credential_word():
    tok = "9f86d081884c7d65" + "9a2feaa0c55ad015"
    assert "hex-secret" in {h.pattern for h in leak_scan.scan_text("auth key " + tok, "t")}
    for clean in ("sha256 " + tok, "commit " + tok, "plain " + tok, "auth key " + "0" * 40):
        assert "hex-secret" not in {h.pattern for h in leak_scan.scan_text(clean, "t")}


def test_lowercase_entropy_ignores_words_and_digests():
    for clean in ("abcdefghijklmnopqrstuvwxyz", "conformancecoveragecheck2024", "0123456789" * 3):
        assert "lowercase-entropy-string" not in {
            h.pattern for h in leak_scan.scan_text(clean, "t")
        }


# the example recipient of age's own README: a public key nobody uses
AGE_RECIPIENT = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"


@pytest.mark.parametrize("line", ["age: {}", "      - {}", "recipient: {}", "key {}"])
def test_an_age_recipient_is_a_public_key_not_a_credential(line: str):
    assert leak_scan.scan_text(line.format(AGE_RECIPIENT), "t") == []


@pytest.mark.parametrize(
    "token",
    [
        AGE_RECIPIENT[:-1] + "q",  # the checksum no longer holds
        AGE_RECIPIENT[:20] + "2" + AGE_RECIPIENT[21:],  # one character altered
        AGE_RECIPIENT[:-1],  # cut short
        AGE_RECIPIENT + "q",  # too long
        "xyz" + AGE_RECIPIENT[3:],  # another prefix
    ],
)
def test_only_a_recipient_whose_checksum_holds_is_let_through(token: str):
    assert token != AGE_RECIPIENT
    assert "lowercase-entropy-string" in {
        h.pattern for h in leak_scan.scan_text("key " + token, "t")
    }


def _bech32(prefix: str, size: int) -> str:
    """``size`` bytes under ``prefix`` with a checksum that holds."""
    bits = "".join(f"{(i * 37 + 11) % 256:08b}" for i in range(size))
    bits += "0" * (-len(bits) % 5)
    data = [int(bits[i : i + 5], 2) for i in range(0, len(bits), 5)]
    values = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix] + data + [0] * 6
    chk = 1
    for v in values:
        top, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
        for i, gen in enumerate(leak_scan.BECH32_GENERATOR):
            chk ^= gen if top >> i & 1 else 0
    chk ^= 1
    data += [chk >> 5 * (5 - i) & 31 for i in range(6)]
    return prefix + "1" + "".join(leak_scan.BECH32_ALPHABET[d] for d in data)


def test_a_made_recipient_passes():
    """The helper's checksum is a real one, so the next test fails for the shape and nothing else."""
    assert leak_scan.scan_text("key " + _bech32("age", 32), "t") == []


@pytest.mark.parametrize(
    ("prefix", "size"),
    [("age", 16), ("age", 31), ("age", 33), ("age", 64), ("xage", 32), ("agf", 32), ("npub", 32)],
)
def test_a_good_checksum_alone_lets_nothing_through(prefix: str, size: int):
    assert leak_scan.scan_text("key " + _bech32(prefix, size), "t") != []


@pytest.mark.parametrize(
    ("line", "pattern"),
    [
        ("key {r}{s}", "lowercase-entropy-string"),  # glued: neither part is let through
        ("key {s}{r}", "lowercase-entropy-string"),
        ("key {r} {s}", "lowercase-entropy-string"),
        ("key {s},{r}", "lowercase-entropy-string"),
        ("age: {r} # host 192.168." + "7.9", "private-ipv4"),
        ("age: {r} # pass" + "word=" + "{s}", "keyed-secret"),
    ],
)
def test_a_recipient_hides_nothing_else_on_its_line(line: str, pattern: str):
    text = line.format(r=AGE_RECIPIENT, s="k7m2x9q4" + "w8z3v6t1n5r0" + "c4j9")
    assert pattern in {h.pattern for h in leak_scan.scan_text(text, "t")}


@pytest.mark.parametrize("mark", ["KEY-1", "KEY-PQ-1"])
@pytest.mark.parametrize("case", [str.upper, str.lower])
def test_every_kind_of_age_identity_is_a_hit(mark: str, case):
    body = ("QPZRY9X8GF2TVDW0" + "S3JN54KHCE6MUA7L") * 2
    identity = case("AGE-SECRET-" + mark + body[:58])
    for line in ("{}", "key: {}", "SOPS_AGE_KEY={}"):
        assert "age-secret-key" in {
            h.pattern for h in leak_scan.scan_text(line.format(identity), "t")
        }


# --- history and commit identities ---------------------------------------------------------------


def test_history_finds_a_value_that_was_added_then_deleted(tmp_path: Path):
    _git(tmp_path, "init")
    (tmp_path / "a.txt").write_text("clean\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-m", "seed")
    (tmp_path / "a.txt").write_text(PLANTED["private-ipv4"] + "\n")
    _git(tmp_path, "commit", "-am", "leak")
    (tmp_path / "a.txt").write_text("clean\n")
    _git(tmp_path, "commit", "-am", "remove")
    assert run_scan(str(tmp_path)).returncode == 0  # the tree is clean
    r = subprocess.run(
        [sys.executable, str(SCAN), "--history", "HEAD~2..HEAD"],
        cwd=tmp_path, capture_output=True, text=True,
    )  # fmt: skip
    assert r.returncode == 1 and "[private-ipv4]" in r.stdout and ":a.txt:1:" in r.stdout
    r = subprocess.run(
        [sys.executable, str(SCAN), "--history", "HEAD~1..HEAD"],
        cwd=tmp_path, capture_output=True, text=True,
    )  # fmt: skip
    assert r.returncode == 0  # removal lines are not additions


def test_check_authors_requires_noreply(tmp_path: Path):
    _git(tmp_path, "init")
    (tmp_path / "a.txt").write_text("x\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-m", "ok")
    ok = subprocess.run(
        [sys.executable, str(SCAN), "--check-authors", "HEAD"],
        cwd=tmp_path, capture_output=True, text=True,
    )  # fmt: skip
    assert ok.returncode == 0, ok.stdout
    (tmp_path / "a.txt").write_text("y\n")
    subprocess.run(
        ["git", "-c", "user.name=p", "-c", "user.email=p@example.org", "-c",
         "commit.gpgsign=false", "commit", "-am", "personal"],
        cwd=tmp_path, check=True, capture_output=True,
    )  # fmt: skip
    bad = subprocess.run(
        [sys.executable, str(SCAN), "--check-authors", "HEAD~1..HEAD"],
        cwd=tmp_path, capture_output=True, text=True,
    )  # fmt: skip
    assert bad.returncode == 1 and "not a noreply" in bad.stdout
    assert "p@" not in bad.stdout  # the local part of the address is not echoed


@pytest.mark.parametrize(
    ("identity", "ok"),
    [
        ("1+someone@users.noreply.github.com", True),
        ("49699333+dependabot[bot]@users.noreply.github.com", True),
        ("noreply" + "@github.com", True),
        ("someone[bot]@example.org", False),
        ("support" + "@github.com", False),  # allowed in message text, not as an author
    ],
)
def test_noreply_commit_identities(identity: str, ok: bool):
    assert bool(leak_scan.NOREPLY_COMMIT_RE.match(identity)) is ok


def test_product_defined_secret_names_are_not_findings():
    for name in ("VLLM_API_KEY", "IMAGES_OPENAI_API_KEY"):
        assert "secret-name" not in {h.pattern for h in leak_scan.scan_text(f"env: {name}", "t")}
    for name in ("LAB_ROUTER_API" + "_KEY", "MY_API" + "_KEY", "vau" + "lt_router_password"):
        assert "secret-name" in {h.pattern for h in leak_scan.scan_text(f"env: {name}", "t")}


# --- Go sources and modules (orchestrator/) --------------------------------------------------------

# A base64 SHA-256 shaped like go.sum's ``h1:`` hashes (43 characters and ``=``), built at run time.
H1 = "Gz9kY7T5VNhEkwH0PVJ" + "gjzfXq1rhBrR7pRT3mDkpeCY="
assert len(H1) == 44


def _secret_hits(text: str, path: str = "t") -> set[str]:
    hits = leak_scan.scan_text(text, path)
    return {h.pattern for h in hits if h.pattern in SECRET_PATTERNS}


SECRET_PATTERNS = {p.name for p in leak_scan.PATTERNS if p.group == "secret"}
RANDOM = "Zx9Qw3Rt7Yp2" + "Lk8Vb5Nm1Cd4Fg6Hj0sA"  # a credential-shaped token
AUTH = '"auth_tok' + 'en": '


@pytest.mark.parametrize(
    "text",
    [
        f"github.com/example/mod v1.0.1 h1:{H1}",
        f"github.com/example/mod v1.0.1/go.mod h1:{H1}",
        f"golang.org/x/sys v0.0.0-20240101000000-abcdef123456 h1:{H1}",
    ],
)
def test_go_sum_lines_are_digests(text: str):
    assert _secret_hits(text, "orchestrator/go.sum") == set()
    assert _secret_hits(text, "orchestrator/tools/go.sum") == set()
    # only in a go.sum: the same line anywhere else is scanned like any other
    for path in ("conf.yml", "orchestrator/go.mod", "notes/go.sum.txt", "<stdin>", "t"):
        assert "high-entropy-string" in _secret_hits(text, path), path


@pytest.mark.parametrize(
    "text",
    [
        f"h1:{H1}",  # the hash alone, not a go.sum line
        f"token {H1}",  # the same value without the go.sum shape
        f"github.com/example/mod v1.0.1 h1:{H1} " + RANDOM,
        f"github.com/example/mod v1.0.1 h1:{H1}\nkey " + RANDOM,
        "github.com/example/mod v1.0.1 h2:" + H1,  # not the h1 scheme
    ],
)
def test_go_sum_allowance_is_only_the_hash_of_a_go_sum_line(text: str):
    assert "high-entropy-string" in _secret_hits(text, "orchestrator/go.sum")


@pytest.mark.parametrize(
    "text",
    [
        "func TestSubmit_IdempotencyKeyReplayForADifferentRunIs422(t *testing.T) {",
        "// TestInvoke_Exit2WithEmptyStderrIsATurnFailure pins the exit-code mapping",
        "func TestMatchRunbooks_RealKeywordHitFindsRB001(t *testing.T) {",
        "go test ./internal/api -run '^BenchmarkQueueAdmissionUnderHeavyLoad4096$'",
    ],
)
def test_go_test_function_names_are_not_secrets(text: str):
    assert _secret_hits(text) == set()


@pytest.mark.parametrize(
    "text",
    [
        # random base64 after a Test prefix: short lowercase runs
        "func Test" + RANDOM + "(t *testing.T) {",
        # a real-looking value next to a Go test name is still found
        f'func TestSubmit_IdempotencyKeyReplayIs422(t *testing.T) {{ k := "{RANDOM}" }}',
        # a lowercase prefix is not a Go test function
        "test" + RANDOM,
    ],
)
def test_go_test_name_allowance_stays_narrow(text: str):
    assert "high-entropy-string" in _secret_hits(text)


@pytest.mark.parametrize(
    "text",
    [
        '"input_tokens": float64(435783), "cache_read_tokens": float64(0),',
        '"last_prompt_tokens": float64(61234), "max_tokens": float64(16384)',
        'map[string]any{"path": "docs/w.md", "max_tokens": math.MaxInt64 / 2}',
        '[]byte("db_path: /x.db\\ntok'
        + 'en_weighted_admission: true\\nkv_budget_fraction: 0.7\\n")',
    ],
)
def test_go_numeric_values_and_escaped_newlines_are_not_keyed_secrets(text: str):
    assert "keyed-secret" not in _secret_hits(text, "orchestrator/internal/x/x_test.go")


@pytest.mark.parametrize(
    "text",
    [
        # a long number is as good as a numeric secret, cast or not
        AUTH + "float64(" + "84726193" + "50213)",
        AUTH + "int64(" + "84726193" + "50213)",
        # a cast of something that is not a number
        AUTH + "float64(" + "Zq81kXw" + "Lm2pV9a)",
        # an escape ends the value, but what precedes it is still scanned
        '"db_pass' + "word: " + "Tr0ub4dor" + '&3\\nuser: admin"',
    ],
)
def test_go_numeric_and_escape_exemptions_stay_narrow(text: str):
    assert "keyed-secret" in _secret_hits(text)
    assert "keyed-secret" in _secret_hits(text, "orchestrator/internal/x/x.go")


def test_a_dotted_value_is_a_finding_in_text_and_a_selector_in_go_code():
    # only the limit constants are exempt as text; in Go code a selector is code after any
    # separator (verify5.md: one rule for ":", "=" and ":=")
    text = AUTH + "math." + "Zq81kXw" + "Lm2pV9a"
    assert "keyed-secret" in _secret_hits(text, "conf.yml")
    assert "keyed-secret" not in _secret_hits(text, "orchestrator/internal/x/x.go")


# fictional credential-shaped values, assembled here so this file does not match itself
VAL_A = "Wq7Ty2" + "Lm9Xc4Vb!"
VAL_B = "h3Rd8" + "Kq6Zt1Np5"
ESCAPED = [
    # a value right after an escape sequence: on either side of an escape is still a value
    "db_pass" + 'word: "\\t' + VAL_A + '"',
    "api_tok" + 'en: "\\r' + VAL_B + '"',
    'var d = "pass' + "word: \\t" + VAL_A + '"',
    'var e = "db_pass' + "word=\\n" + VAL_B + '"',
    # a value before the escape, and one after a harmless first segment
    'var f = "secret_' + "key: " + VAL_B + '\\nnext: x"',
    'var g = "pass' + "word: ab\\t" + VAL_A + '"',
]


# verify.md: a word segment then a short tail, and segments each under the 6-character minimum;
# a .txt copy and the scanner before Go escapes were split both flag them
ESCAPED += [
    'var s3 = "pass' + "word: abcdef\\nQ9x" + '!z"',
    'var s4 = "pass' + "word: Zx9K\\tq2Lm" + '\\n7Wp4"',
]


@pytest.mark.parametrize("text", ESCAPED)
@pytest.mark.parametrize("path", ["conf.yml", "x.py", "orchestrator/internal/x/x_test.go", "-"])
def test_an_escape_sequence_never_hides_a_keyed_value(text: str, path: str):
    assert "keyed-secret" in _secret_hits(text, "<stdin>" if path == "-" else path)


@pytest.mark.parametrize("path", ["orchestrator/internal/x/x.go", "notes.md"])
def test_a_go_short_variable_declaration_is_a_keyed_value(path: str):
    # Go's most idiomatic form: the separator is ":=", which used to leave the value at "="
    for text in (
        "func f() { dbPass" + 'word := "' + VAL_A + '" }',
        "apiTok" + "en := " + VAL_B,
        "secret_" + 'key:= "' + VAL_B + '"',
    ):
        assert "keyed-secret" in _secret_hits(text, path), text


@pytest.mark.parametrize(
    "text",
    [
        'token := os.Getenv("X")',
        "secret := cfg.Secret",
        'token := r.Header.Get("Authorization")',
        "apiToken := strings.TrimSpace(string(b))",
        'password := ""',
        "tokenizer := x",
        'secretRef := "secret:llm-gateway/key"',
        "maxTokens := 4096",
        # verify3.md (v3/leak/fp4): a Go expression is code, whatever its digits
        "secret" + "Key = base64.StdEncoding.EncodeToString(buf)",
        "secret" + "Key := base64.StdEncoding.EncodeToString(buf)",
        "sessionTok" + "en := base64.RawURLEncoding.EncodeToString(b)",
        "tok" + "enHash := sha256.Sum256([]byte(tok))",
        "tok" + "enHash = sha512.New384()",
        "authToken := tokens[0]",
        "refreshToken := oauth2Token.RefreshToken",
    ],
)
def test_go_short_declarations_of_code_and_references_are_not_keyed_secrets(text: str):
    assert "keyed-secret" not in _secret_hits(text, "orchestrator/internal/x/x.go")


@pytest.mark.parametrize(
    "text",
    [
        'secretKey := "' + RANDOM + '"',  # a quoted literal is still judged
        'apiToken = "' + VAL_B + '"',
        "x := `token = " + VAL_B + "`",  # a raw string: config text, not code
        'cfg := "token=' + VAL_B + '"',  # an interpreted string
        "apiTok" + "en := " + VAL_B,  # no selector, call or index: not an expression
    ],
)
def test_go_code_is_skipped_only_unquoted_and_outside_a_string(text: str):
    assert "keyed-secret" in _secret_hits(text, "orchestrator/internal/x/x.go"), text


def test_history_reads_go_sum_by_the_path_of_the_diff(tmp_path):
    git = ["git", "-C", str(tmp_path), "-c", "user.email=t@example.org", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q"], check=True)
    line = f"github.com/example/mod v1.0.1 h1:{H1}\n"
    for name in ("go.sum", "conf.yml"):
        (tmp_path / name).write_text(line)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "add"], check=True)
    hits = leak_scan.scan_history("HEAD", leak_scan.PATTERNS, cwd=tmp_path)
    assert [h.path.split(":", 1)[1] for h in hits if h.pattern == "high-entropy-string"] == [
        "conf.yml"
    ]


def test_escape_segments_are_go_string_literals_only():
    # outside a Go source, the value is the whole run, escapes and all: as on main
    line = "db_path: /x.db\\ntok" + "en_weighted_admission: true\\nkv_budget_fraction: 0.7"
    assert "keyed-secret" in _secret_hits(line, "conf.yml")
    assert "keyed-secret" not in _secret_hits(f'x := "{line}"', "x.go")
    # in a Go comment or raw string the backslash is not an escape either
    assert "keyed-secret" in _secret_hits(f"// {line}", "x.go")
    assert "keyed-secret" in _secret_hits(f"x := `{line}`", "x.go")


# verify4.md (v4/leak/raw, raw1): a line inside a multi-line raw string is text, not code, so a
# dotted or bracketed value there is judged like any other file's, not exempted as an expression
SEC, TOK, PW = "sec" + "ret", "tok" + "en", "pass" + "word"
RAW_CONFIG = (
    "package r\n\nconst conf = `\n[auth]\n"
    f"client_{SEC} = Zq8vT2.Kp4mW9xR7nB3\n"
    f"api_{TOK} = Hx7Kq2.Lm9Wp4Zr8Tv6(\n"
    f"admin_{PW} = Pr0dS3cr3t[V4lue]\n`\n"
    f"var c = `db_{PW} = Sup3r.S3cr3tValue`\n"
    f"func f() {{\n\t{SEC}Key := base64.StdEncoding.EncodeToString(buf)\n}}\n"
)


def test_a_raw_string_body_is_judged_as_text_with_the_whole_file_in_view():
    hits = leak_scan.scan_text(RAW_CONFIG, "orchestrator/internal/x/c_test.go")
    assert sorted(h.line for h in hits if h.pattern == "keyed-secret") == [5, 6, 7, 9]
    # the same lines outside a raw string are code, and exempt as before
    code = RAW_CONFIG.replace("`", "")
    assert not [h for h in leak_scan.scan_text(code, "x.go") if h.pattern == "keyed-secret"]


def test_go_source_tells_code_literals_and_comments_apart():
    for code, kind in [
        (
            'a := "b\\"c" + `d"` + \'"\' + "e',
            "string",
        ),  # past an escaped quote, a raw string, a rune
        ('a := "b" + `"c', "raw"),
        ('a := "b" // "c', "comment"),
        ('a := "b" + c', "code"),
    ]:
        assert leak_scan.GoSource(code).kind_at(1, len(code) - 1) == kind, code
    src = leak_scan.GoSource('x := `a\nb = c.d` + "e" // "f"\n')
    assert src.kind_at(2, 4) == "raw"
    assert list(src.literals_after(2, 0)) == ["e"]


# verify4.md (v4/leak/rhs): a literal elsewhere on the right-hand side of an unquoted Go value
RHS_LITERALS = [
    f'db{PW} := strings.TrimSpace("{VAL_A}")',
    f'api{TOK} := cfg.Prefix + "{VAL_A}"',
    f'client{SEC} = os.Getenv("X") + "{VAL_A}"',
    f'auth{TOK} := tokens["{VAL_A}"]',
    f'admin{PW} := fmt.Sprint("{VAL_A}")',
    f'webhook{SEC} := map[string]string{{"k": "{VAL_A}"}}',
    f"api{TOK} := prefix + `{VAL_A}`",
    f'client{SEC} := fromHex("{"3272a1c9e8b7" + "f6d5c4b3a2f1"}")',
]


@pytest.mark.parametrize("text", RHS_LITERALS)
def test_a_literal_after_an_unquoted_go_value_is_judged(text: str):
    assert "keyed-secret" in _secret_hits(text, "orchestrator/internal/x/x.go"), text


@pytest.mark.parametrize(
    "text",
    [
        f'{TOK} := r.Header.Get("Authorization")',  # letters only: a name, not a value
        f'{TOK} := r.Header.Get("X-Api-Key")',
        f'{TOK} := os.Getenv("HNX_API_KEY_FILE")',
        f'{TOK} := prefix + x // "{VAL_A}" in a comment, not on the right-hand side',
        f'{PW} := cfg.Get("db.{PW}")',
    ],
)
def test_names_and_expressions_on_the_right_hand_side_are_not_secrets(text: str):
    assert "keyed-secret" not in _secret_hits(text, "orchestrator/internal/x/x.go"), text


# verify5.md (v5/colon): idioms whose right-hand-side literal is text, not a value
GO_TEXT_LITERALS = [
    f'{TOK} := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")',
    f'{TOK} = fmt.Sprintf("Bearer %s", raw)',
    f'{SEC}Name := fmt.Sprintf("%s-%s-tls", app, env)',
    f'{SEC} = time.Now().Format("2006-01-02")',
    f'Bearer{TOK.title()}: fmt.Sprintf("Bearer %s", access{TOK.title()}),',
    f'{TOK.title()}: os.Getenv("TOKEN") + "-suffix-v2",',
    f'{PW.title()}: fmt.Sprintf("%s:%d", host, port),',
    f'{TOK}URL := strings.TrimSuffix(base, "/") + "/oauth/{TOK}"',
    f'{SEC}File := path.Join(cfgDir, "{SEC}s", "db.yaml")',
]


@pytest.mark.parametrize("text", GO_TEXT_LITERALS)
def test_text_literals_on_the_right_hand_side_are_not_secrets(text: str):
    assert "keyed-secret" not in _secret_hits(text, "orchestrator/internal/x/x.go"), text


# verify6.md (v6/lit): a verb or a layout year inside a random value, or a passphrase's trailing
# digits, made the whole literal text
RHS_RANDOM = [
    "Correct-Horse-" + "Battery-Staple42",
    "Zq8vT2Kp%2F" + "4mW9xR7nB3",
    "Zq8vT2Kp2006" + "mW9xR7nB3",
]


@pytest.mark.parametrize("value", RHS_RANDOM)
def test_a_random_literal_with_a_verb_or_layout_inside_is_still_judged(value: str):
    text = f'api{TOK} := prefix + "{value}"'
    assert "keyed-secret" in _secret_hits(text, "orchestrator/internal/x/x.go"), text


@pytest.mark.parametrize(
    "value",
    [
        "2006-01-02T15:04:05Z07:00",
        "Jan _2 15:04:05",
        "%s:%d",
        "X-Api-Key",
        "ipv6-only",
        # verify7.md (v7/fp): unpadded month, day, hour, minute and second
        "January 2, 2006",
        "Jan 2 15:04",
        "2006-1-2",
        "2006-1-2 3:4:5",
        "3:04PM Jan 2",
        "3:04PM",  # time.Kitchen
    ],
)
def test_layouts_verbs_and_words_stay_text(value: str):
    assert leak_scan._is_go_text_literal(value)


# verify5.md (v5/colon/d.go): one rule for ":", "=" and ":=": an expression is code after each,
# a cast of a long number stays a finding after each
@pytest.mark.parametrize("sep", [": ", " = ", " := "])
def test_go_separators_share_one_rule(sep: str):
    def hit(value: str) -> bool:
        return "keyed-secret" in _secret_hits(f"{SEC}{sep}{value}", "orchestrator/internal/x/x.go")

    assert not hit("base64.StdEncoding.EncodeToString(key)")
    assert not hit('vault.KVv2("' + SEC + '").Get(ctx, "app/api")')
    assert hit("uint64(" + "82736451" + "09283746512)")
    assert hit("float64(" + "Zq81kXw" + "Lm2pV9a)")


def test_a_line_ending_in_a_form_feed_keeps_its_file_context():
    # verify5.md (v5/ff): the line ends at \f for splitlines(), the comparison with the file's
    # line failed, and the raw string's body was judged as code
    text = f"package c\n\nconst conf = `\nclient_{SEC} = Zq8vT2.Kp4mW9xR7nB3\f\napi_{TOK} = x`\n"
    hits = leak_scan.scan_text(text, "orchestrator/internal/x/c.go")
    assert [h.line for h in hits if h.pattern == "keyed-secret"] == [4]


@pytest.mark.perf
def test_go_source_stays_linear_on_a_large_file():
    # verify5.md (v5/perf): a slice per keyed match made a 20k-line Go file take minutes
    line = f'\t{TOK}Path := filepath.Join(dir, "{TOK}.json") + "x"\n'
    text = "package big\n\nfunc f() {\n" + line * 20000 + "}\n"
    start = time.monotonic()
    leak_scan.scan_text(text, "big.go")
    assert time.monotonic() - start < 60  # about 6 s here; the quadratic walk took minutes


def test_vault_prefixed_names_are_findings_whatever_product_uses_them():
    # vault_* is the Ansible-vault secret convention secret-name exists to catch; a product's notes
    # store keys are no exception (the orchestrator's are renamed notes_* rather than allowed)
    for line in (
        "vau" + "lt_root: /srv/notes",
        "vau" + "lt_scope: [findings]",
        "tools: [vau" + "lt_write]",
    ):
        assert "secret-name" in _secret_hits(line), line
    for line in ("notes_root: /srv/notes", "notes_scope: [findings]", "tools: [notes_write]"):
        assert _secret_hits(line) == set(), line


def test_credential_shapes_shared_with_agent_memory_come_from_one_module():
    """Agent memory refuses what the scanner calls a secret (ADR-0037 decision 4): both read
    these shapes from ``homelabnext.shapes``, so neither can drift from the other."""
    from homelabnext import shapes

    by_name = {p.name: p.regex.pattern for p in leak_scan.PATTERNS}
    for name, rx in (
        ("aws-access-key", shapes.AWS_ACCESS_KEY),
        ("aws-secret-key", shapes.AWS_SECRET_KEY),
        ("private-key-block", shapes.PRIVATE_KEY_HEADER),
        ("github-token", shapes.GITHUB_TOKEN),
        ("slack-token", shapes.SLACK_TOKEN),
        ("google-api-key", shapes.GOOGLE_KEY),
        ("jwt", shapes.JWT),
        ("age-secret-key", shapes.AGE_SECRET_KEY),
        ("vault-blob", shapes.VAULT_BLOB),
    ):
        assert by_name[name] == rx, name


# ---- reviewed exemptions of one exact high-entropy string in one file ---------------------------------

STRING = "Zx9Qw3Rt7Yp2" + "Lk8Vb5Nm1Cd4Fg6Hj0sA"  # what the scanner reads as a credential
OTHER = "Qa7Ws3Ed9Rf2" + "Tg6Yh1Uj8Ik4Ol0pZx5C"


def exemption(path: str, text: str = STRING, **over) -> dict:
    import hashlib

    entry = {
        "path": path,
        "rule": "high-entropy-string",
        "sha256": hashlib.sha256(text.encode()).hexdigest(),
        "reason": "a vendor field name, reviewed",
        "approved_by": "operator",
        "date": "2026-11-22",
    }
    entry.update(over)
    return entry


def scan_with(tmp_path: Path, files: dict[str, str], entries: list[dict]):
    import json

    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    ex = tmp_path / "exemptions.json"
    ex.write_text(json.dumps(entries))
    return run_scan("--exemptions", "exemptions.json", "--walk", ".", cwd=tmp_path)


def test_an_exemption_waives_its_string_in_its_file_only(tmp_path: Path):
    line = f"api_key_value {STRING}\n"
    path = "a/fixture.json"
    r = scan_with(tmp_path, {"a/fixture.json": line}, [exemption(path)])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "exempted 1 [high-entropy-string]" in r.stdout and "operator" in r.stdout
    assert STRING not in r.stdout
    # the same string in another file still fails
    r = scan_with(
        tmp_path / "b",
        {"a/fixture.json": line, "a/other.json": line},
        [exemption("a/fixture.json")],
    )
    hits = [
        ln
        for ln in r.stdout.splitlines()
        if "[high-entropy-string]" in ln and not ln.startswith("note:")
    ]
    assert r.returncode == 1 and len(hits) == 1 and hits[0].startswith("a/other.json:1:")


def test_a_different_high_entropy_string_in_the_same_file_still_fails(tmp_path: Path):
    path = "fixture.json"
    r = scan_with(tmp_path, {"fixture.json": f"k {STRING}\nk {OTHER}\n"}, [exemption(path)])
    hits = [
        ln
        for ln in r.stdout.splitlines()
        if "[high-entropy-string]" in ln and not ln.startswith("note:")
    ]
    assert r.returncode == 1 and hits == ["fixture.json:2: [high-entropy-string] Qa7W...(32 chars)"]


def test_a_stale_exemption_fails_the_scan(tmp_path: Path):
    path = "fixture.json"
    r = scan_with(tmp_path, {"fixture.json": "nothing secret here\n"}, [exemption(path)])
    assert r.returncode == 1 and "stale" in r.stdout


@pytest.mark.parametrize(
    "over",
    [
        {"rule": "keyed-secret"},
        {"rule": "aws-access-key"},
        {"sha256": "abc"},
        {"path": "*.json"},
        {"path": "../x.json"},
        {"reason": ""},
    ],
)
def test_an_exemption_cannot_widen_or_cover_another_rule(tmp_path: Path, over: dict):
    r = scan_with(tmp_path, {"f.json": f"k {STRING}\n"}, [exemption(**{"path": "f.json", **over})])
    assert r.returncode == 2, r.stdout + r.stderr


def test_an_exemption_never_waives_a_keyed_secret_or_another_rule_in_the_same_file(tmp_path: Path):
    path = "f.json"
    text = f"k {STRING}\n" + PLANTED["keyed-secret"] + "\n" + PLANTED["github-token"] + "\n"
    r = scan_with(tmp_path, {"f.json": text}, [exemption(path)])
    assert r.returncode == 1 and "[keyed-secret]" in r.stdout and "[github-token]" in r.stdout
    assert "f.json:1:" not in [
        ln.split(" ")[0] for ln in r.stdout.splitlines() if not ln.startswith("note:")
    ]


# ---- prose false positives in imported registers (config values, notation, placeholder blocks) ----


@pytest.mark.parametrize(
    "text",
    [
        "<code>est_tokens: null</code> on the card",
        "token_weighted_admission: true",
        "<code>max_tokens: 4096</code>.",
        "(`llm_local_pool_tokens: 131072`, `llm_local_pool_tokens: 8192`)",
        "set `LOCAL_CONTEXT_TOKENS=87040`, then restart",
        "grants read on `secret:events/*`.",
        "scope `secret:offsite-backup/*` only",
        'creates it with "Token::API.create!(user: ...)" in the console',
        "the API token: `ansible-vault view` shows it",
    ],
)
def test_keyed_prose_and_notation_are_not_findings(text: str) -> None:
    assert "keyed-secret" not in _secret_hits(text)


@pytest.mark.parametrize(
    "text",
    [
        "api_token: " + RANDOM,
        "<code>api_token: " + RANDOM + "</code>",
        "`auth_token=" + RANDOM + "`",
        "password: " + "Tr0ub4dor" + "&3",
        "client_secret: " + "sk-" + "proj-" + "Ab3dE6gH9jK2" + "mN5pQ8sT1vX4",
        "token: " + "ghp_" + "Ab3dE6gH9jK2" + "mN5pQ8sT1vX4" + "yZ7bC0eF3hJ6",
        "token: secret:" + RANDOM,  # a value wearing a store prefix
    ],
)
def test_keyed_real_credentials_still_flag(text: str) -> None:
    assert _secret_hits(text), text


def test_keyed_real_credentials_flag_as_keyed_secret() -> None:
    for text in ("api_token: " + RANDOM, "<code>api_token: " + RANDOM + "</code>"):
        assert "keyed-secret" in _secret_hits(text), text


def test_pem_header_followed_by_ellipsis_is_prose() -> None:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    assert "private-key-block" not in _secret_hits('{"key": "' + header + '..."}')
    assert "private-key-block" not in _secret_hits(header + "…")


def test_pem_header_with_a_body_still_flags() -> None:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    assert "private-key-block" in _secret_hits(header)  # body follows on the next lines
    assert "private-key-block" in _secret_hits(header + "\\n" + "MIIEowIBAAKCAQEA" * 3)
    assert "private-key-block" in _secret_hits('"' + header + "MIIEowIBAAKCAQEA" * 3 + '"')


@pytest.mark.parametrize(
    "text",
    [
        "STATUS_REASONER_MODEL=qwen3-coder",
        "Environment=HNX_BROKER_X_Y=200",
        "Environment=HNX_SOME_LONG_SETTING_NAME_HERE=8192",
    ],
)
def test_assignment_of_plain_value_is_not_high_entropy(text: str) -> None:
    assert "high-entropy-string" not in _secret_hits(text)


@pytest.mark.parametrize(
    "text",
    [
        "Environment=SOME_SETTING=" + RANDOM,
        "SOME_SETTING=" + RANDOM,
        "x " + RANDOM,
    ],
)
def test_assignment_of_random_value_still_flags(text: str) -> None:
    assert _secret_hits(text), text


def test_ignored_files_stay_ignored_inside_a_git_hook(tmp_path, monkeypatch):
    """A hook of a linked worktree sets GIT_DIR; the ignore rules above the scanned folder still hold."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text("*.cache\n")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "kept.txt").write_text("plain\n")
    (sub / "left.cache").write_text("ignored\n")
    monkeypatch.setenv("GIT_DIR", str(tmp_path / ".git"))
    assert leak_scan._git_files(sub) == [sub / "kept.txt"]


# ---- long lines: the linear forms find what the forms they replaced found ------------------------
#
# Each pattern below took quadratic time or worse on one long line.  The old form is kept here and
# both are run over made-up lines: nothing may be found by one and not the other.

_WORD = "tok" + "en"
_OLD_KEYED = re.compile(
    r"(?i)(?<![\w.:/-])[\w-]*(?:pass" + "w|sec" + r"ret|" + _WORD + r"(?!iz))[\w-]*(?P<q1>[\"']?)"
    r"\s*(?::=|[:=])\s*(?P<q>[\"']?)(?P<val>[^\s\"',;)}\]]{6,})"
)
_OLD_SUPPRESS = re.compile(
    r"scrub-allow:[ \t]*(?P<reason>[A-Za-z][A-Za-z0-9 ,;()'_-]{2,79}?)[ \t]*(?:-->|\*/)?[ \t]*$"
)
_OLD_TRAIL = re.compile(r"(?:</?[A-Za-z][A-Za-z0-9]*>|[`.!?])+$")


def _made_up_lines(pieces: list[str], count: int = 4000):
    rnd = random.Random(20261227)
    for _ in range(count):
        yield "".join(rnd.choice(pieces) for _ in range(rnd.randint(1, 14)))


def _spans(matches) -> list:
    return [(m.span(), m.groupdict()) for m in matches]


def _pattern(name: str):
    return next(p for p in leak_scan.PATTERNS if p.name == name)


def test_the_email_search_finds_what_finditer_finds():
    pieces = [
        "a",
        "B1",
        "é",
        ".",
        "+",
        "-",
        "_",
        "@",
        "@@",
        "bb.cc",
        ".co",
        " ",
        ":",
        "x.example.com",
    ]
    rule, found = _pattern("email"), 0
    for line in _made_up_lines(pieces, 20000):
        new = _spans(rule.matches(line))
        assert new == _spans(rule.regex.finditer(line)), line
        found += len(new)
    assert found > 500  # the lines do hold addresses


def test_the_keyed_value_pattern_matches_what_it_matched():
    pieces = [_WORD, _WORD + "izer", "pass" + "word", "SEC" + "RET", "my", "-", "_", ".", "/", ":",
              "=", ":=", " ", '"', "'", "Zq8vT2Kp", "4mW9", ",", ")", "x"]  # fmt: skip
    rule, found = _pattern("keyed-secret"), 0
    for line in _made_up_lines(pieces, 20000):
        new = _spans(rule.regex.finditer(line))
        assert new == _spans(_OLD_KEYED.finditer(line)), line
        found += len(new)
    assert found > 500


def test_the_marker_and_the_trimmed_value_are_what_they_were():
    pieces = ["scrub-allow:", " ", "  ", "\t", "a", "ok", "-", "--", ">", "-->", "*/", "*", "(", "é",
              "a reason here", "x" * 40]  # fmt: skip
    found = 0
    for line in _made_up_lines(pieces, 30000):
        old, new = _OLD_SUPPRESS.search(line), leak_scan.SUPPRESS_RE.search(line)
        assert (old and (old.span(), old["reason"])) == (new and (new.span(), new["reason"])), line
        found += bool(new)
    assert found > 500
    pieces = ["a", ".", "!", "?", "`", "<b>", "</code>", "<", ">", "/", "<1>", "<a<b>"]
    for value in _made_up_lines(pieces, 20000):
        assert leak_scan._trim_trail(value) == _OLD_TRAIL.sub("", value), value


def test_the_version_context_is_read_as_over_the_whole_prefix():
    pieces = ["v", "ver", "version", "oid", " ", "      " * 4, ":", "=", "==", "@", "~", "server",
              " : ", "x", ".", "-"]  # fmt: skip
    found = 0
    for prefix in _made_up_lines(pieces, 20000):
        old = bool(leak_scan.VERSION_CONTEXT_RE.search(prefix))
        assert leak_scan._version_before(prefix + "end", len(prefix)) == old, prefix
        found += old
    assert found > 500


_LONG = {
    "name characters": lambda n: "a" * n,
    "key words": lambda n: _WORD * (n // 5),
    "spaces after a marker": lambda n: "scrub-allow: ab" + " " * n + "x",
    "dots in a value": lambda n: _WORD + " = " + "." * n + "x",
    "addresses": lambda n: (dot(8, 8, 4, 5) + " ") * (n // 8),
    "random strings": lambda n: ("aB3xK9mQ2pL7" + "vN4rT8wY1zC5 ") * (n // 25),
}


@pytest.mark.parametrize("shape", sorted(_LONG))
def test_one_long_line_takes_linear_time(shape):
    for size in (100_000, 200_000):
        line = _LONG[shape](size)
        start = time.monotonic()
        leak_scan.scan_text(line, "long.txt")
        assert time.monotonic() - start < 20, size  # under 1 s here; minutes to hours before
