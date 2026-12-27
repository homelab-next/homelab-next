# SPDX-License-Identifier: Apache-2.0
"""The root-token recovery rehearsal (LL-566): on a throwaway server of the pinned release, with
the initial root token revoked, a new root token is minted from the unseal shares.

The procedure is the operator's once-a-year path (ADR-0042 decision 6; the role README, "A new
root token"), so it is run here against a real server instead of being trusted to the
documentation of another release.  Since 2.5.3 the legacy unauthenticated root-generation
endpoints are off on every listener, and the 2.7 CLI calls only the authenticated one, so the
rehearsal drives the legacy endpoint over a root-only unix listener, the shape the role's
``*_admin_socket`` option renders.

Two more courses of the same papers: the role README's own commands for that token (a share is
never on ``sudo``'s command line), and new unseal shares (docs/recovery.md, procedure 3).

The server, and which release of it counts: ``secret_store_support``."""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess

import pytest
from secret_store_support import (
    PINNED,
    ROLE,
    ROOT,
    THRESHOLD,
    Hidden,
    call,
    init,
    ok,
    pinned_binary,
    root_from_shares,
    running_server,
    typed,
    unseal,
    wait_active,
)

from tests.suite_policy import require_tool


@pytest.fixture
def server(tmp_path, short_sock_dir):
    binary = pinned_binary()
    with running_server(binary, tmp_path / "bao", short_sock_dir / "a.sock", "rehearsal") as s:
        yield s


def test_root_token_is_regenerated_from_the_shares_after_the_initial_root_is_revoked(server):
    sock = server.sock
    keys, first_root = init(sock)
    unseal(sock, keys)

    who = ok(sock, "GET", "auth/token/lookup-self", token=first_root)
    assert who["data"]["policies"] == ["root"]

    # ADR-0042 decision 6: the initial root token is revoked, so nothing authenticates as root.
    ok(sock, "POST", "auth/token/revoke-self", token=first_root)
    code, _ = call(sock, "GET", "auth/token/lookup-self", token=first_root)
    assert code == 403

    # The recovery: start an attempt, send threshold shares, decode the token with the one-time pad.
    new_root = root_from_shares(sock, keys[:THRESHOLD])
    same = new_root == first_root
    assert not same

    who = ok(sock, "GET", "auth/token/lookup-self", token=new_root)
    assert who["data"]["policies"] == ["root"]
    # the revoked token stays dead, and a wrong share does not mint anything
    assert call(sock, "GET", "auth/token/lookup-self", token=first_root)[0] == 403
    attempt = ok(sock, "PUT", "sys/generate-root/attempt", {})
    code, bad = call(sock, "PUT", "sys/generate-root/update",
                     {"key": base64.b64encode(bytes(range(1, 33))).decode(),  # a fixed wrong share
                      "nonce": attempt["nonce"]})  # fmt: skip
    assert code != 200 or bad.get("complete") is not True
    call(sock, "DELETE", "sys/generate-root/attempt")


def section(path, start: str) -> str:
    """The text of one section, from the heading that starts with ``start`` to the next."""
    return path.read_text().split(f"\n## {start}", 1)[1].split("\n## ", 1)[0]


def test_the_readme_commands_mint_a_root_token_with_no_share_on_a_command_line(server, tmp_path):
    require_tool("curl")
    keys, first_root = init(server.sock)
    unseal(server.sock, keys)
    ok(server.sock, "POST", "auth/token/revoke-self", token=first_root)

    blocks = re.findall(r"```sh\n(.*?)```", section(ROLE / "README.md", "A new root token"), re.S)
    attempt, share, decode = blocks
    logged = tmp_path / "sudo.log"
    sudo = tmp_path / "bin/sudo"  # logs what sudo would, its command line, and runs it
    sudo.parent.mkdir()
    sudo.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >>"{logged}"\nexec "$@"\n')
    sudo.chmod(0o755)
    env = {"PATH": f"{sudo.parent}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path)}

    def run(block: str, typed_in: str = "") -> str:
        script = re.sub(r"/run/\w+/admin\.sock", server.sock, block)  # the documented socket
        done = subprocess.run(["bash", "-c", script], env=env, input=typed_in,
                              capture_output=True, text=True, timeout=30, check=True)  # fmt: skip
        return Hidden(done.stdout.strip())

    started = json.loads(run(attempt))
    for key in keys[:THRESHOLD]:
        answer = json.loads(run(share.replace("<nonce>", started["nonce"]), f"{key}\n"))
    assert answer["complete"] is True
    otp = Hidden(started["otp"])
    token = Hidden(run(decode, f"{answer['encoded_token']}\n{otp}\n").split()[-1])
    who = ok(server.sock, "GET", "auth/token/lookup-self", token=token)
    assert who["data"]["policies"] == ["root"]
    lines = logged.read_text()
    assert "generate-root/update" in lines
    on_a_command_line = [n for n, key in enumerate(keys) if key in lines]
    assert on_a_command_line == [], "a share is on sudo's command line"


def test_new_unseal_shares_with_the_commands_of_the_recovery_guide(server, tmp_path):
    guide = section(ROOT / "docs/recovery.md", "3. Rekey")
    commands = [" ".join(c.split()) for c in re.findall(r"`(bao [^`]+)`", guide)]
    start, cancel, give, seal, open_, revoke = commands

    keys, first_root = init(server.sock)
    unseal(server.sock, keys)
    ok(server.sock, "POST", "auth/token/revoke-self", token=first_root)
    root = root_from_shares(server.sock, keys)
    binary = pinned_binary()
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path),
           "BAO_ADDR": f"http://{server.tcp[0]}:{server.tcp[1]}"}  # fmt: skip
    with_token = env | {"BAO_TOKEN": str.__str__(root)}

    def argv(command: str) -> list[str]:
        return [binary, *command.split()[1:]]

    def bao(command: str):
        return subprocess.run(argv(command), env=with_token, capture_output=True, text=True,
                              timeout=30, check=False)  # fmt: skip

    # the command the guide warns off
    old = bao("bao operator rekey -init -key-shares=3 -key-threshold=2")
    assert old.returncode != 0 and "unsupported operation" in old.stderr

    start = start.replace("=N", "=3").replace("=T", "=2")
    assert bao(start).returncode == 0
    again = bao(start)  # one left unfinished stands in the way until it is cancelled
    assert again.returncode != 0 and "rotation already in progress" in again.stderr
    assert bao(cancel).returncode == 0
    started = bao(start)
    assert started.returncode == 0, started.stderr
    give = argv(give.replace("NONCE", re.search(r"^Nonce\s+(\S+)", started.stdout, re.M).group(1)))
    # a holder's command without a token is refused
    code, said = typed(give, env, keys[0])
    assert code != 0 and "permission denied" in said
    for key in keys[:THRESHOLD]:
        code, said = typed(give, with_token, key)
        assert code == 0, f"a holder's command exited {code}"
    plain = Hidden(re.sub(r"\x1b\[[0-9;]*m", "", said))  # the terminal has colours
    new = [Hidden(k) for k in re.findall(r"^Key \d+: (\S+)", plain, re.M)]
    assert len(new) == 3 and not set(new) & set(keys)

    assert bao(seal).returncode == 0
    for key in keys[:THRESHOLD]:  # the old set no longer opens the store
        call(server.sock, "PUT", "sys/unseal", {"key": key})
    assert ok(server.sock, "GET", "sys/seal-status")["sealed"], "the old shares opened the store"
    for key in new[:THRESHOLD]:
        code, _ = typed(argv(open_), env, key)
        assert code == 0, f"unseal with a new share exited {code}"
    wait_active(server.sock)

    # the token outlives the rotation, until it is revoked, which procedure 2 says how to see:
    # without the token set the same words come back and the token stays live
    guide = section(ROOT / "docs/recovery.md", "2. A root token")
    lookup, revoke_too, after = re.findall(r"`(bao token [^`]+)`", guide)
    assert (revoke_too, after) == (revoke, lookup)
    for command in (revoke, lookup):
        bare = subprocess.run(argv(command), env=env, capture_output=True, text=True, timeout=30)
        assert bare.returncode != 0 and "permission denied" in bare.stderr
    shown = bao(lookup)
    assert shown.returncode == 0 and re.search(r"^policies\s+\[root\]$", shown.stdout, re.M)
    done = bao(revoke)
    assert done.returncode == 0 and "Success" in done.stdout
    gone = bao(lookup)
    assert gone.returncode != 0 and "permission denied" in gone.stderr
    assert call(server.sock, "GET", "auth/token/lookup-self", token=root)[0] == 403


@pytest.mark.parametrize(
    ("required", "outcome"), [("bao", pytest.fail.Exception), ("", pytest.skip.Exception)]
)
def test_another_release_is_a_failure_where_the_job_requires_the_pinned_one(
    tmp_path, monkeypatch, required, outcome
):
    other = tmp_path / "bao"
    other.write_text("#!/bin/sh\necho 'server v0.0.1 (example)'\n")
    other.chmod(0o755)
    monkeypatch.setenv("HNX_BAO", str(other))
    monkeypatch.setenv("HNX_REQUIRE_TOOLS", required)
    monkeypatch.delenv("HNX_BAO_ANY_VERSION", raising=False)
    with pytest.raises(outcome, match=f"pinned release {PINNED} is not available"):
        pinned_binary()
