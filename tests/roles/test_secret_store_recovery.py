# SPDX-License-Identifier: Apache-2.0
"""The root-token recovery rehearsal (LL-566): on a throwaway server of the pinned release, with
the initial root token revoked, a new root token is minted from the unseal shares.

The procedure is the operator's once-a-year path (ADR-0042 decision 6; the role README, "A new
root token"), so it is run here against a real server instead of being trusted to the
documentation of another release.  Since 2.5.3 the legacy unauthenticated root-generation
endpoints are off on every listener, and the 2.7 CLI calls only the authenticated one, so the
rehearsal drives the legacy endpoint over a root-only unix listener, the shape the role's
``*_admin_socket`` option renders.

The server, and which release of it counts: ``secret_store_support``."""

from __future__ import annotations

import base64

import pytest
from secret_store_support import (
    PINNED,
    THRESHOLD,
    call,
    init,
    ok,
    pinned_binary,
    root_from_shares,
    running_server,
    unseal,
)


@pytest.fixture
def server(tmp_path, short_sock_dir):
    binary = pinned_binary()
    with running_server(binary, tmp_path / "bao", short_sock_dir / "a.sock", "rehearsal") as s:
        yield s.sock


def test_root_token_is_regenerated_from_the_shares_after_the_initial_root_is_revoked(server):
    sock = server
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
