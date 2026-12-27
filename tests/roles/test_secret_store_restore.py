# SPDX-License-Identifier: Apache-2.0
"""The snapshot restore rehearsal (ADR-0042 plan step 5): the secret store comes back from its
snapshot, on throwaway servers of the pinned release.

The course is the role's own.  The two principals are made from the commands the role README
gives (the policies, the AppRole, the restore token), and the snapshot and restore requests are
the ones in the role's tasks (``snapshot.yml``, ``restore.yml`` with the force flag).  Server A
holds data; the snapshot principal takes its snapshot and can do nothing else; A and its data are
removed; server B, rebuilt empty with shares of its own, is restored from that file.  Then B
answers to A's shares alone, with A's data.

The role's local checks before a restore (manifest, sha256, file ownership) are the role's tests,
not this one.  The servers, and which release counts: ``secret_store_support``."""

from __future__ import annotations

import re
import shutil
import time

import jinja2
import pytest
import yaml
from secret_store_support import (
    ROLE,
    ROOT,
    SHARES,
    THRESHOLD,
    Hidden,
    call,
    errors,
    init,
    ok,
    pinned_binary,
    root_from_shares,
    running_server,
    unseal,
    wait_versioned,
)

README = (ROLE / "README.md").read_text()
VALUES = {"app/one": {"user": "example", "value": "first"}, "app/two": {"value": "second"}}
APP_POLICY = 'path "secret/data/app/*" { capabilities = ["read"] }'
REFUSED = 403
STALE_GONE = (
    "this release reads the restored cluster's share numbers without a restart: delete step 6 (the "
    "restart) of docs/recovery.md procedure 4 and the restart sentences of the role README (the "
    "restore principal, and step 5 of the rollback), then this check"
)
#: where the README keeps the snapshot principal's secret_id
KEPT = "secret/data/" + re.search(
    r"bao kv put -mount=secret (\S+/snapshot-secret-id)", README
).group(1)
NO_SNAPSHOT = b"not a snapshot"


def documented_policy(name: str) -> str:
    """The policy the README has the operator write, as written there."""
    body = re.search(rf"bao policy write {name} - <<'EOF'\n(.*?)\n\s*EOF", README, re.S)
    return body.group(1).strip()


def force_addition() -> str:
    """The line the README adds to the restore policy for another cluster's snapshot."""
    return re.search(r'#\s+(path "sys/storage/raft/snapshot-force" \{[^}]*\})', README).group(1)


def documented_approle(address: str) -> dict:
    """The snapshot principal's AppRole settings, bound to ``address`` instead of the store's."""
    text = re.search(r"bao write auth/approle/role/hnx-snapshot ((?:.*\\\n)*.*)", README).group(1)
    text = re.sub(r"<[^>]*>", address, text.replace("\\\n", " "))  # <the store's own address>
    return dict(word.split("=", 1) for word in text.split())


def documented_restore_token() -> dict:
    """``bao token create`` for one restore, as the API takes it."""
    found = re.search(r"bao token create -policy=hnx-restore -ttl=(\w+) -orphan -use-limit=(\d+)",
                      README)  # fmt: skip
    return {"policies": ["hnx-restore"], "ttl": found.group(1), "num_uses": int(found.group(2))}


def role_request(tasks: str, method: str, *, force: bool = False) -> str:
    """The API path of the raft snapshot request the role's ``tasks`` file sends."""

    def walk(items):
        for task in items:
            yield task
            for key in ("block", "rescue", "always"):
                yield from walk(task.get(key, []))

    (uri,) = [
        t["ansible.builtin.uri"]
        for t in walk(yaml.safe_load((ROLE / "tasks" / tasks).read_text()))
        if "sys/storage/raft" in t.get("ansible.builtin.uri", {}).get("url", "")
    ]
    assert uri["method"] == method
    env = jinja2.Environment(
        autoescape=jinja2.select_autoescape(default_for_string=False),  # a URL, no HTML
        undefined=jinja2.StrictUndefined,
    )
    env.filters["bool"] = bool
    variables = {f"{ROLE.name}_api_addr": "", f"{ROLE.name}_restore_force": force}
    url = env.from_string(uri["url"]).render(variables)
    return url.removeprefix("/v1/")


def login(server, role_id: str, secret_id: str) -> str:
    said = ok(server.tcp, "POST", "auth/approle/login",
              {"role_id": role_id, "secret_id": secret_id})  # fmt: skip
    return Hidden(said["auth"]["client_token"])


def wait_sealed(sock: str) -> None:
    """A restore of another cluster's snapshot answers first and seals a moment later: a share
    entered in between is thrown away, and ``sys/health`` still says all is well."""
    deadline = time.monotonic() + 30  # hermetic: allow a bounded wait for the child to seal
    while not ok(sock, "GET", "sys/seal-status")["sealed"]:
        if time.monotonic() > deadline:
            pytest.fail("the restored server did not seal itself")
        time.sleep(0.05)


def numbers(server) -> tuple[int, int]:
    """The share count and threshold the server says it has."""
    said = ok(server.sock, "GET", "sys/seal-status")
    return said["n"], said["t"]


def read_values(server, token: str) -> dict:
    return {
        path: ok(server.sock, "GET", f"secret/data/{path}", token=token)["data"]["data"]
        for path in VALUES
    }


def state(server, token: str) -> dict:
    """What the restore has to bring back (A), or leave alone (B)."""
    sock = server.sock
    return {
        "mounts": sorted(ok(sock, "GET", "sys/mounts", token=token)["data"]),
        "auth": sorted(ok(sock, "GET", "sys/auth", token=token)["data"]),
        "policies": {
            name: ok(sock, "GET", f"sys/policies/acl/{name}", token=token)["data"]["policy"]
            for name in ok(sock, "LIST", "sys/policies/acl", token=token)["data"]["keys"]
            if name != "root"
        },
    }


def principal(server, token: str) -> dict:
    return ok(server.sock, "GET", "auth/approle/role/hnx-snapshot", token=token)["data"]


def populate(a, root: str) -> tuple[str, str]:
    """Data, a policy, and the two principals' policies and AppRole, as the README makes them.
    Returns the snapshot principal's role_id and secret_id."""

    def put(path, body, method="POST"):
        return ok(a.sock, method, path, body, root)

    put("sys/mounts/secret", {"type": "kv", "options": {"version": "2"}})
    wait_versioned(a.sock, "secret", root)
    for path, value in VALUES.items():
        put(f"secret/data/{path}", {"data": value})
    put("sys/policies/acl/app-read", {"policy": APP_POLICY}, "PUT")
    for name in ("hnx-snapshot", "hnx-restore"):
        put(f"sys/policies/acl/{name}", {"policy": documented_policy(name)}, "PUT")
    put("sys/auth/approle", {"type": "approle"})
    put("auth/approle/role/hnx-snapshot", documented_approle(a.tcp[0]))
    role = ok(a.sock, "GET", "auth/approle/role/hnx-snapshot/role-id", token=root)
    secret = put("auth/approle/role/hnx-snapshot/secret-id", {})
    secret_id = Hidden(secret["data"]["secret_id"])
    put(KEPT, {"data": {"value": secret_id}})
    return role["data"]["role_id"], secret_id


def assert_can_only_snapshot(a, root: str, role_id: str, secret_id: str) -> None:
    who = ok(a.tcp, "GET", "auth/token/lookup-self", token=login(a, role_id, secret_id))["data"]
    assert sorted(who["policies"]) == ["default", "hnx-snapshot"]
    probes = [
        ("GET", "secret/data/app/one", None),
        ("GET", KEPT, None),
        ("POST", "secret/data/app/three", {"data": {"value": "no"}}),
        ("LIST", "sys/policies/acl", None),
        ("PUT", "sys/policies/acl/more", {"policy": APP_POLICY}),
        ("GET", "sys/mounts", None),
        ("POST", "auth/token/create", {}),
        ("POST", "sys/storage/raft/snapshot", NO_SNAPSHOT),
        ("POST", "sys/storage/raft/snapshot-force", NO_SNAPSHOT),
    ]
    for method, path, body in probes:
        # a fresh token each time: a spent one is refused everything, which would prove nothing
        code, _ = call(a.tcp, method, path, body, login(a, role_id, secret_id))
        assert code == REFUSED, f"the snapshot principal: {method} {path} answered {code}"
    # the same requests are good ones: they answer for someone who may
    for method, path, body in probes[:7]:
        ok(a.tcp, method, path, body, root)


def test_every_token_the_readme_has_an_operator_make_names_its_policy():
    """Without ``-policy`` a token made from a root token is a root token."""
    made = re.findall(r"bao token create[^\n`]*", README)
    assert made and all("-policy=" in command for command in made), made


@pytest.fixture
def servers(tmp_path, short_sock_dir):
    binary = pinned_binary()

    def start(name):
        return running_server(binary, tmp_path / name, short_sock_dir / f"{name}.sock", name)

    return start


def test_the_secret_store_comes_back_from_its_snapshot_on_a_rebuilt_server(servers):
    take = role_request("snapshot.yml", "GET")
    restore = role_request("restore.yml", "POST", force=True)

    with servers("a") as a:
        a_keys, a_root = init(a.sock)
        unseal(a.sock, a_keys)
        role_id, secret_id = populate(a, a_root)
        assert_can_only_snapshot(a, a_root, role_id, secret_id)
        before = state(a, a_root), read_values(a, a_root), principal(a, a_root)
        assert before[1] == VALUES
        ok(a.sock, "POST", "auth/token/revoke-self", token=a_root)  # ADR-0042 decision 6

        token = login(a, role_id, secret_id)
        code, snapshot = call(a.tcp, "GET", take, token=token)
        assert code == 200 and len(snapshot) > 0, f"the snapshot answered {code}"
        ok(a.tcp, "POST", "auth/token/revoke-self", token=token)  # its second use, as the role
        assert call(a.tcp, "GET", take, token=token)[0] == REFUSED
    shutil.rmtree(a.dir)

    with servers("b") as b:
        # nothing can be restored into a server that was never initialised (docs/recovery.md)
        code, said = call(b.tcp, "POST", restore, snapshot)
        assert code == 503 and "sealed" in errors(said), f"uninitialised: {code} {errors(said)}"

        b_keys, b_root = init(b.sock, 1, 1)  # one throw-away share, as docs/recovery.md says
        unseal(b.sock, b_keys)
        ok(b.sock, "POST", "sys/mounts/only-b", {"type": "kv"}, b_root)
        ok(b.sock, "POST", "only-b/marker", {"value": "b"}, b_root)
        # the throwaway cluster's two principals (README, the rollback's step 3)
        for name, policy in (
            ("hnx-snapshot", documented_policy("hnx-snapshot")),
            ("hnx-restore", documented_policy("hnx-restore") + "\n" + force_addition()),
        ):
            ok(b.sock, "PUT", f"sys/policies/acl/{name}", {"policy": policy}, b_root)

        def mint(request):
            said = ok(b.sock, "POST", "auth/token/create-orphan", request, b_root)
            return Hidden(said["auth"]["client_token"])

        b_snapshot_token = mint({"policies": ["hnx-snapshot"], "ttl": "15m"})
        restore_token = mint(documented_restore_token())
        untouched = state(b, b_root)

        def assert_unchanged(what):
            assert not ok(b.sock, "GET", "sys/seal-status")["sealed"], f"{what}: B is sealed"
            assert call(b.sock, "GET", "sys/health")[0] == 200, f"{what}: B is not active"
            assert state(b, b_root) == untouched, f"{what}: B's mounts or policies changed"
            assert ok(b.sock, "GET", "only-b/marker", token=b_root)["data"] == {"value": "b"}, what

        # without the force flag another cluster's snapshot is refused
        unforced = role_request("restore.yml", "POST", force=False)
        code, said = call(b.tcp, "POST", unforced, snapshot, b_root)
        assert code == 400 and "snapshot-force" in errors(said), f"no force: {code} {errors(said)}"
        assert_unchanged("no force")

        # half a file, and a file with one byte changed, are refused even with it.  (Not every cut
        # is: without its last few bytes the file is accepted, which only a checksum catches.)
        middle = len(snapshot) // 2
        damaged = {
            "truncated": snapshot[:middle],
            "changed": snapshot[:middle] + bytes([snapshot[middle] ^ 1]) + snapshot[middle + 1 :],
        }
        for what, content in damaged.items():
            code, _ = call(b.tcp, "POST", restore, content, b_root)
            assert code >= 400, f"a {what} snapshot answered {code}"
            assert_unchanged(what)

        # the role's order: what the restore token is, the pre-restore snapshot, the restore
        who = ok(b.tcp, "GET", "auth/token/lookup-self", token=restore_token)["data"]
        assert sorted(set(who["policies"]) - {"default"}) == ["hnx-restore"]
        assert not who.get("identity_policies")
        assert who["num_uses"] == 1 and 0 < who["ttl"] <= 900
        code, pre = call(b.tcp, "GET", take, token=b_snapshot_token)
        assert code == 200 and len(pre) > 0, f"the pre-restore snapshot answered {code}"
        code, said = call(b.tcp, "POST", restore, snapshot, restore_token)
        assert code in (200, 204), f"the restore answered {code} {errors(said)}"

        # B is sealed, and its own share is no longer its share
        wait_sealed(b.sock)
        call(b.sock, "PUT", "sys/unseal", {"key": b_keys[0]})
        assert ok(b.sock, "GET", "sys/seal-status")["sealed"], "B's own share unsealed it"

        # why the guide restarts it: it still counts B's one share and refuses A's
        assert numbers(b) == (1, 1), STALE_GONE
        code, _ = call(b.sock, "PUT", "sys/unseal", {"key": a_keys[0]})
        assert code == 400, STALE_GONE
        b.restart()
        assert numbers(b) == (SHARES, THRESHOLD)
        ok(b.sock, "PUT", "sys/unseal", {"key": a_keys[0]})
        assert ok(b.sock, "GET", "sys/seal-status")["sealed"], "one share unsealed it"
        assert call(b.sock, "GET", "sys/mounts", token=b_root)[0] == 503
        unseal(b.sock, a_keys)

        # nothing of the rebuilt server's answers any more, nor A's revoked root
        for what, dead in (("B's root", b_root), ("B's snapshot", b_snapshot_token),
                           ("B's restore", restore_token), ("A's revoked root", a_root)):  # fmt: skip
            code, _ = call(b.sock, "GET", "auth/token/lookup-self", token=dead)
            assert code == REFUSED, f"{what} token answered {code}"

        # a root token from A's shares, and what A held is there
        root = root_from_shares(b.sock, a_keys)
        got = state(b, root)
        for key in got:
            assert got[key] == before[0][key], f"{key} differ"
        assert read_values(b, root) == before[1]
        assert principal(b, root) == before[2]
        kept = ok(b.sock, "GET", KEPT, token=root)
        same = kept["data"]["data"]["value"] == secret_id
        assert same, "the stored secret_id is not the one the snapshot held"
        # the principal works as before: the same role_id and secret_id log in and save
        code, again = call(b.tcp, "GET", take, token=login(b, role_id, secret_id))
        assert code == 200 and len(again) > 0, f"the restored principal's snapshot answered {code}"
        ok(b.sock, "POST", "auth/token/revoke-self", token=root)  # the root token of this repair
        assert call(b.sock, "GET", "auth/token/lookup-self", token=root)[0] == REFUSED


def test_the_guide_restarts_the_restored_server_before_it_asks_for_the_shares():
    text = (ROOT / "docs/recovery.md").read_text(encoding="utf-8")
    guide = text.split("\n## 4. Restore a snapshot", 1)[1].split("\n## ", 1)[0]
    order = ["bao operator init", "snapshot restore -force", "`Sealed true`",
             "systemctl restart ", "`Total Shares`", "Unseal with the shares"]  # fmt: skip
    at = [guide.find(step) for step in order]
    assert -1 not in at and at == sorted(at), dict(zip(order, at, strict=True))
