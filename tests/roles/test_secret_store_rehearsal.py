# SPDX-License-Identifier: Apache-2.0
"""One rehearsal of the whole life of the secret store in the lab's server-mode profile (ADR-0042
step 5): the lab's ``server.hcl`` and ``server_secrets.py`` on throwaway servers of the pinned
release, no container.  Initialise, write, snapshot as the snapshot-only principal, seal, unseal,
a new root token from the shares, and the snapshot restored into a new empty server.

After each step it looks for every share, token and secret value in the files under its folder, in
the log lines and in process arguments.  A file written and removed within one step is not seen.
The mutants below make one step do nothing, or leak: the rehearsal has to say so.

The profile's one change here is where it listens and keeps its data.  The repair's root token
needs the admin socket, which the profile does not have: it is added for that step and taken away
again, as docs/recovery.md procedure 2 does."""

from __future__ import annotations

import base64
import contextlib
import gzip
import logging
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import secret_store_support as store

LAB = store.ROOT / "compose" / "lab-in-a-box"
sys.path.insert(0, str(LAB))

import server_secrets

HCL = LAB / "config" / "secret-store" / "server.hcl"
README = store.ROLE / "README.md"
SEALED, REFUSED, ABSENT = 503, 403, 404


def made_up() -> str:
    """A token or a secret value that exists only for this run."""
    return secrets.token_hex(16)  # hermetic: allow a new value each run, never printed


def lab_config(d: Path, host: str, api: int, cluster: int) -> str:
    """The profile's own server.hcl, moved from the container's paths and names to ``d``."""
    text = HCL.read_text()
    for key, value in (
        ("path", f'"{d}/raft"'),
        ("address", f'"{host}:{api}"\n  cluster_address = "{host}:{cluster}"'),
        ("api_addr", f'"http://{host}:{api}"'),
        ("cluster_addr", f'"http://{host}:{cluster}"'),
    ):
        text, found = re.subn(rf'(?m)^( *{key} *= )"[^"]*"', lambda m, v=value: m[1] + v, text)
        assert found == 1, f"server.hcl no longer sets {key} once"
    return text


class Watch:
    """Every value that must stay in memory, and the three places it is looked for."""

    def __init__(self, folder: Path, capsys, caplog, monkeypatch):
        self.folder, self.capsys, self.caplog = folder, capsys, caplog
        self.values: dict[str, str] = {}
        self.said = ""
        self.started: list[str] = []
        real = subprocess.Popen.__init__

        def recording(popen, args, *rest, **kw):
            self.started.append(str(args) if isinstance(args, str) else " ".join(map(str, args)))
            real(popen, args, *rest, **kw)

        monkeypatch.setattr(subprocess.Popen, "__init__", recording)

    def hide(self, what: str, value: str) -> str:
        self.values[f"{what} {len(self.values)}"] = store.Hidden(value)
        return store.Hidden(value)

    def share(self, key: str) -> None:
        self.hide("share", key)
        self.hide("share in hex", base64.b64decode(key).hex())

    def look(self, when: str) -> None:
        def held(text: bytes) -> list[str]:
            return [what for what, value in self.values.items() if value.encode() in text]

        files = [p for p in self.folder.rglob("*") if p.is_file()]
        assert any(p.name == "log" for p in files), f"{when}: no server log to look in"
        for path in files:
            content = path.read_bytes()
            if path.suffix == ".snap":
                content += gzip.decompress(content)
            assert not held(content), f"{when}: in the file {path.name}: {held(content)}"
        printed = self.capsys.readouterr()
        self.said += printed.out + printed.err
        lines = (self.said + self.caplog.text).encode()
        assert not held(lines), f"{when}: in a log line: {held(lines)}"
        running = []
        for cmdline in Path("/proc").glob("[0-9]*/cmdline"):
            with contextlib.suppress(OSError):  # it ended meanwhile
                running.append(cmdline.read_bytes())
        assert any(b"-config=" in line for line in running), f"{when}: no server process to look at"
        arguments = b"\n".join(running + [line.encode() for line in self.started])
        assert not held(arguments), f"{when}: in a process argument: {held(arguments)}"


def url(server) -> str:
    return f"http://{server.tcp[0]}:{server.tcp[1]}"


def refused(server, paths, token: str, when: str) -> None:
    for path in paths:
        code, _ = store.call(server.tcp, "GET", path, token=token)
        assert code == SEALED, f"{when}: a sealed store answered {code} to a read of {path}"


def dead(server, token: str, what: str) -> None:
    code, _ = store.call(server.tcp, "GET", "auth/token/lookup-self", token=token)
    assert code == REFUSED, f"{what} still works: lookup-self answered {code}"


def rehearse(tmp_path: Path, sockets: Path, watch: Watch) -> None:
    binary = store.pinned_binary()
    take = store.role_request("snapshot.yml", "GET")
    restore = store.role_request("restore.yml", "POST", force=True)
    lab_token = watch.hide("the lab's token", made_up())
    values = {
        f"secret/data/{name}": {"value": watch.hide("secret value", made_up())}
        for name in ("smoke", "lab/database", "lab/object-store")
    }
    late = "secret/data/lab/written-late"
    saved = tmp_path / "backup" / "kv.snap"
    saved.parent.mkdir()

    def server(name: str):
        return store.running_server(binary, tmp_path / name, None, "lab", config=lab_config)

    def read(at, token: str) -> dict:
        return {path: store.ok(at.tcp, "GET", path, token=token)["data"]["data"] for path in values}

    with server("a") as a:
        # 1. initialise with shares, write, snapshot as the principal that can do nothing else
        gate = server_secrets.from_environment(
            {"LAB_BIND": a.tcp[0], "LAB_PORT_SECRETS": str(a.tcp[1]),
             "LAB_SECRETS_DEV_TOKEN": str.__str__(lab_token)}
        )  # fmt: skip
        made = {}
        real = gate._ok

        def keeping(method, path, body=None, token=None):
            answer = real(method, path, body, token)
            if path == "sys/init":
                made.update(answer)
            return answer

        gate._ok = keeping
        gate()
        gate._ok = real
        for key in made["keys_base64"]:
            watch.share(key)
        first_root = watch.hide("first root token", made["root_token"])
        status = store.ok(a.tcp, "GET", "sys/seal-status")
        assert (status["n"], status["t"]) == (store.SHARES, store.THRESHOLD), (
            f"one share would open it: {status['t']} of {status['n']}"
        )
        dead(a, first_root, "the first start's root token")
        for path, value in values.items():
            store.ok(a.tcp, "POST", path, {"data": value}, lab_token)
        assert read(a, lab_token) == values, "the secrets were not written"

        policy = store.documented_policy(README.read_text(), "hnx-snapshot")
        store.ok(a.tcp, "PUT", "sys/policies/acl/hnx-snapshot", {"policy": policy}, lab_token)
        store.ok(a.tcp, "POST", "sys/auth/approle", {"type": "approle"}, lab_token)
        approle = store.documented_approle(README.read_text(), a.tcp[0])
        store.ok(a.tcp, "POST", "auth/approle/role/hnx-snapshot", approle, lab_token)
        said = store.ok(a.tcp, "GET", "auth/approle/role/hnx-snapshot/role-id", token=lab_token)
        role_id = said["data"]["role_id"]
        said = store.ok(a.tcp, "POST", "auth/approle/role/hnx-snapshot/secret-id", {}, lab_token)
        secret_id = watch.hide("secret_id", said["data"]["secret_id"])

        token = watch.hide("snapshot token", store.login(a, role_id, secret_id))
        who = store.ok(a.tcp, "GET", "auth/token/lookup-self", token=token)["data"]
        assert sorted(who["policies"]) == ["default", "hnx-snapshot"], (
            f"the snapshot is not taken by the snapshot-only principal: {who['policies']}"
        )
        other = watch.hide("probe token", store.login(a, role_id, secret_id))
        code, _ = store.call(a.tcp, "GET", "secret/data/smoke", token=other)
        assert code == REFUSED, f"the snapshot principal read a secret: {code}"
        code, snapshot = store.call(a.tcp, "GET", take, token=token)
        assert code == 200 and len(snapshot) > 0, f"the snapshot answered {code}"
        saved.write_bytes(snapshot)

        store.ok(a.tcp, "POST", late, {"data": {"value": "after the snapshot"}}, lab_token)
        code, _ = store.call(a.tcp, "GET", late, token=lab_token)
        assert code == 200, f"the write after the snapshot was not written: {code}"
        watch.look("first start")

        # 2. seal: nothing reads; one share short stays sealed; enough shares bring it all back
        reads = [*values, server_secrets.MARKER, late]
        gate._ok("PUT", "sys/seal", token=lab_token)
        assert gate._sealed(), "the seal did not seal the store"
        refused(a, reads, lab_token, "after the seal")
        store.ok(a.tcp, "PUT", "sys/unseal", {"key": made["keys_base64"][0]})
        assert gate._sealed(), "one share short of the threshold unsealed it"
        refused(a, reads, lab_token, "one share short")
        gate()
        assert read(a, lab_token) == values, "the secrets did not come back"
        watch.look("seal and unseal")

        # 3. the first root is revoked; a new one from the shares, used and revoked
        code, _ = store.call(a.tcp, "PUT", "sys/generate-root/attempt", {})
        assert code != 200, "the profile's listener starts a root generation with no token"
        profile = (a.dir / "c.hcl").read_text()
        admin = str(sockets / "admin.sock")
        (a.dir / "c.hcl").write_text(profile + store.admin_socket_block(admin))
        a.restart()
        gate()
        root = watch.hide("new root token", store.root_from_shares(admin, made["keys_base64"]))
        assert str(root) != str(first_root), "the new root token is the first one"
        who = store.ok(a.tcp, "GET", "auth/token/lookup-self", token=root)["data"]
        assert who["policies"] == ["root"], f"not a root token: {who['policies']}"
        assert read(a, root) == values
        store.ok(a.tcp, "POST", "auth/token/revoke-self", token=root)
        dead(a, root, "the repair's root token")
        dead(a, first_root, "the first start's root token")
        (a.dir / "c.hcl").write_text(profile)
        a.restart()
        gate()
        watch.look("root token from the shares")
    shutil.rmtree(a.dir)

    # 4. a new empty server of the same profile gets the snapshot and opens with the old shares
    with server("b") as b:
        assert not store.ok(b.tcp, "GET", "sys/seal-status")["initialized"], "B is not empty"
        b_keys, b_root = store.init(b.tcp, 1, 1)  # throw-away, as docs/recovery.md says
        watch.share(b_keys[0])
        watch.hide("throw-away root token", b_root)
        store.unseal(b.tcp, b_keys)
        code, said = store.call(b.tcp, "POST", restore, saved.read_bytes(), b_root)
        assert code in (200, 204), f"the restore answered {code} {store.errors(said)}"
        store.wait_sealed(b.tcp)
        b.restart()
        refused(b, reads, lab_token, "restored, before the old shares")
        # the throw-away share is no share of this store any more.  It has the form of one, so it
        # is counted, and the attempt fails at the threshold and starts again from nothing
        said = store.ok(b.tcp, "PUT", "sys/unseal", {"key": b_keys[0]})
        assert (said["sealed"], said["progress"]) == (True, 1), "the throw-away share: not counted"
        code, _ = store.call(b.tcp, "PUT", "sys/unseal", {"key": made["keys_base64"][0]})
        status = store.ok(b.tcp, "GET", "sys/seal-status")
        assert (code, status["sealed"], status["progress"]) == (400, True, 0), (
            f"the throw-away share with one old share: {code}, progress {status['progress']}"
        )
        gate.url = url(b)
        gate()  # the lab's gate: sealed, one old share short, then the threshold, then the marker
        assert read(b, lab_token) == values, "the restored secrets differ"
        code, _ = store.call(b.tcp, "GET", late, token=lab_token)
        assert code == ABSENT, f"what was written after the snapshot is there: {code}"
        got = store.ok(b.tcp, "GET", "sys/policies/acl/hnx-snapshot", token=lab_token)
        assert got["data"]["policy"] == policy, "the principal's policy differs"
        again = watch.hide("restored snapshot token", store.login(b, role_id, secret_id))
        code, content = store.call(b.tcp, "GET", take, token=again)
        assert code == 200 and len(content) > 0, f"the restored principal's snapshot: {code}"
        dead(b, b_root, "the throw-away root token")
        dead(b, first_root, "the first start's root token")
        dead(b, root, "the repair's root token")
        watch.look("restore")


@pytest.fixture
def run(tmp_path, short_sock_dir, capsys, caplog, monkeypatch):
    """The rehearsal, everything it writes (temporary files too) inside the folder it looks in."""
    folder = tmp_path / "all"
    (folder / "tmp").mkdir(parents=True)
    monkeypatch.chdir(folder)
    monkeypatch.setenv("TMPDIR", str(folder / "tmp"))
    monkeypatch.setenv("HOME", str(folder))
    caplog.set_level(logging.DEBUG)
    watch = Watch(folder, capsys, caplog, monkeypatch)
    return lambda: rehearse(folder, short_sock_dir, watch)


def test_the_labs_secret_store_from_first_start_to_restore(run):
    run()


def swallow(monkeypatch, method: str, path: str, *, only_gate=False, when=lambda token: True):
    """Make one request do nothing and answer that it was done."""

    def patch(owner, name, at):
        real = getattr(owner, name)

        def dropped(*args, **kw):
            given = dict(zip(("method", "path", "body", "token"), args[at:], strict=False)) | kw
            if (given["method"], given["path"]) == (method, path) and when(given.get("token")):
                return 204, {}
            return real(*args, **kw)

        monkeypatch.setattr(owner, name, dropped)

    patch(server_secrets.Gate, "_call", 1)
    if not only_gate:
        patch(store, "call", 1)


def first_root_kept(mp):
    swallow(mp, "POST", "auth/token/revoke-self", only_gate=True)


def seal_does_nothing(mp):
    swallow(mp, "PUT", "sys/seal")


def threshold_of_one(mp):
    mp.setattr(server_secrets, "SHARES", 1)  # the server takes no threshold of 1 with more
    mp.setattr(server_secrets, "THRESHOLD", 1)


def lab_token_takes_the_snapshot(mp):
    real = server_secrets.from_environment
    seen = {}

    def keeping(environ):
        seen["token"] = environ["LAB_SECRETS_DEV_TOKEN"]
        return real(environ)

    mp.setattr(server_secrets, "from_environment", keeping)
    mp.setattr(store, "login", lambda *args: seen["token"])


def late_write_does_nothing(mp):
    swallow(mp, "POST", "secret/data/lab/written-late")


def repair_root_kept(mp):
    made = []
    real = store.root_from_shares

    def keeping(*args):
        made.append(real(*args))
        return made[-1]

    mp.setattr(store, "root_from_shares", keeping)
    swallow(mp, "POST", "auth/token/revoke-self", when=lambda token: token in made)


def restore_does_nothing(mp):
    mp.setattr(store, "SEAL_WAIT_S", 2.0)
    swallow(mp, "POST", "sys/storage/raft/snapshot-force")


def leak(mp, how):
    """The gate tells a share somewhere as it enters it."""
    real = server_secrets.Gate._call

    def telling(gate, method, path, body=None, token=None):
        if path == "sys/unseal":
            how(body["key"])
        return real(gate, method, path, body, token)

    mp.setattr(server_secrets.Gate, "_call", telling)


def share_in_a_file(mp):
    leak(mp, lambda key: Path("gate.debug").write_text(key))


def share_in_a_log_line(mp):
    leak(mp, lambda key: logging.getLogger("server_secrets").debug("share %s", key))


def share_on_a_command_line(mp):
    leak(mp, lambda key: subprocess.run(["true", key], check=True))


@pytest.mark.parametrize(
    ("mutant", "says"),
    [
        (first_root_kept, "the first start's root token still works"),
        (seal_does_nothing, "the seal did not seal"),
        (threshold_of_one, "one share would open it"),
        (lab_token_takes_the_snapshot, "not taken by the snapshot-only principal"),
        (late_write_does_nothing, "after the snapshot was not written"),
        (repair_root_kept, "the repair's root token still works"),
        (restore_does_nothing, "did not seal itself"),
        (share_in_a_file, "in the file gate.debug"),
        (share_in_a_log_line, "in a log line"),
        (share_on_a_command_line, "in a process argument"),
    ],
)
def test_the_rehearsal_says_when_a_step_did_nothing_or_told_a_share(run, monkeypatch, mutant, says):
    mutant(monkeypatch)
    with pytest.raises((AssertionError, pytest.fail.Exception), match=says):
        run()
