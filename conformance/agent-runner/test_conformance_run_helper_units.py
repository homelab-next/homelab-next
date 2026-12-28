# SPDX-License-Identifier: Apache-2.0
"""The run helpers' units on a real service manager (ADR-0068): ``hnx-run-pack@``,
``hnx-run-report@`` and ``hnx-run-retire.service`` as ``controller agent-units`` renders them,
installed with their polkit rule, running the real Python helpers as the memory user and started
by the controller's own launcher as the controller's user.

The same host as the unit launcher's suite (CI's unit-launcher job: root, systemd 257, polkit,
conformance/agent-runner/unit-host.yml), with ``HNX_UNIT_DRIVER`` and ``HNX_CONTROLLER_BIN``
naming the built binaries and the repository outside /home and /tmp. Anywhere else it skips.

One thing only the test needs: the helpers' command is a small wrapper that imports this checkout,
and, when the test asks, holds before the helper starts (to kill the unit, or to look at a running
one) or tries what the sandbox must refuse."""

from __future__ import annotations

import contextlib
import grp
import itertools
import json
import os
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from tests.suite_policy import require_throwaway_systemd

pytestmark = pytest.mark.requires_tool("systemctl")

ROOT = Path(__file__).resolve().parents[2]
CONTROLLER, MEMORY, AGENT = "orchestrator", "hnx-memory", "hnx-agent-triage"
INPUT_ROOT = Path("/var/lib/orchestrator/runs")
UNIT_DIR = Path("/etc/systemd/system")
RULE = Path("/etc/polkit-1/rules.d/50-hnx-agent-runs.rules")
UNITS = ("hnx-run-pack@.service", "hnx-run-report@.service", "hnx-run-retire.service")
#: outside /home and /tmp, which the units hide
WORLD = Path("/var/lib/hnx-run-helpers")
RECORDS, STATE, INDEX = WORLD / "records", WORLD / "state", WORLD / "index"
#: a directory anyone may write: a unit that cannot, is held by its sandbox
OPEN, CONTROL = WORLD / "open", WORLD / "control"
KEY = Path("/etc/credstore.encrypted") / f"{AGENT}.helper-test-key"
#: the memory user's own, outside what any helper may write
ETC = Path("/etc/hnx-run-helpers-probe")

#: what a helper runs as: this checkout, held or probing first when the test says so. A probe
#: tries targets that file permissions allow the memory user (the test proves it outside a unit),
#: so only the unit's sandbox refuses them.
WRAPPER = """\
import json, os, socket, sys, time
sys.path.insert(0, {root!r})
CONTROL, RECORDS = {control!r}, {records!r}
WRITE = {write!r}
READ = {read!r}

def refused(fn):
    try:
        fn()
    except OSError as exc:
        return type(exc).__name__
    return ""

def write(directory):
    path = os.path.join(directory, "probe-" + str(os.getpid()))
    with open(path, "w") as fh:
        fh.write("x")
    os.unlink(path)

def probe():
    found = {{name: refused(lambda: write(d)) for name, d in WRITE.items()}}
    found.update({{name: refused(lambda: open(f, "rb").read()) for name, f in READ.items()}})
    found["network"] = refused(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).close())
    return found

if sys.argv[1:] == ["probe-outside"]:
    print(json.dumps(probe()))
    sys.exit(0)
kind = next(a for a in ("retire", "report", "pack") if a in sys.argv)
if os.path.exists(os.path.join(CONTROL, "probe-" + kind)):
    with open(os.path.join(RECORDS, "probe-" + kind + ".json"), "w") as fh:
        json.dump(probe(), fh)
    sys.exit(0)
end = time.monotonic() + 40
while os.path.exists(os.path.join(CONTROL, "hold-" + kind)) and time.monotonic() < end:
    time.sleep(0.05)
from homelabnext.cli import main
sys.exit(main(sys.argv[1:]))
"""

#: the memory, the compiled profile, the policy and the lock, made as tests/agent makes them
BUILD = """
import json, sys
from pathlib import Path
from test_agent_run_pack import Site, request
site = Site(Path(sys.argv[1]))
site.write_index()
print(json.dumps({"profile": str(site.tmp / "profile.json"), "policy": str(site.policy),
    "lock": str(site.lock), "state": str(site.state), "deny": str(site.deny),
    "index": str(site.index), "owner": site.profile["id"], "request": request()}))
"""


def sh(*argv: str, check: bool = True) -> subprocess.CompletedProcess:
    done = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=90)
    if check:
        assert done.returncode == 0, f"{argv}: {done.returncode}\n{done.stdout}{done.stderr}"
    return done


def as_user(user: str, *argv: str, check: bool = True) -> subprocess.CompletedProcess:
    pw = pwd.getpwnam(user)
    return sh(
        "setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--init-groups",
        "--reset-env", "--", *argv, check=check,
    )  # fmt: skip


def mode(bits: str, *paths: Path) -> None:
    """The modes a deploy gives these paths: other users have to read them here."""
    sh("chmod", bits, "--", *map(str, paths))


def own(path: Path, user: str, group: str, bits: str) -> None:
    os.chown(path, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid)
    mode(bits, path)


def wait_for(what: str, seen, seconds: float = 30.0) -> None:
    deadline = time.monotonic() + seconds
    while not seen():
        assert time.monotonic() < deadline, f"{what} not seen within {seconds} s"
        time.sleep(0.05)


class World:
    """What a deploy fixes: the records directory, the memory and its deny file, the units."""

    def __init__(self) -> None:
        shutil.rmtree(WORLD, ignore_errors=True)
        self.hidden: list[Path] = []
        WORLD.mkdir()
        site = WORLD / "site"
        for d in (site, STATE, WORLD / "deny", OPEN, CONTROL):
            d.mkdir()
            mode("0755", WORLD, d)
        mode("0777", OPEN)
        built = subprocess.run(
            [sys.executable, "-c", BUILD, str(site)],
            env={**os.environ, "PYTHONPATH": os.pathsep.join(
                [str(ROOT), str(ROOT / "tests"), str(ROOT / "tests" / "agent")])},
            capture_output=True, text=True, check=False, timeout=90,
        )  # fmt: skip
        assert built.returncode == 0, built.stdout + built.stderr
        self.site = json.loads(built.stdout)
        for p in site.rglob("*"):
            mode("0755" if p.is_dir() else "0644", p)
        # the memory is the memory user's; the deny file is root's, in a directory it cannot
        # write; the index is rendered again by the report helper
        self.state = STATE / "memory.json"
        shutil.move(self.site["state"], self.state)
        own(self.state, MEMORY, MEMORY, "0600")
        own(STATE, MEMORY, MEMORY, "0750")
        self.deny = WORLD / "deny" / "memory-deny.json"
        shutil.move(self.site["deny"], self.deny)
        lock = self.deny.with_name(self.deny.name + ".lock")
        lock.touch()
        for p in (self.deny, lock):
            own(p, "root", "root", "0644")
        shutil.move(self.site["index"], INDEX)
        own(INDEX, MEMORY, MEMORY, "0755")
        for p in INDEX.iterdir():
            own(p, MEMORY, MEMORY, "0644")
        # as the role makes it: the memory user's, the controller's group, setgid
        RECORDS.mkdir()
        own(RECORDS, MEMORY, CONTROLLER, "2750")
        ETC.mkdir(exist_ok=True)
        own(ETC, MEMORY, MEMORY, "0755")
        # world-readable files where ProtectHome= and PrivateTmp= hide them
        read = {}
        for name, parent in (("home", "/home"), ("tmp", "/tmp")):
            folder = Path(tempfile.mkdtemp(prefix="hnx-probe-", dir=parent))
            mode("0755", folder)
            (folder / "readable").write_text("x")
            mode("0644", folder / "readable")
            self.hidden.append(folder)
            read[name] = str(folder / "readable")
        wrapper = self.wrapper = WORLD / "helper.py"
        wrapper.write_text(WRAPPER.format(
            root=str(ROOT), control=str(CONTROL), records=str(RECORDS), read=read,
            write={"open": str(OPEN), "etc": str(ETC), "state": str(STATE), "index": str(INDEX)},
        ))  # fmt: skip
        mode("0644", wrapper)
        KEY.parent.mkdir(mode=0o700, exist_ok=True)
        KEY.write_text("a key of the test\n")
        KEY.chmod(0o600)
        self.install_units(wrapper)

    def install_units(self, wrapper: Path) -> None:
        inputs = [
            "--profile", self.site["profile"], "--policy", self.site["policy"],
            "--lock", self.site["lock"], "--state", str(self.state), "--deny", str(self.deny),
            "--index-dir", str(INDEX),
        ]  # fmt: skip
        run = [sys.executable, "-I", str(wrapper), "agent", "run"]
        config = WORLD / "config"
        (config / "profiles").mkdir(parents=True)
        (config / "profiles" / "triage.yaml").write_text(
            "id: triage-v1\nagent_key: triage\ntoolsets: {real: notes, shadow: notes}\n"
        )
        (config / "tokens.yaml").write_text(
            f"tokens:\n  - {{caller: operator, sha256: {'0' * 64}, scopes: [jobs]}}\n"
        )
        (config / "tokens.yaml").chmod(0o600)
        loopback = ".".join(["127", "0", "0", "1"])
        (config / "controller.yaml").write_text(
            json.dumps(  # JSON is YAML
                {
                    "db_path": str(config / "controller.db"),
                    "http_addr": f"{loopback}:8088",
                    "runner": {
                        "kind": "agent",
                        "agent": {
                            "launcher": "unit",
                            "body": ["/usr/bin/true"],
                            "gateway_url": f"http://{loopback}:4000",
                        },
                    },
                    "backends": {
                        "local": {"name": "engine-a", "home": "main", "needs_interlock": False}
                    },
                    "profiles_dir": str(config / "profiles"),
                    "lessons_disabled": True,
                    "api_auth": {"tokens_file": str(config / "tokens.yaml")},
                    "scope": {
                        "denied_roots": ["owner"],
                        "findings_root": "notes/findings/",
                        "shared_write": ["inbox/"],
                        "reserved_names": ["operator"],
                    },
                    "run_pack": {
                        "records_dir": str(RECORDS),
                        "user": MEMORY,
                        "keep_days": 30,
                        "command": [
                            *run,
                            "pack",
                            "--registry",
                            str(ROOT / "examples" / "services.yml"),
                            *inputs,
                        ],
                        "report_command": [*run, "report", *inputs],
                    },
                }
            )
        )
        out = WORLD / "rendered"
        sh(
            os.environ["HNX_CONTROLLER_BIN"],
            "agent-units",
            "--config",
            str(config / "controller.yaml"),
            "--out",
            str(out),
        )
        self.rule_before = RULE.read_bytes() if RULE.exists() else None
        for name in UNITS:
            shutil.copyfile(out / "etc" / "systemd" / "system" / name, UNIT_DIR / name)
            mode("0644", UNIT_DIR / name)
        shutil.copyfile(out / RULE.relative_to("/"), RULE)
        mode("0644", RULE)
        sh("systemctl", "daemon-reload")
        sh("systemctl", "restart", "polkit")

    def remove(self) -> None:
        for name in UNITS:
            (UNIT_DIR / name).unlink(missing_ok=True)
        if self.rule_before is None:
            RULE.unlink(missing_ok=True)
        else:
            RULE.write_bytes(self.rule_before)
        sh("systemctl", "daemon-reload")
        sh("systemctl", "restart", "polkit")
        KEY.unlink(missing_ok=True)
        for folder in (*self.hidden, ETC, WORLD):
            shutil.rmtree(folder, ignore_errors=True)

    # -- the controller's side ------------------------------------------------------------
    @staticmethod
    def controller_dir(path: Path, files: dict[str, str]) -> None:
        for d in (path.parent, path):
            d.mkdir(exist_ok=True)
            own(d, CONTROLLER, CONTROLLER, "0700")
        for name, text in files.items():
            (path / name).write_text(text)
            own(path / name, CONTROLLER, CONTROLLER, "0600")

    def helper(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        """The controller's own launcher, as the controller's user."""
        return as_user(CONTROLLER, os.environ["HNX_UNIT_DRIVER"], "helper", *args, check=check)

    def pack_request(self, run_id: str) -> None:
        req = {**self.site["request"], "run_id": run_id}
        self.controller_dir(INPUT_ROOT / "pack", {run_id: json.dumps(req)})

    def pack(self, run_id: str) -> dict:
        self.pack_request(run_id)
        done = self.helper("pack", run_id)
        result = json.loads((RECORDS / run_id / "result.json").read_text())
        assert done.stdout.strip() == "0" and result["status"] == "ready", (done.stdout, result)
        return result

    def report_call(self, run_id: str, result: dict, key: str, *, as_file: bool) -> None:
        mark = json.loads((RECORDS / run_id / "pack.json").read_text())["run"]["report_mark"]
        report = json.dumps({"status": "partial", "summary": "looked", "memory_updates": [
            {"scope": "analyst", "op": "add", "key": key, "value": "a stale exception"}]})  # fmt: skip
        files = {
            "request": json.dumps({
                "run_id": run_id, "state": "done", "finished_at": "2026-01-15T10:00:00Z",
                "pack_id": result["pack_id"], "prompt_sha256": result["prompt_sha256"],
            }),
            "answer": "nothing here" if as_file else f"<<<report {mark}>>>\n{report}\n<<<end report {mark}>>>\n",
        }  # fmt: skip
        if as_file:
            files["report"] = report
        self.controller_dir(INPUT_ROOT / "report" / run_id, files)

    def handin(
        self, run_id: str, result: dict, key: str, *, size: int, report_size: int = 0
    ) -> str:
        """The controller's own hand-in of an answer of ``size`` bytes with the marked block at
        its end, and with ``report_size`` a report file of that size beside it."""
        given = WORLD / "given" / run_id
        given.mkdir(parents=True)
        mode("0755", given.parent, given)
        mark = json.loads((RECORDS / run_id / "pack.json").read_text())["run"]["report_mark"]
        report = json.dumps({"status": "partial", "summary": "looked", "memory_updates": [
            {"scope": "analyst", "op": "add", "key": key, "value": "a stale exception"}]})  # fmt: skip
        block = f"<<<report {mark}>>>\n{report}\n<<<end report {mark}>>>\n"
        line = "x" * 99 + "\n"
        lines, rest = divmod(size - len(block), len(line))
        files = {
            "request": json.dumps({
                "run_id": run_id, "state": "done", "finished_at": "2026-01-15T10:00:00Z",
                "pack_id": result["pack_id"], "prompt_sha256": result["prompt_sha256"],
            }),
            "answer": "y" * rest + line * lines + block,
        }  # fmt: skip
        assert len(files["answer"]) == size
        if report_size:
            files["report"] = report + " " * (report_size - len(report))
        for name, text in files.items():
            (given / name).write_text(text)
            mode("0644", given / name)
        done = as_user(
            CONTROLLER, os.environ["HNX_UNIT_DRIVER"], "handin", str(RECORDS),
            *(str(given / name) for name in files),
        )  # fmt: skip
        return done.stdout.strip()

    def memory(self, key: str) -> int | None:
        from homelabnext.agent.memory import FileBackend

        held = FileBackend(self.state, deny_path=self.deny).load(self.site["owner"])
        entry = held["entries"].get("analyst", {}).get(key)
        return None if entry is None else entry["rev"]


@pytest.fixture(scope="module")
def world():
    require_throwaway_systemd()
    made = World()
    try:
        yield made
    finally:
        made.remove()


_IDS = itertools.count(1)


def run_id() -> str:
    return f"{next(_IDS):032x}"


def show(unit: str, prop: str) -> str:
    return sh("systemctl", "show", "--value", "-p", prop, unit).stdout.strip()


@contextlib.contextmanager
def control(name: str):
    flag = CONTROL / name
    flag.touch()
    mode("0644", flag)
    try:
        yield flag
    finally:
        flag.unlink(missing_ok=True)


def test_memory_init_by_root_leaves_a_deny_file_the_memory_user_cannot_write(world):
    """A new site, as the role starts it: the state is its directory's owner's, the deny file
    root's, and the memory user's own check finds nothing wrong. A second run writes nothing."""
    state_dir, deny_dir = WORLD / "new-state", WORLD / "new-deny"
    for path, user, bits in ((state_dir, MEMORY, "0750"), (deny_dir, "root", "0755")):
        path.mkdir()
        own(path, user, user, bits)
    state, deny = state_dir / "memory.json", deny_dir / "memory-deny.json"
    init = [
        *[sys.executable, "-I", "-c"],
        f"import sys; sys.path.insert(0, {str(ROOT)!r})\n"
        "from homelabnext.cli import main\nsys.exit(main(sys.argv[1:]))",
        *["agent", "memory", "init", "--state", str(state), "--deny", str(deny)],
    ]
    assert json.loads(sh(*init).stdout)["made"] is True
    lock = deny.with_name(deny.name + ".lock")
    assert [(p.owner(), oct(p.stat().st_mode & 0o777)) for p in (state, deny, lock)] == [
        (MEMORY, "0o600"),
        ("root", "0o644"),
        ("root", "0o644"),
    ]
    check = (
        f"import sys; sys.path.insert(0, {str(ROOT)!r})\n"
        "from homelabnext.agent.memory import FileBackend\n"
        "b = FileBackend(sys.argv[1], deny_path=sys.argv[2])\n"
        "print(b.deny_problem(), b.load_deny())"
    )
    seen = as_user(MEMORY, sys.executable, "-I", "-c", check, str(state), str(deny)).stdout
    assert seen.startswith("None {"), seen
    before = [(p.read_bytes(), p.stat().st_mtime_ns) for p in (state, deny)]
    assert json.loads(sh(*init).stdout)["made"] is False
    assert [(p.read_bytes(), p.stat().st_mtime_ns) for p in (state, deny)] == before


def test_the_pack_unit_builds_a_pack_the_controllers_group_can_read(world):
    rid = run_id()
    world.pack(rid)
    folder = RECORDS / rid
    info = folder.stat()
    assert stat.S_IMODE(info.st_mode) == 0o2750
    assert info.st_gid == grp.getgrnam(CONTROLLER).gr_gid
    for name in ("result.json", "prompt"):
        as_user(CONTROLLER, "cat", str(folder / name))
        assert as_user(AGENT, "cat", str(folder / name), check=False).returncode != 0
        assert as_user("nobody", "cat", str(folder / name), check=False).returncode != 0


def test_a_pack_unit_that_was_killed_is_started_again(world):
    rid = run_id()
    unit = f"hnx-run-pack@{rid}.service"
    world.pack_request(rid)
    with control("hold-pack"):
        as_user(CONTROLLER, "systemctl", "--no-ask-password", "--no-block", "start", unit)
        wait_for("the running unit", lambda: show(unit, "MainPID") not in ("", "0"))
        sh("systemctl", "kill", "--signal=KILL", unit)
        wait_for("its end", lambda: show(unit, "ActiveState") in ("failed", "inactive"))
    assert not (RECORDS / rid / "result.json").exists()
    assert world.helper("pack", rid).stdout.strip() == "0"
    assert json.loads((RECORDS / rid / "result.json").read_text())["status"] == "ready"


def test_nobody_else_starts_a_helper_and_no_other_unit_name_is_allowed(world):
    rid = run_id()
    for user in (MEMORY, AGENT, "nobody"):
        for unit in (
            f"hnx-run-pack@{rid}.service",
            f"hnx-run-report@{rid}.service",
            "hnx-run-retire.service",
        ):
            done = as_user(user, "systemctl", "--no-ask-password", "start", unit, check=False)
            assert done.returncode != 0, f"{user} started {unit}"
    for verb, unit in (
        ("start", "hnx-run-pack@" + "latest.service"),
        ("start", f"hnx-run-pack@{rid}0.service"),
        ("restart", f"hnx-run-pack@{rid}.service"),
        ("restart", "hnx-run-retire.service"),
    ):
        done = as_user(CONTROLLER, "systemctl", "--no-ask-password", verb, unit, check=False)
        assert done.returncode != 0, f"the controller may {verb} {unit}"


@pytest.mark.parametrize("as_file", [False, True], ids=["from-the-answer", "from-the-file"])
def test_the_report_unit_changes_memory_once(world, as_file):
    rid = run_id()
    key = "from-the-file" if as_file else "from-the-answer"
    result = world.pack(rid)
    world.report_call(rid, result, key, as_file=as_file)
    outcome = RECORDS / rid / "outcome.json"
    assert world.helper("report", rid).stdout.strip() == "0"
    first = as_user(CONTROLLER, "cat", str(outcome)).stdout
    assert json.loads(first)["state"] == "applied", first
    assert world.memory(key) == 1
    assert world.helper("report", rid).stdout.strip() == "0"
    assert outcome.read_text() == first and world.memory(key) == 1


def test_a_running_report_units_answer_is_readable_by_no_other_account(world):
    rid = run_id()
    unit = f"hnx-run-report@{rid}.service"
    world.report_call(rid, world.pack(rid), "held", as_file=False)
    answer = Path("/run/credentials") / unit / "run_answer"
    with control("hold-report"):
        as_user(CONTROLLER, "systemctl", "--no-ask-password", "--no-block", "start", unit)
        wait_for("the unit's credential", answer.exists)
        for user in ("nobody", AGENT, CONTROLLER):
            assert as_user(user, "cat", str(answer), check=False).returncode != 0, user
    wait_for("its end", lambda: show(unit, "ActiveState") in ("failed", "inactive"))
    assert world.memory("held") == 1


def test_the_retention_unit_removes_an_old_folder_and_keeps_a_new_one(world):
    old, new = RECORDS / run_id(), RECORDS / run_id()
    for folder in (old, new):
        folder.mkdir()
        own(folder, MEMORY, CONTROLLER, "2750")
        (folder / "outcome.json").write_text("{}")
        own(folder / "outcome.json", MEMORY, CONTROLLER, "0640")
    then = time.time() - 60 * 24 * 3600  # hermetic: allow the retention unit reads the real clock
    for path in (old / "outcome.json", old):
        os.utime(path, (then, then))
    assert world.helper("retire").stdout.strip() == "0"
    assert not old.exists() and new.is_dir()


@pytest.mark.parametrize("report_size", [0, 256 << 10], ids=["answer", "answer-and-file"])
def test_an_answer_of_a_mebibyte_is_applied(world, report_size):
    """A unit's credentials hold 1 MiB together: the controller hands over the answer's end."""
    rid = run_id()
    key = f"large-{report_size}"
    done = world.handin(rid, world.pack(rid), key, size=1 << 20, report_size=report_size)
    assert done == "applied", done
    assert world.memory(key) == 1


#: what each unit may write besides the records
MAY_WRITE = {"pack": {"state"}, "report": {"state", "index"}, "retire": set()}


@pytest.mark.parametrize("kind", ["pack", "report", "retire"])
def test_only_the_sandbox_keeps_a_helper_from_what_its_user_may_reach(world, kind):
    probe = (sys.executable, "-I", str(world.wrapper), "probe-outside")
    outside = json.loads(as_user(MEMORY, *probe).stdout)
    assert set(outside) == {"open", "etc", "state", "index", "home", "tmp", "network"}
    assert not any(outside.values()), f"refused without a sandbox, the probe is empty: {outside}"
    rid = run_id()
    args = (kind,) if kind == "retire" else (kind, rid)
    if kind == "pack":
        world.pack_request(rid)
    elif kind == "report":
        world.report_call(rid, world.pack(rid), "probed", as_file=False)
    with control(f"probe-{kind}"):
        assert world.helper(*args).stdout.strip() == "0"
    found = json.loads((RECORDS / f"probe-{kind}.json").read_text())
    assert {name for name, why in found.items() if not why} == MAY_WRITE[kind], found


def test_the_gateways_key_file_is_not_the_memory_users(world):
    """File permissions alone protect it: the units hide no credential store."""
    assert as_user(MEMORY, "cat", str(KEY), check=False).returncode != 0
