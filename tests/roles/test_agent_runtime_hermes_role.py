# SPDX-License-Identifier: Apache-2.0
"""Role ``agent_runtime_hermes`` (modules/agent-runtime-hermes/roles) and its install helper, with
no network and no real runtime: a small stand-in module (a pin, a manifest with one patch, a
requirements file with one hashed wheel, a body and a plugin) and the bundle the control node
would build for it, whose "interpreter" is an archive holding a ``python/bin/python3`` that runs
this test's own Python.

The helper is held to its refusals directly (each part against its pin, what a bundle may hold,
what a release must still be when audited). The role is run on localhost, unprivileged, with
itself as the owner: it installs one release, changes nothing the second time, audits under
``validate``, installs a new pin beside the old release, and goes back to the old pin without the
bundle. CI's agent-runtime-hermes-install job does the same with the real bundle in a container.
"""

from __future__ import annotations

import grp
import hashlib
import importlib.util
import io
import json
import os
import platform
import pwd
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml
from rolerun import ROOT, run_role

from homelabnext.modules import patches as pt

MODULE = ROOT / "modules" / "agent-runtime-hermes"
ROLE = MODULE / "roles" / "agent_runtime_hermes"
HELPER = ROLE / "files" / "hnx_agent_runtime_install.py"
LIB = ROOT / "homelabnext" / "modules" / "patches.py"
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
VERSION = ".".join(str(n) for n in sys.version_info[:3])
PATCH = b"""--- a/notes.txt
+++ b/notes.txt
@@ -1,2 +1,2 @@
 one
-two
+2
"""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tar(members: dict[str, bytes | tuple[bytes, int] | str], *, gz: bool) -> bytes:
    """A tar of ``members``: bytes (0644), (bytes, mode), or a str (a symbolic link's target)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz" if gz else "w") as tar:
        for name, body in members.items():
            info = tarfile.TarInfo(name)
            if isinstance(body, str):
                info.type, info.linkname = tarfile.SYMTYPE, body
                tar.addfile(info)
                continue
            data, mode = body if isinstance(body, tuple) else (body, 0o644)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _wheel(name: str, version: str) -> bytes:
    """A pure wheel of one module, as a build would write it."""
    info = f"{name}-{version}.dist-info"
    files = {
        f"{name}/__init__.py": b"VALUE = 1\n",
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = "".join(f"{p},sha256={_sha(d)},{len(d)}\n" for p, d in files.items())
    files[f"{info}/RECORD"] = (record + f"{info}/RECORD,,\n").encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for p, d in files.items():
            z.writestr(zipfile.ZipInfo(p, (2020, 1, 1, 0, 0, 0)), d)
    return buf.getvalue()


class World:
    """A stand-in module directory and the bundle built for it, under ``base``."""

    def __init__(self, base: Path, *, body: bytes = b"# the runner body\n"):
        self.base = base
        self.module = base / "module"
        python = f'#!/bin/sh\nexec "{sys.executable}" "$@"\n'.encode()
        self.python = _tar({"python/bin/python3": (python, 0o755)}, gz=True)
        self.source = _tar(
            {
                "runtime-abc/notes.txt": b"one\ntwo\n",
                "runtime-abc/hermes_cli/main.py": b"print('ran')\n",
                "runtime-abc/samples/old.py": b"print 'another Python'\n",
                "runtime-abc/tool.sh": (b"#!/bin/sh\n", 0o755),
                "runtime-abc/link": "notes.txt",
            },
            gz=True,
        )
        self.wheel = _wheel("hnxdemo", "1.0")
        scratch = base / "scratch"
        scratch.mkdir(parents=True)
        (scratch / "source.tar.gz").write_bytes(self.source)
        root = pt.unpack(scratch / "source.tar.gz", scratch / "stock")
        stock = pt.tree_sha256(root)
        pt.apply_patch(root, PATCH)
        self.patched = pt.tree_sha256(root)
        self.files = {
            "runtime/requirements.txt": f"hnxdemo==1.0 --hash=sha256:{_sha(self.wheel)}\n".encode(),
            "runtime/runner_body.py": body,
            "runtime/plugin/hnx-usage/__init__.py": b"# the plugin\n",
            "runtime/plugin/hnx-usage/plugin.yaml": b"name: hnx-usage\n",
            "patches/0001-notes.patch": PATCH,
        }
        self.pin = {
            "archive": {"sha256": _sha(self.source)},
            "tree_sha256": stock,
            "python": VERSION.rsplit(".", 1)[0],
            "interpreter": {
                "version": VERSION,
                "sha256": _sha(self.python),
                "machine": platform.machine(),
                "glibc": "2.17",
            },
        }
        self.manifest = {
            "patches": [
                {
                    "path": "patches/0001-notes.patch",
                    "sha256": _sha(PATCH),
                    "applies_to": _sha(self.source),
                    "patched_sha256": self.patched,
                    "reason": "a test",
                    "upstream": "not-offered",
                }
            ]
        }
        self.write_module()

    def write_module(self) -> None:
        for rel, data in self.files.items():
            p = self.module / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        (self.module / "runtime" / "pin.yml").write_text(yaml.safe_dump(self.pin))
        (self.module / "module.yml").write_text(yaml.safe_dump(self.manifest))

    def pins(self) -> dict:
        """What the role renders from the module (its vars/main.yml)."""
        patches = [
            {k: p[k] for k in ("path", "sha256", "applies_to", "patched_sha256")}
            for p in self.manifest["patches"]
        ]
        return {
            "interpreter": {"sha256": self.pin["interpreter"]["sha256"], "version": VERSION},
            "archive_sha256": self.pin["archive"]["sha256"],
            "patches": patches,
            "tree_sha256": self.patched,
            "files": {f: _sha(d) for f, d in self.files.items() if f.startswith("runtime/")},
            "body_python": sys.executable,
        }

    def bundle(self, name: str = "bundle.tar", **replace: bytes) -> Path:
        """The bundle; ``replace`` swaps or adds members by name (``/`` as ``__``)."""
        members: dict = {
            "manifest.json": b"{}\n",
            "python.tar.gz": self.python,
            "source.tar.gz": self.source,
            "wheels/hnxdemo-1.0-py3-none-any.whl": self.wheel,
            **{f"module/{f}": d for f, d in self.files.items()},
        }
        members.update({k.replace("__", "/"): v for k, v in replace.items()})
        out = self.base / name
        out.write_bytes(_tar(members, gz=False))
        return out

    def helper(self, cmd: str, release: Path, bundle: Path | None = None, pins: dict | None = None):
        pins_file = self.base / "pins.json"
        pins_file.write_text(json.dumps(self.pins() if pins is None else pins))
        argv = [sys.executable, "-I", str(HELPER), cmd, "--pins", str(pins_file)]
        argv += ["--lib", str(LIB), "--release", str(release)]
        if bundle is not None:
            argv += ["--bundle", str(bundle)]
        return subprocess.run(argv, capture_output=True, text=True, check=False)


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


# ---------------------------------------------------------------------------- the helper
def test_a_release_is_installed_held_to_its_pins_and_audited(world, tmp_path):
    release = tmp_path / "releases" / "0123456789abcdef"
    release.parent.mkdir()
    p = world.helper("install", release, world.bundle())
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    assert out["tree_sha256"] == world.patched == pt.tree_sha256(release / "tree")
    assert out["python_version"] == VERSION and out["distributions"] >= 1
    assert out["body"] == [
        sys.executable,
        "-I",
        str(release / "runtime" / "runner_body.py"),
        "--python",
        str(release / "venv" / "bin" / "python"),
        "--tree",
        str(release / "tree"),
    ]
    # the patch was applied, the wheel is importable in the release's own environment only
    assert (release / "tree" / "notes.txt").read_bytes() == b"one\n2\n"
    ran = subprocess.run(
        [out["python"], "-I", "-c", "import hnxdemo; print(hnxdemo.VALUE)"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ran.stdout.strip() == "1", ran.stderr
    assert (release / "runtime" / "plugin" / "hnx-usage" / "plugin.yaml").is_file()
    assert not (release / ".stage").exists()
    # nothing is writable by a group or by others
    loose = [p for p in release.rglob("*") if not p.is_symlink() and p.stat().st_mode & 0o022]
    assert loose == []
    record = json.loads((release / "installed").read_text())
    assert record["pins"] == world.pins() and "hnxdemo==1.0" in record["distributions"]
    # a second install reads the record and writes nothing; audit says the same
    stamp = (release / "installed").stat().st_mtime_ns
    again = world.helper("install", release, tmp_path / "no-bundle-needed.tar")
    assert again.returncode == 0 and json.loads(again.stdout) == out
    assert (release / "installed").stat().st_mtime_ns == stamp
    assert json.loads(world.helper("audit", release).stdout) == out


REFUSED = {
    "another interpreter": (
        {"python.tar.gz": b"not the pinned archive"},
        "the interpreter's archive is sha256",
    ),
    "another source": (
        {"source.tar.gz": b"not the pinned archive"},
        "the runtime's source archive is sha256",
    ),
    "another body": (
        {"module__runtime__runner_body.py": b"# another\n"},
        "runtime/runner_body.py is sha256",
    ),
    "another patch": ({"module__patches__0001-notes.patch": PATCH + b"\n"}, "0001-notes.patch"),
    "an unpinned module file": ({"module__runtime__extra.py": b"x = 1\n"}, "has no pin"),
    "a member that is no part": ({"bin__sh": b"#!/bin/sh\n"}, "not a part of a bundle"),
    "a member outside": ({"module__..__..__x": b"x"}, "not a part of a bundle"),
    "a link": ({"wheels__evil.whl": "/etc/passwd"}, "not a part of a bundle"),
    "another wheel": (
        {"wheels__hnxdemo-1.0-py3-none-any.whl": _wheel("hnxdemo", "1.0") + b"\0"},
        "installing the wheels by hash failed",
    ),
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_a_bundle_part_off_its_pin_is_refused_and_leaves_no_release(world, tmp_path, case):
    replace, message = REFUSED[case]
    release = tmp_path / "releases" / "0123456789abcdef"
    release.parent.mkdir()
    p = world.helper("install", release, world.bundle(**replace))
    assert p.returncode == 1, p.stdout
    assert message in p.stderr
    assert not (release / "installed").exists()
    assert world.helper("audit", release).returncode == 1


def test_a_patched_tree_off_its_digest_is_refused(world, tmp_path):
    pins = world.pins()
    pins["patches"][0]["patched_sha256"] = pins["tree_sha256"] = "0" * 64
    p = world.helper("install", tmp_path / "r", world.bundle(), pins)
    assert p.returncode == 1 and "patched_sha256" in p.stderr
    assert not (tmp_path / "r" / "tree").exists()


def test_pins_that_lack_a_digest_are_refused_before_anything_is_read(world, tmp_path):
    for drop in ("archive_sha256", "tree_sha256", "interpreter", "files"):
        pins = world.pins()
        del pins[drop]
        p = world.helper("install", tmp_path / "r", tmp_path / "missing.tar", pins)
        assert p.returncode == 1 and "the pins lack" in p.stderr, drop
    pins = world.pins()
    pins["files"].pop("runtime/runner_body.py")
    p = world.helper("install", tmp_path / "r", tmp_path / "missing.tar", pins)
    assert p.returncode == 1 and "no digest for runtime/runner_body.py" in p.stderr
    assert not (tmp_path / "r").exists()


def test_an_interrupted_build_is_built_again_and_a_changed_release_fails_its_audit(world, tmp_path):
    release = tmp_path / "r"
    (release / "tree").mkdir(parents=True)
    (release / "tree" / "left-behind").write_text("x")
    (release / "installed").write_text('{"pins": ')  # a record cut short is no record
    assert world.helper("install", release, world.bundle()).returncode == 0
    assert not (release / "tree" / "left-behind").exists()
    # the audit reads the host, not the record: a changed file, a loose mode, other pins
    notes = release / "tree" / "notes.txt"
    notes.write_bytes(b"changed\n")
    p = world.helper("audit", release)
    assert p.returncode == 1 and "the pin is" in p.stderr
    notes.write_bytes(b"one\n2\n")
    assert world.helper("audit", release).returncode == 0
    notes.chmod(0o664)
    p = world.helper("audit", release)
    assert p.returncode == 1 and "writable by others" in p.stderr
    notes.chmod(0o644)
    pins = world.pins()
    pins["body_python"] = "/usr/bin/other"
    p = world.helper("audit", release, pins=pins)
    assert p.returncode == 1 and "other pins" in p.stderr


def _body():
    spec = importlib.util.spec_from_file_location("hnx_body", MODULE / "runtime" / "runner_body.py")
    body = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(body)
    return body


def _files(root: Path) -> dict[str, int]:
    return {str(p): p.lstat().st_mtime_ns for p in root.rglob("*")}


def test_a_session_reads_the_releases_compiled_files_and_writes_none(world, tmp_path):
    release = tmp_path / "releases" / "0123456789abcdef"
    release.parent.mkdir()
    p = world.helper("install", release, world.bundle())
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    # the tree gained nothing, and the file that is not this Python's is named, not fatal
    assert pt.tree_sha256(release / "tree") == world.patched
    assert out["compiled"] >= 2 and out["not_compiled"] == ["tree/samples/old.py"]

    # as the runner body starts it, given a `current` link: by the paths the install compiled
    (tmp_path / "current").symlink_to("releases/0123456789abcdef")
    current = tmp_path / "current"
    cached, python, tree = _body().compiled(str(current / "venv/bin/python"), str(current / "tree"))
    real = release.resolve()
    assert cached == {"PYTHONPYCACHEPREFIX": str(real / "pycache")}
    assert (python, tree) == (str(real / "venv/bin/python"), str(real / "tree"))
    env = {"PYTHONPATH": tree, "PYTHONDONTWRITEBYTECODE": "1", **cached}
    before = _files(release)

    def session(code: str):
        return subprocess.run(
            [python, "-v", "-c", code],
            env=env,
            cwd=tree,
            capture_output=True,
            text=True,
            check=False,
        )

    ran = session("import hermes_cli.main, hnxdemo")
    assert ran.returncode == 0 and "ran" in ran.stdout, ran.stderr
    for source in ("tree/hermes_cli/main", "hnxdemo/__init__"):
        loaded = [line for line in ran.stderr.splitlines() if line.startswith("# code object from")]
        assert any(source.split("/")[-1] in ln and "pycache" in ln for ln in loaded), source
        assert not any(ln.rstrip("'").endswith(f"{source}.py") for ln in loaded), source
    assert _files(release) == before

    # checked-hash: an edited source never runs as its old compiled code
    main = release / "tree" / "hermes_cli" / "main.py"
    stamp = main.stat()
    main.write_bytes(b"print('new')\n")
    os.utime(main, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert "new" in session("import hermes_cli.main").stdout
    main.write_bytes(b"print('ran')\n")

    # the audit holds the compiled files: one changed, one added, all gone
    assert world.helper("audit", release).returncode == 0
    (pyc,) = (release / "pycache").rglob("tree/hermes_cli/main.*.pyc")
    good = pyc.read_bytes()
    for spoil in (
        lambda: pyc.write_bytes(good + b"\0"),
        lambda: pyc.with_name("planted.pyc").write_bytes(good),
        lambda: shutil.rmtree(release / "pycache"),
    ):
        pyc.write_bytes(good)
        pyc.with_name("planted.pyc").unlink(missing_ok=True)
        spoil()
        p = world.helper("audit", release)
        assert p.returncode == 1 and "pycache" in p.stderr, p.stdout + p.stderr


def test_a_tree_with_no_compiled_directory_is_started_as_it_is_given(tmp_path):
    assert _body().compiled("venv/bin/python", str(tmp_path / "tree")) == (
        {},
        "venv/bin/python",
        str(tmp_path / "tree"),
    )


def test_the_helper_is_standard_library_only_and_what_the_bundle_tool_names_is_what_the_role_pins():
    spec = importlib.util.spec_from_file_location("hnx_install_helper", HELPER)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    for name in ("python.tar.gz", "source.tar.gz", "wheels/a-1-py3-none-any.whl", "manifest.json"):
        assert helper.MEMBERS.match(name), name
    for name in ("python.tar.gz/x", "wheels/../x.whl", "/etc/passwd", "module/.hidden", "x"):
        assert not helper.MEMBERS.match(name), name
    tool_spec = importlib.util.spec_from_file_location(
        "hnx_runtime_tool", ROOT / "tools" / "agent_runtime_hermes.py"
    )
    tool = importlib.util.module_from_spec(tool_spec)
    tool_spec.loader.exec_module(tool)
    # every file the real bundle carries has a name the helper accepts, and the role pins the
    # same set (the patches by the manifest's list, the rest by sha256: vars/main.yml)
    files = tool.module_files()
    assert all(helper.MEMBERS.match(f"module/{f}") for f in files), files
    role_vars = yaml.safe_load((ROLE / "vars" / "main.yml").read_text())
    assert role_vars["agent_runtime_hermes_plugin_dir"] == tool.BUNDLE_PLUGIN
    for f in tool.BUNDLE_FILES:
        assert f"'{f}'" in role_vars["agent_runtime_hermes_file_names"]
    assert tool.wheel_platforms("x86_64", "2.19")[:3] == [
        "manylinux_2_19_x86_64",
        "manylinux_2_18_x86_64",
        "manylinux_2_17_x86_64",
    ]
    assert "manylinux2014_x86_64" in tool.wheel_platforms("x86_64", "2.36")
    assert not any("2_37" in t for t in tool.wheel_platforms("x86_64", "2.36"))


def test_the_real_pin_names_an_interpreter_by_hash_for_the_python_the_lock_is_for():
    pin = yaml.safe_load((MODULE / "runtime" / "pin.yml").read_text())
    it = pin["interpreter"]
    assert it["version"].startswith(pin["python"] + ".")
    assert it["url"].startswith("https://") and it["build"] in it["url"]
    assert it["version"] in it["url"] and it["machine"] in it["url"]
    assert len(it["sha256"]) == 64 and int(it["sha256"], 16) >= 0
    assert it["glibc"] == "2.36"


# ------------------------------------------------------------------------------ the role
pytestmark_role = pytest.mark.requires_tool("ansible-playbook")


def role_vars(world: World, prefix: Path, **kw) -> dict:
    v = {
        "agent_runtime_hermes_logical_id": "agent-runtime",
        "agent_runtime_hermes_bundle": str(world.base / "bundle.tar"),
        "agent_runtime_hermes_prefix": str(prefix),
        "agent_runtime_hermes_body_python": sys.executable,
        "agent_runtime_hermes_module_dir": str(world.module),
        "agent_runtime_hermes_owner": USER,
        "agent_runtime_hermes_group": GROUP,
    }
    v.update(kw)
    return v


def _recap(result) -> str:
    return next(line for line in result.stdout.splitlines() if "changed=" in line)


@pytestmark_role
def test_the_role_installs_once_audits_and_rolls_back_without_the_bundle(tmp_path):
    world = World(tmp_path / "w")
    world.bundle()
    prefix = tmp_path / "opt" / "hnx-agent-runtime"
    v = role_vars(world, prefix)

    # --check on a host with nothing installed changes nothing and does not fail
    r = run_role(tmp_path, str(ROLE), "main", v, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (prefix / "releases").exists()

    r = run_role(tmp_path, str(ROLE), "readiness", v)
    assert r.returncode == 0, r.stdout + r.stderr
    r = run_role(tmp_path, str(ROLE), "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    first = os.readlink(prefix / "current")
    release = prefix / first
    assert first.startswith("releases/") and (release / "installed").is_file()
    assert pt.tree_sha256(release / "tree") == world.patched
    assert f"tree sha256 {world.patched}" in r.stdout
    assert "1 did not compile: tree/samples/old.py" in r.stdout
    assert str(release / "venv" / "bin" / "python") in r.stdout
    assert not list((prefix / "releases").glob(".*"))  # the bundle's copy is gone

    # the second run changes nothing; validate audits and changes nothing; health agrees
    r = run_role(tmp_path, str(ROLE), "main", v)
    assert r.returncode == 0 and "changed=0" in _recap(r), r.stdout
    for hook in ("validate", "health"):
        r = run_role(tmp_path, str(ROLE), hook, v)
        assert r.returncode == 0 and "changed=0" in _recap(r), r.stdout + r.stderr

    # a new pin (another body) is a new release beside the first, which is kept
    world.files["runtime/runner_body.py"] = b"# the runner body, changed\n"
    world.write_module()
    world.bundle()
    r = run_role(tmp_path, str(ROLE), "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    second = os.readlink(prefix / "current")
    assert second != first and (release / "installed").is_file()
    assert (prefix / second / "runtime" / "runner_body.py").read_bytes().endswith(b"changed\n")

    # going back to the first pin finds its release installed: no bundle is read at all
    world.files["runtime/runner_body.py"] = b"# the runner body\n"
    world.write_module()
    back = role_vars(world, prefix, agent_runtime_hermes_bundle=str(tmp_path / "gone.tar"))
    r = run_role(tmp_path, str(ROLE), "main", back)
    assert r.returncode == 0, r.stdout + r.stderr
    assert os.readlink(prefix / "current") == first and (prefix / second / "installed").is_file()

    # a changed tree fails validate, and with nothing kept the other release is removed
    (release / "tree" / "notes.txt").write_bytes(b"changed\n")
    r = run_role(tmp_path, str(ROLE), "validate", back)
    assert r.returncode != 0 and "the pin is" in r.stdout + r.stderr
    (release / "tree" / "notes.txt").write_bytes(b"one\n2\n")
    r = run_role(tmp_path, str(ROLE), "main", dict(back, agent_runtime_hermes_keep_releases=0))
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in (prefix / "releases").iterdir()) == [
        Path(first).name,
        Path(first).name + ".json",
    ]


@pytestmark_role
def test_the_role_refuses_a_wrong_bundle_a_missing_one_and_bad_settings(tmp_path):
    world = World(tmp_path / "w")
    world.bundle(**{"source.tar.gz": b"another archive"})
    prefix = tmp_path / "opt" / "hnx-agent-runtime"
    v = role_vars(world, prefix)
    r = run_role(tmp_path, str(ROLE), "main", v)
    assert r.returncode != 0 and "the runtime's source archive is sha256" in r.stdout + r.stderr
    assert not (prefix / "current").exists()
    assert not list((prefix / "releases").glob(".*"))  # the refused bundle's copy is gone too
    assert not list((prefix / "releases").glob("*/installed"))
    assert run_role(tmp_path, str(ROLE), "health", v).returncode != 0

    missing = role_vars(world, prefix, agent_runtime_hermes_bundle=str(tmp_path / "none.tar"))
    r = run_role(tmp_path, str(ROLE), "readiness", missing)
    assert r.returncode != 0 and "is not on the control node" in r.stdout + r.stderr

    for bad in (
        {"agent_runtime_hermes_bundle": "relative/bundle.tar"},
        {"agent_runtime_hermes_prefix": "/opt/../etc"},
        {"agent_runtime_hermes_prefix": "/opt"},
        {"agent_runtime_hermes_body_python": "python3"},
        {"agent_runtime_hermes_keep_releases": -1},
    ):
        r = run_role(tmp_path, str(ROLE), "validate", role_vars(world, prefix, **bad))
        assert r.returncode != 0 and "agent-runtime-hermes:" in r.stdout + r.stderr, bad


def test_the_copied_patch_library_loads_on_a_machine_without_homelabnext(tmp_path):
    """A guest gets patches.py and _paths.py and nothing else of ours (-I -S: no path, no site packages)."""
    for part in ("modules/patches.py", "_paths.py"):
        (tmp_path / Path(part).name).write_bytes(
            (Path(__file__).parents[2] / "homelabnext" / part).read_bytes()
        )
    code = (
        "import importlib.util as u, sys\n"
        "s = u.spec_from_file_location('hnx_patches', sys.argv[1]); m = u.module_from_spec(s); sys.modules['hnx_patches'] = m\n"
        "s.loader.exec_module(m); print(m._paths.__file__)"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-S", "-c", code, str(tmp_path / "patches.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == str(tmp_path / "_paths.py")
