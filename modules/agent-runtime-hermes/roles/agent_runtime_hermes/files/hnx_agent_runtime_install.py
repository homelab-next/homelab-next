#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-runtime-hermes-install
#   kind: tool
#   purpose: On a guest, turn the agent runtime's bundle into one read-only release (the pinned interpreter, the hashed wheels, the patched tree, the runner body), every part held to the module's pins, and audit a release that is installed.
#   owner: platform
#   trigger: [role:agent_runtime_hermes]
#   inputs: the pins (a JSON file the role renders from the module's pin and manifest), the bundle (install only), the patch library (homelabnext/modules/patches.py, copied beside this file), the release directory
#   outputs: the release directory, its compiled files and its `installed` record (install); one JSON line saying what is there (both)
#   exit:
#     "0": the release is installed and holds to the pins
#     "1": a part did not match its pin, the bundle holds something it may not, or the release is not what its record says
#     "2": usage error
"""Install or audit one release of the agent runtime on a guest (the role's only helper).

It runs as ``python3 -I`` under the guest's own interpreter (3.11.4 or later, for tarfile's
extraction filters) and uses the standard library only. It never reaches a network: everything it
installs is in the bundle the control node built (``tools/agent_runtime_hermes.py bundle``), and
nothing in the bundle is trusted for being there. Each part is held to a pin the role read from
the module on the control node:

* ``python.tar.gz``, the interpreter's archive: its sha256, before it is unpacked;
* ``source.tar.gz``, the runtime's source: its sha256 (the patches' ``applies_to``), before it is
  unpacked, then each patch file's sha256 and the tree's digest after each patch
  (``homelabnext.modules.patches.build``, the module's own build, loaded from the copy beside
  this file);
* ``wheels/``: each wheel's sha256, by pip (``--require-hashes --only-binary :all: --no-index``),
  against the module's requirements file, whose own sha256 is a pin;
* ``module/``: the runner body, its plugin, the requirements file and the patch files, each by
  sha256.

The release's Python files (the tree, the environment's and the interpreter's libraries) are
compiled once, at install, into ``pycache/``, which mirrors their absolute paths
(``PYTHONPYCACHEPREFIX``, which the runner body sets): the tree stays byte for byte the pinned one, and a session, which can
write nothing there, no longer compiles it again. The compiled files are checked-hash ones: the
interpreter reads each source and compiles it afresh if it changed, so none runs in the place of
an edited source. That check does not tell whether the compiled code is the source's, so the
record holds the digest of all of ``pycache/`` and ``audit`` reads it back (a digest recorded
here at install, not a pin from the control node, as the tree's is).

A release is built at its final path, because a virtual environment names its interpreter by
absolute path, and its ``installed`` record is written last: a release directory without the
record is an interrupted build, which nothing runs from and the next install clears and builds
again. A release with its record is never written to again; ``audit`` reads it back against the
pins (the tree's digest, the compiled files' digest, the installed files, the interpreter, the
installed distributions, and that nothing in it is another owner's or writable by a group or by others).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

RECORD = "installed"
#: the release's directory of compiled files; the runner body looks for it beside the tree
COMPILED = "pycache"
#: every ``.py`` file under the directories named as arguments, compiled where
#: ``sys.pycache_prefix`` says. A file that is not this Python's (a template, a Python 2 sample)
#: is counted and named; anything else (a full disk) ends the run.
COMPILE = """
import json, os, py_compile, sys

done, failed = 0, []
mode = py_compile.PycInvalidationMode.CHECKED_HASH
for top in sys.argv[1:]:
    for here, dirs, names in os.walk(top):
        for name in names:
            path = os.path.join(here, name)
            if name.endswith(".py") and os.path.isfile(path):
                try:
                    py_compile.compile(path, doraise=True, invalidation_mode=mode)
                    done += 1
                except py_compile.PyCompileError:
                    failed.append(path)
print(json.dumps({"compiled": done, "failed": sorted(failed)}))
"""
#: what a bundle may hold, and nothing else: regular files with these names
MEMBERS = re.compile(
    r"^(?:manifest\.json|python\.tar\.gz|source\.tar\.gz"
    r"|wheels/[A-Za-z0-9][A-Za-z0-9._+-]{0,200}\.whl"
    r"|module/[a-z0-9][A-Za-z0-9._-]{0,100}(?:/[A-Za-z0-9_][A-Za-z0-9._-]{0,100}){0,4})\Z"
)
MAX_MEMBER = 512 * 1024 * 1024
MAX_MEMBERS = 4096
SHA = re.compile(r"^[0-9a-f]{64}\Z")
#: what a child process is given: nothing of the caller's environment reaches pip or the venv
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PIP_CONFIG_FILE": os.devnull}


class Refused(Exception):
    """A part is not what its pin says, or the bundle holds something it may not."""


def sha256(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def load_patches(lib: Path) -> Any:
    spec = importlib.util.spec_from_file_location("hnx_patches", lib)
    if spec is None or spec.loader is None:
        raise Refused(f"{lib}: not the patch library")
    mod = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True  # nothing is written beside the library
    sys.modules["hnx_patches"] = mod  # its dataclasses look their module up by name
    spec.loader.exec_module(mod)
    return mod


def check_pins(pins: dict[str, Any]) -> None:
    """The pins' own shape: the role renders them, and a missing digest must never read as
    "nothing to check"."""
    try:
        digests = [pins["interpreter"]["sha256"], pins["archive_sha256"], pins["tree_sha256"]]
        digests += list(pins["files"].values())
        for p in pins["patches"]:
            digests += [p["sha256"], p["applies_to"], p["patched_sha256"]]
        version = pins["interpreter"]["version"]
        body_python = pins["body_python"]
    except (KeyError, TypeError) as exc:
        raise Refused(f"the pins lack {exc}") from None
    if not all(isinstance(d, str) and SHA.match(d) for d in digests):
        raise Refused("a pin is not a sha256")
    if not re.match(r"^3\.[0-9]{1,2}\.[0-9]{1,2}\Z", str(version)):
        raise Refused("the interpreter's version is not 3.x.y")
    if not str(body_python).startswith("/"):
        raise Refused("the body's interpreter is not an absolute path")
    for need in ("runtime/requirements.txt", "runtime/runner_body.py"):
        if need not in pins["files"]:
            raise Refused(f"the pins name no digest for {need}")
    if pins["patches"] and pins["patches"][-1]["patched_sha256"] != pins["tree_sha256"]:
        raise Refused("the tree's pin is not the last patch's patched_sha256")


def extract_bundle(bundle: Path, stage: Path) -> None:
    """The bundle's members into ``stage``: regular files with expected names only."""
    seen = 0
    with tarfile.open(bundle, mode="r:") as tar:
        for m in tar:
            seen += 1
            if seen > MAX_MEMBERS:
                raise Refused("the bundle holds more members than any bundle does")
            if m.isdir():
                continue
            if not m.isreg() or not MEMBERS.match(m.name) or ".." in m.name.split("/"):
                raise Refused(f"the bundle holds {m.name!r}, which is not a part of a bundle")
            if m.size > MAX_MEMBER:
                raise Refused(f"the bundle's {m.name} is larger than any part is")
            dest = stage / m.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            src = tar.extractfile(m)
            if src is None or dest.exists():
                raise Refused(f"the bundle's {m.name} cannot be read, or is there twice")
            with src, open(dest, "xb") as out:
                shutil.copyfileobj(src, out, 1 << 20)


def hold(path: Path, want: str, what: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise Refused(f"the bundle has no {what}")
    got = sha256(path)
    if got != want:
        raise Refused(f"{what} is sha256 {got}, the pin is {want}")


def unpack_interpreter(archive: Path, dest: Path) -> None:
    """The interpreter's archive (already held to its pin) as ``dest``: its one top-level
    directory ``python/``, through the standard library's ``data`` filter."""
    if not hasattr(tarfile, "data_filter"):
        raise Refused("this Python's tarfile has no extraction filters: refusing to unpack")
    out = dest.parent / (dest.name + ".unpack")
    out.mkdir()
    with tarfile.open(archive, mode="r:*") as tar:
        tar.extractall(out, filter="data")
    entries = list(out.iterdir())
    if [e.name for e in entries] != ["python"] or not (out / "python" / "bin" / "python3").exists():
        raise Refused("the interpreter's archive is not one python/ directory with bin/python3")
    (out / "python").rename(dest)
    out.rmdir()


def run(argv: list[str], what: str, *, cwd: Path) -> str:
    p = subprocess.run(argv, env=ENV, cwd=cwd, capture_output=True, text=True, check=False)
    if p.returncode != 0:
        tail = (p.stderr or p.stdout).strip()[-2000:]
        raise Refused(f"{what} failed (exit {p.returncode}): {tail}")
    return p.stdout


def interpreter_version(python: Path, cwd: Path) -> str:
    code = "import sys; print('%d.%d.%d' % sys.version_info[:3])"
    return run(
        [str(python), "-I", "-c", code], "asking the interpreter its version", cwd=cwd
    ).strip()


def distributions(python: Path, cwd: Path) -> list[str]:
    code = (
        "import importlib.metadata as m, json; "
        "print(json.dumps(sorted({d.metadata['Name'].lower().replace('_', '-') + '==' + d.version "
        "for d in m.distributions()})))"
    )
    return json.loads(run([str(python), "-I", "-c", code], "listing what is installed", cwd=cwd))


def compile_python(python: Path, cache: Path, sources: list[Path], cwd: Path) -> dict[str, Any]:
    """Compile ``sources`` with ``python`` into ``cache``: how many files, and which did not."""
    argv = [str(python), "-I", "-B", "-X", f"pycache_prefix={cache}", "-c", COMPILE]
    out = run([*argv, *map(str, sources)], "compiling the release's Python files", cwd=cwd)
    return json.loads(out.splitlines()[-1])


def seal(root: Path) -> None:
    """Nothing under a release is writable by a group or by others; as root, all of it is
    root's (an archive's or a wheel's owner and mode bits never decide that)."""
    as_root = os.geteuid() == 0
    for here, dirs, names in os.walk(root, followlinks=False):
        for name in [".", *dirs, *names]:
            p = os.path.join(here, name)
            st = os.lstat(p)
            if as_root and (st.st_uid != 0 or st.st_gid != 0):
                os.lchown(p, 0, 0)
            if not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022:
                os.chmod(p, stat.S_IMODE(st.st_mode) & ~0o022)


def body_argv(pins: dict[str, Any], release: Path) -> list[str]:
    return [
        pins["body_python"],
        "-I",
        str(release / "runtime" / "runner_body.py"),
        "--python",
        str(release / "venv" / "bin" / "python"),
        "--tree",
        str(release / "tree"),
    ]


def finished(release: Path) -> bool:
    """Whether ``release`` has a whole record: it is written last and in place, so a build that
    was interrupted has none, or one cut short (which is not JSON)."""
    try:
        return isinstance(json.loads((release / RECORD).read_text(encoding="utf-8")), dict)
    except (OSError, ValueError):
        return False


def write_record(release: Path, record: dict[str, Any]) -> None:
    """The release's record, written last and in place (:func:`finished` reads it back whole).
    Only its owner reads it: the audit runs as the owner, and nothing a session runs needs it."""
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    fd = os.open(release / RECORD, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def install(pins: dict[str, Any], bundle: Path, lib: Path, release: Path) -> dict[str, Any]:
    if finished(release):
        return audit(pins, lib, release)
    pt = load_patches(lib)
    if release.exists():
        shutil.rmtree(release)  # an interrupted build: no whole record, so nothing runs from it
    release.mkdir(mode=0o755)
    stage = release / ".stage"
    stage.mkdir(mode=0o700)
    extract_bundle(bundle, stage)
    module = stage / "module"
    hold(stage / "python.tar.gz", pins["interpreter"]["sha256"], "the interpreter's archive")
    hold(stage / "source.tar.gz", pins["archive_sha256"], "the runtime's source archive")
    for rel, want in sorted(pins["files"].items()):
        hold(module / rel, want, f"the module's {rel}")
    listed = set(pins["files"]) | {p["path"] for p in pins["patches"]}
    for p in sorted(module.rglob("*")):
        if p.is_file() and p.relative_to(module).as_posix() not in listed:
            raise Refused(f"the bundle's module/{p.relative_to(module).as_posix()} has no pin")

    python = release / "python"
    unpack_interpreter(stage / "python.tar.gz", python)
    got = interpreter_version(python / "bin" / "python3", stage)
    if got != pins["interpreter"]["version"]:
        raise Refused(
            f"the interpreter says it is {got}, the pin is {pins['interpreter']['version']}"
        )

    # the module's own build: the archive against applies_to before it is unpacked, each patch
    # file against its sha256, the tree against patched_sha256 after each patch
    try:
        if pins["patches"]:
            root, digest = pt.build(
                pins["patches"], module, stage / "source.tar.gz", stage / "unpack"
            )
        else:
            root = pt.unpack(stage / "source.tar.gz", stage / "unpack")
            digest = pt.tree_sha256(root)
    except pt.PatchError as exc:
        raise Refused(str(exc)) from None
    if digest != pins["tree_sha256"]:
        raise Refused(f"the tree is {digest}, the pin is {pins['tree_sha256']}")
    root.rename(release / "tree")

    venv = release / "venv"
    py = str(python / "bin" / "python3")
    run([py, "-I", "-m", "venv", "--without-pip", str(venv)], "creating the environment", cwd=stage)
    run(
        [
            py,
            "-I",
            "-m",
            "pip",
            "--python",
            str(venv / "bin" / "python"),
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "--no-cache-dir",
            "--no-index",
            "--find-links",
            str(stage / "wheels"),
            "--no-deps",
            "--require-hashes",
            "--only-binary",
            ":all:",
            "-r",
            str(module / "runtime" / "requirements.txt"),
        ],
        "installing the wheels by hash",
        cwd=stage,
    )
    # the interpreter's own library, compiled in place too: what runs without the release's
    # compiled directory (the audit, an interpreter started with -I) finds it there (a file that
    # does not compile is a test fixture)
    subprocess.run(
        [py, "-I", "-m", "compileall", "-q", "-j", "1", str(python / "lib")],
        env=ENV,
        cwd=stage,
        capture_output=True,
        check=False,
    )
    runtime = release / "runtime"
    for rel in sorted(pins["files"]):
        if rel.startswith("runtime/"):
            dest = release / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(module / rel, dest)
    if not (runtime / "runner_body.py").is_file():
        raise Refused("the module's runner body was not installed")
    dists = distributions(venv / "bin" / "python", stage)
    # by their resolved paths: those are the ones the runtime imports from (the runner body)
    real = release.resolve()
    built = compile_python(
        real / "venv" / "bin" / "python",
        real / COMPILED,
        [real / "tree", real / "venv" / "lib", real / "python" / "lib"],
        stage,
    )
    shutil.rmtree(stage)
    seal(release)
    try:
        compiled_sha256 = pt.tree_sha256(release / COMPILED)
    except pt.PatchError as exc:
        raise Refused(str(exc)) from None
    record = {
        "compiled": {
            "sha256": compiled_sha256,
            "files": built["compiled"],
            "failed": [os.path.relpath(f, real) for f in built["failed"]],
        },
        "pins": pins,
        "python_version": got,
        "tree_sha256": digest,
        "distributions": dists,
        "body": body_argv(pins, release),
    }
    write_record(release, record)
    return audit(pins, lib, release)


def audit(pins: dict[str, Any], lib: Path, release: Path) -> dict[str, Any]:
    """A release as it is on the host now, against the pins and its own record."""
    pt = load_patches(lib)
    try:
        record = json.loads((release / RECORD).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Refused(f"{release}: no finished release is there") from None
    if record.get("pins") != pins:
        raise Refused(f"{release}: its record was made for other pins")
    try:
        digest = pt.tree_sha256(release / "tree")
    except pt.PatchError as exc:
        raise Refused(str(exc)) from None
    if digest != pins["tree_sha256"]:
        raise Refused(f"{release}/tree is {digest}, the pin is {pins['tree_sha256']}")
    for rel, want in sorted(pins["files"].items()):
        if rel.startswith("runtime/"):
            hold(release / rel, want, f"the installed {rel}")
    compiled = record.get("compiled") or {}
    try:
        cached = pt.tree_sha256(release / COMPILED)
    except pt.PatchError as exc:
        raise Refused(str(exc)) from None
    if cached != compiled.get("sha256"):
        raise Refused(f"{release}/{COMPILED} is not the compiled files its record was made for")
    version = interpreter_version(release / "python" / "bin" / "python3", release)
    if version != pins["interpreter"]["version"]:
        raise Refused(
            f"{release}: the interpreter is {version}, the pin is {pins['interpreter']['version']}"
        )
    dists = distributions(release / "venv" / "bin" / "python", release)
    if dists != record.get("distributions"):
        raise Refused(
            f"{release}: what is installed in the environment is not what its record lists"
        )
    owner = os.lstat(release).st_uid
    loose = 0
    for here, dirs, names in os.walk(release, followlinks=False):
        for name in [".", *dirs, *names]:
            st = os.lstat(os.path.join(here, name))
            if st.st_uid != owner or (not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022):
                loose += 1
    if loose:
        raise Refused(f"{release}: {loose} entries are not its owner's, or are writable by others")
    if os.geteuid() == 0 and owner != 0:
        raise Refused(f"{release}: not root's")
    return {
        "release": release.name,
        "python": str(release / "venv" / "bin" / "python"),
        "python_version": version,
        "tree": str(release / "tree"),
        "tree_sha256": digest,
        "distributions": len(dists),
        "compiled": compiled["files"],
        "not_compiled": compiled["failed"],
        "body": body_argv(pins, release),
    }


def main(argv: list[str]) -> int:
    def opt(name: str) -> str | None:
        return (
            argv[argv.index(name) + 1]
            if name in argv and argv.index(name) + 1 < len(argv)
            else None
        )

    cmd = argv[0] if argv else ""
    pins_file, lib, release, bundle = opt("--pins"), opt("--lib"), opt("--release"), opt("--bundle")
    if cmd not in ("install", "audit") or not pins_file or not lib or not release:
        print(
            "usage: hnx_agent_runtime_install.py install|audit --pins FILE --lib patches.py "
            "--release DIR [--bundle FILE]",
            file=sys.stderr,
        )
        return 2
    if cmd == "install" and not bundle:
        print("install needs --bundle", file=sys.stderr)
        return 2
    if not os.path.isabs(release) or os.path.normpath(release) != release:
        print("--release must be an absolute, clean path", file=sys.stderr)
        return 2
    os.umask(0o022)
    try:
        with open(pins_file, encoding="utf-8") as f:
            pins = json.load(f)
        check_pins(pins)
        if cmd == "install":
            out = install(pins, Path(bundle or ""), Path(lib), Path(release))
        else:
            out = audit(pins, Path(lib), Path(release))
    except Refused as exc:
        print(f"agent-runtime install: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, tarfile.TarError) as exc:
        print(f"agent-runtime install: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
