#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-runtime-hermes
#   kind: tool
#   purpose: Fetch the pinned agent runtime by hash, build its patched tree, and run the agent-runner suite against the provider's runner body and against upstream as shipped; or build the bundle a guest installs the runtime from.
#   owner: maintainers
#   trigger: [make:agent-runtime-hermes-conformance, make:agent-runtime-hermes-bundle, ci:ci/agent-runtime-hermes, ci:ci/agent-runtime-hermes-install, ci:ci/agent-runtime-hermes-unit]
#   inputs: modules/agent-runtime-hermes (the manifest, runtime/pin.yml, runtime/requirements.txt); a work directory; the network for fetch and bundle only
#   outputs: the work directory (source.tar.gz, venv, tree, stock, pycache); the two verdicts; or the bundle file and its sha256
#   exit:
#     "0": the step passed
#     "1": a digest did not match, a check of the provider did not pass, or upstream as shipped passed a check the module exists for
#     "2": usage error
"""The Hermes Agent provider held to the agent-runner contract (ADR-0051 decisions 11 to 13).

Three steps, so a job can drop the network between the first and the rest:

``fetch --work DIR`` (the only step that uses a network)
    downloads the archive ``runtime/pin.yml`` names, by commit, and refuses it unless its sha256
    is the pinned one; makes ``DIR/venv`` and installs ``runtime/requirements.txt`` into it with
    ``--require-hashes --only-binary :all: --no-deps`` (wheels only, each by hash: nothing is
    built, so nothing fetched runs before it is verified).

``build --work DIR`` (no network)
    unpacks the archive to ``DIR/stock`` and holds the tree to the pin's ``tree_sha256``; applies
    the manifest's ``patches`` to a second copy (``homelabnext.modules.patches.build``, which
    holds the archive to ``applies_to`` and the result to ``patched_sha256``) and leaves it at
    ``DIR/tree``. The patched tree, the environment and the standard library are compiled into
    ``DIR/pycache``, as an install does.

``run --work DIR`` (no network: loopback only)
    runs the ``agent-runner`` suite against the module's runner body under the reference
    launcher, twice. The provider (patched tree, usage plugin): every check must pass. Upstream as
    shipped (``DIR/stock``, ``--no-usage-plugin``): the checks in ``STOCK_FAILS`` must fail, which
    is the proof that the plugin and the patch are what make the provider conform.
    ``run --release DIR`` runs the provider's checks against a release the module's role
    installed (``DIR/venv``, ``DIR/tree`` and the body and plugin in ``DIR/runtime``) instead.

``bundle --work DIR --out FILE`` (uses a network; for a deploy, not for the suite)
    builds what the module's role installs on a guest that has no internet and no Python of the
    pinned version (modules/agent-runtime-hermes/README.md, "Installing on a guest"): one plain
    tar holding the pinned interpreter's archive and the runtime's source archive, each refused
    unless its sha256 is the pin's, every wheel of ``runtime/requirements.txt`` for the pinned
    interpreter and platform (downloaded by that interpreter with ``--require-hashes
    --only-binary :all:``, for the pin's machine and for no C library newer than the pin's,
    whatever this machine runs), and the module's own files the install needs. The bundle is
    transport, not trust: the role holds every part to the module's pins again on the guest.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import platform
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
MODULE = REPO / "modules" / "agent-runtime-hermes"
BODY = REPO / "modules/agent-runtime-hermes/runtime/runner_body.py"
PLUGIN = REPO / "modules/agent-runtime-hermes/runtime/plugin/hnx-usage/__init__.py"
#: the role's install helper, whose compile step ``build`` shares
HELPER = MODULE / "roles/agent_runtime_hermes/files/hnx_agent_runtime_install.py"

#: what upstream as shipped must fail: it reports one usage total per run (no call is sized), no
#: tool call, and sends no ``_meta`` on an MCP call
STOCK_FAILS = ("usage-sizes-each-call", "tool-call-records", "trace-propagation")
MAX_ARCHIVE = 256 * 1024 * 1024
#: a download is tried this many times when the host answers 429 or a 5xx
FETCH_TRIES = 4
RETRY_CODES = (429, 500, 502, 503, 504)


def _yaml(path: Path) -> dict:
    import yaml

    return yaml.safe_load(path.read_text(encoding="utf-8"))


def pin() -> dict:
    return _yaml(MODULE / "runtime" / "pin.yml")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _retry_after(e: urllib.error.HTTPError, default: int) -> int:
    """Seconds to wait before retrying: the server's Retry-After when it is a number, else
    ``default``; never more than a minute and a half."""
    try:
        return max(1, min(int(e.headers.get("Retry-After", "")), 90))
    except (TypeError, ValueError):
        return min(default, 90)


def _download(url: str, want: str, dest: Path, what: str) -> bool:
    """``url`` as ``dest``, refused (and removed) unless its sha256 is ``want``. A file already
    there with that digest is kept."""
    if dest.is_file() and _sha256(dest) == want:
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    for attempt in range(FETCH_TRIES):
        try:
            with urllib.request.urlopen(url, timeout=120) as r, open(part, "wb") as f:
                size = 0
                for block in iter(lambda: r.read(1 << 20), b""):
                    size += len(block)
                    if size > MAX_ARCHIVE:
                        print(f"fetch: {what} is larger than any release of it", file=sys.stderr)
                        return False
                    f.write(block)
            break
        except urllib.error.HTTPError as e:
            # a rate limit or a server hiccup is the host's, not the pin's: wait and ask again
            # (the sha256 below still decides whether what arrives is accepted)
            if e.code not in RETRY_CODES or attempt == FETCH_TRIES - 1:
                raise
            wait = _retry_after(e, 15 * 2**attempt)
            print(f"fetch: HTTP {e.code} for {what}; retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    got = _sha256(part)
    if got != want:
        part.unlink()
        print(f"fetch: the sha256 of {what} is {got}, the pin is {want}", file=sys.stderr)
        return False
    part.replace(dest)
    return True


def _fetch_source(work: Path) -> bool:
    p = pin()
    url, want = p["archive"]["url"], p["archive"]["sha256"]
    if not url.startswith("https://") or p["source"]["commit"] not in url:
        print("fetch: the archive URL must be https and name the pinned commit", file=sys.stderr)
        return False
    return _download(url, want, work / "source.tar.gz", "the archive")


def fetch(work: Path) -> int:
    p = pin()
    if not _fetch_source(work):
        return 1
    archive = work / "source.tar.gz"
    got = p["archive"]["sha256"]
    venv = work / "venv"
    if venv.exists():
        shutil.rmtree(venv)
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    subprocess.run(
        [
            str(venv / "bin" / "python"),
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "--no-deps",
            "--require-hashes",
            "--only-binary",
            ":all:",
            "-r",
            str(MODULE / "runtime" / p["requirements"]["file"]),
        ],
        check=True,
    )
    print(f"fetch: {archive.name} sha256 {got}; the wheels installed by hash")
    return 0


#: the module's own files a guest's install needs, beside the patch files its manifest lists
BUNDLE_FILES = ("runtime/requirements.txt", "runtime/runner_body.py")
BUNDLE_PLUGIN = "runtime/plugin/hnx-usage"


def module_files() -> list[str]:
    """The module's files a bundle carries, as paths in the module: the requirements, the runner
    body, the plugin's files and the listed patches. The role pins exactly these by sha256."""
    plugin = sorted(
        f"{BUNDLE_PLUGIN}/{f.name}" for f in (MODULE / BUNDLE_PLUGIN).iterdir() if f.is_file()
    )
    patches = [e["path"] for e in _yaml(MODULE / "module.yml").get("patches") or []]
    return [*BUNDLE_FILES, *plugin, *patches]


def wheel_platforms(machine: str, glibc: str) -> list[str]:
    """The platform tags a wheel may carry to run on ``machine`` with C library ``glibc`` or
    newer: every manylinux level up to it, newest first, and the older names of three of them."""
    major, minor = (int(x) for x in glibc.split("."))
    if major != 2 or not 17 <= minor <= 99:
        raise ValueError(f"glibc {glibc}: expected 2.17 or later")
    tags = [f"manylinux_2_{n}_{machine}" for n in range(minor, 4, -1)]
    return [*tags, f"manylinux2014_{machine}", f"manylinux2010_{machine}", f"manylinux1_{machine}"]


def _add(tar: tarfile.TarFile, name: str, data: bytes | Path) -> None:
    """One member with nothing of this machine in it: no owner, no time, mode 0644."""
    info = tarfile.TarInfo(name)
    info.mode, info.mtime, info.uid, info.gid, info.uname, info.gname = 0o644, 0, 0, 0, "", ""
    if isinstance(data, bytes):
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    else:
        info.size = data.stat().st_size
        with open(data, "rb") as f:
            tar.addfile(info, f)


def bundle(work: Path, out: Path, index_url: str | None) -> int:
    from homelabnext.modules import patches as pt

    p = pin()
    it = p["interpreter"]
    if not sys.platform.startswith("linux") or platform.machine() != it["machine"]:
        print(
            f"bundle: the pinned interpreter is for linux {it['machine']} and picks its own "
            f"wheels, so the bundle is built on one (this is {sys.platform} {platform.machine()})",
            file=sys.stderr,
        )
        return 1
    if not it["url"].startswith("https://"):
        print("bundle: the interpreter's URL must be https", file=sys.stderr)
        return 1
    work.mkdir(parents=True, exist_ok=True)
    if not _fetch_source(work):
        return 1
    if not _download(it["url"], it["sha256"], work / "python.tar.gz", "the interpreter"):
        return 1
    for name in ("bundle-python", "wheels"):
        if (work / name).exists():
            shutil.rmtree(work / name)
    try:
        python = pt.unpack(work / "python.tar.gz", work / "bundle-python")
    except pt.PatchError as e:
        print(f"bundle: {e}", file=sys.stderr)
        return 1
    # the pinned interpreter picks the wheels (its own version and ABI decide the markers and
    # the tags), for the pin's platform, never this machine's C library; pip refuses a file whose
    # hash the requirements do not list, and builds nothing
    cmd = [str(python / "bin" / "python3"), "-I", "-m", "pip", "download", "--quiet"]
    cmd += ["--disable-pip-version-check", "--no-cache-dir", "--no-deps", "--require-hashes"]
    cmd += ["--only-binary", ":all:"]
    for tag in wheel_platforms(it["machine"], it["glibc"]):
        cmd += ["--platform", tag]
    if index_url:
        cmd += ["--index-url", index_url]
    cmd += ["--dest", str(work / "wheels")]
    cmd += ["-r", str(MODULE / "runtime" / p["requirements"]["file"])]
    subprocess.run(cmd, check=True, cwd=work)
    wheels = sorted((work / "wheels").iterdir())
    if not wheels or any(w.suffix != ".whl" for w in wheels):
        print("bundle: the download left something that is not a wheel", file=sys.stderr)
        return 1
    files = module_files()
    manifest = {
        "bundle_version": "1.0",
        "interpreter": {k: it[k] for k in ("version", "build", "sha256", "machine", "glibc")},
        "archive_sha256": p["archive"]["sha256"],
        "commit": p["source"]["commit"],
        "wheels": {w.name: _sha256(w) for w in wheels},
        "module": {f: _sha256(MODULE / f) for f in files},
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    part = out.with_name(out.name + ".part")
    with tarfile.open(part, "w", format=tarfile.PAX_FORMAT) as tar:
        text = json.dumps(manifest, indent=1, sort_keys=True) + "\n"
        _add(tar, "manifest.json", text.encode())
        _add(tar, "python.tar.gz", work / "python.tar.gz")
        _add(tar, "source.tar.gz", work / "source.tar.gz")
        for w in wheels:
            _add(tar, f"wheels/{w.name}", w)
        for f in files:
            _add(tar, f"module/{f}", MODULE / f)
    part.replace(out)
    shutil.rmtree(work / "bundle-python")
    print(f"bundle: {out} sha256 {_sha256(out)}; {len(wheels)} wheels; interpreter {it['version']}")
    return 0


def _compile(work: Path) -> None:
    """The patched tree, the environment and the standard library compiled once into
    ``work/pycache``, as the role's install does, so no session of the suite does it again."""
    spec = importlib.util.spec_from_file_location("hnx_agent_runtime_install", HELPER)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    real = work.resolve()
    python = real / "venv" / "bin" / "python"
    code = "import sysconfig; print(sysconfig.get_path('stdlib'))"
    stdlib = helper.run([str(python), "-I", "-B", "-c", code], "asking for the library", cwd=real)
    cache = real / helper.COMPILED
    if cache.exists():
        shutil.rmtree(cache)
    sources = [real / "tree", real / "venv" / "lib", Path(stdlib.strip())]
    out = helper.compile_python(python, cache, sources, real)
    print(f"build: compiled {out['compiled']} Python files; {len(out['failed'])} did not")


def build(work: Path) -> int:
    from homelabnext.modules import patches as pt

    p = pin()
    archive = work / "source.tar.gz"
    if _sha256(archive) != p["archive"]["sha256"]:
        print("build: the archive is not the pinned one", file=sys.stderr)
        return 1
    for name in ("stock", "tree", "unpack-stock", "unpack-tree"):
        if (work / name).exists():
            shutil.rmtree(work / name)
    stock = pt.unpack(archive, work / "unpack-stock")
    digest = pt.tree_sha256(stock)
    if digest != p["tree_sha256"]:
        print(
            f"build: the unpacked tree is {digest}, the pin is {p['tree_sha256']}", file=sys.stderr
        )
        return 1
    stock.rename(work / "stock")
    manifest = _yaml(MODULE / "module.yml")
    try:
        root, patched = pt.build(manifest["patches"], MODULE, archive, work / "unpack-tree")
    except pt.PatchError as e:
        print(f"build: {e}", file=sys.stderr)
        return 1
    root.rename(work / "tree")
    for name in ("unpack-stock", "unpack-tree"):
        shutil.rmtree(work / name, ignore_errors=True)
    _compile(work)
    print(f"build: stock tree {digest}; patched tree {patched}")
    return 0


def _suite(
    work: Path, tree: str, *, usage_plugin: bool, only: list[str] | None, installed: bool = False
):
    from conformance.fakes.agent_runner_launcher import DevLauncher
    from conformance.suites import agent_runner
    from homelabnext.conform.core import run_checks

    # the module's own target: its body (with this work directory's interpreter and tree, as
    # absolute paths) and its exit classes
    binding = _target()
    cap = binding["config"]
    body = [
        "/usr/bin/python3",
        "-I",
        # an installed release runs its own copy of the body, with the plugin beside it
        str(work / "runtime" / "runner_body.py") if installed else str(BODY),
        "--python",
        str(work / "venv" / "bin" / "python"),
        "--tree",
        str(work / tree),
    ]
    if not installed:
        body += ["--plugin", str(PLUGIN.parent)] if usage_plugin else ["--no-usage-plugin"]
    classes = {int(k): v for k, v in cap["exit_classes"].items()}
    wait = float(cap["gateway_wait_s"])
    results = []
    # each claimed version once (ADR-0041 decision 5)
    for version, ids in _selection(binding, only):
        found = run_checks(
            agent_runner.SUITE,
            lambda: DevLauncher(body, classes, gateway_wait_s=wait),
            only=ids,
            contract_version=version,
        )
        results += [(version, r) for r in found]
    return results


def _target() -> dict:
    return _yaml(MODULE / "conformance" / "target.yml")["capabilities"]["agent-runner"]


def _selection(binding: dict, only: list[str] | None):
    from conformance.suites import agent_runner
    from homelabnext.conform.runner import claimed_selection

    return claimed_selection(agent_runner.SUITE, binding["versions"], only)


def run(work: Path, only: list[str] | None, variants: list[str], *, installed: bool = False) -> int:
    for name in ("venv", "tree", "runtime") if installed else ("venv", "tree", "stock"):
        if not (work / name).exists():
            print(f"run: {work / name} is missing: fetch and build first", file=sys.stderr)
            return 2
    try:
        _selection(_target(), only)  # a mistyped --check, before anything runs
    except ValueError as exc:
        print(f"run: {exc}", file=sys.stderr)
        return 2
    bad = ran = 0
    if "provider" in variants:
        results = _suite(work, "tree", usage_plugin=True, only=only, installed=installed)
        ran += len(results)
        for version, r in results:
            print(f"provider  {r.status:8} agent-runner@{version} {r.check}")
            if r.status != "pass":
                bad += 1
                print(f"          {str(r.evidence)[:2000]}")
        print(f"provider: {sum(r.status == 'pass' for _, r in results)} of {len(results)} passed")
    if "stock" in variants:
        wanted = [c for c in STOCK_FAILS if only is None or c in only]
        results = _suite(work, "stock", usage_plugin=False, only=wanted) if wanted else []
        ran += len(results)
        for version, r in results:
            print(f"upstream  {r.status:8} agent-runner@{version} {r.check}")
            if r.status != "fail":
                bad += 1
                print("          upstream as shipped was expected to fail this check")
        print(
            f"upstream as shipped: {sum(r.status == 'fail' for _, r in results)} of {len(results)} failed, as expected"
        )
    if not ran:
        print("run: no check ran", file=sys.stderr)
    return 1 if bad or not ran else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("fetch", "build", "run", "bundle"):
        sp = sub.add_parser(name)
        sp.add_argument(
            "--work", required=name != "run", type=Path, help="an absolute work directory"
        )
        if name == "bundle":
            sp.add_argument("--out", required=True, type=Path, help="the bundle file to write")
            sp.add_argument("--index-url", help="a declared package mirror, in place of the index")
        if name == "run":
            sp.set_defaults(work=None)
            sp.add_argument("--release", type=Path, help="an installed release, in place of --work")
            sp.add_argument("--check", action="append", help="run only this check (repeatable)")
            sp.add_argument(
                "--variant",
                action="append",
                choices=["provider", "stock"],
                help="run only this variant (default: both)",
            )
    args = ap.parse_args(argv)
    release = getattr(args, "release", None)
    if (args.work is None) == (release is None):
        ap.error("give --work, or for run --release, and not both")
    if not (args.work or release).is_absolute():
        ap.error("--work and --release must be absolute")
    if args.cmd == "fetch":
        return fetch(args.work)
    if args.cmd == "build":
        return build(args.work)
    if args.cmd == "bundle":
        if not args.out.is_absolute():
            ap.error("--out must be absolute")
        return bundle(args.work, args.out, args.index_url)
    if release is not None:
        if args.variant not in (None, ["provider"]):
            ap.error("--release runs the provider's checks only")
        return run(release, args.check, ["provider"], installed=True)
    return run(args.work, args.check, args.variant or ["provider", "stock"])


if __name__ == "__main__":
    sys.exit(main())
