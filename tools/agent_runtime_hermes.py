#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-runtime-hermes
#   kind: tool
#   purpose: Fetch the pinned agent runtime by hash, build its patched tree, and run the agent-runner suite against the provider's runner body and against upstream as shipped.
#   owner: maintainers
#   trigger: [make:agent-runtime-hermes-conformance, ci:ci/agent-runtime-hermes]
#   inputs: modules/agent-runtime-hermes (the manifest, runtime/pin.yml, runtime/requirements.txt); a work directory; the network for fetch only
#   outputs: the work directory (source.tar.gz, venv, tree, stock); the two verdicts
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
    ``DIR/tree``.

``run --work DIR`` (no network: loopback only)
    runs the ``agent-runner`` suite against the module's runner body under the reference
    launcher, twice. The provider (patched tree, usage plugin): every check must pass. Upstream as
    shipped (``DIR/stock``, ``--no-usage-plugin``): the checks in ``STOCK_FAILS`` must fail, which
    is the proof that the plugin and the patch are what make the provider conform.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
MODULE = REPO / "modules" / "agent-runtime-hermes"
BODY = REPO / "modules/agent-runtime-hermes/runtime/runner_body.py"
PLUGIN = REPO / "modules/agent-runtime-hermes/runtime/plugin/hnx-usage/__init__.py"

#: what upstream as shipped must fail: it reports one usage total per run (no call is sized), no
#: tool call, and sends no ``_meta`` on an MCP call
STOCK_FAILS = ("usage-sizes-each-call", "tool-call-records", "trace-propagation")
MAX_ARCHIVE = 256 * 1024 * 1024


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


def fetch(work: Path) -> int:
    p = pin()
    url, want = p["archive"]["url"], p["archive"]["sha256"]
    if not url.startswith("https://") or p["source"]["commit"] not in url:
        print("fetch: the archive URL must be https and name the pinned commit", file=sys.stderr)
        return 1
    work.mkdir(parents=True, exist_ok=True)
    archive = work / "source.tar.gz"
    part = work / "source.tar.gz.part"
    with urllib.request.urlopen(url, timeout=120) as r, open(part, "wb") as f:
        size = 0
        for block in iter(lambda: r.read(1 << 20), b""):
            size += len(block)
            if size > MAX_ARCHIVE:
                print(
                    "fetch: the archive is larger than any release of the runtime", file=sys.stderr
                )
                return 1
            f.write(block)
    got = _sha256(part)
    if got != want:
        part.unlink()
        print(f"fetch: the archive's sha256 is {got}, the pin is {want}", file=sys.stderr)
        return 1
    part.replace(archive)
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
    print(f"build: stock tree {digest}; patched tree {patched}")
    return 0


def _suite(work: Path, tree: str, *, usage_plugin: bool, only: list[str] | None):
    from conformance.fakes.agent_runner_launcher import DevLauncher
    from conformance.suites import agent_runner
    from homelabnext.conform.core import run_checks

    # the module's own target: its body (with this work directory's interpreter and tree, as
    # absolute paths) and its exit classes
    cap = _yaml(MODULE / "conformance" / "target.yml")["capabilities"]["agent-runner"]["config"]
    body = [
        "/usr/bin/python3",
        "-I",
        str(BODY),
        "--python",
        str(work / "venv" / "bin" / "python"),
        "--tree",
        str(work / tree),
    ]
    body += ["--plugin", str(PLUGIN.parent)] if usage_plugin else ["--no-usage-plugin"]
    classes = {int(k): v for k, v in cap["exit_classes"].items()}
    wait = float(cap["gateway_wait_s"])
    return run_checks(
        agent_runner.SUITE,
        lambda: DevLauncher(body, classes, gateway_wait_s=wait),
        only=only,
    )


def run(work: Path, only: list[str] | None, variants: list[str]) -> int:
    for name in ("venv", "tree", "stock"):
        if not (work / name).exists():
            print(f"run: {work / name} is missing: fetch and build first", file=sys.stderr)
            return 2
    bad = 0
    if "provider" in variants:
        results = _suite(work, "tree", usage_plugin=True, only=only)
        for r in results:
            print(f"provider  {r.status:8} {r.check}")
            if r.status != "pass":
                bad += 1
                print(f"          {str(r.evidence)[:2000]}")
        print(f"provider: {sum(r.status == 'pass' for r in results)} of {len(results)} passed")
    if "stock" in variants:
        wanted = [c for c in STOCK_FAILS if only is None or c in only]
        results = _suite(work, "stock", usage_plugin=False, only=wanted) if wanted else []
        for r in results:
            print(f"upstream  {r.status:8} {r.check}")
            if r.status != "fail":
                bad += 1
                print("          upstream as shipped was expected to fail this check")
        print(
            f"upstream as shipped: {sum(r.status == 'fail' for r in results)} of {len(results)} failed, as expected"
        )
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("fetch", "build", "run"):
        sp = sub.add_parser(name)
        sp.add_argument("--work", required=True, type=Path, help="an absolute work directory")
        if name == "run":
            sp.add_argument("--check", action="append", help="run only this check (repeatable)")
            sp.add_argument(
                "--variant",
                action="append",
                choices=["provider", "stock"],
                help="run only this variant (default: both)",
            )
    args = ap.parse_args(argv)
    if not args.work.is_absolute():
        ap.error("--work must be absolute")
    if args.cmd == "fetch":
        return fetch(args.work)
    if args.cmd == "build":
        return build(args.work)
    return run(args.work, args.check, args.variant or ["provider", "stock"])


if __name__ == "__main__":
    sys.exit(main())
