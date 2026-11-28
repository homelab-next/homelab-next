# SPDX-License-Identifier: Apache-2.0
"""``hnx lab gate``: the post-deploy health gate (delivery pipeline Stage 4).

    hnx lab gate REGISTER [--only A-01,N-30] [--skip ...] [--ssh HOST [--ssh-user U]] [--root DIR]
                 [--runtime-pin PIN.yml --runtime-inventory HOSTS.yml --runtime-group-vars DIR
                  | --runtime-hosts a,b --runtime-sha SHA256] [--runtime-ssh-user U] [--json FILE]

It answers one question, **is the lab healthy right now?**, in one exit code a deploy script can call
at the end of a pass:

    0    every check passed
    1    at least one check is red (a criterion failed, or a runtime is not the pin)
    100  nothing failed but at least one check COULD NOT BE MADE (an unreachable host, a metrics
         service that did not answer): the gate is closed, "could not measure" is never a pass
    2    a usage error or a vacuous gate (no check selected)

It does not invent checks. It runs the **site's invariants register** (the same one the hourly
lab-checks timer runs, with the same probes and the same verdict rules, ``homelabnext.invariants``)
and adds the one check the register cannot make from where it runs, because it needs the pin and
SSH to every module host:

* **runtime freshness** (LL-605): on every host that carries the homelab-next runtime, the wheel the
  ``/opt/hnx/current`` release was installed from hashes to the pin's ``hnx_runtime_wheel_sha256``.
  A host that was never refreshed after a pin bump is exactly what this finds.

The register's observables are commands. By default they run on this machine; ``--ssh HOST`` runs
each one on HOST as ``sudo -n`` (the lab's runner guest, where the probes and the firewall's
openings are), so a deploy host that cannot reach the model servers or the secrets service still
gets the runner's answer. A red prints its criterion's own ``remediation``. The gate pages nobody:
the hourly timer pages a newly red criterion once, and a deploy script reports the gate's exit.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import shlex
import subprocess
import sys
from collections.abc import Callable

import yaml

from homelabnext._yaml import safe_load as _yaml_safe_load
from homelabnext.invariants import Context, default_registry, load_entry_points, overall_exit
from homelabnext.invariants.api import ERROR, FAIL, PASS
from homelabnext.invariants.runner import run_criteria
from homelabnext.registers.schema import RegisterError, validate_invariants

__all__ = ["check_runtime", "main", "runtime_hosts", "ssh_runner"]

RUNTIME_ID = "runtime-freshness"
SHA = re.compile(r"[0-9a-f]{64}\Z")
#: the wheel the current release was installed from (role hnx_runtime: <release>/dist/*.whl, and
#: /opt/hnx/current is the release's venv, so ``..`` is the release directory)
WHEEL_GLOB = "/opt/hnx/current/../dist/*.whl"
Run = Callable[..., tuple[int, str]]  # (argv, timeout) -> (returncode, combined output)


def ssh_runner(host: str, user: str, *, sudo: bool, connect_timeout: int = 10, runner=None) -> Run:
    """A ``Context.run`` that runs its argv on ``host`` over SSH (``sudo -n`` when asked). An SSH
    failure exits 255, which the register's runner reads as "could not measure"."""

    def run(argv, timeout=120):
        remote = ("sudo -n " if sudo else "") + shlex.join(list(argv))
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            f"{user}@{host}",
            remote,
        ]
        p = (runner or subprocess.run)(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()

    return run


def runtime_hosts(
    inventory: str | pathlib.Path, group_vars: str | pathlib.Path, prefix: str = "modhost_"
) -> list[str]:
    """The hosts that carry the runtime: those in an inventory group ``modhost_<x>`` whose group
    variables file (``<group_vars>/<group>.yml``) sets ``hnx_runtime_wheel_sha256``. Derived, never a
    list kept by hand, so a host given the runtime later is checked from then on."""
    doc = _yaml_safe_load(pathlib.Path(inventory).read_text(encoding="utf-8")) or {}
    groups = ((doc.get("all") or {}).get("children")) or {}
    out: list[str] = []
    for name, body in sorted(groups.items()):
        if not name.startswith(prefix):
            continue
        f = pathlib.Path(group_vars) / f"{name}.yml"
        try:
            vars_ = _yaml_safe_load(f.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            continue
        if "hnx_runtime_wheel_sha256" in vars_:
            out += [h for h in ((body or {}).get("hosts") or {}) if h not in out]
    return out


def pinned_sha(pin_file: str | pathlib.Path) -> str:
    vars_ = _yaml_safe_load(pathlib.Path(pin_file).read_text(encoding="utf-8")) or {}
    sha = str(vars_.get("hnx_runtime_wheel_sha256", ""))
    if not SHA.match(sha):
        raise ValueError(f"{pin_file}: hnx_runtime_wheel_sha256 is missing or not a sha256")
    return sha


def check_runtime(
    hosts: list[str], expected: str, run_on: Callable[[str], Run], timeout: int = 60
) -> tuple[str, str]:
    """``(status, evidence)``: every host's installed wheel hashes to ``expected``. A host that
    disagrees (or has no runtime) is a FAIL; a host that could not be asked is an ERROR, which does
    not mask a FAIL on another host; no host at all is an ERROR (a vacuous check never passes)."""
    if not hosts:
        return ERROR, "no host to check (an empty list is not a pass)"
    stale: list[str] = []
    blind: list[str] = []
    for h in sorted(hosts):
        try:
            rc, out = run_on(h)(["sha256sum", WHEEL_GLOB], timeout)
        except (subprocess.TimeoutExpired, OSError) as exc:
            blind.append(f"{h} ({type(exc).__name__})")
            continue
        if rc == 255 or rc < 0:
            blind.append(f"{h} (ssh failed)")
            continue
        found = sorted(
            {
                line.split()[0]
                for line in out.splitlines()
                if SHA.match(line.split()[0] if line.split() else "")
            }
        )
        if rc != 0 or not found:
            stale.append(f"{h}: no runtime wheel under /opt/hnx/current")
        elif found != [expected]:
            stale.append(f"{h}: {found[0][:12]}")
    if stale:
        return FAIL, f"pin {expected[:12]}; not the pin: " + "; ".join(stale) + (
            f"; could not ask: {', '.join(blind)}" if blind else ""
        )
    if blind:
        return ERROR, "could not ask: " + ", ".join(blind)
    return PASS, f"{len(hosts)} host(s) run the pinned wheel {expected[:12]}"


REMEDIATION = {
    RUNTIME_ID: (
        "refresh the runtime on the named host(s): the deploy host's prereqs playbook with `--tags runtime` for that host "
        "(LL-605: a pin bump does not move a host that was not re-converged, and its units keep running the old code)"
    )
}


def main(argv: list[str] | None = None, *, via_group: bool = False) -> int:
    """``hnx lab gate ...`` (``via_group``: ``argv`` still starts with the ``gate`` subcommand)."""
    if via_group:
        top = argparse.ArgumentParser(prog="hnx lab")
        sub = top.add_subparsers(dest="cmd", required=True, metavar="{gate}")
        sub.add_parser(
            "gate", help="the post-deploy health gate (hnx lab gate --help)", add_help=False
        )
        if not argv or argv[0] != "gate":
            top.parse_args(argv)  # prints usage (and exits 0 for --help, 2 for a bad command)
            return 2
        argv = argv[1:]
    ap = argparse.ArgumentParser(prog="hnx lab gate", description=__doc__.split("\n\n")[0])
    ap.add_argument(
        "register", help="the site's invariants register (lab/registers/invariants.yml)"
    )
    ap.add_argument("--root", default=".")
    ap.add_argument("--only", help="comma-separated criterion ids (default: every criterion)")
    ap.add_argument(
        "--skip", action="append", help="criteria not to run; comma-separated, repeatable"
    )
    ap.add_argument(
        "--ssh", metavar="HOST", help="run every observable on HOST over SSH as `sudo -n`"
    )
    ap.add_argument("--ssh-user", default="ansible")
    ap.add_argument(
        "--runtime-pin", help="a group_vars file holding the pin's hnx_runtime_wheel_sha256"
    )
    ap.add_argument("--runtime-sha", help="the pinned wheel's sha256 (instead of --runtime-pin)")
    ap.add_argument("--runtime-hosts", help="comma-separated hosts that carry the runtime")
    ap.add_argument(
        "--runtime-inventory",
        help="a rendered inventory (hosts.yml): hosts come from its modhost_ groups",
    )
    ap.add_argument(
        "--runtime-group-vars", help="with --runtime-inventory: the overlay's group_vars directory"
    )
    ap.add_argument("--runtime-ssh-user", default="ansible")
    ap.add_argument("--json", metavar="FILE", help="also write the results document here")
    ns = ap.parse_args(argv)

    reg_path = pathlib.Path(ns.register)
    try:
        reg = validate_invariants(_yaml_safe_load(reg_path.read_text(encoding="utf-8")))
    except (OSError, UnicodeDecodeError, yaml.YAMLError, RegisterError) as ex:
        print(f"[gate] FATAL: cannot use register {reg_path}: {ex}", file=sys.stderr)
        return 2

    runtime = bool(ns.runtime_pin or ns.runtime_sha or ns.runtime_hosts or ns.runtime_inventory)
    hosts: list[str] = []
    expected = ""
    if runtime:
        try:
            expected = pinned_sha(ns.runtime_pin) if ns.runtime_pin else str(ns.runtime_sha or "")
            if not SHA.match(expected):
                raise ValueError(
                    "the runtime check needs the pin: --runtime-pin FILE or --runtime-sha SHA256"
                )
            if ns.runtime_hosts:
                hosts = [h for h in ns.runtime_hosts.split(",") if h]
            elif ns.runtime_inventory and ns.runtime_group_vars:
                hosts = runtime_hosts(ns.runtime_inventory, ns.runtime_group_vars)
            else:
                raise ValueError(
                    "the runtime check needs its hosts: --runtime-hosts a,b or --runtime-inventory + --runtime-group-vars"
                )
        except (OSError, ValueError, yaml.YAMLError) as ex:
            print(f"[gate] FATAL: {ex}", file=sys.stderr)
            return 2

    only = set(ns.only.split(",")) if ns.only else None
    skip = {i for arg in ns.skip or () for i in arg.split(",") if i}
    selected = [c for c in reg["criteria"] if (not only or c["id"] in only) and c["id"] not in skip]
    unknown = sorted((only or set()) - {c["id"] for c in reg["criteria"]})
    if unknown:
        print(f"[gate] FATAL: not in the register: {', '.join(unknown)}", file=sys.stderr)
        return 2
    if not selected and not runtime:
        print(
            "[gate] FATAL: no check selected (a gate that checks nothing is not green)",
            file=sys.stderr,
        )
        return 2

    registry = default_registry()
    load_entry_points(registry)
    ctx = Context(ns.root, run=ssh_runner(ns.ssh, ns.ssh_user, sudo=True) if ns.ssh else None)
    doc = run_criteria(
        reg["criteria"], ctx, registry, only={c["id"] for c in selected} or {"-"}, skip=skip
    )
    doc["results"] = {i: r for i, r in doc["results"].items() if i in {c["id"] for c in selected}}
    if runtime:
        st, ev = check_runtime(
            hosts, expected, lambda h: ssh_runner(h, ns.runtime_ssh_user, sudo=False)
        )
        doc["results"][RUNTIME_ID] = {
            "status": st,
            "evidence": ev,
            "duration_s": 0.0,
            "checked_at": doc["last_run"],
        }
    remediation = {c["id"]: c.get("remediation", "") for c in reg["criteria"]} | REMEDIATION
    red = blind = 0
    for i, x in sorted(doc["results"].items()):
        print(f"{x['status']:5s} {i}  {x['evidence'][:160]!r}")
        if x["status"] in (FAIL, ERROR):
            red += x["status"] == FAIL
            blind += x["status"] == ERROR
            if remediation.get(i):
                print(f"      -> {' '.join(str(remediation[i]).split())}")
    code = overall_exit(doc)
    n = len(doc["results"])
    verdict = "GREEN" if code == 0 else "RED" if code == 1 else "NOT MEASURED"
    print(f"GATE {verdict}: {n} check(s), {red} red, {blind} could not be measured (exit {code})")
    if ns.json:
        pathlib.Path(ns.json).write_text(
            json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return code


if __name__ == "__main__":
    sys.exit(main())
