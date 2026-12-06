# SPDX-License-Identifier: Apache-2.0
"""``hnx decommission snapshot``: the exporter that writes the snapshot the adapters read.

This is the one place in the audit that talks to the world (``ssh`` through a subprocess, one
HTTPS API through ``urllib``); the planes themselves still never do.  It is read-only by
construction: every remote command must match :data:`READ_ONLY`, anything else is refused before
it is sent, and the DNS password is read from an environment variable, never from argv.

A part that cannot be collected is recorded as unmeasured (``"unmeasured": {key: why}`` inside the
hypervisor section, or ``{"unreachable": why}`` for a whole section), so its plane reports SKIP,
never CLEAN.  The parsers are pure functions over recorded command output; the tests feed them
fixtures and never touch a host.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import subprocess
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

Runner = Callable[[str], str]
Fetcher = Callable[[str, dict[str, str] | None], Any]  # (url, POST form or None) -> parsed JSON

# Every command the exporter may send.  Matched against the whole command; nothing else runs.
READ_ONLY = tuple(
    re.compile(p)
    for p in (
        r"sudo -n qm (list|config \d+)",
        r"sudo -n pct (list|config \d+)",
        r"sudo -n zfs list -H -o name",
        r"sudo -n pvesm (status|list [\w.-]+)",
        r"sudo -n ha-manager config",
        r"sudo -n ls /etc/pve(/firewall|/mapping)?",
        r"sudo -n ls /var/lib/vz(/snippets)?",
        r"sudo -n cat /etc/pve/(jobs\.cfg|mapping/(pci|usb)\.cfg)",
        r"sudo -n docker exec [\w.-]+ /var/ossec/bin/agent_control -l",
        # the EDR server CLI (its binary name is an argument, not a product name baked in here)
        r"sudo -n docker exec [\w.-]+ [\w.-]+ --api_config [\w./-]+ query 'SELECT [^;|&`$']+' --format json",
        r"sudo -n [\w.-]+ --api_config [\w./-]+ query 'SELECT [^;|&`$']+' --format json",
    )
)


class ExportError(Exception):
    """A command or request failed; the part it served is recorded as unmeasured."""


class SshRunner:
    """Run one read-only command on ``target`` (``user@host``) over ssh."""

    def __init__(self, target: str, timeout: int = 60) -> None:
        self.target, self.timeout = target, timeout

    def __call__(self, cmd: str) -> str:
        if not any(p.fullmatch(cmd) for p in READ_ONLY):
            raise ExportError(f"refusing a command outside the read-only allowlist: {cmd!r}")
        try:
            r = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", self.target, cmd],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ExportError(f"ssh {self.target}: {type(exc).__name__}: {exc}") from exc
        if r.returncode != 0:
            raise ExportError(
                f"{cmd!r} on {self.target} exited {r.returncode}: {r.stderr.strip()[:200]}"
            )
        return r.stdout


# ---------------------------------------------------------------- pure parsers


def parse_guest_list(out: str) -> dict[int, str]:
    """``qm list`` -> ``{vmid: name}``: a row starts with the numeric vmid, then the name."""
    guests: dict[int, str] = {}
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0].isdigit():
            guests[int(parts[0])] = parts[1] if len(parts) > 1 else ""
    return guests


def parse_ct_list(out: str) -> dict[int, str]:
    """``pct list`` -> ``{vmid: name}``; the name is the last column (the lock column is blank)."""
    guests: dict[int, str] = {}
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0].isdigit():
            guests[int(parts[0])] = parts[-1] if len(parts) >= 3 else ""
    return guests


def parse_ls(out: str) -> list[str]:
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def parse_sections(text: str) -> list[tuple[str, dict[str, str]]]:
    """PVE section config (``jobs.cfg``, ``mapping/*.cfg``): an unindented ``[type: ]id`` header
    followed by indented ``key value`` lines.  A repeated key (``map``) keeps every value joined
    by a newline."""
    out: list[tuple[str, dict[str, str]]] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            out.append((line.strip(), {}))
        elif out:
            key, _, val = line.strip().partition(" ")
            props = out[-1][1]
            props[key] = f"{props[key]}\n{val.strip()}" if key in props else val.strip()
    return out


def _vmid_list(value: str) -> list[int]:
    return [int(x) for x in re.split(r"[,\s]+", value) if x.strip().isdigit()]


def parse_backup_jobs(text: str) -> list[dict[str, Any]]:
    jobs = []
    for header, props in parse_sections(text):
        kind, _, jid = header.partition(":")
        if kind.strip() != "vzdump":
            continue
        job: dict[str, Any] = {"id": jid.strip(), "vmids": _vmid_list(props.get("vmid", ""))}
        if props.get("all", "0").strip() == "1":
            job["all"] = True
            job["exclude"] = _vmid_list(props.get("exclude", ""))
        jobs.append(job)
    return jobs


def parse_ha(out: str) -> list[str]:
    return [m.group(1) for m in re.finditer(r"^((?:vm|ct):\d+)\b", out, re.MULTILINE)]


def parse_mappings(kind: str, text: str, configs: dict[int, str]) -> list[dict[str, Any]]:
    """Mapping entries with their users: the vmids whose config says ``mapping=<id>`` (an active
    or pending line; a ``delete:`` line is not a use)."""
    users: dict[str, set[int]] = {}
    for vmid, cfg in configs.items():
        for line in cfg.splitlines():
            if line.startswith("delete:"):
                continue
            for mid in re.findall(r"(?:^|[,\s])mapping=([\w.-]+)", line):
                users.setdefault(mid, set()).add(vmid)
    res = []
    for header, props in parse_sections(text):
        res.append(
            {
                "id": header,
                "kind": kind,
                "description": props.get("description", ""),
                "map": props.get("map", "").splitlines(),
                "users": sorted(users.get(header, set())),
            }
        )
    return res


def parse_pvesm_status(out: str) -> tuple[list[str], list[str]]:
    """``(active storages, inactive storages)``."""
    active, inactive = [], []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3:
            (active if parts[2] == "active" else inactive).append(parts[0])
    return active, inactive


def parse_pvesm_list(out: str) -> list[str]:
    return [ln.split()[0] for ln in out.splitlines()[1:] if ln.split()]


_AGENT = re.compile(r"ID:\s*(\w+),\s*Name:\s*([^,]+?),\s*IP:\s*([^,]+?),\s*(.+?)\s*$")


def parse_agent_list(out: str) -> list[dict[str, str]]:
    agents = []
    for line in out.splitlines():
        m = _AGENT.search(line)
        if m:
            agents.append({"id": m[1], "name": m[2], "ip": m[3], "status": m[4]})
    return agents


def parse_dns_records(zone: str, doc: dict[str, Any]) -> list[dict[str, str]]:
    """Technitium ``zones/records/get`` -> flat records with the rdata that names a target."""
    recs = []
    for r in (doc.get("response") or {}).get("records") or []:
        rd = r.get("rData") or {}
        typ = str(r.get("type", ""))
        rdata = str(rd.get("ipAddress") or rd.get("cname") or rd.get("ptrName") or "")
        recs.append({"zone": zone, "name": str(r.get("name", "")), "type": typ, "rdata": rdata})
    return recs


def parse_clients(out: str) -> list[dict[str, str]]:
    rows = json.loads(out or "[]")
    return [
        {"client_id": str(r.get("client_id", "")), "hostname": str(r.get("hostname", ""))}
        for r in rows
        if isinstance(r, dict)
    ]


# ---------------------------------------------------------------- collectors


def collect_hypervisor(run: Runner) -> tuple[dict[str, Any], list[str]]:
    """The hypervisor section and the guest-name list.  Each key is collected independently; a
    failure is recorded under ``unmeasured`` for that key alone."""
    hv: dict[str, Any] = {}
    gaps: dict[str, str] = {}
    notes: list[str] = []
    guests: dict[int, str] = {}
    configs: dict[int, str] = {}

    def attempt(key: str, fn: Callable[[], Any]) -> None:
        try:
            hv[key] = fn()
        except ExportError as exc:
            gaps[key] = str(exc)

    def _configs() -> dict[str, str]:
        vms = parse_guest_list(run("sudo -n qm list"))
        cts = parse_ct_list(run("sudo -n pct list"))
        guests.update(vms)
        guests.update(cts)
        for vmid in vms:
            configs[vmid] = run(f"sudo -n qm config {vmid}")
        for vmid in cts:
            configs[vmid] = run(f"sudo -n pct config {vmid}")
        return {str(k): v for k, v in sorted(configs.items())}

    attempt("guest_configs", _configs)

    def _firewall() -> list[str]:
        return [f for f in parse_ls(run("sudo -n ls /etc/pve/firewall")) if f.endswith(".fw")]

    attempt("firewall_files", _firewall)

    def _volumes() -> list[str]:
        vols = parse_ls(run("sudo -n zfs list -H -o name"))
        active, inactive = parse_pvesm_status(run("sudo -n pvesm status"))
        for st in active:
            vols += parse_pvesm_list(run(f"sudo -n pvesm list {st}"))
        if inactive:
            notes.append("inactive storages not listed: " + ", ".join(inactive))
        return vols

    attempt("volumes", _volumes)

    def _jobs() -> list[dict[str, Any]]:
        if "jobs.cfg" not in parse_ls(run("sudo -n ls /etc/pve")):
            return []
        return parse_backup_jobs(run("sudo -n cat /etc/pve/jobs.cfg"))

    attempt("backup_jobs", _jobs)
    attempt("ha", lambda: parse_ha(run("sudo -n ha-manager config")))

    def _mappings() -> list[dict[str, Any]]:
        if "guest_configs" not in hv:
            raise ExportError("guest configs unavailable, so mapping users are unknown")
        res: list[dict[str, Any]] = []
        if "mapping" in parse_ls(run("sudo -n ls /etc/pve")):
            files = parse_ls(run("sudo -n ls /etc/pve/mapping"))
            for kind in ("pci", "usb"):
                if f"{kind}.cfg" in files:
                    res += parse_mappings(
                        kind, run(f"sudo -n cat /etc/pve/mapping/{kind}.cfg"), configs
                    )
        return res

    attempt("mappings", _mappings)

    def _snippets() -> list[str]:
        if "snippets" not in parse_ls(run("sudo -n ls /var/lib/vz")):
            return []
        return parse_ls(run("sudo -n ls /var/lib/vz/snippets"))

    attempt("snippets", _snippets)
    if gaps:
        hv["unmeasured"] = gaps
    if notes:
        hv["notes"] = notes
    return hv, sorted({n for n in guests.values() if n})


def collect_siem(run: Runner, container: str) -> dict[str, Any]:
    try:
        out = run(f"sudo -n docker exec {container} /var/ossec/bin/agent_control -l")
    except ExportError as exc:
        return {"unreachable": str(exc)}
    agents = parse_agent_list(out)
    if not agents:
        return {"unreachable": "agent_control -l listed no agents (not even the manager itself)"}
    return {"agents": agents}


def http_fetch(url: str, form: dict[str, str] | None = None) -> Any:
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    try:
        with urllib.request.urlopen(url, data=data, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise ExportError(f"{url.split('?')[0]}: {type(exc).__name__}") from exc


def collect_dns(api: str, user: str, password: str, fetch: Fetcher = http_fetch) -> dict[str, Any]:
    """Every record of every zone through the Technitium API.  The password goes in a POST body
    and is never logged or placed in the snapshot; the session token is logged out after."""
    base = api.rstrip("/") + "/api"
    try:
        login = fetch(
            f"{base}/user/login", {"user": user, "pass": password, "includeInfo": "false"}
        )
        if login.get("status") != "ok":
            return {"unreachable": f"DNS login refused: {login.get('status')}"}
        token = urllib.parse.quote(login["token"])
        try:
            zones = fetch(f"{base}/zones/list?token={token}", None)
            if zones.get("status") != "ok":
                return {"unreachable": f"zones/list: {zones.get('status')}"}
            records: list[dict[str, str]] = []
            for z in zones["response"]["zones"]:
                name = urllib.parse.quote(z["name"])
                doc = fetch(
                    f"{base}/zones/records/get?token={token}&domain={name}&zone={name}&listZone=true",
                    None,
                )
                if doc.get("status") != "ok":
                    return {"unreachable": f"zone {z['name']}: {doc.get('status')}"}
                records += parse_dns_records(z["name"], doc)
            return {"records": records}
        finally:
            with contextlib.suppress(ExportError):
                fetch(f"{base}/user/logout?token={token}", None)
    except (ExportError, KeyError, AttributeError) as exc:
        return {"unreachable": f"DNS API: {type(exc).__name__}: {exc}"}


def collect_edr(
    run: Runner | None, container: str | None, api_config: str | None, binary: str | None = None
) -> dict[str, Any]:
    """Clients through an API client config.  Without one the section is unreachable (SKIP): the
    server-config ``query`` against a live datastore returned nothing on 2026-11-29, which would
    read as CLEAN."""
    if not api_config:
        return {"unreachable": "no EDR API client config given (--edr-api-config)"}
    if run is None or not binary:
        return {"unreachable": "no EDR host or server CLI name given (--edr, --edr-binary)"}
    q = shlex.quote("SELECT client_id, os_info.hostname AS hostname FROM clients()")
    cmd = (
        f"sudo -n docker exec {container} {binary} --api_config {api_config} query {q} --format json"
        if container
        else f"sudo -n {binary} --api_config {api_config} query {q} --format json"
    )
    try:
        clients = parse_clients(run(cmd))
    except (ExportError, ValueError) as exc:
        return {"unreachable": str(exc)}
    if not clients:
        return {"unreachable": "the query returned no clients at all; an empty roster is not proof"}
    return {"clients": clients}


def build_snapshot(
    pve: Runner,
    siem: tuple[Runner, str] | None = None,
    dns: dict[str, Any] | None = None,
    edr: dict[str, Any] | None = None,
) -> dict[str, Any]:
    hv, guests = collect_hypervisor(pve)
    doc: dict[str, Any] = {"hypervisor": hv, "guests": guests}
    if siem is not None:
        doc["siem"] = collect_siem(*siem)
    if dns is not None:
        doc["dns"] = dns
    if edr is not None:
        doc["edr"] = edr
    return doc


def main_snapshot(args: Any) -> int:
    import sys

    dns = None
    if args.dns_api:
        pw = os.environ.get(args.dns_password_env or "")
        if not pw:
            print(
                f"hnx decommission: env {args.dns_password_env!r} is empty or unset; "
                "the dns section is recorded unmeasured",
                file=sys.stderr,
            )
            dns = {"unreachable": "DNS password env var not provided"}
        else:
            dns = collect_dns(args.dns_api, args.dns_user, pw)
    edr = None
    if args.edr or args.edr_api_config:
        runner = SshRunner(args.edr) if args.edr else None
        edr = collect_edr(runner, args.edr_container, args.edr_api_config, args.edr_binary)
    siem = (
        (SshRunner(args.siem), args.siem_container) if args.siem and args.siem_container else None
    )
    doc = build_snapshot(SshRunner(args.pve_host), siem, dns, edr)
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text, end="")
    gaps = {k: v for k, v in doc.items() if isinstance(v, dict) and "unreachable" in v}
    for k, v in gaps.items():
        print(f"snapshot: section {k!r} unmeasured: {v['unreachable']}", file=sys.stderr)
    for k, why in doc["hypervisor"].get("unmeasured", {}).items():
        print(f"snapshot: hypervisor.{k} unmeasured: {why}", file=sys.stderr)
    return 0
