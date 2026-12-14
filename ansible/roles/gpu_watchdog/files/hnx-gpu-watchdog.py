#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: gpu-watchdog
#   kind: job
#   purpose: Check a GPU host's cards, kernel Xid reports and inference units every minute and repair what it can within a budget (restart a unit, start a prerequisite, reboot the host or escalate), page on every action, and say whether the host can page at all.
#   owner: platform
#   trigger: [timer:gpu_watchdog/hnx-gpu-watchdog, role:gpu_watchdog]
#   inputs: the role's JSON configuration, the previous state file, nvidia-smi, the kernel log, systemctl show for each configured unit and each unit's health URL
#   outputs: the state file, a node-exporter textfile, and notify messages on an action, an escalation or a unit stopped on request
#   installs_to: /usr/local/libexec/homelabnext/hnx-gpu-watchdog
#   exit:
#     "0": one tick ran (whatever it found), or a notify check or test succeeded
#     "1": the configuration could not be read, or the notify check or test failed
"""Managed by homelabnext (role gpu_watchdog, control gpu-watchdog); local changes are overwritten.

Per-host GPU and inference-service auto-repair.  Each tick:
  1. cards   -- nvidia-smi serial/bus list vs the configured expected_cards (a timeout is a fault: a card
                off the bus can hang the tool)
  2. xids    -- NEW kernel `NVRM: Xid` lines since the last tick (journal cursor, per boot)
  3. units   -- each configured unit: active? enabled? health URL 200? (a unit active for less than
                grace_seconds is "loading")
Decision, in order:
  * pause file present, or uptime < boot_settle_seconds  -> observe only
  * GPU fault (new Xid in reboot_xids, card missing, nvidia-smi failed):
      gpu_fault_action "reboot"   -> `systemctl reboot`, at most max_reboots per reboot_window_seconds;
                                     past the cap -> escalate (no more reboots until the window slides)
      gpu_fault_action "escalate" -> escalate at once (for a card only a cold power cycle recovers, which
                                     the host cannot do to itself)
  * else a prerequisite unit that is not active is a fault: start it, then restart the unit it guards
  * else a unit down or unhealthy past its grace -> `systemctl restart`, at most max_restarts per unit per
    restart_window_seconds; past that -> escalate
  * a unit that is NOT enabled is deliberately off: reported, never restarted
  * a unit that is inactive with Result=success and HAS RUN in this boot was stopped on request
    ("stopped-on-request": `systemctl stop`, a clean exit): never restarted.  One reminder page goes out
    when it has stayed stopped for stopped_reminder_seconds.  A unit that is enabled but never started in
    this boot, or one that failed, is still a fault.  (LL-666: restarting a unit somebody stopped for a
    planned drain used up its start limit and locked it out.)
Every action and every escalation edge posts to every notify topic.

dry_run (the configuration, or --dry-run): decides and prints what it would do, never restarts, starts,
reboots or pages.  The configuration's dry_run keeps its own state and metrics (so a shadow run can be
compared); the --dry-run flag, a one-off look, writes nothing.

Each tick ends by running the read-only notify check and writing the textfile metrics:
hnx_gpu_watchdog_can_page, hnx_gpu_watchdog_last_tick_timestamp_seconds and, with require_start_post set,
hnx_gpu_watchdog_unit_start_check{unit} (1 when the unit's ExecStartPost holds that string).

It deliberately does NOT judge PCIe link speed/width, clocks or power caps, and never changes them.  It never
excludes or unbinds a card.

  hnx-gpu-watchdog --config FILE [--dry-run]
  hnx-gpu-watchdog --config FILE --check-notify   read-only: can this host page now? (exit 0 ok, 1 broken)
  hnx-gpu-watchdog --config FILE --test-notify "why"   one labelled TEST message at priority 2; outcome recorded
Every page's outcome is kept in state.json "notify" (failures_total; failed_since until a page gets through).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

STATE_DIR = "/var/lib/homelabnext/gpu-watchdog"
STATE = os.path.join(STATE_DIR, "state.json")
XID_RE = re.compile(r"NVRM: Xid \(PCI:([0-9A-Fa-f:.]+)\): (\d+)")
SYSTEMCTL = "systemctl"
NVIDIA_SMI = "nvidia-smi"
JOURNALCTL = "journalctl"
PROC = "/proc"
DEFAULTS = {
    "expected_cards": [],  # [{"serial": "...", "bus": "01:00.0"}]
    "units": [],  # [{"unit": "...", "health": "http://<host>:<port>/health"}]
    "grace_seconds": 1200,  # model load (host-RAM rows) can take several minutes
    "boot_settle_seconds": 600,  # driver + model start after boot: observe only
    "prereq_units": [],  # [{"unit": "a.service", "before": "b.service"}]
    "gpu_fault_action": "reboot",  # reboot | escalate
    "reboot_xids": [79, 154],  # fallen off the bus / driver says OS reboot
    "watch_xids": [48, 62, 79, 119, 154],
    "max_reboots": 2,
    "reboot_window_seconds": 21600,
    "max_restarts": 3,
    "restart_window_seconds": 3600,
    "remind_seconds": 3600,  # re-page a standing escalation at most this often
    "stopped_reminder_seconds": 3600,  # one reminder page for a unit stopped on request this long
    "require_start_post": "",  # a unit's ExecStartPost must contain this (metric unit_start_check)
    "notify_url": "",
    "notify_fallback_addr": "",  # IP[:port] of the notify server, tried with Host: <notify_url host> when the name fails
    "notify_topics": ["gpu-critical"],
    "notify_priority": 5,
    "notify_token_file": "",
    "pause_file": "/etc/homelabnext/gpu-watchdog.pause",
    "dry_run": False,
    "textfile_dir": "",
    "systemctl_cli": "systemctl",
    "nvidia_smi_cli": "nvidia-smi",
    "journalctl_cli": "journalctl",
    "proc_dir": "/proc",
}


def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except FileNotFoundError as e:
        return 127, "", str(e)


def norm_bus(bus):
    """00000000:01:00.0 / 0000:01:00.0 / 01:00.0 -> 01:00.0 (lower case)."""
    return ":".join(bus.strip().lower().split(":")[-2:])


def read_cards():
    rc, out, err = run(
        [NVIDIA_SMI, "--query-gpu=serial,pci.bus_id", "--format=csv,noheader"], timeout=45
    )
    if rc != 0:
        return None, (err or out).strip()[:300] or f"nvidia-smi rc={rc}"
    cards = []
    for line in out.strip().splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) == 2:
            cards.append({"serial": parts[0], "bus": norm_bus(parts[1])})
    return cards, None


def new_xids(state, boot_id):
    cmd = [
        JOURNALCTL,
        "-k",
        "-b",
        "0",
        "--no-pager",
        "-o",
        "short-iso",
        "--show-cursor",
        "--grep",
        "NVRM: Xid",
    ]
    if state.get("boot_id") == boot_id and state.get("journal_cursor"):
        cmd += ["--after-cursor", state["journal_cursor"]]
    _, out, _ = run(cmd, timeout=60)
    cursor = state.get("journal_cursor") if state.get("boot_id") == boot_id else None
    found = []
    for line in out.splitlines():
        if line.startswith("-- cursor: "):
            cursor = line[len("-- cursor: ") :].strip()
            continue
        m = XID_RE.search(line)
        if m:
            found.append({"bus": norm_bus(m.group(1)), "xid": int(m.group(2)), "line": line[:240]})
    # --grep with no match prints no cursor; keep the old one (same boot) so nothing is re-read
    return found, cursor


def _mono_s(props, key):
    return int(props.get(key, "0") or 0) / 1e6


def unit_info(unit, uptime):
    props_wanted = "ActiveState,SubState,UnitFileState,ActiveEnterTimestampMonotonic,InactiveEnterTimestampMonotonic,NRestarts,Result"
    _, out, _ = run([SYSTEMCTL, "show", unit, "-p", props_wanted])
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    active_at = _mono_s(props, "ActiveEnterTimestampMonotonic")
    inactive_at = _mono_s(props, "InactiveEnterTimestampMonotonic")
    return {
        "active": props.get("ActiveState", "unknown"),
        "sub": props.get("SubState", "unknown"),
        "enabled": props.get("UnitFileState", "unknown"),
        "result": props.get("Result", "unknown"),
        "active_for_s": round(uptime - active_at) if active_at else None,
        "inactive_for_s": round(uptime - inactive_at) if inactive_at else None,
        "ran_this_boot_systemd": bool(
            active_at
        ),  # systemd keeps the time a unit last went active, per boot
        "n_restarts": int(props.get("NRestarts", "0") or 0),
    }


def judge(info, code, grace_seconds, ran_this_boot):
    """The verdict for one configured unit.  `code` is its health answer (None when not asked)."""
    if info["enabled"] not in ("enabled", "enabled-runtime"):
        return "disabled-ignored"
    if info["active"] == "active" and code == 200:
        return "ok"
    if info["active"] == "active" and (
        info["active_for_s"] is None or info["active_for_s"] < grace_seconds
    ):
        return "loading"
    if info["active"] == "activating" and info["sub"] in ("start", "start-pre", "start-post"):
        return "loading"  # an ExecStartPost check waits for the model graph line
    if info["active"] == "active":
        return "unhealthy"
    if info["active"] == "deactivating":
        return "stopping"  # somebody (or systemd) is stopping it right now: not a fault to fight
    if info["active"] == "inactive" and info["result"] == "success" and ran_this_boot:
        return "stopped-on-request"
    return "down"


def start_post_has(unit, needle):
    rc, out, _ = run([SYSTEMCTL, "show", unit, "-p", "ExecStartPost"])
    return rc == 0 and needle in out


def health(url):
    try:
        req = urllib.request.Request(url, method="GET")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0


NOTIFY_LOG = []  # every delivery attempt this run: {"at", "title", "results", "ok"} -> state.json "notify"


def _post(url, body, headers, host_header=None):
    h = dict(headers)
    if host_header:
        h["Host"] = host_header
    req = urllib.request.Request(url, data=body, method="POST", headers=h)
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as r:
        return r.status


def notify(cfg, title, body, dry_run, priority=None):
    """POST to every notify topic. A page that cannot leave the host must not be silent, and must not depend on DNS:
    on a transport failure (URLError: no name, no route, firewall timeout) it retries the same request against
    notify_fallback_addr with the Host header of notify_url (LL-669: a host resolved nothing and the notify server's
    firewall refused it, so every page it ever sent failed). Outcomes go to NOTIFY_LOG -> state.json "notify", and
    `--check-notify` (the invariant's observable) fails on an unrecovered failure."""
    if dry_run:
        print(
            f"[dry-run] WOULD notify {cfg['notify_topics']} p{priority or cfg['notify_priority']}: {title} | {body}"
        )
        return "dry-run"
    try:
        with open(cfg["notify_token_file"]) as f:
            token = f.read().strip()
    except OSError:
        token = ""
    base = cfg["notify_url"].rstrip("/")
    host_header = urllib.parse.urlsplit(base).netloc
    fallback = (cfg.get("notify_fallback_addr") or "").strip()
    headers = {
        "Title": title[:200],
        "Priority": str(priority or cfg["notify_priority"]),
        "Tags": "rotating_light,gpu",
        **({"Authorization": f"Bearer {token}"} if token else {}),
    }
    data = body[:3900].encode()
    results, ok = [], True
    for topic in cfg["notify_topics"]:
        try:
            results.append(f"{topic}:{_post(base + '/' + topic, data, headers)}")
            continue
        except urllib.error.HTTPError as e:
            results.append(f"{topic}:HTTP{e.code}")
            ok = False
            continue
        except Exception as e:  # never print the token
            first = type(e).__name__
        if not fallback:
            results.append(f"{topic}:{first}")
            ok = False
            continue
        try:
            code = _post(f"http://{fallback}/{topic}", data, headers, host_header=host_header)
            results.append(f"{topic}:{first}->via-{fallback}:{code}")
        except urllib.error.HTTPError as e:
            results.append(f"{topic}:{first}->via-{fallback}:HTTP{e.code}")
            ok = False
        except Exception as e:
            results.append(f"{topic}:{first}->via-{fallback}:{type(e).__name__}")
            ok = False
    print(f"notify {title} -> {', '.join(results)}")
    NOTIFY_LOG.append({"at": time.time(), "title": title[:200], "results": results, "ok": ok})
    return ",".join(results)


def notify_state(prev):
    """Fold this run's NOTIFY_LOG into the persisted delivery record (no secrets)."""
    rec = dict(prev or {})
    for n in NOTIFY_LOG:
        rec["last"] = n
        if n["ok"]:
            rec["last_ok_at"] = n["at"]
            rec.pop("failed_since", None)
        else:
            rec["failures_total"] = rec.get("failures_total", 0) + 1
            rec["last_failure"] = n
            rec.setdefault("failed_since", n["at"])
    return rec


def check_notify_report(cfg):
    """Can this host page right now (the name, else notify_fallback_addr, exactly as notify() would), and has no
    page failed since the last one that got through?  Read-only: GETs notify's unauthenticated /v1/health and
    posts nothing.  A name that fails while the fallback works is reported under "degraded" (the page still
    leaves) but does not fail the check."""
    problems, degraded = [], []
    base = cfg["notify_url"].rstrip("/")
    fallback = (cfg.get("notify_fallback_addr") or "").strip()

    def get(url, host_header=None):
        req = urllib.request.Request(url, headers={"Host": host_header} if host_header else {})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                req, timeout=10
            ) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception as e:
            return type(e).__name__

    code = get(base + "/v1/health")
    fb_code = None
    if code != 200 and fallback:
        fb_code = get(f"http://{fallback}/v1/health", urllib.parse.urlsplit(base).netloc)
    if code != 200 and fb_code == 200:
        degraded.append(
            f"{base}/v1/health -> {code} (no DNS or route to the name); pages leave via {fallback}"
        )
    elif code != 200:
        problems.append(
            f"{base}/v1/health -> {code}, fallback {fallback or '(none)'} -> {fb_code} "
            "(DNS, route or the server's firewall: the host cannot page)"
        )
    if cfg["notify_token_file"]:  # empty: the topic is open, there is no token to hold
        try:
            with open(cfg["notify_token_file"]) as f:
                if not f.read().strip():
                    problems.append(f"{cfg['notify_token_file']} is empty")
        except OSError as e:
            problems.append(f"{cfg['notify_token_file']} unreadable: {type(e).__name__}")
    try:
        with open(STATE) as f:
            rec = json.load(f).get("notify") or {}
    except (OSError, ValueError):
        rec = {}
    if rec.get("failed_since"):
        last = rec.get("last_failure") or {}
        problems.append(
            "a page failed and none has got through since "
            f"{time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(rec['failed_since']))}: "
            f"{last.get('title', '?')} -> {', '.join(last.get('results', []))}"
        )
    return {
        "host": socket.gethostname(),
        "notify_health": code,
        "fallback": fallback or None,
        "fallback_health": fb_code,
        "failures_total": rec.get("failures_total", 0),
        "ok": not problems,
        "problems": problems,
        "degraded": degraded,
    }


def check_notify(cfg):
    """--check-notify: print the report as JSON; exit 0 ok, 1 broken."""
    report = check_notify_report(cfg)
    print(json.dumps(report))
    return 0 if report["ok"] else 1


def save_notify_only():
    """--test-notify runs outside a tick: merge its outcome into state.json without touching anything else."""
    try:
        with open(STATE) as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    state["notify"] = notify_state(state.get("notify"))
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    tmp = STATE + ".tmp-notify"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=1, default=str)
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATE)


def write_metrics(cfg, can_page, units, stopped, escalate, paused, dry, now):
    d = cfg.get("textfile_dir")
    if not d or not os.path.isdir(d):
        return
    lines = [
        "# TYPE hnx_gpu_watchdog_can_page gauge",
        f"hnx_gpu_watchdog_can_page {int(can_page)}",
        "# TYPE hnx_gpu_watchdog_last_tick_timestamp_seconds gauge",
        f"hnx_gpu_watchdog_last_tick_timestamp_seconds {int(now)}",
        "# TYPE hnx_gpu_watchdog_escalating gauge",
        f"hnx_gpu_watchdog_escalating {int(escalate)}",
        "# TYPE hnx_gpu_watchdog_paused gauge",
        f"hnx_gpu_watchdog_paused {int(paused)}",
        "# TYPE hnx_gpu_watchdog_dry_run gauge",
        f"hnx_gpu_watchdog_dry_run {int(dry)}",
        "# TYPE hnx_gpu_watchdog_unit_stopped_on_request gauge",
    ]
    for name in units:
        lines.append(
            f'hnx_gpu_watchdog_unit_stopped_on_request{{unit="{name}"}} {int(name in stopped)}'
        )
    needle = cfg.get("require_start_post") or ""
    if needle:
        lines.append("# TYPE hnx_gpu_watchdog_unit_start_check gauge")
        for name in units:
            lines.append(
                f'hnx_gpu_watchdog_unit_start_check{{unit="{name}"}} {int(start_post_has(name, needle))}'
            )
    tmp = os.path.join(d, ".gpu_watchdog.prom.tmp")
    try:
        with open(tmp, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, os.path.join(d, "gpu_watchdog.prom"))
    except OSError as e:
        print(f"[!] cannot write the textfile: {e}", file=sys.stderr)


def within(stamps, window, now):
    return [t for t in stamps if now - t < window]


def configure(cfg):
    """Point the module at the configured commands, /proc and state directory."""
    global SYSTEMCTL, NVIDIA_SMI, JOURNALCTL, PROC, STATE_DIR, STATE
    SYSTEMCTL, NVIDIA_SMI, JOURNALCTL, PROC = (
        cfg["systemctl_cli"],
        cfg["nvidia_smi_cli"],
        cfg["journalctl_cli"],
        cfg["proc_dir"],
    )
    if cfg.get("state_dir"):
        STATE_DIR = cfg["state_dir"]
        STATE = os.path.join(STATE_DIR, "state.json")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="decide and print, change and write nothing (a one-off look; the configuration's dry_run keeps its own state)",
    )
    ap.add_argument(
        "--check-notify",
        action="store_true",
        help="read-only: can this host page now? exit 0 ok, 1 broken (the invariant's observable)",
    )
    ap.add_argument(
        "--test-notify",
        metavar="WHY",
        help="send ONE message titled 'TEST <host>: ...' at priority 2 to every configured topic; record it",
    )
    a = ap.parse_args(argv)
    try:
        with open(a.config) as f:
            cfg = {**DEFAULTS, **json.load(f)}
    except (OSError, ValueError) as e:
        print(f"config unreadable: {e}", file=sys.stderr)
        return 1
    configure(cfg)
    if a.check_notify:
        return check_notify(cfg)
    if a.test_notify:
        host = socket.gethostname()
        notify(
            cfg,
            f"TEST {host}: hnx-gpu-watchdog delivery test (not an incident)",
            f"{a.test_notify}\nSent by hand with --test-notify; no GPU fault.",
            False,
            priority=2,
        )
        save_notify_only()
        return 0 if NOTIFY_LOG and NOTIFY_LOG[-1]["ok"] else 1
    dry = a.dry_run or bool(cfg["dry_run"])
    persist = not a.dry_run
    now = time.time()
    host = socket.gethostname()
    try:
        with open(STATE) as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    with open(os.path.join(PROC, "sys/kernel/random/boot_id")) as f:
        boot_id = f.read().strip()
    with open(os.path.join(PROC, "uptime")) as f:
        uptime = float(f.read().split()[0])

    cards, smi_err = read_cards()
    xids, cursor = new_xids(state, boot_id)
    watched = [x for x in xids if x["xid"] in cfg["watch_xids"]]
    fatal = [x for x in xids if x["xid"] in cfg["reboot_xids"]]
    seen = {c["serial"] for c in (cards or [])}
    missing = [c for c in cfg["expected_cards"] if c["serial"] not in seen]

    # units this boot has seen active (systemd's own record can be lost when an inactive unit is unloaded)
    ran = set(state.get("ran_this_boot", [])) if state.get("boot_id") == boot_id else set()
    units = {}
    for u in cfg["units"]:
        info = unit_info(u["unit"], uptime)
        if info["active"] in ("active", "activating", "reloading"):
            ran.add(u["unit"])
        code = health(u["health"]) if info["active"] == "active" else None
        info["health_url"] = u["health"]
        info["health_code"] = code
        info["verdict"] = judge(
            info, code, cfg["grace_seconds"], info["ran_this_boot_systemd"] or u["unit"] in ran
        )
        units[u["unit"]] = info

    prereqs = {}
    for p in cfg["prereq_units"]:
        _, out, _ = run([SYSTEMCTL, "show", p["unit"], "-p", "LoadState,ActiveState,SubState"])
        pr = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        prereqs[p["unit"]] = {
            "load": pr.get("LoadState", "unknown"),
            "active": pr.get("ActiveState", "unknown"),
            "sub": pr.get("SubState", "unknown"),
            "before": p["before"],
        }

    reboots = within(state.get("reboots", []), cfg["reboot_window_seconds"], now)
    restarts = {
        k: within(v, cfg["restart_window_seconds"], now)
        for k, v in state.get("restarts", {}).items()
    }
    actions = []
    escalate_reasons = []
    paused = os.path.exists(cfg["pause_file"])
    settling = uptime < cfg["boot_settle_seconds"]
    gpu_fault = []
    if fatal:
        gpu_fault.append("xid " + ",".join(f"{x['xid']}@{x['bus']}" for x in fatal))
    if smi_err:
        gpu_fault.append(f"nvidia-smi failed: {smi_err}")
    elif missing:
        gpu_fault.append("card missing: " + ",".join(c["serial"] for c in missing))

    if watched:
        notify(
            cfg, f"{host}: GPU Xid in kernel log", "\n".join(x["line"] for x in watched[:6]), dry
        )

    if paused:
        mode = "paused"
    elif settling and not fatal:
        mode = "boot-settle"
    else:
        mode = "act"
        if gpu_fault and cfg["gpu_fault_action"] == "escalate":
            # a card that only a cold power cycle recovers: this host cannot do that to itself, so hand it
            # straight to whoever can, through the page
            escalate_reasons.append(
                f"GPU fault needs a cold power cycle (a warm reboot does not recover it): {'; '.join(gpu_fault)}"
            )
        elif gpu_fault:
            if len(reboots) < cfg["max_reboots"]:
                msg = f"{host}: GPU fault ({'; '.join(gpu_fault)}) -> REBOOTING host (reboot {len(reboots) + 1}/{cfg['max_reboots']} in {cfg['reboot_window_seconds'] // 3600} h)"
                actions.append({"t": now, "action": "reboot", "why": gpu_fault, "dry_run": dry})
                if not dry:
                    reboots.append(now)
                notify(
                    cfg,
                    f"{host}: GPU fault -> rebooting host",
                    msg
                    + "\n"
                    + json.dumps({"cards": cards, "missing": missing, "xids": fatal}, default=str)[
                        :3500
                    ],
                    dry,
                )
            else:
                escalate_reasons.append(
                    f"GPU fault and reboot cap reached ({len(reboots)}/{cfg['max_reboots']}): {'; '.join(gpu_fault)}"
                )
        else:
            for p in cfg["prereq_units"]:
                pi = prereqs[p["unit"]]
                if pi["load"] != "loaded":
                    escalate_reasons.append(
                        f"prerequisite {p['unit']} is {pi['load']} (expected installed)"
                    )
                    continue
                if pi["active"] == "active":
                    continue
                r = restarts.setdefault(p["unit"], [])
                if len(r) >= cfg["max_restarts"]:
                    escalate_reasons.append(
                        f"prerequisite {p['unit']} still {pi['active']} after {len(r)} starts"
                    )
                    continue
                actions.append(
                    {
                        "t": now,
                        "action": "start-prereq",
                        "unit": p["unit"],
                        "then": p["before"],
                        "dry_run": dry,
                    }
                )
                notify(
                    cfg,
                    f"{host}: {p['unit']} not active -> starting it, then {p['before']}",
                    f"{p['unit']} was {pi['active']}; it must run before {p['before']}",
                    dry,
                )
                if not dry:
                    r.append(now)
                    rc, _, err = run([SYSTEMCTL, "start", p["unit"]], timeout=120)
                    if rc != 0:
                        escalate_reasons.append(
                            f"systemctl start {p['unit']} failed: {err.strip()[:160]}"
                        )
                    else:
                        run([SYSTEMCTL, "restart", "--no-block", p["before"]])
                units.get(p["before"], {})["verdict"] = "restarted-after-prereq"
            for name, info in units.items():
                if info["verdict"] not in ("down", "unhealthy"):
                    continue
                r = restarts.setdefault(name, [])
                if len(r) < cfg["max_restarts"]:
                    actions.append(
                        {
                            "t": now,
                            "action": "restart",
                            "unit": name,
                            "why": info["verdict"],
                            "dry_run": dry,
                        }
                    )
                    notify(
                        cfg,
                        f"{host}: {name} unhealthy -> restarting",
                        f"{info['verdict']} (health {info['health_code']}), GPUs fine; restart {len(r) + 1}/{cfg['max_restarts']} per {cfg['restart_window_seconds'] // 60} min",
                        dry,
                    )
                    if not dry:
                        r.append(now)
                        rc, _, err = run([SYSTEMCTL, "restart", "--no-block", name])
                        if rc != 0:
                            escalate_reasons.append(
                                f"systemctl restart {name} failed: {err.strip()[:160]}"
                            )
                else:
                    escalate_reasons.append(
                        f"{name} still {info['verdict']} after {len(r)} restarts in the window"
                    )

    # units stopped on request: never restarted; one reminder page per stop, once it has stayed stopped long enough
    stopped_prev = state.get("stopped", {}) if state.get("boot_id") == boot_id else {}
    stopped = {}
    for name, info in units.items():
        if info["verdict"] != "stopped-on-request":
            continue
        rec = stopped_prev.get(name) or {
            "since": now - (info["inactive_for_s"] or 0),
            "reminded_at": None,
        }
        stopped[name] = rec
        if rec.get("reminded_at") is None and now - rec["since"] >= cfg["stopped_reminder_seconds"]:
            notify(
                cfg,
                f"{host}: {name} has been stopped for {round((now - rec['since']) / 60)} min",
                f"{name} was stopped on request (inactive, Result=success). The watchdog does not restart it. "
                f"Start it again with systemctl start {name} when the work is done, or disable it if it stays off.",
                dry,
                priority=3,
            )
            if not dry:
                rec["reminded_at"] = now

    escalate = bool(escalate_reasons)
    last_page = state.get("escalate_paged_at", 0)
    if escalate and (not state.get("escalate") or now - last_page >= cfg["remind_seconds"]):
        notify(
            cfg,
            f"{host}: GPU ESCALATION -- auto-repair exhausted, needs a human/agent",
            "\n".join(escalate_reasons) + f"\nstate: {STATE}",
            dry,
        )
        if not dry:
            last_page = now
    elif not escalate and state.get("escalate") and mode == "act":
        notify(
            cfg,
            f"{host}: GPU escalation cleared",
            "all cards present, all enabled units healthy",
            dry,
        )

    history = (state.get("actions", []) + [x for x in actions if not x["dry_run"]])[-50:]
    new_state = {
        "host": host,
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now)),
        "checked_epoch": now,
        "boot_id": boot_id,
        "uptime_s": round(uptime),
        "mode": mode,
        "dry_run": dry,
        "cards_expected": cfg["expected_cards"],
        "cards_seen": cards,
        "nvidia_smi_error": smi_err,
        "cards_missing": missing,
        "new_xids": watched,
        "last_xids": (state.get("last_xids", []) + watched)[-20:],
        "units": units,
        "prereq_units": prereqs,
        "gpu_fault_action": cfg["gpu_fault_action"],
        "gpu_fault": gpu_fault,
        "actions_this_tick": actions,
        "actions": history,
        "reboots": reboots,
        "restarts": restarts,
        "ran_this_boot": sorted(ran),
        "stopped": stopped,
        "reboot_budget": {
            "used": len(reboots),
            "max": cfg["max_reboots"],
            "window_s": cfg["reboot_window_seconds"],
        },
        "escalate": escalate,
        "escalate_reasons": escalate_reasons,
        "escalate_paged_at": last_page,
        "journal_cursor": cursor,
        "notify": notify_state(state.get("notify")),
    }
    print(
        json.dumps(
            {
                k: new_state[k]
                for k in (
                    "host",
                    "mode",
                    "dry_run",
                    "cards_seen",
                    "cards_missing",
                    "new_xids",
                    "gpu_fault",
                    "actions_this_tick",
                    "reboot_budget",
                    "escalate",
                    "escalate_reasons",
                )
            },
            default=str,
        )
    )
    print(
        "units: "
        + json.dumps(
            {
                k: {
                    kk: v[kk]
                    for kk in (
                        "active",
                        "sub",
                        "enabled",
                        "result",
                        "active_for_s",
                        "health_code",
                        "verdict",
                    )
                }
                for k, v in units.items()
            }
        )
    )
    if persist:
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        tmp = STATE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(new_state, f, indent=1, default=str)
        os.chmod(tmp, 0o644)
        os.replace(tmp, STATE)
    if persist and not dry and any(x["action"] == "reboot" for x in actions):
        time.sleep(3)  # let the page leave
        run([SYSTEMCTL, "reboot"])
        return 0
    if persist:
        # the read-only notify check (what the invariant asks) and the textfile; after the repair, so they never delay it
        report = check_notify_report(cfg)
        write_metrics(cfg, report["ok"], list(units), stopped, escalate, paused, dry, time.time())
    return 0


if __name__ == "__main__":
    sys.exit(main())
