#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: thermal-guard
#   kind: job
#   purpose: Watch a hypervisor's temperatures every 15 seconds (CPU, NVMe, GPU, board controller) and answer an overheat in graduated, configurable steps (warn, cool, shed, halt); dry-run unless enforcement is switched on.
#   owner: platform
#   trigger: [timer:thermal_guard/hnx-thermal-guard, role:thermal_guard]
#   inputs: the role's JSON configuration, the previous state file, and the read-only output of the sensor sources (hwmon sysfs, the board tool, the GPU tool)
#   outputs: the state file, an append-only audit log, a node-exporter textfile, and notify messages on a change of stage
#   installs_to: /usr/local/libexec/homelabnext/hnx-thermal-guard
#   exit:
#     "0": one cycle ran (readings taken, state written, any due action taken or, in dry-run, only logged)
#     "2": the configuration could not be read or the state directory could not be written
"""Managed by homelabnext (role thermal_guard, control thermal-guard); local changes are overwritten.

A run is ``cycles_per_run`` CYCLES ``cycle_seconds`` apart (the role: a timer every minute, four
cycles 15 s apart; the schedule page reads calendars down to the minute).  The state file carries
everything between cycles, so a crash or a restart loses nothing.

The ladder (each source has its own thresholds; the host's stage is the highest any source asks for)::

    0 ok     1 warn   notify only
             2 cool   fans up and GPU power cap down (the two commands/values are configuration)
             3 shed   stop the configured guests, one per cycle, while still hot
             4 halt   stop the configured guests, then (only if halt_host) power the host off

Safety properties (each is tested):
  * No single reading acts: a stage needs ``consecutive`` cycles at or over its line.
  * Hysteresis: a stage is held until the reading is ``clear_margin`` under its line for
    ``clear_cycles`` cycles, so a reading hovering on a line does not flap.
  * Dead sensor fail-safe: a source with no valid reading for ``dead_cycles`` cycles is alerted
    (once); after ``dead_treated_after_cycles`` it counts as ``dead_treated_as`` (default cool).
    A source that is simply not on this host (``required`` false: no GPU tool, no such sensor
    device) is ABSENT, not dead.
  * Nothing that kills load is built in: the guests to stop (``shed_guests``, ``halt_guests``)
    and ``halt_host`` are configuration and default to nothing.  The only guest command this
    script can issue is ``qm shutdown`` (a graceful stop); it never reboots or resets a guest.
  * ``enforce`` false (the default) logs and notifies exactly as it would act, and changes nothing.
  * Every action, taken or not, is one line in the audit log (``audit.jsonl``) and in the journal.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

LEVELS = ("ok", "warn", "cool", "shed", "halt")
TIMEOUT = 20


# ------------------------------------------------------------------------------ helpers


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def run(argv, timeout=TIMEOUT):
    """-> (returncode, stdout).  Raises FileNotFoundError when the command is not installed,
    RuntimeError on a timeout.  Never a shell."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{argv[0]}: timed out") from None
    return r.returncode, r.stdout


def valid_temp(v):
    """A 0 or a 200 is a sensor fault, not a temperature."""
    return v is not None and 1.0 < v < 150.0


def slurp(path):
    with open(path) as f:
        return f.read()


def num(s):
    try:
        return float(s)
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------------------ sensor sources
# Each reader -> (status, value, detail): status "ok" (value is the hottest valid reading),
# "absent" (the source is not on this host) or "dead" (it is there and gave nothing usable).


def read_hwmon(cfg, chip, labels=None):
    base = cfg["hwmon_dir"]
    if not os.path.isdir(base):
        return "absent", None, f"no {base}"
    found, vals = False, []
    for dev in sorted(glob.glob(os.path.join(base, "hwmon*"))):
        try:
            name = slurp(os.path.join(dev, "name")).strip()
        except OSError:
            continue
        if name != chip:
            continue
        found = True
        for inp in sorted(glob.glob(os.path.join(dev, "temp*_input"))):
            lab_file = inp.replace("_input", "_label")
            try:
                label = slurp(lab_file).strip()
            except OSError:
                label = None
            # matched by label when the caller names labels (a CPU: Tctl and Tccd*), else every
            # input of the chip; never a sweep of unrelated chips (a NIC PHY runs hot legitimately)
            if labels is not None and not (label and any(re.fullmatch(p, label) for p in labels)):
                continue
            try:
                v = int(slurp(inp).strip()) / 1000.0
            except (OSError, ValueError):
                continue
            if valid_temp(v):
                vals.append(v)
    if not found:
        return "absent", None, f"no {chip} hwmon device"
    if not vals:
        return "dead", None, f"{chip} present, no valid reading"
    return "ok", max(vals), f"{len(vals)} reading(s)"


def read_cpu(cfg, src):
    return read_hwmon(
        cfg, src.get("chip", "k10temp"), src.get("labels", ["Tctl", r"Tccd\d*", r"Tdie"])
    )


def read_nvme(cfg, src):
    return read_hwmon(cfg, src.get("chip", "nvme"), src.get("labels", ["Composite"]))


def read_gpu(cfg, src):
    try:
        rc, out = run(
            [
                cfg["nvidia_smi_cli"],
                "--query-gpu=index,temperature.gpu,temperature.memory,pci.bus_id,serial",
                "--format=csv,noheader,nounits",
            ]
        )
    except FileNotFoundError:
        return "absent", None, "no GPU tool on this host"
    except RuntimeError as e:
        return "dead", None, str(e)
    vals, per, label = [], {}, {}
    for line in out.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 2 and parts[0].isdigit():
            v = num(parts[1])
            if valid_temp(v):
                vals.append(v)
                per[parts[0]] = v
                # Which card: bus id (short form) and serial tail, plus memory (HBM) temperature,
                # when the tool reports them; a page must say which card, not just "gpu".
                bits = [f"card {parts[0]}"]
                if len(parts) >= 4 and parts[3] and "N/A" not in parts[3]:
                    bits.append(
                        parts[3].split(":", 1)[-1] if parts[3].count(":") >= 2 else parts[3]
                    )
                if len(parts) >= 5 and parts[4] and "N/A" not in parts[4]:
                    bits.append(f"sn ...{parts[4][-4:]}")
                mem = num(parts[2]) if len(parts) >= 3 else None
                if valid_temp(mem):
                    bits.append(f"mem {mem:g}C")
                label[parts[0]] = " ".join(bits)
    expected = int(src.get("expected_count", 0) or 0)
    detail = (
        "gpus " + ",".join(f"{k}={v:g}" for k, v in sorted(per.items())) if per else "no GPU listed"
    )
    if per:
        hot = max(per, key=per.get)
        detail = f"hottest {label[hot]}; " + detail
    if expected and len(per) < expected:
        detail += f"; {len(per)} of {expected} expected GPUs readable"
    if rc != 0 and not vals:
        return "dead", None, f"GPU tool exit {rc}"
    if not vals:
        return "dead", None, detail
    return "ok", max(vals), detail


def read_bmc(cfg, src):
    try:
        rc, out = run([cfg["ipmitool_cli"], "sdr", "type", "Temperature"])
    except FileNotFoundError:
        return "absent", None, "no board tool on this host"
    except RuntimeError as e:
        return "dead", None, str(e)
    pats = src.get("match", [".*"])
    vals, hot = [], ("", 0.0)
    for line in out.splitlines():
        f = [p.strip() for p in line.split("|")]
        if len(f) < 5 or "degrees C" not in f[4]:
            continue
        if not any(re.fullmatch(p, f[0]) for p in pats):
            continue
        v = num(f[4].split()[0])
        if valid_temp(v):
            vals.append(v)
            if v >= hot[1]:
                hot = (f[0], v)
    if rc != 0 and not vals:
        return "dead", None, f"board tool exit {rc}"
    if not vals:
        return "dead", None, "no matching sensor had a reading"
    return "ok", max(vals), f"hottest {hot[0]}={hot[1]:g}"


READERS = {"cpu": read_cpu, "nvme": read_nvme, "gpu": read_gpu, "bmc": read_bmc}


# ------------------------------------------------------------------------------ outputs


class Ctx:
    def __init__(self, cfg, state_dir):
        self.cfg = cfg
        self.state_dir = state_dir
        self.enforce = bool(cfg.get("enforce", False))
        self.send_error = None

    def audit(self, event, **kw):
        rec = {"@timestamp": now_iso(), "event": event, "enforce": self.enforce, **kw}
        line = json.dumps(rec, sort_keys=True)
        print(line, flush=True)
        try:
            with open(os.path.join(self.state_dir, "audit.jsonl"), "a") as f:
                f.write(line + "\n")
        except OSError as e:
            print(f"[!] cannot write the audit log: {e}", file=sys.stderr)

    def notify(self, title, message, priority=None, tags="thermometer"):
        n = self.cfg.get("notify", {})
        if n.get("mode", "none") != "notify":
            return
        # Every message names its host at the start of the body: "gpu 80C" with no host is useless
        # when several nodes page the same topic (operator, 2026-12-04). The host goes in the BODY,
        # not the title: the title must stay constant (no digits, no per-node words) so ntfy clients
        # can group and so test_alert_titles_are_constant_with_the_temperature_in_the_body holds.
        # Config "host" overrides the short hostname.
        host = self.cfg.get("host") or socket.gethostname().split(".")[0]
        message = f"{host}: {message}"
        body = {
            "topic": n["topic"],
            "title": title,
            "message": message,
            "priority": int(priority or n.get("priority", 4)),
            "tags": [t for t in tags.split(",") if t],
        }
        headers = {"Content-Type": "application/json"}
        token = ""
        if n.get("token_file"):
            try:
                token = slurp(n["token_file"]).strip()
                headers["Authorization"] = f"Bearer {token}"
            except OSError as e:
                self.send_error = f"token file: {type(e).__name__}"
        try:
            req = urllib.request.Request(
                n["url"], data=json.dumps(body).encode(), method="POST", headers=headers
            )
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                req, timeout=10
            ).read()
            self.send_error = None
        except Exception as e:  # loud in the journal and in health, never fatal to the guard
            text = f"{type(e).__name__}: {e}"
            self.send_error = (text.replace(token, "[token]") if token else text)[:200]
            print(f"[!] notify failed: {self.send_error}", file=sys.stderr, flush=True)
        self.audit("notify", title=title, ok=self.send_error is None)

    def act(self, action, argv, **kw):
        """Run (enforce) or only log (dry-run) one state-changing command."""
        if any(
            a in ("reboot", "reset") for a in argv
        ):  # belt and braces: no code path asks for these
            self.audit("refused", action=action, argv=argv)
            return False
        if not self.enforce:
            self.audit("action", action=action, argv=argv, dry_run=True, **kw)
            return True
        try:
            rc, _out = run(argv, timeout=int(kw.get("timeout", 90)))
            self.audit(
                "action",
                action=action,
                argv=argv,
                dry_run=False,
                rc=rc,
                **{k: v for k, v in kw.items() if k != "timeout"},
            )
            return rc == 0
        except (FileNotFoundError, RuntimeError) as e:
            self.audit("action", action=action, argv=argv, dry_run=False, error=str(e)[:200])
            return False


# ------------------------------------------------------------------------------ the cycle


def load_state(path):
    try:
        st = json.loads(slurp(path))
        if isinstance(st, dict):
            return st
    except (OSError, ValueError):
        pass
    return {}


def fresh(st):
    st.setdefault("level", 0)
    st.setdefault("streak", {str(i): 0 for i in (1, 2, 3, 4)})
    st.setdefault("clear_streak", 0)
    st.setdefault("dead", {})
    st.setdefault("dead_alerted", [])
    st.setdefault("cool_applied", False)
    st.setdefault("cycles_at_level", 0)
    return st


def source_level(src, value, current):
    """The stage one reading asks for.  A stage at or under the host's current one is held until
    the reading is clear_margin below its line (the hysteresis)."""
    margin = float(src.get("_margin", 3.0))
    lvl = 0
    for i, name in enumerate(LEVELS[1:], start=1):
        thr = src["thresholds"].get(name)
        if thr is None:
            continue
        eff = thr - margin if i <= current else thr
        if value >= eff:
            lvl = i
    return lvl


def running_guests(cfg):
    try:
        _rc, out = run([cfg["qm_cli"], "list"])
    except (FileNotFoundError, RuntimeError):
        return None
    ids = []
    for line in out.splitlines()[1:]:
        p = line.split()
        if len(p) >= 3 and p[2] == "running" and p[0].isdigit():
            ids.append(int(p[0]))
    return ids


def stop_guest(ctx, vmid, timeout):
    # graceful stop only: never reboot, never reset (a GPU guest must not be power-cycled on a hot host)
    return ctx.act(
        "guest-shutdown",
        [ctx.cfg["qm_cli"], "shutdown", str(vmid), "--timeout", str(timeout)],
        vmid=vmid,
        timeout=timeout + 15,
    )


def apply_cool(ctx):
    c = ctx.cfg.get("cool", {})
    if c.get("fan_boost_cmd"):
        ctx.act("fan-boost", list(c["fan_boost_cmd"]))
    else:
        ctx.audit("action", action="fan-boost", skipped="no fan_boost_cmd configured")
    cap = c.get("gpu_power_cap_watts")
    if cap:
        ctx.act("gpu-power-cap", [ctx.cfg["nvidia_smi_cli"], "-pl", str(int(cap))], watts=int(cap))


def restore_cool(ctx):
    c = ctx.cfg.get("cool", {})
    if c.get("fan_restore_cmd"):
        ctx.act("fan-restore", list(c["fan_restore_cmd"]))
    cap = c.get("gpu_power_cap_restore_watts")
    if cap and c.get("gpu_power_cap_watts"):
        ctx.act(
            "gpu-power-cap-restore",
            [ctx.cfg["nvidia_smi_cli"], "-pl", str(int(cap))],
            watts=int(cap),
        )


def cycle(cfg, state_dir):
    ctx = Ctx(cfg, state_dir)
    spath = os.path.join(state_dir, "state.json")
    st = fresh(load_state(spath))
    consecutive = int(cfg.get("consecutive", 3))
    clear_cycles = int(cfg.get("clear_cycles", 6))
    dead_cycles = int(cfg.get("dead_cycles", 8))
    dead_after = int(cfg.get("dead_treated_after_cycles", 40))
    dead_as = LEVELS.index(cfg.get("dead_treated_as", "cool"))
    margin = float(cfg.get("clear_margin", 3.0))
    prev = int(st["level"])

    readings, raw, why = {}, 0, []
    for src in cfg["sources"]:
        name = src["name"]
        s = dict(src, _margin=margin)
        status, value, detail = READERS[src["kind"]](cfg, s)
        if status == "absent" and src.get("required", False):
            status = "dead"
        if status == "ok":
            if st["dead"].pop(name, None) is not None and name in st["dead_alerted"]:
                st["dead_alerted"].remove(name)
                ctx.audit("sensor-back", source=name, temp=value)
                ctx.notify("[THERMAL] sensor back", f"{name} reads again ({value:g}C).", priority=3)
            lvl = source_level(s, value, prev)
            readings[name] = {"status": "ok", "temp": value, "level": LEVELS[lvl], "detail": detail}
            if lvl:
                hot = (
                    detail.split("hottest ", 1)[1].split(";", 1)[0] if "hottest " in detail else ""
                )
                why.append(f"{name} {value:g}C ({hot})" if hot else f"{name} {value:g}C")
        elif status == "absent":
            readings[name] = {"status": "absent", "detail": detail}
            continue
        else:
            n = st["dead"].get(name, 0) + 1
            st["dead"][name] = n
            lvl = 0
            if n >= dead_cycles and name not in st["dead_alerted"]:
                st["dead_alerted"].append(name)
                ctx.audit("sensor-dead", source=name, cycles=n, detail=detail)
                ctx.notify(
                    "[THERMAL] sensor dead",
                    f"{name}: no valid reading for {n} cycles ({detail}). "
                    f"Treated as {cfg.get('dead_treated_as', 'cool')} after {dead_after} cycles.",
                    priority=4,
                )
            if n >= dead_after:
                lvl = dead_as
                why.append(f"{name} dead x{n}")
            readings[name] = {"status": "dead", "cycles": n, "level": LEVELS[lvl], "detail": detail}
        raw = max(raw, lvl)

    # raise: a stage needs `consecutive` cycles at or over its line
    for i in (1, 2, 3, 4):
        st["streak"][str(i)] = st["streak"][str(i)] + 1 if raw >= i else 0
    new = prev
    for i in (4, 3, 2, 1):
        if i > prev and st["streak"][str(i)] >= consecutive:
            new = i
            break
    if new == prev and raw < prev:
        st["clear_streak"] += 1
        if st["clear_streak"] >= clear_cycles:
            new = raw
    elif new == prev:
        st["clear_streak"] = 0
    if new != prev:
        st["clear_streak"] = 0
        st["cycles_at_level"] = 0
    else:
        st["cycles_at_level"] += 1

    summary = "; ".join(why) or "all sources normal"
    if new > prev:
        for lvl in range(prev + 1, new + 1):
            transition_up(ctx, st, lvl, summary)
    elif new < prev:
        ctx.audit("stage-down", frm=LEVELS[prev], to=LEVELS[new], summary=summary)
        if new < 2 and st["cool_applied"]:
            restore_cool(ctx)
            st["cool_applied"] = False
        ctx.notify("[THERMAL] recovered", f"Back to {LEVELS[new]} ({summary}).", priority=3)
    st["level"] = new

    # shedding continues, one guest per cycle, only while still hot now (not merely held)
    if new >= 3 and raw >= 3 and cfg.get("shed_guests"):
        shed_step(
            ctx,
            cfg["shed_guests"],
            int(cfg.get("shed_per_cycle", 1)),
            int(cfg.get("guest_stop_timeout", 60)),
        )

    st["readings"] = readings
    st["last_run"] = now_iso()
    st["enforce"] = ctx.enforce
    write_json(spath, st)
    write_metrics(cfg, readings, new, ctx.enforce)
    write_json(
        os.path.join(state_dir, "send-status.json"),
        {"time": now_iso(), "ok": ctx.send_error is None, "error": ctx.send_error or ""},
    )
    ctx.audit("cycle", level=LEVELS[new], raw=LEVELS[raw], summary=summary)
    return 0


def transition_up(ctx, st, lvl, summary):
    cfg = ctx.cfg
    name = LEVELS[lvl]
    mode = "ENFORCING" if ctx.enforce else "DRY-RUN (nothing is changed)"
    ctx.audit("stage-up", to=name, summary=summary)
    if lvl == 1:
        ctx.notify("[THERMAL] warning", f"{summary}. Cool at the next line. {mode}", priority=4)
    elif lvl == 2:
        ctx.notify(
            "[THERMAL] cooling",
            f"{summary}. Fans up, GPU power cap down. {mode}",
            priority=4,
            tags="fire",
        )
        apply_cool(ctx)
        st["cool_applied"] = ctx.enforce
    elif lvl == 3:
        guests = cfg.get("shed_guests", [])
        ctx.notify(
            "[THERMAL] shedding load",
            f"{summary}. Stopping, in order: {guests or 'nothing configured'}. {mode}",
            priority=5,
            tags="fire,rotating_light",
        )
    elif lvl == 4:
        guests = cfg.get("halt_guests", [])
        ctx.notify(
            "[THERMAL] halt",
            f"{summary}. Stopping {guests or 'no guests'}; host power-off "
            f"{'ON' if cfg.get('halt_host') else 'not enabled'}. {mode}",
            priority=5,
            tags="skull,rotating_light",
        )
        halt_step(ctx, guests, int(cfg.get("halt_guest_timeout", 30)))


def shed_step(ctx, order, per_cycle, timeout):
    live = running_guests(ctx.cfg)
    if live is None:
        ctx.audit("action", action="guest-list", error="could not list guests")
        return
    targets = [v for v in order if v in live][: max(1, per_cycle)]
    if not targets:
        ctx.audit("shed-idle", note="no configured guest is running")
    for vmid in targets:
        stop_guest(ctx, vmid, timeout)


def halt_step(ctx, guests, timeout):
    live = running_guests(ctx.cfg)
    for vmid in guests:
        if live is None or vmid in live:
            stop_guest(ctx, vmid, timeout)
    if ctx.cfg.get("halt_host", False):
        ctx.act("host-poweroff", [ctx.cfg["shutdown_cli"], "-h", "now", "thermal emergency"])
    else:
        ctx.audit("action", action="host-poweroff", skipped="halt_host is off")


def write_json(path, doc):
    tmp = f"{path}.tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
        os.replace(tmp, path)
    except OSError as e:
        print(f"[!] cannot write {path}: {e}", file=sys.stderr)


def write_metrics(cfg, readings, level, enforce):
    d = cfg.get("textfile_dir")
    if not d or not os.path.isdir(d):
        return
    lines = [
        "# TYPE hnx_thermal_guard_level gauge",
        f"hnx_thermal_guard_level {level}",
        "# TYPE hnx_thermal_guard_enforcing gauge",
        f"hnx_thermal_guard_enforcing {int(enforce)}",
        "# TYPE hnx_thermal_guard_last_run_timestamp_seconds gauge",
        f"hnx_thermal_guard_last_run_timestamp_seconds {int(time.time())}",
        "# TYPE hnx_thermal_guard_sensor_up gauge",
        "# TYPE hnx_thermal_guard_temperature_celsius gauge",
    ]
    for name, r in readings.items():
        if r["status"] == "absent":
            continue
        lines.append(
            f'hnx_thermal_guard_sensor_up{{source="{name}"}} {1 if r["status"] == "ok" else 0}'
        )
        if r["status"] == "ok":
            lines.append(f'hnx_thermal_guard_temperature_celsius{{source="{name}"}} {r["temp"]:g}')
    tmp = os.path.join(d, ".thermal_guard.prom.tmp")
    try:
        with open(tmp, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, os.path.join(d, "thermal_guard.prom"))
    except OSError as e:
        print(f"[!] cannot write the textfile: {e}", file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", required=True)
    ap.add_argument(
        "--test", action="store_true", help="send one test message through the notify path and exit"
    )
    a = ap.parse_args(argv)
    try:
        cfg = json.loads(slurp(a.config))
        state_dir = cfg["state_dir"]
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        for s in cfg["sources"]:
            READERS[s["kind"]]
            s["thresholds"]
    except (OSError, ValueError, KeyError) as e:
        print(f"thermal-guard: bad configuration: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    if a.test:
        ctx = Ctx(cfg, state_dir)
        ctx.notify("[THERMAL] test", "thermal guard test message (no action taken).", priority=2)
        return 0 if ctx.send_error is None else 1
    n = max(1, int(cfg.get("cycles_per_run", 1)))
    pause = float(cfg.get("cycle_seconds", 15))
    try:
        for i in range(n):
            if i:
                time.sleep(pause)
            cycle(cfg, state_dir)
    except OSError as e:
        print(f"thermal-guard: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
