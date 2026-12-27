#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: restore-drill
#   kind: job
#   purpose: Restore the latest backup of one guest (rotating, alternating the primary and the second copy) to scratch space, check the image and the application exports inside it, destroy the scratch and record pass or fail (ADR-0042 decision 3, ADR-0008 decision 2).
#   owner: platform
#   trigger: [role:restore_drill, timer:restore_drill/drill]
#   inputs: the config the role renders (--config) and its env file (the backup server's API token secret, its certificate fingerprint, the notifier token)
#   outputs: the records file (drills.json, with a guests and a services mapping), one notifier message per change of a guest's state
#   installs_to: /usr/local/sbin/hnx-restore-drill
#   exit:
#     "0": the drill verified
#     "1": the drill failed or did not verify (recorded; the teardown still ran)
#     "2": bad arguments, an unreadable config or nothing to drill
"""Managed by homelabnext (role restore_drill); local changes are overwritten.

Two ways in, one drill:

    hnx-restore-drill <guest id> <guest name>    the role's contract (one guest, the primary copy);
                                                 prints {"snapshot": ..., "verified": ...}
    hnx-restore-drill --config C rotate          the timer's: the most overdue guest, from the
                                                 copy that was drilled the longest ago

A drill is more than the backup product's checksum (ADR-0042 context: "the drill checks bytes,
not service"): the newest snapshot must exist, be younger than ``max_snapshot_age_h`` and carry a
passing verification; its image is restored into scratch space, attached read-only (a loop
device; the journal is never replayed), the root filesystem must be a guest (``etc/os-release``),
and every application export under ``var/backups`` or a module's data root must be fresh, internally consistent (the
sha256 listing matches every dump; a custom-format dump carries its header) and restorable: the
smallest dump is copied to scratch and compared again.  Teardown (unmount, detach, delete) is part
of the verdict: a drill that leaves scratch behind fails.  A record never carries dumped content."""

import argparse
import contextlib
import datetime
import fcntl
import glob
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

SCHEMA = "homelabnext.restore-drill/1"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
NAMESPACE = re.compile(r"^[A-Za-z0-9_-]*\Z")
GUEST_ID = re.compile(r"^(?:guest:)?[a-z0-9][a-z0-9-]*\Z")
LOOP = re.compile(r"^/dev/loop\d+\Z")
# a loop device's partition nodes appear, and a detach completes, a moment after losetup returns
DEVICE_WAIT_S = 15
DEVICE_POLL_S = 0.2


class Drill(Exception):
    """A verdict: the drill failed, with the reason that goes into the record."""


def now(ts=None):
    utc = datetime.timezone.utc  # noqa: UP017 - the host's own Python 3
    t = datetime.datetime.fromtimestamp(ts, utc) if ts is not None else datetime.datetime.now(utc)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(text):
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.UTC)


def load_env(path):
    out = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, _, v = line.partition("=")
                    out[k.strip()] = v.strip().strip("'\"")
    return out


def run(argv, env=None, check=True):
    proc = subprocess.run(argv, capture_output=True, text=True, env=env, check=False)
    if check and proc.returncode != 0:
        tail = (proc.stderr.strip().splitlines() or [""])[-1][:200]
        raise Drill(f"{os.path.basename(argv[0])} exited {proc.returncode}: {tail}")
    return proc


# ---------------------------------------------------------------- config and records
def load_config(path):
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    for key in (
        "client_cli",
        "authid",
        "stores",
        "namespace",
        "guests",
        "state_file",
        "scratch_dir",
    ):
        if key not in cfg:
            raise ValueError(f"config lacks {key!r}")
    if not cfg["stores"] or not cfg["guests"]:
        raise ValueError("config lists no store or no guest")
    for g in cfg["guests"]:
        if (
            not GUEST_ID.match(str(g.get("id", "")))
            or not NAME.match(str(g.get("name", "")))
            or not isinstance(g.get("vmid"), int)
            or not NAMESPACE.match(str(g.get("namespace", "")))
        ):
            raise ValueError(
                f"guest {g!r}: an id (guest:<name>), a plain name and a numeric vmid are required"
            )
    scratch = cfg["scratch_dir"]
    if (
        not scratch.startswith("/")
        or ".." in scratch.split("/")
        or len([p for p in scratch.split("/") if p]) < 2
    ):
        raise ValueError(
            f"scratch_dir {scratch!r} is not a normalised absolute path of two or more components"
        )
    cfg.setdefault("max_snapshot_age_h", 36)
    cfg.setdefault("max_export_age_h", 36)
    cfg.setdefault("interval_days", 30)
    cfg.setdefault("host", "localhost")
    cfg.setdefault("disk", "drive-scsi0.img")
    cfg.setdefault("min_free_gb", 0)
    return cfg


def load_records(path):
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        doc = {}
    doc.setdefault("guests", {})
    doc.setdefault("services", {})
    doc.setdefault("notified", {})
    doc.setdefault("runs", 0)
    return doc


def atomic_write(path, text):
    """Write text to path through a sibling temp file created at its final mode, then rename.
    A file that exists keeps its mode (the role sets who may read the records); a new one is 0600."""
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        mode = 0o600
    tmp = os.path.join(os.path.dirname(path), f".drills-{os.getpid()}-{os.urandom(4).hex()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def save_records(path, doc):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # a service drill writes this file too (services.<row>.service), under the same lock: what it
    # wrote since this run read the file is kept
    with open(path + ".lock", "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for name, entry in load_records(path)["services"].items():
            if isinstance(entry, dict) and "service" in entry:
                doc["services"].setdefault(name, {})["service"] = entry["service"]
        atomic_write(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")


# ---------------------------------------------------------------- the backup server
def client_env(cfg, secrets):
    env = dict(os.environ)
    env["PBS_PASSWORD"] = secrets.get("PBS_PASSWORD", env.get("PBS_PASSWORD", ""))
    if secrets.get("PBS_FINGERPRINT"):
        env["PBS_FINGERPRINT"] = secrets["PBS_FINGERPRINT"]
    return env


def client_cli(cfg):
    return cfg["client_cli"]


def namespace(cfg, guest):
    """The guest's own backup namespace (a guest on another node), else the config's."""
    return guest.get("namespace") or cfg["namespace"]


def repository(cfg, store):
    return f"{cfg['authid']}@{cfg['host']}:{store}"


def newest_snapshot(cfg, guest, store, env, at):
    out = run(
        [
            client_cli(cfg),
            "snapshot",
            "list",
            "--repository",
            repository(cfg, store),
            "--ns",
            namespace(cfg, guest),
            "--output-format",
            "json",
        ],
        env=env,
    ).stdout
    try:
        rows = json.loads(out)
    except ValueError as exc:
        raise Drill("the snapshot list is not JSON") from exc
    mine = [
        r
        for r in rows
        if r.get("backup-type") == "vm" and str(r.get("backup-id")) == str(guest["vmid"])
    ]
    if not mine:
        raise Drill(f"no snapshot of vm/{guest['vmid']} in {store}")
    snap = max(mine, key=lambda r: r["backup-time"])
    age_h = (at - snap["backup-time"]) / 3600
    if age_h > float(cfg["max_snapshot_age_h"]):
        raise Drill(
            f"newest snapshot of vm/{guest['vmid']} in {store} is {age_h:.0f} h old (limit {cfg['max_snapshot_age_h']})"
        )
    state = (snap.get("verification") or {}).get("state")
    if state != "ok":
        raise Drill(
            f"newest snapshot of vm/{guest['vmid']} in {store} is not verified (state {state!r})"
        )
    return f"vm/{guest['vmid']}/{now(snap['backup-time'])}", float(snap["backup-time"])


# ---------------------------------------------------------------- the checks inside the image
def sha256_of(path):
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


# Where a guest keeps an application's scheduled export: compose_app's default directory under var/backups,
# and each module's own data root (<data root>/export/db), where the modules put it.
EXPORT_ROOTS = ("var/backups", "var/lib/hnx-modules")
TEXT_CAP = 4 * 1024 * 1024  # a manifest or a listing is small; anything bigger is hostile
WALK_DEPTH = 12


def _open_dir(name, dir_fd=None):
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)


def open_regular(root, rel):
    """Open <root>/<rel> from the guest image without following a link in any component below
    root, without blocking on a FIFO, and refuse anything that is not a regular file (CWE-59/400)."""
    parts = [p for p in rel.split("/") if p]
    if not parts or ".." in parts:
        raise Drill(f"{rel!r}: not a path inside the image")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts[:-1]:
            nxt = _open_dir(part, fd)
            os.close(fd)
            fd = nxt
        out = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd
        )
    except OSError as exc:
        raise Drill(
            f"{rel}: cannot be opened as a plain file in the image ({exc.strerror})"
        ) from exc
    finally:
        os.close(fd)
    if not stat.S_ISREG(os.fstat(out).st_mode):
        os.close(out)
        raise Drill(f"{rel}: is not a regular file (link, FIFO or device): refused")
    return out


def read_text(root, rel, cap=TEXT_CAP):
    fd = open_regular(root, rel)
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(cap + 1)
    if len(data) > cap:
        raise Drill(f"{rel}: larger than {cap} bytes")
    return data.decode("utf-8")


def sha256_fd(fh):
    return hashlib.file_digest(fh, "sha256").hexdigest()


def _scan(dir_fd, rel, depth, out):
    """Collect <rel>/**/db/manifest.json below an already-open directory, never entering a link."""
    if depth > WALK_DEPTH:
        return
    with os.scandir(dir_fd) as it:
        entries = sorted(it, key=lambda e: e.name)
    for e in entries:
        try:
            if not e.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        sub = f"{rel}/{e.name}"
        try:
            sfd = _open_dir(e.name, dir_fd)
        except OSError:
            continue
        try:
            if e.name == "db":
                try:
                    if stat.S_ISREG(
                        os.stat("manifest.json", dir_fd=sfd, follow_symlinks=False).st_mode
                    ):
                        out.add(sub + "/manifest.json")
                except OSError:
                    pass
            _scan(sfd, sub, depth + 1, out)
        finally:
            os.close(sfd)


def find_exports(root):
    """Image-relative paths of every export manifest, found by a walk that never follows a link."""
    found = set()
    for top in EXPORT_ROOTS:
        # fd is closed on every path: one directory left open keeps the image mounted
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for part in top.split("/"):
                nxt = _open_dir(part, fd)
                os.close(fd)
                fd = nxt
        except OSError:
            pass  # the guest has no such directory
        else:
            _scan(fd, top, 0, found)
        finally:
            os.close(fd)
    return sorted(found)


def check_export(manifest_rel, cfg, scratch, at, root):
    """Verify one application's dump directory (manifest_rel is relative to root, the mounted image)."""
    manifest_path = manifest_rel
    base_rel = os.path.dirname(manifest_rel)
    meta = json.loads(read_text(root, manifest_rel))
    if not isinstance(meta, dict):
        raise Drill(f"{manifest_path}: not a manifest")
    app = str(meta.get("app", ""))
    if not NAME.match(app):
        raise Drill(f"{manifest_path}: no application name")
    age_h = (at - parse_ts(meta["created"]).timestamp()) / 3600
    if age_h > float(cfg["max_export_age_h"]):
        raise Drill(f"export of {app} is {age_h:.0f} h old (limit {cfg['max_export_age_h']})")
    stale = [s for s, j in (meta.get("jobs") or {}).items() if j.get("stale")]
    if stale:
        raise Drill(
            f"export of {app}: the last run failed for {', '.join(sorted(stale))} (stale dump)"
        )
    # `dumps` (what wrote each dump: digest, engine version, fingerprint, owner) is newer than the
    # manifest: an older one has none and is read as before; a present one must have its shape
    for svc, job in (meta.get("jobs") or {}).items():
        if "dumps" in job and not (
            isinstance(job["dumps"], dict)
            and all(isinstance(d, dict) for d in job["dumps"].values())
        ):
            raise Drill(f"export of {app}: the dump record of {svc} is malformed")
    entries = []
    for line in read_text(root, base_rel + "/listing.sha256").splitlines():
        digest, _, rel = line.partition("  ")
        if (
            not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not rel
            or rel.startswith("/")
            or ".." in rel.split("/")
        ):
            raise Drill(f"export of {app}: a malformed listing line")
        entries.append((digest, rel))
    if not entries:
        raise Drill(f"export of {app}: an empty listing")
    smallest = None
    for digest, rel in entries:
        path = f"{base_rel}/{rel}"
        with os.fdopen(open_regular(root, path), "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            if sha256_fd(fh) != digest:
                raise Drill(f"export of {app}: {rel} does not match its checksum")
            if rel.endswith(".dump"):
                fh.seek(0)
                if fh.read(5) != b"PGDMP":
                    raise Drill(f"export of {app}: {rel} is not a custom-format dump")
        if smallest is None or size < smallest[0]:
            smallest = (size, path, digest)
    # restore the smallest dump into scratch and compare once more (the copy is what a restore reads)
    copy = os.path.join(scratch, f"export-{app}")
    with os.fdopen(open_regular(root, smallest[1]), "rb") as src, open(copy, "wb") as dst:
        shutil.copyfileobj(src, dst)
    ok = sha256_of(copy) == smallest[2]
    os.unlink(copy)
    if not ok:
        raise Drill(f"export of {app}: the copy in scratch differs from the listing")
    return {
        "app": app,
        "created": meta["created"],
        "files": len(entries),
        "fingerprint_match": True,
    }


# ---------------------------------------------------------------- one guest
def partitions(loop):
    return sorted(glob.glob(loop + "p*"), key=lambda p: int(re.sub(r"\D", "", p[len(loop) :]) or 0))


def udev_settle():
    """Let udev finish its queue.  Best effort: the bounded poll that follows decides."""
    with contextlib.suppress(OSError):
        run(["udevadm", "settle", f"--timeout={int(DEVICE_WAIT_S)}"], check=False)


def wait_for(probe):
    """Poll probe until it answers something true or DEVICE_WAIT_S is over; return the last answer."""
    deadline = time.monotonic() + DEVICE_WAIT_S
    while True:
        answer = probe()
        if answer or time.monotonic() >= deadline:
            return answer
        time.sleep(DEVICE_POLL_S)


def detached(loop):
    return not os.path.exists(loop) or run(["losetup", loop], check=False).returncode != 0


def drill_guest(cfg, guest, store, secrets, at=None):
    """Run one drill; return (record, services).  Raises Drill on a failed verdict after teardown."""
    at = time.time() if at is None else at
    env = client_env(cfg, secrets)
    started = time.monotonic()
    # an export's age counts to the backup that holds it, not to now: the snapshot's own age has
    # its limit above, and a daily export in a day-old snapshot is not a dump that stopped running
    snapshot, backup_at = newest_snapshot(cfg, guest, store, env, at)
    os.makedirs(cfg["scratch_dir"], exist_ok=True)
    if (
        cfg["min_free_gb"]
        and shutil.disk_usage(cfg["scratch_dir"]).free < int(cfg["min_free_gb"]) * 1024**3
    ):
        raise Drill(f"scratch space has less than {cfg['min_free_gb']} GiB free")
    work = tempfile.mkdtemp(prefix="drill-", dir=cfg["scratch_dir"])
    loop = mnt = None
    # true from a successful mount until a successful umount: teardown goes by this record, not only
    # by asking the kernel afterwards (os.path.ismount answered "not a mount point" for a live mount
    # on one guest, so its umount was skipped and the loop and scratch were left behind)
    mount_live = False
    problems = []
    services = {}
    try:
        image = os.path.join(work, "disk.img")
        disk = guest.get("disk") or cfg["disk"]
        run(
            [
                client_cli(cfg),
                "restore",
                snapshot,
                disk,
                image,
                "--repository",
                repository(cfg, store),
                "--ns",
                namespace(cfg, guest),
            ],
            env=env,
        )
        out = run(
            ["losetup", "--find", "--show", "--read-only", "--partscan", image]
        ).stdout.strip()
        if not LOOP.match(out):
            raise Drill(f"losetup answered {out!r}")
        loop = out
        mnt = os.path.join(work, "mnt")
        os.mkdir(mnt)
        mounted = False
        udev_settle()
        parts = wait_for(lambda: partitions(loop))
        # the whole device only for an image with no partition table: none showed up in the wait
        for part in parts or [loop]:
            if (
                run(
                    ["mount", "-o", "ro,noload,nodev,nosuid,noexec", part, mnt], check=False
                ).returncode
                == 0
            ):
                mount_live = True
                if os.path.exists(os.path.join(mnt, "etc/os-release")):
                    mounted = True
                    break
                if run(["umount", mnt], check=False).returncode == 0:
                    mount_live = False
        if not mounted:
            why = "no partition of the restored image is a root filesystem (etc/os-release)"
            if not parts:
                why += f"; no partition node of {loop} appeared within {DEVICE_WAIT_S} s"
            raise Drill(why)
        exports = find_exports(mnt)
        if guest.get("expect_export") and not exports:
            raise Drill(
                "the guest should carry an application export (under var/backups or a module's data root) and has none"
            )
        for mf in exports:
            try:
                rec = check_export(mf, cfg, work, backup_at, mnt)
                services[rec["app"]] = {
                    "kind": "export",
                    "source": "export",
                    "snapshot": snapshot,
                    "verified": True,
                    "fingerprint_match": rec["fingerprint_match"],
                    "export_created": rec["created"],
                    "files": rec["files"],
                }
            except (Drill, OSError, ValueError, KeyError) as exc:
                problems.append(str(exc))
    except Drill as exc:
        problems.append(str(exc))
    finally:
        for argv in (
            ["umount", mnt] if mnt and (mount_live or os.path.ismount(mnt)) else None,
            ["losetup", "--detach", loop] if loop else None,
        ):
            if argv:
                try:
                    run(argv)
                except Drill as exc:
                    problems.append(f"teardown failed: {exc}")
        shutil.rmtree(work, ignore_errors=True)
        if os.path.exists(work):
            problems.append("teardown failed: scratch space is still there")
        if loop:
            udev_settle()
            if not wait_for(lambda: detached(loop)):
                problems.append(f"teardown failed: {loop} is still attached")
    if problems:
        raise Drill("; ".join(problems))
    return {
        "kind": "image",
        "snapshot": snapshot,
        "store": store,
        "verified": True,
        "duration_s": round(time.monotonic() - started),
        "exports": sorted(services),
    }, services


# ---------------------------------------------------------------- records, choice, alerts
def due_order(cfg, records):
    """Never verified first, then the oldest.  A guest that failed in the latest run goes last once, so
    one that keeps failing is tried every second run and the others still get their turn."""
    rows = records["guests"]
    latest = max(
        (row.get(k) or "" for row in rows.values() for k in ("last_verified", "last_failure")),
        default="",
    )

    def key(g):
        row = rows.get(g["id"], {})
        just_failed = bool(latest) and row.get("last_failure") == latest
        return just_failed, row.get("last_verified") or ""

    return sorted(cfg["guests"], key=lambda g: (key(g), g["id"]))


def apply_result(records, guest, store, result, services, failure, at_text):
    row = dict(records["guests"].get(guest["id"], {}))
    row["name"] = guest["name"]
    if failure is None:
        row.update(
            {
                "last_verified": at_text,
                "snapshot": result["snapshot"],
                "store": store,
                "duration_s": result["duration_s"],
            }
        )
        row.pop("failure", None)
        row.pop("last_failure", None)
        for app, rec in services.items():
            prev = dict(records["services"].get(app, {}))
            prev.update(rec)
            prev["last_verified"] = at_text
            prev["guest"] = guest["id"]
            records["services"][app] = prev
    else:
        row.update({"last_failure": at_text, "failure": failure[:400], "store": store})
    records["guests"][guest["id"]] = row


def notify(cfg, secrets, title, message, priority=None):
    cfg_n = cfg.get("notify") or {}
    if not cfg_n.get("url") or not cfg_n.get("topic"):
        return
    req = urllib.request.Request(
        cfg_n["url"].rstrip("/") + "/" + cfg_n["topic"], data=message.encode(), method="POST"
    )
    req.add_header("Title", title)
    if priority:
        req.add_header("Priority", str(priority))
    token = secrets.get("NOTIFY_TOKEN")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        urllib.request.urlopen(req, timeout=15).read()
    except OSError as exc:
        print(f"hnx-restore-drill: the notifier did not answer: {exc}", file=sys.stderr)


def settle(cfg, secrets, records, guest, failure):
    state = "ok" if failure is None else "fail"
    if records["notified"].get(guest["id"], "ok") != state:
        if failure is None:
            notify(
                cfg,
                secrets,
                f"restore drill recovered: {guest['name']}",
                "The restore drill of this guest verified again.",
                priority=2,  # good news: shown, without a sound
            )
        else:
            notify(cfg, secrets, f"restore drill FAILED: {guest['name']}", failure[:400])
    records["notified"][guest["id"]] = state


def one(cfg, guest, store, secrets, records, at):
    at_text = now(at)
    failure = result = None
    services = {}
    try:
        result, services = drill_guest(cfg, guest, store, secrets, at)
    except (Drill, OSError, ValueError) as exc:
        failure = str(exc) or exc.__class__.__name__
    apply_result(records, guest, store, result, services, failure, at_text)
    records["runs"] = int(records.get("runs", 0)) + 1
    settle(cfg, secrets, records, guest, failure)
    return result, failure


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="/etc/hnx/restore-drill.json")
    ap.add_argument("--at", type=float, help="the evaluation time (epoch seconds), for a replay")
    ap.add_argument("args", nargs="*", help="rotate, or: <guest id> <guest name>")
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"hnx-restore-drill: {exc}", file=sys.stderr)
        return 2
    secrets = load_env(cfg.get("env_file"))
    at = time.time() if args.at is None else args.at
    records = load_records(cfg["state_file"])
    if args.args == ["rotate"]:
        guest = due_order(cfg, records)[0]
        store = cfg["stores"][int(records.get("runs", 0)) % len(cfg["stores"])]
    elif len(args.args) == 2:
        found = [g for g in cfg["guests"] if g["id"] == args.args[0]]
        if not found:
            print(
                f"hnx-restore-drill: guest {args.args[0]!r} is not in the config", file=sys.stderr
            )
            return 2
        guest, store = found[0], cfg["stores"][0]
    else:
        print("hnx-restore-drill: say `rotate` or `<guest id> <guest name>`", file=sys.stderr)
        return 2
    result, failure = one(cfg, guest, store, secrets, records, at)
    save_records(cfg["state_file"], records)
    doc = {"schema": SCHEMA, "guest": guest["id"], "store": store, "verified": failure is None}
    if result:
        doc["snapshot"] = result["snapshot"]
    if failure:
        doc["failure"] = failure[:400]
    print(json.dumps(doc, sort_keys=True))
    return 0 if failure is None else 1


if __name__ == "__main__":
    # systemd stops a unit with SIGTERM: turn it into an exit so teardown (umount, losetup -d) runs
    signal.signal(signal.SIGTERM, lambda _sig, _frame: sys.exit(143))
    sys.exit(main())
