#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: hnx-raptor
#   kind: tool
#   purpose: Operator-started wrapper that runs the RAPTOR self-assessment framework only against targets on the site's allowlist, writes each run's report with a JSON summary record, and exports the results as an object tree.
#   owner: operator
#   trigger: [role:raptor]
#   inputs: a target spec (repo:<absolute path>, repo:<https git url> or host:<lab-owned name>), the role's config file (the allowlist, paths, mode) and the gateway env file
#   outputs: results/<run id>/ (the report tree and summary.json), one line per run in results/index.jsonl, and export snapshots (files and listing.jsonl)
#   exit:
#     "0": done (a run that ended succeeded, a target that is on the allowlist, an export written)
#     "1": the run ended failed or timed-out
#     "2": a refusal (a target not on the allowlist or not in a known form, an unusable config or env file, a snapshot that fails its checks)
#     "3": run by the wrong user
"""The operator-started wrapper for the RAPTOR self-assessment framework (modules/raptor README).

    hnx-raptor list                  the allowlist (empty: nothing is runnable)
    hnx-raptor check <target-spec>   exit 0 if the target is on the allowlist, 2 if not; runs nothing
    hnx-raptor run <target-spec>     run one assessment of an allowlisted target, as the service user
    hnx-raptor runs                  the summary lines of past runs
    hnx-raptor export <dest>         write an object-tree snapshot of the results directory (any user)
    hnx-raptor restore <snapshot>    check a snapshot, then add its files to the results (never overwrites)

A target spec is one of ``repo:<absolute path>``, ``repo:<https git url>`` or ``host:<name>``. It is
canonicalised and must equal an allowlist entry; anything else is refused before any file is
written or process started. There is no timer: a run exists only because an operator started it.
The child process gets a minimal environment; the gateway env file (a 0600 file of exactly the
gateway base URL and per-principal key) is read only for a mode that calls a model, and no other
credential variable is ever passed on. Standard library only: it runs on a guest with no repository
checkout.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import urllib.parse

CONFIG_ENV = "HNX_RAPTOR_CONFIG"
DEFAULT_CONFIG = "/etc/hnx-raptor/config.json"
ENV_KEYS = {"HNX_GATEWAY_BASE_URL", "HNX_GATEWAY_KEY", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY"}
HOST_RE = re.compile(
    r"^(?=.{1,253}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
PATH_RE = re.compile(r"^(/[A-Za-z0-9_.@+-]+)+\Z")
URL_RE = re.compile(r"^https://[a-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9_.@+~-]+)+\Z")
CHUNK = 1 << 20


class Refused(Exception):
    """A request the wrapper declines; the message is the reason."""


def canonical(spec: str) -> str:
    """The one form of a target spec, or Refused. No network or filesystem access."""
    if not isinstance(spec, str) or spec != spec.strip() or not spec.isprintable() or " " in spec:
        raise Refused("a target spec is one printable token with no space")
    kind, sep, rest = spec.partition(":")
    if not sep or not rest:
        raise Refused("a target spec is repo:<absolute path>, repo:<https url> or host:<name>")
    if kind == "host":
        name = rest.lower().rstrip(".")
        if not HOST_RE.match(name) or name.replace(".", "").isdigit():
            raise Refused("a host target is a lab-owned DNS name (no address, no port, no path)")
        return f"host:{name}"
    if kind != "repo":
        raise Refused("a target spec starts with repo: or host:")
    if rest.startswith("/"):
        if ".." in rest.split("/") or "//" in rest or not PATH_RE.match(rest.rstrip("/") or "/"):
            raise Refused("a repository path is absolute, canonical and has no .. segment")
        return "repo:" + rest.rstrip("/")
    parts = urllib.parse.urlsplit(rest)
    if parts.scheme != "https" or parts.query or parts.fragment or parts.username or parts.password:
        raise Refused("a repository URL is https with no credentials, query or fragment")
    url = (
        f"https://{(parts.hostname or '').lower()}"
        + (f":{parts.port}" if parts.port else "")
        + parts.path.rstrip("/")
    )
    if not URL_RE.match(url) or ".." in parts.path.split("/"):
        raise Refused("a repository URL is https://<host>/<path> with plain path characters")
    return "repo:" + url


def load_config(path: str | None = None) -> dict:
    path = path or os.environ.get(CONFIG_ENV, DEFAULT_CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError) as e:
        raise Refused(f"config {path} unusable: {e}") from e
    need = ("user", "targets", "results", "workspace", "home", "launcher", "mode", "timeout_s")
    missing = [k for k in need if k not in cfg]
    if missing or cfg["mode"] not in ("scan", "agentic") or not isinstance(cfg["targets"], list):
        raise Refused(f"config {path} is missing {missing} or has a bad mode or targets")
    cfg["_allow"] = sorted({canonical(t) for t in cfg["targets"]})
    return cfg


def allowed(cfg: dict, spec: str) -> str:
    target = canonical(spec)
    if target not in cfg["_allow"]:
        raise Refused(
            f"{target} is not on the allowlist (hnx-raptor list shows it; an empty list runs nothing)"
        )
    return target


def now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_env_file(path: str) -> dict[str, str]:
    st = os.stat(path)
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600:
        raise Refused(f"{path} must be owned by the service user with mode 0600")
    out: dict[str, str] = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            key, _, val = line.partition("=")
            if key not in ENV_KEYS:
                raise Refused(
                    f"{path} may set only the gateway variables; refused a line naming {key!r}"
                )
            out[key] = val
    return out


def child_env(cfg: dict, out_dir: str) -> dict[str, str]:
    env = {
        "PATH": f"{cfg['venv']}/bin:/usr/bin:/bin" if cfg.get("venv") else "/usr/bin:/bin",
        "HOME": cfg["home"],
        "LANG": "C.UTF-8",
        "TZ": "UTC",
        "PYTHONNOUSERSITE": "1",
        "RAPTOR_OUT_DIR": out_dir,
    }
    if cfg["mode"] == "agentic":
        env.update(read_env_file(cfg["env_file"]))
    return env


def argv_for(cfg: dict, target: str, repo_dir: str | None) -> list[str]:
    kind, _, rest = target.partition(":")
    cmd = list(cfg["launcher"])
    if kind == "host":
        return [*cmd, "web", "--url", f"https://{rest}"]
    if cfg["mode"] == "agentic":
        return [
            *cmd,
            "agentic",
            "--repo",
            repo_dir or rest,
            "--max-cost-usd",
            str(cfg.get("max_cost_usd", 5)),
        ]
    return [*cmd, "scan", "--repo", repo_dir or rest]


def run(cfg: dict, spec: str) -> int:
    target = allowed(cfg, spec)
    if pwd.getpwuid(os.geteuid()).pw_name != cfg["user"]:
        print(
            f"hnx-raptor: run as {cfg['user']} (sudo -u {cfg['user']} hnx-raptor run ...)",
            file=sys.stderr,
        )
        return 3
    run_id = (
        datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    )
    run_dir = os.path.join(cfg["results"], run_id)
    out_dir = os.path.join(run_dir, "report")
    os.makedirs(out_dir, mode=0o750)
    started, outcome, code, detail = now(), "failed", None, ""
    kind, _, rest = target.partition(":")
    work = None
    try:
        env = child_env(cfg, out_dir)
        repo_dir = None
        if kind == "repo" and rest.startswith("https://"):
            work = os.path.join(cfg["workspace"], run_id)
            os.makedirs(work, mode=0o700)
            repo_dir = os.path.join(work, "repo")
            clone = [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "protocol.allow=never",
                "-c",
                "protocol.https.allow=always",
                "clone",
                "--depth",
                "1",
                "--no-recurse-submodules",
                rest,
                repo_dir,
            ]
            subprocess.run(
                clone,
                check=True,
                env={"PATH": "/usr/bin:/bin", "HOME": cfg["home"], "GIT_TERMINAL_PROMPT": "0"},
                timeout=600,
                capture_output=True,
            )
        with open(os.path.join(run_dir, "run.log"), "wb") as log:
            try:
                p = subprocess.run(
                    argv_for(cfg, target, repo_dir),
                    env=env,
                    cwd=cfg["workspace"],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=int(cfg["timeout_s"]),
                )
                code = p.returncode
                outcome = "succeeded" if code == 0 else "failed"
            except subprocess.TimeoutExpired:
                outcome, detail = "timed-out", f"no result within {cfg['timeout_s']} s"
    except (Refused, subprocess.SubprocessError, OSError) as e:
        detail = str(e)[:300]
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)
    record = {
        "schema": "hnx-raptor-run/1",
        "run_id": run_id,
        "target": target,
        "mode": cfg["mode"],
        "started_utc": started,
        "ended_utc": now(),
        "outcome": outcome,
        "exit_code": code,
        "report_path": out_dir,
        "detail": detail,
    }
    with open(os.path.join(run_dir, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(cfg["results"], "index.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")
    print(json.dumps(record, sort_keys=True))
    return 0 if outcome == "succeeded" else 1


def export(cfg: dict, dest: str) -> int:
    src = cfg["results"]
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    final = os.path.join(dest, stamp)
    if os.path.exists(final):
        raise Refused(f"{final} exists; a snapshot is never overwritten")
    os.makedirs(dest, exist_ok=True)
    stage = final + ".partial"
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(os.path.join(stage, "files"))
    rows, skipped = [], 0
    for base, dirs, names in os.walk(src, followlinks=False):
        dirs.sort()
        for name in sorted(names):
            full = os.path.join(base, name)
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                skipped += 1
                continue
            key = os.path.relpath(full, src)
            target = os.path.join(stage, "files", key)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            digest = hashlib.sha256()
            with open(full, "rb") as r, open(target, "wb") as w:
                while chunk := r.read(CHUNK):
                    digest.update(chunk)
                    w.write(chunk)
            rows.append(
                {"key": key, "size": st.st_size, "sha256": digest.hexdigest(), "dataset": "runs"}
            )
    if not rows:
        shutil.rmtree(stage, ignore_errors=True)
        raise Refused("the results directory holds no file: a snapshot of nothing proves nothing")
    with open(os.path.join(stage, "listing.jsonl"), "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    os.rename(stage, final)
    print(f"exported {len(rows)} files ({skipped} skipped) to {final}")
    return 0


def read_listing(snapshot: str) -> list[dict]:
    """The checked listing of a snapshot, or Refused: nothing is written before this passes."""
    files = os.path.join(snapshot, "files")
    try:
        with open(os.path.join(snapshot, "listing.jsonl"), encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
    except (OSError, ValueError) as e:
        raise Refused(f"listing unreadable: {e}") from e
    if not rows:
        raise Refused("the snapshot lists no file: a snapshot of nothing proves nothing")
    seen: set[str] = set()
    for row in rows:
        key = row.get("key") if isinstance(row, dict) else None
        if (
            not isinstance(key, str)
            or not key
            or key.startswith("/")
            or "\\" in key
            or ".." in key.split("/")
        ):
            raise Refused(f"key {key!r} leaves the results directory")
        if key.casefold() in seen:
            raise Refused(f"key {key!r} is listed twice")
        seen.add(key.casefold())
        full = os.path.join(files, key)
        st = os.lstat(full) if os.path.lexists(full) else None
        if st is None or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            raise Refused(f"{key!r} is missing, a link or not a regular file")
        digest = hashlib.sha256()
        with open(full, "rb") as r:
            while chunk := r.read(CHUNK):
                digest.update(chunk)
        if st.st_size != row.get("size") or digest.hexdigest() != row.get("sha256"):
            raise Refused(f"{key!r} differs from the size or sha256 listed")
    for base, _dirs, names in os.walk(files, followlinks=False):
        for name in names:
            if os.path.relpath(os.path.join(base, name), files).casefold() not in seen:
                raise Refused(f"{name!r} is in the snapshot but not in its listing")
    return rows


def restore(cfg: dict, snapshot: str) -> int:
    rows = read_listing(snapshot)
    dest = cfg["results"]
    for row in rows:
        if os.path.lexists(os.path.join(dest, row["key"])):
            raise Refused(
                f"{row['key']!r} already exists in the results: a restore never overwrites"
            )
    uid = pwd.getpwnam(cfg["user"]).pw_uid if os.geteuid() == 0 else -1
    for row in rows:
        target = os.path.join(dest, row["key"])
        os.makedirs(os.path.dirname(target), exist_ok=True)
        stage = target + ".partial"
        shutil.copyfile(os.path.join(snapshot, "files", row["key"]), stage)
        os.chown(stage, uid, -1)
        os.rename(stage, target)
    print(f"restored {len(rows)} files into {dest}")
    return 0


def main(argv: list[str]) -> int:
    try:
        if len(argv) < 2 or argv[1] not in ("list", "check", "run", "runs", "export", "restore"):
            print(__doc__, file=sys.stderr)
            return 2
        cmd, args = argv[1], argv[2:]
        cfg = load_config()
        if cmd == "list":
            if cfg["_allow"]:
                print("\n".join(cfg["_allow"]))
            return 0
        if cmd == "runs":
            path = os.path.join(cfg["results"], "index.jsonl")
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    sys.stdout.write(f.read())
            return 0
        if len(args) != 1:
            raise Refused(f"{cmd} takes exactly one argument")
        if cmd == "check":
            print(allowed(cfg, args[0]))
            return 0
        if cmd == "export":
            return export(cfg, args[0])
        if cmd == "restore":
            return restore(cfg, args[0])
        return run(cfg, args[0])
    except Refused as e:
        print(f"hnx-raptor: refused: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
