#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: hnx-raptor
#   kind: tool
#   purpose: Operator-started wrapper that runs the RAPTOR self-assessment framework only against targets on the site's allowlist, runs Bandit and gosec over a repository target too, writes each run's report with a JSON summary record, and exports the results as an object tree.
#   owner: operator
#   trigger: [role:raptor]
#   inputs: a target spec (repo:<absolute path>, repo:<https git url> or host:<lab-owned name>), the role's config file (the allowlist and paths)
#   outputs: results/<run id>/ (the report tree and summary.json), one line per run in results/index.jsonl, and export snapshots (files and listing.jsonl)
#   exit:
#     "0": done (a run that ended succeeded, a target that is on the allowlist, an export written)
#     "1": the run ended failed, timed-out or incomplete (a rule pack failed or was dropped), or the probe could not start the framework
#     "2": a refusal (a target not on the allowlist or not in a known form, an unusable config, a snapshot that fails its checks)
#     "3": run by the wrong user
"""The operator-started wrapper for the RAPTOR self-assessment framework (modules/raptor README).

    hnx-raptor probe                 start the framework far enough to see it can run (--version), as the service user
    hnx-raptor list                  the allowlist (empty: nothing is runnable)
    hnx-raptor check <target-spec>   exit 0 if the target is on the allowlist, 2 if not; runs nothing
    hnx-raptor run <target-spec>     run one assessment of an allowlisted target, as the service user
    hnx-raptor runs                  the summary lines of past runs
    hnx-raptor export <dest>         write an object-tree snapshot of the results directory (any user)
    hnx-raptor restore <snapshot>    check a snapshot, then add its files to the results (never overwrites)

A target spec is one of ``repo:<absolute path>``, ``repo:<https git url>`` or ``host:<name>``. It is
canonicalised and must equal an allowlist entry; anything else is refused before any file is
written or process started. There is no timer: a run exists only because an operator started it.
The child process gets a minimal environment and **no credential**: the gateway env file is not
read by the wrapper (README, "Models": no mode of this release can use the gateway). Standard
library only: it runs on a guest with no repository checkout.
"""

from __future__ import annotations

import contextlib
import datetime
import glob
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import time
import urllib.parse

CONFIG_ENV = "HNX_RAPTOR_CONFIG"
DEFAULT_CONFIG = "/etc/hnx-raptor/config.json"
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
    need = ("user", "targets", "results", "workspace", "home", "launcher", "timeout_s")
    missing = [k for k in need if k not in cfg]
    if missing or not isinstance(cfg["targets"], list):
        raise Refused(f"config {path} is missing {missing} or has no target list")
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


def child_env(cfg: dict, out_dir: str) -> dict[str, str]:
    """A minimal environment: nothing is inherited and no credential is passed."""
    return {
        "PATH": f"{cfg['venv']}/bin:/usr/bin:/bin" if cfg.get("venv") else "/usr/bin:/bin",
        "HOME": cfg["home"],
        "LANG": "C.UTF-8",
        "TZ": "UTC",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",  # the code tree is not the service user's to write
        "RAPTOR_OUT_DIR": out_dir,
    }


def argv_for(cfg: dict, target: str, repo_dir: str | None) -> list[str]:
    kind, _, rest = target.partition(":")
    cmd = list(cfg["launcher"])
    if kind == "host":
        return [*cmd, "web", "--url", f"https://{rest}"]
    return [*cmd, "scan", "--repo", repo_dir or rest]


def wrong_user(cfg: dict, cmd: str) -> bool:
    if pwd.getpwuid(os.geteuid()).pw_name == cfg["user"]:
        return False
    print(
        f"hnx-raptor: run as {cfg['user']} (sudo -u {cfg['user']} hnx-raptor {cmd})",
        file=sys.stderr,
    )
    return True


def probe(cfg: dict) -> int:
    """The launcher's own ``--version`` in a run's environment: it starts the framework's logger,
    which creates its directories and fails where the service user cannot. No run, no target."""
    if wrong_user(cfg, "probe"):
        return 3
    try:
        p = subprocess.run(
            [*cfg["launcher"], "--version"],
            # upstream opens its log file on the first line it keeps, and keeps none on --version:
            # at DEBUG it writes one at start, so a log directory a run cannot write is found here
            env={**child_env(cfg, cfg["results"]), "RAPTOR_LOG_FILE_LEVEL": "DEBUG"},
            cwd=cfg["workspace"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=120,
        )
    except (subprocess.SubprocessError, OSError) as e:
        print(f"hnx-raptor: the framework did not start: {e}", file=sys.stderr)
        return 1
    if p.returncode != 0:
        tail = "\n".join((p.stdout + p.stderr).splitlines()[-5:])
        print(f"hnx-raptor: the framework did not start:\n{tail}", file=sys.stderr)
        return 1
    print(p.stdout.strip())
    return 0


def walk(root: str, unreadable: list[str]):
    """``os.walk`` without git's own directory; a directory that cannot be listed is recorded."""
    for base, dirs, names in os.walk(root, onerror=lambda e: unreadable.append(e.filename)):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        yield base, dirs, names


def go_modules(repo: str, unreadable: list[str]) -> list[str]:
    """The directories of the repository's own go.mod files (not those of vendored or test data)."""
    found = []
    for base, dirs, names in walk(repo, unreadable):
        dirs[:] = [d for d in dirs if d not in ("vendor", "testdata", "node_modules")]
        if "go.mod" in names:
            found.append(base)
    return found


def go_packages(module: str, modules: list[str]) -> tuple[list[str], int]:
    """(one module's own package directories, its Go files): not a nested module's, vendored code,
    test data or test files, and nothing the go tool itself ignores (``_`` and ``.`` names)."""
    packages, files = [], 0
    for base, dirs, names in walk(module, []):
        dirs[:] = [
            d
            for d in dirs
            if d not in ("vendor", "testdata")
            and not d.startswith((".", "_"))
            and os.path.join(base, d) not in modules
        ]
        own = [
            n
            for n in names
            if n.endswith(".go") and not n.endswith("_test.go") and not n.startswith((".", "_"))
        ]
        if own:
            packages.append("./" + os.path.relpath(base, module) if base != module else ".")
            files += len(own)
    return packages, files


def tool_process(argv: list[str], env: dict, cwd: str, timeout: float):
    """(exit code, stdout, stderr) of one tool; at the time limit, or when the run is stopped, its
    whole process group dies."""
    with subprocess.Popen(
        argv, env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", start_new_session=True,
    ) as p:  # fmt: skip
        try:
            out, err = p.communicate(timeout=max(timeout, 1))
        except BaseException:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
            raise
    return p.returncode, out, err


def last_line(text: str) -> str:
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    return lines[-1][:300] if lines else "no message"


def tool_result(state: str, reason: str = "", findings: list[str] | None = None) -> dict:
    """One tool's entry in summary.json; ``findings`` is the severity of each finding, or None where
    no code was read (a count of zero would read as clean)."""
    entry = {"state": state, "reason": reason[:600]}
    if findings is not None:
        counts = dict.fromkeys(("high", "medium", "low"), 0)
        for severity in findings:
            counts[severity.lower()] = counts.get(severity.lower(), 0) + 1
        entry["findings"] = counts
    return entry


def write_sarif(path: str, tool: str, findings: list[tuple]) -> None:
    """A tool's (rule, severity, message, file relative to the repository, line) as SARIF."""
    levels = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = [
        {
            "ruleId": rule,
            "level": levels.get(severity, "warning"),
            "message": {"text": message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": max(line, 1)},
                    }
                }
            ],
        }
        for rule, severity, message, uri, line in findings
    ]
    log = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": tool}}, "results": results}],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(log, f)


def run_bandit(sast: dict, repo: str, env: dict, work: str, out: str) -> dict:
    """Bandit over the Python files (``bandit.sarif``, MEDIUM and HIGH only, from its JSON: this release has no SARIF
    writer here). The code under assessment does not steer it: its own ``.bandit``
    files are not read (``--ini``), ``nosec`` comments are ignored (as upstream runs Semgrep), and
    only ``.git`` is excluded (the default list also drops ``.github`` and any ``x.git`` path)."""
    unreadable: list[str] = []
    python = sum(n.endswith(".py") for _b, _d, names in walk(repo, unreadable) for n in names)
    notes = [f"{len(unreadable)} directories could not be read"] if unreadable else []
    if not python:
        return tool_result("not run", "; ".join(notes) or "no Python file in the repository")
    report, ini = os.path.join(work, "bandit.json"), os.path.join(work, "bandit.ini")
    with open(ini, "w", encoding="utf-8") as f:
        f.write("[bandit]\n")
    argv = [
        sast["bandit"], "-r", repo, "-f", "json", "-o", report, "--exit-zero", "--ignore-nosec",
        "--ini", ini, "-x", "*/.git/*",
    ]  # fmt: skip
    code, _, err = tool_process(argv, env, work, sast["bandit_timeout_s"])
    if code != 0:
        return tool_result("crashed", f"exit {code}: {last_line(err)}")
    with open(report, encoding="utf-8") as f:
        data = json.load(f)
    found = [
        (r["test_id"], r["issue_severity"], r["issue_text"],
         os.path.relpath(r["filename"], repo), int(r["line_number"]))
        for r in data["results"]
        if r["issue_severity"] != "LOW"  # mostly asserts in tests: they would bury the rest
    ]  # fmt: skip
    write_sarif(os.path.join(out, "bandit.sarif"), "Bandit", found)
    read = len(set(data["metrics"]) - {"_totals"})
    if data.get("errors"):
        notes.append(f"{len(data['errors'])} file(s) could not be parsed or read")
    if read < python:
        notes.append(f"{read} of {python} Python files read")
    if not read:
        return tool_result("not run", "; ".join(notes))
    totals = data["metrics"]["_totals"]  # bandit's own, LOW included though the SARIF has none
    severities = [s for s in ("HIGH", "MEDIUM", "LOW") for _ in range(int(totals[f"SEVERITY.{s}"]))]
    return tool_result("ran", "; ".join(notes), severities)


def run_gosec(sast: dict, repo: str, env: dict, work: str, out: str) -> dict:
    """gosec over each Go module (``gosec.sarif``, from its JSON). It reports nothing for code it cannot load, so
    ``go list`` says first whether a module loads here (no toolchain or module is downloaded), and
    the files it read are held against the files there are."""
    unreadable: list[str] = []
    modules = go_modules(repo, unreadable)
    notes = [f"{len(unreadable)} directories could not be read"] if unreadable else []
    if not modules:
        return tool_result("not run", "; ".join(notes) or "no go.mod in the repository")
    go = shutil.which("go", path=env["PATH"])
    if not go:
        return tool_result("not run", "no Go toolchain on this guest")
    env = env | {
        "GOTOOLCHAIN": "local",
        "GOPROXY": "off",
        "GOWORK": "off",
        "CGO_ENABLED": "0",  # no C compiler over the assessed code; its cgo files count as not read
        "GOFLAGS": "-buildvcs=false",  # else go runs git, and git the checkout's own configuration
        "GOCACHE": os.path.join(work, "go-cache"),
        "GOPATH": os.path.join(work, "go-path"),
    }
    deadline = time.monotonic() + sast["gosec_timeout_s"]
    found, loaded, broke = [], 0, ""
    for number, module in enumerate(modules):
        name = os.path.relpath(module, repo)
        packages, files = go_packages(module, modules)
        if not packages:
            notes.append(f"{name}: no Go file")
            continue
        try:
            code, _, err = tool_process(
                [go, "list", "-deps", "./..."], env, module, deadline - time.monotonic()
            )
            if code != 0:
                notes.append(f"{name} not loaded: {last_line(err)}")
                continue
            report = os.path.join(work, f"gosec-{number}.json")
            argv = [sast["gosec"], "-fmt=json", f"-out={report}", "-no-fail", "-nosec", *packages]
            code, _, err = tool_process(argv, env, module, deadline - time.monotonic())
            if code != 0:
                broke = "crashed"
                notes.append(f"{name}: exit {code}: {last_line(err)}")
                continue
            with open(report, encoding="utf-8") as f:
                data = json.load(f)
            read = data["Stats"]["files"]
            if read < files:
                notes.append(f"{name}: {read} of {files} Go files read")
            if data.get("Golang errors"):
                notes.append(f"{name}: {len(data['Golang errors'])} file(s) with load errors")
            if not read:
                continue
            found += [
                (i["rule_id"], i["severity"], i["details"],
                 os.path.relpath(i["file"], repo), int(str(i["line"]).split("-")[0]))
                for i in data.get("Issues") or []
            ]  # fmt: skip
            loaded += 1
        except subprocess.TimeoutExpired:
            broke = "timed out"
            notes.append(f"{name}: no result within {sast['gosec_timeout_s']} s")
            break
        except (OSError, ValueError, LookupError, TypeError) as e:
            broke = "crashed"
            notes.append(f"{name}: {type(e).__name__}: {e}"[:300])
    if loaded:
        write_sarif(os.path.join(out, "gosec.sarif"), "gosec", found)
    state = broke or ("ran" if loaded else "not run")
    return tool_result(state, "; ".join(notes), [f[1] for f in found] if loaded else None)


def report_dir(out_dir: str) -> str:
    """Where upstream wrote its combined report (``combined.sarif``, ``scan_metrics.json``)."""
    found = sorted(
        glob.glob(os.path.join(glob.escape(out_dir), "**", "combined.sarif"), recursive=True)
    )
    return os.path.dirname(found[-1]) if found else out_dir


def semgrep_findings(out_dir: str) -> dict:
    """Semgrep's findings from one source, ``combined.sarif`` (deduplicated): a result's own level,
    else its rule's."""
    severity = {"error": "high", "warning": "medium", "note": "low", "none": "low"}
    try:
        with open(os.path.join(report_dir(out_dir), "combined.sarif"), encoding="utf-8") as f:
            found = []
            for part in json.load(f)["runs"]:
                driver = part["tool"]["driver"]
                if not driver.get("name", "").lower().startswith("semgrep"):
                    continue
                rules = {
                    r.get("id"): r.get("defaultConfiguration", {}).get("level")
                    for r in driver.get("rules", [])
                }
                for result in part.get("results", []):
                    level = result.get("level") or rules.get(result.get("ruleId")) or "warning"
                    found.append(severity.get(level, "medium"))
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as e:
        return tool_result("not run", f"no readable combined.sarif ({type(e).__name__})")
    return tool_result("ran", "", found)


def rule_packs(out_dir: str) -> tuple[dict, str]:
    """(the summary's pack lists, why the scan is not complete or ""). Upstream's scan exits 0 while
    some rule packs failed or were dropped; only its ``scan_metrics.json`` says so."""
    keys = ("semgrep_failed_packs", "dropped_registry_packs")
    try:
        with open(os.path.join(report_dir(out_dir), "scan_metrics.json"), encoding="utf-8") as f:
            metrics = json.load(f)
        names = {k: [str(n) for n in metrics[k]] for k in keys}
    except (OSError, ValueError, LookupError, TypeError) as e:
        return {}, f"no readable pack lists in scan_metrics.json ({type(e).__name__})"
    lists = {k: {"count": len(v), "names": v} for k, v in names.items()}
    failed, dropped = (len(names[k]) for k in keys)
    why = f"{failed} rule pack(s) failed and {dropped} dropped" if failed or dropped else ""
    return lists, why


def run_sast(
    cfg: dict, repo: str | None, env: dict, work: str, out_dir: str, results: dict
) -> None:
    """The tools upstream does not call, over the same checkout, each under its own time limit,
    each entry put into ``results`` as it ends. A finding changes nothing about the run's outcome;
    a tool that did not run or broke says so."""
    sast = cfg.get("sast")
    out = report_dir(out_dir)
    env = {k: v for k, v in env.items() if not k.startswith("RAPTOR_")}
    for name, tool in (("bandit", run_bandit), ("gosec", run_gosec)):
        if not sast or repo is None:
            results[name] = tool_result(
                "not run", "not configured" if not sast else "no checkout to read"
            )
            continue
        try:
            results[name] = tool(sast, repo, env, work, out)
        except subprocess.TimeoutExpired:
            results[name] = tool_result(
                "timed out", f"no result within {sast[name + '_timeout_s']} s"
            )
        except Exception as e:  # any break of one tool is its own entry, never a lost run record
            results[name] = tool_result("crashed", f"{type(e).__name__}: {e}")


def run(cfg: dict, spec: str) -> int:
    target = allowed(cfg, spec)
    if wrong_user(cfg, "run ..."):
        return 3
    run_id = (
        datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    )
    run_dir = os.path.join(cfg["results"], run_id)
    out_dir = os.path.join(run_dir, "report")
    os.makedirs(out_dir, mode=0o750)
    started, outcome, code, detail = now(), "failed", None, ""
    kind, _, rest = target.partition(":")
    work = os.path.join(cfg["workspace"], run_id)
    env = child_env(cfg, out_dir)
    repo_dir, packs = None, {}
    tools: dict = {}
    if kind == "repo":  # replaced as each one ends
        tools = {n: tool_result("not run", "the run was interrupted") for n in ("bandit", "gosec")}
    started_tools = False
    try:
        try:
            os.makedirs(work, mode=0o700)
            if kind == "repo" and rest.startswith("https://"):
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
            elif kind == "repo":
                repo_dir = rest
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
            if kind == "repo":
                packs, incomplete = rule_packs(out_dir)
                if incomplete and outcome == "succeeded":
                    outcome, detail = "incomplete", incomplete
                started_tools = True
                run_sast(cfg, repo_dir, env, work, out_dir, tools)
        except (Refused, subprocess.SubprocessError, OSError) as e:
            detail = str(e)[:300]
        if kind == "repo" and not started_tools:  # the run broke before they could start
            run_sast(cfg, None, env, work, out_dir, tools)
    except BaseException:  # stopped by the operator or a lost session: what ran is still recorded
        detail = detail or "interrupted"
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
        record = {
            "schema": "hnx-raptor-run/1",
            "run_id": run_id,
            "target": target,
            "mode": "web" if kind == "host" else "scan",
            "started_utc": started,
            "ended_utc": now(),
            "outcome": outcome,
            "exit_code": code,
            "report_path": out_dir,
            "detail": detail,
        }
        record |= packs
        if kind == "repo":
            record["tools"] = {"semgrep": semgrep_findings(out_dir)} | tools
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
        if len(argv) < 2 or argv[1] not in (
            "list",
            "probe",
            "check",
            "run",
            "runs",
            "export",
            "restore",
        ):
            print(__doc__, file=sys.stderr)
            return 2
        cmd, args = argv[1], argv[2:]
        cfg = load_config()
        if cmd == "list":
            if cfg["_allow"]:
                print("\n".join(cfg["_allow"]))
            return 0
        if cmd == "probe":
            return probe(cfg)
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


def stopped(number, _frame) -> None:
    sys.exit(128 + number)  # an exception: the running tool's process group dies with the wrapper


if __name__ == "__main__":
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, stopped)
    sys.exit(main(sys.argv))
