#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: hnx-raptor
#   kind: tool
#   purpose: Operator-started wrapper that runs the RAPTOR self-assessment framework only against targets on the site's allowlist (a repository from a path, an address or a git bundle, scanned with no network), runs Bandit and gosec over it too, writes each run's report with a JSON summary record, keeps the cached rules and their checksums, and exports the results as an object tree.
#   owner: operator
#   trigger: [role:raptor]
#   inputs: a target spec (repo:<absolute path>, repo:<https git url>, bundle:<name>@<commit> or host:<lab-owned name>) or a run and finding ids, the role's config file (the allowlist, paths and limits), the bundle folder, the rule cache and its record, and for a model step the gateway env file
#   outputs: results/<run id>/ (the report tree, summary.json and for a patch a diff file that nothing applies), one line per run in results/index.jsonl, export snapshots (files and listing.jsonl), and for rules fetch the rule cache and its record
#   exit:
#     "0": done (a run that ended succeeded, a target that is on the allowlist, the sample's finding found, the rules as recorded, an export written)
#     "1": the run ended failed, timed-out, interrupted, incomplete (a limit of an analysis) or degraded (not every rule ran, code was left unread that is no known gap, or that cannot be told), the framework could not start or missed the sample's finding, or the rules are not as recorded or could not be fetched whole
#     "2": a refusal (a target not on the allowlist or not in a known form, a bundle that fails its checks, another run going, an unfinished install, no namespaces to scan in, an unusable config, a snapshot that fails its checks)
#     "3": run by the wrong user
#     "4": a validate run did not confirm every finding it judged (hnx_raptor_analyse.py)
"""The operator-started wrapper for the RAPTOR self-assessment framework (modules/raptor README).

    hnx-raptor probe                 start the framework far enough to see it can run (--version), as the service user
    hnx-raptor selftest              scan a built-in sample as a run would, and expect its one known finding
    hnx-raptor rules check|fetch     are the cached rules the ones installed / (root, at install) fetch and record them
    hnx-raptor list                  the allowlist (empty: nothing is runnable)
    hnx-raptor check <target-spec>   exit 0 if the target is on the allowlist, 2 if not; runs nothing
    hnx-raptor run <target-spec>     run one assessment of an allowlisted target, as the service user
    hnx-raptor runs                  the summary lines of past runs
    hnx-raptor findings <run> [text] the findings of a scan: id, level, rule, file and line (no code)
    sudo hnx-raptor understand <target-spec>          what the code does, where input enters
    sudo hnx-raptor validate <scan run> <finding>...  is each finding real (evidence by file and line)
    sudo hnx-raptor patch <validate run> <finding>    a proposed change for a confirmed one, as a diff file
    hnx-raptor export <dest>         write an object-tree snapshot of the results directory (any user)
    hnx-raptor restore <snapshot>    check a snapshot, then add its files to the results (never overwrites)

A target spec is one of ``repo:<absolute path>``, ``repo:<https git url>``, ``bundle:<name>@<commit>``
or ``host:<name>``. It is canonicalised and must equal an allowlist entry (a bundle's entry has no
commit); anything else is refused before any file is written or process started. There is no timer:
a run exists only because an operator started it. A repository is scanned in a network namespace with
no interface, so nothing in it can connect anywhere or fetch a rule (README, "No network in a scan").
A scan's child process gets a minimal environment and **no credential**: a scan calls no model and
never reads the gateway env file. Standard
library only: it runs on a guest with no repository checkout.

What follows a scan (``findings``, ``understand``, ``validate``, ``patch``) is in the file beside it
that the role installs (``hnx_raptor_analyse.py``). Those of them that ask a model start as root,
read the gateway env file and become the service user; no scan reads it.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import glob
import hashlib
import importlib.util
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
import tempfile
import time
import urllib.parse
import zipfile

CONFIG_ENV = "HNX_RAPTOR_CONFIG"
DEFAULT_CONFIG = "/etc/hnx-raptor/config.json"
HOST_RE = re.compile(
    r"^(?=.{1,253}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
PATH_RE = re.compile(r"^(/[A-Za-z0-9_.@+-]+)+\Z")
URL_RE = re.compile(r"^https://[a-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9_.@+~-]+)+\Z")
BUNDLE_RE = re.compile(r"^(?P<name>[a-z0-9]+(?:[._-][a-z0-9]+)*)(?:@(?P<commit>.*))?\Z")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")  # SHA-1, or SHA-256
RUN_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\Z")
#: one file inside the repository, as a known gap names it: no wildcard, no folder, not absolute, no ".."
GAP_FILE_RE = re.compile(r"^(?:(?!\.{1,2}/)[^/*?\[\]\\]+/)*[^/*?\[\]\\]+(?P<kind>\.py|\.go)\Z")
GAP_KINDS = {"bandit": ".py", "gosec": ".go"}
#: go's own words, with GOTOOLCHAIN=local, for a module it is too old for
GO_TOO_OLD_RE = re.compile(r"requires go >= ([\w.]+) \(running go ([\w.]+)")
DEPENDENCIES = "module dependencies"  # the other thing a known gap can name, for gosec
CHUNK = 1 << 20
CLONE_TIMEOUT_S = 600
#: what `selftest` scans, and where the finding is: a rule of the fetched packs (security-audit,
#: default), so an empty cache fails it. The id is compared by its end: Semgrep puts the rule file's
#: path before it.
SAMPLE = """\
import subprocess
import sys


def run(command):
    return subprocess.call(command, shell=True)


run(sys.argv[1])
"""
SAMPLE_RULE = "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
SAMPLE_LINE = 6


#: what is never offered, whatever an argument says
NOT_OFFERED = ("exploit", "poc", "fuzz", "web", "agentic", "codeql", "frida", "binary")

#: a tool in one of these did not come to its end; no list of known gaps covers that
BROKEN = ("crashed", "timed out")


class Refused(Exception):
    """A request the wrapper declines; the message is the reason."""


def canonical(spec: str) -> str:
    """The one form of a target spec, or Refused. No network or filesystem access."""
    if not isinstance(spec, str) or spec != spec.strip() or not spec.isprintable() or " " in spec:
        raise Refused("a target spec is one printable token with no space")
    kind, sep, rest = spec.partition(":")
    if not sep or not rest:
        raise Refused(
            "a target spec is repo:<absolute path>, repo:<https url>, bundle:<name>@<commit> "
            "or host:<name>"
        )
    if kind == "host":
        name = rest.lower().rstrip(".")
        if not HOST_RE.match(name) or name.replace(".", "").isdigit():
            raise Refused("a host target is a lab-owned DNS name (no address, no port, no path)")
        return f"host:{name}"
    if kind == "bundle":
        found = BUNDLE_RE.match(rest)
        commit = found and found["commit"]
        if not found or (commit is not None and not COMMIT_RE.match(commit)):
            raise Refused("a bundle target is bundle:<name>@<40 or 64 hex commit>")
        return f"bundle:{rest}"
    if kind != "repo":
        raise Refused("a target spec starts with repo:, bundle: or host:")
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


def known_gap(number: int, entry: object, allow: list[str]) -> dict:
    """One entry of ``known_gaps`` with its target in its one form, or Refused with the entry named."""
    keys = ("target", "tool", "not_read", "why")
    if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) for k in keys):
        raise Refused(f"known gap {number} needs the texts {', '.join(keys)}: {entry!r}")
    target, tool, what, why = (entry[k] for k in keys)
    named = f"known gap {number} ({target}, {tool}, {what})"
    if target not in allow or target.startswith("host:"):
        raise Refused(f"{named}: its target is no repository of the allowlist, as written there")
    if tool not in GAP_KINDS:
        raise Refused(f"{named}: its tool is bandit or gosec")
    file = GAP_FILE_RE.match(what) if what.isprintable() else None
    if not (file and file["kind"] == GAP_KINDS[tool]) and (tool, what) != ("gosec", DEPENDENCIES):
        raise Refused(
            f"{named}: not_read is one {GAP_KINDS[tool]} file by its path inside the repository "
            "(no wildcard, no folder, not absolute, no ..)"
            + (f', or "{DEPENDENCIES}"' if tool == "gosec" else "")
        )
    if not why.strip() or not why.isprintable():
        raise Refused(f"{named}: why is a sentence, on one line")
    return {k: entry[k] for k in keys}


def load_config(path: str | None = None) -> dict:
    path = path or os.environ.get(CONFIG_ENV, DEFAULT_CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError) as e:
        raise Refused(f"config {path} unusable: {e}") from e
    need = ("user", "targets", "results", "workspace", "home", "launcher", "timeout_s", "rules")
    need += ("installing",)
    missing = [k for k in need if k not in cfg]
    if missing or not isinstance(cfg["targets"], list):
        raise Refused(f"config {path} is missing {missing} or has no target list")
    cfg["_allow"] = sorted({canonical(t) for t in cfg["targets"]})
    if [t for t in cfg["_allow"] if t.startswith("bundle:") and "@" in t]:
        raise Refused(f"config {path}: a bundle's allowlist entry is bundle:<name>, with no commit")
    known = cfg.get("known_gaps", [])
    if not isinstance(known, list):
        raise Refused(f"config {path}: known_gaps is a list")
    cfg["_known"] = [known_gap(n, entry, cfg["_allow"]) for n, entry in enumerate(known, 1)]
    return cfg


def allowed(cfg: dict, spec: str) -> str:
    target = canonical(spec)
    entry = target.partition("@")[0] if target.startswith("bundle:") else target
    if entry not in cfg["_allow"]:
        raise Refused(
            f"{entry} is not on the allowlist (hnx-raptor list shows it; an empty list runs nothing)"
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


def go_packages(module: str, modules: list[str]) -> tuple[list[str], set[str]]:
    """(one module's own package directories, its Go files): not a nested module's, vendored code,
    test data or test files, and nothing the go tool itself ignores (``_`` and ``.`` names)."""
    packages, files = [], set()
    for base, dirs, names in walk(module, []):
        dirs[:] = [
            d
            for d in dirs
            if d not in ("vendor", "testdata", "node_modules")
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
            files |= {os.path.join(base, n) for n in own}
    return packages, files


class Unread:
    """What one tool left unread of the code it is for."""

    def __init__(self) -> None:
        self.files: set[str] = set()  # single files, by their path in the repository
        self.dependencies: list[str] = []  # Go modules whose dependencies are not there
        self.other: list[str] = []  # what no known gap can name
        self.hidden: set[str] = set()  # the files of modules that did not load
        self.unsure = False  # there may be more, or it cannot be told which

    def folders(self, repo: str, unreadable: list[str]) -> None:
        for path in unreadable:
            self.other.append(f"the folder {os.path.relpath(path, repo)}, which cannot be opened")
            self.unsure = True

    def all(self) -> list[str]:
        modules = [f"{DEPENDENCIES} ({m})" for m in self.dependencies]
        return [*sorted(self.files), *modules, *self.other]

    def judge(self, known: list[dict]) -> tuple[list[str], list[dict], list[dict]]:
        """(what is unread and not known, the entries that apply, the ones no longer needed)."""
        names = {e["not_read"] for e in known}
        unknown = sorted(self.files - names) + self.other
        if DEPENDENCIES not in names:
            unknown += [f"{DEPENDENCIES} ({m})" for m in self.dependencies]
        applies, stale = [], []
        for e in known:
            what = e["not_read"]
            if what in self.files or (what == DEPENDENCIES and self.dependencies):
                applies.append(e)
            elif not self.unsure and not (
                self.hidden if what == DEPENDENCIES else what in self.hidden
            ):
                stale.append(e)  # read again, or not in what was scanned; else it cannot be told
        return unknown, applies, stale


def contained(argv: list[str], network: bool = False) -> list[str]:
    """The command in a process namespace that ends with the wrapper however the wrapper ends
    (SIGKILL included, and whatever started a session of its own), and unless ``network`` in a
    network namespace with no interface: a connection fails there whatever the guest's firewall
    lets through. Where the kernel refuses this the command does not start: it never runs open."""
    return [
        "/usr/bin/setpriv", "--pdeathsig", "KILL",
        "/usr/bin/unshare", "--user", "--map-current-user", "--pid", "--kill-child", "--mount-proc",
        *([] if network else ["--net"]), "--", *argv,
    ]  # fmt: skip


def tool_process(
    argv: list[str], env: dict, cwd: str, timeout: float, network: bool = False, log=None
):
    """(exit code, stdout, stderr) of one contained command, or both streams in the file ``log``; at
    the time limit, or when the run is stopped, all it started dies."""
    with subprocess.Popen(
        contained(argv, network), env=env, cwd=cwd, stdout=log or subprocess.PIPE,
        stderr=subprocess.STDOUT if log else subprocess.PIPE,
        text=True, errors="replace", start_new_session=True,
    ) as p:  # fmt: skip
        try:
            out, err = p.communicate(timeout=max(timeout, 1))
        except BaseException:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
            raise
    return p.returncode, out, err


def need_containment(cfg: dict) -> None:
    """Refused where the kernel does not allow the namespaces: asked first, so that this is what is
    reported and not whichever command of a run it stopped."""
    try:
        code, _, err = tool_process(["/usr/bin/true"], {}, cfg["workspace"], 30)
    except (OSError, subprocess.SubprocessError) as e:
        code, err = 1, str(e)
    if code:
        raise Refused(f"a scan cannot be cut off from the network here: {last_line(err)}")


def git(cfg: dict, args: list[str], cwd: str, network: bool = False):
    """git with no configuration but this: no hook, no prompt, no proxy, no one's own settings, and
    a link in the repository checked out as a small text file, so no scan follows it out of there."""
    env = {
        "PATH": "/usr/bin:/bin", "HOME": cfg["home"], "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
    }  # fmt: skip
    argv = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", *args]
    return tool_process(argv, env, cwd, CLONE_TIMEOUT_S, network)


def bundle_path(cfg: dict, name: str) -> str:
    """The bundle an administrator put down under this name, or Refused. The wrapper runs as the
    service user, so what it can write is what an earlier scan could have replaced."""
    folder, owners = cfg.get("bundles", ""), cfg.get("bundle_owners", ["root"])
    path = os.path.join(folder, name + ".bundle")
    for what, where, folder_wanted in (
        ("the bundle folder", folder, True),
        (f"{name}.bundle", path, False),
    ):
        try:
            st = os.lstat(where)
        except OSError as e:
            missing = isinstance(e, FileNotFoundError)
            raise Refused(f"{what} {'is not there' if missing else 'cannot be read'}") from e
        if folder_wanted and not stat.S_ISDIR(st.st_mode):
            raise Refused(f"{what} is not a directory")
        if not folder_wanted and (not stat.S_ISREG(st.st_mode) or st.st_nlink > 1):
            raise Refused(f"{what} is a link or not a regular file")
        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            owner = str(st.st_uid)
        if owner not in owners:
            raise Refused(f"{what} belongs to {owner}, not to {' or '.join(owners)}")
        if os.access(where, os.W_OK):
            raise Refused(f"{what} can be written by the service user")
        if not os.access(where, os.R_OK):
            raise Refused(f"{what} cannot be read by the service user")
    return path


def check_out(cfg: dict, target: str, work: str) -> str:
    """The directory to scan: the path itself, or a checkout in the run's own folder. git's own
    messages about a bundle are not passed on (they quote commit subjects): a step that says nothing
    about the bundle is named with its exit code."""
    kind, _, rest = target.partition(":")
    if rest.startswith("/"):
        return rest
    repo = os.path.join(work, "repo")
    if kind == "repo":
        only_https = ["-c", "protocol.allow=never", "-c", "protocol.https.allow=always"]
        clone = ["clone", "--depth", "1", "--no-recurse-submodules", rest, repo]
        code = git(cfg, [*only_https, *clone], work, network=True)[0]
        if code:
            raise OSError(f"git clone ended with {code}")
        return repo
    name, _, commit = rest.partition("@")
    path = bundle_path(cfg, name)
    # a fetch or unbundle takes no other object format than the repository it goes into was made with
    fmt = "sha256" if len(commit) == 64 else "sha1"
    # unbundle names every object by its content, so the commit id covers every file checked out
    for step, args, means in (
        ("init", ["init", "-q", f"--object-format={fmt}", repo], {}),
        ("bundle verify", ["-C", repo, "bundle", "verify", "-q", path], None),
        ("bundle unbundle", ["-C", repo, "bundle", "unbundle", path], None),
        ("rev-parse", ["-C", repo, "rev-parse", "-q", "--verify", commit + "^{commit}"],
         {1: f"commit {commit} is not in {name}.bundle"}),
        ("checkout", ["-C", repo, "checkout", "-q", "--detach", commit], {}),
    ):  # fmt: skip
        code, said, _ = git(cfg, args, work)
        if code and means is None:
            raise Refused(f"{name}.bundle is damaged or incomplete (git {step} ended with {code})")
        if code in (means or {}):
            raise Refused(means[code])
        if code:
            raise OSError(f"git {step} ended with {code}")
        if step == "rev-parse" and said.strip() != commit:  # git follows a tag to its commit
            raise Refused(f"{commit} is a tag in {name}.bundle, not a commit: name the commit")
    return repo


def last_line(text: str, which: int = -1) -> str:
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    return lines[which][:300] if lines else "no message"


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


def source_line(repo: str, uri: str, line: int) -> str:
    """The text at a finding, so that a later step can see that the line is still the same."""
    with contextlib.suppress(OSError):
        with open(os.path.join(repo, uri), "rb") as f:
            lines = f.read(CHUNK).split(b"\n")
        if 0 < line <= len(lines):
            return lines[line - 1].decode("utf-8", "surrogateescape").strip()[:300]
    return ""


def write_sarif(path: str, repo: str, tool: str, findings: list[tuple]) -> None:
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
                        "region": {
                            "startLine": max(line, 1),
                            "snippet": {"text": source_line(repo, uri, line)},
                        },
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


def run_bandit(sast: dict, repo: str, env: dict, work: str, out: str, unread: Unread) -> dict:
    """Bandit over the Python files (``bandit.sarif``, MEDIUM and HIGH only, from its JSON: this release has no SARIF
    writer here). The code under assessment does not steer it: its own ``.bandit``
    files are not read (``--ini``), ``nosec`` comments are ignored (as upstream runs Semgrep), and
    only ``.git`` is excluded (the default list also drops ``.github`` and any ``x.git`` path)."""
    unreadable: list[str] = []
    python = {
        os.path.relpath(os.path.join(base, n), repo)
        for base, _, names in walk(repo, unreadable)
        for n in names
        if n.endswith(".py")
    }
    unread.folders(repo, unreadable)
    notes = [f"{len(unreadable)} directories could not be read"] if unreadable else []
    if not python:
        return tool_result(
            "read nothing" if notes else "not run",
            "; ".join(notes) or "no Python file in the repository",
        )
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
    # a file it could not parse is under "errors", and under "metrics" all the same
    done = set(data["metrics"]) - {"_totals"} - {e["filename"] for e in data["errors"]}
    read = python & {os.path.relpath(path, repo) for path in done}
    unread.files |= python - read
    if data["errors"]:
        notes.append(f"{len(data['errors'])} file(s) could not be parsed or read")
    if read != python:
        notes.append(f"{len(read)} of {len(python)} Python files read")
    if not read:  # and no bandit.sarif: an empty one would look clean
        return tool_result("read nothing", "; ".join(notes))
    write_sarif(os.path.join(out, "bandit.sarif"), repo, "Bandit", found)
    totals = data["metrics"]["_totals"]  # bandit's own, LOW included though the SARIF has none
    severities = [s for s in ("HIGH", "MEDIUM", "LOW") for _ in range(int(totals[f"SEVERITY.{s}"]))]
    return tool_result("ran", "; ".join(notes), severities)


def go_listing(text: str) -> list[dict]:
    """The packages ``go list -json`` prints, one JSON object after the other."""
    decoder, found, at = json.JSONDecoder(), [], 0
    text = text.strip()
    while at < len(text):
        package, at = decoder.raw_decode(text, at)
        found.append(package)
        while at < len(text) and text[at].isspace():
            at += 1
    return found


def only_dependencies(failed: list[dict], mod: dict) -> bool:
    """Every package that did not load belongs to a module go.mod requires (the longest path that
    fits wins) and that is not here: not the module's own code, nothing go.mod leaves out, and no
    replacement folder of the repository. Judged by where a package belongs, not by go's words."""
    own = mod["Module"]["Path"]
    homes = {own} | {r["Path"] for r in mod.get("Require") or []}
    folders = {r["Old"]["Path"] for r in mod.get("Replace") or [] if not r["New"].get("Version")}
    for package in failed:
        path = package["ImportPath"]
        home = max(
            (h for h in homes if path == h or path.startswith(h + "/")), key=len, default=own
        )
        if package.get("Dir") or home == own or home in folders:
            return False
    return bool(failed)


def files_with_errors(module: str, errors: dict) -> tuple[set[str], list[str]]:
    """(the files gosec names as not fully loaded, what it says without naming one). Go's compiler
    report comes under no file, and names them in its lines."""
    files, unnamed = set(), []
    for file, found in errors.items():
        if file:
            files.add(file)
            continue
        for line in "\n".join(e["error"] for e in found).splitlines():
            named = re.match(r"([^\s:#][^:]*\.go):\d+(?::\d+)?: ", line)
            if named:
                files.add(os.path.normpath(os.path.join(module, named[1])))
            elif line.strip() and not line.startswith(("#", "\t")):
                unnamed.append(line.strip()[:300])
    return files, unnamed


def run_gosec(sast: dict, repo: str, env: dict, work: str, out: str, unread: Unread) -> dict:
    """gosec over each Go module (``gosec.sarif``, from its JSON). It reports nothing for code it cannot load, so
    ``go list`` says first whether a module loads here (no toolchain or module is downloaded) and
    which of its files a build reads."""
    repo = os.path.realpath(repo)  # as go and gosec name files
    unreadable: list[str] = []
    modules = go_modules(repo, unreadable)
    unread.folders(repo, unreadable)
    notes = [f"{len(unreadable)} directories could not be read"] if unreadable else []

    def inside(paths: set[str]) -> set[str]:
        return {os.path.relpath(path, repo) for path in paths}

    code_of = {m: go_packages(m, modules) for m in modules}
    outside = set() if repo in modules else go_packages(repo, modules)[1]
    unread.files |= inside(outside)
    if outside:
        notes.append(f"{len(outside)} Go file(s) under no go.mod")
    nothing = "read nothing" if notes or any(files for _, files in code_of.values()) else "not run"
    if not modules:
        return tool_result(nothing, "; ".join(notes) or "no go.mod in the repository")
    go = shutil.which("go", path=env["PATH"])
    if not go:
        why = "no Go toolchain on this guest"
        if nothing != "not run":
            unread.other.append(f"any Go module: {why}")
            unread.hidden |= inside(set().union(*(files for _, files in code_of.values())))
        return tool_result(nothing, "; ".join([*notes, why]))
    env = env | {
        "GOTOOLCHAIN": "local",
        "GOPROXY": "off",
        "GOWORK": "off",
        "CGO_ENABLED": "0",  # no C compiler over the assessed code; its cgo files count as not read
        "GOFLAGS": "-buildvcs=false",  # else go runs git, and git the checkout's own configuration
        "GOCACHE": os.path.join(work, "go-cache"),
        "GOPATH": os.path.join(work, "go-path"),  # empty: a module is vendored, or it is not here
    }
    listing = [go, "list", "-e", "-deps", "-json=ImportPath,Dir,GoFiles,Error,Incomplete", "./..."]
    deadline = time.monotonic() + sast["gosec_timeout_s"]
    found, loaded, broke = [], 0, ""
    for number, (module, (packages, files)) in enumerate(code_of.items()):
        name = os.path.relpath(module, repo)
        if not packages:
            notes.append(f"{name}: no Go file")
            continue
        try:
            code, said, err = tool_process(listing, env, module, deadline - time.monotonic())
            listed = [] if code else go_listing(said)
            failed = [p for p in listed if p.get("Error")]
            if code or failed or any(p.get("Incomplete") for p in listed):
                unread.hidden |= inside(files)
                why = last_line(err, 0)  # go names the cause first and what to type last
                needs = False
                if failed:
                    why = f"{failed[0]['ImportPath']}: {last_line(failed[0]['Error']['Err'], 0)}"
                    code, said, _ = tool_process(
                        [go, "mod", "edit", "-json"], env, module, deadline - time.monotonic()
                    )
                    needs = not code and only_dependencies(failed, json.loads(said))
                too_old = GO_TOO_OLD_RE.search(why)
                if too_old:
                    needs = False
                    why = (
                        f"it needs Go {too_old[1]} and this guest has Go {too_old[2]} "
                        "(the role's raptor_golang_apt_release installs a newer one)"
                    )
                notes.append(f"{name} not loaded: {why}")
                if needs:
                    unread.dependencies.append(f"{name}: {why}")
                else:
                    unread.other.append(f"module {name}, which does not load: {why}")
                continue
            built = files & {
                os.path.join(p["Dir"], n) for p in listed for n in p.get("GoFiles") or []
            }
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
            unread.files |= inside(files - built)
            if read < len(files):
                notes.append(f"{name}: {read} of {len(files)} Go files read")
            if read < len(built):
                unread.unsure = True
                unread.other.append(
                    f"module {name}: {len(built) - read} file(s), and gosec does not say which"
                )
            errors, unnamed = files_with_errors(module, data.get("Golang errors") or {})
            unnamed += sorted(inside(errors - files))
            unread.files |= inside(errors & files)
            if unnamed:
                unread.unsure = True
                unread.other.append(f"module {name}, where Go reports: {unnamed[0]}")
            if errors or unnamed:
                notes.append(f"{name}: load errors in {len(errors) or 'unnamed'} file(s)")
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
        write_sarif(os.path.join(out, "gosec.sarif"), repo, "gosec", found)
    state = broke or ("ran" if loaded else nothing)
    return tool_result(state, "; ".join(notes), [f[1] for f in found] if loaded else None)


def report_dir(out_dir: str) -> str:
    """Where upstream wrote its combined report (``combined.sarif``, ``scan_metrics.json``)."""
    found = sorted(
        glob.glob(os.path.join(glob.escape(out_dir), "**", "combined.sarif"), recursive=True)
    )
    return os.path.dirname(found[-1]) if found else out_dir


def rule_levels(driver: dict) -> dict:
    """The level each rule of a SARIF driver declares, for a result that has none of its own."""
    return {
        r.get("id"): r.get("defaultConfiguration", {}).get("level") for r in driver.get("rules", [])
    }


def semgrep_findings(out_dir: str) -> dict:
    """Semgrep's findings from one source, ``combined.sarif`` (deduplicated): a result's own level,
    else its rule's."""
    severity = {"error": "high", "warning": "medium", "note": "low", "none": "low"}
    try:
        with open(os.path.join(report_dir(out_dir), "combined.sarif"), encoding="utf-8") as f:
            found, ran = [], False
            for part in json.load(f)["runs"]:
                driver = part["tool"]["driver"]
                if not driver.get("name", "").lower().startswith("semgrep"):
                    continue
                ran = True
                rules = rule_levels(driver)
                for result in part.get("results", []):
                    level = result.get("level") or rules.get(result.get("ruleId")) or "warning"
                    found.append(severity.get(level, "medium"))
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as e:
        return tool_result("not run", f"no readable combined.sarif ({type(e).__name__})")
    if not ran:  # upstream writes a run without results for code without findings
        return tool_result("not run", "no Semgrep run in combined.sarif")
    return tool_result("ran", "", found)


def scan_gaps(out_dir: str) -> tuple[dict, list[str]]:
    """(the summary's pack lists, why the scan is not complete). Upstream's scan exits 0 while rule
    packs failed or were dropped, and where it read nothing; only ``scan_metrics.json`` says so. Its
    file count is one pack's, not the scan's: only its zero means something."""
    keys = ("semgrep_failed_packs", "dropped_registry_packs")
    try:
        with open(os.path.join(report_dir(out_dir), "scan_metrics.json"), encoding="utf-8") as f:
            metrics = json.load(f)
        files = metrics["total_files_scanned"]
        if type(files) is not int or not all(isinstance(metrics[k], list) for k in keys):
            raise TypeError
        names = {k: [str(n) for n in metrics[k]] for k in keys}
    except (OSError, ValueError, LookupError, TypeError) as e:
        return {}, [f"no readable scan_metrics.json, or a partial one ({type(e).__name__})"]
    lists = {k: {"count": len(v), "names": v} for k, v in names.items()}
    failed, dropped = (len(names[k]) for k in keys)
    gaps = [f"{failed} rule pack(s) failed and {dropped} dropped"] if failed or dropped else []
    if files < 1:
        gaps.append("no file was scanned")
    semgrep = semgrep_findings(out_dir)
    if semgrep["state"] != "ran":
        gaps.append(semgrep["reason"])
    return lists, gaps


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def cached_pack(cfg: dict, name: str) -> str:
    return os.path.join(cfg["rules"]["cache"], f"c.p.{name}.json")  # upstream's own file name


def rule_gaps(cfg: dict) -> list[str]:
    """What in the rule cache is not as the install recorded it."""
    try:
        with open(cfg["rules"]["record"], encoding="utf-8") as f:
            installed = {k: v["sha256"] for k, v in json.load(f)["packs"].items()}
    except (OSError, ValueError, LookupError, TypeError, AttributeError):
        return ["no readable record of the installed rules"]
    gaps = []
    for name in sorted(cfg["rules"]["packs"]):
        try:
            if file_sha256(cached_pack(cfg, name)) != installed.get(name):
                gaps.append(f"{name} differs from the content installed")
        except OSError:
            gaps.append(f"{name} is not in the rule cache")
    return gaps


def replace_file(path: str, content: bytes, mode: int) -> None:
    with open(path + ".new", "wb") as f:
        f.write(content)
    os.chmod(path + ".new", mode)
    os.replace(path + ".new", path)


def fetch_rules(cfg: dict) -> int:
    """Fetch every pack with upstream's own tool, then replace the cache and its record; with one
    pack missing or empty nothing is replaced. The registry has no version to ask for, so the
    record says what was fetched and when. The one place that passes a proxy on."""
    rules = cfg["rules"]
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"} | {
        k: v
        for k, v in os.environ.items()
        if k.lower() in ("http_proxy", "https_proxy", "no_proxy")
    }
    content, packs = {}, {}
    try:
        with tempfile.TemporaryDirectory(prefix="hnx-raptor-rules-") as work:
            archive = os.path.join(work, "rules.zip")
            wanted = ",".join(sorted(set(rules["packs"].values())))
            p = subprocess.run(
                [*rules["fetcher"], "fetch", "--packs", wanted, "-o", archive],
                env=env, cwd=work, capture_output=True, text=True, errors="replace", timeout=900,
            )  # fmt: skip
            if not os.path.exists(archive):
                raise OSError(f"nothing was fetched: {last_line(p.stdout + p.stderr)}")
            with zipfile.ZipFile(archive) as z:
                for name, registry_name in rules["packs"].items():
                    member = f"c.p.{registry_name}.json"
                    data = z.read(member) if member in z.namelist() else b"{}"
                    count = len(json.loads(data).get("rules") or [])
                    if not count:
                        raise OSError(f"{registry_name} was not fetched, or has no rule")
                    content[name] = data
                    packs[name] = {"sha256": hashlib.sha256(data).hexdigest(), "rules": count}
        for name, data in content.items():
            replace_file(cached_pack(cfg, name), data, 0o644)
        record = {"schema": "hnx-raptor-rules/1", "fetched_utc": now(), "packs": packs}
        text = json.dumps(record, indent=2, sort_keys=True) + "\n"
        replace_file(rules["record"], text.encode(), 0o644)
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError,
            zipfile.BadZipFile) as e:  # fmt: skip
        print(f"hnx-raptor: the rules were not all replaced: {e}", file=sys.stderr)
        return 1
    print(f"fetched {len(packs)} rule packs, {sum(p['rules'] for p in packs.values())} rules")
    return 0


def check_rules(cfg: dict) -> int:
    gaps = rule_gaps(cfg)
    for gap in gaps:
        print(f"hnx-raptor: {gap}", file=sys.stderr)
    return 1 if gaps else 0


def sample_found(out_dir: str) -> bool:
    try:
        with open(os.path.join(report_dir(out_dir), "combined.sarif"), encoding="utf-8") as f:
            results = [r for part in json.load(f)["runs"] for r in part.get("results", [])]
        return any(
            r["ruleId"].endswith("." + SAMPLE_RULE)
            and r["locations"][0]["physicalLocation"]["region"]["startLine"] == SAMPLE_LINE
            for r in results
        )
    except (OSError, ValueError, LookupError, TypeError, AttributeError):
        return False


def selftest(cfg: dict) -> int:
    """Scan the built-in sample as a run would, contained and with the cached rules, and expect its
    one known finding from a complete scan. Not a run: nothing goes into the results."""
    if wrong_user(cfg, "selftest"):
        return 3
    need_containment(cfg)
    gaps = rule_gaps(cfg)
    with tempfile.TemporaryDirectory(prefix="selftest-", dir=cfg["workspace"]) as work:
        repo, out_dir = os.path.join(work, "sample"), os.path.join(work, "report")
        os.mkdir(repo)
        os.mkdir(out_dir)
        with open(os.path.join(repo, "app.py"), "w", encoding="utf-8") as f:
            f.write(SAMPLE)
        try:
            with open(os.path.join(work, "log"), "w+", encoding="utf-8", errors="replace") as log:
                code, _, _ = tool_process(
                    argv_for(cfg, f"repo:{repo}", repo), child_env(cfg, out_dir),
                    cfg["workspace"], cfg.get("selftest_timeout_s", 900), log=log,
                )  # fmt: skip
                log.seek(0)
                if code:
                    gaps.append(f"the framework ended with {code}: {last_line(log.read())}")
        except (OSError, subprocess.SubprocessError) as e:
            gaps.append(f"the framework did not run: {e}")
        gaps += scan_gaps(out_dir)[1]
        if not sample_found(out_dir):
            gaps.append("the known finding was not found")
    if gaps:
        print(f"hnx-raptor: the sample scan failed: {'; '.join(gaps)}", file=sys.stderr)
        return 1
    print(f"the sample scan found {SAMPLE_RULE}")
    return 0


def run_sast(
    cfg: dict, repo: str | None, env: dict, work: str, out_dir: str, results: dict
) -> dict[str, Unread]:
    """The tools upstream does not call, over the same checkout, each under its own time limit,
    each entry put into ``results`` as it ends. Returns what each one that came to its end left
    unread, for :func:`unread_gaps`. A finding changes nothing about the run's outcome;
    a tool that did not run or broke says so."""
    sast = cfg.get("sast")
    out = report_dir(out_dir)
    env = {k: v for k, v in env.items() if not k.startswith("RAPTOR_")}
    left: dict[str, Unread] = {}
    for name, tool in (("bandit", run_bandit), ("gosec", run_gosec)):
        if not sast or repo is None:
            results[name] = tool_result(
                "not run", "not configured" if not sast else "no checkout to read"
            )
            continue
        try:
            unread = Unread()
            results[name] = tool(sast, repo, env, work, out, unread)
            if results[name]["state"] not in BROKEN:
                left[name] = unread
            if unread.all():
                results[name]["unread"] = unread.all()
        except subprocess.TimeoutExpired:
            results[name] = tool_result(
                "timed out", f"no result within {sast[name + '_timeout_s']} s"
            )
        except Exception as e:  # any break of one tool is its own entry, never a lost run record
            results[name] = tool_result("crashed", f"{type(e).__name__}: {e}")
    return left


def some(names: list[str], most: int = 20) -> str:
    more = f" and {len(names) - most} more" if len(names) > most else ""
    return ", ".join(names[:most]) + more


def unread_gaps(cfg: dict, target: str, tools: dict, left: dict[str, Unread]) -> tuple[list, list]:
    """(why the run is degraded, what its detail says besides). Unread code that is on the site's
    list of known gaps is named and no more; a tool that broke is never covered by the list."""
    listed_as = target.partition("@")[0] if target.startswith("bundle:") else target
    gaps, applies, stale = [], [], []
    for name, tool in tools.items():
        if tool["state"] in BROKEN:
            gaps.append(f"{name} {tool['state']}: {tool['reason']}")
        if name not in left:
            continue
        mine = [e for e in cfg["_known"] if (e["target"], e["tool"]) == (listed_as, name)]
        unknown, now_known, no_longer = left[name].judge(mine)
        if unknown:
            how = "read nothing" if tool["state"] == "read nothing" else "did not read everything"
            gaps.append(f"{name} {how}: {some(unknown)}")
        applies += [f"{name}: {e['not_read']} ({e['why']})" for e in now_known]
        stale += [f"{name}: {e['not_read']}" for e in no_longer]
    notes = []
    if applies:
        notes.append(f"{len(applies)} known gap{'s' * (len(applies) > 1)}: {'; '.join(applies)}")
    if stale:
        notes.append(f"no longer needed in the list of known gaps: {'; '.join(stale)}")
    return gaps, notes


def save_record(cfg: dict, record: dict, ended: bool = True) -> None:
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    path = os.path.join(cfg["results"], record["run_id"], "summary.json")
    replace_file(path, text.encode(), 0o640)
    if ended:
        with open(os.path.join(cfg["results"], "index.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")


def unfinished(cfg: dict) -> list[dict]:
    """The records of runs that started and have no end: the one that is going, or killed ones."""
    found = []
    for name in sorted(n for n in os.listdir(cfg["results"]) if RUN_RE.match(n)):
        with contextlib.suppress(OSError, ValueError):
            with open(os.path.join(cfg["results"], name, "summary.json"), encoding="utf-8") as f:
                record = json.load(f)
            if not isinstance(record, dict):  # not one of ours
                continue
            if record.get("outcome") == "unfinished" and record.get("run_id") == name:
                found.append(record)
    return found


@contextlib.contextmanager
def locked(cfg: dict):
    """One run or rule fetch at a time; the kernel drops the lock with this process. It is on the
    workspace directory itself: a lock file in there would be the service user's to replace, and
    root, which fetches the rules, would open what it finds."""
    fd = os.open(cfg["workspace"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused(
                "another run is going (hnx-raptor runs shows it), or the rules are being fetched"
            ) from None
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def only_run(cfg: dict):
    """The lock, for a run. Whoever holds it knows that a run without an end was killed: its record
    gets one, and its checkout is removed."""
    with locked(cfg):
        for record in unfinished(cfg):
            why = "killed, or the machine stopped: no end was recorded"
            save_record(cfg, record | {"outcome": "interrupted", "detail": why})
        for name in filter(RUN_RE.match, os.listdir(cfg["workspace"])):
            shutil.rmtree(os.path.join(cfg["workspace"], name), ignore_errors=True)
        yield


def install_time(cfg: dict) -> int:
    """Changes with every install: each one adds its marker to the configuration directory (which
    only root can write) and takes it away at its end, so this tells even when it is gone again."""
    return os.stat(os.path.dirname(cfg["installing"])).st_mtime_ns


def finished_install(cfg: dict) -> int:
    """:func:`install_time`, or Refused while an install is unfinished. The time is read first, so
    a marker written in between is noticed at the end of the run."""
    before = install_time(cfg)
    try:
        os.lstat(cfg["installing"])
    except FileNotFoundError:
        return before
    raise Refused(
        "an install is going on or broke off, and a scan would use old and new parts mixed: "
        "run the install again to its end, then start this run again"
    )


def run(cfg: dict, spec: str) -> int:
    target = allowed(cfg, spec)
    kind, _, rest = target.partition(":")
    if kind == "bundle" and "@" not in rest:
        raise Refused(f"name the commit to scan: {target}@<40 or 64 hex commit>")
    if wrong_user(cfg, "run ..."):
        return 3
    if kind == "bundle":
        bundle_path(cfg, rest.partition("@")[0])
    need_containment(cfg)
    with only_run(cfg):
        return assess(cfg, target, finished_install(cfg))


def assess(cfg: dict, target: str, installed: int) -> int:
    run_id = (
        datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    )
    run_dir = os.path.join(cfg["results"], run_id)
    out_dir = os.path.join(run_dir, "report")
    os.makedirs(out_dir, mode=0o750)
    is_repo = not target.startswith("host:")
    record = {
        "schema": "hnx-raptor-run/1",
        "run_id": run_id,
        "target": target,
        "mode": "scan" if is_repo else "web",
        "started_utc": now(),
        "ended_utc": None,
        "outcome": "unfinished",
        "exit_code": None,
        "report_path": out_dir,
        "detail": "started; no end is recorded",
    }
    save_record(cfg, record, ended=False)
    outcome, code, detail = "failed", None, ""
    work = os.path.join(cfg["workspace"], run_id)
    env = child_env(cfg, out_dir)
    repo_dir, packs, notes = None, {}, []
    tools: dict = {}
    if is_repo:  # replaced as each one ends
        tools = {n: tool_result("not run", "the run was interrupted") for n in ("bandit", "gosec")}
    started_tools = False
    try:
        try:
            os.makedirs(work, mode=0o700)
            if is_repo:
                repo_dir = check_out(cfg, target, work)
            gaps = rule_gaps(cfg) if is_repo else []
            with open(os.path.join(run_dir, "run.log"), "wb") as log:
                try:
                    code, _, _ = tool_process(
                        argv_for(cfg, target, repo_dir), env, cfg["workspace"],
                        int(cfg["timeout_s"]), network=not is_repo, log=log,
                    )  # fmt: skip
                    outcome = "succeeded" if code == 0 else "failed"
                except subprocess.TimeoutExpired:
                    outcome, detail = "timed-out", f"no result within {cfg['timeout_s']} s"
            if is_repo:
                packs, missing = scan_gaps(out_dir)
                started_tools = True
                left = run_sast(cfg, repo_dir, env, work, out_dir, tools)
                gaps += missing
                gaps += [g for g in rule_gaps(cfg) if g not in gaps]  # what the scan really used
                unknown, notes = unread_gaps(cfg, target, tools, left)
                gaps += unknown
            if install_time(cfg) != installed:
                gaps.append("an install ran during the scan, which may have used old and new parts")
            if outcome == "succeeded":
                outcome, detail = "degraded" if gaps else outcome, "; ".join([*gaps, *notes])
        except Refused as e:
            outcome, detail = "refused", str(e)
        except (subprocess.SubprocessError, OSError) as e:
            outcome, detail = "failed", str(e)[:300]
        if is_repo and not started_tools:  # the run broke before they could start
            run_sast(cfg, None, env, work, out_dir, tools)
    except BaseException:  # stopped by the operator or a lost session: what ran is still recorded
        outcome, detail = "interrupted", "stopped before its end"
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
        record |= {"ended_utc": now(), "outcome": outcome, "exit_code": code, "detail": detail}
        record |= packs
        if is_repo:
            record["tools"] = {"semgrep": semgrep_findings(out_dir)} | tools
        save_record(cfg, record)
    print(json.dumps(record, sort_keys=True))
    if outcome == "refused":
        raise Refused(detail)
    return 0 if outcome == "succeeded" else 1


def analysis(cfg: dict, cmd: str, args: list[str]) -> int:
    """The steps after a scan, from the file the role installed for them."""
    module = sys.modules.get("hnx_raptor_analyse")
    if module is None:
        path = cfg.get("analyse") or os.path.join(
            os.path.dirname(__file__), "hnx_raptor_analyse.py"
        )
        spec = importlib.util.spec_from_file_location("hnx_raptor_analyse", path)
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except OSError as e:
            raise Refused("the analysis code is not installed: install the module again") from e
    return module.main(sys.modules[__name__], cfg, cmd, args)


def export(cfg: dict, dest: str) -> int:
    src = cfg["results"]
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    final = os.path.join(dest, stamp)
    if os.path.exists(final):
        raise Refused(f"{final} exists; a snapshot is never overwritten")
    os.makedirs(dest, exist_ok=True)
    stage = final + ".partial"
    shutil.rmtree(stage, ignore_errors=True)
    os.mkdir(stage, 0o700)  # owner-only from the start; it keeps the mode as the snapshot
    os.mkdir(os.path.join(stage, "files"))
    rows, skipped, unreadable = [], 0, []
    for base, dirs, names in os.walk(
        src, followlinks=False, onerror=lambda e: unreadable.append(e.filename)
    ):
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
    if unreadable or not rows:
        shutil.rmtree(stage, ignore_errors=True)
        if unreadable or skipped:
            raise Refused(f"the results cannot be read whole: {', '.join(unreadable) or src}")
        print("nothing to export: there was no run yet, and no snapshot is written")
        return 0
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
        if st.st_size != row.get("size") or file_sha256(full) != row.get("sha256"):
            raise Refused(f"{key!r} differs from the size or sha256 listed")
    for base, _dirs, names in os.walk(files, followlinks=False):
        for name in names:
            if os.path.relpath(os.path.join(base, name), files).casefold() not in seen:
                raise Refused(f"{name!r} is in the snapshot but not in its listing")
    return rows


@contextlib.contextmanager
def as_owner(tree: str):
    """Root only: act as the owner of ``tree``, so that nothing inside it is written by root."""
    owner = os.stat(tree)
    if os.geteuid() != 0 or owner.st_uid == 0:
        yield
        return
    gid = os.getegid()
    os.setgroups([owner.st_gid])
    os.setegid(owner.st_gid)
    os.seteuid(owner.st_uid)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(gid)


def restore(cfg: dict, snapshot: str) -> int:
    """Add the snapshot's runs to the results.  The snapshot may be root's alone and the results
    are the service user's: run as root, root reads and the results' owner writes."""
    rows = read_listing(snapshot)
    dest = cfg["results"]
    os.makedirs(dest, exist_ok=True)
    with as_owner(dest):
        for row in rows:
            if os.path.lexists(os.path.join(dest, row["key"])):
                raise Refused(
                    f"{row['key']!r} already exists in the results: a restore never overwrites"
                )
    umask = os.umask(0o022)
    try:
        for row in rows:
            target = os.path.join(dest, row["key"])
            stage = target + ".partial"
            with open(os.path.join(snapshot, "files", row["key"]), "rb") as source, as_owner(dest):
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(stage, "wb") as out:
                    shutil.copyfileobj(source, out, CHUNK)
                os.rename(stage, target)
    finally:
        os.umask(umask)
    print(f"restored {len(rows)} files into {dest}")
    return 0


def main(argv: list[str]) -> int:
    analyses = ("findings", "understand", "validate", "patch")
    try:
        if len(argv) > 1 and argv[1] in NOT_OFFERED:
            raise Refused(
                f"{argv[1]} is not offered: no exploit, no proof of concept against anything "
                "running, no fuzzing, no host or URL to aim at"
            )
        if len(argv) < 2 or argv[1] not in (
            *analyses,
            "list",
            "probe",
            "selftest",
            "rules",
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
        if cmd in analyses:
            return analysis(cfg, cmd, args)
        if cmd == "list":
            if cfg["_allow"]:
                print("\n".join(cfg["_allow"]))
            return 0
        if cmd == "probe":
            return probe(cfg)
        if cmd == "selftest":
            return selftest(cfg)
        if cmd == "runs":
            path = os.path.join(cfg["results"], "index.jsonl")
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    sys.stdout.write(f.read())
            for record in unfinished(cfg):
                print(json.dumps(record, sort_keys=True))
            return 0
        if len(args) != 1:
            raise Refused(f"{cmd} takes exactly one argument")
        if cmd == "rules":
            if args[0] not in ("check", "fetch"):
                raise Refused("rules takes check or fetch")
            if args[0] == "check":
                return check_rules(cfg)
            with locked(cfg):
                return fetch_rules(cfg)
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
