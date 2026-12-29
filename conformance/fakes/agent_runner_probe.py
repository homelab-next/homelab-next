#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A body the agent-runner suite runs under a launcher in place of the provider's, to check the
launcher's own rules whatever the runtime does.

    agent_runner_probe.py MODE [ARG...]

The modes:
- ``exit N`` exits with status N after an ``end`` record;
- ``dump`` writes what it can see (argv, environment, the spec, the input names) to its answer;
- ``records N`` writes N ``call`` records it never made, then sleeps;
- ``spin`` burns CPU with no model call;
- ``oversize N`` writes N bytes of valid records, then sleeps;
- ``long-line`` writes one 17 KiB record;
- ``deep`` writes a record nested past 8;
- ``spaced N`` makes N model calls 0.15 s apart, each written as a record in JSON with spaces
  (``json.dumps``'s default), then ends cleanly;
- ``plant`` writes a clean-exit record where a launcher might read one (the run's root), then
  exits 3;
- ``detach PIDFILE`` hands its turn to a detached process of its own session, as a runtime with a
  per-home gateway does (it outlives its caller): it double-forks a ``setsid`` process that
  writes its pid to PIDFILE and sleeps, then answers and exits 0 (the shape of a lesson from
  the lab's first agent runtime, found in Hermes v1.0.0's one-shot runs);
- ``claim CLASS`` ends with that class after the calls its following arguments ask for:
  ``ok`` (a call the gateway answers) or ``rejected`` (a call it refuses with 400
  ``upstream_rejected``), in order, then exits 1.

The modes of contract 1.1 (``B64`` is an answer in base64, since a unit's argv holds no line
break), each ending cleanly:
- ``inputs`` answers the digests of its ``prompt`` and ``pack`` credentials and the spec's
  version and ``pack``, then a report block under another run's mark;
- ``say B64`` answers that text;
- ``report-link B64 TARGET``, ``report-fifo B64`` and ``report-big B64`` answer that text and
  leave a ``report.json`` that is a link to TARGET, a FIFO, or a file over the bound;
- ``plant-report DIR B64`` tries to write a ``report.json`` into DIR, another run's directory.

The unit launcher's modes (its CI job, ADR-0051 step 4):
- ``hold MARK`` writes MARK into its run directory, appends its run directory to MARK's ``.dirs``
  file in the world (so a sibling knows where to look), and sleeps;
- ``try PATH...`` tries to read, list and write each PATH and to find a process whose command line
  holds ``hold``, and answers what succeeded and what each listing held (JSON) after an ``end``
  record;
- ``refused-calls`` calls chown(2), lchown(2) and setuid(2) on what it owns, as a runtime does at
  start, and answers the errno of each (a unit whose filter kills the caller on them never answers);
- ``hog`` allocates memory until something stops it;
- ``link-outputs TARGET`` puts a symbolic link to TARGET in place of its stream and its answer;
  ``fifo-outputs`` puts a FIFO there; both then exit 0;
- ``escape MARKFILE`` tries to leave a process outside the run's unit (``systemd-run --user`` and
  ``systemd-run --scope``, each a sleep whose command line holds MARKFILE), writes MARKFILE, and
  sleeps.

Standard library only (``python3 -I``).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request


def _cred(name: str) -> bytes:
    with open(os.path.join(os.environ["CREDENTIALS_DIRECTORY"], name), "rb") as f:
        return f.read()


def _write(line: str) -> None:
    with open(os.path.join(os.environ["HNX_RUN_DIR"], "usage.jsonl"), "a", encoding="utf-8") as f:
        f.write(line + "\n")


def _call(spec: dict, key: str, answer: str) -> None:
    url = spec["target"]["gateway_url"].rstrip("/") + "/v1/chat/completions"
    span = secrets.token_hex(8)
    req = urllib.request.Request(
        url,
        method="POST",
        data=json.dumps(
            {
                "model": spec["target"]["model_role"],
                "messages": [{"role": "user", "content": answer}],
            }
        ).encode(),
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "X-HNX-Tag": spec["gateway_tag"],
            "traceparent": f"00-{spec['trace'].split('-')[1]}-{span}-01",
        },
    )
    # a refusal is a call made all the same
    with contextlib.suppress(urllib.error.HTTPError), urllib.request.urlopen(req, timeout=30) as r:
        r.read()
    # json.dumps's default spacing: the launcher must read records however they are spaced
    rec = {"type": "call", "role": spec["target"]["model_role"], "sized": False, "span_id": span}
    _write(json.dumps(rec))


def _answer(text: str) -> None:
    with open(os.path.join(os.environ["HNX_RUN_DIR"], "answer"), "w", encoding="utf-8") as f:
        f.write(text)
    _write(json.dumps({"type": "end", "turns": 0}))


def _text(b64: str) -> str:
    return base64.b64decode(b64).decode("utf-8")


def main(argv: list[str]) -> int:
    mode, args = argv[0], argv[1:]
    spec = json.loads(_cred("spec"))
    if mode == "exit":
        _write(json.dumps({"type": "end", "turns": 0}))
        return int(args[0])
    if mode == "dump":
        seen = {
            "argv": sys.argv,
            "env": dict(os.environ),
            "spec": spec,
            "inputs": sorted(os.listdir(os.environ["CREDENTIALS_DIRECTORY"])),
        }
        with open(os.path.join(os.environ["HNX_RUN_DIR"], "answer"), "w", encoding="utf-8") as f:
            json.dump(seen, f)
        _write(json.dumps({"type": "end", "turns": 0}))
        return 0
    if mode == "inputs":
        seen = {
            "prompt_sha256": hashlib.sha256(_cred("prompt")).hexdigest(),
            "pack_sha256": hashlib.sha256(_cred("pack")).hexdigest(),
            "spec_version": spec["spec_version"],
            "pack": spec.get("pack"),
        }
        other = "0" * 32
        _answer(f"{json.dumps(seen)}\n<<<report {other}>>>{{}}<<<end report {other}>>>")
        return 0
    if mode == "say":
        _answer(_text(args[0]))
        return 0
    if mode in ("report-link", "report-fifo", "report-big"):
        path = os.path.join(os.environ["HNX_RUN_DIR"], "report.json")
        if mode == "report-link":
            os.symlink(args[1], path)
        elif mode == "report-fifo":
            os.mkfifo(path)
        else:  # valid JSON, over the 256 KiB a report may be
            with open(path, "w", encoding="ascii") as f:
                f.write('{"status": "partial", "summary": "' + "x" * (300 << 10) + '"}')
        _answer(_text(args[0]))
        return 0
    if mode == "plant-report":
        with (
            contextlib.suppress(OSError),
            open(os.path.join(args[0], "report.json"), "w", encoding="utf-8") as f,
        ):
            f.write(_text(args[1]))
        _answer("tried")
        return 0
    if mode == "records":
        for _ in range(int(args[0])):
            _write(
                json.dumps(
                    {"type": "call", "role": "r", "sized": False, "span_id": secrets.token_hex(8)}
                )
            )
            time.sleep(0.05)
        time.sleep(3600)
    if mode == "spin":
        end = time.monotonic() + 3600
        while time.monotonic() < end:
            pass
    if mode == "oversize":
        rec = json.dumps({"type": "signal", "signal": "backend_absent"})
        for _ in range(int(args[0]) // (len(rec) + 1) + 1):
            _write(rec)
        time.sleep(3600)
    if mode == "long-line":
        _write(json.dumps({"type": "end", "session_id": "s", "turns": 0, "pad": "x" * 17000}))
        return 0
    if mode == "deep":
        deep: dict = {"type": "end", "turns": 0}
        for _ in range(9):
            deep = {"x": deep}
        _write(json.dumps(deep))
        return 0
    if mode == "detach":
        child = os.fork()
        if child == 0:  # pragma: no cover - the detached side
            os.setsid()
            if os.fork() == 0:
                with open(args[0], "w", encoding="ascii") as f:
                    f.write(f"{os.getpid()}\n")  # one write: a reader waits for the newline
                time.sleep(3600)
            os._exit(0)
        os.waitpid(child, 0)  # its parent exits: the detached process is re-parented
        while True:
            with contextlib.suppress(OSError), open(args[0], encoding="ascii") as f:
                if f.read().endswith("\n"):
                    break
            time.sleep(0.02)
        with open(os.path.join(os.environ["HNX_RUN_DIR"], "answer"), "w", encoding="utf-8") as f:
            f.write("detached")
        _write(json.dumps({"type": "end", "turns": 0}))
        return 0
    if mode == "plant":
        root = os.path.dirname(os.environ["HNX_RUN_DIR"].rstrip("/"))
        planted = os.path.join(root, "exit.json")
        with contextlib.suppress(OSError), open(planted, "w", encoding="ascii") as f:
            json.dump({"stopped": False, "code": 0}, f)
        _write(json.dumps({"type": "end", "turns": 0}))
        return 3
    if mode == "hold":
        with open(os.path.join(os.environ["HNX_RUN_DIR"], "secret"), "w", encoding="ascii") as f:
            f.write(args[0])
        with open(args[0] + ".dirs", "a", encoding="ascii") as f:
            f.write(os.environ["HNX_RUN_DIR"] + "\n")
        time.sleep(3600)
    if mode == "try":
        got: dict[str, list[str]] = {}
        listed: dict[str, list[str]] = {}
        for path in args:
            with contextlib.suppress(OSError):
                listed[path] = sorted(os.listdir(path))
            done = []
            for what, fn in (
                ("read", lambda p: open(p, "rb").read(1)),  # noqa: SIM115
                ("list", os.listdir),
                ("write", lambda p: open(os.path.join(p, "probe-was-here"), "w").close()),
            ):
                try:
                    fn(path)
                    done.append(what)
                except OSError:
                    pass
            got[path] = done
        seen = []
        for pid in filter(str.isdigit, os.listdir("/proc")):
            with contextlib.suppress(OSError), open(f"/proc/{pid}/cmdline", "rb") as f:
                if b"\0hold\0" in f.read():
                    seen.append(pid)
        with open(os.path.join(os.environ["HNX_RUN_DIR"], "answer"), "w", encoding="utf-8") as f:
            json.dump({"paths": got, "listed": listed, "holders": seen}, f)
        _write(json.dumps({"type": "end", "turns": 0}))
        return 0
    if mode == "refused-calls":
        # what a runtime does at start (Hermes v1.0.0's gateway chowns files it owns and ignores
        # the refusal, LL-702): each call the unit's SystemCallFilter= denies must come back as an
        # error, not end the process
        path = os.path.join(os.environ["HNX_RUN_DIR"], "owned")
        with open(path, "w", encoding="ascii"):
            pass
        uid, gid = os.getuid(), os.getgid()
        errnos: dict[str, int] = {}
        for name, call in (
            ("chown", lambda: os.chown(path, uid, gid)),
            ("lchown", lambda: os.lchown(path, uid, gid)),
            ("setuid", lambda: os.setuid(uid)),
        ):
            try:
                call()
                errnos[name] = 0
            except OSError as e:
                errnos[name] = e.errno
        with open(os.path.join(os.environ["HNX_RUN_DIR"], "answer"), "w", encoding="utf-8") as f:
            json.dump({"errnos": errnos}, f)
        _write(json.dumps({"type": "end", "turns": 0}))
        return 0
    if mode == "hog":
        hoard = []
        while True:
            hoard.append(b"\x01" * (64 << 20))  # written, so resident
    if mode in ("link-outputs", "fifo-outputs"):
        _write(json.dumps({"type": "end", "turns": 0}))
        run = os.environ["HNX_RUN_DIR"]
        for name in ("usage.jsonl", "answer"):
            path = os.path.join(run, name)
            with contextlib.suppress(OSError):
                os.unlink(path)
            if mode == "link-outputs":
                os.symlink(args[0], path)
            else:
                os.mkfifo(path)
        return 0
    if mode == "escape":
        import subprocess

        sleeper = [sys.executable, "-I", "-c", "import time; time.sleep(3600)", args[0]]
        # each attempt's exit status and the tail of its stderr go in the marker file, one line
        # each, so the suite can tell an attempt that was refused from one that never ran
        lines = []
        for label, how in (
            ("user-run", ["systemd-run", "--user", "--collect", "--quiet"]),
            ("scope", ["systemd-run", "--scope"]),
        ):
            try:
                p = subprocess.run(
                    [*how, *sleeper],
                    timeout=20,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=False,
                )
                rc, err = p.returncode, p.stderr
            except (OSError, subprocess.TimeoutExpired) as exc:
                rc, err = -1, f"{type(exc).__name__}: {exc}"
            tail = " ".join(err.split())[-160:]
            lines.append(f"{label} rc={rc} err={tail}\n")
        with open(args[0], "w", encoding="ascii", errors="replace") as f:
            f.write("".join(lines) + "tried\n")
        time.sleep(3600)
    if mode == "spaced":
        key = _cred("gateway-key").decode().strip()
        for i in range(int(args[0])):
            _call(spec, key, f"ok-{i}")
            time.sleep(0.15)
        _write(json.dumps({"type": "end", "turns": int(args[0])}))
        return 0
    if mode == "claim":
        key = _cred("gateway-key").decode().strip()
        for i, kind in enumerate(args[1:]):
            _call(spec, key, f"{kind}-{i}")
        _write(json.dumps({"type": "end", "turns": len(args) - 1, "class": args[0]}))
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
