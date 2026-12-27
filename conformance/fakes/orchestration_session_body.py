#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The runner body for the ``orchestration`` conformance run: one session of the controller.

The controller's agent runner (``orchestrator/internal/runner/agent``, ADR-0051) runs it once per
attempt under the development launcher, as tools/orchestration_conformance.py configures it. It
keeps the agent-runner contract's process side: it reads the session spec and the prompt from
``$CREDENTIALS_DIRECTORY``, refuses a spec naming a gateway other than ``$HNX_GATEWAY_URL`` or a
grants file that does not match ``$HNX_GRANTS_SHA256`` (exit 70, which nothing maps: Internal),
appends its usage stream to ``$HNX_RUN_DIR/usage.jsonl`` and writes its answer to
``$HNX_RUN_DIR/answer``.

It makes no model call. The prompt starts with the job's task description, where the adapter
(``homelabnext.conform.adapters.orchestrator``) puts one job line:
``hnx-conform-job:<base64url JSON>`` naming its loopback handler host, the job and its
parameters. This script finds the line, asks the handler host to run the job's handler, and
answers as a session does. The job line is controller data (any client of its API can read or
write a task description), so the only URL it ever posts to is ``/run`` on IPv4 loopback
(:data:`LOOPBACK`): a callback with another scheme (``file://`` included), host, userinfo, path
or query is refused.

* success: the answer ``{"hnx_result": ...}``, an ``end`` record and exit 0, which the runner
  returns as the session's answer and the queue stores as ``response_body``;
* failure: the error on stderr, an ``end`` record and exit 1, which the configured
  ``exit_classes`` maps to ``turn-failed`` with a bounded excerpt of stderr, which reaches
  ``local_failed_reason``.

With ``--exec`` it is the same session under the controller's exec runner (``runner.kind: exec``,
or an exec profile under ``runner.kind: profile``): the prompt on stdin, the run id in
``$HNX_RUN_ID``, the answer on stdout, and no spec, grants file or usage stream (the exec runner
has none); a failure is still the error on stderr and exit 1.

A prompt with a probe line (``hnx-conform-probe:<seconds>``, :func:`probe`) needs no handler host:
the session holds for that long and answers which runner ran it and whether another probe session
was running meanwhile. The harness's mixed run (``--runner profile``) queues one on each runner.

It records its pid for the harness's fault injection (:func:`write_pid_file`). Standard library
only: it runs under ``python3 -I``, not the repository's environment.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

#: the job line prefix; homelabnext.conform.adapters.orchestrator.JOB_MARKER is the same
JOB_MARKER = "hnx-conform-job:"
CALL_TIMEOUT_S = 120.0
#: the handler host is always on IPv4 loopback (homelabnext.conform.adapters.orchestrator)
LOOPBACK = "127.0.0.1"  # no-raw-endpoint: allow the handler host is local by design
EXIT_FAILED = 1
EXIT_REFUSED = 70
#: the handler raised ``Unavailable``: the gateway's concurrency cap, to the runner
EXIT_BUSY = 75
#: the exit_classes the harness configures for this body
EXIT_CLASSES = {EXIT_FAILED: "turn-failed", EXIT_BUSY: "concurrency-limited"}


def run_url(callback: Any) -> str | None:
    """``http://<LOOPBACK>:<port>/run`` for a callback that is exactly the loopback handler host
    (``http://<LOOPBACK>:<port>``, an optional trailing ``/``), else ``None``."""
    if not isinstance(callback, str):
        return None
    try:
        parts = urlsplit(callback)
        port = parts.port
    except ValueError:
        return None
    if (
        parts.scheme != "http"
        or port is None
        or parts.netloc != f"{LOOPBACK}:{port}"  # no userinfo, no other host
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        return None
    return f"http://{LOOPBACK}:{port}/run"


def decode(prompt: str) -> dict[str, Any] | None:
    """The job the adapter encoded into ``prompt``, or ``None`` when there is no job line."""
    for line in prompt.splitlines():
        line = line.strip()
        if line.startswith(JOB_MARKER):
            raw = line[len(JOB_MARKER) :].strip()
            try:
                doc = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
            except ValueError:
                return None
            return doc if isinstance(doc, dict) else None
    return None


@functools.cache
def _opener() -> urllib.request.OpenerDirector:
    """One proxy-free opener per process: building one loads the CA bundle, and the conformance
    rig calls :func:`answer` in-process for every job."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _post(url: str, body: dict[str, Any]) -> dict[str, Any]:
    # the handler host is always loopback; never route it through a proxy from the environment
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with _opener().open(req, timeout=CALL_TIMEOUT_S) as resp:
        doc = json.loads(resp.read())
    if not isinstance(doc, dict):
        raise ValueError("handler host answered something other than an object")
    return doc


def answer(
    prompt: str,
    *,
    post: Callable[[str, dict[str, Any]], dict[str, Any]] = _post,
    traceparent: str = "",
) -> tuple[int, str, str, str]:
    """``(exit status, answer, error, session id)`` for one session given ``prompt``;
    ``traceparent`` (the spec's, the agent runner's session) is told to the handler host."""
    job = decode(prompt)
    if job is None:
        return EXIT_FAILED, "", f"no {JOB_MARKER} line in the prompt: not a conformance job", ""
    url = run_url(job.get("callback"))
    if url is None:
        return EXIT_FAILED, "", f"job callback is not http://{LOOPBACK}:<port>: refused", ""
    session = f"hnx-{job.get('token')}"
    body = {k: job.get(k) for k in ("token", "mac", "job", "params")}
    if traceparent:
        body["traceparent"] = traceparent
    try:
        got = post(url, body)
    except urllib.error.HTTPError as exc:
        return EXIT_FAILED, "", f"conformance handler host did not answer: HTTP {exc.code}", session
    except (OSError, ValueError) as exc:
        why = f"{type(exc).__name__}: {exc}"
        return EXIT_FAILED, "", f"conformance handler host did not answer: {why}", session
    if got.get("ok"):
        return (
            0,
            json.dumps({"hnx_result": got.get("result")}, ensure_ascii=False) + "\n",
            "",
            session,
        )
    code = EXIT_BUSY if got.get("busy") else EXIT_FAILED
    return code, "", str(got.get("error") or "handler failed"), session


#: where the session records its pid for the conformance harness's fault injection: the
#: adapter's ``kill(run_id)`` reads ``<dir>/<run id>.pid``
PID_DIR_ENV = "HNX_CONFORM_PID_DIR"
_RUN_ID = re.compile(r"^[0-9a-f]{32}$")
#: the usage stream's session id (schemas/runner/usage_record.schema.json)
_SESSION_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def write_pid_file(environ: Mapping[str, str], run_id: str, pid: int) -> Path | None:
    """Record ``pid`` as the session of ``run_id`` (the spec's) under ``HNX_CONFORM_PID_DIR``
    (written to a temporary name, then renamed, so a reader never sees a partial file); ``None``
    when the variable is unset or the run id is not a controller's."""
    directory = environ.get(PID_DIR_ENV)
    if not directory or not _RUN_ID.match(run_id):
        return None
    path = Path(directory) / f"{run_id}.pid"
    tmp = path.with_suffix(f".pid.{pid}.tmp")
    tmp.write_text(f"{pid}\n", encoding="ascii")
    os.replace(tmp, path)
    return path


#: the probe line: ``hnx-conform-probe:<seconds to hold>``
PROBE_MARKER = "hnx-conform-probe:"
MAX_PROBE_HOLD_S = 10.0


def probe(prompt: str, runner: str, environ: Mapping[str, str]) -> tuple[int, str, str] | None:
    """``(exit status, answer, error)`` for a prompt with a probe line, else ``None``.

    The session takes ``<HNX_CONFORM_PID_DIR>/probe.lock`` exclusively, holds for the line's
    seconds and answers ``{"hnx_result": {"runner": runner, "overlap": bool}}``: ``overlap`` is
    whether the lock was already taken, which is another probe session running at the same time
    (two that the controller admitted together)."""
    for line in prompt.splitlines():
        line = line.strip()
        if not line.startswith(PROBE_MARKER):
            continue
        try:
            hold = float(line[len(PROBE_MARKER) :])
        except ValueError:
            return EXIT_FAILED, "", "the probe line names no number of seconds"
        directory = environ.get(PID_DIR_ENV)
        if not directory or not 0 <= hold <= MAX_PROBE_HOLD_S:
            return EXIT_FAILED, "", f"a probe needs {PID_DIR_ENV} and 0 to 10 seconds"
        lock = Path(directory) / "probe.lock"
        try:
            os.close(os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            overlap = False
        except FileExistsError:
            overlap = True
        try:
            time.sleep(hold)
        finally:
            if not overlap:
                lock.unlink(missing_ok=True)
        doc = {"hnx_result": {"runner": runner, "overlap": overlap}}
        return 0, json.dumps(doc) + "\n", ""
    return None


def main_exec() -> int:  # pragma: no cover - exercised as a subprocess in the live run
    """One session under the exec runner: the prompt on stdin, the answer on stdout."""
    prompt = sys.stdin.read()
    pid_file = write_pid_file(os.environ, os.environ.get("HNX_RUN_ID", ""), os.getpid())
    try:
        probed = probe(prompt, "exec", os.environ)
        code, text, err = probed if probed is not None else answer(prompt)[:3]
    finally:
        if pid_file is not None:
            pid_file.unlink(missing_ok=True)
    if code == 0:
        sys.stdout.write(text)
    if err:
        sys.stderr.write(err + "\n")
    return code


def _cred(name: str) -> bytes:
    with open(os.path.join(os.environ["CREDENTIALS_DIRECTORY"], name), "rb") as f:
        return f.read()


def _refused(environ: Mapping[str, str], spec: dict[str, Any]) -> str | None:
    """Why the contract's inputs are refused, or ``None``."""
    if spec.get("target", {}).get("gateway_url") != environ.get("HNX_GATEWAY_URL"):
        return "the spec's gateway is not the pinned one"
    with open(environ["HNX_GRANTS_FILE"], "rb") as f:
        raw = f.read()
    if "sha256:" + hashlib.sha256(raw).hexdigest() != environ.get("HNX_GRANTS_SHA256"):
        return "the grants file does not match its pin"
    if any(s not in json.loads(raw).get("servers", {}) for s in spec.get("servers") or []):
        return "the spec names a server the grants file lacks"
    return None


def main() -> int:  # pragma: no cover - exercised as a subprocess in the live run
    spec = json.loads(_cred("spec"))
    if (why := _refused(os.environ, spec)) is not None:
        print(f"orchestration_session_body: {why}", file=sys.stderr)
        return EXIT_REFUSED
    out = os.environ["HNX_RUN_DIR"]
    pid_file = write_pid_file(os.environ, spec.get("run_id", ""), os.getpid())
    try:
        prompt = _cred(spec["prompt"]["credential"]).decode()
        probed = probe(prompt, "agent", os.environ)
        if probed is not None:
            code, text, err, session = (*probed, "")
        else:
            code, text, err, session = answer(prompt, traceparent=spec.get("trace") or "")
        end: dict[str, Any] = {"type": "end", "turns": 1}
        if _SESSION_ID.fullmatch(session):
            end["session_id"] = session
        if code == 0:
            with open(os.path.join(out, "answer"), "w", encoding="utf-8") as f:
                f.write(text)
        with open(os.path.join(out, "usage.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(end, separators=(",", ":")) + "\n")
    finally:
        # a session that ends removes its pid file: one left behind is a session that was killed
        if pid_file is not None:
            pid_file.unlink(missing_ok=True)
    if err:
        sys.stderr.write(err + "\n")
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main_exec() if sys.argv[1:] == ["--exec"] else main())
