# SPDX-License-Identifier: Apache-2.0
"""What runs inside the box of :mod:`homelabnext.codemode.bwrap_executor`.

The executor hands this file's text to bwrap, so it imports the standard library only.  Its
standard input is one stream socket to the executor, the only way out of the box: it says it is
ready, gets the program, sends each broker call as a line and gets the reply as a line, and sends
the result.  It holds no broker token and no address: the executor adds them.  Nothing here
enforces anything, since the program runs in this process; the caps, the call cap and the pause
are the executor's, outside the box.
"""

from __future__ import annotations

import builtins
import contextlib
import json
import os
import resource
import signal
import sys
import threading


class Denied(Exception):
    """The broker denied the call (``reason`` is the broker's, or ``call-cap-reached``)."""

    def __init__(self, action: str, reason: str) -> None:
        super().__init__(f"{action}: {reason}")
        self.action, self.reason = action, reason


class Error(Exception):
    """The broker answered with an error, or could not be reached (``broker-unreachable``)."""

    def __init__(self, action: str, reason: str) -> None:
        super().__init__(f"{action}: {reason}")
        self.action, self.reason = action, reason


class Paused(BaseException):
    """The call needs approval: the run is paused.  Not an ``Exception``, so ``except
    Exception`` does not swallow it; every later call raises it again."""


def _send(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _line(fd: int, buf: bytearray) -> bytes:
    """One line from the executor (b"" at its end); what follows it stays in ``buf``."""
    while b"\n" not in buf:
        chunk = os.read(fd, 65536)
        if not chunk:
            return b""
        buf += chunk
    line, _, rest = bytes(buf).partition(b"\n")
    buf[:] = rest
    return line


#: the longest request line the executor takes (its MAX_LINE_BYTES)
LINE_MAX = 1 << 20


class Broker:
    Denied, Error, Paused = Denied, Error, Paused

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._buf = bytearray()
        self._lock = threading.Lock()  # one call at a time: the replies have no ids

    def __repr__(self) -> str:
        return "<broker>"

    def call(self, action, args=None, *, target=None, related=None):
        return self._ask("call", action, args, target, related)

    def submit(self, action, args=None, *, target=None, related=None):
        """Submit the action for approval: the broker stores the request and the run pauses."""
        return self._ask("submit", action, args, target, related)

    def _ask(self, op, action, args, target, related):
        request = {"action": action, "args": args or {}}
        if op != "call":
            request["op"] = op
        if target is not None:
            request["target"] = target
        if related is not None:
            request["related"] = related
        line = json.dumps({"broker": request}).encode() + b"\n"
        if len(line) > LINE_MAX:  # sent, it would end the run instead of this one call
            raise Error(action, "request-too-large")
        try:
            with self._lock:
                _send(self._fd, line)
                reply = json.loads(_line(self._fd, self._buf))
        except (OSError, ValueError):
            raise Error(action, "broker-unreachable") from None
        return self._value(action, reply)

    def _value(self, action, reply):
        """The broker's reply as the value of the call, or the exception it stands for."""
        if reply.get("ok") is True:
            return reply.get("value")
        if reply.get("denied"):
            raise Denied(action, str(reply.get("reason", "")))
        if reply.get("pending"):
            raise self._pending(action, reply)
        raise Error(action, str(reply.get("reason", "")))

    def _pending(self, action, reply):
        """What a pending reply raises (the executor itself records the pause)."""
        return Paused(action)


def _message(exc: BaseException) -> str:
    """The exception as one line of text, roughly bounded (the executor cleans and cuts it)."""
    return f"{type(exc).__name__}: {exc}"[:8000]


def _failed(kind: str, message: str) -> dict:
    return {"status": "error", "error": {"kind": kind, "message": message}}


def _execute(source: str, glb: dict) -> dict:
    """Compile and run the program in ``glb``; the result header of how it ended."""
    try:
        code = compile(source, "<program>", "exec")
    except (SyntaxError, ValueError) as exc:
        return _failed("syntax", _message(exc))
    try:
        exec(code, glb)
    except Denied:
        return {"status": "denied"}
    except Error as exc:
        return _failed("broker", _message(exc))
    except SystemExit as exc:
        if exc.code not in (None, 0):
            return _failed("runtime", f"SystemExit: {exc.code}")
    except BaseException as exc:  # Paused included: the executor knows the run paused
        return _failed("runtime", _message(exc))
    return {"status": "ok"}


def _program(fd: int, job: dict) -> None:
    """The program's own process: the prelude, the program, then the result."""
    # the program's process is the first to go when memory runs out
    with contextlib.suppress(OSError), open("/proc/self/oom_score_adj", "w") as f:
        f.write("1000")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    cpu = int(job["cpu_backstop_s"])
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
    glb = {"__name__": "__program__", "__builtins__": builtins, "broker": Broker(fd)}
    try:  # the prelude first, in the program's namespace (rule h): a failure is the sandbox's
        exec(compile(job["prelude"], "<prelude>", "exec"), glb)
    except BaseException as exc:
        header = _failed("sandbox", "the prelude failed: " + _message(exc))
    else:
        header = _execute(job["program"], glb)
    body = b""
    if header["status"] == "ok":
        try:
            # the pinned serialization (protocols/codemode_executor.py VALUE_JSON)
            body = json.dumps(
                glb.get("result"), ensure_ascii=False, separators=(",", ":"), allow_nan=False
            ).encode()
        except (TypeError, ValueError, RecursionError, MemoryError) as exc:
            header = _failed("runtime", "the value is not JSON: " + _message(exc))
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):  # the program may have replaced or closed it
            stream.flush()
    # a broken pipe: the executor stopped reading, the value being longer than it keeps
    with contextlib.suppress(OSError):
        _send(fd, json.dumps({"done": header, "size": len(body)}).encode() + b"\n" + body)


def main() -> None:
    fd = os.dup(0)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.closerange(3, fd)  # nothing else that was inherited stays open
    os.closerange(fd + 1, os.sysconf("SC_OPEN_MAX"))
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    buf = bytearray()
    _send(fd, b'{"ready": true}\n')
    line = _line(fd, buf)
    if not line:
        return
    job = json.loads(line)
    pid = os.fork()
    if pid == 0:
        try:
            _program(fd, job)
        finally:
            os._exit(0)
    _, status = os.waitpid(pid, 0)
    with contextlib.suppress(OSError):
        _send(fd, json.dumps({"exit": os.waitstatus_to_exitcode(status)}).encode() + b"\n")
        while os.read(fd, 65536):  # stay until the executor has read the box's counters
            pass


if __name__ == "__main__":
    main()
