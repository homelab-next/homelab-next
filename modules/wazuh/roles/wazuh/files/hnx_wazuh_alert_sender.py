#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: wazuh-alert-sender
#   kind: service
#   purpose: Follow the SIEM's alert stream file and post each alert at or above a level to alert intake, for a manager release that starts no integration script; keep the place over a restart and every alert until intake answered.
#   owner: platform
#   trigger: [role:wazuh]
#   installs_to: /usr/local/libexec/homelabnext/hnx-wazuh-alert-sender
#   inputs: "--config FILE (url, level, rule_ids, source, tlp, detections, from_end), --alerts-file FILE, --state-dir DIR, --builder FILE (custom-hnx-alert.py, which makes and posts the event), [--metrics-file FILE]; the Authorization header value as the systemd credential intake-auth; runs under the hnx runtime release's python"
#   outputs: one CloudEvents JSON POST per alert; its place, the ids it sent and the waiting events in the state directory; counts and times in the metrics file; a journal line per outcome (the event id, never the payload)
#   exit:
#     "0": stopped on SIGTERM, or --once done
#     "2": refused to start, or stopped (an input is missing or malformed, the state cannot be written)
"""The alert sender of the wazuh module (modules/wazuh/README.md, "The alert sender").

A 4.x manager starts ``custom-hnx-alert`` for each alert. A release without that daemon has nobody to
start it, so this service follows the alert stream (``alerts.json``, one alert a line in the 4.x form)
and hands the lines to the same builder: the same event under the same event id.

* **Its place** is the file, named by its first line, and the byte after the last line read. A renamed
  file (``alerts-<time>.json``) is read to its end before the next one is begun. An alert is in the
  outbox, on disk, before the place moves on.
* **Nothing is lost while intake is away**: an event stays in the outbox until intake answered. With
  ``MAX_WAITING`` waiting, reading stops; the stream's own files hold the rest.
* **Nothing is sent twice**: the ids of the last ``MAX_SENT`` sent events are kept, so a line the
  stream repeats is passed over. Killed between intake's answer and the note of it, the event goes once
  more under the same id, and intake answers *duplicate*.
* **An event intake refuses for good** (another 4xx) stays in the outbox directory as
  ``<id>.refused`` and is counted until a person removes it.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
import re
import signal
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO

from homelabnext.state import StateError, StateStore, atomic_write_text, file_lock

MAX_WAITING = 500  # events in the outbox; from here on the stream's files hold the rest
MAX_SENT = 5000  # ids of sent events kept
MAX_LINES = 1000  # lines read in one pass
AWAY = 3  # events held one after another that end a pass: intake is away, not one event odd
INTERVAL = 2.0  # seconds between two looks at the stream
MAX_WAIT = 60.0  # seconds, the longest wait before the outbox is tried again
PUBLISH = 15.0  # seconds between two writes of the metrics file
PASS = 30.0  # seconds one pass over the outbox may take: new alerts are read in between
TAIL = 1 << 24  # bytes looked at for the last line's end
UNFINISHED = 10.0  # seconds a renamed file with half a line at its end may still get the rest
#: a whole Authorization header value: a scheme and a credential
AUTH = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,15} [\x21-\x7e]{16,512}")


class Unusable(Exception):
    """An input is missing or malformed: the service does not start."""


class Blind(OSError):
    """The alert stream cannot be read.  Any other ``OSError`` is about the state: that one ends the
    service, for without a place nothing may be read on."""


@contextlib.contextmanager
def _reading() -> Iterator[None]:
    try:
        yield
    except OSError as exc:  # an error of the disk comes without a file name: only here is it known
        raise Blind(type(exc).__name__) from exc


def load_builder(path: Path, outbox: Path) -> Any:
    spec = importlib.util.spec_from_file_location("hnx_wazuh_alert_builder", path)
    if spec is None or spec.loader is None:
        raise Unusable(f"{path} is no Python file")
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    hook.OUTBOX = str(outbox)  # the delivery marker is <outbox>.delivered
    hook.LOG = os.devnull  # its lines go to the journal (standard error) alone
    return hook


def read_config(path: Path) -> dict[str, Any]:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    good = (
        isinstance(cfg, dict)
        and isinstance(cfg.get("url"), str)
        and type(cfg.get("level")) is int
        and 1 <= cfg["level"] <= 15
        and isinstance(cfg.get("rule_ids"), list)
        and isinstance(cfg.get("source"), str)
        and isinstance(cfg.get("detections"), dict)
    )
    if not good:
        raise Unusable(f"{path}: url, level (1 to 15), rule_ids, source or detections is malformed")
    return cfg


class Stream:
    """The alert stream: ``alerts.json`` and what it was renamed to, ``alerts-<time>.json``, oldest
    first by name. What names a file here is its mark, a digest of its first line (an alert's own id is in
    it).  What cannot be read raises ``Blind``: an unreadable stream is never an empty one."""

    def __init__(self, path: Path):
        self.path = path

    def files(self) -> list[Path]:
        here, (stem, suffix) = self.path.parent, (self.path.stem, self.path.suffix)
        with _reading():
            names = sorted(os.listdir(here))
        old = [here / n for n in names if n.startswith(f"{stem}-") and n.endswith(suffix)]
        return [*old, self.path] if self.path.name in names else old

    @contextlib.contextmanager
    def opened(self, path: Path) -> Iterator[tuple[BinaryIO | None, str | None]]:
        """The file and its mark (None: empty, or gone since it was listed; "": its first line may still
        get its end).  Both of one handle: the name may belong to another file a moment later."""
        try:
            with _reading():
                f = path.open("rb")
        except Blind as exc:
            if not isinstance(exc.__cause__, FileNotFoundError):
                raise
            yield None, None
            return
        with f:
            with _reading():
                first = f.readline()
            mark = hashlib.sha256(first).hexdigest()[:32] if first else None
            if first and not first.endswith(b"\n") and (path == self.path or self.growing(f)):
                mark = ""
            yield f, mark

    @staticmethod
    def growing(f: BinaryIO) -> bool:
        """Whether a renamed file was written to, or renamed, so lately that its writer may go on."""
        with _reading():
            return abs(time.time() - os.fstat(f.fileno()).st_ctime) < UNFINISHED

    @staticmethod
    def lines(f: BinaryIO, offset: int) -> Iterator[bytes]:
        """The lines after ``offset``; the last one may be unfinished."""
        with _reading():
            f.seek(offset)
        while True:
            with _reading():
                line = f.readline()
            if not line:
                return
            yield line

    def end(self) -> dict[str, Any] | None:
        for path in reversed(self.files()):
            with self.opened(path) as (f, mark):
                if f and mark:
                    with _reading():
                        size = f.seek(0, os.SEEK_END)
                        f.seek(max(0, size - TAIL))
                        tail = f.read(size - f.tell())
                    return {"file": mark, "offset": size - len(tail) + tail.rfind(b"\n") + 1}
        return None

    def unread(self, at: dict[str, Any] | None) -> int:
        """Bytes after the place, in all files."""
        total = 0
        for path in reversed(self.files()):
            with self.opened(path) as (f, mark):
                total += f.seek(0, os.SEEK_END) if f else 0
                if at and mark == at["file"]:
                    return max(0, total - at["offset"])
        return total


class Sender:
    def __init__(self, cfg: dict[str, Any], auth: str, stream: Stream, state: Path, hook: Any):
        self.cfg, self.auth, self.stream, self.hook = cfg, auth, stream, hook
        self.rule_ids = {str(r) for r in cfg["rule_ids"]}
        self.outbox = state / "outbox"
        self.outbox.mkdir(mode=0o700, exist_ok=True)
        # a file that does not read stops the start: beginning anew unasked would repeat or skip alerts
        self.place = StateStore(state / "place.json", quarantine=False)
        self.sent = StateStore(state / "sent.json", quarantine=False)
        self.at: dict[str, Any] | None = self.place.get("at")
        self.from_end = "at" not in self.place and cfg.get("from_end") is True
        self.counts: Counter[str] = Counter(self.place.get("counts") or {})
        self.done: dict[str, None] = dict.fromkeys(self.sent.get("ids") or [])
        self.tries: Counter[str] = Counter()
        self.stop = threading.Event()
        self.looked = 0.0  # when the stream could last be read
        self.blind = ""  # why it cannot be, said once

    def _say(self, what: str) -> None:
        print(f"alert-sender: {what}", file=sys.stderr, flush=True)

    # ------------------------------------------------------------- the stream
    def _wanted(self, alert: dict[str, Any]) -> bool:
        rule = alert.get("rule")
        rule = alert["rule"] = rule if isinstance(rule, dict) else {}
        try:
            level = int(rule["level"])
        except (KeyError, TypeError, ValueError):
            # nobody knows how serious it is: better one alert too many than one nobody hears of
            self.counts["without_level"] += 1
            level = rule["level"] = max(12, self.cfg["level"])
        return level >= self.cfg["level"] or str(rule.get("id")) in self.rule_ids

    def _take(self, line: bytes) -> None:
        """One line of the stream: into the outbox when it is an alert to send."""
        self.counts["lines"] += 1
        try:
            alert = json.loads(line.decode("utf-8", "surrogateescape"))
            if not self._wanted(alert):
                return
            event = self.hook.build(alert, self.cfg, line)
        except Exception as exc:  # one odd line must not hold up every alert after it
            self.counts["unreadable"] += 1
            self._say(f"a line of the alert stream makes no event: {type(exc).__name__}")
            return
        name = event["id"]
        if name in self.done or any(
            (self.outbox / f"{name}{x}").exists() for x in (".json", ".refused")
        ):
            self.counts["repeated"] += 1
            return
        atomic_write_text(self.outbox / f"{name}.json", json.dumps(event, sort_keys=True))

    def read(self) -> bool:
        """One pass over the stream, at most ``MAX_LINES`` of one file; whether there is more to read
        at once.  A full outbox reads nothing."""
        try:
            more = self._pass()
        except Blind as exc:
            if self.blind != (why := str(exc)):
                self._say(f"the alert stream cannot be read ({why})")
            self.blind = why
            return False
        self.blind = ""
        return more

    def _pass(self) -> bool:
        for _ in range(2):  # a file renamed after it was listed is in the second list
            files = self.stream.files()
            if not files:
                if self.from_end:  # nothing is there now, so nothing is to be left out later
                    self._say("no alert stream to begin at the end of: all that comes is sent")
                    self.from_end = False
                    self._save()
                raise Blind("no such file")
            marks = [None] * len(files)
            for i in range(len(files) - 1, -1, -1):
                with self.stream.opened(files[i]) as (f, marks[i]):
                    if self.at and f and marks[i] == self.at["file"]:
                        if self.stream.files() != files:  # one was renamed: its mark is another's
                            return True
                        # "": the next one's first line is unfinished, so nobody goes there yet
                        after = next((m for m in marks[i + 1 :] if m is not None), None)
                        return self._read(f, after or None)
            if not self.at:  # the first start: from the oldest line there is
                break
        else:
            self.counts["gaps"] += 1
            self._say("the file of the last place is gone with what was not read of it")
        first = next((m for m in marks if m is not None), None)
        at = {"file": first, "offset": 0} if first else None
        if self.from_end:  # the first start alone: what is there now is not sent
            at, self.from_end = self.stream.end(), False
            self._say(f"begun at the end: {at['offset'] if at else 0} bytes not looked at")
        self.at = at
        self.looked = time.time()  # every file was opened and read from, and so was the end
        self._save()
        return self.at is not None

    def _read(self, f: BinaryIO, after: str | None) -> bool:
        offset, room = self.at["offset"], min(MAX_LINES, MAX_WAITING - len(self.waiting()))
        if offset > os.fstat(f.fileno()).st_size:
            self.counts["gaps"] += 1
            self._say("the stream's file is shorter than the last place: read again from its start")
            offset = 0
        taken, rest = 0, b""  # rest: the line this pass stopped at, none at the file's end
        try:
            for rest in self.stream.lines(f, offset):
                if taken == room or not rest.endswith(b"\n"):
                    break
                self._take(rest)
                offset += len(rest)
                taken += 1
                rest = b""
        except Blind:
            self._go(self.at["file"], offset)  # what could be read before it counts
            raise
        self.looked = time.time()
        ended = after is not None and not rest  # a renamed file, read to its end
        if after and rest and taken < room and not self.stream.growing(f):
            self._take(rest)  # nobody finishes it any more: counted as unreadable if it is no alert
            ended = True
        self._go(*((after, 0) if ended else (self.at["file"], offset)))
        return ended or taken == MAX_LINES

    def _go(self, mark: str | None, offset: int) -> None:
        if (at := {"file": mark, "offset": offset}) != self.at:
            self.at = at
            self._save()

    def _save(self) -> None:
        def fill(data: dict[str, Any]) -> bool:
            data.update(at=self.at, counts=dict(self.counts))
            return True

        self.place.rewrite(fill)

    # ------------------------------------------------------------- the outbox
    def waiting(self) -> list[Path]:
        """The waiting events, oldest first."""
        found = [(p.stat().st_mtime_ns, p) for p in self.outbox.glob("*.json")]
        return [p for _, p in sorted(found)]

    def deliver(self) -> bool:
        """One pass over the outbox; whether intake held something. What was tried less goes first, so
        an event that intake cannot take holds up no other one."""
        held, away, end = False, 0, time.monotonic() + PASS
        for path in sorted(self.waiting(), key=lambda p: self.tries[p.name]):
            if self.stop.is_set() or time.monotonic() > end:
                break
            if path.stem in self.done:  # sent and noted, then killed before its file went
                path.unlink()
                continue
            try:
                event = json.loads(path.read_text(encoding="utf-8"))
                outcome = self.hook.post(self.cfg["url"], self.auth, event)
            except http.client.HTTPException as exc:  # an answer that is no HTTP
                self._say(f"{path.stem} held ({type(exc).__name__})")
                outcome = "held"
            except ValueError:  # damaged on disk: kept and counted like a refusal
                self._say(f"{path.stem} is not readable any more")
                outcome = "dropped"
            if outcome == "held":
                self.tries[path.name] += 1
                held, away = True, away + 1
                if away == AWAY:
                    break
                continue
            away = 0
            if outcome == "sent":
                self.done[path.stem] = None
                self.done = dict.fromkeys(list(self.done)[-MAX_SENT:])
                self.sent.put("ids", list(self.done))
                self.counts["sent"] += 1
                path.unlink()
            else:
                path.rename(path.with_suffix(".refused"))
            self.tries.pop(path.name, None)
        return held

    # ------------------------------------------------------------- the metrics
    def metrics(self, now: float) -> str:
        waiting = self.waiting()
        try:
            last = int(os.stat(f"{self.outbox}.delivered").st_mtime)
        except FileNotFoundError:
            last = 0
        gauges = {
            "checked_timestamp_seconds": (
                "when the alert stream could last be read",
                int(self.looked),
            ),
            "last_sent_timestamp_seconds": ("when intake last took an alert (0: never)", last),
            "waiting": ("alerts that intake has not taken yet", len(waiting)),
            "oldest_waiting_age_seconds": (
                "how long the oldest of them has waited (0: none)",
                int(max(0, now - waiting[0].stat().st_mtime)) if waiting else 0,
            ),
            "refused": (
                "alerts intake refused for good, kept until a person removed them",
                len(list(self.outbox.glob("*.refused"))),
            ),
        }
        with contextlib.suppress(OSError):  # what cannot be measured is left out, never zero
            unread = self.stream.unread(self.at)
            gauges["unread_bytes"] = ("bytes of the alert stream not read yet", unread)
        totals = {
            "lines": "lines of the alert stream read",
            "sent": "alerts intake took",
            "repeated": "alerts the stream held twice, not sent again",
            "unreadable": "lines that made no event",
            "without_level": "alerts without a level, sent as serious ones",
            "gaps": "times the place in the stream was lost (alerts may be missing)",
        }
        rows = [(f"siem_alert_sender_{k}", "gauge", *v) for k, v in gauges.items()]
        rows += [
            (f"siem_alert_sender_{k}_total", "counter", v, self.counts[k])
            for k, v in totals.items()
        ]
        return "".join(f"# HELP {n} {h}\n# TYPE {n} {t}\n{n} {v}\n" for n, t, h, v in rows)

    def publish(self, path: str) -> None:
        """In place, not by rename: the directory is not this service's to write, the file alone is (the
        role makes it).  A failure ends nothing; the old time in the file says it."""
        if not path:
            return
        try:
            text = self.metrics(time.time())
            with open(path, "r+", encoding="utf-8") as f:
                f.write(text)
                f.truncate()
        except OSError as exc:
            self._say(f"metrics file not written: {type(exc).__name__}")

    # ------------------------------------------------------------- the service
    def once(self, metrics: str = "") -> None:
        """What the stream holds now, then the outbox once."""
        while self.read() and not self.stop.is_set():
            pass
        self.deliver()
        self._save()
        self.publish(metrics)

    def run(self, metrics: str = "") -> None:
        wait, retry, due = INTERVAL, 0.0, 0.0
        while not self.stop.is_set():
            before = len(self.waiting())
            more = self.read()
            # a new alert is tried at once, whatever else waits
            if len(self.waiting()) > before or time.monotonic() >= retry:
                wait = min(wait * 2, MAX_WAIT) if self.deliver() else INTERVAL
                retry = time.monotonic() + wait
            if time.monotonic() >= due:
                self.publish(metrics)
                due = time.monotonic() + PUBLISH
            if not more:
                self.stop.wait(INTERVAL)
        self._save()
        self.publish(metrics)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--alerts-file", type=Path, required=True)
    ap.add_argument("--state-dir", type=Path, required=True)
    ap.add_argument("--builder", type=Path, required=True)
    ap.add_argument("--metrics-file", default="")
    ap.add_argument(
        "--once", action="store_true", help="one pass (exit 0 also with alerts waiting)"
    )
    a = ap.parse_args(argv)
    try:
        cfg = read_config(a.config)
        hook = load_builder(a.builder, a.state_dir / "outbox")
        if problem := hook.url_problem(cfg["url"]):
            raise Unusable(problem)
        credential = Path(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent")) / "intake-auth"
        auth = credential.read_text(encoding="ascii").strip()
        if not AUTH.fullmatch(auth):  # a refusal by the HTTP library would print the value
            raise Unusable("the credential intake-auth is no Authorization header value")
        lock = file_lock(a.state_dir / "run.lock", timeout=1)  # one sender for one place
        with lock:
            sender = Sender(cfg, auth, Stream(a.alerts_file), a.state_dir, hook)
            for sig in (signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, lambda *_: sender.stop.set())
            if a.once:
                sender.once(a.metrics_file)
            else:
                sender.run(a.metrics_file)
    except (Unusable, StateError, OSError, ValueError, ImportError) as exc:
        name = getattr(exc, "filename", None)
        why = str(exc) if isinstance(exc, (Unusable, StateError)) else type(exc).__name__
        print(f"alert-sender: stopped: {why}{f' ({name})' if name else ''}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
