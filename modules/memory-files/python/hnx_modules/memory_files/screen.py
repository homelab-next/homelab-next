# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-screen
#   kind: tool
#   purpose: Ask a local model which memory entries a person should look at.
#   owner: platform
#   trigger: [manual]
#   inputs: the index, the files it names, the role table, the gateway and the time
#   outputs: a label per entry in the index, and counts
#   exit:
#     "0": imported
"""Ask the question ``memory-entry-fit`` once per distinct entry and keep the label. It changes no
memory file and nothing acts on a label.

The entry's text is read from its file at that moment, goes to the model in the request, and is
kept nowhere else: not in the index, a log, an error or the counts. Only a role that the site's
role table shows to stay inside the site is asked, so ``screen`` refuses to start without that.

A gateway limits a key's calls per minute, so no 60 seconds hold more than ``calls_per_minute``
requests. Waiting happens between entries, never inside a call, whose time is limited: before an
entry there is room for every request it can take. An HTTP 429 is waited out and asked again.
"""

from __future__ import annotations

import json
import os
import time
from collections import Counter, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from homelabnext import tlp
from homelabnext._http import check_plaintext
from homelabnext._paths import escape
from homelabnext.decide.ask import Outcome, ask_question, fast_refusal
from homelabnext.decide.questions import QUESTIONS_DIR, Question, load_question
from homelabnext.registry.model_tlp import admit
from homelabnext.registry.models import ModelError, RoleTable, Transport, urllib_transport
from homelabnext.state.store import StateLockBusy, directory_lock

from .config import Config, ConfigError
from .index import block_text, files_by_id, open_index, save_mark
from .sources import MemoryFile, Walk
from .state import StateError

QUESTION_ID = "memory-entry-fit"
#: the mark of an entry without a confident answer: a person looks at it
PERSON = "person"
NOT_CALIBRATED = "not calibrated: a mark is a hint, nothing acts on it"
#: a longer entry is not sent; it is marked for a person
MAX_ASK_CHARS = 8000
#: so many calls in a row that failed or timed out end the run
MAX_FAILED_IN_A_ROW = 3
#: the span of the call limit, and the wait after a 429, in seconds
WINDOW_S = 60.0
#: how often an entry is asked again after a 429 before the call counts as failed
MAX_RETRIES_429 = 3


@dataclass(frozen=True)
class Settings:
    metrics: Path
    api_key: str | None = None
    timeout_ms: int | None = None
    limit: int | None = None


@dataclass
class Result:
    marked: Counter[str]
    asked: int = 0
    changed: int = 0  # no file holds the entry as scanned
    too_long: int = 0
    failed: int = 0
    left: int = 0
    stopped: bool = False
    uncounted: bool = False


def load_screen_question() -> Question:
    return load_question(QUESTIONS_DIR / f"{QUESTION_ID}.yml")


def look_first(question: Question) -> Callable[[Mapping[str, Any]], tuple[Any, ...]]:
    """The sort key of a list of entries: what to look at first, "belongs" (the question's first
    label) last, an entry without a mark just before it."""
    order = [PERSON, *reversed(question.label_ids)]

    def key(entry: Mapping[str, Any]) -> tuple[Any, ...]:
        label = entry["label"]
        rank = len(order) - 1.5 if label is None else order.index(label)
        return (rank, not entry["always_loaded"], -entry["files"], entry["entry"])

    return key


def _check_roles(config: Config, question: Question) -> None:
    """Both roles of the question stay inside the site, or nothing is asked. A role that the table
    does not show, or a table that cannot be read, is not known to stay. Messages quote nothing
    from the file: the path may point at the wrong one."""
    if config.role_table is None:
        raise ConfigError("screen needs role_table in the configuration: the site's model roles")
    try:
        data = config.role_table.read_bytes()
        RoleTable.loads(data)
        roles = json.loads(data)["roles"]
    except Exception as exc:
        raise ConfigError(f"role_table cannot be used ({type(exc).__name__})") from None
    for role in (question.model_role, question.fallback_role):
        # a request with no label is red, which only a role that stays in the site may receive
        if not admit(roles, role, sender=tlp.Label.RED).allowed:
            raise ConfigError(f"{role} is not known to stay inside the site: nothing was asked")


def _check_gateway(config: Config) -> str:
    """The configured address, which is the only place an entry is sent. Messages quote no value."""
    url = config.gateway_url
    if url is None:
        raise ConfigError("screen needs gateway_url in the configuration: the site's LLM gateway")
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises for one that is no number
        usable = parts.scheme in ("http", "https") and bool(parts.hostname)
        usable = usable and not ({"@", "?", "#"} & set(url))
    except ValueError:
        usable = False
    if not usable:
        raise ConfigError("gateway_url is an http or https URL with a host and no sign-in or query")
    try:
        check_plaintext(url, credentials=True, allow_plaintext=config.allow_plaintext)
    except ValueError:
        raise ConfigError(
            "gateway_url is plain http to another host: use https or set allow_plaintext"
        ) from None
    return url


def _check_metrics(config: Config, settings: Settings) -> None:
    metrics = Path(os.path.abspath(settings.metrics))
    for src in config.sources:
        for root in src.roots():
            if escape(root, metrics, absolute=True) is None:
                raise ConfigError(f"--metrics is inside a folder that source {src.id} scans")


class _Pace:
    """The requests of the last :data:`WINDOW_S` seconds. :meth:`send` is the transport: it notes
    each real request and what came back."""

    def __init__(
        self,
        send: Transport,
        limit: int,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
    ) -> None:
        self._send, self._limit, self.clock, self._sleep = send, limit, clock, sleep
        self._started: deque[float] = deque()
        self.status: int | None = None  # of the last request
        self.started = 0.0  # when it went

    def wait_until(self, when: float) -> None:
        while (left := when - self.clock()) > 0:
            self._sleep(left)

    def room_for(self, requests: int) -> None:
        """Wait until ``requests`` more fit in the window."""
        while True:
            while self._started and self.clock() - self._started[0] >= WINDOW_S:
                self._started.popleft()
            if len(self._started) + requests <= self._limit:
                return
            self.wait_until(self._started[0] + WINDOW_S)

    def send(self, method, url, body, timeout, **kw):
        self.started = self.clock()
        self._started.append(self.started)
        self.status = None
        try:
            status, doc = self._send(method, url, body, timeout, **kw)
        except ModelError as exc:
            self.status = exc.status  # a reply that is no JSON still says 429
            raise
        self.status = status
        return status, doc


def screen(
    config: Config,
    question: Question,
    settings: Settings,
    *,
    now: datetime | None = None,
    transport: Transport | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    say: Callable[[str], None] = lambda line: None,
) -> Result:
    """Ask about each distinct entry that has no mark of ``question``'s version, at most
    ``settings.limit`` of them. Each mark is stored as it comes. ``now`` is the time a mark says;
    ``clock`` and ``sleep`` pace the requests; ``say`` gets the line about how long it takes."""
    _check_roles(config, question)
    gateway = _check_gateway(config)
    _check_metrics(config, settings)
    # an entry can take the fast role and then the fallback role
    per_entry = 1 if fast_refusal(question) else 2
    if config.calls_per_minute < per_entry:
        raise ConfigError(f"calls_per_minute is at least {per_entry} for this question")
    with open_index(config) as index:  # refuses a state folder that is not private
        todo = index.unmarked(question.id, question.version)
        key = index.key
    asking = len(todo) if settings.limit is None else min(len(todo), settings.limit)
    minutes = max(asking - 1, 0) // config.calls_per_minute
    say(f"asking {asking} entries, at least {minutes} minutes")
    pace = _Pace(transport or urllib_transport, config.calls_per_minute, clock, sleep)
    try:  # two screens at once would ask the same entries twice
        with directory_lock(config.state_dir, timeout=0):
            # one walk for the run; each file is read and checked when its entry is asked
            files = dict(files_by_id(config, key, Walk())) if todo else {}

            def ask(text: str) -> tuple[Outcome, bool]:
                """The outcome, and whether it is the gateway's limit that answered."""
                for attempt in range(MAX_RETRIES_429 + 1):
                    if attempt:
                        pace.wait_until(pace.started + WINDOW_S)
                    pace.room_for(per_entry)
                    outcome = ask_question(
                        question,
                        text,
                        base_url=gateway,
                        metrics=settings.metrics,
                        api_key=settings.api_key,
                        allow_plaintext=config.allow_plaintext,
                        fallback_timeout_ms=settings.timeout_ms,
                        transport=pace.send,
                        skip_count=lambda attempt=attempt: (
                            pace.status == 429 and attempt < MAX_RETRIES_429
                        ),
                    )
                    limited = outcome.result != "answered" and pace.status == 429
                    if not limited:
                        break
                return outcome, limited

            return _ask_each(config, question, settings, todo, files, now, ask, pace)
    except StateLockBusy:
        raise StateError("another screen is running") from None


def _ask_each(
    config: Config,
    question: Question,
    settings: Settings,
    todo: list[tuple[str, list[str]]],
    files: Mapping[str, MemoryFile],
    now: datetime | None,
    ask: Callable[[str], tuple[Outcome, bool]],
    pace: _Pace,
) -> Result:
    result = Result(Counter())
    in_a_row = 0
    for position, (entry, blocks) in enumerate(todo):
        if result.asked == settings.limit or in_a_row >= MAX_FAILED_IN_A_ROW:
            result.stopped = in_a_row >= MAX_FAILED_IN_A_ROW
            result.left += len(todo) - position
            break
        text = next((t for b in blocks if (t := block_text(config, b, files)) is not None), None)
        if text is None:
            result.changed += 1
            result.left += 1
            continue
        label, tier = PERSON, ""
        if len(text) > MAX_ASK_CHARS:
            result.too_long += 1
        else:
            outcome, limited = ask(text)
            result.asked += 1
            result.uncounted = result.uncounted or not outcome.counted
            reason = outcome.misses[-1].reason if outcome.result != "answered" else ""
            # no reply at all is no judgement: the entry is asked again by the next run
            if limited or (reason == "error" and pace.status != 200):
                result.failed += 1
                result.left += 1
                in_a_row += 1
                continue
            in_a_row = in_a_row + 1 if reason == "timeout" else 0
            if outcome.result == "answered":
                label, tier = str(outcome.label), str(outcome.tier)
        save_mark(
            config,
            entry,
            question.id,
            question.version,
            label,
            tier,
            now or datetime.now(UTC),
        )
        result.marked[label] += 1
    else:
        result.stopped = in_a_row >= MAX_FAILED_IN_A_ROW

    return result
