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
"""

from __future__ import annotations

import json
import os
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from homelabnext import tlp
from homelabnext._http import check_plaintext
from homelabnext._paths import escape
from homelabnext.decide.ask import ask_question
from homelabnext.decide.questions import QUESTIONS_DIR, Question, load_question
from homelabnext.registry.model_tlp import admit
from homelabnext.registry.models import RoleTable, Transport, urllib_transport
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


def screen(
    config: Config,
    question: Question,
    settings: Settings,
    *,
    now: datetime | None = None,
    transport: Transport | None = None,
) -> Result:
    """Ask about each distinct entry that has no mark of ``question``'s version, at most
    ``settings.limit`` of them. Each mark is stored as it comes. ``now`` is the time a mark says."""
    _check_roles(config, question)
    gateway = _check_gateway(config)
    _check_metrics(config, settings)
    with open_index(config) as index:  # refuses a state folder that is not private
        todo = index.unmarked(question.id, question.version)
        key = index.key
    try:  # two screens at once would ask the same entries twice
        with directory_lock(config.state_dir, timeout=0):
            # one walk for the run; each file is read and checked when its entry is asked
            files = dict(files_by_id(config, key, Walk())) if todo else {}
            return _ask_each(config, question, settings, gateway, todo, files, now, transport)
    except StateLockBusy:
        raise StateError("another screen is running") from None


def _ask_each(
    config: Config,
    question: Question,
    settings: Settings,
    gateway: str,
    todo: list[tuple[str, list[str]]],
    files: Mapping[str, MemoryFile],
    now: datetime | None,
    transport: Transport | None,
) -> Result:
    send = transport or urllib_transport
    replied = False

    def watched(method, url, body, timeout, **kw):
        nonlocal replied
        status, doc = send(method, url, body, timeout, **kw)
        replied = status == 200
        return status, doc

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
            replied = False
            outcome = ask_question(
                question,
                text,
                base_url=gateway,
                metrics=settings.metrics,
                api_key=settings.api_key,
                allow_plaintext=config.allow_plaintext,
                fallback_timeout_ms=settings.timeout_ms,
                transport=watched,
            )
            result.asked += 1
            result.uncounted = result.uncounted or not outcome.counted
            reason = outcome.misses[-1].reason if outcome.result != "answered" else ""
            # no reply at all is no judgement: the entry is asked again by the next run
            if reason == "error" and not replied:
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
