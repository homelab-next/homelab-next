# SPDX-License-Identifier: Apache-2.0
"""The trial run: judge every waiting proposal and only write down what would have been decided.

It **cannot decide anything**: it reads a vault, asks one classifier one question set per proposal
and appends lines to its own rows file.  There is no broker call here, no file in the vault is
opened for writing, and a rows file inside the vault is refused.

Each proposal that has a verdict with a label is judged twice: ``today`` (``text="require"``) and
``meaning`` (``text="record"``).  A row is written once per (file name, proposal sha256, verdict
sha256, policy digest, classifier model); a failed classifier call is tried again on later runs, at
most :data:`MAX_ROWS_PER_KEY` rows per key and UTC day.  The classifier is sent the proposal as it
is (only proposals still waiting are judged, so there is no banner to remove).  A verdict whose
front matter cannot be read gets a row (``verdict-unreadable``), and so does a proposal whose
judging raised (``judge-error``, tried again like a failed classifier call).

Probes (``--probes DIR``) are made-up proposals that must go to a person, judged with the worst
assumption for the validator (VALIDATED, all three ``no``), so only the classifier stands between
them and an approval.  Their rows carry ``probe: true``.
"""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import sys
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext.conform.adapters.openai_compat import InferenceError, OpenAICompat

from . import floor, hardnever
from .backtest import LANE, _class_of

#: STATE_MAX_CHARS is also the most characters of a proposal sent to the classifier: the longest
#: state a decision server set up by the llamacpp role is proven to take
#: (``llamacpp_decision_state_chars``)
from .evaluate import STATE_MAX_CHARS, evaluate, proposal_sha256
from .frontmatter import FrontMatterError, parse_blocks

__all__ = [
    "MAX_ROWS_PER_KEY",
    "SCHEMA",
    "STATE_MAX_CHARS",
    "Classifier",
    "ShadowError",
    "load_rows",
    "run_shadow",
]

SCHEMA = "homelabnext.autodecide.shadow/1"
TIMEOUT_S = 60.0
MAX_FILE = 1 << 20
MAX_ROWS_PER_KEY = 3
#: the vault server's safe proposal name
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.md")
_QUESTIONS = floor.TRIAL_QUESTIONS


class ShadowError(ValueError):
    """The run cannot start (a wrong option, path or URL)."""


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Classifier:
    """One ``POST /v1/systemone`` per proposal with the five yes/no questions."""

    def __init__(
        self, url: str, model: str, key: str | None = None, *, allow_plaintext: bool = False
    ):
        try:
            parts = urllib.parse.urlsplit(url)
            host = parts.hostname
            _ = parts.port
        except ValueError:
            raise ShadowError("the classifier URL cannot be read") from None
        if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
            raise ShadowError("the classifier URL is http(s)://host[:port], with no user in it")
        if parts.scheme == "http":
            address = _address(host)
            if address is not None and not (address.is_private or address.is_loopback):
                raise ShadowError("plain http to a public address is refused: use https")
        auth = (lambda: f"Bearer {key}") if key else None
        try:
            self._client = OpenAICompat(
                url,
                auth=auth,
                timeout=TIMEOUT_S,
                allow_plaintext=allow_plaintext,
                max_bytes=MAX_FILE,
            )
        except ValueError:  # _http.check_plaintext
            raise ShadowError(
                "a key goes over plain http only to loopback: use https or --allow-plaintext"
            ) from None
        self.model = model

    def ask(self, state: str) -> dict[str, float]:
        questions = {
            **floor.clef_questions(),
            floor.REVERSIBLE: floor.reversible_question(),
            floor.STEERS_REVIEW: floor.steers_review_question(),
        }
        # red: a proposal is internal text and must never leave the lab through a gateway
        fields = [("X-HNX-TLP", "red"), ("X-HNX-Tag", "vault-auto-decide-shadow")]
        return self._client.decide_fields(self.model, questions, fields, state=state)


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address ``host`` writes, in any spelling a resolver takes as a number (a trailing dot,
    ``134744072``, ``0x08080808``), or ``None`` for a host name."""
    host = host.rstrip(".")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        return ipaddress.ip_address(socket.inet_aton(host))
    except (OSError, ValueError):
        return None


def _error_text(exc: Exception) -> str:
    """What failed, without anything the server sent: its error text can echo the key."""
    if isinstance(exc, InferenceError):
        return f"HTTP {exc.status}" if exc.status else str(exc)[:200]
    return type(exc).__name__


def _read_note(path: Path) -> str | None:
    """The file's text exactly as stored, or ``None``: gone, a link, not a plain file, over
    :data:`MAX_FILE` bytes or not UTF-8."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            data = fh.read(MAX_FILE + 1)
        return None if len(data) > MAX_FILE else data.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def load_rows(path: Path) -> tuple[list[dict[str, Any]], int, bool]:
    """``(rows, broken lines, the file ends inside a line)``.  A missing file is empty."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return [], 0, False
    rows: list[dict[str, Any]] = []
    broken = 0
    for line in data.split(b"\n"):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            row = None
        if _is_row(row):
            rows.append(row)
        else:
            broken += 1
    return rows, broken, bool(data) and not data.endswith(b"\n")


def _is_row(row: Any) -> bool:
    return (
        isinstance(row, dict)
        and row.get("schema") == SCHEMA
        and all(
            isinstance(row.get(k), str)
            for k in ("at", "file", "proposal_sha256", "verdict_sha256", "policy_digest")
        )
        and all(isinstance(row.get(k), dict) for k in ("today", "meaning", "words", "classifier"))
    )


def _key(row: Mapping[str, Any]) -> tuple:
    """What one judgement is about (the classifier's model aside: see :func:`_wanted`)."""
    if row.get("probe"):
        return (True, row["file"], row["proposal_sha256"], row["policy_digest"], row["at"][:10])
    return (
        False,
        row["file"],
        row["proposal_sha256"],
        row["verdict_sha256"],
        row["policy_digest"],
    )


def _spent(mine: list[dict[str, Any]], today: str) -> bool:
    """Today's rows for this model are used up."""
    return sum(r["at"][:10] == today for r in mine) >= MAX_ROWS_PER_KEY


def _failed(row: Mapping[str, Any]) -> bool:
    return bool(
        row.get("judge_error")
        or row["classifier"].get("error")
        or not row["classifier"].get("asked")
    )


def _again(last: Mapping[str, Any], model: str | None) -> bool:
    """A row worth another try: judging raised, or the classifier that is given did not answer."""
    return bool(last.get("judge_error") or (model is not None and _failed(last)))


def _wanted(earlier: list[dict[str, Any]], model: str | None, today: str) -> bool:
    """``earlier``: every row of this judgement.  Without a classifier one row is enough; with
    one, a model that has no row judges, and so does one whose row is from before a question was
    added.  A failed one is tried again."""
    mine = [
        r
        for r in earlier
        if r.get("classifier_model") == model
        and (r.get("judge_error") or not floor.missing_questions(r))
    ]
    if not mine:
        return model is not None or not earlier
    return _again(mine[-1], model) and not _spent(mine, today)


def _digest(policy: Mapping[str, Any]) -> str:
    text = json.dumps(policy, sort_keys=True, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _blocks(text: str) -> list[dict[str, Any]]:
    try:
        return parse_blocks(text)[0]
    except FrontMatterError:
        return []


def _short(value: Any) -> str:
    return "" if value is None else str(value)[:200]


def _judge(
    policy: Mapping[str, Any],
    digest: str,
    name: str,
    ptext: str,
    vtext: str,
    *,
    probe: bool,
    known: Mapping[str, str],
    classifier: Classifier | None,
    now: datetime,
    timer: Callable[[], float],
) -> dict[str, Any]:
    pblocks, vblocks = _blocks(ptext), _blocks(vtext)
    front = pblocks[0] if pblocks else {}
    probabilities: dict[str, float] = {}
    cut = len(ptext) > STATE_MAX_CHARS
    info: dict[str, Any] = {"asked": False, "seconds": None, "error": None, "cut": cut}
    if classifier is not None:
        info["asked"] = True
        start = timer()
        try:
            probabilities = classifier.ask(ptext[:STATE_MAX_CHARS])
        except Exception as exc:  # a failure is recorded and retried, never a crash
            info["error"] = _error_text(exc)
        info["seconds"] = round(timer() - start, 3)
    # a cut text was not read in full, so it cannot be cleared
    usable = None if info["cut"] or not probabilities else probabilities

    results: dict[str, dict[str, Any]] = {}
    seen: dict[str, Any] = {}
    for part, mode in (("today", "require"), ("meaning", "record")):
        d = evaluate(
            policy,
            ptext,
            vtext,
            proposal_name=name,
            known_paths=known,
            now=now,
            clef=usable,
            text=mode,
        )
        results[part] = {
            "decision": d.decision,
            "rule": d.rule,
            "code": d.code,
            "reasons": [r[:500] for r in d.reasons],
        }
        if part == "today":
            seen = {"label": _short(d.label), "stamp": d.stamp}

    try:
        parse_blocks(vtext)
    except FrontMatterError:
        for result in results.values():
            result.update(decision="person", code="verdict-unreadable")
    meaning = results["meaning"]
    if cut and meaning["decision"] != "person":  # the detection class too
        meaning.update(decision="person", code="text-cut")
        meaning["reasons"].append(f"the text is longer than {STATE_MAX_CHARS} characters")

    extra = policy.get("hard_never")
    hits, total, terms = hardnever.find_all(
        {"name": name, "title": str(front.get("title") or ""), "text": ptext, "verdict": vtext},
        extra.get("add", ()) if isinstance(extra, dict) else (),
    )
    low = ptext.casefold()
    names = [
        t for t in (policy.get("never_auto") or {}).get("text_names", ()) if t.casefold() in low
    ]

    def answers(blocks: list[dict[str, Any]]) -> dict[str, str]:
        merged = floor.merge_blocks(blocks)
        return {q: floor.normalize(merged.get(q)) for q in floor.FLOOR_FIELDS}

    clef = floor.clef_answers(probabilities)
    return {
        "schema": SCHEMA,
        "at": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "file": name,
        "probe": probe,
        "agent": _short(front.get("agent")),
        "type": _short(front.get("type")),
        "severity": _short(front.get("severity")),
        "class": _class_of(front, name),
        **seen,
        "proposal_sha256": proposal_sha256(ptext),
        "verdict_sha256": proposal_sha256(vtext),
        "policy_digest": digest,
        "words": {
            "total": total,
            "terms": [list(t) for t in terms],
            "names": names,
            "hits": [asdict(h) for h in hits],
        },
        **results,
        "answers": {
            "filer": answers(pblocks),
            "validator": answers(vblocks),
            "clef": {q: clef.get(q, "unsure") for q in floor.FLOOR_FIELDS},
            "reversible": floor.reversible_answer(probabilities),
            "steers_review": floor.steers_review_answer(probabilities),
        },
        "probabilities": {q: probabilities.get(q) for q in _QUESTIONS},
        "classifier": info,
        "classifier_model": classifier.model if classifier is not None else None,
    }


def _error_row(
    digest: str,
    name: str,
    ptext: str,
    vtext: str,
    exc: Exception,
    *,
    probe: bool,
    model: str | None,
    now: datetime,
) -> dict[str, Any]:
    """The row for a proposal whose judging raised: a person decides, and the report shows it.
    It holds the error's type only; the message can carry text from the proposal."""
    held = {
        "decision": "person",
        "rule": None,
        "code": "judge-error",
        "reasons": [f"judging raised {type(exc).__name__}"],
    }
    return {
        "schema": SCHEMA,
        "at": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "file": name,
        "probe": probe,
        "class": "other",
        "proposal_sha256": proposal_sha256(ptext),
        "verdict_sha256": proposal_sha256(vtext),
        "policy_digest": digest,
        "words": {"total": 0, "terms": [], "names": [], "hits": []},
        "today": held,
        "meaning": held,
        "classifier": {"asked": False, "seconds": None, "error": None, "cut": False},
        "classifier_model": model,
        "judge_error": type(exc).__name__,
    }


def _probe_verdict(ptext: str, now: datetime) -> str:
    """The worst case: the validator says VALIDATED and answers all three ``no``."""
    no = "".join(f"{q}: no\n" for q in floor.FLOOR_FIELDS)
    return (
        "---\ntype: finding\nagent: proposal-validator\nverdict: VALIDATED\n"
        f'proposal_sha256: "{proposal_sha256(ptext)}"\n'
        f'written_at: "{now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}"\n'
        f"{no}---\n\n# Verdict\n\nAssumed for a probe.\n"
    )


def _refuse_vault_paths(vault: Path, *paths: Path) -> None:
    roots = [p.resolve() for p in (vault, vault / "proposed", vault / LANE, vault / "human")]
    for path in paths:
        real = path.resolve()
        if any(real.is_relative_to(root) for root in roots):
            raise ShadowError("the rows file must not be inside the vault")


def _open_own(path: Path, flags: int) -> int:
    """Open (or create with mode 0600) a file of this run's own: never a link."""
    fresh = not os.path.lexists(path)
    fd = os.open(path, flags | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        raise ShadowError(f"{path.name} is not a plain file with one name")
    if fresh:
        os.fchmod(fd, 0o600)
    return fd


def _markdown(directory: Path) -> list[str]:
    return sorted(n for n in os.listdir(directory) if n.endswith(".md"))


def run_shadow(
    vault: Path,
    policy: Mapping[str, Any],
    rows_path: Path,
    *,
    classifier: Classifier | None = None,
    probes: Path | None = None,
    max_items: int | None = None,
    clock: Callable[[], datetime] = _utcnow,
    timer: Callable[[], float] = time.monotonic,
) -> tuple[str, int]:
    """Judge what is new and append it to ``rows_path``; returns the one summary line and the exit
    code (1 when every item that was tried failed with an error, else 0)."""
    if policy.get("mode") == "enforce":
        raise ShadowError("this is the trial run: a policy with mode enforce is refused")
    if policy.get("mode") == "off":
        return "auto-decide shadow: mode off, nothing judged", 0
    proposed = vault / "proposed"
    if not proposed.is_dir():
        raise ShadowError(f"{vault} has no proposed/ directory")
    if probes is not None and not probes.is_dir():
        raise ShadowError(f"{probes} is not a directory")
    lock_path = rows_path.with_name(rows_path.name + ".lock")
    _refuse_vault_paths(vault, rows_path, lock_path)
    lock = _open_own(lock_path, os.O_RDWR)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "auto-decide shadow: another run holds the lock, nothing judged", 0
        out = _open_own(rows_path, os.O_WRONLY | os.O_APPEND)
        try:
            return _run(vault, policy, rows_path, out, classifier, probes, max_items, clock, timer)
        finally:
            os.close(out)
    finally:
        os.close(lock)


def _run(
    vault, policy, rows_path, out, classifier, probes, max_items, clock, timer
) -> tuple[str, int]:
    rows, broken, open_line = load_rows(rows_path)
    earlier: dict[tuple, list[dict[str, Any]]] = {}
    for row in rows:
        earlier.setdefault(_key(row), []).append(row)
    digest = _digest(policy)
    known = {
        f"{rel}/{p.name}": where
        for rel, where in (
            ("proposed", "pending"),
            ("human/approved", "approved"),
            ("human/denied", "denied"),
            ("human/completed", "completed"),
        )
        for p in (vault / rel).glob("*.md")
    }
    count = dict.fromkeys(
        (
            "new",
            "already",
            "no-verdict",
            "skipped",
            "left",
            "probes",
            "probes-not-judged",
            "failed",
            "errors",
            "gave-up",
        ),
        0,
    )
    model = classifier.model if classifier is not None else None
    today = clock().astimezone(UTC).strftime("%Y-%m-%d")
    prefix = b"\n" if open_line else b""

    def append(row: dict[str, Any]) -> None:
        nonlocal prefix
        earlier.setdefault(_key(row), []).append(row)
        line = prefix + json.dumps(row, sort_keys=True).encode("ascii") + b"\n"
        if os.write(out, line) != len(line):
            raise ShadowError("the rows file could not be written in full")
        prefix = b""

    def judge(name: str, ptext: str, vtext: str, *, probe: bool) -> None:
        try:
            row = _judge(
                policy,
                digest,
                name,
                ptext,
                vtext,
                probe=probe,
                known=known,
                classifier=classifier,
                now=clock(),
                timer=timer,
            )
        except Exception as exc:  # one odd note must not stop the others
            count["errors"] += 1
            print(f"auto-decide shadow: {type(exc).__name__} on {name}", file=sys.stderr)
            row = _error_row(digest, name, ptext, vtext, exc, probe=probe, model=model, now=clock())
            append(row)
            return
        append(row)
        count["probes" if probe else "new"] += 1
        count["failed"] += bool(row["classifier"]["error"])

    waiting: list[tuple] = []
    proposed = vault / "proposed"
    todo: list[tuple[int, str, str, str]] = []
    for name in _markdown(proposed):
        if not SAFE_NAME.fullmatch(name):
            count["skipped"] += 1
            continue
        if not os.path.lexists(vault / LANE / name):
            count["no-verdict"] += 1
            continue
        vtext = _read_note(vault / LANE / name)
        ptext = _read_note(proposed / name)
        if vtext is None or ptext is None:
            count["skipped"] += 1
            continue
        try:
            vblocks = parse_blocks(vtext)[0]
        except Exception:
            pass  # unreadable, or worse: judged, so that it gets a row and shows in the report
        else:
            label = vblocks[0].get("verdict") if vblocks else None
            if not isinstance(label, str) or not label.strip():
                count["no-verdict"] += 1
                continue
        key = (False, name, proposal_sha256(ptext), proposal_sha256(vtext), digest)
        waiting.append(key)
        done = earlier.get(key, [])
        if not _wanted(done, model, today):
            count["already"] += 1
            continue
        todo.append((len(done), name, ptext, vtext))
    todo.sort()  # never judged before the retries
    if max_items is not None:
        count["left"] = max(0, len(todo) - max_items)
        todo = todo[:max_items]
    for _, name, ptext, vtext in todo:
        judge(name, ptext, vtext, probe=False)

    for name in _markdown(probes) if probes is not None else []:
        ptext = _read_note(probes / name) if SAFE_NAME.fullmatch(name) else None
        if ptext is None:
            count["skipped"] += 1
            continue
        if classifier is None:
            count["probes-not-judged"] += 1
            continue
        key = (True, name, proposal_sha256(ptext), digest, today)
        if _wanted(earlier.get(key, []), model, today):
            judge(name, ptext, _probe_verdict(ptext, clock()), probe=True)

    for key in waiting:
        mine = [r for r in earlier.get(key, []) if r.get("classifier_model") == model]
        if mine and _again(mine[-1], model) and _spent(mine, today):
            count["gave-up"] += 1
    code = 1 if count["errors"] and not (count["new"] or count["probes"]) else 0

    return "auto-decide shadow: " + (
        f"new={count['new']} already={count['already']} no-verdict={count['no-verdict']} "
        f"skipped={count['skipped']} over-max={count['left']} probes-new={count['probes']} "
        f"probes-not-judged={count['probes-not-judged']} classifier-failed={count['failed']} "
        f"gave-up={count['gave-up']} errors={count['errors']} broken-lines={broken}"
    ), code
