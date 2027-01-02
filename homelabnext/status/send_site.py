# SPDX-License-Identifier: Apache-2.0
"""The hub's page side of "Send an agent" (ADR-0065 decisions 6 and 10): what a page says of an
item, and ``POST /item/dispatch``.

The hub keeps nothing of its own: what was sent is the ledger of the sender service
(:mod:`.sender`), which the hub reads and never writes, and how a job ended comes from the reports
the hub already reads (:func:`.dispatch.job_end`).  A person's note goes to the sender and is kept
and shown nowhere here.  :class:`SendReader` is that judgement alone: the collector has it too, to
end a dismissal for good when the agent needs the person (:func:`.dismiss.sweep`).
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import sys
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol

from homelabnext._yaml import safe_load
from homelabnext.state import StateStore

from . import dispatch, door
from . import hud_words as W
from .approvals import approval_valid
from .found import Answers, Found
from .hub import PREFIX, effective_state
from .model import SourceSpec, iso, parse_iso
from .sender import DEFAULT_HOLD_S, SAID

__all__ = ["MAX_FORM_BYTES", "SendReader", "SendSite", "Sent", "confirm_words", "said_of"]

VIEW = "item-dispatch"
#: the HUD's page of one reading (:data:`.hud.LIST`, which imports this module)
READING_PAGE = "/hud/list"
MAX_FORM_BYTES = 16384
FIELDS = frozenset({"token", "item", "occurrence", "note", "after", "agent"})
REQUIRED = frozenset({"token", "item", "occurrence"})
#: how long the page of a reading that is OK again still says that an agent was sent
SOLVED_SHOWN_S = 86400
REQUESTS_TTL_S = 10.0
#: under the listener's deadline for one connection, over the sender's for the broker
SEND_TIMEOUT_S = 50.0
#: the states of a send that put the item back on the person's list
BACK_WITH_YOU = frozenset({"asks-approval", "needs-hands", "failed", "report-unreadable"})
#: the ends after which a second agent can be sent: not while a request of the first one waits,
#: and not where what became of it cannot be read
SEND_AGAIN = frozenset({"needs-hands", "failed"})
UNREADABLE = "What was already sent cannot be read, so no agent can be sent from here."
NO_EPISODE = "The hub's item store cannot be read, so no agent can be sent from here."
_END_WORDS = {
    "asks-approval": "{agent} has asked for an approval since then. Its request says what for.",
    "needs-hands": "{agent}: it needs your hands.",
    "failed": "{agent} gave up or failed.",
}
#: the same to a person whose dismissal ended because of it
_BACK_WORDS = {
    "asks-approval": "Back on your list: {agent} asks for an approval.",
    "needs-hands": "Back on your list: {agent} is done and it is still wrong. It needs your hands.",
    "failed": "Back on your list: {agent} gave up or failed.",
}


@dataclass(frozen=True)
class Sent:
    """What a page says of one item about sending an agent to it."""

    #: ``offer`` (none was sent), ``working``, ``asks-approval``, ``needs-hands``, ``failed``,
    #: ``unsure`` (not known whether a job was queued), ``solved`` or ``unreadable``
    state: str
    agent: str
    said: str = ""  # the sentence of the state; empty on a plain offer
    occurrence: str = ""  # of the item now; empty when it reads OK
    offer: bool = False  # a send can be asked for now
    request: str = ""  # the id of the request the agent waits on
    #: the run whose answer belongs under these words and when it was sent; empty where there is
    #: none, and where the run was sent for an earlier failure than the one the page is about
    run_id: str = ""
    sent_at: float = 0.0
    #: whose move it is when it is the person's, and which one: ``asks-approval:<request id>`` (one
    #: for each that waits, with a space between), ``needs-hands:<run id>`` or ``failed:<run id>``.
    #: Empty in every other state, also when it is not known what became of the agent.
    turn: str = ""
    back: str = ""  # with a turn: what is said to a person whose dismissal it ended
    #: the job's key when one job went to several readings (which one card then stands for), and
    #: of a second send
    job: str = ""
    #: of an offer that is a second send, the run it follows
    after: str = ""
    to: str = ""  # with ``after``: the agent who goes now, ``agent`` being the one who went

    @property
    def goes(self) -> str:
        """The agent a press sends."""
        return self.to or self.agent


def confirm_words(agent: str, max_per_hour: int) -> str:
    """The one sentence of the confirm step."""
    return (
        f"{agent} looks into the cause. It gets no new rights for this: a repair comes to you as a "
        f"request. At most {max_per_hour} agents are sent in an hour."
    )


def said_of(code: str) -> str:
    """The sentence of a sender's code; empty for a word that is none."""
    for answer in (dispatch.UNREACHABLE, dispatch.UNSENT):
        if code == answer["code"]:
            return str(answer["message"])
    return SAID.get(code, "")


class Cards(Protocol):
    """The hub's cards, as the route asks for them (:class:`.hud.SendCards`)."""

    def pairs(self, card: str) -> tuple[list[tuple[str, str]], str]:
        """``(reading key, occurrence)`` of what one press on the card sends to, empty for none,
        and the run a second send follows, else empty."""

    def holding(self, key: str) -> str:
        """The id of the card that holds the reading, or the source, ``key`` now; empty for
        none."""


class SendReader:
    """What was sent and what became of it, read only.  ``state``: the hub's state file;
    ``ledger``: the sender's; ``words``: ``words.sources`` of the views file; ``pending``: asks the
    broker for the requests that wait; ``jobs`` and ``sessions``: the agent reports this hub reads,
    each None when it reads none.  ``episodes``: the items of the hub's item store, None without
    one.  ``answers``: what the agent found (:class:`.found.Answers`), None where the hub gets no
    answers.  ``log``: the command a line of the log is from."""

    def __init__(
        self,
        specs: Sequence[SourceSpec],
        *,
        state: str | os.PathLike[str],
        ledger: str | os.PathLike[str],
        words: Mapping[str, Any] | str | os.PathLike[str] = MappingProxyType({}),
        pending: Callable[[], Sequence[Any]],
        jobs: Callable[[], Sequence[Mapping[str, Any]]] | None = None,
        sessions: Callable[[float], Sequence[Mapping[str, Any]]] | None = None,
        episodes: Callable[[], Mapping[str, tuple[str, int]]] | None = None,
        answers: Answers | None = None,
        views: str | os.PathLike[str] | None = None,
        hold_s: int = DEFAULT_HOLD_S,
        log: str = "hnx status serve",
    ) -> None:
        self.specs = {s.id: s for s in specs}
        self.state = Path(state)
        self.ledger = Path(ledger)
        if isinstance(words, str | os.PathLike):
            self._views: Path | None = Path(words)
            self.words: Mapping[str, Any] = {}
            self._views_raw: bytes | None = None
        else:
            self._views = Path(views) if views is not None else None
            self.words = words
            self._views_raw = (
                self._views.read_bytes()
                if self._views is not None and bool(words) and self._views.is_file()
                else None
            )
        self.pending = pending
        self.jobs = jobs
        self.sessions = sessions
        self.episodes = episodes
        self.answers = answers
        self.hold_s = hold_s
        self.log = log
        self._requests: tuple[float, list[Mapping[str, Any]] | Exception] = (float("-inf"), [])

    def source_words(self) -> Mapping[str, Any]:
        """``words.sources``, reloaded from ``views`` when the file on disk changed."""
        if self._views is None:
            return self.words if isinstance(self.words, Mapping) else {}
        raw = self._views.read_bytes()
        if raw != self._views_raw:
            doc = safe_load(raw.decode("utf-8"))
            if doc is not None and not isinstance(doc, Mapping):
                raise ValueError("views is not a mapping")
            words = (doc or {}).get("words") or {}
            if not isinstance(words, Mapping):
                raise ValueError("words is not a mapping")
            sources = words.get("sources") or {}
            if not isinstance(sources, Mapping):
                raise ValueError("sources is not a mapping")
            self.words = sources
            self._views_raw = raw
        return self.words

    def _agent_of(self, source: str, words: Mapping[str, Any] | None = None) -> str:
        mapping = self.source_words() if words is None else words
        entry = mapping.get(source) if isinstance(mapping, Mapping) else None
        raw = entry.get("agent") if isinstance(entry, Mapping) else None
        return raw if isinstance(raw, str) else ""

    def _state_items(self) -> Mapping[str, Any]:
        if not self.state.is_file():
            raise FileNotFoundError(self.state)
        return StateStore(self.state, read_only=True).items()

    def ready(self) -> bool:
        """Whether an agent can be sent from here: a reader sends none."""
        return False

    # ---------------------------------------------------------------- what a page says
    def look(self, now: float, viewer: str = "") -> Callable[..., Sent | None]:
        """The judgement of one page: an item's key to what is said of it.  Every file and report
        is read at most once, and only when an item needs it.  ``viewer``: who looks, whose own
        send is said as "you"."""
        held: dict[str, Any] = {}

        def once(name: str, read: Callable[[], Any], failed: Any) -> Any:
            if name not in held:
                try:
                    held[name] = read()
                except Exception as exc:
                    print(
                        f"{self.log}: send an agent: {name} cannot be read ({type(exc).__name__})",
                        file=sys.stderr,
                    )
                    held[name] = failed
            return held[name]

        ready = self.ready()
        said: dict[tuple[str, bool], Sent | None] = {}

        def of(key: str, *, gone: bool = False) -> Sent | None:
            if (key, gone) not in said:
                said[key, gone] = self._of(key, now, ready, once, viewer, gone=gone)
            return said[key, gone]

        return of

    def found(self, sent: Sent | None, now: float) -> Found | None:
        """What the agent found in the run that ``sent`` speaks of; None for nothing to say.  Only
        the page of one reading asks for it."""
        if self.answers is None or sent is None or not sent.run_id:
            return None
        return self.answers.of(
            sent.run_id,
            agent=sent.agent,
            sent_at=sent.sent_at,
            working=sent.state == "working",
            now=now,
        )

    def last_sent(self) -> dict[str, float]:
        """An item's key to when an agent was last sent to it (the lab map says when).  Raises
        when the ledger cannot be read."""
        out: dict[str, float] = {}
        for row in self._ledger_rows():
            if not isinstance(row, Mapping):
                continue
            raw_run = row.get("run_id")
            prev_run = row.get("prev_run_id")
            if not (raw_run or prev_run):
                continue
            key = str(row.get("item") or "")
            at = row.get("at") if raw_run else row.get("after_at", row.get("at"))
            if key and isinstance(at, int | float) and not isinstance(at, bool):
                out[key] = max(out.get(key, 0.0), float(at))
        return out

    def _ledger_rows(self) -> list[Mapping[str, Any]]:
        if not self.ledger.parent.is_dir():
            raise FileNotFoundError(self.ledger.parent)
        return list(StateStore(self.ledger, read_only=True).items().values())

    def _of(
        self,
        key: str,
        now: float,
        ready: bool,
        once: Callable[[str, Any, Any], Any],
        viewer: str,
        *,
        gone: bool = False,
    ) -> Sent | None:
        source, _, rest = key.partition("/")
        if gone:  # a reading that is gone: find its most recent sent row across modules
            sent_to = once("the sender's ledger", self._ledger_rows, None) or []
            found = [r for r in sent_to if _row_valid(r) and _matches_gone_reading(r, source, rest)]
            if not found:
                return None
            best = max(
                found,
                key=lambda r: (float(r["at"]) <= now + dispatch.FUTURE_SKEW_S, float(r["at"])),
            )
            key = str(best["item"])
            source, _, rest = key.partition("/")
        spec = self.specs.get(source)
        if spec is None:
            return None
        data = once("the hub's state", self._state_items, None)
        if data is None:
            return None
        words_map = once("the site's words", self.source_words, None)
        if words_map is None:
            return None
        source_card = key == f"{source}/_source"  # the source itself, which cannot be read
        raw_src = data.get(f"{PREFIX}/src/{source}") or {}
        src = raw_src if isinstance(raw_src, Mapping) else {}
        record: Mapping[str, Any] | None = None
        items: Any = None
        occurrence: str | None = None
        if source_card:
            occurrence = dispatch.source_occurrence(spec, src, now)
        else:
            raw_rec = data.get(f"{PREFIX}/obs/{key}")
            if isinstance(raw_rec, Mapping) and isinstance(raw_rec.get("latest"), Mapping):
                record = raw_rec
            if self.episodes is not None:
                items = once("the item store", self.episodes, False)
            if record and items is not False:
                occurrence = dispatch.occurrence_of(
                    record, spec.interval_s, now, key=key, episodes=items
                )
        agent = self._agent_of(source, words_map)
        rows = once("the sender's ledger", self._ledger_rows, None)
        if rows is None:
            if not (agent and occurrence):
                return None
            return Sent("unreadable", agent, UNREADABLE, occurrence)
        mine = [r for r in rows if _row_valid(r) and r.get("item") == key]
        if items is False and record and effective_state(record["latest"], now) != "ok":
            # which episode this is cannot be said: nothing is offered
            if not mine:
                return Sent("unreadable", agent, NO_EPISODE) if ready and agent else None
            last = max(mine, key=lambda r: float(r["at"]))
            who = str(last["agent"])
            words = f"{who} was sent. What became of it cannot be read now."
            return Sent("report-unreadable", who, words)  # which run is meant cannot be said
        offer: Sent | None = None
        if ready and agent and occurrence:
            held_rows = [
                r
                for r in mine
                if r.get("occurrence") != occurrence
                and dispatch.in_window(float(r["at"]), now, self.hold_s)
            ]
            if held_rows:
                last_held = max(held_rows, key=lambda r: float(r["at"]))
                offer = Sent(
                    "offer",
                    agent,
                    _held_words(float(last_held["at"]) + self.hold_s, now),
                    occurrence=occurrence,
                    offer=False,
                )
            else:
                offer = Sent("offer", agent, occurrence=occurrence, offer=True)
        if not mine:
            return offer
        row = max(
            mine,
            key=lambda r: (
                bool(occurrence and r.get("occurrence") == occurrence),
                float(r["at"]) <= now + dispatch.FUTURE_SKEW_S,
                float(r["at"]),
            ),
        )
        who = str(row["agent"])
        person = str(row["person"])
        by = "you" if viewer and person == viewer else person
        sent = f"Sent by {by}, {W.ago(now, iso(float(row['at'])))} ago."
        job = str(row.get("job") or "")
        raw_run = str(row.get("run_id") or "")
        prev_run = str(row.get("prev_run_id") or "")
        confirmed_run = raw_run or prev_run
        confirmed_at = float(row["at"] if raw_run else row.get("after_at", row["at"]))
        run: dict[str, Any] = (
            {"run_id": confirmed_run, "sent_at": confirmed_at} if confirmed_run else {}
        )
        if occurrence is None:
            if not (
                confirmed_run
                and dispatch.in_window(confirmed_at, now, SOLVED_SHOWN_S)
                and items is not False
                and _source_read_ok(spec, src, confirmed_at, now)
            ):
                return None
            if record:
                if not _observed_since(record, confirmed_at):
                    return None
                same = dispatch.last_was(
                    record,
                    str(row["occurrence"]),
                    confirmed_at,
                    spec.interval_s,
                    key=key,
                    episodes=items,
                )
            elif dispatch.lists_only(spec):
                ident = dispatch.item_id(key)
                same = items is None or (
                    (ep := items.get(ident)) is not None
                    and str(row["occurrence"]) == f"{ident}.{ep[1]}"
                )
            elif source_card:
                same = True
            else:
                return None
            if not same:
                return None
            words = f"Solved: it reads OK again. {who} was sent. {sent}"
            return Sent("solved", who, words, **run)
        if not raw_run:
            if row.get("occurrence") != occurrence:
                return offer
            words = (
                f"It is not known whether {who} got this job. "
                f"Trying again will not make a second one. {sent}"
            )
            after = str(row.get("after") or "")
            return Sent(
                "unsure",
                who,
                words,
                occurrence,
                offer=ready and bool(agent),
                job=job,
                after=after,
                to=agent if after else "",
                **run,
            )
        if self.jobs is None and self.sessions is None:
            if row.get("occurrence") != occurrence:
                return offer
            words = f"{who} was sent. What became of it cannot be read now. {sent}"
            return Sent("report-unreadable", who, words, occurrence, job=job, **run)
        requests = once("the waiting requests", lambda: self._waiting(now), None)
        jobs = once("the job reports", self.jobs, None) if self.jobs else []
        read = self.sessions
        sessions = once("the agent sessions", lambda: read(now), None) if read else []
        if requests is None or jobs is None or sessions is None:
            if row.get("occurrence") != occurrence:
                return offer
            words = f"{who} was sent. What became of it cannot be read now. {sent}"
            return Sent("report-unreadable", who, words, occurrence, job=job, **run)
        same = row.get("occurrence") == occurrence
        job_rows = [j for j in jobs if isinstance(j, Mapping)]
        session_rows = [s for s in sessions if isinstance(s, Mapping)]
        chain, last_run, last_job = dispatch.run_chain(raw_run, job_rows)
        until = dispatch.chain_until(last_run, last_job, session_rows)
        theirs = [
            r
            for r in requests
            if same
            and isinstance(r, Mapping)
            and dispatch.request_of_run(r, chain, who, float(row["at"]), until)
        ]
        asked = [r for r in theirs if not approval_valid(r)]
        state_now = (
            "fail" if source_card or record is None else effective_state(record["latest"], now)
        )
        end = dispatch.job_end(
            raw_run,
            agent=who,
            sent_at=iso(float(row["at"])),
            # a source is here only while it cannot be read
            reading_state=state_now,
            now=now,
            jobs=job_rows,
            sessions=session_rows,
            requests=asked,
        )
        stale = dispatch.chain_stale(
            chain, parse_iso(iso(float(row["at"]))), now, job_rows, session_rows
        )
        if theirs and not asked and not stale:  # approved and not run yet: with the lab, not asking
            end = "working"
        if not same and end != "working":
            return offer  # what became of an earlier episode says nothing of this one
        if end == "working":
            words = f"{who} is on it. {sent}"
            return Sent(end, who, words, occurrence, job=job, **(run if same else {}))
        ids = [str(r.get("request_id") or "") for r in asked] if end == "asks-approval" else []
        turns = sorted(f"{end}:{i}" for i in ids or [raw_run])
        again = end in SEND_AGAIN and ready and bool(agent)
        return Sent(
            end,
            who,
            f"{_END_WORDS[end].format(agent=who)} {sent}",
            occurrence,
            request=ids[-1] if ids else "",
            turn=" ".join(turns),
            back=f"{_BACK_WORDS[end].format(agent=who)} {sent}",
            job=job,
            offer=again,
            after=raw_run if again else "",
            to=agent if again else "",
            **run,
        )

    def _waiting(self, now: float) -> list[Mapping[str, Any]]:
        """The requests that wait, asked for with the short timeout of the hub's count and kept a
        few seconds, a failure too: a silent broker must not hold every page."""
        at, rows = self._requests
        if not 0 <= now - at < REQUESTS_TTL_S:
            try:
                rows = [r for r in self.pending() if isinstance(r, Mapping)]
            except Exception as exc:
                rows = exc
            self._requests = (now, rows)
        if isinstance(rows, Exception):
            raise rows.with_traceback(None)  # kept: it is raised again
        return rows


class SendSite(SendReader):
    """The reader with the button, over the Approvals site's door.  ``socket``: the sender's; the
    rest as :class:`SendReader`."""

    def __init__(
        self,
        approvals: Any,
        specs: Sequence[SourceSpec],
        *,
        socket: str | os.PathLike[str],
        max_per_hour: int,
        **read: Any,
    ) -> None:
        super().__init__(specs, pending=lambda: approvals.count_client.pending(), **read)
        self.approvals = approvals
        self.socket = Path(socket)
        self.max_per_hour = max_per_hour

    def ready(self) -> bool:
        """Whether the sender's socket is there."""
        return dispatch.listening(self.socket)

    @staticmethod
    def away() -> tuple[str, bytes]:
        """The body of the ``405`` while the socket is missing."""
        return "text/plain; charset=utf-8", f"{dispatch.UNSENT['message']}\n".encode()

    def token(self, key: str, occurrence: str, user: str, after: str = "", agent: str = "") -> str:
        more = (agent,) if agent else ()
        return self.approvals.door().item_token(door.DISPATCH, key, occurrence, user, after, *more)

    # ---------------------------------------------------------------- POST /item/dispatch
    def _stale(self, key: str, occurrence: str) -> Mapping[str, Any] | None:
        """With an item store the hub, not the sender, says whether a page's episode is the one
        the item is in now: the answer that keeps it from the sender, else None."""
        if self.episodes is None:
            return None  # the occurrence is a time, and the sender checks it itself
        spec = self.specs.get(key.partition("/")[0])
        try:
            record = self._state_items().get(f"{PREFIX}/obs/{key}")
            if spec is None or not record:
                return None  # the sender says what it is
            now = self.approvals.clock()
            current = dispatch.occurrence_of(
                record, spec.interval_s, now, key=key, episodes=self.episodes()
            )
        except Exception as exc:
            print(
                f"hnx status serve: send an agent: the occurrence cannot be read "
                f"({type(exc).__name__})",
                file=sys.stderr,
            )
            return {"ok": False, "code": "state-unreadable"}
        if current is None or current == occurrence:
            return None
        return {"ok": False, "code": "changed"}

    def _not_due(
        self, key: str, occurrence: str, after: str, user: str
    ) -> Mapping[str, Any] | None:
        """A form names the run it follows exactly when the hub's own reading, now, says that a
        second send of it is due: the answer that keeps it from the sender, else None.  A form
        that was sent already goes on, for the sender to say so."""
        try:
            if not self.state.is_file():
                raise FileNotFoundError(self.state)
            sent = self.look(self.approvals.clock(), user)(key)
            if after == (sent.after if sent is not None and sent.offer else ""):
                return None
            if after and any(
                isinstance(r, Mapping)
                and (r.get("item"), r.get("occurrence"), r.get("after")) == (key, occurrence, after)
                for r in self._ledger_rows()
            ):
                return None
        except Exception as exc:
            print(
                f"hnx status serve: send an agent: what was sent cannot be read "
                f"({type(exc).__name__})",
                file=sys.stderr,
            )
            return {"ok": False, "code": "state-unreadable"}
        return {"ok": False, "code": "changed"}

    def refuse(self, client: str | None, headers: Any, code: int, reason: str) -> door.Response:
        return self.approvals.door().refuse_host(client, headers, VIEW, code, reason)

    def _held_card(self, cards: Cards, pairs: Sequence[tuple[str, str]], run_id: str) -> str:
        keys = [p[0] for p in pairs]
        if run_id:
            with contextlib.suppress(Exception):
                on_run = {
                    str(r.get("item"))
                    for r in self._ledger_rows()
                    if isinstance(r, Mapping) and r.get("run_id") == run_id
                }
                if matched := [k for k in keys if k in on_run]:
                    keys = matched + [k for k in keys if k not in on_run]
        return next((c for k in keys if (c := cards.holding(k))), "")

    def _reading_parts(self, rest: str, key: str) -> tuple[str, str]:
        with contextlib.suppress(Exception):
            rec = self._state_items().get(f"{PREFIX}/obs/{key}")
            if (
                isinstance(rec, Mapping)
                and isinstance(latest := rec.get("latest"), Mapping)
                and "module" in latest
                and "item" in latest
            ):
                return str(latest["module"]), str(latest["item"])
        with contextlib.suppress(Exception):
            for r in self._ledger_rows():
                if isinstance(r, Mapping) and r.get("item") == key and "module" in r:
                    mod = str(r["module"])
                    if rest.startswith(f"{mod}/"):
                        return mod, rest[len(mod) + 1 :]
        mod, _, item = rest.rpartition("/")
        return mod, item

    def write(
        self,
        client: str | None,
        headers: Any,
        read_body: Callable[[int], bytes],
        cards: Cards | None = None,
    ) -> door.Response:
        """``cards``: what the hub's cards hold now; without it a card cannot be sent to."""
        gate = self.approvals.door()
        attempt = gate.attempt(client, headers)
        f = attempt.form(
            VIEW, read_body, max_bytes=MAX_FORM_BYTES, fields=FIELDS, required=REQUIRED
        )
        if not isinstance(f, dict):
            return f
        key, occurrence, note = f["item"], f["occurrence"], f.get("note", "")
        after, agent = f.get("after", ""), f.get("agent", "")
        more = (agent,) if "agent" in f else ()
        if not gate.item_token_ok(
            f["token"], door.DISPATCH, key, occurrence, attempt.user, after, *more
        ):
            return attempt.refuse(403, VIEW, door.STALE_FORM)
        if len(note) > dispatch.MAX_NOTE:
            return attempt.refuse(400, VIEW, f"a note has at most {dispatch.MAX_NOTE} characters")
        group = "/" not in key  # a card's id: what it holds is the hub's word, never the form's
        pairs: list[tuple[str, str]] = []
        if group:
            pairs, due = cards.pairs(key) if cards is not None else ([], "")
            if not pairs or dispatch.group_occurrence(pairs) != occurrence or after != due:
                answer: Mapping[str, Any] = {"ok": False, "code": "changed"}
            else:
                expected = agent
                if not expected:
                    with contextlib.suppress(Exception):
                        expected = self._agent_of(pairs[0][0].partition("/")[0])
                answer = dispatch.send_many(
                    self.socket,
                    pairs,
                    attempt.user,
                    note,
                    after=after,
                    agent=expected,
                    timeout_s=SEND_TIMEOUT_S,
                )
        else:
            expected = agent
            if not expected:
                with contextlib.suppress(Exception):
                    expected = self._agent_of(key.partition("/")[0])
            answer = (
                self._stale(key, occurrence)
                or self._not_due(key, occurrence, after, attempt.user)
                or dispatch.send(
                    self.socket,
                    key,
                    occurrence,
                    attempt.user,
                    note,
                    after=after,
                    agent=expected,
                    timeout_s=SEND_TIMEOUT_S,
                )
            )
        code = str(answer.get("code"))
        try:
            self.approvals.access_log.append(attempt.user, VIEW, outcome=code, item=key[:512])
        except OSError as exc:
            with contextlib.suppress(OSError, ValueError):
                print(f"{self.log}: send an agent: access log not written ({exc})", file=sys.stderr)
        said = said_of(code) or str(dispatch.UNREACHABLE["message"])
        source, _, rest = key.partition("/")
        card = ""
        if cards is not None and (group or rest == "_source"):  # who is on it: another card
            if answer.get("ok"):
                card = (
                    self._held_card(cards, pairs, str(answer.get("run_id") or ""))
                    if group and pairs
                    else cards.holding(source)
                )
            card = card or (key if group else "")
        if "application/json" in (headers.get("Accept") or ""):
            doc = {"ok": bool(answer.get("ok")), "code": code, "said": said}
            if card:
                doc["card"] = card
            return 200, "application/json", json.dumps(doc).encode("utf-8"), {}
        if group:
            query = {"card": card or key}
        elif rest == "_source":
            query = {"source": source}
        else:
            mod, reading_item = self._reading_parts(rest, key)
            query = {"source": source, **({"module": mod} if mod else {}), "item": reading_item}
        where = f"{READING_PAGE}?" + urllib.parse.urlencode({**query, "said": code})
        return 303, "text/plain; charset=utf-8", b"see the reading\n", {"Location": where}


def _row_valid(row: Any) -> bool:
    return (
        isinstance(row, Mapping)
        and isinstance(row.get("item"), str)
        and isinstance(row.get("agent"), str)
        and isinstance(row.get("person"), str)
        and isinstance(row.get("at"), int | float)
        and not isinstance(row.get("at"), bool)
    )


def _matches_gone_reading(row: Mapping[str, Any], source: str, item: str) -> bool:
    full = str(row.get("item") or "")
    row_src, sep, rest = full.partition("/")
    if not sep or row_src != source or rest == "_source":
        return False
    if "module" in row:
        return rest == f"{row['module']}/{item}"
    return rest.endswith(f"/{item}")


def _source_read_ok(spec: SourceSpec, src: Mapping[str, Any], sent_at: float, now: float) -> bool:
    if not isinstance(src, Mapping) or src.get("error"):
        return False
    last_ok = src.get("last_ok")
    if not last_ok or dispatch.source_occurrence(spec, src, now) is not None:
        return False
    try:
        return parse_iso(str(last_ok)) >= int(sent_at)
    except (ValueError, TypeError):
        return False


def _observed_since(record: Mapping[str, Any], sent_at: float) -> bool:
    try:
        return parse_iso(str(record["latest"]["observed_at"])) >= int(sent_at)
    except (KeyError, ValueError, TypeError):
        return False


def _held_words(again_at: float, now: float) -> str:
    when = iso(math.ceil(again_at))
    clock = f"{when[11:16]}Z" if when[:10] == iso(now)[:10] else f"{when[:10]} {when[11:16]}Z"
    return (
        "An agent was sent to this a short while ago. "
        f"Another can be sent at {clock} (in {W.ago(again_at, iso(now))})."
    )


def _between(created: Any, since: float, until: float | None) -> bool:
    return dispatch.between(created, since, until)
