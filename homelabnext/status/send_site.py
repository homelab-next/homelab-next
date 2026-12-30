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

import json
import os
import stat
import sys
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from homelabnext.state import StateStore

from . import dispatch, door
from . import hud_words as W
from .approvals import approval_valid
from .found import Answers, Found
from .hub import PREFIX, effective_state
from .model import SourceSpec, iso, parse_iso
from .sender import SAID

__all__ = ["MAX_FORM_BYTES", "SendReader", "SendSite", "Sent", "confirm_words", "said_of"]

VIEW = "item-dispatch"
#: the HUD's page of one reading (:data:`.hud.LIST`, which imports this module)
READING_PAGE = "/hud/list"
MAX_FORM_BYTES = 16384
FIELDS = frozenset({"token", "item", "occurrence", "note", "after"})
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
        words: Mapping[str, Any],
        pending: Callable[[], Sequence[Any]],
        jobs: Callable[[], Sequence[Mapping[str, Any]]] | None = None,
        sessions: Callable[[float], Sequence[Mapping[str, Any]]] | None = None,
        episodes: Callable[[], Mapping[str, tuple[str, int]]] | None = None,
        answers: Answers | None = None,
        log: str = "hnx status serve",
    ) -> None:
        self.specs = {s.id: s for s in specs}
        self.state = Path(state)
        self.ledger = Path(ledger)
        self.words = words
        self.pending = pending
        self.jobs = jobs
        self.sessions = sessions
        self.episodes = episodes
        self.answers = answers
        self.log = log
        self._requests: tuple[float, list[Mapping[str, Any]] | Exception] = (float("-inf"), [])

    def ready(self) -> bool:
        """Whether an agent can be sent from here: a reader sends none."""
        return False

    # ---------------------------------------------------------------- what a page says
    def look(self, now: float, viewer: str = "") -> Callable[[str], Sent | None]:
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
        said: dict[str, Sent | None] = {}

        def of(key: str) -> Sent | None:
            if key not in said:
                said[key] = self._of(key, now, ready, once, viewer)
            return said[key]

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
            key = str(row.get("item", ""))
            out[key] = max(out.get(key, 0.0), float(row["at"]))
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
    ) -> Sent | None:
        source, _, rest = key.partition("/")
        if rest.startswith("*/"):  # a reading that is gone: its module from what was sent
            sent_to = once("the sender's ledger", self._ledger_rows, None) or []
            found = [
                str(r.get("item"))
                for r in sent_to
                if str(r.get("item")).startswith(f"{source}/")
                and str(r.get("item")).partition("/")[2].partition("/")[2] == rest[2:]
            ]
            if not found:
                return None
            key = found[-1]
        spec = self.specs.get(source)
        if spec is None:
            return None
        data = once("the hub's state", StateStore(self.state, read_only=True).items, None)
        if data is None:
            return None
        source_card = key == f"{source}/_source"  # the source itself, which cannot be read
        record, items, occurrence = None, None, None
        if source_card:
            src = data.get(f"{PREFIX}/src/{source}") or {}
            occurrence = dispatch.source_occurrence(spec, src, now)
        else:
            record = data.get(f"{PREFIX}/obs/{key}")
            if self.episodes is not None:
                items = once("the item store", self.episodes, False)
            if record and items is not False:
                occurrence = dispatch.occurrence_of(
                    record, spec.interval_s, now, key=key, episodes=items
                )
        agent = str((self.words.get(source) or {}).get("agent") or "")
        rows = once("the sender's ledger", self._ledger_rows, None)
        if rows is None:
            if not (ready and agent and occurrence):
                return None
            return Sent("unreadable", agent, UNREADABLE, occurrence)
        offer = (
            Sent("offer", agent, occurrence=occurrence, offer=True)
            if ready and agent and occurrence
            else None
        )
        mine = [r for r in rows if r.get("item") == key]
        if items is False and record and effective_state(record["latest"], now) != "ok":
            # which episode this is cannot be said: nothing is offered
            if not mine:
                return Sent("unreadable", agent, NO_EPISODE) if ready and agent else None
            last = max(mine, key=lambda r: r["at"])
            who = str(last["agent"])
            words = f"{who} was sent. What became of it cannot be read now."
            return Sent("report-unreadable", who, words)  # which run is meant cannot be said
        if not mine:
            return offer
        row = max(mine, key=lambda r: r["at"])
        who = str(row["agent"])
        by = "you" if viewer and row["person"] == viewer else row["person"]
        sent = f"Sent by {by}, {W.ago(now, iso(row['at']))} ago."
        job = str(row.get("job") or "")
        # only beside words about the failure it was sent for: what it found says nothing of another
        run = {"run_id": str(row["run_id"] or ""), "sent_at": float(row["at"])}
        dropped = not record and dispatch.lists_only(spec)
        if occurrence is None:
            read_again = record or dropped or source_card
            if read_again and row["run_id"] and row["at"] > now - SOLVED_SHOWN_S:
                words = f"Solved: it reads OK again. {who} was sent. {sent}"
                same = not record or (
                    items is not False
                    and dispatch.last_was(
                        record,
                        str(row["occurrence"]),
                        row["at"],
                        spec.interval_s,
                        key=key,
                        episodes=items,
                    )
                )
                return Sent("solved", who, words, **(run if same else {}))
            return None
        if not row["run_id"]:
            if row["occurrence"] != occurrence:
                return offer
            words = f"It is not known whether {who} got this job. Trying again will not make a second one. {sent}"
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
            )
        requests = once("the waiting requests", lambda: self._waiting(now), None)
        jobs = once("the job reports", self.jobs, None) if self.jobs else []
        read = self.sessions
        sessions = once("the agent sessions", lambda: read(now), None) if read else []
        if requests is None or jobs is None or sessions is None:
            if row["occurrence"] != occurrence:
                return offer
            words = f"{who} was sent. What became of it cannot be read now. {sent}"
            return Sent("report-unreadable", who, words, occurrence, job=job, **run)
        same = row["occurrence"] == occurrence
        # a request the agent filed after its job ended is another job's
        finished = [
            j
            for j in jobs
            if row["run_id"] in (j.get("run_id"), j.get("retry_of_run_id")) and j.get("finished_at")
        ]
        ends = [j["finished_at"] for j in finished]
        # an errored session is no end: the controller may try again, under another run id
        ends += [
            s["last_seen"]
            for s in sessions
            if s.get("session_id") == row["run_id"] and s["state"] == "done" and s.get("last_seen")
        ]
        until = max(map(parse_iso, ends), default=None)
        theirs = [
            r
            for r in requests
            if same
            and r.get("actor") == f"profile:{who}"
            and _between(r.get("created"), row["at"], until)
        ]
        asked = [r for r in theirs if not approval_valid(r)]
        end = dispatch.job_end(
            str(row["run_id"]),
            agent=who,
            sent_at=iso(row["at"]),
            # a source is here only while it cannot be read
            reading_state="fail" if source_card else effective_state(record["latest"], now),
            now=now,
            jobs=jobs,
            sessions=sessions,
            requests=asked,
        )
        if theirs and not asked:  # approved and not run yet: with the lab, not asking
            end = "working"
        if not same and end != "working":
            return offer  # what became of an earlier episode says nothing of this one
        if end == "working":
            words = f"{who} is on it. {sent}"
            return Sent(end, who, words, occurrence, job=job, **(run if same else {}))
        ids = [str(r.get("request_id") or "") for r in asked] if end == "asks-approval" else []
        turns = sorted(f"{end}:{i}" for i in ids or [row["run_id"]])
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
            after=str(row["run_id"]) if again else "",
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
        """Whether the sender's socket is there: without it there is no button and no route."""
        try:
            return stat.S_ISSOCK(os.stat(self.socket).st_mode)
        except OSError:
            return False

    @staticmethod
    def away() -> tuple[str, bytes]:
        """The body of the ``405`` while the socket is missing."""
        return "text/plain; charset=utf-8", f"{dispatch.UNSENT['message']}\n".encode()

    def token(self, key: str, occurrence: str, user: str, after: str = "") -> str:
        return self.approvals.door().item_token(door.DISPATCH, key, occurrence, user, after)

    # ---------------------------------------------------------------- POST /item/dispatch
    def _stale(self, key: str, occurrence: str) -> Mapping[str, Any] | None:
        """With an item store the hub, not the sender, says whether a page's episode is the one
        the item is in now: the answer that keeps it from the sender, else None."""
        if self.episodes is None:
            return None  # the occurrence is a time, and the sender checks it itself
        spec = self.specs.get(key.partition("/")[0])
        try:
            record = StateStore(self.state, read_only=True).items().get(f"{PREFIX}/obs/{key}")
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
            sent = self.look(self.approvals.clock(), user)(key)
            if after == (sent.after if sent is not None and sent.offer else ""):
                return None
            if after and any(
                (r.get("item"), r.get("occurrence"), r.get("after")) == (key, occurrence, after)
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
        after = f.get("after", "")
        if not gate.item_token_ok(f["token"], door.DISPATCH, key, occurrence, attempt.user, after):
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
                answer = dispatch.send_many(
                    self.socket,
                    pairs,
                    attempt.user,
                    note,
                    after=after,
                    timeout_s=SEND_TIMEOUT_S,
                )
        else:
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
                    timeout_s=SEND_TIMEOUT_S,
                )
            )
        code = str(answer.get("code"))
        self.approvals.access_log.append(attempt.user, VIEW, outcome=code, item=key[:512])
        said = said_of(code) or str(dispatch.UNREACHABLE["message"])
        source, _, rest = key.partition("/")
        card = ""
        if cards is not None and (group or rest == "_source"):  # who is on it: another card
            held = pairs[0][0] if group and pairs else source
            card = (cards.holding(held) if answer.get("ok") else "") or (key if group else "")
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
            query = {"source": source, "item": rest.partition("/")[2]}
        where = f"{READING_PAGE}?" + urllib.parse.urlencode({**query, "said": code})
        return 303, "text/plain; charset=utf-8", b"see the reading\n", {"Location": where}


def _between(created: Any, since: float, until: float | None) -> bool:
    try:
        at = parse_iso(str(created))
    except ValueError:
        return False
    return at >= int(since) and (until is None or at <= until)
