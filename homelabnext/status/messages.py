# SPDX-License-Identifier: Apache-2.0
"""The hub's messages by category (ADR-0065 decision 7).

The site's views name the categories (``messages``) and, per status source, the category of its
items (``sources``).  :func:`send` tells the shared state-diffed Notifier about every item: one
message when it goes wrong, one when it is over, on the topic of its category.  What the home page
folds into one card is one message: the words are the card's (:mod:`.message_words`).  A category is
``off`` (not sent), ``quiet`` (priority 2) or ``loud`` (priority 4); in a person's night hours
loud is quiet.  A topic is shared by everyone who follows it, so of the settings the persons saved
the loudest counts.  Only persons who saved count, as the hub does not know who follows a topic: a
follower who never saved gets what the others chose.

**Three alarms are never sent from here** (:data:`NO_SWITCH`): the metrics dead-man, a card over
its temperature and mains power lost ring without the hub, and the hub has no sender for them: a
source the views mark ``no_switch``, the alerts of :data:`OWN_SENDER_ALERTS` among the items of an
alerts source, and a UPS reading on battery.

:class:`ShadowSender` writes a line per message instead of sending it, so that a week of what the
hub would send can be read beside what rings now.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from datetime import UTC, datetime
from typing import Any

from homelabnext.notify.core_pairs import STATUS_ITEM

from . import power
from .model import SourceSpec
from .products import reads_alerts

LEVELS = ("off", "quiet", "loud")
PRIORITY = {"quiet": 2, "loud": 4}
MODES = ("off", "shadow", "on")
PREFIX = "hub-message"
PROBLEM_TITLE, RECOVERY_TITLE = STATUS_ITEM
#: the alarms that have no switch on the hub, by the word a source's ``no_switch`` uses
NO_SWITCH = {
    "dead-man": "the metrics server gone silent",
    "gpu-temperature": "a card over its temperature",
    "mains-power": "mains power lost",
}
#: the alert rules of this repository that are one of :data:`NO_SWITCH`
OWN_SENDER_ALERTS = frozenset(
    {"Watchdog", "GpuTemperatureCritical", "UpsOnBattery", "UpsLowBattery"}
)


def entry_of(
    entries: Mapping[str, Mapping[str, Any]], sid: str, spec: SourceSpec | None
) -> Mapping[str, Any] | None:
    """The views' entry of a source: by its id, or, for a source generated per UPS, by the
    template's."""
    if sid in entries:
        return entries[sid]
    if spec is None or not spec.mapping.get("ups"):
        return None
    templates = [e for e in entries if sid.startswith(f"{e}-")]
    return entries[max(templates, key=len)] if templates else None


def problems(doc: Mapping[str, Any], specs: Sequence[SourceSpec] | None) -> list[str]:
    """The cross-checks of ``messages`` and ``sources``: a category a source or a settings change
    names exists, a source named is registered, and, with a ``messages`` block, every registered
    source has a category or says which alarm without a switch it is."""
    block = doc.get("messages")
    entries = doc.get("sources") or {}
    if block is None:
        out = []
        if any("category" in s or "no_switch" in s for s in entries.values()):
            out.append("sources: needs the messages block that names the categories")
        return out + _unknown(entries, specs)
    categories = block["categories"]
    out = []
    change = block["change_category"]
    if change not in categories:
        out.append(f"messages: change_category {change!r} is not a category")
    elif not categories[change].get("hub_sends", True):
        out.append(f"messages: change_category {change!r} is a category the hub does not send")
    out += [
        f"sources {sid}: needs one of category and no_switch"
        for sid, said in sorted(entries.items())
        if ("category" in said) == ("no_switch" in said)
    ]
    out += [
        f"sources {sid}: {said['category']!r} is not a category"
        for sid, said in sorted(entries.items())
        if "category" in said and said["category"] not in categories
    ]
    if specs is None:
        return out
    out += [
        f"sources: status source {spec.id!r} has no category"
        for spec in specs
        if entry_of(entries, spec.id, spec) is None
    ]
    return out + _unknown(entries, specs)


def _unknown(entries: Mapping[str, Any], specs: Sequence[SourceSpec] | None) -> list[str]:
    """Entries that name no registered source: a misspelt ``security: true`` would protect
    nothing."""
    if specs is None:
        return []
    used = {s.id for s in specs}
    for spec in specs:
        said = entry_of(entries, spec.id, spec)
        used.update(k for k, v in entries.items() if v is said)
    return [f"sources {sid}: unknown status source" for sid in sorted(set(entries) - used)]


def security_problems(doc: Mapping[str, Any], specs: Sequence[SourceSpec]) -> list[str]:
    """For a hub with Dismiss: every source of alerts says whether it reports security alerts
    (``sources.<id>.security``), which have no Dismiss."""
    entries = doc.get("sources") or {}
    return [
        f"sources {spec.id}: a source of alerts needs security: true, false or a list of alert names (with the item store)"
        for spec in specs
        if str(spec.mapping.get("builtin") or "").endswith("-alerts")
        and "security" not in (entry_of(entries, spec.id, spec) or {})
    ]


def switchable(views: Mapping[str, Any]) -> list[str]:
    """The categories the hub sends for, in the views' order: those of a source of its own."""
    block = views.get("messages") or {}
    used = {said.get("category") for said in (views.get("sources") or {}).values()}
    used.add(block.get("change_category"))
    return [
        cid
        for cid, c in (block.get("categories") or {}).items()
        if c.get("hub_sends", True) and cid in used
    ]


def _in_night(start: str, end: str, hhmm: str) -> bool:
    if not start or not end or start == end:
        return False
    return start <= hhmm < end if start < end else hhmm >= start or hhmm < end


def effective(views: Mapping[str, Any], people: Iterable[Any], now: float) -> dict[str, str]:
    """Category to the level a message of it goes out with at ``now``: the loudest of what the
    persons who saved settings have, else the category's default.  ``people``: objects with
    ``levels``, ``night_start`` and ``night_end`` (UTC ``HH:MM``)."""
    categories = (views.get("messages") or {}).get("categories") or {}
    people = list(people)
    hhmm = datetime.fromtimestamp(now, UTC).strftime("%H:%M")
    out = {}
    for cid, c in categories.items():
        said = []
        for p in people:
            level = p.levels.get(cid, c["level"])
            if level == "loud" and _in_night(p.night_start, p.night_end, hhmm):
                level = "quiet"
            said.append(level)
        out[cid] = max(said or [c["level"]], key=LEVELS.index)
    return out


class _AllLoud:
    night_start = night_end = ""

    def __init__(self, levels: Mapping[str, str]) -> None:
        self.levels = levels


def all_loud(views: Mapping[str, Any]) -> Any:
    """The settings to send with when the saved ones cannot be read."""
    categories = (views.get("messages") or {}).get("categories") or {}
    return _AllLoud(dict.fromkeys(categories, "loud"))


def topic_of(views: Mapping[str, Any], cid: str) -> str:
    return views["messages"]["categories"][cid].get("topic") or f"hub-{cid}"


#: the file of :class:`ShadowSender` is cut to its newest lines when it is longer than this
SHADOW_MAX_BYTES = 4 * 1024 * 1024


def _keep_newest(path: str | os.PathLike[str], limit: int) -> None:
    """Replace a file longer than ``limit`` bytes by its newest whole lines, at most half of
    that and never without the last.  The new file is written beside it with the old one's mode
    and renamed over it, so a reader sees one of the two whole.  Where it would not be the same
    owner's, nothing is cut (:class:`OSError`).  No ``chown``: the collector's unit kills the
    process that calls it (``SystemCallFilter=~@privileged``).  One writer at a time
    (the collector's unit is a oneshot): a line another appends during the cut is lost."""
    path = os.path.realpath(path)  # a link stays a link
    old = os.stat(path)
    if not stat.S_ISREG(old.st_mode) or old.st_size <= limit:
        return
    with open(path, "rb") as f:
        data = f.read()
    start = data.find(b"\n", len(data) - limit // 2 - 1) + 1
    if start == len(data):  # the last line alone is longer than half
        start = data.rfind(b"\n", 0, len(data) - 1) + 1
    new = f"{path}.new"
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            made = os.fstat(f.fileno())
            # another group (a setgid directory) matters only where the group has a right
            if made.st_uid != old.st_uid or (made.st_gid != old.st_gid and old.st_mode & 0o070):
                raise PermissionError("the new file would have another owner or group")
            os.fchmod(f.fileno(), stat.S_IMODE(old.st_mode))
            f.write(data[start:])
            f.flush()
            os.fsync(f.fileno())
        os.replace(new, path)
    finally:
        with suppress(OSError):  # gone after the rename
            os.unlink(new)


class ShadowSender:
    """Appends each message as one JSON line to ``path`` and sends nothing.  Over
    :data:`SHADOW_MAX_BYTES` the oldest lines go; when that fails, it is said once."""

    def __init__(self, path: str | os.PathLike[str], clock: Callable[[], float]) -> None:
        self.path = path
        self.clock = clock
        self._uncut = False

    def send(self, message: Any) -> None:
        at = datetime.fromtimestamp(self.clock(), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        row = {
            "at": at,
            "topic": message.topic,
            "priority": message.effective_priority,
            "title": message.title,
            "body": message.body,
        }
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8", errors="backslashreplace") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        try:
            _keep_newest(self.path, SHADOW_MAX_BYTES)
        except OSError as exc:  # the line is written: the record only stays long
            if not self._uncut:
                self._uncut = True
                print(f"hnx status collect: cannot shorten {self.path}: {exc}", file=sys.stderr)


def _own_alarm(spec: SourceSpec | None, item: str) -> bool:
    if spec is None or not reads_alerts(spec.mapping):
        return False
    # "name:label", and "name@digest" when two series share a name
    return re.split(r"[:@]", item, maxsplit=1)[0] in OWN_SENDER_ALERTS


def forget_others(store: Any, keep: str | None) -> None:
    """Drop what the messages of a mode that is not running remember (``keep``: the namespace
    that is).  Left in place, a problem told before messages were switched off would read as
    already told when the item fails again after they are switched on."""
    for namespace in ("messages", "messages-shadow"):
        if namespace == keep:
            continue
        for key in [k for k in store.keys() if k.startswith(f"{namespace}/")]:  # noqa: SIM118
            store.delete(key)


class Reading:
    """The hub read once, for the messages, their cards and the dismissals of one pass."""

    def __init__(
        self,
        hub: Any,
        views: Mapping[str, Any],
        now: float | None = None,
        names: Any = None,
    ) -> None:
        self.hub, self.views, self.names = hub, views, names
        self.now = hub.clock() if now is None else now
        self.obs = hub.observations(self.now)
        self.srcs = hub.sources(self.now)
        self._ctx: Any = None

    @property
    def ctx(self) -> Any:
        """What the home page is drawn from, built when first asked for."""
        if self._ctx is None:
            from .hud import HudSite

            site = HudSite(
                self.views,
                list(self.hub.specs.values()),
                clock=lambda: self.now,
                names=self.names,
                details=self.hub.details,
            )
            self._ctx = site.context({"menu": [], "observations": self.obs, "sources": self.srcs})
        return self._ctx


class _Told:
    """What the notifier's store keeps of the members that were told and are not over.  Each has
    the message ``card`` it was told under (members of one card share it) and its ``words``."""

    def __init__(self, notifier: Any) -> None:
        self.store = notifier.store
        self.pre = f"{notifier.namespace}/{PREFIX}/"
        self.namespace = notifier.namespace

    def open(self) -> dict[str, dict[str, Any]]:
        start = len(self.namespace) + 1
        return {
            nk[start:]: rec
            for nk, rec in sorted(self.store.items().items())  # one read of the state file
            if nk.startswith(self.pre) and rec and rec.get("state", "ok") != "ok"
        }

    def tag(self, key: str, rec: Mapping[str, Any]) -> str:
        return str(rec.get("card") or key)

    def put(self, records: dict[str, dict[str, Any]], key: str, rec: Mapping[str, Any]) -> None:
        if records.get(key) != rec:  # a pass with nothing new writes nothing
            self.store.put(f"{self.namespace}/{key}", dict(rec))
            records[key] = dict(rec)


def _card(by_member: Mapping[str, Any], key: str) -> Any:
    """The card of a store key (``hub-message/source/module/item``)."""
    from .message_words import card_of

    _, sid, _module, item = key.split("/", 3)
    if item == "_source":
        return by_member.get(f"{sid}/_source")
    return card_of(by_member, key.split("/", 1)[1])


def send(
    hub: Any,
    views: Mapping[str, Any],
    notifier: Any,
    people: Iterable[Any],
    now: float | None = None,
    muted: Iterable[str] = (),
    names: Any = None,
    read: Reading | None = None,
) -> list[str]:
    """Report every item and source to ``notifier``; per message sent, the key it was sent for.
    As :meth:`.hub.StatusHub.notify`: a stale source is one message and its items are held, an
    ``unknown`` reading is not a recovery, and an item its source no longer reports is over.
    The items of one card of the home page are one message, and one more when others join it; one
    that leaves says nothing, the last one says that it is over.
    ``muted``: the items (``source/module/item``, ``source/_source``) dismissed by everyone
    (:func:`.dismiss.muted`): nothing is sent, and what was told is forgotten, so that an item
    that is back is told again.  ``names``: the plain names the signed-in pages use; ``read``: the
    hub already read in this pass (its ``now`` and ``names`` then hold)."""
    from homelabnext.notify import Message

    if not views.get("messages"):
        return []
    from . import message_words as mw

    if not notifier.is_registered(PROBLEM_TITLE):
        notifier.register_pair(PROBLEM_TITLE, RECOVERY_TITLE)
    read = read or Reading(hub, views, now, names)
    now = read.now
    categories = views["messages"]["categories"]
    change = views["messages"]["change_category"]
    entries = views.get("sources") or {}
    levels = effective(views, people, now)
    srcs = read.srcs
    dead = {s["id"] for s in srcs if s["state"] == "stale"}
    obs = read.obs
    on_battery = {
        (spec.id, row["item"])
        for spec, _, row in power._ups_rows(hub.specs, obs)
        if power.power_state(row.get("flags")) in ("on-battery", "low-battery")
    }
    rows = [r for r in obs if r["source"] not in dead]
    rows += [
        {"source": s["id"], "module": s["module"], "item": "_source", "state": s["state"]}
        for s in srcs
    ]
    muted = set(muted)
    seen: set[str] = set()
    uncategorised: set[str] = set()
    wrong: dict[str, tuple[str, str]] = {}  # key to (category, state): what is wrong now
    over: dict[str, str] = {}  # key to the state it reads now; "" when no longer reported
    told = _Told(notifier)
    records = told.open()  # one read of the state file for the whole pass

    def clear(key: str) -> None:
        if records.pop(key, None) is not None:
            notifier.clear(key)

    for row in rows:
        sid, item = row["source"], row["item"]
        key = f"{PREFIX}/{sid}/{row['module']}/{item}"
        seen.add(key)
        spec = hub.specs.get(sid)
        said = entry_of(entries, sid, spec) or {}
        if said.get("no_switch") or _own_alarm(spec, item) or (sid, item) in on_battery:
            continue
        if (f"{sid}/_source" if item == "_source" else f"{sid}/{row['module']}/{item}") in muted:
            clear(key)
            continue
        cid = said.get("category")
        if cid not in categories:  # never silently never sent
            uncategorised.add(sid)
            cid = change
        if not categories[cid].get("hub_sends", True):
            continue
        if row["state"] == "unknown" and key in records:
            continue  # not measured is not a recovery
        problem = row["state"] in hub.notify_on
        if levels[cid] == "off":
            if not problem:
                clear(key)  # over while off: nothing is owed about it later
            continue
        if problem:
            wrong[key] = (cid, row["state"])
        elif key in records:
            over[key] = row["state"]
    for sid in sorted(uncategorised):
        print(f"hnx status messages: source {sid!r} has no category", file=sys.stderr)
    for key in list(records):
        if key in seen or key.split("/")[1] in dead:
            continue
        _, sid, _module, item = key.split("/", 3)
        spec = hub.specs.get(sid)
        # a source the hub no longer has counts as the change category
        said = (entry_of(entries, sid, spec) if spec is not None else None) or {}
        cid = said["category"] if said.get("category") in categories else change
        if (
            (f"{sid}/_source" if item == "_source" else f"{sid}/{_module}/{item}") in muted
            or said.get("no_switch")
            or _own_alarm(spec, item)
            or not categories[cid].get("hub_sends", True)
            or levels[cid] == "off"
        ):
            clear(key)  # over while off: nothing is owed about it later
        else:
            over[key] = ""

    ctx, by_member = None, {}
    if wrong or over:
        try:
            ctx = read.ctx
            by_member = mw.cards(ctx)
        except Exception as exc:  # no card can be drawn: an alert is never held back by that
            print(f"hnx status messages: cards: {type(exc).__name__}: {exc}", file=sys.stderr)
            ctx, by_member = None, {}

    # (card id, or the key of what has none; topic) to what is wrong on it: a card of sources of
    # two topics is a message on each, so that no follower of either misses it
    folded: dict[tuple[str, str], list[str]] = {}
    for key, (cid, _state) in wrong.items():
        card = _card(by_member, key)
        on = (card.id if card is not None else key, topic_of(views, cid))
        folded.setdefault(on, []).append(key)

    sent: list[str] = []
    for (cardid, topic), keys in folded.items():
        own = tuple(sorted({k.split("/")[1] for k in keys}))
        # a source that moved here from another topic stays told there, where its end goes
        here = [k for k in keys if k in records and records[k].get("topic", topic) == topic]
        tags = {told.tag(k, records[k]) for k in here}
        tag = min(tags) if tags else f"{cardid}|{topic}"
        same = {k: r for k, r in records.items() if told.tag(k, r) in tags}
        new = [k for k in keys if k not in records]
        title = body = ""
        if new:
            # the worst of the new ones speaks for them
            first = min(new, key=lambda k: (wrong[k][1] != "fail", k.endswith("/_source"), k))
            cid = wrong[first][0]
            key = first.split("/", 1)[1]
            if ctx is not None:
                title, body = mw.words(
                    views, ctx, _card(by_member, first), key, cid, wrong[first][1], own
                )
            else:
                title, body = categories[cid]["title"], mw.WHERE
            level = max((levels[wrong[k][0]] for k in new), key=LEVELS.index)
            msg = Message(
                key=first,
                title=title,
                body=body,
                level="warn",
                priority=PRIORITY[level],
                tags=("status", cid),
                topic=topic,
            )
            if not notifier.report(first, "problem", msg, pair=PROBLEM_TITLE):
                continue
            sent.append(first)
            rec = notifier.store.get(f"{notifier.namespace}/{first}")
            for k in new:
                told.put(records, k, {**rec, "card": tag, "words": title})
                if ctx is not None and (
                    thing := mw.which(
                        views, ctx, _card(by_member, k), k.split("/", 1)[1], wrong[k][0]
                    )
                ):
                    told.put(records, k, {**records[k], "which": thing})
        for k, rec in same.items():
            # a new title is about the card: the one thing it was told under alone is not its name
            kept = {f: x for f, x in rec.items() if not (title and f == "which")}
            told.put(records, k, {**kept, "card": tag, "words": title or rec.get("words", "")})
        for k in here:  # told before there were cards: the words are needed when it is over
            rec = records.get(k)
            if ctx is not None and rec is not None and not rec.get("words"):
                card = _card(by_member, k)
                said_now = mw.words(views, ctx, card, k.split("/", 1)[1], *wrong[k], own)[0]
                told.put(records, k, {**rec, "card": tag, "words": said_now})

    ending: dict[str, list[str]] = {}
    for key in over:
        if key in records:
            ending.setdefault(told.tag(key, records[key]), []).append(key)
    for tag, keys in ending.items():
        if any(told.tag(k, r) == tag and k not in over for k, r in records.items()):
            for k in keys:  # it leaves a card that is still wrong
                clear(k)
            continue
        first = keys[0]
        rec = records[first]
        state = over[first]
        if not state:
            body = "It is no longer reported."
        elif state == "ok":
            body = "It is over."
        else:
            body = "It is no longer in alarm."
        _, sid, _module, _item = first.split("/", 3)
        words = rec.get("words") or (ctx.source_title(sid) if ctx is not None else sid)
        title = f"Over: {words}"
        if state and words.startswith(mw.UNREADABLE):
            title = mw.READABLE + words.removeprefix(mw.UNREADABLE)
        if thing := rec.get("which"):
            body = f"{thing}: {body[:1].lower()}{body[1:]}"
        msg = Message(
            key=first,
            title=mw.clip(title, mw.TITLE_MAX),
            body=mw.body_of(body),
            tags=tuple(rec.get("tags") or ()),
            topic=rec.get("topic"),
        )
        if notifier.report(first, "ok", msg, pair=PROBLEM_TITLE):
            sent.append(first)
            for k in keys[1:]:
                clear(k)
    return sent


def announce(store: Any, views: Mapping[str, Any], sender: Any) -> int:
    """One loud message per change of settings not yet told, whatever the settings say; how many
    were sent.  A change is marked told only after its message went."""
    from homelabnext.notify import Message

    block = views.get("messages")
    if not block:
        return 0
    from .message_words import BODY_MAX, clip

    count = 0
    for seq, text in store.unannounced():
        sender.send(
            Message(
                key=f"{PREFIX}-settings/{seq}",
                title="Message settings changed",
                body=clip(text, BODY_MAX),
                level="warn",
                priority=PRIORITY["loud"],
                tags=("status", "settings"),
                topic=topic_of(views, block["change_category"]),
            )
        )
        store.announced(seq)
        count += 1
    return count
