# SPDX-License-Identifier: Apache-2.0
"""The hub's messages by category (ADR-0065 decision 7).

The site's views name the categories (``messages``) and, per status source, the category of its
items (``sources``).  :func:`send` tells the shared state-diffed Notifier about every item: one
message when it goes wrong, one when it is over, on the topic of its category.  A category is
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
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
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
_SENTENCE = 300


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


class ShadowSender:
    """Appends each message as one JSON line to ``path`` and sends nothing."""

    def __init__(self, path: str | os.PathLike[str], clock: Callable[[], float]) -> None:
        self.path = path
        self.clock = clock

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


def _own_alarm(spec: SourceSpec | None, item: str) -> bool:
    if spec is None or not reads_alerts(spec):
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


def _head(category: Mapping[str, Any], words: Mapping[str, Any], sid: str, item: str) -> str:
    """How a message names what it is about: category, the source's title, the item."""
    title = (words.get(sid) or {}).get("title") or sid
    return f"{category['title']}: {title if item == '_source' else f'{title}, {item}'}"


def send(
    hub: Any,
    views: Mapping[str, Any],
    notifier: Any,
    people: Iterable[Any],
    now: float | None = None,
    muted: Iterable[str] = (),
) -> list[str]:
    """Report every item and source to ``notifier``; the keys a message was sent for.  As
    :meth:`.hub.StatusHub.notify`: a stale source is one message and its items are held, an
    ``unknown`` reading is not a recovery, and an item its source no longer reports is over.
    ``muted``: the items (``source/module/item``, ``source/_source``) dismissed by everyone
    (:func:`.dismiss.muted`): nothing is sent, and what was told is forgotten, so that an item
    that is back is told again."""
    from homelabnext.notify import Message

    if not views.get("messages"):
        return []
    if not notifier.is_registered(PROBLEM_TITLE):
        notifier.register_pair(PROBLEM_TITLE, RECOVERY_TITLE)
    now = hub.clock() if now is None else now
    categories = views["messages"]["categories"]
    change = views["messages"]["change_category"]
    entries = views.get("sources") or {}
    words = (views.get("words") or {}).get("sources") or {}
    levels = effective(views, people, now)
    srcs = hub.sources(now)
    dead = {s["id"] for s in srcs if s["state"] == "stale"}
    obs = hub.observations(now)
    on_battery = {
        (spec.id, row["item"])
        for spec, _, row in power._ups_rows(hub.specs, obs)
        if power.power_state(row.get("flags")) in ("on-battery", "low-battery")
    }
    rows = [r for r in obs if r["source"] not in dead]
    rows += [
        {"source": s["id"], "module": s["module"], "item": "_source", "state": s["state"],
         "summary": s["error"] or f"source {s['id']} is {s['state']}"}
        for s in srcs
    ]  # fmt: skip
    muted = set(muted)
    sent: list[str] = []
    seen: set[str] = set()
    uncategorised: set[str] = set()
    for row in rows:
        sid, item = row["source"], row["item"]
        key = f"{PREFIX}/{sid}/{row['module']}/{item}"
        seen.add(key)
        spec = hub.specs.get(sid)
        said = entry_of(entries, sid, spec) or {}
        if said.get("no_switch") or _own_alarm(spec, item) or (sid, item) in on_battery:
            continue
        if (f"{sid}/_source" if item == "_source" else f"{sid}/{row['module']}/{item}") in muted:
            notifier.clear(key)
            continue
        cid = said.get("category")
        if cid not in categories:  # never silently never sent
            uncategorised.add(sid)
            cid = change
        category = categories[cid]
        if not category.get("hub_sends", True):
            continue
        if row["state"] == "unknown" and notifier.state_of(key) != "ok":
            continue  # not measured is not a recovery
        problem = row["state"] in hub.notify_on
        if levels[cid] == "off":
            if not problem:
                notifier.clear(key)  # over while off: nothing is owed about it later
            continue
        sentence = " ".join(str(row["summary"]).split())[:_SENTENCE]
        head = _head(category, words, sid, item)
        msg = Message(
            key=key,
            title=PROBLEM_TITLE,
            body=f"{head}: {sentence}" if problem else f"{head} is over: {sentence}",
            level="warn",
            priority=PRIORITY[levels[cid]] if problem else None,
            tags=("status", cid),
            topic=topic_of(views, cid),
        )
        if not problem:
            msg = Message(key=key, title=PROBLEM_TITLE, body=msg.body, topic=msg.topic)
        if notifier.report(key, "problem" if problem else "ok", msg):
            sent.append(key)
    for sid in sorted(uncategorised):
        print(f"hnx status messages: source {sid!r} has no category", file=sys.stderr)
    pre = f"{notifier.namespace}/{PREFIX}/"
    for nk in sorted(notifier.store.keys()):
        key = nk[len(notifier.namespace) + 1 :]
        if not nk.startswith(pre) or key in seen or key.split("/")[1] in dead:
            continue
        if notifier.state_of(key) == "ok":
            continue
        _, sid, _module, item = key.split("/", 3)
        spec = hub.specs.get(sid)
        # a source the hub no longer has counts as the change category
        said = (entry_of(entries, sid, spec) if spec is not None else None) or {}
        cid = said["category"] if said.get("category") in categories else change
        category = categories[cid]
        if (
            (f"{sid}/_source" if item == "_source" else f"{sid}/{_module}/{item}") in muted
            or said.get("no_switch")
            or _own_alarm(spec, item)
            or not category.get("hub_sends", True)
            or levels[cid] == "off"
        ):
            notifier.clear(key)  # over while off: nothing is owed about it later
            continue
        msg = Message(
            key=key,
            title=PROBLEM_TITLE,
            body=f"{_head(category, words, sid, item)} is no longer reported.",
            tags=("status", cid),
            topic=topic_of(views, cid),
        )
        if notifier.report(key, "ok", msg):
            sent.append(key)
    return sent


def announce(store: Any, views: Mapping[str, Any], sender: Any) -> int:
    """One loud message per change of settings not yet told, whatever the settings say; how many
    were sent.  A change is marked told only after its message went."""
    from homelabnext.notify import Message

    block = views.get("messages")
    if not block:
        return 0
    count = 0
    for seq, text in store.unannounced():
        sender.send(
            Message(
                key=f"{PREFIX}-settings/{seq}",
                title="Message settings changed",
                body=text,
                level="warn",
                priority=PRIORITY["loud"],
                tags=("status", "settings"),
                topic=topic_of(views, block["change_category"]),
            )
        )
        store.announced(seq)
        count += 1
    return count
