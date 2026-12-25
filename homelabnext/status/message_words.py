# SPDX-License-Identifier: Apache-2.0
"""What a message of the hub says on a phone (:mod:`.messages`, docs/status.md "Messages by
category"): the words of the card the home page shows (:func:`.hud.items`), never a second set.

A lock screen is not the signed-in page, so some of the card's words are left out:

* a title or a sentence that holds a machine form (an item's key, a metric expression, an exit
  code, an ISO time) is not sent, nor is a sentence with an address, a path or an error class; a URL
  in a title is the first label of its host name;
* a **private** message (a security alert, or the ``security`` category) is made of the lab's own
  words, a count and the machine's name only: nothing a reading carried from outside, so no path,
  file name, user or address;
* a source that cannot be read is named; its error text is not sent.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

from . import hud as H
from . import hud_words as W

TITLE_MAX = 60
BODY_MAX = 180
WHERE = "Open the hub."
#: what is left of the body for the sentence: a space and a full stop go between the two
SENTENCE_MAX = BODY_MAX - len(WHERE) - 2
#: the title of the message about one source that cannot be read, and of its end
UNREADABLE = "Cannot be read now: "
READABLE = "Can be read again: "
#: the category whose messages are private whatever their sources say
PRIVATE_CATEGORY = "security"

_MACHINE = re.compile(
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d"  # an ISO time
    r"|\[exit|\bwant (?:eq|min|max)\b"
    r"|\b(?:sum|max|min|avg|count|rate|increase|absent|changes|delta|time)\("
    r"|\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\s*(?:[({=<>!]|\[)"  # a metric and what is asked of it
    r"|\{\s*\""  # JSON
)
#: what a sentence is not sent with: an address, a path, an error class or number
_LOCATION = re.compile(
    r"://"
    r"|(?<![\w/.%$])~?/(?=[\w.-])"  # /var/log, ~/x; not "%/day"
    r"|(?<![\w.])\.\.?/(?=[\w.-])"  # ./x, ../x
    r"|\b[A-Za-z]:\\|\\\\"  # a drive, a share
    r"|\b[\w.-]+/[\w./-]*\.[A-Za-z]\w{0,4}\b"  # dir/file.json
    r"|\b[A-Z]\w*(?:Error|Exception)\b|\[Errno\b|\berrno\b"
)
_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s<>]*", re.I)
_NETLOC = re.compile(r"(\[[^\]]*\]|[A-Za-z0-9_.-]+)(?::[0-9]+)?")
_IPV4 = re.compile(r"[0-9]+(?:\.[0-9]+){3}")
_IDENT = re.compile(r"[/:@]|^[A-Z]+-[0-9]+$")  # an item that is an id, not a word
_RULE = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}(?:\.[A-Za-z][A-Za-z0-9-]{0,62})*")


def clean(text: str) -> str:
    """One line of text: no control character, no bidi or other unseen mark, no newline."""
    seen = "".join(
        " " if unicodedata.category(c)[0] in "C" or c in "\u2028\u2029" else c for c in text
    )
    return " ".join(seen.split())


def clip(text: str, limit: int) -> str:
    """:func:`clean`, cut at a word with an ellipsis when it is longer than ``limit``."""
    text = clean(text)
    if len(text) <= limit:
        return text
    head = text[: limit - 2]  # one more than is kept: a word that ends there is whole
    at = head.rfind(" ")
    head = head[: at if at > limit // 2 else limit - 3]
    return head.rstrip(" ,;:.-") + "..."


def body_of(sentence: str) -> str:
    """What is wrong, then where to look, in :data:`BODY_MAX`."""
    said = clip(sentence, SENTENCE_MAX)
    if not said:
        return WHERE
    return f"{said}{'' if said.endswith(('.', '!', '?')) else '.'} {WHERE}"


def cards(ctx: H.Ctx) -> Mapping[str, H.Item]:
    """Member (``source/module/item`` or ``source/_source``) to the card it is on."""
    out: dict[str, H.Item] = {}
    for card in H.items(ctx):
        source = card.kind == "source"
        for member in [f"{sid}/_source" for sid in card.of] if source else card.of:
            out.setdefault(member, card)
    return out


def card_of(by_member: Mapping[str, H.Item], key: str) -> H.Item | None:
    """The card of a member; a reading of a source that cannot be read is on the source's card."""
    return by_member.get(key) or by_member.get(f"{key.split('/', 1)[0]}/_source")


def _members(card: H.Item | None, key: str) -> tuple[str, ...]:
    if card is None:
        return (key,)
    if card.kind == "source":
        return tuple(f"{sid}/_source" for sid in card.of)
    return card.of


def private(views: Mapping[str, Any], ctx: H.Ctx, card: H.Item | None, key: str, cid: str) -> bool:
    """Whether the card is a security card: one security member, or one in the category."""
    from . import dismiss, messages

    if cid == PRIVATE_CATEGORY:
        return True
    entries = views.get("sources") or {}
    for member in (key, *_members(card, key)):
        sid, rest = member.split("/", 1)
        spec = ctx.specs.get(sid)
        if spec is None:
            continue
        if (messages.entry_of(entries, sid, spec) or {}).get("category") == PRIVATE_CATEGORY:
            return True
        item = "" if rest == "_source" else rest.split("/", 1)[-1]
        if dismiss.security(views, sid, spec, item):
            return True
    return False


def _plain(text: str, keys: tuple[str, ...]) -> str:
    """``text`` when it may be shown on a phone as it is, else empty.  ``keys``: every member of
    the card, as a folded card's sentence names several."""
    if _MACHINE.search(text):
        return ""
    for key in keys:
        item = key.split("/", 2)[-1]
        if key in text or (_IDENT.search(item) and item in text):
            return ""
    return text


def _host(url: re.Match[str]) -> str:
    """The first label of a URL's host name, so that one knows which service it is.  A URL that
    cannot be read for sure stays ``://``, and its title is not sent."""
    token, after = url[0], ""
    while token[-1] in ".,:;" or (token[-1] == ")" and token.count("(") < token.count(")")):
        token, after = token[:-1], token[-1] + after
    rest = token.split("://", 1)[1]
    netloc = re.split(r"[/?#]", rest, maxsplit=1)[0]
    # an "@" behind the host may be the end of a password with a "/" in it
    found = _NETLOC.fullmatch(netloc.rpartition("@")[2])
    if found is None or rest.count("@") != netloc.count("@") or netloc.count("@") > 1:
        return "://"
    host = found[1]
    if not (_IPV4.fullmatch(host) or host.startswith("[")):
        host = host.split(".")[0]
    return host + after


def _check(ctx: H.Ctx, r: W.Reading | None) -> str:
    """The criterion's own ``Check: ...`` for a reading of a check; empty for any other."""
    spec = ctx.specs.get(r.source) if r is not None else None
    if r is None or spec is None or spec.mapping.get("builtin") != "invariants-results":
        return ""
    title = str(ctx.criteria.get(r.item) or "").replace(f" ({r.item})", "")
    return W.CHECK + title if title else ""


def _fallback(ctx: H.Ctx, sid: str, state: str) -> str:
    return f"{ctx.source_title(sid)}: {'a warning' if state == 'warn' else 'needs attention'}"


def _sources(
    ctx: H.Ctx, card: H.Item | None, key: str, state: str, own: Sequence[str]
) -> tuple[str, str]:
    """A source (or several) that cannot be read: who, never the error text."""
    folded = card is not None and card.kind == "source"
    sids = card.of if folded else (key.split("/", 1)[0],)
    mine = tuple(s for s in sids if s in own) or sids
    title = card.title if card is not None else ""
    if len(mine) < len(sids):  # the card counts every topic's sources, a message its own
        title = title.replace(f"{len(sids)} sources", f"{len(mine)} sources")
    sids = mine
    names = W.names_text([ctx.source_title(s) for s in sids], 3)
    if len(sids) == 1:  # a message has no tag: its title says that this is not an alert
        title = UNREADABLE + ctx.source_title(sids[0])
    else:
        title = title or _fallback(ctx, sids[0], state)
    return title, f"No fresh data from {names}"


def _private(ctx: H.Ctx, card: H.Item | None, key: str, state: str) -> tuple[str, str]:
    """The lab's words, a count and the machine's name; nothing from outside."""
    sid, _module, item = key.split("/", 2)
    name = ctx.source_title(sid)
    if card is not None and card.kind == "group":
        return f"{name}: {card.folded} {H._SHARED[W.clean_state(card.state)]}", ""
    said = str((ctx.source_words(sid).get("items") or {}).get(item) or ctx.criteria.get(item) or "")
    spec = ctx.specs.get(sid)
    if not said and str(spec.mapping.get("builtin") or "" if spec else "").endswith("-alerts"):
        rule = re.split(r"[:@]", item, maxsplit=1)[0]
        said = W.alert_name(rule) if _RULE.fullmatch(rule) else ""
    means = str(ctx.source_words(sid).get("means") or "")
    means = means[:1].upper() + means[1:]
    host = ctx.names.text(str((ctx.details.get(key) or {}).get("host") or ""))
    if _HOST.fullmatch(host):
        means = f"{means} on {host}" if means else f"On {host}"
    return said or (name if means else _fallback(ctx, sid, state)), means


#: modules whose items name one thing of many: a disk, a pool, a guest's copy
_THING_MODULES = frozenset({"backups", "hardware"})


def _thing(ctx: H.Ctx, sid: str, item: str) -> str:
    """The name in an item's id, in words: ``sda on host-a`` for ``host-a/dev/sda``, ``vm 7``."""
    spec = ctx.specs.get(sid)
    parts = item.split("/")
    if spec is None or spec.mapping.get("module") not in _THING_MODULES or len(parts) < 2:
        return ""
    if not all(_HOST.fullmatch(p) for p in parts):
        return ""
    return " ".join(parts) if parts[0] in ("vm", "ct", "host") else f"{parts[-1]} on {parts[0]}"


def _label(ctx: H.Ctx, sid: str, item: str) -> str:
    """What a folded card calls a thing: the lab's word for it, else its name in its id.  For
    the modules of :data:`_THING_MODULES` also the name the hub knows it by (a guest's).  Not
    for others: a failed check's title says what should hold, and would read as if it did."""
    spec = ctx.specs.get(sid)
    if spec is None or spec.mapping.get("module") not in _THING_MODULES:
        return str((ctx.source_words(sid).get("items") or {}).get(item) or "")
    named = ctx.names.text(item)  # an address as the host's name
    said = ctx.item_title(sid, item)
    if said and said != named:
        return said
    # an item that is nothing but a known address has the host's name
    host = named if named != item and _HOST.fullmatch(named) else ""
    return _thing(ctx, sid, named) or host


def _listed(names: Sequence[str], more: int) -> str:
    """``sda, sdb on host-a and 3 more``: one machine is said once."""
    ends = {name.rpartition(" on ")[2] for name in names if " on " in name}
    if len(ends) == 1 and all(" on " in name for name in names):
        said = ", ".join(name.rpartition(" on ")[0] for name in names) + f" on {ends.pop()}"
    else:
        said = ", ".join(names)
    return said + (f" and {more} more" if more else "")


def _things(ctx: H.Ctx, card: H.Item) -> str:
    """The first things of a folded card of readings, three or as many as fit in the body with
    the number of the others; empty when one of them has no name a phone may show."""
    of: Sequence[str] = card.of
    if card.key.endswith("/_same"):  # its title counts things, and two sources can say one twice
        one: dict[str, str] = {}
        for key in of:
            sid, _module, item = key.split("/", 2)
            one.setdefault(ctx.item_title(sid, item) or item, key)
        of = tuple(one.values())
    names = []
    for key in of[:3]:
        sid, _module, item = key.split("/", 2)
        name = _label(ctx, sid, item)
        if not name or _LOCATION.search(name) or not _plain(name, (key,)):
            return ""
        names.append(name)
    for shown in range(len(names), 0, -1):
        said = _listed(names[:shown], len(of) - shown)
        if len(clean(said)) <= SENTENCE_MAX:
            return said
    return ""


def _titled(ctx: H.Ctx, card: H.Item | None, key: str) -> str:
    """The reading's title as a phone may show it; empty when it holds a machine form."""
    r = ctx.readings.get(key)
    title = card.title if card is not None else (r.name if r else "")
    if r is not None and (card is None or card.kind == "status"):
        title = title.replace(f" ({r.item})", "")
    title = _URL.sub(_host, title)
    return "" if "://" in title else _plain(title, (key, *_members(card, key)))


def which(views: Mapping[str, Any], ctx: H.Ctx, card: H.Item | None, key: str, cid: str) -> str:
    """Which thing a reading is about, for a message whose title cannot say it: one with no
    label.  Empty for a private message, a folded card and a title that names its thing."""
    sid, _module, item = key.split("/", 2)
    if item == "_source" or (card is not None and card.kind != "status"):
        return ""
    if private(views, ctx, card, key, cid) or _titled(ctx, card, key):
        return ""
    return _thing(ctx, sid, item)


def _place(ctx: H.Ctx, card: H.Item | None, sid: str) -> str:
    """Where a backup copy is: two sources copy the same machine, and only this tells them
    apart."""
    spec = ctx.specs.get(sid)
    if spec is None or spec.mapping.get("builtin") != "backup-snapshot-age":
        return ""
    if card is not None and card.kind != "status":
        return ""
    return str(ctx.source_words(sid).get("place") or "")


def words(
    views: Mapping[str, Any],
    ctx: H.Ctx,
    card: H.Item | None,
    key: str,
    cid: str,
    state: str,
    own: Sequence[str] = (),
) -> tuple[str, str]:
    """``(title, body)`` of the message about ``card`` (None: the hub shows none for ``key``,
    ``source/module/item`` or ``source/module/_source``).  ``own``: for a card of sources, those
    that are this message's topic's; the others are another message's."""
    sid, _module, item = key.split("/", 2)
    member = f"{sid}/_source" if item == "_source" else key
    hidden = private(views, ctx, card, member, cid)
    if item == "_source" or (card is not None and card.kind == "source"):
        title, sentence = _sources(ctx, card, member, state, own)
    elif hidden:
        title, sentence = _private(ctx, card, key, state)
    else:
        r = ctx.readings.get(key)
        sentence = card.sentence if card is not None else (r.sentence if r else "")
        if r is not None and (card is None or card.kind == "status"):
            if not W.adds(r):
                sentence = ""
            sentence = sentence.removeprefix(f"{r.item}: ").replace(f" ({r.item})", "")
        of = (key, *_members(card, key))
        title = clean(_titled(ctx, card, key) or _fallback(ctx, sid, state))
        dropped = bool(sentence)
        sentence = "" if _LOCATION.search(sentence) else _plain(sentence, of)
        if not sentence and card is not None and card.kind == "group":
            # the title says how many, so it is not said again: which ones, when they have names
            sentence = _things(ctx, card) or (title if len(title) > TITLE_MAX else "")
        elif not sentence and (dropped or len(title) > TITLE_MAX):  # something to go by
            check = _check(ctx, r if card is None or card.kind == "status" else None)
            sentence = ("" if _LOCATION.search(check) else _plain(check, of)) or title
        place = _place(ctx, card, sid)
        if place in title or place in sentence:
            place = ""
        said = ", ".join(x for x in (which(views, ctx, card, key, cid), place) if x)
        if said:
            said = said[:1].upper() + said[1:] if said == place else said
            sentence = said if sentence in ("", title) else f"{said}: {sentence}"
    return clip(title, TITLE_MAX), body_of(sentence)
