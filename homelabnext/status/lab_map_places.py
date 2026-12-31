# SPDX-License-Identifier: Apache-2.0
"""Which machine a reading is about, for the lab map (docs/status.md, "Lab map page").

An observation names no machine, so it is worked out from the registry, the guest directory and
the reading itself.  Nothing new is collected.  The first rule that applies wins:

1. the site's word for this one reading (``places`` of the layout, ``<source>/<item>``);
2. a firing alert whose ``host`` label names a machine of the map: that one.  The label says
   what the alert is about; its ``instance`` may be the machine that only measures it;
3. a source whose events name a machine (``mapping.details`` with ``host`` or ``address``): that
   machine, and nothing else.  An event that names no machine the map knows is the whole lab's;
4. a UPS source made from the site model: every machine that UPS feeds;
5. a machine the item itself names: ``job@host``, ``host/thing``, a guest's name or number, an
   address, a registry name or a web address;
6. the site's word for the source (``places``, ``<source>``);
7. the machine the registry puts the source's own service on.  Not for the hub's own sources: they
   are about the whole lab, not about the machine the hub runs on;
8. none: the whole lab.

``()`` is "the whole lab".  A machine that is not on the map is never returned, so a reading can
not vanish into a place nobody draws.
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Collection, Mapping, Sequence
from typing import Any

from homelabnext.registry.model import Registry

from .card_words import CUT, found_count
from .model import SourceSpec
from .products import ALERTS_BUILTIN

__all__ = ["HUB_CAPABILITY", "Places"]

#: the capability of the hub's own row: its sources say nothing about the machine it runs on
HUB_CAPABILITY = "status-hub"
#: a digest that tells two series of one name apart (:func:`.products._unique`)
_DIGEST = re.compile(r"@[0-9a-f]{8}$")
_GUEST = re.compile(r"(?:vm|ct)/([0-9]{1,9})")
_PORT = re.compile(r":[0-9]{1,5}$")
#: more machines than this in one finding: the whole lab's
MOST_NAMED = 3
#: a list that goes on without saying on whom
_PARTLY = re.compile(r"\band [0-9]+ more\b")
#: where a finding goes on to what is read now beside what failed
_BESIDES = re.compile(r"[.;]\s+(?=[^.;]*\bnow:)")
#: words that say a name in the text may not be the one that is wrong
_DOUBT = re.compile(
    r"\b(?:ok|okay|fine|holds?|healthy|passe[sd]|expected|than|unlike|compared|matches|"
    r"same as|against)\b",
    re.IGNORECASE,
)


class Places:
    """``machines``: the names on the map.  ``guests``: guest number to name (a number two guests
    share is left out, :func:`.names.guest_names`).  ``said``: the layout's ``places``."""

    def __init__(
        self,
        registry: Registry,
        specs: Sequence[SourceSpec],
        machines: Collection[str],
        *,
        guests: Mapping[int, str] | None = None,
        said: Mapping[str, Sequence[str]] | None = None,
    ) -> None:
        self.machines = frozenset(machines)
        self.specs = {s.id: s for s in specs}
        self.guests = dict(guests or {})
        self.said = {k: tuple(v) for k, v in (said or {}).items()}
        self.addresses = {h.address: h.name for h in registry.hosts.values()}
        self.hosts = {h.name for h in registry.hosts.values()}
        rows = [*registry.services.values(), *registry.non_primary.values()]
        self.services = {s.name: s.host for s in rows}
        self.dns: dict[str, str] = {}
        for svc in rows:
            if svc.answers_by:
                self.dns[registry.alias(svc.answers_by)] = svc.host
            if svc.public_hostname:
                self.dns[svc.public_hostname] = svc.host
        self.hub = frozenset(s.name for s in rows if s.capability == HUB_CAPABILITY)

    def of(
        self,
        source: str,
        item: str,
        details: Mapping[str, Any] | None = None,
        evidence: str = "",
    ) -> tuple[str, ...]:
        """The machines the reading ``source`` / ``item`` is about; empty: the whole lab.  The
        item ``_source`` stands for a source that has no reading.  ``evidence``: what a check
        that does not hold found, else empty."""
        key = f"{source}/{item}"
        if key in self.said:
            return self._on_map(self.said[key])
        spec = self.specs.get(source)
        if spec is None:
            return ()
        if item != "_source":
            check = spec.mapping.get("builtin") == "invariants-results"
            if check and (named := self.in_evidence(evidence)):
                return named if len(named) <= MOST_NAMED else ()
            if spec.mapping.get("builtin") == ALERTS_BUILTIN:
                subject = self._machine(str((details or {}).get("host") or ""))
                if on := self._on_map((subject,)):
                    return on
            if _names_machines(spec):
                for fact in ("host", "address"):
                    if hit := self._machine(str((details or {}).get(fact) or "")):
                        return self._on_map((hit,))
                return self._on_map(self.said.get(source, ()))
            if spec.power is not None:
                fed = spec.power.get("feeds") or {}
                if on := self._on_map([*fed.get("devices", ()), *fed.get("guests", ())]):
                    return on
            if hit := self._named(spec, item):
                return self._on_map((hit,))
        if source in self.said:
            return self._on_map(self.said[source])
        if spec.service not in self.hub and (host := self.services.get(spec.service)):
            return self._on_map((host,))
        return ()

    def in_evidence(self, evidence: str) -> tuple[str, ...]:
        """The machines of the map that a check's finding names, as whole names, in its order:
        never a part of a longer name or of a path.  None where the text also names what is
        fine or compares one machine with another: which one is wrong is then not known."""
        # a list that was not said whole names some of the machines only: the finding is the lab's
        text = _BESIDES.split(evidence, maxsplit=1)[0]
        if _DOUBT.search(text) or _PARTLY.search(text) or len(evidence) >= CUT:
            return ()
        # "8 machines ...: a, b, c, d, e": the count says that the list was cut without a word
        count, parts = found_count(evidence), len(re.findall(r"[,;] ", text)) + 1
        if count is not None and parts > 1 and count > parts:
            return ()
        found = []
        for name in self.machines:
            whole = rf"(?<![\w./\\-]){re.escape(name)}(?![\w/\\-]|\.\w)"
            if m := re.search(whole, text, re.IGNORECASE):
                found.append((m.start(), name))
        return tuple(name for _, name in sorted(found))

    def _on_map(self, names: Sequence[str]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(n for n in names if n in self.machines))

    def _machine(self, text: str) -> str | None:
        """``text`` as one machine: its name, its address, or a name the registry answers by,
        each with or without a port."""
        for value in (text, _PORT.sub("", text)):
            if value in self.machines or value in self.hosts:
                return value
            if value in self.addresses:
                return self.addresses[value]
            if value in self.dns:
                return self.dns[value]
        return None

    def _named(self, spec: SourceSpec, item: str) -> str | None:
        """The machine an item names, or None."""
        item = _DIGEST.sub("", item)
        if spec.mapping.get("builtin") == ALERTS_BUILTIN and spec.mapping.get("item"):
            # ``<alert>:<label value>``; an alert's name has no colon
            item = item.partition(":")[2] or item
        if item.startswith(("http://", "https://")):
            try:
                return self._machine(urllib.parse.urlsplit(item).hostname or "")
            except ValueError:
                return None
        if "@" in item:  # job@host, with "/never-ran" behind it for a job that never ran
            return self._machine(item.rpartition("@")[2].partition("/")[0])
        if m := _GUEST.fullmatch(item):
            return self.guests.get(int(m[1]))
        first, slash, rest = item.partition("/")
        if slash:  # host/device, or a backup's host/<name>
            return self._machine(rest if first == "host" else first)
        return self._machine(item)


def _names_machines(spec: SourceSpec) -> bool:
    """Whether the source's events say which machine they happened on."""
    wanted = spec.mapping.get("details")
    return (
        isinstance(wanted, Mapping)
        and not spec.mapping.get("builtin")
        and bool({"host", "address"} & set(wanted))
    )
