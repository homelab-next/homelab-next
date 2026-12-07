# SPDX-License-Identifier: Apache-2.0
"""Per-host DNS windows: the input of the ``dga-host-window`` decision question (ADR-0055).

One domain name carries too little signal to tell a word-list DGA from a real name
(``smoke-prisoners.eu``; docs/decide/dga-domain-results.md).  What does carry signal is what one
host did over a window: a DGA client asks for many *new* registered domains in a burst, and almost
all of them do not exist (NXDOMAIN), because the operator registers only a few of each day's names.

:func:`window_state` turns one host's queries over one window into the question's ``state``:
counts, rates, novelty against a lab-wide baseline, the TLD mix and a bounded sample of names, with
the most suspicious first.  It is pure: the caller supplies the queries (from Zeek ``dns.log`` in the
lake, ``soc.raw_archive``/``soc.dns_activity``, or any resolver log with a client address) and the
set of registered domains the lab had already seen before the window.

:func:`baseline_score` is the non-LLM candidate the question is measured against: the number of
distinct registered domains in the window that are both new to the lab and NXDOMAIN.  If a threshold
on it is as good as a model, the model is not needed (the question's results record which).

What is left out of the counts, on purpose (each still counted in ``excluded``):

* reverse lookups (``*.arpa``) and multicast/link-local names (``*.local``), which are not names a
  DGA picks;
* names under the lab's own zones (``internal_suffixes``), whose novelty and NXDOMAIN rate say
  nothing about the internet;
* single-label names (``wpad``, Chrome's random 7-15 letter intranet-redirect probes), which have
  no registered domain: counted as ``single_label_nx``, never as registered domains.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Container, Iterable
from dataclasses import dataclass
from typing import Any

#: second-level labels under a two-letter ccTLD that make a three-label registered domain
#: (``example.co.uk``).  A short list, not the Public Suffix List: the window only needs a stable
#: grouping key, and a miss merely splits or merges a few names.
CC_SLD = frozenset(
    [
        "com",
        "co",
        "net",
        "org",
        "gov",
        "edu",
        "ac",
        "or",
        "ne",
        "go",
        "gob",
        "gv",
        "ltd",
        "plc",
        "sch",
        "nic",
        "mil",
        "info",
        "biz",
        "nom",
        "in",
        "gen",
        "web",
        "firm",
        "ind",
        "res",
        "lg",
        "ad",
        "ed",
        "gr",
    ]
)
#: suffixes that never count as internet names
NON_INTERNET = (
    ".arpa",
    ".local",
    ".localdomain",
    ".localhost",
    ".invalid",
    ".test",
    ".home.arpa",
    ".lan",
)
SAMPLE_MAX = 40


@dataclass(frozen=True)
class Query:
    """One (deduplicated) query, or several of the same name and outcome (``count``)."""

    name: str
    nxdomain: bool
    count: int = 1


def normalise(name: Any) -> str:
    return str(name or "").strip().lower().rstrip(".")


def registered_domain(name: str) -> str:
    """``a.b.example.co.uk`` -> ``example.co.uk``; a single label is returned as is."""
    p = normalise(name).split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in CC_SLD:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def _excluded(name: str, internal: tuple[str, ...]) -> str | None:
    if (
        not name
        or name.endswith(NON_INTERNET)
        or any(name == s or name.endswith("." + s) for s in internal)
    ):
        return "internal"
    if "." not in name:
        return "single_label"
    return None


def _entropy(s: str) -> float:
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values()) if s else 0.0


def window_state(
    host: str,
    queries: Iterable[Query],
    *,
    window_s: int,
    seen_before: Container[str] | None = None,
    newly_registered: Container[str] | None = None,
    internal_suffixes: Iterable[str] = (),
    sample_max: int = SAMPLE_MAX,
) -> dict:
    """The question's ``state`` for one host and one window.

    ``seen_before``: registered domains any lab host queried before the window (None: no baseline,
    the novelty fields are null).  ``newly_registered``: registered domains a newly-registered-domain
    feed lists (``cti.nrd``; None: no feed, the field is null).
    """
    internal = tuple(normalise(s).lstrip(".") for s in internal_suffixes if normalise(s))
    names: dict[str, list[int]] = {}  # name -> [queries, nx queries]
    excluded = Counter()
    single_nx: set[str] = set()
    for q in queries:
        n = normalise(q.name)
        why = _excluded(n, internal)
        if why == "single_label":
            excluded["single_label"] += q.count
            if q.nxdomain:
                single_nx.add(n)
            continue
        if why:
            excluded[why] += q.count
            continue
        v = names.setdefault(n, [0, 0])
        v[0] += q.count
        v[1] += q.count if q.nxdomain else 0

    total = sum(v[0] for v in names.values())
    nx_total = sum(v[1] for v in names.values())
    by_rd: dict[str, dict] = {}
    for n, (cnt, nx) in names.items():
        rd = by_rd.setdefault(registered_domain(n), {"names": 0, "nx": False, "ok": False})
        rd["names"] += 1
        # a registered domain is NXDOMAIN when no name under it ever resolved in the window
        rd["ok"] |= nx < cnt
        rd["nx"] |= nx > 0
    for rd in by_rd.values():
        rd["nx"] = rd["nx"] and not rd["ok"]
    new = None if seen_before is None else {r for r in by_rd if r not in seen_before}
    nx_rds = {r for r, v in by_rd.items() if v["nx"]}
    tlds = Counter(r.rsplit(".", 1)[-1] for r in by_rd)

    def rank(n: str) -> tuple:
        rd = registered_domain(n)
        return (
            not (new is not None and rd in new and rd in nx_rds),
            rd not in nx_rds,
            not (new is not None and rd in new),
            names[n][0],
            n,
        )

    sample = [
        {
            "name": n,
            "nx": names[n][1] == names[n][0],
            "new": None if new is None else registered_domain(n) in new,
        }
        for n in sorted(names, key=rank)[:sample_max]
    ]
    rd_labels = [r.split(".", 1)[0] for r in by_rd]
    return {
        "host": host,
        "window_s": int(window_s),
        "queries": total,
        "distinct_names": len(names),
        "distinct_registered_domains": len(by_rd),
        "nxdomain_rate": round(nx_total / total, 3) if total else 0.0,
        "nx_registered_domains": len(nx_rds),
        "new_registered_domains": None if new is None else len(new),
        "new_nx_registered_domains": None if new is None else len(new & nx_rds),
        "newly_registered_domains": (
            None if newly_registered is None else sum(1 for r in by_rd if r in newly_registered)
        ),
        "mean_label_entropy": round(sum(map(_entropy, rd_labels)) / len(rd_labels), 2)
        if rd_labels
        else 0.0,
        "tld_mix": dict(tlds.most_common(8)),
        "single_label_nx": len(single_nx),
        "excluded": dict(sorted(excluded.items())),
        "sample": sample,
    }


def baseline_score(state: dict) -> float:
    """The non-LLM candidate: distinct registered domains new to the lab AND NXDOMAIN (falls back to
    NXDOMAIN registered domains when the window has no baseline)."""
    v = state.get("new_nx_registered_domains")
    return float(state.get("nx_registered_domains", 0) if v is None else v)
