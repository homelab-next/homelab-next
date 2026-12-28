# SPDX-License-Identifier: Apache-2.0
"""Notices: what the site's metrics service answers to the operator's own instant queries, each as
one line of "Needs you".

One ``GET /api/v1/query`` an item: 10 s, at most 1 MiB, no redirect, no proxy.  An item that cannot
be read is a line that says so; it never fails the run.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence

from homelabnext._http import no_redirect_urlopen

from .build import _cut, _marked
from .settings import Notice, NoticeConfig

__all__ = ["MAX_NAMES", "line", "read_notices"]

TIMEOUT_S = 10.0
MAX_ANSWER_BYTES = 1024 * 1024
MAX_NAMES = 20
MAX_NAME = 80
MAX_LINE = 300  # the document's limit for one "Needs you" text
_EPISODE = re.compile(r"(.*\S) (S\d{1,4}E\d{1,4})")


class _Unread(Exception):
    """The answer cannot be used; the message is fixed words of this module."""


def _get(url: str, query: str, clock: Callable[[], float]) -> bytes:
    deadline = clock() + TIMEOUT_S
    target = f"{url.rstrip('/')}/api/v1/query?{urllib.parse.urlencode({'query': query})}"
    body = bytearray()
    with no_redirect_urlopen(urllib.request.Request(target), timeout=TIMEOUT_S) as answer:
        # in pieces: the socket's timeout alone lets a slow sender go on for ever
        while piece := answer.read1(65536):
            body += piece
            if len(body) > MAX_ANSWER_BYTES:
                raise _Unread("the answer is too long")
            if clock() > deadline:
                raise _Unread("the answer is too slow")
    return bytes(body)


def _names(body: bytes, label: str) -> list[str]:
    """Each result's ``label`` value, cleaned, once, sorted."""
    doc = json.loads(body.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("status") != "success":
        raise _Unread("the answer is not a success")
    if doc.get("warnings") or doc.get("isPartial"):
        raise _Unread("the answer is partial")
    data = doc.get("data")
    if not isinstance(data, dict) or data.get("resultType") != "vector":
        raise _Unread("the answer is not an instant vector")
    results = data.get("result")
    if not isinstance(results, list):
        raise _Unread("the answer has no result list")
    names = set()
    for result in results:
        metric = result.get("metric") if isinstance(result, dict) else None
        value = metric.get(label) if isinstance(metric, dict) else None
        name = _marked(value, MAX_NAME) if isinstance(value, str) else ""
        if not name:
            raise _Unread("a result has no name in the label")
        names.add(name)
    return sorted(names)


def _joined(names: Sequence[str]) -> str:
    """``Show S01E01, Show S01E02`` as ``Show S01E01, S01E02``."""
    groups: dict[str, list[str]] = {}
    for name in names:
        found = _EPISODE.fullmatch(name)
        key, code = found.groups() if found else (name, "")
        groups.setdefault(key, []).append(code)
    return ", ".join(
        f"{key} {', '.join(c for c in codes if c)}" if any(codes) else key
        for key, codes in groups.items()
    )


def line(text: str, names: Sequence[str]) -> str:
    """``text: names``, at most :data:`MAX_NAMES` and only as many as the line holds."""
    for shown in range(min(len(names), MAX_NAMES), 0, -1):
        more = len(names) - shown
        out = f"{text}: {_joined(names[:shown])}" + (f" and {more:,} more" if more else "")
        if len(out) <= MAX_LINE:
            break
    return _cut(out, MAX_LINE)


def _one(url: str, item: Notice, clock: Callable[[], float]) -> str:
    """The item's line; empty when it has no result."""
    try:
        names = _names(_get(url, item.query, clock), item.label)
    except (_Unread, OSError, ValueError, RecursionError, http.client.HTTPException) as exc:
        # the kind only: the error's text can name the address
        why = str(exc) if isinstance(exc, _Unread) else type(exc).__name__
        print(f"hnx brief: notice {item.name} was not read: {why}", file=sys.stderr)
        return f"{item.text}: could not be read."
    return line(item.text, names) if names else ""


def read_notices(cfg: NoticeConfig, *, clock: Callable[[], float] = time.monotonic) -> list[str]:
    """The lines, in the order of the settings."""
    return [said for item in cfg.items if (said := _one(cfg.url, item, clock))]
