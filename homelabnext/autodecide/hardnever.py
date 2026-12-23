# SPDX-License-Identifier: Apache-2.0
"""The hard never-automatic list: content no policy may let a rule decide.

A proposal (or its verdict) that touches the operator's sign-in, factors, host access, network
reach or the decision gate itself is never approved or denied by a policy, in any mode.  The base
list is **code**: a policy file can add terms (``hard_never.add``) and can never remove one.

Matching is on content (the file name, the title, the whole text and the verdict's text), not on
the agent or the type.  It is deliberately blunt: case-insensitive, whole words or phrases after
Unicode normalisation (compatibility forms folded, zero-width characters dropped, so a
look-alike spelling does not slip past).  A rule that merely *watches* sudo, SSH or MFA activity is
held too (fail closed); narrowing that is a later decision made on the shadow's numbers.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache

__all__ = [
    "BASE_TERMS",
    "FoundHit",
    "HardNeverHit",
    "all_terms",
    "find",
    "find_all",
    "normalise",
]


def _t(joined: str) -> tuple[str, ...]:
    return tuple(joined.split("|"))


#: group -> terms.  A space in a term matches any run of spaces, ``-`` or ``_``; a final ``s`` or
#: ``es`` is optional.  Generic single words (flow, token, root, console, dns, grant) are listed
#: only as the phrases that mean an access change.
BASE_TERMS: dict[str, tuple[str, ...]] = {
    "mfa-and-factors": _t(
        "mfa|2fa|two factor|multi factor|multifactor|second factor|authentication factor|totp|"
        "otp|webauthn|passkey|fido|fido2|authenticator|recovery code|backup code|yubikey"
    ),
    "sign-in-and-identity": _t(
        "authentik|keycloak|sso|oidc|saml|ldap|active directory|identity provider|idp|"
        "authentication flow|login flow|enrollment flow|login|log in|sign in|signin|sign-in|"
        "password|passwd|passphrase|credential|api key|access token|auth token|bearer token|"
        "service account|user account|add user|delete user|remove user|disable user|lock user|"
        "group membership|role binding|rbac"
    ),
    "host-access": _t(
        "sudo|sudoers|ssh key|ssh certificate|ssh ca|authorized_keys|sshd|sshd_config|pam|"
        "root account|root login|root user|root password|permitrootlogin|ansible account|"
        "ansible user|serial console|console access|kvm|bmc|ipmi|idrac"
    ),
    "network-lock-out": _t(
        "firewall|iptables|nftables|ufw|acl|vlan|unifi|udr|udr7|router|dns server|"
        "dns resolver|dns forwarder|dns record|dns zone|dns config|dns setting|split dns|"
        "technitium|pihole|pi hole|tailscale|vpn|wireguard|management network|port forward|"
        "nat rule"
    ),
    "the-gate-itself": _t(
        "approver|approval relay|approval_relays|allow_agent_approvers|lab/broker|"
        "broker manifest|manifest.yml|manifest.json|auto-decide|autodecide|risk policy|"
        "risk_policy|kill switch|codeowners|charter|grants.yml|broker grant|grant access|"
        "grant sudo|hermes guard|settled decision"
    ),
}

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"))
_MIN_TERM = 2
MAX_HITS = 40
EXCERPT_CHARS = 80


def normalise(text: str) -> str:
    """``text`` folded for matching: NFKC, zero-width characters dropped, lower case."""
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).casefold()


def _pattern(term: str) -> re.Pattern[str]:
    words = [re.escape(w) for w in re.split(r"[ ]+", normalise(term).strip()) if w]
    body = r"[\s_\-]+".join(words)
    return re.compile(rf"(?<![a-z0-9]){body}(?:e?s)?(?![a-z0-9])")


@lru_cache(maxsize=1024)
def _compiled(term: str) -> re.Pattern[str]:
    return _pattern(term)


def all_terms(extra: Iterable[str] = ()) -> list[tuple[str, str]]:
    """``[(group, term)]``: the base list followed by a policy's own additions."""
    terms = [(g, t) for g, ts in BASE_TERMS.items() for t in ts]
    terms += [("policy", t) for t in extra if isinstance(t, str) and len(t.strip()) >= _MIN_TERM]
    return terms


class HardNeverHit(tuple):
    """``(group, term, where)``: what matched and in which part (``name``, ``title``, ``text``
    or ``verdict``)."""

    __slots__ = ()

    def __new__(cls, group: str, term: str, where: str):
        return super().__new__(cls, (group, term, where))

    group = property(lambda self: self[0])
    term = property(lambda self: self[1])
    where = property(lambda self: self[2])


def find(parts: dict[str, str], extra: Iterable[str] = ()) -> HardNeverHit | None:
    """The first hit of the base list (plus ``extra``) in any of ``parts`` (``where -> text``), or
    ``None``.  Parts are searched in the order given."""
    norm = {where: normalise(text) for where, text in parts.items() if text}
    for group, term in all_terms(extra):
        pat = _compiled(term)
        for where, text in norm.items():
            if pat.search(text):
                return HardNeverHit(group, term, where)
    return None


@dataclass(frozen=True)
class FoundHit:
    """One hit: ``line`` is 1-based within ``part`` as given (before normalising), ``excerpt``
    at most :data:`EXCERPT_CHARS` characters of that line around the hit."""

    group: str
    term: str
    part: str
    line: int
    excerpt: str


def _column(line: str, col: int) -> int:
    """The position in ``line`` that position ``col`` of ``normalise(line)`` came from."""
    lo, hi = 0, len(line)
    while lo < hi:
        mid = (lo + hi) // 2
        if len(normalise(line[:mid])) < col:
            lo = mid + 1
        else:
            hi = mid
    return lo


def find_all(
    parts: dict[str, str], extra: Iterable[str] = ()
) -> tuple[list[FoundHit], int, list[tuple[str, str]]]:
    """``(hits, total, terms)``: every hit of the base list (plus ``extra``) in every part.

    ``hits`` holds at most :data:`MAX_HITS` (the first hit of each term before any repeat),
    ``total`` counts them all and ``terms`` lists every distinct ``(group, term)`` that hit.
    Each line is normalised on its own and the lines joined again, so the text searched is the
    one :func:`find` searches and a line number stays true although normalising drops characters.
    A term that a line break splits is reported on the line where it starts."""
    found: list[tuple[int, int, int, str, str, str]] = []  # part, start, order, group, term, part
    texts: dict[str, tuple[list[str], str]] = {}
    seen: set[tuple[str, int, str]] = set()
    terms = all_terms(extra)
    for index, (where, text) in enumerate(parts.items()):
        if not text:
            continue
        lines = text.split("\n")
        joined = "\n".join(normalise(line) for line in lines)
        texts[where] = (lines, joined)
        for order, (group, term) in enumerate(terms):
            for m in _compiled(term).finditer(joined):
                key = (where, m.start(), term)
                if key not in seen:
                    seen.add(key)
                    found.append((index, m.start(), order, group, term, where))
    found.sort()
    first: dict[str, int] = {}
    for i, f in enumerate(found):
        first.setdefault(f[4], i)
    keep = set(list(first.values())[:MAX_HITS])
    for i in range(len(found)):
        if len(keep) >= MAX_HITS:
            break
        keep.add(i)
    hits = []
    for i in sorted(keep):
        _, start, _, group, term, where = found[i]
        lines, joined = texts[where]
        number = joined.count("\n", 0, start)
        line = lines[number]
        at = _column(line, start - (joined.rfind("\n", 0, start) + 1))
        begin = max(0, at - EXCERPT_CHARS // 3)
        excerpt = line[begin : begin + EXCERPT_CHARS].strip()
        hits.append(FoundHit(group, term, where, number + 1, excerpt))
    distinct = list(dict.fromkeys((f[3], f[4]) for f in found))
    return hits, len(found), distinct
