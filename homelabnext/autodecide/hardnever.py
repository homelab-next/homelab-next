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
from functools import lru_cache

__all__ = ["BASE_TERMS", "HardNeverHit", "all_terms", "find", "normalise"]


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
