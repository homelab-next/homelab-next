# SPDX-License-Identifier: Apache-2.0
"""The bind rule of a service that serves plain HTTP behind the edge.

    {{ context_bind | hnx_edge_bind_problem(context_edge_link_addresses) }}

returns the empty string when the address is one a plain-HTTP listener may use, else why not.  A
service whose credentials or content cross a hop in clear (a bearer token, a login) is reached
through the edge, which serves the TLS: so the listener is on loopback (the edge on the same
guest), or on an address the site names in ``<role>_edge_link_addresses`` (an interface of this
guest that only the edge reaches, such as an overlay address).  A plain LAN address, the
unspecified address and anything unparsable are refused, so a bind to the guest's routable
address cannot slip in through a default or a typo.

Standard library only (the controller needs nothing beyond Ansible).
"""

from __future__ import annotations

import ipaddress
from typing import Any


def _parse(raw: Any):
    if not isinstance(raw, str) or "%" in raw:
        return None
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return None
    return ip if str(ip) == raw else None


def edge_bind_problem(bind: Any, link_addresses: Any = None) -> str:
    """Why ``bind`` may not carry a plain-HTTP listener, or ``""`` when it may."""
    ip = _parse(bind)
    if ip is None:
        return f"{bind!r} is not an IP address in its canonical form"
    if ip.is_unspecified:
        return f"{bind} is every interface; bind loopback, or one named edge link address"
    if ip.is_loopback:
        return ""
    if link_addresses is None:
        link_addresses = []
    if not isinstance(link_addresses, list) or any(_parse(a) is None for a in link_addresses):
        return "the edge link addresses are not a list of canonical IP addresses"
    if any(_parse(a).is_loopback or _parse(a).is_unspecified for a in link_addresses):
        return "an edge link address is loopback or unspecified (loopback needs no listing)"
    if bind in link_addresses:
        return ""
    return (
        f"{bind} is a plain LAN address: this service speaks plain HTTP, so it binds loopback "
        "(the edge serves the TLS) or an address named in its edge link addresses"
    )


class FilterModule:
    def filters(self) -> dict[str, Any]:
        return {"hnx_edge_bind_problem": edge_bind_problem}
