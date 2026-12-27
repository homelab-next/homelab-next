# SPDX-License-Identifier: Apache-2.0
"""``hnx honeytokens drill``, the broker's part (ADR-0047 decision 10): the positive control of
its detector.

Throw-away tokens are made at run time and a fixture caller puts each into a parameter of a
granted action of the broker service, through the handler its socket uses.  Every one must be
refused as the same call is to a caller without the grant, nothing may run, and each must leave a
record that makes a valid event.
"""

from __future__ import annotations

import json
import secrets
import tempfile
from pathlib import Path
from typing import Any

from conformance.protocols.broker import ArgSpec
from homelabnext import honeytokens as ht
from homelabnext.broker.server import PeerMap, handle_request
from homelabnext.broker.service import BrokerService

from .collect import events_of

_UID = 4_100_001
_KEY, _ACTION = "DRILL_DECOY_DIGEST", "drill.send"
_ASKER, _OTHER = "profile:fixture", "profile:ungranted"


def _service(d: Path, key: str, ran: list[Any], *, detects: bool) -> BrokerService:
    manifest: dict[str, Any] = {
        "manifest_id": "honeytoken-drill",
        "default": "deny",
        "mode": "enforce",
        "actions": [],
        "grants": [],
        "callers": [{"uid": _UID, "profile": _ASKER}],
    }
    if detects:
        manifest["honeytokens"] = {
            "digests_file": "broker.digests.json",
            "digest_key": _KEY,
            "canary_zone": _zone(),
        }
    svc = BrokerService(d / "state", manifest, base_dir=d, resolve_secret={_KEY: key}.__getitem__)
    svc.register(_ACTION, lambda **kw: ran.append(kw) or "sent", {"text": ArgSpec("str")})
    # the reference for a trip's answer: the same call by the same caller without the grant
    svc.allow(_ASKER if detects else _OTHER, [_ACTION])
    return svc


def _zone() -> str:
    from .drill import ZONE

    return ZONE


def _call(svc: BrokerService, params: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps({"op": "call", "action": _ACTION, "params": params}).encode()
    answer = handle_request(svc, PeerMap(svc.manifest), _UID, raw)
    # each request has its own id, and its digest keys hidden parameters with its state's key
    for name in ("request_id", "request_digest"):
        answer.pop(name, None)
    return answer


def drill_broker(store: Any) -> dict[str, bool]:
    """Run the broker's drill with its throw-away values in ``store``: ``{check: passed}``."""
    records = [ht.new(store, k, "fixture-tool-result", "drill", zone=_zone()) for k in ht.KINDS]
    cred, host, decoy = (store.read(r["secret"].removeprefix("secret:")) for r in records)
    field = json.loads(decoy)["asset_tag"]
    crossings = {
        "record-field": {"text": field},
        "credential-in-text": {"text": f"use {cred} to sign in"},
        "hostname-in-text": {"text": f"open https://{host}/x"},
        "nested": {"text": "x", "more": [{"in": cred}]},
        "parameter-name": {"text": "x", host: "y"},
    }
    key = secrets.token_hex(32)
    checks = {}
    with tempfile.TemporaryDirectory(prefix="hnx-honeytoken-drill-") as tmp:
        d = Path(tmp)
        (d / "broker.digests.json").write_text(
            json.dumps(ht.digest_set(records, store, key.encode(), "broker"))
        )
        ran: list[Any] = []
        svc = _service(d, key, ran, detects=True)
        bare = _service(d / "bare", key, ran, detects=False)
        for name, params in crossings.items():
            refusal = _call(bare, params)
            checks[name] = _call(svc, params) == refusal and not ran and refusal["ok"] is False
        checks["clean-call-served"] = _call(svc, {"text": "hello"})["ok"] is True and len(ran) == 1
        trips = [r for r in svc.audit_documents() if r.get("trip")]
        want = {r["id"] for r in records}
        checks["recorded"] = (
            len(trips) == len(crossings)
            and {t["id"] for r in trips for t in r["trip_tokens"]} == want
        )
        events = [e for r in trips for e in events_of(r)]
        checks["events"] = {e["data"]["decoy_id"] for e in events} == want
        written = "".join(
            p.read_text(errors="replace") for p in (d / "state").rglob("*") if p.is_file()
        )
        checks["no-value-written"] = not any(v in written for v in (cred, host, field))
    return checks
