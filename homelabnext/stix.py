# SPDX-License-Identifier: Apache-2.0
"""The STIX 2.1 objects the intel contracts export: indicators and their TLP 2.0 markings.

Standard library only.  The labels are :mod:`homelabnext.tlp`'s; the marking definitions are the
fixed ones of the TLP 2.0 extension, so any reader knows them by id.  Ids of indicators are derived
(UUIDv5), so exporting one record twice gives one object.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from homelabnext import tlp

__all__ = ["bundle", "indicator", "indicator_bundle", "marking", "pattern"]

_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://schemas.example.com/homelabnext/stix")
_EXTENSION = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
#: canonical label -> (the TLP 2.0 marking definition's id, its TLP 2.0 word)
_MARKINGS = {
    "clear": ("marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487", "clear"),
    "green": ("marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb", "green"),
    "amber": ("marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421", "amber"),
    "amber+strict": ("marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003", "amber+strict"),
    "red": ("marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1", "red"),
}
_PATHS = {
    "domain": "domain-name:value",
    "hostname": "domain-name:value",
    "url": "url:value",
    "email": "email-addr:value",
    "md5": "file:hashes.MD5",
    "sha1": "file:hashes.'SHA-1'",
    "sha256": "file:hashes.'SHA-256'",
}


def marking(label: str) -> dict[str, Any]:
    """The marking definition of ``label`` (read as data: anything unknown is ``red``)."""
    ident, word = _MARKINGS[tlp.read(label).value]
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": ident,
        "created": "2022-10-01T00:00:00.000Z",
        "name": f"TLP:{word.upper()}",
        "extensions": {_EXTENSION: {"extension_type": "property-extension", "tlp_2_0": word}},
    }


def pattern(type_: str, value: str) -> str:
    """The STIX pattern of one value; the value is escaped, never interpreted."""
    if type_ == "ip":
        path = "ipv6-addr:value" if ":" in value else "ipv4-addr:value"
    else:
        path = _PATHS[type_]
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"[{path} = '{escaped}']"


def indicator(
    record_id: str, type_: str, value: str, *, changed: int, label: str, revoked: bool = False
) -> dict[str, Any]:
    when = datetime.fromtimestamp(changed, UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    obj = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid5(_NAMESPACE, record_id)}",
        "created": when,
        "modified": when,
        "valid_from": when,
        "pattern": pattern(type_, value),
        "pattern_type": "stix",
        "object_marking_refs": [marking(label)["id"]],
    }
    if revoked:
        obj["revoked"] = True
    return obj


def bundle(objects: Iterable[dict[str, Any]], labels: Iterable[str]) -> dict[str, Any]:
    """``objects`` with the marking definitions of ``labels`` in front."""
    items = list(objects)
    marks = {m["id"]: m for m in map(marking, labels)}
    body = [*marks.values(), *items]
    seed = "\x1f".join(f"{o['id']} {o.get('modified', '')} {o.get('revoked', '')}" for o in body)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(_NAMESPACE, seed)}", "objects": body}


def indicator_bundle(records: Iterable[Any]) -> dict[str, Any]:
    """The bundle of ``records`` of the ``threat-intel`` contract (each has ``id``, ``type``,
    ``value``, ``changed``, ``tlp`` and ``deleted``)."""
    items = list(records)
    objects = [
        indicator(r.id, r.type, r.value, changed=r.changed, label=r.tlp, revoked=r.deleted)
        for r in items
    ]
    return bundle(objects, [r.tlp for r in items])
