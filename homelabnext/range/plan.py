# SPDX-License-Identifier: Apache-2.0
"""The plan itself: manifest, template registry, scope answers and the addresses already taken,
in; rows or reasons, out. It reads nothing but the two schemas beside it.

``refused`` holds what is wrong with the request, ``blocked`` what is only missing (a template on
a node). Every problem is collected, not only the first. ``ttl`` is never read: nothing here acts
on a date."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext._schema_text import safe_message
from homelabnext.generators.safe import control_char_paths

#: role -> the one logical template it takes
ROLE_TEMPLATES: dict[str, str] = {
    "server-linux": "debian-13-cloudinit",
    "web": "debian-13-cloudinit",
    "dmz": "ubuntu-2404-cloudinit",
    "workstation-linux": "ubuntu-2404-cloudinit",
    "workstation-win": "windows11-golden",
    "dc": "windows-server-golden",
}

#: VMIDs start here, and a member's VMID is its address's last octet
MIN_VMID = 100

#: roles whose guest runs Windows, which cuts a computer name after NAME_LIMIT characters
WINDOWS_ROLES = frozenset(r for r, t in ROLE_TEMPLATES.items() if t.startswith("windows"))
NAME_LIMIT = 15


@dataclass(frozen=True)
class Claim:
    """An address, VMID or hostname something else already holds, and what holds it."""

    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    vmid: int | None
    owner: str
    node: str | None = None
    hostname: str | None = None

    @property
    def where(self) -> str:
        return f"{self.owner} on node {self.node!r}" if self.node else self.owner


@dataclass(frozen=True)
class Row:
    hostname: str
    role: str
    node: str
    template_vmid: int | None  # None: blocked, no usable template on that node
    vmid: int
    address: str


@dataclass
class Plan:
    rows: list[Row] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return 2 if self.refused else 3 if self.blocked else 0


def _schema(name: str) -> dict[str, Any]:
    return json.loads(Path(__file__).with_name(name).read_text(encoding="utf-8"))


def _errors(doc: Any, schema_name: str) -> list[Any]:
    import jsonschema

    validator = jsonschema.Draft202012Validator(_schema(schema_name))
    return sorted(validator.iter_errors(doc), key=lambda e: [str(p) for p in e.absolute_path])


def registry_problems(registry: Any) -> list[str]:
    """What is wrong with a template registry (templates.schema.json); empty when nothing is."""
    unsafe = list(control_char_paths(registry))
    if unsafe:
        return unsafe
    problems = [
        f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {safe_message(e)}"
        for e in _errors(registry, "templates.schema.json")
    ]
    if problems:
        return problems
    held: dict[tuple[str, int], str] = {}
    for name, spec in registry["templates"].items():
        for node, entry in spec["nodes"].items():
            other = held.setdefault((node, int(entry["vmid"])), name)
            if other != name:
                problems.append(
                    f"templates {other!r} and {name!r} share VMID {int(entry['vmid'])} "
                    f"on node {node!r}"
                )
    return problems


def _label(members: Any, index: int) -> str:
    member = members[index]
    role = member.get("role") if isinstance(member, Mapping) else None
    return f"member {index + 1} ({role})" if isinstance(role, str) else f"member {index + 1}"


def manifest_problems(manifest: Any) -> list[str]:
    """What is wrong with a manifest's shape (manifest.schema.json); empty when nothing is."""
    unsafe = list(control_char_paths(manifest))
    if unsafe:
        return unsafe
    out = []
    for err in _errors(manifest, "manifest.schema.json"):
        path = [*err.absolute_path]
        where = "manifest"
        if len(path) > 1 and path[0] == "members":
            where = _label(manifest["members"], path[1])
            path = path[2:]
        where = ": ".join([where, *(["/".join(map(str, path))] if path else [])])
        if err.validator == "additionalProperties":
            known = err.schema.get("properties", {})
            out += [f"{where}: unknown field {str(k)!r}" for k in err.instance if k not in known]
        else:
            out.append(f"{where}: {safe_message(err)}")
    return out


def plan(
    manifest: Any,
    *,
    file_stem: str,
    registry: Mapping[str, Any],
    classify: Callable[[str], str],
    claims: Iterable[Claim],
) -> Plan:
    """``manifest`` as loaded from ``<file_stem>.yml``; ``registry`` already passed
    :func:`registry_problems`; ``classify`` answers one address with its scope class."""
    unsafe = list(control_char_paths(manifest))
    if unsafe:  # nothing from such a document is echoed or planned
        return Plan(refused=[f"manifest: {m}" for m in unsafe])
    result = Plan(refused=manifest_problems(manifest))
    if not isinstance(manifest, Mapping):
        return result

    name = manifest.get("name")
    if isinstance(name, str) and name != file_stem:
        result.refused.append(f"name: {name!r} differs from the file name {file_stem!r}")
    if manifest.get("teardown_policy") == "auto":
        result.refused.append(
            "teardown_policy: 'auto' is refused in this version (nothing acts on a date); "
            "use 'explicit'"
        )

    members = manifest.get("members")
    if not isinstance(members, list):
        return result
    claims = list(claims)
    templates = registry["templates"]
    never_use = {int(v) for v in registry.get("never_use", ())}
    # 7100.0 passes the schema's "integer": whole numbers from here on
    template_vmids = [
        (name_, node_, int(entry["vmid"]))
        for name_, spec in templates.items()
        for node_, entry in spec["nodes"].items()
    ]
    nodes = {node_ for _, node_, _ in template_vmids}
    seen_addresses: dict[Any, str] = {}
    seen_vmids: dict[int, tuple[str, Any]] = {}
    node_names = nodes | {c.node for c in claims if c.node}
    windows_names: dict[str, str] = {}

    for index, member in enumerate(members):
        if not isinstance(member, Mapping):
            continue  # the schema refused it
        who = _label(members, index)
        role, template, node = (member.get(k) for k in ("role", "template", "placement"))
        node = node if isinstance(node, str) else None

        template_vmid = None
        if isinstance(template, str):
            wanted = ROLE_TEMPLATES.get(role) if isinstance(role, str) else None
            if wanted and template != wanted:
                result.refused.append(
                    f"{who}: role {role!r} takes template {wanted!r}, not {template!r}"
                )
            if template not in templates:
                result.refused.append(
                    f"{who}: unknown template {template!r}: the registry does not list it"
                )
        if node is not None and node not in nodes:
            result.refused.append(f"{who}: no template in the registry lists node {node!r}")
        elif node is not None and isinstance(template, str) and template in templates:
            entry = templates[template]["nodes"].get(node)
            if entry is None:
                result.blocked.append(
                    f"{who}: template {template!r} is not registered for node {node!r}"
                )
            else:
                source = int(entry["vmid"])
                about = f"{who}: template VMID {source} on node {node!r}"
                if source in never_use:
                    result.refused.append(f"{about} is on never_use: no range may clone from it")
                result.refused += [
                    f"{about} is already used by {c.owner}"
                    for c in claims
                    if c.vmid == source and c.node == node
                ]
                if entry["present"]:
                    template_vmid = source
                else:
                    result.blocked.append(
                        f"{who}: template {template!r} is marked not present on node {node!r}"
                    )

        network = member.get("network")
        addresses = network.get("addresses") if isinstance(network, Mapping) else None
        if not isinstance(addresses, list):
            continue
        count = member.get("count")
        if type(count) in (int, float) and count != len(addresses):  # 2.0 passes "integer"
            result.refused.append(
                f"{who}: count is {count} but {len(addresses)} addresses are listed"
            )

        for text in addresses:
            if not isinstance(text, str):
                continue
            try:
                address = ipaddress.IPv4Address(text)
            except ValueError:
                result.refused.append(f"{who}: address {text!r} is not an IPv4 address")
                continue
            vmid = address.packed[-1]
            answer = classify(str(address))
            if answer != "target":
                result.refused.append(
                    f"{who}: address {address} is {answer!r} for the scope classifier, not 'target'"
                )
            if address in seen_addresses:
                result.refused.append(
                    f"{who}: address {address} is already used by {seen_addresses[address]}"
                )
            seen_addresses.setdefault(address, who)

            if vmid == 255:
                result.refused.append(
                    f"{who}: address {address} ends in 255, a broadcast address (the plan does not "
                    "know the subnet mask, so it takes none)"
                )
            about = f"{who}: VMID {vmid} (of {address})"
            if vmid < MIN_VMID:
                result.refused.append(
                    f"{about} is below {MIN_VMID}, which the hypervisor does not take"
                )
            if vmid in never_use:
                result.refused.append(f"{about} is on never_use: no range may take it")
            other, other_address = seen_vmids.setdefault(vmid, (who, address))
            if other_address != address:
                result.refused.append(f"{about} is already used by {other}")
            result.refused += [
                f"{about} is already used by template {name_!r} on node {node_!r}"
                for name_, node_, source in template_vmids
                if source == vmid
            ]
            hostname = f"{name}-{vmid}"
            if hostname in node_names:
                result.refused.append(f"{who}: hostname {hostname} is the name of a node")
            if isinstance(role, str) and role in WINDOWS_ROLES:
                first = windows_names.setdefault(hostname[:NAME_LIMIT].lower(), hostname)
                if first != hostname:
                    result.refused.append(
                        f"{who}: hostname {hostname} has the same first {NAME_LIMIT} characters "
                        f"as {first}, and Windows cuts a computer name there"
                    )
            for claim in claims:
                if claim.address == address:
                    result.refused.append(
                        f"{who}: address {address} is already used by {claim.owner}"
                    )
                if claim.vmid == vmid:
                    result.refused.append(f"{about} is already used by {claim.where}")
                if claim.hostname == hostname:
                    result.refused.append(
                        f"{who}: hostname {hostname} is already used by {claim.owner}"
                    )

            result.rows.append(
                Row(hostname, str(role), str(node), template_vmid, vmid, str(address))
            )

    result.refused = list(dict.fromkeys(result.refused))  # a guest may claim one thing twice
    if result.refused:
        result.rows = []
    return result
