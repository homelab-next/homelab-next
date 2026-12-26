# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: firewall-labels
#   kind: tool
#   purpose: List the names and owner comments of a host's module firewall rules for the module census, never a rule's matches.
#   owner: platform
#   trigger: [role:module_census]
#   inputs: the nft command and the host's inventory name
#   outputs: per labelled object its name and label (JSON, as an Ansible module)
#   exit:
#     "0": the ruleset was listed
#     "1": the ruleset could not be listed or read (never reported as empty)
"""The labelled firewall objects of this host (ADR-0040 decision 3), names and labels only, from
``nft -j list ruleset``.

Two things are listed.  Every chain of the egress table (``inet hnx_egress``) but its ``output``
hook is a module role's chain: its owner is the ``hnx:<id>`` comment of the rule that jumps to it,
and a chain no such rule names, or whose name says another module than the comment, has none.
Every other rule, in any table, whose comment starts ``hnx:`` is listed with that comment.  Rules
and tables that carry neither are not a module's and are not listed.

Nothing of a rule's matches leaves the host.  A ruleset that cannot be listed fails the module: it
is never an empty one."""

from __future__ import annotations

import json
import re

from ansible.module_utils.basic import AnsibleModule

TABLE = ("inet", "hnx_egress")
HOOK = "output"
COMMENT_RE = re.compile(r"hnx:([a-z][a-z0-9]*(?:-[a-z0-9]+)*)")
#: a generator's chain of one module role (homelabnext.modules.egress)
CHAIN_RE = re.compile(r"m_([a-z][a-z0-9_]*?)__[a-z][a-z0-9_]*")
NAME_RE = re.compile(r"[A-Za-z0-9*_][A-Za-z0-9._:/@*+=-]{0,252}")
MAX_OBJECTS = 65536


def owner(comment):
    """``hnx:<id>`` as written, or None: ``builtin`` is never a rule's word."""
    m = COMMENT_RE.fullmatch(comment) if isinstance(comment, str) else None
    return comment if m and len(m[1]) <= 64 and m[1] != "builtin" else None


def _jumps(expr):
    if isinstance(expr, dict):
        for key, value in expr.items():
            if key in ("jump", "goto") and isinstance(value, dict):
                yield value.get("target")
            else:
                yield from _jumps(value)
    elif isinstance(expr, list):
        for value in expr:
            yield from _jumps(value)


def labelled(doc, host):
    """``[{name, label}]`` of one parsed ``nft -j list ruleset``; ValueError on any other shape
    or a name the census cannot hold."""
    items = doc.get("nftables") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not any("metainfo" in i for i in items):
        raise ValueError("the answer is not nft's JSON ruleset")
    chains = [i["chain"] for i in items if "chain" in i]
    rules = [i["rule"] for i in items if "rule" in i]
    ours = {c["name"] for c in chains if (c["family"], c["table"]) == TABLE} - {HOOK}
    said = {name: set() for name in ours}
    out = {}

    def put(name, label):
        if not NAME_RE.fullmatch(name):
            raise ValueError("a chain or table name is not one the census can hold")
        out[name] = label
        if len(out) > MAX_OBJECTS:
            raise ValueError(f"over {MAX_OBJECTS} labelled rules")

    for rule in rules:
        where = (rule["family"], rule["table"])
        comment = rule.get("comment")
        targets = [t for t in _jumps(rule.get("expr")) if t in ours] if where == TABLE else []
        for target in targets:
            said[target].add(owner(comment))
        # the rule that enters a module chain is that chain's label, not an object of its own
        entry = bool(targets) and rule["chain"] == HOOK
        if not entry and isinstance(comment, str) and comment.startswith("hnx:"):
            name = f"{host}/{where[0]}/{where[1]}/{rule['chain']}:{int(rule['handle'])}"
            put(name, owner(comment))
    for chain in ours:
        labels = said[chain]
        label = next(iter(labels)) if len(labels) == 1 else None
        named = CHAIN_RE.fullmatch(chain)
        # a chain's name says its module: a comment that names another is no owner
        if (
            label
            and named
            and label not in ("hnx:core", "hnx:site")
            and label.removeprefix("hnx:").replace("-", "_") != named[1]
        ):
            label = None
        put(f"{host}/{TABLE[0]}/{TABLE[1]}/{chain}", label)
    return [{"name": n, "label": out[n]} for n in sorted(out)]


def main():
    module = AnsibleModule(
        argument_spec={
            "nft": {"type": "str", "required": True},
            "host": {"type": "str", "required": True},
        },
        supports_check_mode=True,
    )
    rc, out, err = module.run_command([module.params["nft"], "-j", "list", "ruleset"])
    if rc != 0:
        why = re.sub(r"[^ -~]", "", (err.strip().splitlines() or [""])[0])[:120]
        module.fail_json(msg=f"module_census: the ruleset was not listed (nft exit {rc}): {why}")
    try:
        objects = labelled(json.loads(out), module.params["host"])
    except (ValueError, KeyError, TypeError) as exc:
        module.fail_json(msg=f"module_census: the ruleset cannot be read: {str(exc)[:120]}")
    module.exit_json(changed=False, objects=objects)


if __name__ == "__main__":
    main()
