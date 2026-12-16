#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: build-attack-tactics
#   kind: tool
#   purpose: Rebuild homelabnext/risk/attack_tactics.json, ATT&CK technique id to tactics, from a downloaded MITRE enterprise-attack STIX file.
#   owner: maintainers
#   trigger: [manual]
#   inputs: a file the operator downloaded from github.com/mitre-attack/attack-stix-data (the path, the tag and the URL on the command line); no network here
#   outputs: homelabnext/risk/attack_tactics.json (or --out)
#   exit:
#     "0": the table was written
#     "2": usage error or a source that is not an enterprise-attack bundle
"""Build the technique to tactic table the risk scorer reads.

    curl -fL -o enterprise-attack.json \\
      https://raw.githubusercontent.com/mitre-attack/attack-stix-data/<TAG>/enterprise-attack/enterprise-attack.json
    python tools/build_attack_tactics.py enterprise-attack.json --tag <TAG>

Every technique and sub-technique that is current gets the tactics of its kill-chain phases.  A
revoked one gets the tactics of the technique that replaced it (the ``revoked-by`` relationship);
a revoked one with no replacement in the data is left out.  A deprecated one keeps its own tactics.
The tactic names are the phase names, which are the hyphenated form the repo uses.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

DEFAULT_OUT = (
    Path(__file__).resolve().parent.parent / "homelabnext" / "risk" / "attack_tactics.json"
)
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{tag}/enterprise-attack/enterprise-attack.json"


def _attack_id(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and str(ref.get("external_id", "")).startswith(
            "T"
        ):
            return ref["external_id"]
    return ""


def build(raw: bytes, tag: str) -> dict:
    bundle = json.loads(raw)
    if bundle.get("type") != "bundle":
        raise ValueError("not a STIX bundle")
    patterns = {o["id"]: o for o in bundle["objects"] if o.get("type") == "attack-pattern"}
    if not patterns:
        raise ValueError("no attack-pattern objects: not an enterprise-attack bundle")
    replaced_by = {
        o["source_ref"]: o["target_ref"]
        for o in bundle["objects"]
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by"
    }

    def phases(obj: dict) -> list[str]:
        return sorted(
            {
                p["phase_name"]
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            }
        )

    table: dict[str, list[str]] = {}
    for obj in patterns.values():
        tid = _attack_id(obj)
        if not tid:
            continue
        target = obj
        for _ in range(5):  # a chain of replacements; five is more than the data has
            if not target.get("revoked"):
                break
            nxt = patterns.get(replaced_by.get(target["id"], ""))
            if nxt is None:
                target = None
                break
            target = nxt
        if target is None or target.get("revoked"):
            continue
        found = phases(target)
        if found:
            table[tid] = found
    version = next(
        (
            o.get("x_mitre_version")
            for o in bundle["objects"]
            if o.get("type") == "x-mitre-collection"
        ),
        "",
    )
    return {
        "source": {
            "name": "MITRE ATT&CK Enterprise (STIX 2.1)",
            "tag": tag,
            "attack_version": version,
            "url": URL.format(tag=tag),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "built_by": "tools/build_attack_tactics.py",
            "terms": "https://attack.mitre.org/resources/terms-of-use/",
        },
        "techniques": dict(sorted(table.items())),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("source", type=Path, help="the downloaded enterprise-attack.json")
    ap.add_argument(
        "--tag", required=True, help="the attack-stix-data tag it was downloaded at, e.g. v18.1"
    )
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)
    try:
        out = build(args.source.read_bytes(), args.tag)
    except (OSError, ValueError, KeyError) as exc:
        print(f"build-attack-tactics: {exc}", file=sys.stderr)
        return 2
    args.out.write_text(json.dumps(out, indent=1, sort_keys=False) + "\n", encoding="utf-8")
    print(
        f"{len(out['techniques'])} techniques, ATT&CK {out['source']['attack_version']}, {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
