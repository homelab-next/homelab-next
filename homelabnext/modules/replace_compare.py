# SPDX-License-Identifier: Apache-2.0
"""Steps 3 and 5 of ``hnx modules replace`` (:mod:`homelabnext.modules.replace`).

**Conformance**: a ``hnx conform run SLOT --target ... --out FILE`` report, held to TO's own
target and adapter and to the contract lock as the base has them, with a passing run at every
contract version a dependant requires.

**Compare**: under ``examples/compare/`` (an overlay's ``lab/compare/``), ``<slot>.json`` declares
the slot's equivalence and its recorded corpus, and ``<from>--<to>.<slot>.<instance>.json`` holds
both answers.  Both files are read from the base commit: evidence that arrives with the change
counts for nothing.  An ``inference`` slot is judged by the pin gate (``hnx golden pins check``)
with live evidence from the base instead."""

from __future__ import annotations

import argparse
import hashlib
import json
from typing import Any

from homelabnext.conform import registry
from homelabnext.conform.runner import MIN_CHECKS, suite_digest
from homelabnext.conform.versions import suite_ceiling
from homelabnext.golden import pins as gp
from homelabnext.modules import loader as ld
from homelabnext.modules import swap_evidence as se
from homelabnext.modules.remove_lists import Stop
from homelabnext.modules.replace import Files, Replacement
from homelabnext.state import atomic_write_text

Doc = dict[str, Any]
EQUIVALENCE = ("exact", "json", "unordered-json")


def required_versions(r: Replacement, slot: str, instance: str) -> list[str]:
    """The contract versions the selected dependants of the instance ask for, the manifests of
    the tree and of the base both counted (a change cannot lower what was asked)."""
    out = set()
    for e in _entries(r, slot, instance):
        try:
            docs = [r.mods[e], r.trusted_manifest(e)[1]]
        except se.EvidenceError:
            docs = [r.mods[e]]  # a module new in this change
        for doc in docs:
            for block in ("requires", "prefers"):
                for ask in doc.get(block, {}).get("capabilities", []):
                    if ask["cap"] == f"cap:{slot}" and ask.get("instance", instance) == instance:
                        out.update([ask["version"]] if "version" in ask else [])
    return sorted(out)


def _entries(r: Replacement, slot: str, instance: str) -> set[str]:
    from homelabnext.modules import swap as ms

    head = {"from_module": r.frm, "to_module": r.to,
            "slots": [{"slot": slot, "instance": instance}]}  # fmt: skip
    return {e["module"] for e in ms.dependants_report(head, r.mods, r.site)}


def _run_problem(run: Doc, digests: set[str], adapter: str) -> str:
    if run.get("error") or run.get("verdict") != "pass":
        return f"its verdict is {run.get('verdict')!r}"
    results = [x for x in run.get("results", []) if isinstance(x, dict)]
    if any(x.get("severity") == "must" and x.get("status") == "fail" for x in results):
        return "a MUST check fails"
    if sum(x.get("status") in ("pass", "fail") for x in results) < MIN_CHECKS:
        return f"fewer than {MIN_CHECKS} checks were executed"
    if run.get("suite_digest") not in digests:
        return "its suite is not one the base's lock holds"
    if (run.get("provenance") or {}).get("adapter") != adapter:
        return f"it did not run {adapter}"
    return ""


def conformance(r: Replacement, args: argparse.Namespace, files: Files) -> None:
    kept = files.beside("conformance.json")
    if args.report:
        report = ld.load_input(args.report)
    elif kept.exists():
        report = ld.load_json(kept)
    else:
        report = None
    where, doc = r.trusted_manifest(r.to)
    for slot, instance in r.pairs:
        offer = doc["provides"]["slots"].get(slot, {})
        target = offer.get("conformance", {}).get("target")
        if not target:
            raise Stop(f"{r.to} names no conformance target for {slot} on the base")
        name = ld.parse_yaml(ld._decoded(r.trusted(where / target)))["name"]
        if report is None:
            raise Stop(
                f"waiting for conformance: hnx conform run {slot} --target "
                f"{where / target} --out FILE, then pass --report FILE"
            )
        if not isinstance(report, dict) or report.get("target") != name:
            raise Stop(f"the report is not of a run against {name}, {r.to}'s target")
        lock = json.loads(r.trusted(r.root / "conformance" / "versions" / f"{slot}.json"))
        held = {v: e for v, e in lock["versions"].items() if e.get("status") != "removed"}
        digests = {p["suite_digest"] for e in held.values() for p in e.get("patches", [])}
        now = suite_digest(slot, r.root)
        want = required_versions(r, slot, instance) or [
            suite_ceiling(registry.load_suite(slot, r.root))
        ]
        runs = [x for x in report.get("runs", []) if isinstance(x, dict)]
        for version in want:
            if version not in held:
                raise Stop(f"{slot} {version} is required, and the lock does not hold it")
            at = [x for x in runs
                  if (x.get("capability"), x.get("contract_version")) == (slot, version)]  # fmt: skip
            if not at:
                raise Stop(f"the report has no run of {slot} at contract version {version}")
            why = [_run_problem(x, digests & {now}, offer["adapter"]) for x in at]
            if all(why):
                raise Stop(f"conformance of {slot} {version} does not hold: {why[0]}")
    atomic_write_text(kept, json.dumps(report, indent=2) + "\n", mode=0o600)


def _norm(kind: str, answer: Any) -> str:
    if kind == "exact":
        return json.dumps(answer)
    value = json.loads(answer) if isinstance(answer, str) else answer
    if kind == "unordered-json" and isinstance(value, list):
        value = sorted(value, key=lambda x: json.dumps(x, sort_keys=True))
    return json.dumps(value, sort_keys=True)


def _evidence(r: Replacement, rel: str) -> bytes:
    data = se.read_base(r.repo, r.sha, rel, missing_ok=True)
    if data is None:
        raise Stop(
            f"{rel} is not in {r.sha[:12]}: what vouches for {r.to} is read from the base, so "
            "commit it in an earlier change"
        )
    return data


def _pins(r: Replacement) -> None:
    layout = se.OVERLAY if r.repo != r.root else se.REPO
    ev = se.from_git(
        r.repo, r.sha, roles=layout.roles, store=layout.store, reports=layout.reports,
        evals=layout.evals, suites=layout.suites, extra_suites=layout.extra_suites,
    )  # fmt: skip
    problems = ["no evaluation report is on the base"]
    for report in ev.reports:
        problems = gp.check_report(report, ev.after, ev.suites, require_live=True)
        if not problems:
            return
    raise Stop(f"inference: hnx golden pins check does not hold: {'; '.join(problems[:3])}")


def compare(r: Replacement, files: Files) -> None:
    where = "lab/compare" if r.repo != r.root else "examples/compare"
    moved = files.doc.get("migration", {}).get("export_manifest_sha256")
    for slot, instance in r.pairs:
        if slot == "inference":
            _pins(r)
            continue
        raw = _evidence(r, f"{where}/{slot}.json")
        said = _evidence(r, f"{where}/{r.frm}--{r.to}.{slot}.{instance}.json")
        declared, report = json.loads(raw), json.loads(said)
        kind, corpus = declared.get("equivalence"), declared.get("corpus")
        if declared.get("slot") != slot or kind not in EQUIVALENCE or not corpus:
            raise Stop(f"{where}/{slot}.json: needs slot, an equivalence ({', '.join(EQUIVALENCE)}) "
                       "and a corpus")  # fmt: skip
        want = {"slot": slot, "instance": instance, "from": r.frm, "to": r.to,
                "corpus_sha256": hashlib.sha256(raw).hexdigest(),
                "export_manifest_sha256": moved}  # fmt: skip
        if off := sorted(k for k, v in want.items() if report.get(k) != v):
            raise Stop(
                f"the comparison of {slot}/{instance} is of something else ({', '.join(off)} "
                "differ): it must compare this corpus against the migrated TO"
            )
        ids = [c["id"] for c in corpus]
        answers = report.get("answers") or {}
        old, new = answers.get("from") or {}, answers.get("to") or {}
        if set(old) != set(ids) or set(new) != set(ids) or len(set(ids)) != len(ids):
            raise Stop(f"the comparison of {slot}/{instance} does not answer the whole corpus")
        if differ := [i for i in ids if _norm(kind, old[i]) != _norm(kind, new[i])]:
            raise Stop(f"{r.frm} and {r.to} differ on {', '.join(map(str, differ[:5]))} ({kind})")
