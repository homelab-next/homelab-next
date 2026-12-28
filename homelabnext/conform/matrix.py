# SPDX-License-Identifier: Apache-2.0
"""Which CI job runs each claimed contract version (ADR-0041 decision 5).

An *entry* is (target file, capability, claimed version): from the target files and the provider
manifests of this repository.  :data:`RULES` are the one place an entry is given to a job, by where
its target file is, the contract and the adapter.  ``tests/conform/test_conform_matrix.py`` holds that
every entry is in exactly one of them and that each runner runs the claimed versions.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import cache
from pathlib import Path
from typing import Any

from homelabnext._yaml import safe_load

from .registry import find_root
from .runner import CapabilityRun, run_capability
from .versions import parse

__all__ = [
    "MANIFEST_GLOBS",
    "PLACES",
    "RULES",
    "TARGET_GLOBS",
    "Entry",
    "Rule",
    "assignments",
    "entries",
    "job_of",
    "run_job",
    "runner_of",
]

TARGET_GLOBS = (
    "conformance/targets/*.y*ml",
    "compose/*/targets/*.y*ml",
    "modules/**/conformance/target.yml",
    "examples/modules/**/conformance/target.yml",
)
MANIFEST_GLOBS = ("modules/**/module.yml", "examples/modules/**/module.yml")


@dataclass(frozen=True, order=True)
class Entry:
    target: str  # the target file, relative to the root
    capability: str
    version: str
    adapter: str = ""  # the binding's ``module:factory``


@dataclass(frozen=True)
class Rule:
    """Which job runs the bindings at ``where`` for ``capability``, or why none does.  A rule
    names places and contracts, never a product."""

    where: str  # a key of PLACES
    capability: str
    job: str | None  # a job of .github/workflows/ci.yml; None: no job can run it
    runner: str = ""  # the file that runs the target at its claimed versions
    adapter: str = "*"  # a pattern of the binding's adapter module
    name: str = "*"  # a pattern of the target file's name
    folder: str = "*"  # a pattern of the module folder, for a target under PLACES' ``*``
    why: str = ""


PLACES = {
    "targets": "conformance/targets/*",
    "modules": "modules/*/conformance/target.yml",
    "lab": "compose/lab-in-a-box/targets/*",
    "examples": "examples/modules/*/conformance/target.yml",
}


def _rules(
    where: str, capabilities: str, job: str | None, runner: str = "", **kw: str
) -> tuple[Rule, ...]:
    return tuple(Rule(where, c, job, runner, **kw) for c in capabilities.split())


_MAKE = "Makefile"  # `hnx conform matrix run --job precheck`, from `make conform-check`
_OWN = "tests/modules/test_{module}_module.py"  # the module's own tests
_MODEL = "needs the pinned model, which CI does not fetch"
_LAKE = "no stand-in for its catalog and engine; lab-in-a-box runs the same adapter"
_ADAPTERS = "homelabnext.conform.adapters"
#: a rule's ``adapter``: one that a target of conformance/targets names for the contract
_AS_A_TARGET = "=targets"
_EXAMPLE = "an example of a manifest: its adapter or what it drives is not in this repository"
# (example folder, adapter): each by name, so that a new example or provider needs its own rule
_EXAMPLES = (
    ("example-agent-runtime", "conformance.fakes.agent_runner_launcher"),
    ("example-inference", "hnx_modules.example_inference.*"),
    ("example-lake", "hnx_modules.example_lake.*"),
    ("example-log-pipeline", "hnx_modules.example_log_pipeline.*"),
    ("example-object-store", f"{_ADAPTERS}.s3"),
    ("example-orchestrator", "hnx_modules.example_orchestrator.*"),
    ("example-platform", "hnx_modules.example_platform.*"),
    ("example-siem-suite", "hnx_modules.example_siem_suite.*"),
    ("other-object-store", f"{_ADAPTERS}.s3"),
)

RULES: tuple[Rule, ...] = (
    # in process, no server
    *_rules("targets", "broker broker-tokens codemode-runner cases records", "precheck", _MAKE),
    *_rules("targets", "object-store secrets projects", "precheck", _MAKE),
    *_rules("targets", "context", "precheck", _MAKE, adapter="homelabnext.context"),
    *_rules("targets", "context", None, adapter="homelabnext.context_semantic", why=_MODEL),
    *_rules("modules", "log-pipeline threat-intel cti-graph ioc-enrichment", "precheck", _MAKE),
    *_rules("modules", "endpoint-forensics", "precheck", _MAKE),
    # a real web server, installed in this job alone
    *_rules("modules", "edge", "precheck", "tests/modules/test_edge_module.py"),
    # tests with a stand-in server
    *_rules("targets", "lake-query lake-catalog", "test", "tests/conform/test_conform_lake_targets.py"),
    *_rules("modules", "dns", "test", "tests/modules/test_dns_module.py"),
    *_rules("modules", "object-store", "test", "tests/modules/test_lake_modules.py"),
    *_rules("modules", "notify", "test", _OWN),
    *_rules("modules", "idp", "test", _OWN),
    *_rules("modules", "orchestration", "test", "tests/modules/test_orchestration_module.py"),
    *_rules(
        "modules", "inference", "test", "tests/modules/test_inference_module.py",
        adapter="*.inference_server",
    ),
    *_rules("modules", "agent-runner", "agent-runtime-hermes", "tools/agent_runtime_hermes.py"),
    # real containers
    *_rules(
        "lab", "events lake-catalog lake-query notify object-store secrets", "lab-in-a-box",
        "compose/lab-in-a-box/smoke.sh",
    ),
    *_rules(
        "lab", "inference", "lab-gateway", ".github/workflows/ci.yml", name="inference-gateway.yml"
    ),
    *_rules(
        "lab", "inference", "gateway-conformance", "tools/gateway_conformance.sh",
        name="inference-own-gateway.yml",
    ),
    *_rules(
        "targets", "orchestration", "orchestration-conformance",
        "tools/orchestration_conformance.py", name="orchestration-orchestrator.yml",
    ),
    # claimed, and no job can run it
    *_rules(
        "targets", "orchestration", None, name="orchestration-llm-*",
        adapter=f"{_ADAPTERS}.orchestrator",
        why="needs a controller this repository does not build",
    ),
    *_rules(
        "targets", "codemode-executor", None, adapter="homelabnext.codemode.bwrap_executor",
        why="needs bubblewrap, user namespaces and a user systemd; "
        "tests/codemode/test_bwrap_contract.py runs it on a machine that has them",
    ),
    *_rules("modules", "context", None, adapter=f"{_ADAPTERS}.context_service", why=_MODEL),
    *_rules(
        "modules", "inference", None, adapter="*.llm_gateway",
        why="needs a lab's role table; gateway-conformance and lab-gateway run the same adapter",
    ),
    *_rules(
        "modules", "projects", None, adapter=_AS_A_TARGET,
        why="needs a real server and a lab's configuration; a target in conformance/targets runs "
        "the same adapter against the recorded fake",
    ),
    *_rules("modules", "lake-query lake-catalog", None, adapter=f"{_ADAPTERS}.lake", why=_LAKE),
    *(
        Rule("examples", "*", None, folder=folder, adapter=adapter, why=_EXAMPLE)
        for folder, adapter in _EXAMPLES
    ),
)  # fmt: skip


def _yaml(path: Path) -> Any:
    return safe_load(path.read_text(encoding="utf-8"))


def entries(root: str | Path | None = None) -> list[Entry]:
    """Every claimed (target, capability, version), from targets and manifests."""
    from homelabnext.modules.claims import capability_of

    base = find_root(root)
    claims: set[tuple[str, str, str]] = set()
    adapters: dict[tuple[str, str], str] = {}
    for path in {p for g in TARGET_GLOBS for p in base.glob(g)}:
        rel = path.relative_to(base).as_posix()
        for cap, spec in _yaml(path)["capabilities"].items():
            adapters[rel, cap] = str(spec.get("adapter", "")).partition(":")[0]
            claims |= {(rel, cap, v) for v in spec.get("versions", [])}
    for path in {p for g in MANIFEST_GLOBS for p in base.glob(g)}:
        slots = (_yaml(path).get("provides") or {}).get("slots") or {}
        for slot, offer in slots.items():
            if "conformance" in offer:
                rel = (path.parent / offer["conformance"]["target"]).relative_to(base).as_posix()
                cap = capability_of(slot)
                claims |= {(rel, cap, v) for v in offer.get("contract_versions", [])}
    return sorted(Entry(t, c, v, adapters.get((t, c), "")) for t, c, v in claims)


def assignments(entry: Entry) -> list[Rule]:
    """The rules that give ``entry`` to a job, or say none can run it; one when all is well."""
    return [
        r
        for r in RULES
        if fnmatchcase(entry.target, PLACES[r.where])
        and fnmatchcase(entry.capability, r.capability)
        and _adapter_fits(r, entry)
        and fnmatchcase(Path(entry.target).name, r.name)
        and fnmatchcase(_folder(entry.target), r.folder)
    ]


def _folder(target: str) -> str:
    """The module folder of ``<place>/<module>/conformance/target.yml``."""
    parts = Path(target).parts
    return parts[-3] if len(parts) >= 3 else ""


@cache
def _target_adapters(capability: str) -> frozenset[str]:
    """The adapter modules conformance/targets runs ``capability`` with."""
    bindings = (
        _yaml(p)["capabilities"].get(capability, {})
        for p in find_root(None).glob(PLACES["targets"] + ".y*ml")
    )
    return frozenset(str(b.get("adapter", "")).partition(":")[0] for b in bindings) - {""}


def _adapter_fits(rule: Rule, entry: Entry) -> bool:
    if rule.adapter == _AS_A_TARGET:
        return entry.adapter in _target_adapters(entry.capability)
    return fnmatchcase(entry.adapter, rule.adapter)


def runner_of(rule: Rule, entry: Entry) -> str:
    """The file that runs ``entry``; ``{module}`` in the rule is the target's module folder."""
    parts = Path(entry.target).parts
    return rule.runner.format(module=parts[1] if len(parts) > 1 else "")


def job_of(entry: Entry) -> str:
    """The job, or the reason there is none, as one line."""
    return " and ".join(r.job or f"cannot run: {r.why}" for r in assignments(entry)) or "NONE"


def _code_dirs(root: Path, target: str) -> list[str]:
    """Where a module's own adapter is imported from."""
    parts = Path(target).parts
    if parts[0] != "modules":
        return []
    return [str(p.parent) for p in (root / parts[0] / parts[1]).glob("roles/*/files/hnx_modules")]


def run_job(job: str, root: str | Path | None = None) -> list[tuple[Entry, CapabilityRun]]:
    """Run, in this process, the entries ``job`` runs through the matrix itself (the Makefile's),
    each once at its claimed version."""
    base = find_root(root)
    out = []
    for e in sorted(entries(base), key=lambda e: (e.target, e.capability, parse(e.version))):
        if [(r.job, r.runner) for r in assignments(e)] != [(job, _MAKE)]:
            continue
        sys.path += [d for d in _code_dirs(base, e.target) if d not in sys.path]
        run = run_capability(e.capability, str(base / e.target), base, contract_version=e.version)
        out.append((e, run))
    return out
