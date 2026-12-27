# SPDX-License-Identifier: Apache-2.0
"""Targets: which implementation of a capability a suite runs against.

A *target* maps capability names to *bindings*.  A binding says how to build a subject:

* ``fake`` (built in): the capability's in-memory fake from ``conformance/suites/<cap>.py``;
* ``broken`` / ``broken:<mutant>`` (built in): a deliberately defective fake; the suite must fail;
* ``adapter: "package.module:factory"`` (a target file): ``factory(**config)`` returns the
  subject, an object implementing the capability's Protocol in ``conformance/protocols/``.

Target file (YAML or JSON).  A spec that looks like a path (it contains ``/`` or ends in
``.yml``/``.yaml``/``.json``) is read as that file; anything else is a *name*, looked up only in
``conformance/targets/NAME.yml`` under the root, then ``$HNX_CONFORM_TARGETS`` - never in the
current directory, so a stray ``staging.yml`` in the working directory cannot stand in for the
named target::

    name: staging
    capabilities:
      object-store:
        adapter: my_adapters.s3:make_store      # callable(**config) -> subject
        config: {namespace: conformance}        # keyword arguments; never a raw URL
        features: [clock-control]               # optional features the subject supports
        waive: {list-unicode-keys: "backend rewrites keys"}   # SHOULD checks only, with a reason

Endpoints come from the registry resolver inside the adapter, never from this file
(``docs/conformance.md``).  A file is validated against ``schemas/conform/target.schema.json``
before it is used, so a misspelt key (``confg:``, ``capabilites:``) is refused, not ignored.

Trust: the adapter is imported and run in this process.  Conformance assumes an *honest*
adapter - it proves that an implementation meets the contract, it is not a sandbox and cannot
catch an adapter written to deceive it (one that patches the harness, or rewrites its own
results).  Review an adapter like any other code you run; the report records which adapter
module file was used.
"""

from __future__ import annotations

import importlib
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext._yaml import safe_load as _yaml_safe_load

from .core import Suite
from .registry import ConformError, find_root, load_module, schema_problems

__all__ = [
    "Binding",
    "Target",
    "adapter_origin",
    "binding_from_mapping",
    "load_target",
    "make_factory",
]

_TARGET_SUFFIXES = (".yml", ".yaml", ".json")


@dataclass(frozen=True)
class Binding:
    capability: str
    builtin: str | None = None  # "fake" | "broken" | "broken:<mutant>"
    adapter: str | None = None
    config: Mapping[str, Any] = field(default_factory=dict)
    features: tuple[str, ...] = ()
    waive: Mapping[str, str] = field(default_factory=dict)
    versions: tuple[str, ...] = ()  # the contract versions the binding claims


@dataclass(frozen=True)
class Target:
    name: str
    bindings: Mapping[str, Binding]
    builtin: str | None = None

    def binding(self, capability: str) -> Binding:
        if self.builtin:
            return Binding(capability, builtin=self.builtin)
        try:
            return self.bindings[capability]
        except KeyError:
            raise ConformError(
                f"target {self.name!r} has no binding for capability {capability!r}"
            ) from None


def _builtin(capability: str, value: Any) -> str:
    """``fake``, ``broken`` or ``broken:<mutant>``; anything else is refused.

    Without this, ``builtin: fakes`` (or any other word) fell through to the first deliberately
    broken fake, so a typo ran a defective subject and reported its failures as the target's.
    """
    v = str(value)
    _, colon, mutant = v.partition(":")
    if v in ("fake", "broken") or (v.startswith("broken:") and colon and mutant):
        return v
    raise ConformError(
        f"{capability}: builtin must be 'fake', 'broken' or 'broken:<mutant>', not {v!r}"
    )


def binding_from_mapping(capability: str, m: Mapping[str, Any]) -> Binding:
    """Build a binding from the mapping form used by ``homelabnext.conform.run``."""
    if m.get("fake") or m.get("builtin"):
        return Binding(capability, builtin=_builtin(capability, m.get("builtin") or "fake"))
    adapter = m.get("adapter")
    if not isinstance(adapter, str) or ":" not in adapter:
        raise ConformError(f"{capability}: 'adapter' must look like 'package.module:factory'")
    cfg = m.get("config")
    cfg = {} if cfg is None else cfg
    if not isinstance(cfg, Mapping):
        raise ConformError(f"{capability}: 'config' must be a mapping")
    feats = m.get("features")
    feats = [] if feats is None else feats
    if isinstance(feats, str) or not isinstance(feats, list | tuple):
        raise ConformError(f"{capability}: 'features' must be a list of names")
    waive = m.get("waive")
    waive = {} if waive is None else waive
    if not isinstance(waive, Mapping):
        raise ConformError(f"{capability}: 'waive' must map check id to reason")
    claims = m.get("versions")
    claims = [] if claims is None else claims
    if not isinstance(claims, list | tuple) or not all(isinstance(v, str) for v in claims):
        raise ConformError(f"{capability}: 'versions' must be a list of strings like '1.0'")
    return Binding(
        capability,
        None,
        adapter,
        dict(cfg),
        tuple(str(f) for f in feats),
        dict(waive),
        tuple(claims),
    )


def _read(path: Path) -> Mapping[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        import json

        doc = json.loads(text)
    else:
        doc = _yaml_safe_load(text)
    if not isinstance(doc, Mapping):
        raise ConformError(f"{path}: target file must be a mapping")
    return doc


def load_target(spec: str, root: str | Path | None = None) -> Target:
    """Resolve ``fake``, ``broken[:mutant]``, a file path, or a named target file."""
    if spec == "fake":
        return Target("fake", {}, "fake")
    if spec == "broken" or spec.startswith("broken:"):
        return Target(spec, {}, spec)
    r = find_root(root)
    if "/" in spec or os.sep in spec or spec.endswith(_TARGET_SUFFIXES):
        path: Path | None = Path(spec)
        if not path.is_file():
            raise ConformError(f"target file {spec!r} does not exist")
    else:
        candidates = [r / "conformance" / "targets" / f"{spec}{ext}" for ext in _TARGET_SUFFIXES]
        env = os.environ.get("HNX_CONFORM_TARGETS")
        if env:
            candidates += [Path(env) / f"{spec}{ext}" for ext in _TARGET_SUFFIXES]
        path = next((c for c in candidates if c.is_file()), None)
    if path is None:
        raise ConformError(
            f"unknown target {spec!r}: not 'fake', 'broken', a named target in "
            f"{r / 'conformance' / 'targets'}, or a path (use ./{spec}.yml for a local file)"
        )
    doc = _read(path)
    problems = schema_problems(doc, "target")
    if problems:
        raise ConformError(f"{path}: not a valid target file: " + "; ".join(problems))
    caps = doc.get("capabilities")
    if not isinstance(caps, Mapping) or not caps:
        raise ConformError(f"{path}: needs a non-empty 'capabilities' mapping")
    bindings = {c: binding_from_mapping(c, b or {}) for c, b in caps.items()}
    return Target(str(doc.get("name", path.stem)), bindings)


def _import_attr(dotted: str) -> Callable[..., Any]:
    mod, _, attr = dotted.partition(":")
    try:
        obj: Any = importlib.import_module(mod)
        for part in attr.split("."):
            obj = getattr(obj, part)
    except (ImportError, AttributeError) as exc:
        raise ConformError(f"adapter {dotted!r} cannot be imported: {exc}") from exc
    if not callable(obj):
        raise ConformError(f"adapter {dotted!r} is not callable")
    return obj


def adapter_origin(dotted: str, root: str | Path | None = None) -> str | None:
    """The file the adapter's module is loaded from (recorded in reports), or None."""
    import importlib.util
    import sys

    r = str(find_root(root))
    if r not in sys.path:
        sys.path.insert(0, r)
    mod = dotted.partition(":")[0]
    try:
        spec = importlib.util.find_spec(mod)
    except (ImportError, ValueError):
        return None
    return spec.origin if spec is not None else None


def binding_features(binding: Binding, root: str | Path | None = None) -> tuple[str, ...]:
    """The features a run of ``binding`` declares: the target file's, or for a built-in
    ``broken:<mutant>`` the mutant's own :attr:`~homelabnext.conform.core.Mutant.features`."""
    builtin = binding.builtin or ""
    if builtin != "broken" and not builtin.startswith("broken:"):
        return tuple(binding.features)
    mutants = load_module(binding.capability, root).MUTANTS
    _, _, name = (binding.builtin or "").partition(":")
    m = mutants.get(name or next(iter(mutants), ""))
    return tuple(sorted(m.features)) if m is not None else ()


def make_factory(
    binding: Binding, suite: Suite | None = None, root: str | Path | None = None
) -> Callable[[], Any]:
    """Return a zero-argument factory building a fresh subject for this binding."""
    cap = binding.capability
    if binding.builtin:
        mod = load_module(cap, root)
        if _builtin(cap, binding.builtin) == "fake":
            return mod.make_fake
        _, _, mutant = binding.builtin.partition(":")
        mutants = mod.MUTANTS
        if not mutants:
            raise ConformError(f"{cap} defines no mutants")
        name = mutant or next(iter(mutants))
        if name not in mutants:
            raise ConformError(f"{cap} has no mutant {name!r}; known: {', '.join(mutants)}")
        return mutants[name].factory
    assert binding.adapter
    r = find_root(root)
    import sys

    if str(r) not in sys.path:
        sys.path.insert(0, str(r))
    fn = _import_attr(binding.adapter)
    cfg = dict(binding.config)
    return lambda: fn(**cfg)
