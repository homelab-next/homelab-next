# SPDX-License-Identifier: Apache-2.0
"""The model evidence of a swap, read from the repository rather than assembled by a caller
(docs/modules.md, "Swap record 1.2"; ``hnx modules swap-check`` and ``swap-gate``).

:func:`from_git` builds the :class:`~homelabnext.modules.swap.ModelEvidence` a swap's
``model_roles`` legs are checked against.  **Everything that vouches for the new model is read
from the base commit, never from the change being checked**:

- the role table **before** (:data:`ROLES` at the base);
- the model store (:data:`STORE`), so the new binding's entry must already be on the base;
- the evaluation reports (:data:`REPORTS` and every ``*.json`` directly in :data:`EVALS`), so the
  report for the table after the rebind, its canary entries live, must already be on the base;
- the golden suites the report is checked with (:data:`SUITES`).

Only the role table **after** comes from the working tree, read like every loader input (no
symbolic link on its path, a regular file, capped, opened without blocking): it is what the
change proposes.  So a model is vetted in one change (the store entry and the live report, both
human-approve in ``hnx modules review-tier``) and rebound in a later one; a change cannot vouch
for itself.  What this does not prove: a report's ``live`` is the claim of whoever ran it, now a
claim a code owner reviewed; and the checking code is whatever is installed (CI runs it from a
checkout of the base, job ``trusted-gates``, until 2026-11-25; now the change's own, in
``make precheck``).

A base is resolved once to a commit (``rev-parse --verify --end-of-options REV^{commit}``) and
only that sha is used: an option-like value or a tree is refused.  ``require_live`` is policy, on
unless the caller says otherwise, and never the record's.  ``--report`` files (``extra_reports``)
are a local convenience; CI never passes one.

:func:`gate` is the CI check: when the role table differs from the base's, a swap record added or
changed under :data:`SWAPS` must cover it, its legs holding against that evidence: a rebind leg
for a role both tables have, an add leg for a role only the table after has (an overlay's first
role included) and a remove leg for one only the table before has, each with the report for the
table after.

Whatever cannot be read is :class:`EvidenceError`, never a missing table read as "no change".

The paths above are the repository's (:data:`REPO`).  A private overlay keeps the same files under
``lab/`` with the same names (:data:`OVERLAY`: ``lab/model_roles.json``,
``lab/model-serving/model_store.json``, ``lab/model_roles.eval.json``, ``lab/model-evals/`` and
``lab/swaps/``), and ``hnx modules swap-gate --overlay DIR`` runs :func:`gate` over that layout with
``DIR`` as the git root.  Nothing else changes: the evidence is the base commit's, the head table
goes through :func:`read_head`, every unreadable input is :class:`EvidenceError`.  The one
difference is the golden suites: they are the installed package's
(:data:`homelabnext.golden.pins.DEFAULT_SUITES`), the same trusted code that does the checking and
that CI installs from the pinned checkout, never a file of the change. An overlay with a role of its
own (LL-637) declares a suite for it in ``lab/golden-suites/`` (``*.yml``), run beside the
installed ones and read from the base like all evidence; it cannot reuse the name of another suite.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import subprocess
import tempfile
import weakref
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from homelabnext.golden import pins as gp
from homelabnext.golden.tasks import load_suite
from homelabnext.models.store import Store, StoreError
from homelabnext.modules import loader as ld
from homelabnext.modules.swap import ModelEvidence
from homelabnext.registry.models import RoleTable, RoleTableError

__all__ = [
    "EVALS",
    "MAX_EVALS",
    "OVERLAY",
    "REPO",
    "REPORTS",
    "ROLES",
    "STORE",
    "SUITES",
    "SWAPS",
    "EvidenceError",
    "Layout",
    "changed_paths",
    "changed_records",
    "from_git",
    "gate",
    "read_base",
    "read_head",
    "resolve_base",
]

#: the role table, relative to the repository root
ROLES = "examples/model_roles.json"
#: the model store the serving roles read, relative to the repository root
STORE = "examples/model-serving/model_store.json"
#: the committed evaluation report of the role table (make models-report)
REPORTS = ("examples/model_roles.eval.json",)
#: where a vetting change commits the live report for a proposed table (make models-eval)
EVALS = "examples/model-evals"
#: the most reports read from EVALS: more is refused, never truncated
MAX_EVALS = 64
#: the golden suites a report is checked with (homelabnext.golden.pins.DEFAULT_SUITES)
SUITES = (
    "homelabnext/golden/examples/classifier_smoke.yml",
    "homelabnext/golden/examples/decision_smoke.yml",
)
#: where a change keeps the swap record that covers its role-table change (swap-gate)
SWAPS = "examples/swaps"


@dataclass(frozen=True)
class Layout:
    """Where the gate's inputs are, relative to the git root.  ``suites=None`` means the installed
    package's golden suites (and ``extra_suites``); a tuple is read from the base."""

    roles: str
    store: str
    reports: tuple[str, ...]
    evals: str
    swaps: str
    suites: tuple[str, ...] | None
    #: with ``suites=None``: a directory of further golden suites (``*.yml``), read from the base
    extra_suites: str | None = None


#: the repository's layout (the module constants above)
REPO = Layout(ROLES, STORE, REPORTS, EVALS, SWAPS, SUITES)
#: a private overlay's: the same names under ``lab/``, the suites the installed package's
OVERLAY = Layout(
    "lab/model_roles.json",
    "lab/model-serving/model_store.json",
    ("lab/model_roles.eval.json",),
    "lab/model-evals",
    "lab/swaps",
    None,
    "lab/golden-suites",
)
_RECORD_SUFFIXES = (".json", ".yml", ".yaml")
_TIMEOUT = 60
_LS_TREE = re.compile(r"^(\d{6}) (\w+) ([0-9a-f]{40,64}) +(-|\d+)\t(.*)$", re.S)


class EvidenceError(ld.LoaderError):
    """An evidence input that cannot be read (the CLI's exit 2)."""


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root), *args],
        capture_output=True,
        check=False,
        timeout=_TIMEOUT,
    )


def git_toplevel(path: Path) -> Path | None:
    """The resolved top of the git checkout ``path`` is in (``rev-parse --show-toplevel``), or None
    when it is in none."""
    r = _git(path, "rev-parse", "--show-toplevel")
    out = r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else ""
    return Path(out).resolve() if out else None


def _rel(rel: str) -> str:
    if not rel or rel.startswith("/") or ".." in PurePosixPath(rel).parts:
        raise EvidenceError(f"{rel!r}: not a path inside the repository")
    return PurePosixPath(rel).as_posix()


def resolve_base(root: Path, base: str) -> str:
    """``base`` as the sha of a commit; anything else (empty, an option, a tree, unknown) is
    :class:`EvidenceError`."""
    if not base or not base.strip():
        raise EvidenceError("--base needs a commit (an empty value would skip the check)")
    r = _git(root, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{base}^{{commit}}")
    sha = r.stdout.decode("ascii", "replace").strip()
    if r.returncode or not re.fullmatch(r"[0-9a-f]{40,64}", sha):
        raise EvidenceError(f"--base {base!r}: not a commit here")
    return sha


def _ls(root: Path, sha: str, rel: str) -> list[tuple[str, str, str, str, str]]:
    r = _git(root, "ls-tree", "-l", "-z", sha, "--", rel)
    if r.returncode:
        raise EvidenceError(f"git ls-tree {sha[:12]} failed")
    rows = []
    for row in r.stdout.decode("utf-8", "replace").split("\0"):
        if row:
            m = _LS_TREE.match(row)
            if m is None:
                raise EvidenceError(f"git ls-tree {sha[:12]}: an unexpected row")
            rows.append(m.groups())
    return rows


def _blob(root: Path, sha: str, rel: str, row: tuple[str, str, str, str, str]) -> bytes:
    mode, kind, oid, size, _ = row
    where = f"{rel} at {sha[:12]}"
    if mode == "120000":
        raise EvidenceError(f"{where}: a symbolic link")
    if kind != "blob" or mode not in ("100644", "100755"):
        raise EvidenceError(f"{where}: not a regular file")
    if int(size) > ld.MAX_BYTES:
        raise EvidenceError(f"{where}: over {ld.MAX_BYTES} bytes")
    blob = _git(root, "cat-file", "blob", oid)
    if blob.returncode or len(blob.stdout) > ld.MAX_BYTES:
        raise EvidenceError(f"{where}: cannot be read")
    return blob.stdout


def base_dirs(root: Path, base: str, rel: str) -> list[str]:
    """The names of the directories directly in ``rel`` at commit ``base`` (none when absent)."""
    sha = resolve_base(root, base)
    return [PurePosixPath(r[4]).name for r in _ls(root, sha, _rel(rel) + "/") if r[1] == "tree"]


def read_base(root: Path, base: str, rel: str, *, missing_ok: bool = False) -> bytes | None:
    """The bytes of ``rel`` at commit ``base``: a regular blob of at most ``MAX_BYTES``.  Absent
    there is :class:`EvidenceError`, or None with ``missing_ok``."""
    rel = _rel(rel)
    sha = resolve_base(root, base)
    rows = _ls(root, sha, rel)
    if len(rows) != 1 or rows[0][4] != rel:
        if missing_ok and not rows:
            return None
        raise EvidenceError(f"{rel} is not in {sha[:12]}: the evidence is the base's")
    return _blob(root, sha, rel, rows[0])


def _base_dir(
    root: Path, sha: str, rel: str, suffix: str = ".json", what: str = "reports"
) -> list[tuple[str, bytes]]:
    """Every ``*<suffix>`` directly in directory ``rel`` at ``sha`` (none when it is absent)."""
    rel = _rel(rel)
    rows = [r for r in _ls(root, sha, rel + "/") if r[4].endswith(suffix)]
    if len(rows) > MAX_EVALS:
        raise EvidenceError(f"{rel} at {sha[:12]}: over {MAX_EVALS} {what}")
    return [(r[4], _blob(root, sha, r[4], r)) for r in rows]


def read_head(root: Path, rel: str) -> bytes | None:
    """The working-tree bytes of ``rel``, or None when it is absent; a symbolic link anywhere on
    its path (the root included), or a file the loader would refuse, is :class:`EvidenceError`."""
    rel = _rel(rel)
    data = ld.read_tree_file(root, rel)
    if isinstance(data, str):
        raise EvidenceError(f"{rel}: {data}")
    return data


def _json(data: bytes, where: str) -> Any:
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise EvidenceError(f"{where}: not valid JSON ({exc.__class__.__name__})") from None


def _table(data: bytes, where: str) -> RoleTable:
    try:
        return RoleTable.from_dict(_json(data, where))
    except RoleTableError as exc:
        raise EvidenceError(f"{where}: {exc}") from None


def from_git(
    root: Path,
    base: str,
    *,
    roles: str = ROLES,
    store: str | None = STORE,
    reports: Sequence[str] = REPORTS,
    evals: str | None = EVALS,
    suites: Sequence[str] | None = SUITES,
    extra_suites: str | None = None,
    extra_reports: Sequence[Path] = (),
    require_live: bool = True,
    workdir: Path | None = None,
    today: dt.date | None = None,
) -> ModelEvidence:
    """The evidence for a swap from ``base`` to the working tree of ``root`` (see the module
    docstring).  ``store=None`` gives no store, which live evidence then refuses.  The base's
    suites are written under ``workdir`` (a private temporary directory, removed with the
    evidence, when None), since the report check reads them by path. ``today`` bounds an owner
    acceptance's date; without it none holds. With ``suites=None``,
    ``extra_suites`` names a directory of the base whose ``*.yml`` suites run beside the
    installed ones."""
    sha = resolve_base(root, base)
    old = read_base(root, sha, roles)
    before = _table(old, f"{roles} at {sha[:12]}")
    head = read_head(root, roles)
    if head is None:
        raise EvidenceError(f"{roles}: not in the working tree")
    after = _table(head, roles)
    before_rows = _json(old, f"{roles} at {sha[:12]}")["roles"]
    after_rows = _json(head, roles)["roles"]
    model_store = None
    if store is not None:
        try:
            model_store = Store.from_dict(_json(read_base(root, sha, store), f"{store} at base"))
        except StoreError as exc:
            raise EvidenceError(f"{store} at {sha[:12]}: {exc}") from None
    found = []
    for rel in reports:
        data = read_base(root, sha, rel, missing_ok=True)
        if data is not None:
            found.append(_json(data, f"{rel} at {sha[:12]}"))
    if evals is not None:
        found += [_json(data, f"{rel} at {sha[:12]}") for rel, data in _base_dir(root, sha, evals)]
    for path in extra_reports:
        if path.is_symlink():
            raise EvidenceError(f"{path}: a symbolic link")
        try:
            found.append(_json(ld.read_bytes(path, follow=False), str(path)))
        except ld.Unreadable as exc:
            raise EvidenceError(f"{path}: {exc}") from None
    suite_bytes = [(rel, read_base(root, sha, rel)) for rel in suites or ()]
    declared = []
    if suites is None and extra_suites is not None:
        declared = _base_dir(root, sha, extra_suites, ".yml", "golden suites")
        suite_bytes += declared
    owned = workdir is None
    out = Path(tempfile.mkdtemp(prefix="hnx-swap-suites-")) if owned else workdir
    suite_paths = []
    for i, (rel, data) in enumerate(suite_bytes):
        d = out / str(i)  # the base's file under its own name: the report digests both
        d.mkdir(parents=True, exist_ok=True)
        p = d / PurePosixPath(rel).name
        p.write_bytes(data)
        suite_paths.append(p)
    # suites=None: no base copy, ModelEvidence's own default (the installed golden suites)
    given = {} if suites is None else {"suites": tuple(suite_paths)}
    if declared:
        given = {"suites": (*gp.DEFAULT_SUITES, *suite_paths)}
        _refuse_shared_names(given["suites"], f"{extra_suites} at {sha[:12]}")
    ev = ModelEvidence(
        before=before,
        after=after,
        reports=found,
        store=model_store,
        require_live=require_live,
        before_rows=before_rows,
        after_rows=after_rows,
        today=today,
        **given,
    )
    if owned:
        weakref.finalize(ev, shutil.rmtree, out, True)
    return ev


def _refuse_shared_names(suites: Sequence[Path], where: str) -> None:
    """A report keys its results by suite name, so a declared suite under a shipped one's name
    would take its place."""
    try:
        names = Counter(load_suite(p).name for p in suites)
    except (OSError, ValueError, yaml.YAMLError) as exc:  # TaskError is a ValueError
        raise EvidenceError(f"{where}: {exc}") from None
    if shared := sorted(n for n, count in names.items() if count > 1):
        raise EvidenceError(f"{where}: more than one suite is named {', '.join(shared)}")


def changed_paths(root: Path, sha: str | None, spec: list[str]) -> list[str]:
    """The paths under pathspecs ``spec`` the working tree adds, changes or removes against commit
    ``sha`` (a rename is a removal and an addition), untracked ones included; with ``sha`` None
    (a root commit) every one there."""
    if sha is None:
        cmds = [("ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", *spec)]
    else:
        cmds = [
            ("diff", "--no-renames", "--name-only", "-z", sha, "--", *spec),
            ("ls-files", "--others", "--exclude-standard", "-z", "--", *spec),
        ]
    rels: set[str] = set()
    for args in cmds:
        r = _git(root, *args)
        if r.returncode:
            raise EvidenceError(f"git {args[0]} against {(sha or 'the root')[:12]} failed")
        rels |= {x for x in r.stdout.decode("utf-8", "replace").split("\0") if x}
    return sorted(rels)


def changed_records(root: Path, base: str, swaps: str = SWAPS) -> list[str]:
    """The swap records (``*.json``, ``*.yml``, ``*.yaml`` under ``swaps``, :data:`SWAPS` by
    default) the working tree adds or changes against ``base``, untracked ones included; a removed
    record covers nothing."""
    rels = changed_paths(root, resolve_base(root, base), [_rel(swaps)])
    return sorted(r for r in rels if r.endswith(_RECORD_SUFFIXES) and (root / r).exists())


def _extend_leaves_lab(record: Any, old: Any, head: Any, roles: str) -> list[str]:
    """An ``extend`` leg carries no report of its own (the role's model is already evidenced), so
    its new binding may not be one that leaves the lab: a cloud deployment is an add or a rebind,
    with its live report."""
    out: list[str] = []
    legs = record.get("model_roles", []) if isinstance(record, dict) else []
    before = (_json(old, roles) or {}).get("roles", {}) if old else {}
    after = (_json(head, roles) or {}).get("roles", {}) if head else {}
    for leg in legs if isinstance(legs, list) else ():
        if not isinstance(leg, dict) or leg.get("change") != "extend":
            continue
        role = str(leg.get("role", "")).removeprefix("mdl:")
        was = {
            tuple(b.get(k) for k in _PIN_KEYS)
            for b in (before.get(role) or {}).get("bindings", [])
            if isinstance(b, dict)
        }
        for b in (after.get(role) or {}).get("bindings", []):
            new = isinstance(b, dict) and tuple(b.get(k) for k in _PIN_KEYS) not in was
            if new and b.get("leaves_lab") is True:
                out.append(
                    f"model_roles {leg.get('role')}: the extend leg's new binding"
                    f" {b.get('backend')} leaves the lab; a deployment that leaves the lab is"
                    " an add or a rebind, with its live report"
                )
    return out


def _roles_changed(before: RoleTable, after: RoleTable) -> list[str]:
    b, a = before.pins(), after.pins()
    return sorted(r for r in set(b) | set(a) if b.get(r) != a.get(r))


#: a binding's keys that are its pin (``RoleTable.pins``): a rebind changes these, and a leg covers it
_PIN_KEYS = ("backend", "model_id", "version", "digest")


def _read_as_rules(binding: dict[str, Any]) -> dict[str, Any]:
    """The binding as :func:`~homelabnext.modules.rules.cloud_roles` reads it: ``leaves_lab``
    counts only when it is ``True``, so absent, ``false`` and any other value are the same and the
    key is dropped."""
    return {k: v for k, v in binding.items() if k != "leaves_lab" or v is True}


def _same(a: Any, b: Any) -> bool:
    """Whether two parsed documents are the same JSON, types included (``1`` is not ``true``)."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def _normalised(doc: Any) -> Any:
    """``doc`` (a role table) with every role's bindings :func:`_read_as_rules`."""
    roles = doc.get("roles") if isinstance(doc, dict) else None
    if not isinstance(roles, dict):
        return doc
    out = {}
    for name, role in roles.items():
        if isinstance(role, dict) and isinstance(role.get("bindings"), list):
            role = {
                **role,
                "bindings": [
                    _read_as_rules(b) if isinstance(b, dict) else b for b in role["bindings"]
                ],
            }
        out[name] = role
    return {**doc, "roles": out}


def _trust_view(role: Any) -> dict[str, Any]:
    """What of a role is not a pin: its own keys but ``bindings``, and the keys each binding
    carries beside the pin (``leaves_lab``, ``priority``, ...) keyed by that binding's pin, as a
    sorted multiset of (pin, extras), so a flag that moves to another binding is a change while
    the order of the bindings is not, and ``leaves_lab: false`` is the key being absent."""
    if not isinstance(role, dict):
        return {"": role}
    view = {k: v for k, v in role.items() if k != "bindings"}
    entries = []
    for b in role.get("bindings", []):
        if isinstance(b, dict) and (
            extras := {k: v for k, v in _read_as_rules(b).items() if k not in _PIN_KEYS}
        ):
            pin = [b.get(k) for k in _PIN_KEYS]
            entries.append(json.dumps({"pin": pin, "extras": extras}, sort_keys=True))
    view["bindings[]"] = sorted(entries)
    return view


def _trust_changes(old: Any, new: Any) -> dict[str, list[str]]:
    """Role -> the non-pin fields that differ between the two tables' raw documents, for each role
    both have.  ``RoleTable.pins`` holds backend, model id, version and digest only, so a change
    to ``leaves_lab`` (which ``rules.cloud_roles`` reads to require ``grants.cloud_models``),
    ``fallback`` (which it follows) or any other field is invisible to it.

    A role only the table after has (an ``add`` leg's) brings every one of its fields new, so it
    is a trust change too: its role keys but ``bindings`` (``kind``, ``fallback``, ``limits``,
    ``params``, ``tlp_ceiling``, ...) and every key its binding carries beside the pin
    (``leaves_lab``, ``provider_terms``, ...), or ``(new role)`` when it has none; a record must
    name it in ``model_role_changes`` as it would an existing role's change."""
    before = old.get("roles") if isinstance(old, dict) else None
    after = new.get("roles") if isinstance(new, dict) else None
    if not isinstance(before, dict) or not isinstance(after, dict):
        return {}
    out: dict[str, list[str]] = {}
    for name in sorted(set(before) & set(after)):
        b, a = _trust_view(before[name]), _trust_view(after[name])
        fields = [k for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)]
        if "bindings[]" in fields:
            pairs = [
                Counter(
                    (json.dumps(e["pin"]), k, json.dumps(v))
                    for e in map(json.loads, view["bindings[]"])
                    for k, v in e["extras"].items()
                )
                for view in (b, a)
            ]
            keys = sorted({k for _, k, _ in (pairs[0] - pairs[1]) + (pairs[1] - pairs[0])})
            fields = [f for f in fields if f != "bindings[]"] + [f"bindings[].{k}" for k in keys]
        if fields:
            out[name] = fields
    for name in sorted(set(after) - set(before)):
        out[name] = added_role_fields(after[name])
    return out


def added_role_fields(role: Any) -> list[str]:
    """The trust fields an added role brings (see :func:`_trust_changes`); never empty."""
    view = _trust_view(role)
    fields = sorted(k for k in view if k != "bindings[]")
    extras = sorted({k for e in map(json.loads, view.get("bindings[]", [])) for k in e["extras"]})
    return fields + [f"bindings[].{k}" for k in extras] or ["(new role)"]


#: where a role's consumers are declared: configuration files and the templates that render them
#: (module manifests, the site, gateway specs and keys, decision specs, agent profiles, golden
#: suites, conformance targets, ``capabilities.yml``, ``*.j2``), never prose, code or test fixtures
_CONSUMER_SUFFIXES = (".yml", ".yaml", ".json", ".j2", ".jinja", ".jinja2")
_NOT_CONSUMERS = ("docs/", "tests/", "schemas/", "CHANGELOG")
_NOT_CONSUMER_PARTS = ("negative", "_frozen", "node_modules")
#: the file that lists capability names, a role alias among them, one per list item
_CAPABILITIES = "capabilities.yml"


def _consumer_patterns(name: str, capabilities: bool) -> list[re.Pattern[str]]:
    """How a configuration file names role ``name``: ``mdl:<name>`` anywhere; the bare name as
    the value of a key ending in ``role`` or ``model`` (``role: x``, ``throttle_model: x``,
    ``"role": "x"``: a golden suite's role, a conformance target's model); and, in
    ``capabilities.yml``, as a list item."""
    n = re.escape(name)
    pats = [
        re.compile(rf"(?<![\w-])mdl:{n}(?![\w-])"),
        re.compile(rf"""(?im)["']?\w*(?:role|model)["']?\s*:\s*["']?{n}["']?\s*(?:[,}}#]|$)"""),
    ]
    if capabilities:
        pats.append(re.compile(rf"""(?m)^\s*-\s*["']?{n}["']?\s*(?:#.*)?$"""))
    return pats


def removed_role_consumers(
    root: Path, removed: Sequence[str], layout: Layout, roles: str | None = None
) -> list[str]:
    """A problem for every configuration file or template in the working tree that still names a
    removed role (:func:`_consumer_patterns`): a module's ``requires.model_roles``, a gateway
    key's roles, a decision spec's tier, an agent profile, the site, a golden suite's ``role``, a
    conformance target's ``model``, ``capabilities.yml``, a ``*.j2`` template.  The role table, the
    store, the reports and the swap records are the evidence, not consumers; prose (docs), code,
    tests and schema examples are not scanned, nor are the installed package's own files when the
    tree is an overlay.  A removal leaves no dangling reference, or the gate names each one."""
    if not removed:
        return []
    own = {roles or layout.roles, layout.store, *layout.reports}
    dirs = (layout.evals + "/", layout.swaps + "/")
    out = []
    r = _git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
    if r.returncode:
        raise EvidenceError("git ls-files failed: cannot look for the removed roles' consumers")
    for rel in sorted({x for x in r.stdout.decode("utf-8", "replace").split("\0") if x}):
        parts = PurePosixPath(rel).parts
        if (
            not rel.endswith(_CONSUMER_SUFFIXES)
            or rel in own
            or rel.startswith(dirs + _NOT_CONSUMERS)
            or any(p in _NOT_CONSUMER_PARTS for p in parts)
        ):
            continue
        data = ld.read_tree_file(root, rel)
        if isinstance(data, str) or data is None:
            continue  # a link, a special file or one over the cap: not a configuration file
        text = data.decode("utf-8", "replace")
        caps = PurePosixPath(rel).name == _CAPABILITIES
        out += [
            f"mdl:{name} is removed, but {rel} still names it: remove that consumer in the same "
            "change, or keep the role"
            for name in removed
            if any(p.search(text) for p in _consumer_patterns(name, caps))
        ]
    return out


def gate(
    root: Path,
    base: str,
    *,
    roles: str | None = None,
    layout: Layout = REPO,
    today: dt.date | None = None,
    used: list[dict[str, Any]] | None = None,
) -> tuple[list[str], str]:
    """(the problems, what was decided).  A role table that is the base's passes; a changed one
    needs at least one swap record added or changed under :data:`SWAPS`, and every such record
    must pass the schema and :func:`~homelabnext.modules.swap.model_role_problems` against the
    base's evidence (live required).  A role whose fields other than its pin differ
    (:func:`_trust_changes`: ``leaves_lab``, ``fallback``, ...) is covered only by a record that
    names it in ``model_role_changes`` (every name there must be such a role); a record that
    rebinds, or names, other roles covers nothing for it.  Module, site and migration checks are
    ``swap-check``'s.  ``layout`` says where the inputs are (:data:`REPO`, or :data:`OVERLAY`);
    ``roles`` overrides its role table.  ``today`` bounds an owner acceptance's date (without
    it none holds), and each acceptance a record's check used is appended to ``used``, with the
    record's path."""
    from homelabnext.modules import swap as ms

    roles = roles or layout.roles
    sha = resolve_base(root, base)
    head = read_head(root, roles)
    old = read_base(root, sha, roles, missing_ok=True)
    if head is None and old is None:
        return [], f"no {roles} at either end"
    if head is not None and old is not None:
        # compared as canonical JSON text, never with ==: in Python 1 == True and 0 == False, so a
        # leaves_lab of 1 turned into true (which the rules read as cloud) would read as unchanged
        if _same(_json(head, roles), _json(old, roles)):
            return [], f"{roles} is unchanged since {sha[:12]}"
        if _same(_normalised(_json(head, roles)), _normalised(_json(old, roles))):
            return [], f"{roles} reads the same as at {sha[:12]} (leaves_lab false is absent)"
    with tempfile.TemporaryDirectory(prefix="hnx-swap-gate-") as tmp:
        ev = from_git(
            root,
            sha,
            roles=roles,
            store=layout.store,
            reports=layout.reports,
            evals=layout.evals,
            suites=layout.suites,
            extra_suites=layout.extra_suites,
            workdir=Path(tmp),
            today=today,
        )
        trust = _trust_changes(_json(old, roles), _json(head, roles)) if old and head else {}
        changed = sorted(set(_roles_changed(ev.before, ev.after)) | set(trust))
        records = changed_records(root, sha, layout.swaps)
        detail = "".join(f"; mdl:{r} changes {', '.join(f)}" for r, f in trust.items())
        if not records:
            return [
                f"{roles} changes since {sha[:12]} (roles: {', '.join(changed) or 'none rebound'}{detail})"
                f" and no swap record under {layout.swaps}/ in this change covers it: commit the record"
                " whose model_roles legs rebind them (change: add for a role only the table after"
                " has, remove for one only the table before has), after the store entry and the"
                f" live report are on the base ({layout.store}, {layout.evals}/)"
            ], "uncovered"
        schema = ld._schema("platform", "module_swap.schema.json")
        budget = ld.Budget()
        problems: list[str] = []
        named: set[str] = set()
        for rel in records:
            if ld.path_has_symlink(root, rel):
                problems.append(f"{rel}: a symbolic link on its path")
                continue
            try:
                record = ld.load_input(root / rel, budget, unique_keys=True)
            except ld.Unreadable as exc:
                raise EvidenceError(f"{rel}: {exc}") from None
            errs = ld._errors(schema, record)
            if errs:
                problems += [f"{rel}: record: {e}" for e in errs]
                continue
            mine: list[dict[str, Any]] = []
            problems += [f"{rel}: {p}" for p in ms.model_role_problems(record, ev, used=mine)]
            if used is not None:
                used += [{**item, "record": rel} for item in mine]
            problems += [f"{rel}: {p}" for p in _extend_leaves_lab(record, old, head, roles)]
            for alias in record.get("model_role_changes", []):
                role = alias.removeprefix("mdl:")
                if role in trust:
                    named.add(role)
                else:
                    problems.append(
                        f"{rel}: model_role_changes names {alias}, whose fields other than its pin"
                        f" did not change since {sha[:12]}"
                    )
        removed = sorted(set(ev.before.roles) - set(ev.after.roles))
        problems += removed_role_consumers(root, removed, layout, roles)
        problems += [
            f"mdl:{r} changes {', '.join(f)} since {sha[:12]} and no record in this change names"
            f" it in model_role_changes (a pin-only record covers nothing for it)"
            for r, f in trust.items()
            if r not in named
        ]
        return problems, f"{len(records)} record(s) for roles {', '.join(changed) or 'none'}"
