# SPDX-License-Identifier: Apache-2.0
"""The model store manifest: one copy of each model, pinned and hashed (docs/model-serving.md).

A store (``schemas/platform/model_store.schema.json``) lists every model the lab keeps on disk
under one root (``/srv/models`` by default), once per (source, revision, quant):

* ``format: hf``     - a Hugging Face safetensors snapshot, fetched into the hub cache layout
  ``hf/hub/models--<org>--<name>/snapshots/<revision>/`` (``HF_HOME=<root>/hf``);
* ``format: gguf``   - one GGUF model under ``gguf/<org>/<name>/``: a single ``.gguf`` file, or one
  complete split series (``<stem>-00001-of-0000M.gguf`` ... ``<stem>-0000M-of-0000M.gguf``, every
  shard listed, in one directory, the stem carrying the entry's quant), which llama-server loads
  from its first shard (:attr:`Entry.model_file`);
* ``format: export`` - a fine-tune export (a merged LoRA, written by Unsloth Studio) under
  ``exports/<run>/``, with ``layout`` ``safetensors`` or ``gguf`` and the ``base`` entry it came
  from.

Every entry names the commit it was fetched at (a 40-hex revision, never a branch such as
``main``), every file's sha256 and size, its licence and the engines that may serve it.  Its
**digest** is ``sha256:`` of the ``sha256sum``-format listing of its files (``<hex>  <path>`` lines
in path order), so ``sha256sum`` reproduces it and a role binding's ``digest`` (G-11) names
exactly one set of bytes.  A ``format: gguf`` entry may carry ``converted_from``: the id of the
``hf`` entry it was quantized from, so :func:`adapter_fits_served` can tell an adapter trained
on the hf entry from one trained on a different model, before deploy.

:func:`validate` refuses a malformed store (every problem, not the first); :func:`bindings_problems`
checks that every model-role binding resolves to a store entry an engine may serve;
:func:`adapter_fits_served` checks that an instance's LoRA adapter entries match the base it
serves (ADR-0055 decision 10); :func:`check_disk` verifies the files on disk by sha256.  Standard
library only.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

__all__ = [
    "ENGINES",
    "Entry",
    "Store",
    "StoreError",
    "StoreUnreadable",
    "adapter_fits_served",
    "bindings_problems",
    "check_disk",
    "load",
    "resolve_binding",
]

ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:[-.][a-z0-9]+)*\Z")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
REVISION_RE = re.compile(r"^[0-9a-f]{40}\Z")
RUN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
QUANT_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}\Z")
LICENSE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}\Z")
SHA_RE = re.compile(r"^[0-9a-f]{64}\Z")
FILE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*(?:/[A-Za-z0-9_][A-Za-z0-9._-]*)*\Z")
MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}\Z")
#: a shard of a split GGUF (llama.cpp's gguf-split names): <stem>-<n>-of-<total>.gguf, five digits each
SPLIT_RE = re.compile(r"^(?P<stem>.+)-(?P<n>[0-9]{5})-of-(?P<total>[0-9]{5})\.gguf\Z")
FORMATS = ("hf", "gguf", "export")
LAYOUTS = ("safetensors", "gguf")
#: engine -> the (format, layout) pairs it may serve.  vLLM serves safetensors only: its GGUF
#: path is an out-of-tree, single-file, "highly experimental" plugin, so production never runs
#: GGUF on it (ADR-0023).  llama-server serves GGUF only; Unsloth Studio loads either.
ENGINES: dict[str, frozenset[tuple[str, str]]] = {
    "vllm": frozenset({("hf", "safetensors"), ("export", "safetensors")}),
    "llama-server": frozenset({("gguf", "gguf"), ("export", "gguf")}),
    "unsloth-studio": frozenset(
        {("hf", "safetensors"), ("gguf", "gguf"), ("export", "safetensors"), ("export", "gguf")}
    ),
    # the speech server (modules/tts) loads a hub snapshot's own checkpoint files (the voice model's
    # .pth), fetched like any hf entry (hub cache layout, pinned revision, a sha256 per file); the
    # layout name is the cache's, not a claim that the files are safetensors
    "tts-server": frozenset({("hf", "safetensors")}),
    # the speech-to-text engine (modules/parley) loads a hub snapshot's converted weights, kept the
    # same way: pinned revision, a sha256 per file, read-only, never fetched at run time
    "stt-server": frozenset({("hf", "safetensors")}),
}
ENTRY_KEYS = {
    "description", "format", "layout", "quant", "source", "license", "served_model_name",
    "engines", "files", "base", "converted_from",
}  # fmt: skip


class ProblemsError(ValueError):
    """A spec breaks rules; ``problems`` lists every one (the message lists them too)."""

    def __init__(self, message: str, problems: Iterable[str] = ()):
        self.problems = list(problems)
        super().__init__(message + "".join(f"\n  - {p}" for p in self.problems))


class StoreError(ProblemsError):
    """The store manifest is malformed.  ``problems`` lists every defect found."""


class StoreUnreadable(StoreError):
    """The store manifest is not JSON: bad input, not an invalid manifest."""


@dataclass(frozen=True)
class File:
    path: str  # relative to the entry's directory
    sha256: str
    size: int


@dataclass(frozen=True)
class Entry:
    id: str
    format: str  # hf | gguf | export
    layout: str  # safetensors | gguf
    quant: str
    license: str
    served_model_name: str
    engines: tuple[str, ...]
    files: tuple[File, ...]
    repo: str = ""  # hf, gguf: org/name on the hub
    revision: str = ""  # hf, gguf: the pinned commit
    run: str = ""  # export: the training run id
    base: str = ""  # export: the store entry it was trained from
    converted_from: str = ""  # gguf only: the hf store entry this file was quantized from
    description: str = ""

    @property
    def source_key(self) -> tuple[str, str, str]:
        """What two entries must never share: (source, revision, quant)."""
        if self.format == "export":
            return (f"export:{self.run}", self.run, self.quant)
        return (self.repo, self.revision, self.quant)

    @property
    def directory(self) -> str:
        """The entry's directory, relative to the store root."""
        if self.format == "hf":
            org, name = self.repo.split("/", 1)
            return f"hf/hub/models--{org}--{name}/snapshots/{self.revision}"
        if self.format == "gguf":
            return f"gguf/{self.repo}"
        return f"exports/{self.run}"

    @property
    def listing(self) -> str:
        """The ``sha256sum`` listing of the entry's files (``<hex>  <path>`` lines, path order)."""
        return "".join(f"{f.sha256}  {f.path}\n" for f in sorted(self.files, key=lambda f: f.path))

    @property
    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.listing.encode("utf-8")).hexdigest()

    @property
    def model_file(self) -> str:
        """The file a GGUF engine is given (``-m``): the entry's one ``.gguf``, or the first shard
        of its split series (llama-server opens the other shards beside it); empty for
        safetensors."""
        if self.layout != "gguf":
            return ""
        ggufs = sorted(f.path for f in self.files if f.path.endswith(".gguf"))
        return ggufs[0] if ggufs else ""

    @property
    def size(self) -> int:
        return sum(f.size for f in self.files)

    def servable_by(self, engine: str) -> bool:
        return engine in self.engines and (self.format, self.layout) in ENGINES.get(engine, ())


@dataclass
class Store:
    root: str
    entries: dict[str, Entry]
    version: int = 1

    @classmethod
    def from_dict(cls, doc: Any) -> Store:
        problems: list[str] = []
        if not isinstance(doc, Mapping) or not isinstance(doc.get("models"), Mapping):
            raise StoreError("a model store is a mapping with a 'models' mapping")
        for k in sorted(set(doc) - {"version", "root", "models"}):
            problems.append(f"unknown key {k!r}")
        root = doc.get("root", "/srv/models")
        if (
            not isinstance(root, str)
            or not re.fullmatch(r"/[A-Za-z0-9._/-]*", root)
            or (".." in PurePosixPath(root).parts)
        ):
            problems.append("root must be an absolute path of [A-Za-z0-9._/-]")
        entries: dict[str, Entry] = {}
        for eid, raw in doc["models"].items():
            entry = _entry(str(eid), raw, problems)
            if entry is not None:
                entries[entry.id] = entry
        if not doc["models"]:
            problems.append("models: the store lists no model")
        problems += _cross_problems(entries)
        if problems:
            raise StoreError("invalid model store", problems)
        return cls(str(root).rstrip("/") or "/", entries, int(doc.get("version", 1)))

    def path_of(self, entry: Entry) -> Path:
        return Path(self.root) / entry.directory

    def to_listing(self) -> list[dict[str, Any]]:
        """One row per entry: what ``hnx models store list`` prints."""
        return [
            {
                "id": e.id,
                "format": e.format,
                "quant": e.quant,
                "served_model_name": e.served_model_name,
                "engines": list(e.engines),
                "size": e.size,
                "digest": e.digest,
                "path": str(self.path_of(e)),
            }
            for _, e in sorted(self.entries.items())
        ]


def _entry(eid: str, raw: Any, problems: list[str]) -> Entry | None:
    where = f"models.{eid}"
    if not ID_RE.match(eid):
        problems.append(f"{where}: the id must be a lowercase slug ([a-z0-9], '-' or '.')")
        return None
    if not isinstance(raw, Mapping):
        problems.append(f"{where}: must be a mapping")
        return None
    before = len(problems)
    for k in sorted(set(raw) - ENTRY_KEYS):
        problems.append(f"{where}: unknown key {k!r}")
    fmt = raw.get("format")
    if fmt not in FORMATS:
        problems.append(f"{where}: format must be one of {FORMATS}")
        return None
    layout = {"hf": "safetensors", "gguf": "gguf"}.get(fmt) or raw.get("layout")
    if fmt == "export" and layout not in LAYOUTS:
        problems.append(f"{where}: an export needs layout in {LAYOUTS}")
    elif fmt != "export" and "layout" in raw and raw["layout"] != layout:
        problems.append(f"{where}: format {fmt} is layout {layout}; drop 'layout' or match it")
    quant = raw.get("quant")
    if not isinstance(quant, str) or not QUANT_RE.match(quant):
        problems.append(f"{where}: quant must be a short lowercase name (bf16, fp8, q4_k_m)")
    lic = raw.get("license")
    if not isinstance(lic, str) or not LICENSE_RE.match(lic):
        problems.append(f"{where}: license must be an SPDX id or a short licence name")
    served = raw.get("served_model_name")
    if not isinstance(served, str) or not MODEL_ID_RE.match(served):
        problems.append(f"{where}: served_model_name must be a model id ([A-Za-z0-9._:/-])")
    engines = raw.get("engines")
    if (
        not isinstance(engines, list)
        or not engines
        or any(e not in ENGINES for e in engines)
        or len(set(engines)) != len(engines)
    ):
        problems.append(f"{where}: engines must list some of {tuple(ENGINES)}, each once")
        engines = []
    repo = revision = run = base = converted_from = ""
    src = raw.get("source")
    if fmt == "export":
        if (
            not isinstance(src, Mapping)
            or set(src) != {"run"}
            or not RUN_RE.match(str(src.get("run", "")))
        ):
            problems.append(f"{where}: an export's source is {{run: <training run id>}}")
        else:
            run = str(src["run"])
        base = str(raw.get("base", ""))
        if not ID_RE.match(base):
            problems.append(f"{where}: an export names the store entry it was trained from (base)")
    else:
        if "base" in raw:
            problems.append(f"{where}: only an export has a base")
        if not isinstance(src, Mapping) or set(src) != {"repo", "revision"}:
            problems.append(f"{where}: source is {{repo: <org>/<name>, revision: <commit>}}")
        else:
            repo, revision = str(src["repo"]), str(src["revision"])
            if not REPO_RE.match(repo) or ".." in repo:
                problems.append(f"{where}: source.repo must be <org>/<name>")
            if not REVISION_RE.match(revision):
                problems.append(
                    f"{where}: source.revision {revision!r} must be a full 40-hex commit hash, "
                    "never a branch or tag such as 'main' (a floating revision is a different "
                    "model tomorrow)"
                )
    if "converted_from" in raw:
        if fmt != "gguf":
            problems.append(f"{where}: only a gguf entry has a converted_from")
        converted_from = str(raw.get("converted_from", ""))
        if not ID_RE.match(converted_from):
            problems.append(
                f"{where}: converted_from must be a store entry id ([a-z0-9], '-' or '.')"
            )
    files = _files(where, raw.get("files"), problems)
    if layout == "gguf":
        problems += _gguf_problems(where, files, quant if isinstance(quant, str) else "")
    for e in engines:
        if layout and (fmt, layout) not in ENGINES[e]:
            problems.append(f"{where}: engine {e} cannot serve {fmt}/{layout}")
    if len(problems) > before:
        return None
    return Entry(
        id=eid,
        format=str(fmt),
        layout=str(layout),
        quant=str(quant),
        license=str(lic),
        served_model_name=str(served),
        engines=tuple(engines),
        files=tuple(files),
        repo=repo,
        revision=revision,
        run=run,
        base=base,
        converted_from=converted_from,
        description=str(raw.get("description", "")),
    )


def _gguf_problems(where: str, files: list[File], quant: str) -> list[str]:
    """A GGUF entry is one model: a single ``.gguf``, or ONE complete split series.

    A series is every shard ``<stem>-00001-of-0000M.gguf`` .. ``-0000M-of-0000M`` of one stem in
    one directory: a partial set would load a truncated model (or fail mid-load hours into a
    fetch), two stems or totals are two models (mixed quants) under one digest, and a stem that
    does not carry the entry's quant names another quant than the entry says it is."""
    ggufs = sorted(f.path for f in files if f.path.endswith(".gguf"))
    one = (
        f"{where}: a GGUF entry holds exactly one model: one single-file .gguf, or one complete "
        "split series <stem>-00001-of-0000M.gguf .. <stem>-0000M-of-0000M.gguf in one directory"
    )
    if not ggufs:
        return [one + " (it lists no .gguf)"]
    shards = {p: SPLIT_RE.match(p.rsplit("/", 1)[-1]) for p in ggufs}
    if len(ggufs) == 1 and shards[ggufs[0]] is None:
        return []
    single = [p for p, m in shards.items() if m is None]
    if single:
        return [f"{one} (single-file {', '.join(single)} beside other .gguf files)"]
    series = {
        (p.rsplit("/", 1)[0] if "/" in p else "", m["stem"], m["total"])
        for p, m in shards.items()
        if m is not None
    }
    if len(series) != 1:
        names = ", ".join(
            f"{d + '/' if d else ''}{stem}-*-of-{total}" for d, stem, total in sorted(series)
        )
        return [f"{one} (mixed quants or series: {names})"]
    ((_, stem, total),) = series
    have = sorted(int(m["n"]) for m in shards.values() if m is not None)
    want = list(range(1, int(total) + 1))
    problems: list[str] = []
    if int(total) < 1 or have != want:
        missing = sorted(set(want) - set(have))
        extra = sorted(set(have) - set(want))
        problems.append(
            f"{one} (incomplete series {stem}-*-of-{total}: "
            + "; ".join(
                part
                for part in (
                    f"missing {', '.join(f'{n:05d}' for n in missing)}" if missing else "",
                    f"out of range {', '.join(f'{n:05d}' for n in extra)}" if extra else "",
                )
                if part
            )
            + ")"
        )
    if quant and quant.casefold() not in stem.casefold():
        problems.append(
            f"{where}: the split series {stem} does not carry the entry's quant {quant!r} in its "
            "name (another quant's shards?)"
        )
    return problems


def _files(where: str, raw: Any, problems: list[str]) -> list[File]:
    if not isinstance(raw, list) or not raw:
        problems.append(f"{where}: files must list every file, with sha256 and size")
        return []
    out: list[File] = []
    for i, f in enumerate(raw):
        w = f"{where}.files[{i}]"
        if not isinstance(f, Mapping) or set(f) != {"path", "sha256", "size"}:
            problems.append(f"{w}: needs exactly path, sha256 and size")
            continue
        path, sha, size = f["path"], f["sha256"], f["size"]
        if not isinstance(path, str) or not FILE_RE.match(path) or ".." in path.split("/"):
            problems.append(f"{w}: path must be relative, without '..' ([A-Za-z0-9._-] segments)")
            continue
        if not isinstance(sha, str) or not SHA_RE.match(sha):
            problems.append(f"{w}: sha256 must be 64 lowercase hex")
            continue
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            problems.append(f"{w}: size must be a whole number of bytes")
            continue
        out.append(File(path, sha, size))
    paths = [f.path for f in out]
    for dup in sorted({p for p in paths if paths.count(p) > 1}):
        problems.append(f"{where}: file {dup} is listed twice")
    folded: dict[str, set[str]] = {}
    for p in paths:
        folded.setdefault(p.casefold(), set()).add(p)
    for same in sorted(sorted(v) for v in folded.values() if len(v) > 1):
        problems.append(
            f"{where}: files {', '.join(same)} differ only by case (one file on a case-insensitive "
            "file system or share, two listings)"
        )
    return out


def _cross_problems(entries: Mapping[str, Entry]) -> list[str]:
    problems: list[str] = []
    seen: dict[tuple[str, str, str], str] = {}
    for eid, e in sorted(entries.items()):
        other = seen.setdefault(e.source_key, eid)
        if other != eid:
            src, rev, quant = e.source_key
            problems.append(
                f"models.{eid}: same source, revision and quant as {other} ({src}@{rev[:12]} "
                f"{quant}): the store keeps one copy of each"
            )
    owner: dict[str, str] = {}
    for eid, e in sorted(entries.items()):
        for f in e.files:
            p = f"{e.directory}/{f.path}"
            if owner.setdefault(p, eid) != eid:
                problems.append(f"models.{eid}: {p} is also a file of {owner[p]}")
    for eid, e in sorted(entries.items()):
        if e.format != "export":
            continue
        if e.base not in entries:
            problems.append(f"models.{eid}: base {e.base!r} is not a store entry")
        elif e.base == eid:
            problems.append(f"models.{eid}: an export cannot be its own base")
    for eid, e in sorted(entries.items()):
        if not e.converted_from:
            continue
        if e.converted_from == eid:
            problems.append(f"models.{eid}: a gguf entry cannot be converted from itself")
        elif e.converted_from not in entries:
            problems.append(
                f"models.{eid}: converted_from {e.converted_from!r} is not a store entry"
            )
        elif entries[e.converted_from].format != "hf":
            problems.append(
                f"models.{eid}: converted_from {e.converted_from!r} is "
                f"{entries[e.converted_from].format}, must be an hf entry (the safetensors source "
                "an adapter is fine-tuned from)"
            )
    return problems


def load(path: str | Path) -> Store:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError as exc:
        raise StoreUnreadable(f"{path}: not JSON ({exc})") from None
    return Store.from_dict(doc)


# ---------------------------------------------------------------- role bindings
def resolve_binding(
    store: Store, model_id: str, *, engine: str | None = None, digest: str | None = None
) -> tuple[Entry | None, str]:
    """The one store entry a binding serves, or ``(None, why)``.

    Candidates are the entries whose ``served_model_name`` is the binding's model id and (when the
    backend's engine is known) that the engine may serve; a binding's ``digest`` narrows them to
    the entry with that digest.  Exactly one must remain."""
    cands = [e for _, e in sorted(store.entries.items()) if e.served_model_name == model_id]
    if not cands:
        return None, f"no store entry serves model id {model_id!r}"
    if engine is not None:
        cands = [e for e in cands if e.servable_by(engine)]
        if not cands:
            return None, f"no store entry for {model_id!r} may be served by {engine}"
    else:
        cands = [e for e in cands if e.engines]
    if digest is not None:
        match = [e for e in cands if e.digest == digest]
        if not match:
            have = ", ".join(f"{e.id} {e.digest[:19]}" for e in cands)
            return None, f"pinned digest {digest[:19]}... matches no store entry ({have})"
        cands = match
    if len(cands) > 1:
        return None, (
            f"{model_id!r} is ambiguous: {', '.join(e.id for e in cands)} (pin the binding's "
            "digest, or give the entries distinct served_model_name values)"
        )
    return cands[0], ""


def adapter_fits_served(
    store: Store, served_entry_id: str, adapters: Iterable[Mapping[str, Any]]
) -> list[str]:
    """Every adapter the role declared fits the served entry and the manifest.

    An adapter is a ``format: export`` store entry with ``layout: gguf`` (llama-server loads
    only gguf) whose ``base`` names the hf entry it was trained from.  A served ``format: gguf``
    entry that is a quantization of an ``hf`` entry carries ``converted_from`` naming that hf
    entry, so an adapter whose ``base`` is the hf entry also fits the gguf conversion.  The
    pair fits when ``adapter.base`` equals the served entry's id or the served entry's
    ``converted_from``; anything else is refused.

    ``adapters`` is each adapter's role-side mapping (the ``llamacpp_adapters`` setting):
    ``id`` is the operator's id named in the message, ``store_id`` is the manifest entry
    looked up, and ``run``, ``file`` and ``digest`` are what the role mounts and ExecStartPre
    will check.  Each of those three is compared with the manifest entry: a difference names
    both values; a field missing on either side is a problem too, never a pass (the role would
    otherwise load the right-named entry and the wrong bytes beside it).  The function never
    reads a model file, never contacts a server, and never guesses from names or repos."""
    problems: list[str] = []
    served = store.entries.get(served_entry_id)
    if served is None:
        return [
            f"adapters: the served entry {served_entry_id!r} is not in the store "
            "(llamacpp_model_store_id must name an entry of this manifest)"
        ]
    allowed = {served.id}
    if served.converted_from:
        allowed.add(served.converted_from)
    for i, a in enumerate(adapters):
        aid = a.get("id", f"<{i}>") if isinstance(a, Mapping) else f"<{i}>"
        store_id = a.get("store_id", "") if isinstance(a, Mapping) else ""
        where = f"adapter {aid!r} (store entry {store_id!r})"
        entry = store.entries.get(store_id) if isinstance(store_id, str) else None
        if entry is None:
            problems.append(
                f"{where}: not in the model store manifest; the served entry is {served.id!r}"
            )
            continue
        if entry.format != "export":
            problems.append(
                f"{where}: format is {entry.format!r}, must be 'export' (every adapter is a "
                f"fine-tune export whose `base` names the hf entry it was trained from); the "
                f"served entry is {served.id!r}"
            )
            continue
        if entry.layout != "gguf":
            problems.append(
                f"{where}: layout is {entry.layout!r}, must be 'gguf' (llama-server loads gguf "
                f"adapters only); the served entry is {served.id!r}"
            )
            continue
        if not entry.base:
            problems.append(
                f"{where}: its manifest entry has no `base` field; the served entry is "
                f"{served.id!r}"
            )
            continue
        if entry.base not in allowed:
            if served.converted_from:
                problems.append(
                    f"{where}: base {entry.base!r} does not match the served entry "
                    f"{served.id!r} or its converted_from {served.converted_from!r}"
                )
            else:
                problems.append(
                    f"{where}: base {entry.base!r} does not match the served entry "
                    f"{served.id!r}, which has no `converted_from` field (an adapter trained "
                    "on an hf entry fits its gguf conversion only when the gguf entry names it "
                    "in converted_from)"
                )
            continue
        # The base matches; the run, file and digest the role mounts and ExecStartPre checks
        # must match the manifest entry too, else the role would load the right-named entry
        # and the wrong bytes beside it.
        a_run = a.get("run", "") if isinstance(a, Mapping) else ""
        a_file = a.get("file", "") if isinstance(a, Mapping) else ""
        a_digest = a.get("digest", "") if isinstance(a, Mapping) else ""
        if not isinstance(a_run, str) or not a_run:
            problems.append(
                f"{where}: no 'run' to compare with the manifest entry's run {entry.run!r}"
            )
        elif a_run != entry.run:
            problems.append(
                f"{where}: run {a_run!r} does not match the manifest entry's run {entry.run!r}"
            )
        if not isinstance(a_file, str) or not a_file:
            problems.append(
                f"{where}: no 'file' to compare with the manifest entry's files "
                f"{sorted(f.path for f in entry.files)!r}"
            )
        else:
            paths = {f.path: f for f in entry.files}
            if a_file not in paths:
                problems.append(
                    f"{where}: file {a_file!r} is not in the manifest entry's files "
                    f"{sorted(paths)!r}"
                )
            else:
                want_digest = paths[a_file].sha256
                if not isinstance(a_digest, str) or not a_digest:
                    problems.append(
                        f"{where}: no 'digest' to compare with the manifest entry's sha256 "
                        f"for {a_file!r} ('sha256:{want_digest}')"
                    )
                else:
                    have = (
                        a_digest.removeprefix("sha256:")
                        if a_digest.startswith("sha256:")
                        else a_digest
                    )
                    if have != want_digest:
                        problems.append(
                            f"{where}: digest {a_digest!r} does not match the manifest entry's "
                            f"sha256 for {a_file!r} ('sha256:{want_digest}')"
                        )
    return problems


def bindings_problems(
    store: Store, table: Any, engines: Mapping[str, str] | None = None
) -> list[str]:
    """Every model-role binding resolves to a store entry an engine may serve.

    ``table`` is a :class:`homelabnext.registry.models.RoleTable`; ``engines`` maps a backend (svc
    name without the prefix) to its engine.  Without ``engines``, any listed engine will do.  A
    pinned binding's ``version``, when it looks like a commit, must be the entry's revision."""
    problems: list[str] = []
    for rname, role in sorted(table.roles.items()):
        for b in role.bindings:
            engine = (engines or {}).get(b.backend)
            if engines is not None and engine is None:
                continue  # not a store-served backend (a cloud provider, say)
            entry, why = resolve_binding(store, b.model_id, engine=engine, digest=b.digest)
            where = f"mdl:{rname} -> svc:{b.backend} {b.model_id}"
            if entry is None:
                problems.append(f"{where}: {why}")
                continue
            if (
                b.version
                and REVISION_RE.match(b.version)
                and entry.format != "export"
                and b.version != entry.revision
            ):
                problems.append(
                    f"{where}: pinned version {b.version[:12]} is not the store entry "
                    f"{entry.id}'s revision {entry.revision[:12]}"
                )
    return problems


# ---------------------------------------------------------------- on disk
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_disk(
    store: Store,
    root: str | Path | None = None,
    *,
    only: Iterable[str] | None = None,
    sizes_only: bool = False,
) -> list[str]:
    """Problems with the store's files under ``root`` (default: the manifest's root).

    Every listed file must exist (a hub-cache symlink is followed), have its size and, unless
    ``sizes_only``, its sha256.  A file may not resolve out of its place: the entry's directory
    must be itself (no symlinked directory on the way), and each listed file must resolve inside
    it or, for an ``hf`` entry, inside its repository's ``blobs/``, where the hub client keeps the
    bytes its snapshot links point at.  A link out of the store would let bytes nothing manages
    change behind a verified digest.  A regular file in an entry's directory that no entry lists is
    reported too, dotfiles included: an engine would load it, and nothing pins it (only
    ``.cache/huggingface/``, where the hub client keeps its download metadata, is skipped)."""
    base = Path(root if root is not None else store.root)
    wanted = set(only) if only is not None else set(store.entries)
    problems = [f"{u}: not a store entry" for u in sorted(wanted - set(store.entries))]
    listed: dict[str, set[str]] = {}
    for e in store.entries.values():
        listed.setdefault(e.directory, set()).update(f.path for f in e.files)
    real_base = base.resolve()
    for eid in sorted(wanted & set(store.entries)):
        e = store.entries[eid]
        d = base / e.directory
        inside = [real_base / e.directory]
        if e.format == "hf":
            inside.append((real_base / e.directory).parent.parent / "blobs")
        if d.exists() and d.resolve() != inside[0]:
            problems.append(f"{eid}: {e.directory}: resolves to {d.resolve()}, not itself")
            continue
        for f in sorted(e.files, key=lambda f: f.path):
            p = d / f.path
            where = f"{eid}: {e.directory}/{f.path}"
            if not p.is_file():
                problems.append(f"{where}: missing")
                continue
            real = p.resolve()
            if not any(real.is_relative_to(i) for i in inside):
                problems.append(
                    f"{where}: resolves to {real}, outside "
                    + ("the entry and its repository's blobs/" if e.format == "hf" else "the entry")
                )
                continue
            size = p.stat().st_size
            if size != f.size:
                problems.append(f"{where}: size {size}, manifest says {f.size}")
                continue
            if not sizes_only and _sha256(p) != f.sha256:
                problems.append(f"{where}: sha256 differs from the manifest")
        if d.is_dir():
            for p in sorted(d.rglob("*")):
                rel = p.relative_to(d).as_posix()
                if rel.split("/")[:2] == [".cache", "huggingface"]:
                    continue  # the hub client's own metadata, never loaded
                if (p.is_file() or p.is_symlink()) and rel not in listed[e.directory]:
                    problems.append(f"{eid}: {e.directory}/{rel}: not in the manifest")
    return problems
