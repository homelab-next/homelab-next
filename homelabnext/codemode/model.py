# SPDX-License-Identifier: Apache-2.0
"""What one profile's program may call: the model every Code Mode output is rendered from.

A profile sees exactly the actions the broker would admit for it, and nothing else.  Which those
are is asked of :func:`homelabnext.broker.decide` itself, one shadow-mode probe per action a
grant names (as :meth:`homelabnext.broker.service.BrokerService.actions_for` does), so the
namespaces cannot disagree with what a call gets: an action no grant of the profile names, one
above the grant's ``max_tier`` or one without a handler is never in the model, and an action
whose verdict is ``needs-approval`` is marked ``needs_approval``.  ``codemode.*`` actions are
never in it either: a program cannot start a program (the capability token's claims refuse them).

Each action becomes one :class:`Method`: its prefix (``dns`` of ``dns.lookup``) is the namespace,
the rest (``lookup``; ``a.b-c.d`` gives ``b_c_d``) the method, and its parameters are a JSON
Schema object:

* an **exec** action's ``params_schema`` from its handler document (the schema the broker
  validates the request against), with the handler's ``description`` as its summary;
* a **lane** action's parameters as the lane handler checks them
  (:mod:`homelabnext.broker.lanes`): ``{name, content}`` for a files lane (``content`` a string,
  or a JSON object or list for a ``json`` lane), ``{note, body?, slug?}`` for a records inbox.
  Its result is the lane write's ``{path, bytes, digest}``.

An exec handler may declare a ``result_schema`` (handler document 1.2): the schema of the
handler's ``output`` once decoded as JSON, rendered with the same type mapping as parameters and
held to the same text checks.  Without one its result is untyped: the runner hands a program the
handler's ``output``.

An exec handler may declare ``target`` (handler document 1.3): ``required`` or ``optional``, whether
a request for the action names the ``svc:`` target it is about (the broker hands it to the handler
as ``HNX_BROKER_TARGET``).  The method then takes a ``target`` beside its parameters (keyword-only
in Python, a property of the argument object in TypeScript), which the runtime prelude passes as
the request's target, never as a parameter.  Without it the method takes none; a lane action never
does (a lane writes for the caller, about no target).

Names: a segment that cannot be an identifier in both stub languages, or would shadow a Python
builtin the stub's annotations use (a keyword, ``delete``, ``class``, ``list``, ``str``), gets a
trailing ``_``.  Refused (:class:`CodemodeError`) rather than renamed, since a renamed parameter
would not be the one the broker checks: two actions that land on one method; a parameter name that
is not an identifier, is a keyword, is ``self``, is ``params`` while the spec admits more
parameters (``**params``), or is ``target`` on an action that takes a target; a ``required``
name the spec does not declare; a property key that is not a string; a namespace in
:data:`RESERVED_NAMESPACES` (``broker``, ``result``, a builtin), which the prelude would bind
over the program's own.  Every name the outputs carry is matched whole (a schema pattern's ``$``
also matches before a trailing newline), and every text a stub comment carries is one line with
no control, format (bidi, zero-width) or separator character and nothing that would end the
comment.
"""

from __future__ import annotations

import keyword
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from typing import Any

from homelabnext.agent.digest import digest_of
from homelabnext.broker import MemoryApprovalStore, decide
from homelabnext.broker import lanes as _lanes
from homelabnext.broker.preconditions import RECALL_STATUS_HANDLER
from homelabnext.broker.recall import RECALL_STATUS_DOC
from homelabnext.broker.records_read import READ_DOCS, RECORDS_HANDLER
from homelabnext.generators.safe import UnsafeValueError, checked

__all__ = [
    "EXCLUDED_PREFIXES",
    "LANE_RESULT",
    "RESERVED_NAMESPACES",
    "SLUG_RE",
    "CodemodeError",
    "Method",
    "ProfileModel",
    "build_models",
    "class_name",
    "doc_line",
    "identifier",
    "name_collisions",
    "split_action",
]

#: what a lane write returns (:func:`homelabnext.broker.lanes.write`)
LANE_RESULT: dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string"},
        "bytes": {"type": "integer"},
        "digest": {"type": "string"},
    },
    "required": ["bytes", "digest", "path"],
    "additionalProperties": False,
}
#: action prefixes a program never sees (a program cannot start a program)
EXCLUDED_PREFIXES = frozenset({"codemode"})
#: a profile slug (the directory of its files), matched whole
SLUG_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_ACTION_RE = re.compile(r"[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
#: the probe's fixed decision time: no approval is probed, so it only fills ``decided_at``
_PROBE_NOW = "1970-01-01T00:00:00Z"
#: TypeScript's reserved and strict-mode words, which a namespace or function may not be named
_TS_WORDS = (
    "arguments await break case catch class const continue debugger default delete do else enum "
    "eval export extends false finally for function if implements import in instanceof interface "
    "let new null package private protected public return static super switch this throw true try "
    "typeof var void while with yield"
)
TS_RESERVED = frozenset(_TS_WORDS.split())
#: the builtins a stub's annotations use: a namespace or method of that name would shadow it in
#: the stub (``list: _List`` at module level, a method ``str`` in a class body)
PY_SHADOWED = frozenset({"bool", "dict", "float", "int", "list", "str"})
#: names a namespace may not take: the runtime prelude binds every namespace as a global of the
#: program, so ``broker``, ``result`` (the program's value), ``__builtins__`` or a builtin
#: (``print``, ``open``, ``type``) as a namespace would rebind what the program relies on.  A
#: fixed list (the builtins of CPython 3.11 to 3.13, with and without ``site``), not this
#: interpreter's ``dir(builtins)``: the sandbox's Python may be another, and a test fails when the
#: running one has a builtin the list lacks, so a newer one is never silently missed
RESERVED_NAMESPACES = frozenset(
    (
        "ArithmeticError",
        "AssertionError",
        "AttributeError",
        "BaseException",
        "BaseExceptionGroup",
        "BlockingIOError",
        "BrokenPipeError",
        "BufferError",
        "BytesWarning",
        "ChildProcessError",
        "ConnectionAbortedError",
        "ConnectionError",
        "ConnectionRefusedError",
        "ConnectionResetError",
        "DeprecationWarning",
        "EOFError",
        "Ellipsis",
        "EncodingWarning",
        "EnvironmentError",
        "Exception",
        "ExceptionGroup",
        "False",
        "FileExistsError",
        "FileNotFoundError",
        "FloatingPointError",
        "FutureWarning",
        "GeneratorExit",
        "IOError",
        "ImportError",
        "ImportWarning",
        "IndentationError",
        "IndexError",
        "InterruptedError",
        "IsADirectoryError",
        "KeyError",
        "KeyboardInterrupt",
        "LookupError",
        "MemoryError",
        "ModuleNotFoundError",
        "NameError",
        "None",
        "NotADirectoryError",
        "NotImplemented",
        "NotImplementedError",
        "OSError",
        "OverflowError",
        "PendingDeprecationWarning",
        "PermissionError",
        "ProcessLookupError",
        "PythonFinalizationError",
        "RecursionError",
        "ReferenceError",
        "ResourceWarning",
        "RuntimeError",
        "RuntimeWarning",
        "StopAsyncIteration",
        "StopIteration",
        "SyntaxError",
        "SyntaxWarning",
        "SystemError",
        "SystemExit",
        "TabError",
        "TimeoutError",
        "True",
        "TypeError",
        "UnboundLocalError",
        "UnicodeDecodeError",
        "UnicodeEncodeError",
        "UnicodeError",
        "UnicodeTranslateError",
        "UnicodeWarning",
        "UserWarning",
        "ValueError",
        "Warning",
        "ZeroDivisionError",
        "_IncompleteInputError",
        "__build_class__",
        "__builtins__",
        "__debug__",
        "__doc__",
        "__import__",
        "__loader__",
        "__name__",
        "__package__",
        "__spec__",
        "abs",
        "aiter",
        "all",
        "anext",
        "any",
        "ascii",
        "bin",
        "bool",
        "breakpoint",
        "broker",
        "bytearray",
        "bytes",
        "callable",
        "chr",
        "classmethod",
        "compile",
        "complex",
        "copyright",
        "credits",
        "delattr",
        "dict",
        "dir",
        "divmod",
        "enumerate",
        "eval",
        "exec",
        "exit",
        "filter",
        "float",
        "format",
        "frozenset",
        "getattr",
        "globals",
        "hasattr",
        "hash",
        "help",
        "hex",
        "id",
        "input",
        "int",
        "isinstance",
        "issubclass",
        "iter",
        "len",
        "license",
        "list",
        "locals",
        "map",
        "max",
        "memoryview",
        "min",
        "next",
        "object",
        "oct",
        "open",
        "ord",
        "pow",
        "print",
        "property",
        "quit",
        "range",
        "repr",
        "result",
        "reversed",
        "round",
        "set",
        "setattr",
        "slice",
        "sorted",
        "staticmethod",
        "str",
        "sum",
        "super",
        "tuple",
        "type",
        "vars",
        "zip",
    )
)
#: Unicode categories refused in comment text: format (bidi, zero-width, BOM), line and
#: paragraph separators, surrogates
_BAD_CATEGORIES = frozenset({"Cf", "Zl", "Zp", "Cs"})


class CodemodeError(ValueError):
    """The manifest cannot be rendered as namespaces; ``problems`` lists every reason."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = list(problems)
        super().__init__("codemode: cannot generate:\n  - " + "\n  - ".join(self.problems))


@dataclass(frozen=True)
class Method:
    action: str  # the broker action, e.g. service.restart
    namespace: str  # service
    method: str  # restart
    tier: str
    needs_approval: bool
    kind: str  # exec | lane
    summary: str
    params: Mapping[str, Any]  # a JSON Schema object
    result: Mapping[str, Any] | None = None  # None: the action declares no result schema
    target: str | None = None  # required | optional: the call names a svc: target; None: none
    related: bool = False  # the action carries out an approved record the call may name


@dataclass(frozen=True)
class ProfileModel:
    profile: str  # profile:triage
    source: str  # the manifest's manifest_id
    methods: tuple[Method, ...] = field(default_factory=tuple)

    @property
    def slug(self) -> str:
        """The profile's directory name: its id without ``profile:``."""
        return self.profile.split(":", 1)[1]

    @property
    def namespaces(self) -> dict[str, list[Method]]:
        out: dict[str, list[Method]] = {}
        for m in self.methods:
            out.setdefault(m.namespace, []).append(m)
        return out

    @property
    def digest(self) -> str:
        """``sha256:`` of the model: every output names it, so the three files of a profile can be
        seen to come from the same model."""
        return digest_of(
            {
                "profile": self.profile,
                "source": self.source,
                # a field at its default is left out: a site without the lifecycle keeps its digest
                "methods": [
                    {k: v for k, v in asdict(m).items() if k != "related" or v}
                    for m in self.methods
                ],
            }
        )


def identifier(name: str) -> str:
    """``name`` (a slug segment) as an identifier both stub languages accept, shadowing nothing."""
    out = name.replace("-", "_")
    if keyword.iskeyword(out) or out in TS_RESERVED or out in PY_SHADOWED:
        out += "_"
    return out


def class_name(*parts: str) -> str:
    """The class a namespace renders as in ``stubs.pyi`` and the prelude (``a_b`` gives
    ``AB``; ``a--b`` gives ``AB`` too, which :func:`name_collisions` refuses)."""
    return "".join(p.capitalize() for part in parts for p in part.split("_") if p)


def name_collisions(profile: str, actions: Sequence[str]) -> list[str]:
    """Why ``actions`` cannot share one profile's outputs: two that land on one
    ``namespace.method`` (``q.b-c`` and ``q.b.c`` are both ``q.b_c``), or two namespaces whose
    classes share a name (``a-b`` and ``a--b`` are both ``_AB``).  Either would let one stub
    stand for another action.  The generator and the runner's rebuild of a prelude from an index
    both ask this, so they cannot drift apart."""
    problems: list[str] = []
    methods: dict[tuple[str, str], str] = {}
    classes: dict[str, str] = {}
    for name in actions:
        ns, meth = _split(name)
        if methods.setdefault((ns, meth), name) != name:
            problems.append(f"{name} and {methods[ns, meth]} are both {ns}.{meth}")
        cls = "_" + class_name(ns)
        if classes.setdefault(cls, ns) != ns:
            problems.append(f"{profile}: namespaces {ns} and {classes[cls]} both render as {cls}")
    return list(dict.fromkeys(problems))


def split_action(action: str) -> tuple[str, str]:
    """(namespace, method) of an action name, as every output names it."""
    return _split(action)


def _split(action: str) -> tuple[str, str]:
    head, *rest = action.split(".")
    return identifier(head), "_".join(identifier(p) for p in rest)


def _lane_params(lane: _lanes.Lane) -> dict[str, Any]:
    if _lanes.takes_ack(lane):
        which = "which recall; absent, the oldest you owe an ack"
        return {
            "type": "object",
            "properties": {
                "recall": {"type": "string", "description": which},
                "body": {"type": "string", "description": "the ack's Markdown body"},
            },
            "additionalProperties": False,
        }
    if lane.kind == "records" and lane.transitions:
        note = _lane_params(replace(lane, transitions=())) if lane.note_types else None
        text = {"type": "string"}
        events = {
            "type": "object",
            "properties": {
                "record": {**text, "description": f"the file name of a note in {lane.dir}/"},
                "event": {"enum": list(lane.transitions)},
                "note": text,
                "evidence": text,
                "verdict": text,
                "time_to_detect_s": {"type": ["integer", "null"]},
                "outcome": text,
                "expected_revision": text,
            },
            "required": ["record", "event"],
            "additionalProperties": False,
        }
        return {"anyOf": [note, events]} if note else events
    if lane.record_dir:
        return {
            "type": "object",
            "properties": {
                "note": {
                    "type": "object",
                    "description": "records note frontmatter: title, risk, rollback, ...; type one "
                    f"of {', '.join(lane.note_types)}; requesting_agent is bound to the caller",
                },
                "body": {"type": "string", "description": "the note's Markdown body"},
                "slug": {"type": "string", "description": "the file name's slug"},
            },
            "required": ["note"],
            "additionalProperties": False,
        }
    content: dict[str, Any] = (
        {"type": "string"} if lane.format == "text" else {"type": ["object", "array"]}
    )
    content["description"] = f"{lane.format}, at most {lane.max_bytes} bytes" + (
        "" if lane.overwrite else "; an existing file is never replaced"
    )
    return {
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "pattern": lane.filename_pattern,
                "description": "the file name",
            },
            "content": content,
        },
        "required": ["content", "name"],
        "additionalProperties": False,
    }


def _lane_summary(lane: _lanes.Lane) -> str:
    if _lanes.takes_ack(lane):
        return f"Acknowledge an active recall (lane {lane.name})."
    if lane.record_dir:
        kinds = " or ".join(lane.note_types)
        if not kinds:
            return f"Append an event to a record in {lane.record_dir}/ (lane {lane.name})."
        where = "inbox" if lane.record_dir == "inbox" else f"{lane.record_dir}/"
        return f"File a {kinds} note into the records {where} (lane {lane.name})."
    whose = "your own" if lane.per_actor else "the shared"
    return f"Write a {lane.format} file into {whose} {lane.name} lane."


def _granted(manifest: Mapping[str, Any], profile: str) -> list[tuple[str, bool]]:
    """(action, needs approval) for each action ``decide`` admits for ``profile``, sorted."""
    view = dict(manifest, mode="shadow")
    store = MemoryApprovalStore()
    names = sorted({a for g in manifest["grants"] if g["profile"] == profile for a in g["actions"]})
    out = []
    for name in names:
        if name.split(".", 1)[0] in EXCLUDED_PREFIXES:
            continue
        probe = {"request_id": "req-probe", "action": name, "actor": profile, "params": {}}
        verdict = decide(view, probe, None, now=_PROBE_NOW, store=store)["verdict"]
        if verdict in ("allow", "needs-approval"):
            out.append((name, verdict == "needs-approval"))
    return out


def doc_line(where: str, text: str) -> tuple[str, list[str]]:
    """``text`` as one line of a stub comment or docstring, or a problem.  A backslash is fine
    (the Python docstrings are raw); ``*/`` and ``\"\"\"`` would end the comment."""
    try:
        line = checked(text, where)
    except UnsafeValueError:
        return "", [f"{where}: holds a control character; it must be one line"]
    odd = next((c for c in line if unicodedata.category(c) in _BAD_CATEGORIES), None)
    if odd is not None:
        return "", [f"{where}: holds U+{ord(odd):04X} ({unicodedata.category(odd)})"]
    bad = [s for s in ("*/", '"""') if s in line]
    if bad:
        return "", [f"{where}: holds {bad[0]!r}, which would end a stub comment"]
    return line, []


def _text_problems(where: str, value: Any) -> list[str]:
    """:func:`doc_line` over every string key and value anywhere in ``value``: the index carries
    the whole schema (a nested ``title``, a ``default``, an ``enum`` value, a key), and any of it
    may reach a stub comment or a reader of ``codemode_describe``."""
    if isinstance(value, str):
        return doc_line(where, value)[1]
    out = []
    if isinstance(value, Mapping):
        for k, v in value.items():
            bad = doc_line(f"{where}: a key", k)[1] if isinstance(k, str) else []
            out += bad
            here = f"{where}.{k}" if isinstance(k, str) and not bad else f"{where}.<key>"
            out += _text_problems(here, v)
    elif isinstance(value, list | tuple):
        for i, v in enumerate(value):
            out += _text_problems(f"{where}[{i}]", v)
    return out


def _schema_problems(where: str, schema: Any, *, texts: bool = True) -> list[str]:
    """Shape problems of a (nested) schema the renderers would trip on or render wrongly, and
    (``texts``, at the root) a refused character in any string it holds."""
    if not isinstance(schema, Mapping):
        return []
    out = _text_problems(where, schema) if texts else []
    props = schema.get("properties", {})
    if not isinstance(props, Mapping):
        return [f"{where}: properties is not an object"]
    keys = [k for k in props if isinstance(k, str)]
    out += [f"{where}: a property key is not a string" for k in props if not isinstance(k, str)]
    required = schema.get("required", [])
    if not isinstance(required, list) or not all(isinstance(r, str) for r in required):
        out.append(f"{where}: required is not a list of names")
    else:
        out += [
            f"{where}: required names {r!r}, which it does not declare"
            for r in required
            if r not in keys
        ]
    for k in keys:
        out += _schema_problems(f"{where}.{k}", props[k], texts=False)
    for key in ("items", "additionalProperties"):
        out += _schema_problems(f"{where}[{key}]", schema.get(key), texts=False)
    for key in ("oneOf", "anyOf"):
        for i, alt in enumerate(schema.get(key) or []):
            out += _schema_problems(f"{where}[{key}][{i}]", alt, texts=False)
    return out


def _param_problems(
    action: str, schema: Mapping[str, Any], target: str | None = None, related: bool = False
) -> list[str]:
    problems = _schema_problems(f"{action}: params", schema)
    if problems:
        return problems
    props = schema.get("properties", {})
    open_ = schema.get("additionalProperties", True) is not False
    for name in props:
        if not _IDENT.fullmatch(name) or keyword.iskeyword(name):
            problems.append(
                f"{action}: parameter {name!r} is not an identifier (the stubs take it by name)"
            )
        elif (
            name == "self"
            or (name == "params" and open_)
            or (name == "target" and target)
            or (name == "related" and related)
        ):
            problems.append(f"{action}: parameter {name!r} clashes with the stub's own {name}")
    return problems


def _name_problems(manifest: Mapping[str, Any], profile: str, names: Sequence[str]) -> list[str]:
    """Every name the outputs carry, matched whole: a schema pattern's ``$`` lets a trailing
    newline through, and these names reach paths and stub source."""
    out = []
    if not isinstance(manifest.get("manifest_id"), str) or not SLUG_RE.fullmatch(
        manifest["manifest_id"]
    ):
        out.append("manifest_id: not a slug")
    slug = profile.split(":", 1)[1] if profile.startswith("profile:") else ""
    if not SLUG_RE.fullmatch(slug):
        out.append(f"grants: profile {profile!r} is not profile:<slug>")
    out += [
        f"grants of {profile}: {n!r} is not an action name"
        for n in names
        if not _ACTION_RE.fullmatch(n)
    ]
    return out


def build_models(
    manifest: Mapping[str, Any], handler_docs: Sequence[Mapping[str, Any]]
) -> list[ProfileModel]:
    """One :class:`ProfileModel` per profile the manifest grants actions to, sorted by profile.

    ``manifest`` and ``handler_docs`` are what :func:`homelabnext.broker.service.load_manifest`
    returns (validated).  Raises :class:`CodemodeError` listing every problem."""
    docs = {d["action"]: d for d in handler_docs}
    lanes = {ld["name"]: _lanes.Lane.from_doc(ld) for ld in manifest.get("lanes", [])}
    entries = {a["action"]: a for a in manifest["actions"]}
    problems: list[str] = []
    models = []
    for profile in sorted({g["profile"] for g in manifest["grants"]}):
        granted = _granted(manifest, profile)
        bad_names = _name_problems(manifest, profile, [n for n, _ in granted])
        if bad_names:
            problems += bad_names
            continue
        methods: list[Method] = []
        problems += name_collisions(profile, [n for n, _ in granted])
        for name, needs in granted:
            entry = entries[name]
            ns, meth = _split(name)
            if ns in RESERVED_NAMESPACES:
                problems.append(
                    f"{name}: its namespace {ns!r} would rebind the program's own {ns} "
                    "(broker, result and Python's builtins are reserved)"
                )
                continue
            target = None
            if entry.get("lane"):
                lane = lanes[entry["lane"]]
                kind, params, result = "lane", _lane_params(lane), LANE_RESULT
                text = _lane_summary(lane)
            else:
                doc = docs.get(name)
                if entry["handler"] == RECORDS_HANDLER:
                    doc = READ_DOCS.get(name)
                elif entry["handler"] == RECALL_STATUS_HANDLER:
                    doc = RECALL_STATUS_DOC
                if doc is None:
                    problems.append(f"{name}: no handler document declares its params_schema")
                    continue
                kind, params, result = "exec", doc["params_schema"], doc.get("result_schema")
                text, target = doc["description"], doc.get("target")
            summary, bad = doc_line(f"{name}: description", text)
            related = bool((entry.get("requires") or {}).get("approved_record"))
            bad += _param_problems(name, params, target, related)
            if kind == "exec" and result is not None:
                bad += _text_problems(f"{name}: result", result)
                if _schema_problems(f"{name}: result", result, texts=False):
                    result = None  # not renderable faithfully: the method's result is untyped
            problems += bad
            if not bad:
                methods.append(
                    Method(
                        name,
                        ns,
                        meth,
                        entry["tier"],
                        needs,
                        kind,
                        summary,
                        params,
                        result,
                        target,
                        related,
                    )
                )
        models.append(ProfileModel(profile, manifest["manifest_id"], tuple(methods)))
    if problems:
        raise CodemodeError(problems)
    return models
