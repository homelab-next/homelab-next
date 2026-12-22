# SPDX-License-Identifier: Apache-2.0
"""Wazuh-style XML backend: the Sigma lane's compiler to the engine's rule XML (ADR-0006).

Expressible subset: a conjunction of selections, each with ONE alternative,
optionally negated (single-field selections only). Anything else raises
``UnsupportedConstruct`` - author a native rule with a stated reason.
The logical id is preserved as an XML comment; the engine number comes only
from ``Target.det_map`` (the generated map), never from the rule file.

With logsource bindings (``Target.logsources``, from ``mappings/<backend>.yml``), each rule chains
from its logsource's engine base (``parent``: one ``if_sid``, ``if_group`` or ``decoded_as``; a
multi-valued ``if_sid`` beside a field condition matches nothing on the engine, so it is refused)
and reads only the binding's field names. A binding field written ``raw:<template>`` is matched on
the event's raw line through the rule's one ``<regex type="pcre2">``: ``<template>`` is a PCRE2
fragment with one ``{}`` standing for the value (``raw:"id\\.resp_h":"{}"`` for a JSON key), for a
value the decoder keeps only in a static field the engine will not match by pattern. A rule whose
logsource no binding names is not expressible for that target. This is what the deploy compiles
and loads; the engine's own rule tester proves it (``run --engine``).

The engine's Windows decoder stores ``win.eventdata.*`` escaped (every backslash doubled, a double
quote as backslash-quote), so on those fields a literal backslash compiles to ``\\\\{1,2}`` (a run
of n > 1, as in a UNC path, to ``\\\\{2n}``) and a quote to ``\\\\?"``, in every modifier and in
exclusions. Other fields compile as written.

The engine's XML reader decodes no entity, in a rule or in a Windows event: an atomic group
written ``(?&gt;`` makes analysisd refuse the whole bundle, and the event channel hands a rule
the event's own escapes (``&gt;``) where JSON and text sources carry the character. So a literal
``<``, ``>`` or ``&`` compiles to a group that takes both (``(?:\\x3c|\\x26lt;)``), with no ``<`` or
``&`` written in the rule; one inside a character class, and what needs a written ``<`` (a
lookbehind, a ``<name>`` group), is not expressible. Every written pattern is compiled with the
host's libpcre2 where it has one, so what the engine's regex library would refuse is refused
here.

Case-insensitivity is a scoped group, ``(?i:...)``, never a bare ``(?i)``: an alternation of
bare-flag patterns is refused by Python's ``re`` and only works in PCRE2 by its looser rule.
:meth:`WazuhStubBackend.evaluate` runs a compiled rule against an event, as the engine reads
it (every ``field`` must be present and match, a ``negate`` field must be present and not
match), so the fixture runner proves the compiled form fires where the rule does.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import functools
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from .. import attack
from ..adapters import (
    Artifact,
    Binding,
    MissingEngineId,
    Target,
    UnsupportedConstruct,
    register,
    select_binding,
)
from ..sigma import Matcher, Rule, _lookup

_LEVEL = {"informational": 3, "low": 5, "medium": 8, "high": 12, "critical": 15}

#: the engine's Windows event decoder keeps these fields escaped: a backslash of the source value
#: is stored as two, a double quote as backslash-quote
STORED_PREFIX = "win.eventdata."
_QUOTE = r'\\?"'


def _backslashes(n: int, exact: bool) -> str:
    """``n`` literal backslashes in a row on a stored field. One also takes the written form. A
    longer run (a UNC path) on a field known to be stored takes the stored form only: one source
    backslash is stored as two, so ``{n,2n}`` would match a local path. ``exact`` is False where
    the engine's name for the field is not known, and both forms are taken."""
    if n == 1:
        return r"\\{1,2}"
    return rf"\\{{{2 * n}}}" if exact else rf"\\{{{n},{2 * n}}}"


def _class_end(pattern: str, start: int) -> int:
    """The index after the character class that opens at ``start``."""
    i = start + 1
    if pattern[i : i + 1] == "^":
        i += 1
    if pattern[i : i + 1] == "]":
        i += 1
    while i < len(pattern) and pattern[i] != "]":
        i += 2 if pattern[i] == "\\" else 1
    return i + 1


def _stored_re(pattern: str, exact: bool) -> str:
    """A rule's own ``|re`` value rewritten for a stored field: each literal backslash or double
    quote, alone or in a character class, also matches its stored form. The groups are atomic, so
    a quantified one cannot split a run of backslashes in exponentially many ways. Other
    spellings of a backslash (``\\x5c``, ``.``) are not rewritten: the stored-form fixture run
    catches them."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            nxt = pattern[i + 1 : i + 2]
            if nxt == "\\":
                n = 1
                while pattern[i + 2 * n : i + 2 * n + 2] == r"\\":
                    n += 1
                # a quantifier belongs to the last one of the run
                if n > 1 and pattern[i + 2 * n : i + 2 * n + 1] in ("*", "+", "?", "{"):
                    n -= 1
                out.append(f"(?>{_backslashes(n, exact)})")
                i += 2 * n
                continue
            out.append(f"(?>{_QUOTE})" if nxt == '"' else c + nxt)
            i += 2
        elif c == '"':
            out.append(f"(?>{_QUOTE})")
            i += 1
        elif c == "[":
            end = _class_end(pattern, i)
            body = pattern[i:end]
            # the class's own escapes, so ``\\s`` is not read as a backslash
            tokens = re.findall(r"\\.|.", body[1:-1], re.DOTALL)
            pairs = []
            if not body.startswith("[^"):
                if r"\\" in tokens:
                    pairs.append(r"\\{2}")
                if '"' in tokens or r"\"" in tokens:
                    pairs.append(r'\\"')
            out.append(f"(?>{'|'.join([*pairs, body])})" if pairs else body)
            i = end
        else:
            out.append(c)
            i += 1
    rewritten = "".join(out)
    try:
        re.compile(rewritten)
    except re.error as exc:
        raise UnsupportedConstruct(
            f"'re' value {pattern!r} cannot be rewritten for a stored Windows field: {exc}"
        ) from exc
    return rewritten


@functools.cache
def _pcre2():
    """The host's PCRE2 library, or None: the check below is then left to the engine."""
    name = ctypes.util.find_library("pcre2-8")
    if name is None:
        return None
    lib = ctypes.CDLL(name)
    lib.pcre2_compile_8.restype = ctypes.c_void_p
    lib.pcre2_compile_8.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
    ]
    lib.pcre2_code_free_8.argtypes = [ctypes.c_void_p]
    lib.pcre2_get_error_message_8.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t]
    return lib


def _pcre2_error(pattern: str) -> str | None:
    """Why PCRE2 refuses ``pattern``, or None."""
    lib = _pcre2()
    if lib is None:
        return None
    data = pattern.encode()
    code, offset = ctypes.c_int(), ctypes.c_size_t()
    compiled = lib.pcre2_compile_8(
        data, len(data), 0, ctypes.byref(code), ctypes.byref(offset), None
    )
    if compiled:
        lib.pcre2_code_free_8(compiled)
        return None
    message = ctypes.create_string_buffer(256)
    lib.pcre2_get_error_message_8(code.value, message, len(message))
    return f"{message.value.decode()} at offset {offset.value}"


#: one character class, an opening that holds ``<`` or ``>``, a numbered character, one escape, or
#: one character
_WRITTEN_TOKEN = re.compile(
    r"\[\^?\]?(?:\[:\w+:\]|\\.|[^\]\\])*\]|\(\?P?<|\(\?>|\\x3[cCeE]|\\x26"
    r"|\\[xo]\{[0-9a-fA-F]+\}|\\[0-7]{3}|\\.|.",
    re.DOTALL,
)
_IN_CLASS = re.compile(r"\\x3[cCeE]|\\x26|\\[xo]\{[0-9a-fA-F]+\}|\\[0-7]{3}|\\.|.", re.DOTALL)
#: ``<``, ``>`` and ``&`` by number: a spelling the rewrite does not take, so it is refused
_NUMBERED = re.compile(r"\\x\{0*(?:3[cCeE]|26)\}|\\o\{0*(?:74|76|46)\}|\\(?:074|076|046)\Z")
#: a literal that a Windows event holds as an entity and every other source as itself
_BOTH_FORMS = {
    spelling: form
    for spellings, form in (
        (("<", r"\<", r"\x3c"), r"(?:\x3c|\x26lt;)"),
        ((">", r"\>", r"\x3e"), r"(?:\x3e|\x26gt;)"),
        # atomic, and never the start of ``&lt;`` or ``&gt;``: what follows ``&`` in a pattern must
        # not be read out of an entity
        (("&", r"\&", r"\x26"), r"(?>\x26(?:amp;|(?!lt;|gt;)))"),
    )
    for spelling in (*spellings, *(s.replace("c", "C").replace("e", "E") for s in spellings))
}


def _written(pattern: str) -> str:
    """``pattern`` as the text of a rule's XML element, which the engine reads verbatim."""
    out = []
    for token in _WRITTEN_TOKEN.findall(pattern):
        if token.startswith(("(?<", "(?P<")):
            raise UnsupportedConstruct(
                f"a lookbehind or a <name> group needs '<', which the engine's XML reader cannot "
                f"hold: {pattern!r}"
            )
        if _NUMBERED.match(token):
            raise UnsupportedConstruct(
                f"write '<', '>' and '&' as themselves, not by another number: {pattern!r}"
            )
        inside = token[1:-1] if len(token) > 1 and token.startswith("[") else ""
        if any(t in _BOTH_FORMS or _NUMBERED.match(t) for t in _IN_CLASS.findall(inside)):
            raise UnsupportedConstruct(
                f"a character class cannot hold '<', '>' or '&' (a Windows event stores them as "
                f"entities); write an alternation: {pattern!r}"
            )
        out.append(_BOTH_FORMS.get(token, token))
    text = "".join(out)
    error = _pcre2_error(text)
    if error:
        raise UnsupportedConstruct(f"PCRE2 refuses {text!r}: {error}")
    return text


def _literal(text: str, stored: str | None, wild: dict[str, str]) -> str:
    """A plain value as a pattern; ``stored`` is None, ``exact`` or ``lenient``."""
    out = []
    for run in re.findall(r"\\+|.", text, re.DOTALL):
        if stored and run[0] == "\\":
            out.append(_backslashes(len(run), stored == "exact"))
        elif stored and run == '"':
            out.append(_QUOTE)
        else:
            out.append("".join(wild.get(c) or re.escape(c) for c in run))
    return "".join(out)


def _rx(m: Matcher, value, stored: str | None = None) -> str:
    text = str(value)
    if m.op == "re":
        return _stored_re(text, stored == "exact") if stored else text
    v = _literal(text, stored, {"*": ".*", "?": "."} if m.op == "equals" else {})
    if m.op == "equals":
        return f"(?i:^{v}$)"
    if m.op == "contains":
        return f"(?i:{v})"
    if m.op == "startswith":
        return f"(?i:^{v})"
    return f"(?i:{v}$)"  # endswith


_PARENTS = {
    "if_sid": re.compile(r"^[0-9]{1,6}\Z"),
    "if_group": re.compile(r"^[A-Za-z0-9_-]{1,64}\Z"),
    "decoded_as": re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z"),
}
RAW = "raw:"


def _parent_elem(b: Binding) -> str:
    ((kind, value),) = b.parent.items()
    if kind not in _PARENTS or not _PARENTS[kind].match(str(value)):
        raise UnsupportedConstruct(
            f"binding {b.name!r}: parent must be one if_sid number, if_group or decoded_as name"
        )
    return f"<{kind}>{escape(str(value))}</{kind}>"


def _raw_alt(m: Matcher, value) -> str:
    """One value as a fragment inside a raw-line template (it stays inside a JSON string)."""
    text = str(value)
    if '"' in text or "\\" in text:
        raise UnsupportedConstruct("a raw-line value cannot hold a quote or a backslash")
    v = re.escape(text)
    if m.op == "equals":
        body = v.replace(chr(92) + "*", '[^"]*').replace(chr(92) + "?", '[^"]')
    elif m.op == "contains":
        body = f'[^"]*{v}[^"]*'
    elif m.op == "startswith":
        body = f'{v}[^"]*'
    elif m.op == "endswith":
        body = f'[^"]*{v}'
    else:
        raise UnsupportedConstruct("a raw-line field takes equals, contains, startswith, endswith")
    return f"(?i:{body})"


def _raw_elem(m: Matcher, template: str, negate: bool) -> str:
    if template.count("{}") != 1:
        raise UnsupportedConstruct("a raw-line template holds exactly one {}")
    if m.match_all and len(m.values) > 1:
        raise UnsupportedConstruct("'all' on a raw-line field needs a native rule")
    alts = [_raw_alt(m, v) for v in m.values]
    pat = template.replace("{}", alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")")
    neg = ' negate="yes"' if negate else ""
    return f'<regex type="pcre2"{neg}>{_written(pat)}</regex>'


def _field_elems(
    m: Matcher, tgt: Target, negate: bool, binding: Binding | None = None, windows: bool = False
) -> list[str]:
    if m.field is None or m.op == "null":
        raise UnsupportedConstruct("keyword / null matchers need a native rule")
    if binding is not None:
        if m.field not in binding.fields:
            raise UnsupportedConstruct(
                f"field {m.field!r} has no engine name in binding {binding.name!r}"
            )
        name = binding.fields[m.field]
        if name.startswith(RAW):
            return [_raw_elem(m, name[len(RAW) :], negate)]
    else:
        name = tgt.field_mapping.get(m.field, m.field)
    neg = ' negate="yes"' if negate else ""
    # without a binding the engine's name is not known: a Windows rule takes both forms
    stored = "lenient" if binding is None and windows else None
    if name.startswith(STORED_PREFIX):
        stored = "exact"
    pats = [_rx(m, v, stored) for v in m.values]
    if m.match_all and len(pats) > 1:
        if negate:
            raise UnsupportedConstruct("negated 'all' needs a native rule")
        return [f'<field name={quoteattr(name)} type="pcre2">{_written(p)}</field>' for p in pats]
    pat = pats[0] if len(pats) == 1 else "|".join(f"(?:{p})" for p in pats)
    return [f'<field name={quoteattr(name)} type="pcre2"{neg}>{_written(pat)}</field>']


def _terms(ast: tuple) -> list[tuple[str, bool]]:
    k = ast[0]
    if k == "sel":
        return [(ast[1], False)]
    if k == "not" and ast[1][0] == "sel":
        return [(ast[1][1], True)]
    if k == "and":
        return [t for a in ast[1] for t in _terms(a)]
    raise UnsupportedConstruct("condition is not a conjunction of (negated) selections")


class WazuhStubBackend:
    """The XML backend (the class keeps its historical name: callers import it).
    ``known_ids_snapshot`` is the default snapshot path RELATIVE to the
    detections root; callers can also set an absolute path or ``None``. ``known_technique_ids``
    loads the snapshot lazily and caches the frozen set so repeated calls are free.
    """

    name = "wazuh"
    known_ids_snapshot: Path | str | None = Path("attack_snapshots/wazuh.yml")

    def __init__(self, known_ids_snapshot: Path | str | None = None):
        if known_ids_snapshot is not None:
            self.known_ids_snapshot = known_ids_snapshot
        # Cache is keyed on the resolved snapshot path so a module-registered singleton can be
        # driven against several roots in a test suite without one call's cached result leaking
        # into another's.
        self._cache: dict[Path, frozenset[str]] = {}

    def known_technique_ids(self, root: Path | str | None = None) -> frozenset[str]:
        """Return the engine's known ATT&CK ids. ``root`` is the detections root the backend's
        relative snapshot path resolves against; absolute snapshot paths ignore it.

        An empty set is returned when the snapshot file does not exist - the caller then
        reads that as "the engine has not advertised a known set", which is distinguishable
        from "the engine advertised an empty set" at the type level by the snapshot's own
        schema (which refuses an empty id list).
        """
        if self.known_ids_snapshot is None:
            return frozenset()
        path = Path(self.known_ids_snapshot)
        if not path.is_absolute() and root is not None:
            path = Path(root) / path
        resolved = path.resolve() if path.exists() else path
        cached = self._cache.get(resolved)
        if cached is not None:
            return cached
        if not path.exists():
            return frozenset()
        snap = attack.load_snapshot(path)
        self._cache[resolved] = snap.technique_ids
        return snap.technique_ids

    def compile(self, rule: Rule, target: Target) -> Artifact:
        if rule.det_id not in target.det_map:
            raise MissingEngineId(rule.det_id)
        num = target.det_map[rule.det_id]
        binding = None
        if target.logsources:
            binding = select_binding(target.logsources, rule.logsource)
            if binding is None:
                raise UnsupportedConstruct(
                    f"no engine binding for logsource {dict(sorted(rule.logsource.items()))}"
                )
        windows = str(rule.logsource.get("product", "")).lower() == "windows"
        fields: list[str] = []
        for sel, neg in _terms(rule.condition):
            alts = rule.selections[sel]
            if len(alts) != 1:
                raise UnsupportedConstruct(f"selection {sel!r} is an OR of maps")
            if neg and len(alts[0]) != 1:
                raise UnsupportedConstruct(f"negated selection {sel!r} has several fields")
            for m in alts[0]:
                try:
                    fields += _field_elems(m, target, neg, binding, windows)
                except UnsupportedConstruct as exc:
                    raise UnsupportedConstruct(f"{rule.det_id}, selection {sel!r}: {exc}") from exc
        if sum(f.startswith("<regex") for f in fields) > 1:
            # the engine keeps one <regex> per rule: a second would silently replace the first
            raise UnsupportedConstruct("more than one raw-line condition in one rule")
        if binding is not None:
            parent = _parent_elem(binding)
        else:
            parent = f"<if_group>{escape(target.options.get('if_group', 'hnx_generic'))}</if_group>"
        lines = [
            f"<!-- {rule.det_id} -->",
            f'<rule id="{num}" level="{_LEVEL[rule.level]}">',
            f"  {parent}",
        ]
        lines += [f"  {f}" for f in fields]
        lines.append(f"  <description>{escape(rule.title)}</description>")
        techs = rule.attack_techniques
        if techs:
            lines.append("  <mitre>" + "".join(f"<id>{t}</id>" for t in techs) + "</mitre>")
        lines.append("</rule>")
        return Artifact(rule.det_id, self.name, "application/xml", "\n".join(lines) + "\n")

    @staticmethod
    def evaluate(artifact: Artifact, event: dict) -> bool:
        """Whether the compiled rule matches ``event`` (field names as the artefact names them).

        Each ``field`` holds only when the event has the field and the pattern matches one of
        its values; a ``negate="yes"`` field holds only when the field is present and the
        pattern matches none of them, since the engine skips a rule whose field is missing.
        Patterns run under Python's ``re``, which agrees with PCRE2 on what this backend emits
        (escaped literals, ``.*``, anchors, scoped ``(?i:...)``); a rule's own ``|re`` value is
        the one place they could differ.
        """
        rule = ET.fromstring(artifact.content)
        if rule.find("regex") is not None:
            # a raw-line condition reads the engine's input line, which a fixture event does not
            # carry: the engine fixtures through the engine's own tester prove it (run --engine)
            raise UnsupportedConstruct("a raw-line condition is evaluated by the engine only")
        for f in rule.findall("field"):
            values = [v for v in _lookup(event, f.get("name", "")) if v is not None]
            if not values:
                return False
            hit = any(re.search(f.text or "", str(v), re.DOTALL) for v in values)
            if hit == (f.get("negate") == "yes"):
                return False
        return True

    @staticmethod
    def bundle(artifacts: list[Artifact]) -> str:
        body = "\n".join(a.content.rstrip("\n") for a in artifacts)
        indented = "\n".join("  " + ln if ln else ln for ln in body.splitlines())
        return f'<group name="homelabnext,">\n{indented}\n</group>\n'


register(WazuhStubBackend())
