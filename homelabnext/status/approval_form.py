# SPDX-License-Identifier: Apache-2.0
"""The proposal form on the Approvals card (``docs/status.md``, "The Approvals page"): what the
agent that filed a request said about what it asks.

The form's own words are a JSON file of fields (name, label, options, when a field is needed);
the answers stand in the front matter of the request's note.  Nothing here reads the broker and
nothing reaches a decision: the block is drawn from the note's own text, every value and every
label goes through :func:`html.escape`, and a field the note left out is said, never dropped.
The page decides the same with or without it: an exception in here is turned by ``approvals``
into one line on the card, and a note with no form gets :data:`NO_FORM`.

:func:`load` reads the labels file (at most :data:`MAX_FILE_BYTES`); :func:`fields_of` reads a
note's front matter; :func:`block` draws one note's form and :func:`unknowns` the board's list of
what the agents could not say.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable, Mapping
from typing import Any

#: bytes of a labels file that are read; a larger one is not read at all
MAX_FILE_BYTES = 256 * 1024
#: characters of a value shown before the "…"; a longer one is cut
MAX_VALUE = 600
#: the fields that stand at the top of the block, in the order they are read
TOP = ("action", "thing", "problem", "system", "undo")
#: the short verbs of the "Asks to" line, one per action the form names
VERB = {
    "create": "make new",
    "read": "only look at",
    "update": "change",
    "delete": "remove for good",
    "operate": "run or switch",
    "decide": "decide about",
}
#: the three chips of the line that says what the request touches
TOUCH = (
    ("modifies_access", "Changes access", "Access"),
    ("deletes_existing", "Deletes", "Deletes"),
    ("affects_other_systems", "Other systems", "Others"),
)  # fmt: skip
#: what a request says was denied before: the two fields that go with it
DENIED_BEFORE = "denied_before"
#: a note's own line that says the form was there but something in it went wrong
FORM_PROBLEMS = "form_problems"
#: what the card says of a note that carries no form fields at all
NO_FORM = "No form fields: written before the form."
#: what the card says when the form code fails on a note
UNREADABLE = "The form of this note could not be read."
#: what the board says when the list of unknown fields fails
UNKNOWNS_UNREADABLE = "The list of unknown fields could not be read."
#: styles for the proposal form on the Approvals page, added only when a form is set
CSS = """
.apform{margin:0;font-size:.875rem;line-height:1.25}
.fg{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.15rem 1.25rem}
.fi{overflow-wrap:anywhere;margin:0}.fi.wide{grid-column:1/-1}
.fl{color:var(--mute);margin-right:.25rem}.fl::after{content:":"}
.nf{font-style:normal;color:var(--warn);font-weight:600}
.touch{display:flex;flex-wrap:wrap;align-items:baseline;gap:.2rem .4rem}
.sys{margin-right:.6rem}.tc{border:1px solid var(--line);border-radius:.3rem;padding:0 .4rem}
.tc.yes{border-color:var(--ap-high);background:rgba(251,146,60,.14)}
.last{display:flex;flex-wrap:wrap;align-items:baseline;column-gap:1rem}
.fmore[open]{flex-basis:100%}.ap .fmore>summary{color:var(--mute)}
.fmore .fg{margin:.25rem 0 0 .9rem}
.oldform{color:var(--mute);font-size:.85rem;margin:.3rem 0 0}
.unk{margin-top:.8rem;border:1px solid var(--line);border-radius:.4rem;padding:.6rem 1rem;
font-size:.9rem}
.unk summary{cursor:pointer;font-weight:600}.unk li{margin:.3rem 0;overflow-wrap:anywhere}
.phn{display:none}
@media (max-width:40rem){.fg{grid-template-columns:1fr}.fmore .fg{margin-left:0}
.dsk{display:none}span.phn{display:inline}}
"""
#: one ``key: value`` line of a front matter block
_LINE = re.compile(r"^([a-z_][a-z0-9_]*)\s*:\s*(.*)$")
#: one list item under a key
_ITEM = re.compile(r"^\s+-\s+(.*)$")


def _e(text: Any) -> str:
    return html.escape("" if text is None else str(text), quote=True)


def _cut(text: str) -> str:
    return text if len(text) <= MAX_VALUE else text[:MAX_VALUE] + "…"


class Field:
    """One field of the form: its name in the note, the label a person reads, the words of its
    listed values, and when it is wanted (``needed_when``: only with these answers)."""

    __slots__ = ("label", "name", "needed_when", "options")

    def __init__(
        self,
        name: str,
        label: str,
        options: Mapping[str, str] | None = None,
        needed_when: Mapping[str, list[str]] | None = None,
    ) -> None:
        self.name = name
        self.label = label
        self.options = dict(options or {})
        self.needed_when = dict(needed_when or {})

    def wanted(self, fields: Mapping[str, str]) -> bool:
        """Whether this field is wanted for these answers; a field with no condition always is."""
        if self.needed_when:
            return any(_has(fields, n, v) for n, v in self.needed_when.items())
        return True


def _has(fields: Mapping[str, str], name: str, values: list[str]) -> bool:
    return fields.get(name, "").strip().casefold() in [v.casefold() for v in values]


class Form:
    """The labels file: its fields in their file order, and the words they give."""

    def __init__(self, fields: Mapping[str, Field]) -> None:
        self._fields = dict(fields)

    @property
    def fields(self) -> list[Field]:
        return list(self._fields.values())

    def __getitem__(self, name: str) -> Field:
        return self._fields[name]

    def known(self, name: str) -> bool:
        """Whether the labels file names ``name``."""
        return name in self._fields

    def label_of(self, name: str) -> str:
        """The label of ``name`` where the form knows it, else the name as it stands."""
        f = self._fields.get(name)
        return f.label if f is not None else name

    def words_of(self, name: str, value: str) -> str:
        """The form's words for a listed value of ``name``, else the value as it stands."""
        f = self._fields.get(name)
        return f.options.get(value, value) if f is not None else value

    @property
    def names(self) -> frozenset[str]:
        """The field names of the labels file, for :func:`fields_of`."""
        return frozenset(self._fields)


def _conditions(when: Any, field: str) -> dict[str, list[str]]:
    """A ``needed_when`` block as field -> values, or ``ValueError`` when not of that shape."""
    if not isinstance(when, Mapping):
        raise ValueError(f"needed_when of {field!r} is not a mapping")
    out: dict[str, list[str]] = {}
    for name, values in when.items():
        if (
            not isinstance(name, str)
            or not name.strip()
            or not isinstance(values, list)
            or not all(isinstance(v, str) for v in values)
        ):
            raise ValueError(f"needed_when of {field!r} is not lists of words")
        out[name] = list(values)
    return out


def load(path: str) -> Form:
    """The labels file at ``path`` as a :class:`Form`; ``ValueError`` with a short reason when
    there is too much to read, or it is not JSON, or not of the shape the card reads."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"the form file is larger than {MAX_FILE_BYTES} bytes")
    try:
        raw = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the form file is not UTF-8") from None
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        raise ValueError("the form file is not JSON") from None
    if not isinstance(doc, Mapping):
        raise ValueError("the form file is not an object")
    rows = doc.get("fields")
    if not isinstance(rows, list) or not rows:
        raise ValueError("the form file names no fields")
    fields: dict[str, Field] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError("a field of the form file is not an object")
        name, label = row.get("name"), row.get("label")
        if not isinstance(name, str) or not name.strip() or not isinstance(label, str):
            raise ValueError("every field of the form file needs a name and a label")
        key = name.strip()
        if key in fields:
            raise ValueError("a field name is given twice")
        if "options" in row:
            options = row["options"]
            if not isinstance(options, Mapping) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in options.items()
            ):
                raise ValueError(f"the options of {key!r} are not words")
        else:
            options = {}
        needed_when = _conditions(row["needed_when"], key) if "needed_when" in row else {}
        fields[key] = Field(key, label, options, needed_when)
    return Form(fields)


def _value(raw: str) -> str:
    """One front matter value: one in double quotes is decoded as JSON; one that cannot be
    decoded, and one that is not quoted, stands as it is."""
    text = raw.strip()
    if text[:1] == '"':
        try:
            decoded = json.loads(text)
        except (ValueError, RecursionError):
            return text
        return (decoded if isinstance(decoded, str) else str(decoded)).strip()
    return text.strip("\"'").strip()


def _front(text: str) -> list[str]:
    """The lines of a note's front matter: between the ``---`` at the start of the text (leading
    blank lines allowed) and the next ``---`` or ``...``, or, with none, to the end."""
    lines = text.replace("\r\n", "\n").split("\n")
    start = 0
    while start < len(lines) and not lines[start].strip():
        start += 1
    if start >= len(lines) or lines[start].strip() != "---":
        return []
    start += 1
    for end in range(start, len(lines)):
        if lines[end].strip() in ("---", "..."):
            return lines[start:end]
    return lines[start:]


def fields_of(text: str, known: frozenset[str] = frozenset()) -> dict[str, str] | None:
    """The simple ``key: value`` lines of a note's front matter, each value as the card shows it
    (a list item under a key is joined with ``, ``).  ``None`` when the note has none of the
    form's fields: it was written before the form.  ``known``: the labels file's field names
    (``Form.names``); a note that says ``form_problems`` carries the form even when nothing in it
    is filled in."""
    fields: dict[str, str] = {}
    key: str | None = None
    for line in _front(text or ""):
        if not line.strip():
            continue
        item = _ITEM.match(line)
        if item and key is not None:
            value = _value(item.group(1))
            fields[key] = (fields[key] + ", " if fields[key] else "") + value
            continue
        m = _LINE.match(line)
        if not m:
            key = None
            continue
        key = m.group(1)
        fields[key] = _value(m.group(2))
    if not fields:
        return None
    if FORM_PROBLEMS in fields or (known and known & fields.keys()):
        return fields
    return None  # front matter, but none of the form's: written before the form


def _words(form: Form, fields: Mapping[str, str], name: str) -> str:
    """One answer as the card shows it: ``unknown`` says what is missing (``gap_<name>``), else
    the form's words for a listed value."""
    value = _cut(fields.get(name, "").strip())
    if not value:
        return '<i class="nf">not filled in</i>'
    if value == "unknown":
        gap = _cut(fields.get("gap_" + name, "").strip())
        return '<i class="nf">unknown</i>' + (f" ({_e(gap)})" if gap else "")
    return _e(form.words_of(name, value))


def _item(label: str, value: str, cls: str = "") -> str:
    return f'<div class="fi {cls}"><span class="fl">{_e(label)}</span> {value}</div>'


def _earlier(
    form: Form, fields: Mapping[str, str], link: Callable[[str], tuple[str, str, str] | None]
) -> str:
    """The "Denied before" line: the earlier note, a link where this page has it and plain text
    where it does not, and what is new since the denial."""
    name = fields.get("known_ref", "").strip()
    found = link(name) if name else None
    if found:
        url, title, when = found
        label = f'<a href="{_e(url)}">{_e(_cut(title))}</a>' if url else _e(_cut(title))
        older = f"{label}, {_e(_cut(when))}" if when else label
    else:
        older = _words(form, fields, "known_ref")
    return f"{older}. <b>New since:</b> {_words(form, fields, 'new_evidence')}"


def block(
    form: Form,
    fields: Mapping[str, str] | None,
    link: Callable[[str], tuple[str, str, str] | None] | None = None,
) -> str:
    """One note's form as HTML, as the drawing has it: the "Denied before" line, "Asks to: …",
    what is wrong, the line with the system and the three chips, the fields not filled in, the
    way back and the folded "more".  ``link(known_ref)`` gives ``(url, title, words)`` for the
    earlier note.  ``""`` for a note with no form fields; a missing field is said, never dropped,
    and a label is shown where the field's key never is."""
    if not fields:
        return ""
    link = link or (lambda _name: None)
    said = fields.get("known") == DENIED_BEFORE
    top: list[str] = []
    if said:
        top.append(_item("Denied before", _earlier(form, fields, link)))
    action = fields.get("action", "").strip()
    asks = bool(fields.get("thing", "").strip()) and bool(action)
    if asks:
        verb = VERB.get(action, action)
        top.append(_item("Asks to", f"{_e(_cut(verb))} {_e(_cut(fields['thing'].strip()))}"))
    if fields.get("problem", "").strip():
        top.append(_item(form.label_of("problem"), _words(form, fields, "problem")))
    top.append(f'<div class="fi touch">{_touch_line(form, fields)}</div>')
    if gone := _missing(form, fields):
        top.append(f'<div class="fi nf">Not filled in: {_e(gone)}</div>')
    more, absent = _more(form, fields, asks, said)
    tail = f' <span class="nf">· not filled in: {_e(", ".join(absent))}</span>' if absent else ""
    back = _item(form.label_of("undo"), _words(form, fields, "undo")) if fields.get("undo") else ""
    return (
        f'<div class="apform">{"".join(top)}<div class="last">{back}'
        f'<details class="fmore"><summary>more{tail}</summary>'
        f'<div class="fg">{"".join(more)}</div></details></div></div>'
    )


def _touch_line(form: Form, fields: Mapping[str, str]) -> str:
    """The line with the system (when filled in) and the three chips; a chip is tinted when its
    answer is yes."""
    line = (
        f'<span class="dsk sys"><span class="fl">{_e(form.label_of("system"))}</span> '
        f"{_words(form, fields, 'system')}</span>"
        if fields.get("system", "").strip()
        else ""
    )
    chips = []
    for key, label, short in TOUCH:
        cls = " yes" if fields.get(key) == "yes" else ""
        chips.append(
            f'<span class="tc{cls}"><span class="dsk">{_e(label)}</span>'
            f'<span class="phn">{_e(short)}</span>: <b>{_words(form, fields, key)}</b></span>'
        )
    return line + "".join(chips)


def _missing(form: Form, fields: Mapping[str, str]) -> str:
    """The labels of what the note left out, in the drawing's order, as one line."""
    gone = [
        form.label_of(n)
        for n in ("action", "problem", "thing", "system", "undo")
        if not fields.get(n, "").strip()
    ]
    return ", ".join(_lower(g) for g in gone)


def _lower(label: str) -> str:
    return label[:1].lower() + label[1:]


def _more(
    form: Form, fields: Mapping[str, str], asks: bool, said: bool
) -> tuple[list[str], list[str]]:
    """``(the folded rows, the labels of what is not filled in)``: every field of the form that
    does not stand at the top of the block, and the note's own ``title``.  A field that is
    wanted for these answers and left out is said twice: in its own row and in the summary."""
    top = set(TOP) | ({"new_evidence", "known_ref"} if said else set())
    rows, absent = [], []
    for f in form.fields:
        if f.name in top:
            continue
        value = fields.get(f.name, "").strip()
        if not value and not f.wanted(fields):
            continue  # not wanted for these answers: nothing to say of it
        if not value:
            absent.append(f.label)
        rows.append(_item(f.label, _words(form, fields, f.name), "wide" if len(value) > 60 else ""))
    if not asks:  # what the note says it does, though it names no thing
        for name in ("action", "thing"):
            if fields.get(name, "").strip():
                rows.append(_item(form.label_of(name), _words(form, fields, name)))
    if fields.get("title", "").strip():
        rows.append(_item("Title of the note", _words(form, fields, "title"), "wide"))
    return rows, absent


def unknowns(form: Form, rows: Mapping[str, tuple[str, str, str]]) -> str:
    """The folded list "What the agents could not say" for the waiting cards, or ``""`` when none
    of them answered ``unknown`` to any field (the ``title`` field is never one).  ``rows`` is
    request id -> ``(note text, title, link)``; ``link`` is this page's own request for that
    note, and a title with no link stands as plain text."""
    notes: dict[tuple[str, str, str], list[str]] = {}
    names: list[str] = []
    for rid, (text, title, link) in rows.items():
        fields = fields_of(text, form.names) or {}
        for name in sorted(fields):
            if name.startswith("gap_") or name == "title" or not form.known(name):
                continue
            if fields[name].strip() != "unknown":
                continue
            label = form.label_of(name)
            if label not in names:
                names.append(label)
            gap = fields.get("gap_" + name, "").strip()
            said = _e(_cut(gap)) if gap else "nothing written about what is missing"
            notes.setdefault((rid, title, link), []).append(f"<br><b>{_e(label)}:</b> {said}")
    if not notes:
        return ""
    items = []
    for (_, title, link), lines in notes.items():
        head = f'<a href="{_e(link)}">{_e(_cut(title))}</a>' if link else _e(_cut(title))
        items.append(f"<li>{head}{''.join(lines)}</li>")
    return (
        f'<details class="unk"><summary>What the agents could not say: {_e(", ".join(names))}'
        f"</summary><ul>{''.join(items)}</ul></details>"
    )
