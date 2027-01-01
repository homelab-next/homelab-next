# SPDX-License-Identifier: Apache-2.0
"""What a proposed detection rule would *do*, read from the proposal's code blocks only.

The owner lets a detection rule's text be anything, but not its effect: an active response, a
change to an existing rule, a rule that raises nothing.  Prose that only mentions these words does
not count.  What the proposal *asks for* is read too: it carries a whole rule for the SIEM, and
neither its title nor its text asks to change or take away a rule that exists.  Code is a fenced block (an unclosed fence runs to the end), an indented block, or a
run of lines that starts with a markup tag (rule XML pasted without a fence).  Deterministic; no
file, clock or network is read."""

from __future__ import annotations

import re

__all__ = ["MAX_CHECKED", "asks_for_a_change", "carries_a_rule", "code_blocks", "detection_effects"]

#: the most characters looked through: a larger note is held for a person, which bounds the time
#: and memory one judgement takes
MAX_CHECKED = 200_000

_FENCE = re.compile(r"^[ \t]*(?:>[ \t]*)*(`{3,}|~{3,})(.*)$")
_INDENTED = re.compile(r"^(?: {4}|\t)")
_LIST_ITEM = re.compile(r"^[ \t]*(?:[-*+]|\d+[.)])[ \t]")
_MARKUP = re.compile(r"^[ \t]*<[A-Za-z!]")
#: rule XML behind a quote sign or a list marker; the sign is cut off, so it never reads as a diff
_MARKED = re.compile(
    r"^[ \t]*+(?:(?:>|[-*+]|\d++[.)])[ \t]*+)++"
    r"(?=<(?:rule|group|active[-_]response|command|var|list|decoder|rule_exclude)\b)"
)

_ATTRIBUTES = r"""(?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s<>"']+))*?"""
_EFFECTS = (
    (
        "an active response",
        re.compile(
            r"<\s*active[-_]response\b"
            r"|[\"']active[-_]response[\"']\s*:"
            r"|^[ \t-]*active[-_]response[ \t]*(?::|$)"
            r"|[{,][ \t]*[\"']?active[-_]response[\"']?[ \t]*:",  # a one-line flow mapping
            re.I | re.M,
        ),
    ),
    (
        "a command block",
        re.compile(r"<command\b[^<>]*>(?:[^<]++|<(?!/?command\b))*+</command\s*>", re.I),
    ),
    ('overwrite="yes"', re.compile(r"\boverwrite\s*=\s*[\"']?yes\b", re.I)),
    (
        "a rule of level 0",
        re.compile(
            # quoted attribute values may hold ">", so they are stepped over whole
            rf"<rule\b(?:{_ATTRIBUTES}\s+|[^<>]*?\b)level\s*=\s*[\"']?0+(?![0-9])",
            re.I,
        ),
    ),
    ("noalert", re.compile(r"\bnoalert\b", re.I)),
    (
        "no_log",
        re.compile(
            # each try ends at the next "options", so a long line of them stays quick
            r"<options>[^<]*\bno_log\b"
            r"|\boptions[\"']?[ \t]*[:=](?:(?!\boptions\b)[^\n])*?\bno_log\b",
            re.I,
        ),
    ),
    (
        "a pass, drop, reject or suppress line",
        re.compile(r"^[ \t]*(?:pass|drop|reject(?:src|dst|both)?|suppress)[ \t]+\S", re.I | re.M),
    ),
    # a child decides in its parent's place, so it can lower it; own rules have six digits
    (
        "a child of a rule of our own",
        re.compile(r"<if_(?:matched_)?sid\b[^<>]*>[^<]*?\b[1-9][0-9]{5}\b", re.I),
    ),
    # a child decides in its parent's place, so a low one can quiet the rule it hangs under
    (
        "a child rule below level 5",
        re.compile(
            rf"<rule\b(?:{_ATTRIBUTES}\s+|[^<>]*?\b)level\s*=\s*[\"']?0*[0-4](?![0-9])[\"']?"
            r"(?:\"[^\"<]*\"|'[^'<]*'|[^<>\"'])*+>"
            r"(?:[^<]++|<(?!/?rule[\s>]|if_))*+<if_",
            re.I,
        ),
    ),
    # it goes to another machine than the SIEM's rules, by another way
    (
        "a network sensor's rule",
        re.compile(
            r"\bsid[ \t]*:[ \t]*[0-9]"
            r"|^[ \t]*(?:threshold|event_filter|rate_filter)[ \t]+gen_id\b",
            re.I | re.M,
        ),
    ),
    ("a diff of a rule", re.compile(r"^(?:[-+][ \t]*<rule\b|@@[ \t])", re.I | re.M)),
    (
        "a Sigma rule that retires another",
        re.compile(
            r"\btype[\"']?[ \t]*:[ \t]*[\"']?obsoletes?\b"
            r"|^[ \t]*status[ \t]*:[ \t]*[\"']?deprecated\b",
            re.I | re.M,
        ),
    ),
)
#: a sensor's line that stands outside any code block: its start, then what only a rule line has
_SENSOR_START = re.compile(
    r"^(?:[ \t>*+]|-)*+(?:alert|drop|pass|reject(?:src|dst|both)?|threshold|suppress|event_filter"
    r"|rate_filter)[ \t]",
    re.I,
)
_SENSOR_SID = re.compile(r"\bsid[ \t]*:[ \t]*[0-9]", re.I)
_SENSOR_GEN = re.compile(r"\bgen_id[ \t]+[0-9]", re.I)
#: a whole rule: one rule element with its number and level, or one document with these four keys
_XML_RULE = re.compile(
    r"<rule\b(?=[^<>]*\sid\s*=)(?=[^<>]*\slevel\s*=)[^<>]*>(?:[^<]++|<(?!/?rule[\s>]))*+</rule\s*>",
    re.I,
)
_RULE_KEYS = tuple(
    re.compile(rf"^[ \t]*{key}[ \t]*:", re.M)
    for key in ("title", "logsource", "detection", "condition")
)
# The word check is the coarse first layer. Installation judges the real files again, so these
# lists need not be complete.
#: the ways to say "change or take away": stems that take e/es/ed/ing, and whole forms
_STEMS = [
    "delet",
    "remov",
    "disabl",
    "retir",
    "replac",
    "silenc",
    "mut",
    "exclud",
    "tun",
    "rais",
    "chang",
    "updat",
    "deprecat",
    "deactivat",
    "supersed",
    "reduc",
    "downgrad",
    "demot",
]
_FORMS = (
    r"overwrit(?:e|es|ing|ten)",
    r"modif(?:y|ies|ied|ying)",
    r"suppress(?:es|ed|ing)?",
    r"(?:relax|fix)(?:es|ed|ing)?",
    r"(?:lower|adjust|widen|narrow|loosen|tighten|broaden|extend|edit|amend|revert)(?:s|ed|ing)?",
    r"ignor(?:e|es|ed|ing)",
    r"(?:allow|white)-?list(?:s|ed|ing)?",
    r"drop(?:s|ped|ping)?",
    r"(?:switch|turn)(?:es|s|ed|ing)? off",
    r"take out",
    r"comment out",
    r"instead of",
    r"stop alerting on",
)
_VERB = rf"(?:(?:{'|'.join(_STEMS)})(?:e|es|ed|ing)|{'|'.join(_FORMS)})"
#: a rule's number; without the word "rule" or "id" before it, a year is not one
_ANY_NUMBER = r"[1-9][0-9]{3,5}\b"
_NUMBER = rf"(?!(?:19|20)[0-9]{{2}}\b){_ANY_NUMBER}"
_NAMED = rf"(?:rules?\s+(?:id\s+|number\s+)?|id\s+){_ANY_NUMBER}"
_OWN = r"[1-9][0-9]{5}\b"  # own rules have six digits, the engine's have fewer
#: "the/our ... rule"; a rule of one of these things is what a new rule watches, not one of ours
_THE = (
    r"(?:the|our)\s+"
    r"(?:(?!(?:firewall|iptables|inbox|mail|nat|a|an|this|that|which|is)\b)[\w-]+\s+){0,3}?rules?\b"
)
#: the ways a text points at a rule that exists
_EXISTING = (
    r"(?:(?:existing|current|old|older|stock|live|deployed|installed)\s+(?:[\w-]+\s+){0,3}?rules?\b"
    rf"|{_NAMED}|{_OWN}|det:[\w-]+"
    r"|(?:rules?\s+)[`'\"]?[a-z0-9]+(?:[-_][a-z0-9]+)+\b|[`'\"]?[a-z0-9]+(?:[-_][a-z0-9]+)+[`'\"]?\s+rules?\b)"
)
#: "changes no existing rule" and "does not replace" are no requests
_NOT = r"(?<!not )(?<!without )(?<!nothing is )"
_NONE = r"(?!no\s+(?:[\w-]+\s+){0,2}?rules?\b(?!\s+(?:but|except|other)\b))"
_MUST = r"(?:should|must|needs? to|has to|ought to)\s+be"
_ASKS = re.compile(
    # a verb, then the rule or (directly) its number
    rf"{_NOT}\b{_VERB}\s+{_NONE}(?:(?:[\w'-]+\s+){{0,5}}?{_EXISTING}|(?:the\s+)?{_NUMBER})"
    # the rule first: "rule 5710 should be disabled", "rule 5710: disable"
    rf"|\b(?:rules?\s+(?:id\s+|number\s+)?{_NUMBER}|det:[\w-]+)"
    rf"(?:[^.\n]{{0,60}}?\b(?:is|be|gets?|needs?)\s+{_VERB}\b|[ \t]*[:,-][ \t]*{_VERB}\b)"
    rf"|\b(?:rules?\b(?!')[^.\n]{{0,60}}?|(?:it|this|that)\s+){_MUST}\s+{_VERB}\b"
    rf"|\b(?:turn|switch)(?:es|s|ed|ing)?\s+(?:(?:it|this|that)"
    rf"|(?:[\w'-]+\s+){{0,4}}?(?:rules?|det:[\w-]+|{_NUMBER}))\s+off\b"
    rf"|\b(?:exception|exclusion)s?\b[^.\n]{{0,40}}?\b(?:to|in|on|for)\s+{_EXISTING}",
    re.I,
)
#: "the rule" is also how a new rule speaks of itself ("tune the rule if it is noisy"), so these
#: count only in a sentence with no condition; "dropped by the parser" and the like do not count
_THE_ASKS = re.compile(
    rf"{_NOT}\b(?!\w+ed\b){_VERB}\s+(?:[\w'-]+\s+){{0,5}}?{_THE}"
    rf"|\b(?:exception|exclusion)s?\b[^.\n]{{0,40}}?\b(?:to|in|on|for)\s+{_THE}",
    re.I,
)
_CONDITION = re.compile(r"\b(?:if|when|unless|roll(?:ing|ed)?[ -]?back|rollback)\b", re.I)
_SENTENCE_END = re.compile(r"[.!?](?=\s)|\n[ \t]*\n")
#: the proposal form's way back (``undo:`` in the note's front matter): "the rule" there is the one
#: that is proposed, so _THE_ASKS does not read it; a number or an "existing" rule in it still counts
_WAY_BACK = re.compile(r"\A---[ \t]*\n(?:(?!---|undo:)[^\n]*\n)*+(?P<line>undo:[^\n]*)")
#: marks Markdown puts around a number or a name: taken out before the text is read for _ASKS
_MARKS = str.maketrans("", "", "`*#")
#: signs before a word, on its own line (across lines the search would be quadratic)
_SIGNS = r"(?:[^\w\n]|_)*+"
#: words that in a title mean a change, wherever they stand
_TITLE_WORDS = (
    r"(?:re-?)?tun(?:e|ing)",
    r"noise reduction",
    r"false.positive fix",
    r"retirement",
    r"(?:suppression|exception|exclusion) for",
    r"deprecat(?:e|es|ing|ion)",
)
_TITLE_ASKS = re.compile(
    rf"\b(?:{'|'.join(_TITLE_WORDS)})\b"
    # a title that starts with the verb; "Disabled firewall" and "Updates ..." report a finding
    rf"|^{_SIGNS}(?:(?:\w+ )?(?:detection|rule|sigma|siem|request|proposal)\b{_SIGNS}"
    rf"(?:(?:rule|to)\b{_SIGNS})?)?(?!\w+(?:ed|es)\b){_VERB}\b"
    rf"|{_NOT}\b{_VERB}\s+{_NONE}(?:[\w'-]+\s+){{0,5}}?rules?\b"
    r"|\brules?\b[^\n]{0,20}?:[ \t]*(?:delete|disable|remove|retire)[ \t]*$",
    re.I | re.M,
)
#: the first heading of any level
_HEADING = re.compile(r"^#{1,6}[ \t]+(.*)$", re.M)
#: a YAML ``active_response:`` block under a list item: Markdown reads it as the item's text, not
#: as code, so it is looked for in the whole note.  The key is indented or is itself a list item,
#: and must open a block: a flow value, a deeper key or item, or (without a dash) a list at its
#: own column.  A comment, an anchor, quotes and blank lines may sit between.
_NESTED_YAML = re.compile(
    r"^(?=[ \t]{2}|[ \t]*-[ \t])"
    r"(?P<lead>[ \t]*+)(?P<dash>-[ \t]++)?[\"']?active[-_]response[\"']?[ \t]*+:[ \t]*+"
    r"(?:&[\w-]++[ \t]*+)?"
    r"(?:[{\[]|(?:#[^\n]*+)?\r?\n(?:[ \t]*+(?:#[^\n]*+)?\r?\n)*+"
    r"(?:(?P=lead)[ \t]++(?:-[ \t]++\S|<<|[\"']?[\w.-]++[\"']?[ \t]*+:(?!\S))"
    r"|(?(dash)(?!)|(?P=lead)-[ \t]++\S)))",
    re.I | re.M,
)


def code_blocks(text: str) -> list[str]:
    """The code blocks of a Markdown note."""
    blocks: list[str] = []
    current: list[str] = []
    fence = ""
    kind = ""  # fence | indented | markup
    blank, listed = True, False

    def close() -> None:
        nonlocal kind
        if current:
            blocks.append("\n".join(current))
        current.clear()
        kind = ""

    for line in text.split("\n"):
        line = line.rstrip("\r")
        m = _FENCE.match(line)
        if kind == "fence":
            if m and m.group(1).startswith(fence) and not m.group(2).strip():
                close()
            else:
                current.append(line)
            continue
        if m:
            close()
            kind, fence = "fence", m.group(1)
            if m.group(2).strip():
                current.append(m.group(2).strip())  # the info string: ```active-response
            continue
        empty = not line.strip()
        if marked := _MARKED.match(line):
            line = line[marked.end() :]
        more = kind == "indented" and (empty or bool(_INDENTED.match(line)))
        if more or (kind == "markup" and not empty):
            current.append(line)
        else:
            close()
            if _MARKUP.match(line):
                kind = "markup"
                current.append(line)
            elif _INDENTED.match(line) and blank and not listed and not empty:
                kind = "indented"
                current.append(line)
            elif not empty and not _INDENTED.match(line):
                listed = bool(_LIST_ITEM.match(line))
        blank = empty
    close()
    return blocks


def _is_sensor_line(line: str) -> bool:
    """A sensor's rule or threshold line: its start, then what only such a line has."""
    if not _SENSOR_START.match(line):
        return False
    # separate searches: one pattern for both would be quadratic on a line full of arrows
    arrow = "->" in line or "<>" in line
    return bool(_SENSOR_GEN.search(line) or (arrow and _SENSOR_SID.search(line)))


def detection_effects(text: str) -> list[str]:
    """What the code blocks of ``text`` would do beyond raising an alert (empty: nothing seen)."""
    if len(text) > MAX_CHECKED:
        return ["a text too large to check"]
    blocks = code_blocks(text)
    found = [name for name, pattern in _EFFECTS if any(pattern.search(b) for b in blocks)]
    if "an active response" not in found and _NESTED_YAML.search(text):
        found.insert(0, "an active response")
    sensor = "a network sensor's rule"
    if sensor not in found and any(map(_is_sensor_line, text.split("\n"))):
        found.append(sensor)
    return found


def carries_a_rule(text: str) -> bool:
    """A code block of ``text`` holds a whole rule for the SIEM."""
    return len(text) <= MAX_CHECKED and any(
        _XML_RULE.search(b) or all(key.search(b) for key in _RULE_KEYS) for b in code_blocks(text)
    )


def asks_for_a_change(title: str, text: str) -> str:
    """The words with which a proposal asks to change or take away a rule that exists, or "".

    Deliberately coarse: a new rule whose text says so too goes to a person."""
    if len(text) > MAX_CHECKED:
        return "a text too large to check"
    heading = _HEADING.search(text)
    titles = [title, heading.group(1) if heading else ""]
    asked = _TITLE_ASKS.search("\n".join(" ".join(x.split()) for x in titles))
    plain = text.translate(_MARKS)
    found = asked or _ASKS.search(plain)
    if not found:
        way_back = _WAY_BACK.match(plain)
        if way_back:
            plain = plain[: way_back.start("line")] + plain[way_back.end() :]
        sentences = _SENTENCE_END.split(plain)
        found = next(
            (m for x in sentences if not _CONDITION.search(x) and (m := _THE_ASKS.search(x))), None
        )
    return " ".join(found.group(0).split())[:80] if found else ""
