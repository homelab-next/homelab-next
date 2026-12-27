# SPDX-License-Identifier: Apache-2.0
"""``code_values`` against random passwords: it refuses whenever the strict rule does, unless the
value is exactly one of the allowed forms.  ``PROPERTY_CASES`` sets the number of passwords."""

from __future__ import annotations

import os
import random
import re
import string

from homelabnext.agent.screen import Screener

CHARS = string.ascii_letters + string.digits + "()[]{}%$!.,;:_-"
PIECES = [*"()[].,;%$x1", "password", "Password", "self", "str", "None", "process", "env", "get"]
TYPE = r"(?:string|String|str|int|bytes|bool|None|null|nil|undefined|True|False)"
ID = r"[A-Za-z_]\w*"
VAR = r"[A-Z_][A-Z0-9_]*"
ARG = r"[A-Za-z_]+(?:\.[A-Za-z_]+)*"


def _form(key: str) -> re.Pattern[str]:
    """The forms such a password can take (no quote, no space), written again here so the rule is
    not its own judge.  ``$NAME`` is not listed: the strict rule passes it already."""
    return re.compile(
        rf"(?:{TYPE}|Optional\[{TYPE}\]|process\.env\.{VAR}|%{VAR}%|(?:{ID}\.)*{key}"
        rf"|{ID}(?:\.{ID})*\((?:{ARG}(?:,{ARG})*)?\))[;,]?",
        re.A,
    )


def test_no_random_password_is_taken_for_code():
    n = int(os.environ.get("PROPERTY_CASES", "5000"))
    strict = Screener(types=["secret"])
    narrow = Screener(types=["secret"], code_values=True)
    rng = random.Random(1)
    refused = passed = 0
    for i in range(n):
        want = rng.randint(8, 40)
        pw = ""
        # half plain noise, half made of the pieces code is made of
        while len(pw) < want:
            pw += rng.choice(CHARS if i % 2 == 0 else PIECES)
        pw = pw[:40]
        for key, sep, end in (
            ("password", "=", ""),
            ("PASSWORD", ": ", ""),
            ("Password", "=", ";"),
        ):
            text = key + sep + pw + end
            was = len(strict.find(text))
            if not was:
                continue
            refused += 1
            if len(narrow.find(text)) < was:
                passed += 1
                assert _form(key).fullmatch(pw), f"passed, and no form: {text!r}"
    print(f"{n} passwords, {refused} texts the strict rule refuses, {passed} of them a form")
