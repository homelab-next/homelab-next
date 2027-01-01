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


# ---- a colon of a name or a sentence
PHRASE = (
    "correct horse battery staple the on and attackers how with river for stone of iam lamp what "
    "swordfish in old why tiger was hackers that"
)
WORDS = PHRASE.split()
KEYS = ("password", "Password", "token", "api_key", "credential", "secret", "db credentials")


def _refused(screener: Screener, text: str) -> bool:
    return bool(screener.find(text))


def test_no_passphrase_after_a_singular_key_or_a_bare_label_is_a_sentence():
    strict = Screener(types=["secret"])
    narrow = Screener(types=["secret"], code_values=True)
    rng = random.Random(2)
    n = int(os.environ.get("PROPERTY_CASES", "5000"))
    for _ in range(n):
        phrase = " ".join(rng.choice(WORDS) for _ in range(rng.randint(1, 9)))
        key = rng.choice(KEYS[:-1])
        for text in (f"the {key}: {phrase}", f"credentials: {phrase}", f"stolen secrets={phrase}"):
            assert _refused(narrow, text) == _refused(strict, text), text


def test_a_sentence_after_stolen_credentials_passes_only_by_its_first_word_and_a_small_word():
    strict = Screener(types=["secret"])
    narrow = Screener(types=["secret"], code_values=True)
    rng = random.Random(3)
    passed = 0
    for _ in range(int(os.environ.get("PROPERTY_CASES", "5000"))):
        words = [rng.choice(WORDS) for _ in range(rng.randint(3, 9))]
        text = "stolen credentials: " + " ".join(words)
        if _refused(narrow, text) or not _refused(strict, text):  # "in ...": too short a value
            continue
        passed += 1
        assert words[0] in ("attackers", "hackers", "how", "why", "what", "iam"), words
        assert len(words) >= 6, words
        assert {"the", "on", "and", "with", "for", "of", "in", "was", "that", "how", "why", "what"} & set(words[:6])  # fmt: skip
    assert passed


def test_a_value_glued_to_a_name_is_refused():
    narrow = Screener(types=["secret"], code_values=True)
    for form in (
        "TokensClearer::clearAll",
        "TokensClearer::clearAll()",
        "secretsmanager:GetSecretValue",
        "Unsecured Credentials: Private Keys",
        "Forge Web Credentials: SAML Tokens",
    ):
        for end in ("", " ", ".", "),", '"}', "\n"):
            assert not _refused(narrow, form + end), form + end
        for glued in (
            "Zq8x",
            "-Zq8x",
            "/x",
            "=x",
            "!x",
            "#x",
            ".Zq8x",
            "(x",
            "'x",
            "::x",
            "\u00e9x",
        ):
            assert _refused(narrow, form + glued), form + glued
