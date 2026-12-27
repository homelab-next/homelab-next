#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: prompt-egress-vectors
#   kind: check
#   purpose: Write the shared test vectors of the prompt check and the gateway's folding table, or fail when they, this table and the rule disagree.
#   owner: maintainers
#   trigger: [make:gates]
#   inputs: the vector table in this file; conformance/fixtures/prompt_egress_vectors.json; homelabnext.prompt_egress; Python's Unicode tables
#   outputs: the vectors file and orchestrator/internal/promptegress/fold.json (--write); one line per disagreement (--check)
#   input_args: [--file]
#   exit:
#     "0": written, or the file, the table and the rule agree
#     "1": they disagree
#     "2": usage error
"""The vectors every implementation of the prompt check must pass (ADR-0061 decision 6).

    python tools/prompt_egress_vectors.py --write    # after changing the table below
    python tools/prompt_egress_vectors.py --check

A vector's prompt is its ``parts`` joined (UTF-8), or the bytes of its ``hex``. ``settings`` are
the check's settings (the defaults where not given; the mode is ``enforce``). ``verdict`` and
``classes`` (the class names found) are what the check must answer. ``class`` names the class the
vector is about. Anything shaped like a key, a token or an internal address is stored in parts and
never whole, so that no secret scan meets it. Every value is made up.

The expected answers are written by hand here: ``--write`` refuses a table the rule disagrees with,
so a changed rule is seen and not copied into the file.
"""

from __future__ import annotations

import argparse
import json
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from homelabnext import prompt_egress as pe  # noqa: E402

FIXTURE = ROOT / "conformance" / "fixtures" / "prompt_egress_vectors.json"
#: the gateway's copy of the tables the screener folds text with (Go has no NFKC of its own)
FOLD = ROOT / "orchestrator" / "internal" / "promptegress" / "fold.json"


def _v(
    cls: str,
    name: str,
    refused: bool,
    prompt: list[str] | bytes,
    found: tuple[str, ...] = (),
    **settings,
) -> dict:
    out: dict = {"name": name, "class": cls}
    if isinstance(prompt, bytes):
        out["hex"] = prompt.hex()
    else:
        out["parts"] = prompt
    if settings:
        out["settings"] = settings
    out["verdict"] = pe.REFUSED if refused else pe.ALLOWED
    out["classes"] = sorted(found or (cls,)) if refused else []
    return out


_B64 = "MIIEowIBAAKCAQEA" * 4
_LOG = "2025-03-01T10:00:0{}Z host-a sshd[10{}]: connection closed\n"


def _logs(n: int) -> list[str]:
    return [_LOG.format(i, i) for i in range(n)]


VECTORS = (
    _v(
        "private-key",
        "a PEM private key",
        True,
        [
            "-----BEGIN ",
            "RSA PRIVATE",
            " KEY-----\n",
            _B64,
            "\n-----END ",
            "RSA PRIVATE",
            " KEY-----\n",
        ],
    ),
    _v("private-key", "talk about private keys", False, ["Rotate the private key every year.\n"]),
    _v(
        "jwt",
        "a signed web token",
        True,
        [
            "got eyJhbGci",
            "OiJIUzI1NiJ9",
            ".eyJzdWIi",
            "OiJ0ZXN0LXVzZXIifQ",
            ".c2lnbmF0dXJl",
            "LXZhbHVlLWhlcmU\n",
        ],
    ),
    _v(
        "jwt",
        "a base64 header alone",
        False,
        ["The header eyJhbGci", "OiJIUzI1NiJ9 names HS256.\n"],
    ),
    _v(
        "token",
        "a code host token",
        True,
        ["use gh", "p_", "Ab1Cd2Ef3Gh4", "Ij5Kl6Mn7Op8", "Qr9St0Uv1Wx2\n"],
    ),
    _v(
        "token",
        "the prefix alone",
        False,
        ["Tokens of this host start with gh", "p_ and are long.\n"],
    ),
    _v("secret", "a keyed password", True, ["db_", "password", "=", "Zq8", "xK2mVp9Lr4Tn\n"]),
    _v("secret", "a password named without a value", False, ["Change the password often.\n"]),
    _v(
        "denylist",
        "a term of the site's list",
        True,
        ["Notes on amber-orchard for Monday.\n"],
        denylist=["amber-orchard"],
    ),
    _v(
        "denylist",
        "no term of the site's list",
        False,
        ["Notes on the amber light in the orchard.\n"],
        denylist=["amber-orchard"],
    ),
    _v("private-address", "a private IPv4 address", True, ["seen at 10", ".20", ".30", ".40\n"]),
    _v("private-address", "a loopback address", True, ["listening on 127", ".0", ".0", ".1\n"]),
    _v("private-address", "a unique local IPv6 address", True, ["peer fd00", "::", "1234\n"]),
    _v(
        "private-address",
        "documentation addresses",
        False,
        ["C2 at 198.51", ".100.7 and 203.0", ".113.9, then 2001:db8", "::1.\n"],
    ),
    _v(
        "raw-log",
        "log lines past the share",
        True,
        _logs(6),
    ),
    _v("raw-log", "a few quoted log lines in prose", False, [*_logs(2), *["Prose.\n"] * 6]),
    _v("unscannable", "not UTF-8", True, b"\xff\xfe\x00"),
    _v("unscannable", "one byte over the bound", True, ["abcdefghi"], max_bytes=8),
    _v("unscannable", "exactly the bound", False, ["abcdefgh"], max_bytes=8),
    _v("unscannable", "UTF-8 beyond ASCII", False, ["caf\u00e9 \u2014 \u6771\u4eac\n"]),
    # where the two languages' regular expressions, Unicode tables and decoders differ
    _v("unscannable", "a surrogate written as bytes", True, b"a\xed\xa0\x80b"),
    _v("secret", "a dotless i in the key word", True, ["ap\u0131_key=", "Zq8xK2mVp9Lr4Tn\n"]),
    _v("secret", "a long s in the key word", True, ["pa\u017f\u017fword: ", "Zq8xK2mVp9\n"]),
    _v("secret", "a Kelvin sign in the key word", True, ["to\u212aen=", "Zq8xK2mVp9\n"]),
    _v("secret", "no-break spaces round the sign", True, ["password\u00a0=\u00a0", "Zq8xK2mVp9\n"]),
    _v("secret", "a vertical tab after the key", True, ["pass", "word:\u000b", "Zq8xK2mVp9\n"]),
    _v(
        "secret",
        "a full-width key and sign",
        True,
        ["\uff50\uff41\uff53\uff53word\uff1d", "Zq8xK2mVp9\n"],
    ),
    _v("secret", "a quoted value with spaces", True, ['db_password = "', 'two words here"\n']),
    _v(
        "secret",
        "a quoted value inside encoded text",
        True,
        ['{\\"pass', 'word\\": \\"', 'ab cd\\"}\n'],
    ),
    _v(
        "secret",
        "a key with no value but its length",
        False,
        ["password_len", "gth=12 max_tok", "ens=4096\n"],
    ),
    _v(
        "secret",
        "a placeholder value",
        False,
        ["password=${DB_PASSWORD} token=<token> api_key=null\n"],
    ),
    _v("secret", "a word that only contains pass", False, ["bypass=enabled compass: north\n"]),
    _v("secret", "a password flag", True, ["run --pass", "word 'open sesame' now\n"]),
    _v(
        "secret", "a password in a URL", True, ["redis://:", "Zq8xK2mVp9", "@cache.example.com/0\n"]
    ),
    _v("secret", "a cookie header", True, ["Cookie: sid=", "Zq8xK2mVp9\n"]),
    _v("secret", "a password said in prose", True, ["the password is ", "Zq8xK2mVp9.\n"]),
    _v(
        "secret", "prose about a changed password", False, ["the password was changed yesterday.\n"]
    ),
    _v("secret", "an escape that stays literal", False, ["pass\\u0077ord=", "Zq8xK2mVp9\n"]),
    _v(
        "token",
        "a token cut by a zero-width space",
        True,
        ["gh", "p_Ab1Cd2Ef3Gh4Ij5Kl6", "\u200b", "Mn7Op8Qr9St0Uv1Wx2\n"],
    ),
    _v(
        "token",
        "a token glued to a letter of another script",
        True,
        ["\u7528\u6237AK", "IAQ7WXM3RT5YKP2NBV\u5df2\n"],
    ),
    _v("token", "an authorization header", True, ["Authorization: Bear", "er abc.def-ghi\n"]),
    _v(
        "token",
        "a token given as a password is a token only",
        True,
        ["password=gh", "p_Ab1Cd2Ef3Gh4Ij", "5Kl6Mn7Op8Qr9St0Uv1Wx2\n"],
    ),
    _v(
        "denylist",
        "a term in another case and with other separators",
        True,
        ["see Amber_Orchard today\n"],
        denylist=["amber-orchard"],
    ),
    _v(
        "denylist",
        "a term inside a longer word",
        False,
        ["the hamberorchards grow\n"],
        denylist=["amber-orchard"],
    ),
    _v("denylist", "a term outside ASCII", True, ["CAF\u00c9 NORD\n"], denylist=["caf\u00e9 nord"]),
    _v("denylist", "a term with a dotted capital I", True, ["m\u0130rage\n"], denylist=["mirage"]),
    _v(
        "denylist",
        "a regex term over non-ASCII digits and spaces",
        True,
        ["unit\u3000\u0664\u0662\n"],
        denylist=["re:unit\\s\\d{2}"],
    ),
    _v(
        "denylist",
        "a regex term that does not match",
        False,
        ["unit seven\n"],
        denylist=["re:unit\\s\\d{2}"],
    ),
    _v(
        "private-address",
        "a full-width address",
        True,
        ["host \uff11\uff10.20", ".30.40\n"],
    ),
    _v(
        "private-address",
        "an address beside one that folds into a public one",
        True,
        ["10", ".0.0.1 and \u00b2::", "1\n"],
    ),
    _v("private-address", "an address after a superscript digit", True, ["\u00b210", ".0.0.1\n"]),
    _v(
        "secret",
        "a colon that is the value said in prose",
        True,
        ["the password is : ", "-----x, y\n"],
    ),
    # code after "key=" is not a secret: a type or empty value, an expression, the key's own word
    _v(
        "secret",
        "type annotations",
        False,
        [
            "def f(pass",
            "word: str, to",
            "ken: int) -> None:\n    api_",
            "key: Optional[str] = None\n",
        ],
    ),
    _v("secret", "a union type and an empty default", False, ["pass", "word: str | None = None\n"]),
    _v("secret", "a type name run on into more", True, ["pass", "word=None1\n"]),
    _v("secret", "a type with a literal default", True, ["pass", "word: str = 'open sesame'\n"]),
    _v("secret", "a type with a bare default", True, ["pass", "word: str = hunter2\n"]),
    _v("secret", "a bare word after the key", True, ["pass", "word = hunter2\n"]),
    _v(
        "secret",
        "calls and lookups",
        False,
        ["api_", 'key = os.environ["API_KEY"]\nto', 'ken = response.json()["access_token"]\n'],
    ),
    _v("secret", "a call with a literal in it", True, ["to", 'ken = SecretStr("hunter2")\n']),
    _v("secret", "a lookup with a literal default", True, ["pass", 'word = get("PW", "s3cret")\n']),
    _v("secret", "a keyed literal inside a call", True, ["login(pass", 'word="hunter2")\n']),
    _v(
        "secret",
        "an annotated call with a literal default",
        True,
        ["pass", 'word: Union[str] = "abc"\n'],
    ),
    _v(
        "secret",
        "environment references",
        False,
        ["to", "ken = process.env.API_TOKEN;\npass", "word=%DB_PASS%\nsec", "ret=${APP_SECRET}\n"],
    ),
    _v("secret", "a percent sign that names no variable", True, ["pass", "word=%DB_PASS\n"]),
    _v(
        "secret",
        "the key's own word",
        False,
        ["self.pass", "word = pass", "word\nto", "ken=config.to", "ken,\n"],
    ),
    _v("secret", "another word than the key's", True, ["self.pass", "word = passw0rd\n"]),
    _v("secret", "a quoted word that is the key's", True, ["pass", 'word = "password"\n']),
    _v(
        "token",
        "a bearer token after an expression",
        True,
        ["Bear", "er ", "Zq8xK2mVp9Lr4TnAbC\n"],
    ),
    _v(
        "token",
        "a token shape stays a token inside a call",
        True,
        ["to", "ken = wrap(AK", "IAABCDEFGHIJKLMNOP)\n"],
    ),
    _v(
        "private-address",
        "an IPv4 address inside IPv6",
        True,
        ["from ::ff", "ff:192", ".168.1", ".9\n"],
    ),
    _v("private-address", "a link-local IPv6 address", True, ["on fe80", "::1%eth0\n"]),
    _v(
        "private-address",
        "a version number",
        False,
        ["version 10", ".2.3", ".4 and v10", ".0.0.1\n"],
    ),
    _v(
        "private-address",
        "padded octets and names with colons",
        False,
        ["10", ".01.02.03 Foo::Bar dead::beef\n"],
    ),
    _v(
        "private-address",
        "an address the site allows",
        False,
        ["peer 127", ".0.0", ".1\n"],
        allow=[".".join(("127", "0", "0", "1"))],
    ),
    _v(
        "raw-log",
        "syslog lines with non-ASCII digits and spaces",
        True,
        ["Mar\u00a0\u0661 10:00:00 host-a sshd closed\n"] * 6,
    ),
    _v(
        "raw-log",
        "lines dense in key=value",
        True,
        ['a=1 b=2 c="x y" d=4\n'] * 6,
    ),
    _v("raw-log", "JSON lines with a time", True, ['{"ts": 1, "m": "x"}\r\n'] * 6),
    _v("raw-log", "three pairs a line", False, ["a=1 b=2 c=3\n"] * 6),
    _v(
        "raw-log",
        "a key glued to a letter outside ASCII is no pair",
        False,
        ["\u00e9a=1 \u00e9b=2 \u00e9c=3 \u00e9d=4\n"] * 6,
    ),
)


def prompt_of(vector: dict) -> bytes:
    if "hex" in vector:
        return bytes.fromhex(vector["hex"])
    return "".join(vector["parts"]).encode("utf-8")


def answers(vector: dict) -> tuple[str, list[str]]:
    """What the rule says of one vector: the verdict and the class names."""
    got = pe.check(prompt_of(vector), pe.Settings.from_mapping(vector.get("settings", {})))
    return got.verdict, sorted(got.classes)


def disagreements(vectors) -> list[str]:
    out = []
    for vector in vectors:
        verdict, classes = answers(vector)
        if (verdict, classes) != (vector["verdict"], sorted(vector["classes"])):
            out.append(
                f"{vector['name']}: recorded {vector['verdict']} {vector['classes']}, "
                f"the rule says {verdict} {classes}"
            )
    return out


def render() -> str:
    doc = {
        "generated_by": "tools/prompt_egress_vectors.py",
        "rule_version": pe.RULE_VERSION,
        "vectors": list(VECTORS),
    }
    return json.dumps(doc, indent=2) + "\n"


def fold_table() -> dict:
    """The format characters (dropped) and every other non-ASCII character NFKC changes, from
    this Python's Unicode tables."""
    ranges: list[list[int]] = []
    nfkc: dict[str, str] = {}
    for code in range(0x80, sys.maxunicode + 1):
        char = chr(code)
        category = unicodedata.category(char)
        if category == "Cf":
            if ranges and ranges[-1][1] == code - 1:
                ranges[-1][1] = code
            else:
                ranges.append([code, code])
        elif category != "Cs" and (to := unicodedata.normalize("NFKC", char)) != char:
            nfkc[f"{code:x}"] = to
    return {"unidata_version": unicodedata.unidata_version, "format": ranges, "nfkc": nfkc}


def fold_problems(path: Path) -> list[str]:
    """The committed table must agree with this Python's: whole with the same Unicode version,
    else on every character this Python folds that the table also names (Unicode only adds)."""
    try:
        have = json.loads(path.read_text(encoding="utf-8"))
        want = fold_table()
        if have["unidata_version"] == want["unidata_version"]:
            same = have == want
        else:
            same = all(have["nfkc"].get(k, v) == v for k, v in want["nfkc"].items())
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return [f"{path.name} cannot be read ({type(exc).__name__})"]
    return [] if same else [f"{path.name} is not this Python's table: run with --write"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    how = ap.add_mutually_exclusive_group(required=True)
    how.add_argument("--write", action="store_true", help="write the vectors file and the table")
    how.add_argument("--check", action="store_true", help="fail when anything disagrees")
    ap.add_argument("--file", type=Path, default=FIXTURE, help="the vectors file")
    ap.add_argument("--fold", type=Path, default=FOLD, help="the folding table")
    args = ap.parse_args(argv)

    problems = disagreements(VECTORS)
    if args.write:
        if not problems:
            args.file.write_text(render(), encoding="utf-8")
            table = json.dumps(fold_table(), separators=(",", ":"), sort_keys=True)
            args.fold.write_text(table + "\n", encoding="utf-8")
    else:
        try:
            text = args.file.read_text(encoding="utf-8")
            problems += disagreements(json.loads(text)["vectors"])
        except (OSError, ValueError, KeyError) as exc:
            text = ""
            problems.append(f"{args.file.name} cannot be read ({type(exc).__name__})")
        if text != render():
            problems.append(f"{args.file.name} is not what this tool writes: run with --write")
        problems += fold_problems(args.fold)
    for line in problems:
        print(f"prompt-egress-vectors: {line}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
