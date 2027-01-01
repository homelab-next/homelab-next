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


# Code after "key=" (``code_values``): every allowed form passes, the same with a secret behind it
# is refused, and so is all that only looks like one.  Text is split where a scanner would read it.
_PASSED = {
    "a bare annotation": ("pass", "word: str\n"),
    "a union of types": ("pass", "word: str | None\n"),
    "an Optional": ("api_", "key: Optional[str]\n"),
    "a None default": ("pass", "word: Optional[str] = None\n"),
    "an empty string default": ("sec", 'ret: str = ""\n'),
    "annotations in a signature": ("def f(pass", "word: str, to", "ken: int = nil) -> None:\n"),
    "os.environ[]": ("api_", 'key = os.environ["API_KEY"]\n'),
    "os.environ.get": ("pass", "word = os.environ.get('DB_PASSWORD')\n"),
    "os.getenv": ("api_", 'key = os.getenv("API_KEY")\n'),
    "process.env": ("to", "ken = process.env.API_TOKEN;\n"),
    "a percent variable": ("pass", "word=%DB_PASS%\n"),
    "a dollar variable": ("sec", "ret=${APP_SECRET}\n"),
    "a PowerShell variable": ("pass", "word=$env:DB_PASS\n"),
    "the key's own name": ("pass", "word = pass", "word\n"),
    "a path to the key's name": ("self.pass", "word = config.db.pass", "word\n"),
    "the key's name in a call": ("connect(pass", "word=pass", "word, port=5432)\n"),
    "a call with no argument": ("to", "ken = await get_to", "ken()\n"),
    "a call with a name": ("pass", "word = read_sec", "ret(path)\n"),
    "a method with names": ("to", "ken = self.client.fetch(user.name, scope)\n"),
}
#: these end at a bracket opened before the key, so what follows the line's rest is not theirs
_CLOSED = ("annotations in a signature", "the key's name in a call")
_BEHIND = (" Zq8xK2mVp9", ' or "hunter"', " || 'hunter'", "Zq8x", " # Zq8xK2mVp9", "\n    or 'x y'")
_REFUSED = (
    ("DB_PASS", "WORD=Summer(2024)!\n"),
    ("Pass", "word=Pa(ss)w0rd9;Encrypt=true\n"),
    ("DB_PASS", "WORD=Kx9[vQ2m!pL7\n"),
    ("export API_", "KEY=abc(9f8e7d6c5b4a\n"),
    ("pass", "word: str = Zq8x(Kp2!m\n"),
    ("api_", 'key = os.getenv("API_KEY", "live-qzvbnmxkjhgfds")\n'),
    ("pass", 'word = os.environ.get("DB_PASSWORD", "correct-horse-battery")\n'),
    ("pass", 'word = os.environ.get("PW") or "troubadour"\n'),
    ("pass", 'word = process.env.PW || "hunter"\n'),
    ("pass", "word=process.env.PW||hunter2\n"),
    ("sec", 'ret = pyotp.TOTP("JBSWY3DPEHPK3PXP")\n'),
    ("to", "ken = wrap(`hunter two`)\n"),
    ("sec", "ret = base64.b64decode(aHVudGVyMjpodW50ZXIy)\n"),
    ("PASS", "WORD=%Summer%!2024\n"),
    ("PASS", "WORD=%qwerty%\n"),
    ("pass", 'word = os.getenv("correct_horse_battery")\n'),
    ("pass", 'word = os.environ["hunter_two"]\n'),
    ("pass", "word = process.env.hunterTwo\n"),
    ("to", 'ken = SecretStr("correcthorse")\n'),
    ("to", 'ken = SecretStr(\n    "correcthorse")\n'),
    ("pass", "word=Ab1cd[2]\n"),
    ("to", 'ken = response.json()["access_token"]\n'),
    ("pass", "word=None1\n"),
    ("pass", "word: str = 'open sesame'\n"),
    ("pass", "word = hunter2\n"),
    ("self.pass", "word = passw0rd\n"),
    ("pass", 'word = "password"\n'),
    ("pass", "word=password,Zq8xK2mVp9\n"),
    ("pass", "word = read(correcthorsebatterystaplexyz)\n"),
    ("login(pass", 'word="hunter2")\n'),
    ("def f(pass", "word: str Zq8xK2mVp9) -> None:\n"),
    ("connect(pass", "word=password Zq8xK2mVp9)\n"),
)

# A colon that belongs to a name or a sentence (``code_values`` too), and what only looks like it.
_NAMES_PASSED = {
    "a class and its method": ("affects the Tok", "ensClearer::clearAll function\n"),
    "a class and its call": ("see App.SavePass", "wordController::handle().\n"),
    "a secret store's permission": ('{"Action": "sec', 'retsmanager:GetSecretValue"}\n'),
    "a technique's name": ("seen: Unsecured Cred", "entials: Private Keys, Phishing\n"),
    "a second technique's name": ("Forge Web Cred", "entials: SAML Tokens.\n"),
    "a sentence": (
        "to steal corporate cred",
        "entials: attackers altered settings on old routers\n",
    ),
    "a sentence that names a group": (
        "to steal corporate cred",
        "entials: attackers altered settings on old routers, says a note on APT28 (FIN7's 2FA).\n",
    ),
    "a sentence with a date": (
        "short-lived cred",
        "entials: IAM role sessions for services, and more in 2026.\n",
    ),
    "a technique behind its number": (
        "T1552.004 (unsecured cred",
        "entials: private keys), T1566\n",
    ),
    "a second one behind its number": ("seen: T1606 (forge web cred", "entials: web cookies).\n"),
    "a list of options": ("running with -N, -R, -P, -l, -p", "w flags'}, more\n"),
    "a headline": ("Beyond Pass", "words: How Attackers Abuse Device Code Flows\n"),
}
_NAMES_REFUSED = (
    ("pass", "word: hunter2\n"),
    ("pass", "word: correct horse\n"),
    ("to", "ken: abcdef\n"),
    ("link (pass", "word: examplegroup). The post is old and of no use to us\n"),
    ("the pass", "word: attackers altered settings on old routers\n"),
    ("Api", "Key::hunter\n"),
    ("Tok", "ensClearer::hunter2\n"),
    ("Tok", "ensClearer::clear.Zq8xK2mVp9\n"),
    ("Tok", "ensClearer::clear()Zq8xK2mVp9\n"),
    ("Tok", "ensClearer: clearAll\n"),
    ("sec", "retsmanager:hunter\n"),
    ("sec", "retsmanager:GetSecretValue", "/Zq8xK2mVp9\n"),
    ("sec", "retsmanager=GetSecretValue\n"),
    ("my sec", "retsmanager: GetSecretValue\n"),
    ("Unsecured Cred", "entials: Private\n"),
    ("unsecured cred", "entials: Private Keys\n"),
    ("Unsecured Cred", "entials: Private KeysZq8x\n"),
    ("T1552.004 (unsecured cred", "entials: private)\n"),
    ("T1552.004 (unsecured cred", "entials: private keys Zq8x)\n"),
    ("T1552.004 (unsecured cred", "entials: private keys)Zq8x\n"),
    ("T1566.001 (unsecured cred", "entials: private keys)\n"),
    ("run tool -p", "w flags\n"),
    ("run tool -N, -p", "w flags\n"),
    ("run tool -N -R -p", "w flags\n"),
    ("running with -N, -R, -p", "w hunter\n"),
    ("running with -N, -R, -p", "w flags7\n"),
    ("running with -N, -R, -p", "w=flags-Zq8x\n"),
    ("cred", "entials: attackers altered settings on old routers\n"),
    ("stolen cred", "entials=attackers altered settings on old routers\n"),
    ("stolen cred", "entials: correct horse battery staple on the table\n"),
    ("stolen cred", "entials: attackers altered old routers\n"),
    ("stolen cred", "entials: attackers altered settings, old routers, more\n"),
    ("stolen cred", "entials: attackers altered settings on old hunter2\n"),
    ("stolen cred", "entials: attackers altered settings on old routers with Zq8xK2mVp9\n"),
    ("stolen cred", "entials: attackers altered settings on old routers with Abc12\n"),
    ("stolen cred", "entials: attackers altered settings on old routers with APT28-Zq8x\n"),
    ("stolen cred", "entials: attackers altered settings on old routers with AB12CD\n"),
    ("stolen cred", "entials: attackers altered settings on old routers with ABCDE1\n"),
    ("stolen cred", "entials: attackers say the admin is bob here\n"),
    ("stolen cred", "entials:\n  attackers altered settings on old routers\n"),
    ("stolen cred", "entials: 'attackers altered settings on old routers'\n"),
)


def _code_vectors() -> list[dict]:
    out = []
    for name, parts in _PASSED.items():
        out.append(_v("secret", f"code: {name}", False, list(parts)))
        # behind the form, before the end of its line (a variable's "$" value is never judged)
        if name not in _CLOSED and ("variable" not in name or name == "a percent variable"):
            behind = _BEHIND[len(out) % len(_BEHIND)]
            last = parts[-1].removesuffix("\n").removesuffix(";")
            if last.endswith(")") and behind == "Zq8x":
                behind = " Zq8xK2mVp9"
            out.append(
                _v(
                    "secret",
                    f"code: {name}, a secret behind",
                    True,
                    [*parts[:-1], last, behind + "\n"],
                )
            )
    out += [
        _v("secret", f"code: looks like it {n}", True, list(parts))
        for n, parts in enumerate(_REFUSED, 1)
    ]
    out += [_v("secret", f"colon: {name}", False, list(p)) for name, p in _NAMES_PASSED.items()]
    out += [
        _v("secret", f"colon: looks like it {n}", True, list(parts))
        for n, parts in enumerate(_NAMES_REFUSED, 1)
    ]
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
    *_code_vectors(),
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
