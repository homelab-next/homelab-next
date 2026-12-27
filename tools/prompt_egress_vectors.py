#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: prompt-egress-vectors
#   kind: check
#   purpose: Write the shared test vectors of the prompt check, or fail when the file, this table and the rule disagree.
#   owner: maintainers
#   trigger: [make:gates]
#   inputs: the vector table in this file; conformance/fixtures/prompt_egress_vectors.json; homelabnext.prompt_egress
#   outputs: the vectors file (--write); one line per disagreement (--check)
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
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from homelabnext import prompt_egress as pe  # noqa: E402

FIXTURE = ROOT / "conformance" / "fixtures" / "prompt_egress_vectors.json"


def _v(cls: str, name: str, refused: bool, prompt: list[str] | bytes, **settings) -> dict:
    out: dict = {"name": name, "class": cls}
    if isinstance(prompt, bytes):
        out["hex"] = prompt.hex()
    else:
        out["parts"] = prompt
    if settings:
        out["settings"] = settings
    out["verdict"] = pe.REFUSED if refused else pe.ALLOWED
    out["classes"] = [cls] if refused else []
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    how = ap.add_mutually_exclusive_group(required=True)
    how.add_argument("--write", action="store_true", help="write the vectors file")
    how.add_argument("--check", action="store_true", help="fail when anything disagrees")
    ap.add_argument("--file", type=Path, default=FIXTURE, help="the vectors file")
    args = ap.parse_args(argv)

    problems = disagreements(VECTORS)
    if args.write:
        if not problems:
            args.file.write_text(render(), encoding="utf-8")
    else:
        try:
            text = args.file.read_text(encoding="utf-8")
            problems += disagreements(json.loads(text)["vectors"])
        except (OSError, ValueError, KeyError) as exc:
            text = ""
            problems.append(f"{args.file.name} cannot be read ({type(exc).__name__})")
        if text != render():
            problems.append(f"{args.file.name} is not what this tool writes: run with --write")
    for line in problems:
        print(f"prompt-egress-vectors: {line}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
