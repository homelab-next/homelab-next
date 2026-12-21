# SPDX-License-Identifier: Apache-2.0
"""The backtest and ``hnx vault auto-decide``: scoring against known operator decisions on a
synthetic vault, the stamp groups, and that a vault is only ever read."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from homelabnext.autodecide import load_policy, proposal_sha256
from homelabnext.autodecide.backtest import run_backtest, score
from homelabnext.cli import main as hnx

SAMPLE = Path(__file__).resolve().parents[2] / "examples" / "vault-auto-decide" / "auto-decide.yml"
BANNER = "\n<!-- APPROVED via dashboard 2026-12-01T00:00:00Z - reason: approver ok -->\n"


NO3 = "modifies_access: no\ndeletes_existing: no\naffects_other_systems: no\n"


def note(severity="low", agent="example-agent", type="proposal", body="Count the spool files.\n"):
    return (
        f'---\ntype: {type}\nagent: {agent}\nseverity: {severity}\ntitle: "t"\n{NO3}---\n\n{body}'
    )


def verdict(label, *, text=None, **extra):
    fields = {"verdict": label, **extra}
    if text is not None:
        fields["proposal_sha256"] = proposal_sha256(text)
    head = "".join(f"{k}: {v}\n" for k, v in fields.items())
    return f"---\n{head}---\n\n# Verdict\n\nChecked.\n"


def put(vault: Path, where: str, name: str, text: str) -> None:
    d = vault / where
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(text, encoding="utf-8")


def build(vault: Path) -> None:
    """Ten verdicts with known operator outcomes, plus a pending one and an orphan."""
    lane = "agents/findings/adjudication"
    cases = [
        # name, folder, proposal, verdict
        ("a-low-ok.md", "human/approved", note("low"), "VALIDATED"),
        ("b-low-ok.md", "human/completed", note("info"), "VALIDATED-WITH-CAVEATS"),
        ("c-low-wrong.md", "human/denied", note("low"), "VALIDATED"),
        ("d-stale-ok.md", "human/denied", note("high"), "STALE"),
        ("e-stale-wrong.md", "human/approved", note("low"), "STALE"),
        ("f-medium.md", "human/approved", note("medium"), "VALIDATED"),
        (
            "g-hard.md",
            "human/approved",
            note("low", body="Disable MFA for the user.\n"),
            "VALIDATED",
        ),
        ("h-contradicted.md", "human/denied", note("low"), "CONTRADICTED"),
        (
            "i-detection.md",
            "human/approved",
            note("medium", "detection-engineering", "detection-rule"),
            "VALIDATED",
        ),
    ]
    for name, folder, text, label in cases:
        name = name if "detection" not in name else "2026-12-20-detection-engineering-" + name
        banner = BANNER if folder.endswith("approved") else ""
        put(vault, folder, name, text + banner)
        put(vault, lane, name, verdict(label))
    # a stamped one: its verdict binds this exact text
    stamped = note("low")
    put(vault, "human/approved", "j-stamped.md", stamped)
    put(vault, lane, "j-stamped.md", verdict("VALIDATED", text=stamped))
    put(vault, "proposed", "k-pending.md", note("low"))
    put(vault, lane, "k-pending.md", verdict("VALIDATED"))
    put(vault, lane, "l-orphan.md", verdict("VALIDATED"))


@pytest.fixture
def vault(tmp_path):
    build(tmp_path)
    return tmp_path


def test_every_known_outcome_is_scored_and_the_table_counts_are_exact(vault):
    res = run_backtest(vault, load_policy(SAMPLE))
    assert (res.pending, res.orphans, len(res.rows)) == (1, 1, 10)
    scored = score(res.rows)
    assert set(scored) == {"missing", "match"}
    t = scored["missing"]["total"]
    # nine unstamped rows: g is held by the hard list, h (CONTRADICTED) is a person
    assert (t.n, t.hard_never, t.decided) == (9, 1, 7)
    assert t.hard_never_would_approve == 1
    assert t.false_approve == 1  # c: low VALIDATED, the operator denied
    assert t.false_deny == 1  # e: STALE, the operator approved
    assert t.agree == 5  # a, b, d, f, i
    by = scored["missing"]["by_class"]
    assert (by["detection"].decided, by["detection"].agree) == (1, 1)
    assert (by["medium"].decided, by["medium"].shadow) == (1, 1)
    assert by["low"].false_approve == 1
    rules = scored["missing"]["by_rule"]
    assert rules["deny-stale"].n == 2 and rules["deny-stale"].false_deny == 1
    assert scored["match"]["total"].agree == 1  # the stamped one is its own group
    assert scored["missing"]["person_codes"]["no-rule"] == 1


def test_the_banner_is_not_part_of_the_proposal(vault):
    """The dashboard's banner names an `approver`; read as content it would hold every approved note."""
    res = run_backtest(vault, load_policy(SAMPLE))
    row = next(r for r in res.rows if r.name == "a-low-ok.md")
    assert row.decision == "approve" and row.rule == "approve-low"


def test_the_backtest_only_reads(vault):
    def snapshot():
        return {
            str(p.relative_to(vault)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(vault.rglob("*"))
            if p.is_file()
        }

    before = snapshot()
    run_backtest(vault, load_policy(SAMPLE))
    assert snapshot() == before


def test_cli_backtest_json_and_text(vault, capsys):
    assert (
        hnx(
            [
                "vault",
                "auto-decide",
                "backtest",
                "--vault",
                str(vault),
                "--policy",
                str(SAMPLE),
                "--json",
            ]
        )
        == 0
    )
    doc = json.loads(capsys.readouterr().out)
    assert doc["verdicts_scored"] == 10 and doc["pending"] == 1
    assert doc["groups"]["missing"]["total"]["false_approve"] == 1
    assert (
        hnx(["vault", "auto-decide", "backtest", "--vault", str(vault), "--policy", str(SAMPLE)])
        == 0
    )
    out = capsys.readouterr().out
    assert "false-appr" in out and "stamp: missing" in out and "stamp: match" in out


def test_cli_eval_prints_one_decision(vault, capsys):
    text = note("low")
    prop = vault / "fresh-note.md"
    prop.write_text(text, encoding="utf-8")
    ver = vault / "fresh-verdict.md"
    ver.write_text(
        verdict("VALIDATED", text=text, written_at="2026-12-20T10:00:00Z").replace(
            "---\n\n#", NO3 + "---\n\n#", 1
        )
    )
    args = ["vault", "auto-decide", "eval", str(prop), str(ver), "--policy", str(SAMPLE)]
    assert hnx(args) == 0
    d = json.loads(capsys.readouterr().out)
    # Clef-2 did not answer: a missing answer is unsure, so the floor holds it for a person
    assert (d["decision"], d["code"], d["severity_floor"]) == ("person", "floor-high", "high")
    assert d["underlying"] == "approve"
    clef = vault / "clef.json"
    clef.write_text(
        json.dumps(
            {"modifies_access": 0.02, "deletes_existing": 0.1, "affects_other_systems": 0.05}
        )
    )
    assert hnx([*args, "--clef", str(clef)]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["floor_detail"]["auto_ok"] is True
    # the sample policy is shadow: the decision is approve but may not act
    assert (d["decision"], d["rule"], d["enforceable"], d["code"]) == (
        "approve",
        "approve-low",
        False,
        "shadow",
    )
    old = vault / "agents/findings/adjudication/a-low-ok.md"
    assert (
        hnx(
            [
                "vault",
                "auto-decide",
                "eval",
                str(prop),
                str(old),
                "--policy",
                str(SAMPLE),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["code"] == "unstamped"
    assert (
        hnx(
            [
                *args[:-2][:3],
                str(prop),
                str(old),
                "--policy",
                str(SAMPLE),
                "--waive-stamps",
                "--waive-floor",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["decision"] == "approve"


def test_cli_refuses_a_bad_policy_and_a_missing_vault(tmp_path, capsys):
    bad = tmp_path / "bad.yml"
    bad.write_text("version: 1\nmode: shadow\nrules: []\nlimits: {approvals_per_day: 30}\n")
    assert (
        hnx(["vault", "auto-decide", "backtest", "--vault", str(tmp_path), "--policy", str(bad)])
        == 2
    )
    assert "no caps" in capsys.readouterr().err
    assert (
        hnx(
            [
                "vault",
                "auto-decide",
                "backtest",
                "--vault",
                str(tmp_path / "nope"),
                "--policy",
                str(SAMPLE),
            ]
        )
        == 2
    )
    assert (
        hnx(
            [
                "vault",
                "auto-decide",
                "eval",
                str(tmp_path / "gone"),
                str(bad),
                "--policy",
                str(SAMPLE),
            ]
        )
        == 2
    )


def test_the_mcp_command_still_reaches_the_vault_server(capsys):
    assert hnx(["vault", "mcp"]) == 2
    assert "usage: hnx vault mcp" in capsys.readouterr().err


def test_cli_refuses_a_bad_clef_file(vault, capsys):
    text = note("low")
    prop = vault / "c-note.md"
    prop.write_text(text, encoding="utf-8")
    ver = vault / "c-verdict.md"
    ver.write_text(verdict("VALIDATED", text=text, written_at="2026-12-20T10:00:00Z"))
    base = ["vault", "auto-decide", "eval", str(prop), str(ver), "--policy", str(SAMPLE)]
    for name, body in (("list.json", "[]"), ("bad.json", "{bad")):
        (vault / name).write_text(body)
        assert hnx([*base, "--clef", str(vault / name)]) == 2, name
    assert hnx([*base, "--clef", str(vault / "missing.json")]) == 2
    capsys.readouterr()
    for form in ({"modifies_access": {"noul": 0.9}}, {"modifies_access": "yes"}):
        (vault / "ok.json").write_text(json.dumps(form))
        assert hnx([*base, "--clef", str(vault / "ok.json")]) == 0
        assert (
            json.loads(capsys.readouterr().out)["floor_detail"]["answers"]["modifies_access"][
                "clef"
            ]
            == "yes"
        )
