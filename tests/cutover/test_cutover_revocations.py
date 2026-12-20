# SPDX-License-Identifier: Apache-2.0
"""The revocation ledger and the archive gate (ADR-0043 decision 8, plan step 6)."""

from homelabnext.cutover import check_ledger, load_ledger
from homelabnext.cutover.cli import main
from homelabnext.cutover.model import archive_gate
from homelabnext.cutover.revocations import check_revocations, load_revocations, looks_like_value
from tests.cutover.test_cutover import GOOD, TODAY, A, B, C, row, write

R1 = "01a15e4e-758c-7321-82ff-6357fd41e8c9"
R2 = "01a15e4e-758c-7322-93c9-0445ca755d11"
RETIRE = [("old", "new-shadow"), ("new-shadow", "new-primary"), ("new-primary", "old-retired")]
ISSUER = {"source": "issuer-listing", "subject": "old", "captured_on": "2026-11-20"}


def rec(uid, **kw):
    doc = {
        "uid": uid,
        "type": "cutover-revocation",
        "name": f"guest-a-key-{uid[-2:]}",
        "issuer": "lab",
        "consumers": [A],
        "action": "revoke",
    }
    doc.update(kw)
    return doc


def write_rec(root, doc, steps=()):
    """Revocation events share the ledger's writer; only the states differ."""
    write(root, doc, steps)


def problems(rev_dir, ledger_dir=None, names=None):
    ledger = load_ledger(ledger_dir) if ledger_dir else None
    return check_revocations(load_revocations(rev_dir), ledger, TODAY, names)


def test_a_clean_ledger_and_the_state_fold(tmp_path):
    # a lab issuer's own refusal is proof; held records are simply not yet verified
    by = {"source": "issuer-refusal", "subject": "old"}
    write_rec(tmp_path, rec(R1, verified_by=by), [("held", "revoked"), ("revoked", "verified")])
    write_rec(tmp_path, rec(R2, action="reissue", **{"as": "secret:new-a"}))
    revs = load_revocations(tmp_path)
    assert revs.rows[R2].state == "held"
    assert revs.rows[R1].state == "verified"
    assert problems(tmp_path) == []


def test_a_name_with_no_record_fails(tmp_path):
    write_rec(tmp_path, rec(R1))
    names = {rec(R1)["name"], "guest-a-orphan-key"}
    assert problems(tmp_path, names=names) == [
        "credential 'guest-a-orphan-key' has no revocation record"
    ]
    assert problems(tmp_path, names={rec(R1)["name"]}) == []


def test_a_name_that_looks_like_a_value_is_refused(tmp_path):
    shapes = ["a1B2" * 10, "0123456789abcdef" * 2, "gh" + "p_" + "x" * 20, "secret:" + "Zz9+" * 9]
    assert all(looks_like_value(s) for s in shapes)
    assert not looks_like_value("guest-a-api-token")
    write_rec(tmp_path, rec(R1, name="a1B2" * 10))
    assert any("looks like a credential value" in p for p in problems(tmp_path))


def test_a_value_field_and_a_missing_expiry_fail_the_schema(tmp_path):
    write_rec(tmp_path, rec(R1, value="x"))
    write_rec(tmp_path, rec(R2, action="expire"))
    probs = problems(tmp_path)
    assert any("value" in p and R1 in p for p in probs)
    assert any("expires_on" in p for p in probs)


def test_two_records_for_one_name_and_an_unknown_consumer(tmp_path):
    led = tmp_path / "ledger"
    led.mkdir()
    write(led, row(A))
    d = tmp_path / "revs"
    d.mkdir()
    write_rec(d, rec(R1, name="guest-a-key"))
    write_rec(d, rec(R2, name="guest-a-key", consumers=[B]))
    probs = problems(d, led)
    assert any("has two records" in p for p in probs)
    assert any(f"consumer {B} is not a ledger row" in p for p in probs)


def test_an_expire_record_is_not_verified_before_its_date(tmp_path):
    write_rec(tmp_path, rec(R1, action="expire", expires_on="2026-12-31"), [("held", "verified")])
    assert any("verified before expires_on" in p for p in problems(tmp_path))
    write_rec(tmp_path, rec(R1, action="expire", expires_on="2026-11-01"), [("held", "verified")])
    assert problems(tmp_path) == []


def test_verification_must_be_the_issuers_own_and_about_the_old_credential(tmp_path):
    steps = [("held", "reissued"), ("reissued", "verified")]
    extra = {"action": "reissue", "as": "secret:new-a"}
    cases = {
        R1: ({"source": "new-side-refusal", "subject": "old"}, "not the issuer's own evidence"),
        R2: ({**ISSUER, "subject": "new"}, "not the old one"),
    }
    for uid, (by, _) in cases.items():
        write_rec(tmp_path, rec(uid, issuer="lab", verified_by=by, **extra), steps)
    probs = problems(tmp_path)
    for uid, (_, msg) in cases.items():
        assert any(uid in p and msg in p for p in probs), probs
    write_rec(tmp_path, rec(R1, verified_by=ISSUER, **extra), steps)
    write_rec(tmp_path, rec(R2, verified_by=ISSUER, **extra), steps)
    assert problems(tmp_path) == []


def test_an_external_issuer_needs_a_dated_capture(tmp_path):
    steps = [("held", "revoked"), ("revoked", "verified")]
    by = {"source": "issuer-refusal", "subject": "old"}
    write_rec(tmp_path, rec(R1, issuer="saas", verified_by=by), steps)
    assert any("dated capture" in p for p in problems(tmp_path))
    write_rec(tmp_path, rec(R1, issuer="saas", verified_by=ISSUER), steps)
    assert problems(tmp_path) == []


def test_an_action_that_does_not_fit_the_state(tmp_path):
    write_rec(tmp_path, rec(R1, action="expire", expires_on="2027-01-01"), [("held", "revoked")])
    assert any("does not fit action expire" in p for p in problems(tmp_path))


def test_the_archive_gate_waits_for_verified_records(tmp_path):
    led, revs = tmp_path / "ledger", tmp_path / "revs"
    led.mkdir()
    revs.mkdir()
    write(led, row(A, checks=GOOD), RETIRE)
    write_rec(revs, rec(R1), [("held", "revoked")])
    gate = ["gate", str(led), "--archive-gate", "--today", "2026-11-22"]
    assert main(gate) == 0  # without --revocations the gate is the rows alone
    assert main([*gate, "--revocations", str(revs)]) == 1
    proof = {"source": "issuer-refusal", "subject": "old"}
    write_rec(revs, rec(R1, verified_by=proof), [("held", "revoked"), ("revoked", "verified")])
    assert main([*gate, "--revocations", str(revs)]) == 0
    # an export name with no record fails the gate too
    names = tmp_path / "names.txt"
    names.write_text("# names\nguest-a-other\n")
    assert main([*gate, "--revocations", str(revs), "--old-names", str(names)]) == 1


def test_the_scoped_archive_gate(tmp_path):
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    write(ledger, row(A, checks=GOOD, requires=[C]), RETIRE)
    write(ledger, row(B, checks=GOOD), [("old", "new-shadow")])
    write(ledger, row(C, checks=GOOD), [("old", "new-shadow")])
    led = load_ledger(ledger)
    assert check_ledger(led, TODAY) != []  # A is retired while its required row C is not
    assert any("outside the set" in p for p in archive_gate(led, TODAY, [A]))
    assert any("not a row" in p for p in archive_gate(led, TODAY, [A, "nope"]))
    # B is unretired and outside the set, and nothing named requires it
    write(ledger, row(C, checks=GOOD), RETIRE)
    led = load_ledger(ledger)
    assert archive_gate(led, TODAY, [A, C]) == []
    assert archive_gate(led, TODAY) != []
    assert any("not old-retired" in p or B in p for p in archive_gate(led, TODAY, [B]))


def test_the_scoped_gate_only_counts_records_its_rows_consume(tmp_path):
    ledger, revs = tmp_path / "ledger", tmp_path / "revs"
    ledger.mkdir()
    revs.mkdir()
    write(ledger, row(A, checks=GOOD), RETIRE)
    write(ledger, row(B, checks=GOOD))
    write_rec(revs, rec(R1, consumers=[B]))
    write_rec(revs, rec(R2, consumers=[A]), [("held", "revoked")])
    gated = archive_gate(load_ledger(ledger), TODAY, [A], load_revocations(revs))
    assert [g for g in gated if "revocation" in g] == [
        f"[archive] revocation {rec(R2)['name']}: revoked, not verified"
    ]


def test_the_command(tmp_path, capsys):
    write_rec(tmp_path, rec(R1))
    assert main(["revocations", "check", str(tmp_path)]) == 0
    names = tmp_path / "names.txt"
    names.write_text("guest-a-lost\n")
    assert main(["revocations", "check", str(tmp_path), "--old-names", str(names)]) == 1
    assert "guest-a-lost" in capsys.readouterr().out
    assert main(["revocations", "check", str(tmp_path / "missing")]) == 1
    assert main(["revocations", "bogus", str(tmp_path)]) == 2
    assert main(["revocations", "check", str(tmp_path), "--today", "x"]) == 2
