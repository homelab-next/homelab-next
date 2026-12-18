# SPDX-License-Identifier: Apache-2.0
"""The grounding check: what an answer cites must be in its evidence (docs/decide.md)."""

import json

import pytest

from homelabnext import cli, grounding
from homelabnext.grounding import check

SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
MD5 = "d41d8cd98f00b204e9800998ecf8427e"


def statuses(result):
    return {(i.kind, i.value): i.status for i in result.indicators}


def test_an_indicator_made_up_in_the_answer_is_reported_and_is_review():
    r = check("The beacon went to 198.51.100.7 and 192.0.2.99.", "Seen: 198.51.100.7 only.")
    assert r.outcome == "review"
    assert r.not_found() == {"ipv4": ["192.0.2.99"]}
    assert r.cited == 2 and r.grounded == 1 and r.score == 0.5
    assert "1 of 2 not in evidence: ipv4" in r.reason


def test_every_kind_is_found_and_grounded_by_the_same_text():
    text = (
        f"ip 198.51.100.7 ip6 2001:db8::5 md5 {MD5} sha1 {SHA1} sha256 {SHA256} "
        "url https://files.example.com/a/b?x=1 host c2.example.net mail ops@example.com "
        "account CORP\\alice cve CVE-2024-12345 attack T1059.001 name web-01"
    )
    r = check(text, text, known=["web-01"])
    assert r.outcome == "grounded" and r.score == 1.0
    kinds = {i.kind for i in r.indicators}
    assert kinds == set(grounding.KINDS)


def test_a_bare_name_is_found_only_from_the_known_list():
    assert check("see web-01", "web-01 was seen").outcome == "no-claims"
    r = check("see web-01 and db-02", "web-01 was seen", known=["web-01", "db-02"])
    assert r.outcome == "review" and r.not_found() == {"name": ["db-02"]}


@pytest.mark.parametrize(
    "evidence",
    [
        "from 198[.]51[.]100[.]7",
        "from 198.51.100[.]7",
        "from 198(.)51(.)100(.)7",
        "from 198.051.100.007",
        "from 198.51.100.7\u200b",
        "from \uff11\uff19\uff18\u3002\uff15\uff11\u3002\uff11\uff10\uff10\u3002\uff17",
    ],
)
def test_a_defanged_or_disguised_evidence_value_grounds_the_answer(evidence):
    assert check("it was 198.51.100.7", evidence).outcome == "grounded"


def test_defanged_url_and_look_alike_letters_are_read_back():
    r = check("see http://bad.example.com/p", "hxxp[://]bad[.]example[.]com/p")
    assert r.outcome == "grounded"
    # a Cyrillic "e" and "a" in the evidence host fold to the Latin letters
    r = check("host evil.example.com", "host \u0435vil.\u0435x\u0430mple.com")
    assert r.outcome == "grounded"


def test_case_and_address_form_are_folded():
    assert check("2001:DB8::5", "addr 2001:db8:0::5").outcome == "grounded"
    assert check(f"hash {MD5.upper()}", f"hash {MD5}").outcome == "grounded"
    assert check("cve-2024-12345", "CVE-2024-12345").outcome == "grounded"


def test_a_token_split_at_a_line_end_is_joined():
    assert check("c2.example.com", "see c2.exam\nple.com").outcome == "grounded"


def test_a_sub_technique_in_the_evidence_grounds_its_parent_not_the_reverse():
    assert check("This is T1059.", "Seen T1059.001 in the logs").outcome == "grounded"
    r = check("This is T1059.001.", "Seen T1059 in the logs")
    assert r.outcome == "review" and statuses(r)[("attack", "T1059.001")] == "not-in-evidence"
    # a sibling does not ground
    assert check("T1059.001", "T1059.003").outcome == "review"


def test_a_technique_not_in_the_pinned_table_is_never_grounded():
    r = check("This is T9999.", "T9999 appears in the evidence too")
    assert r.outcome == "review"
    assert statuses(r)[("attack", "T9999")] == "unknown-technique"
    assert r.not_found() == {"attack": ["T9999"]}


def test_a_domain_is_grounded_by_a_name_under_it_not_the_reverse():
    assert check("domain example.com", "host c2.example.com").outcome == "grounded"
    assert check("host c2.example.com", "domain example.com").outcome == "review"
    assert check("host a.example.com", "host b.example.com").outcome == "review"
    assert check("host example.com", "host notexample.com").outcome == "review"


def test_the_host_of_a_url_or_mail_address_in_the_evidence_counts_as_a_host():
    assert check("host c2.example.com", "GET http://c2.example.com/x").outcome == "grounded"
    assert check("ip 192.0.2.5", "GET http://192.0.2.5:8080/x").outcome == "grounded"
    assert check("domain example.com", "from ops@mail.example.com").outcome == "grounded"


def test_an_answer_with_no_indicators_is_no_claims_and_not_a_pass():
    r = check("Nothing suspicious was found.", "Seen 198.51.100.7")
    assert r.outcome == "no-claims" and r.exit_code != 0
    assert r.score is None


def test_empty_evidence_is_an_error():
    for ev in ("", "   \n", [], ["", " "]):
        r = check("It was 198.51.100.7", ev)
        assert r.outcome == "error" and r.exit_code not in (0, 11)


def test_a_fault_inside_the_check_is_an_error_not_a_raise(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("broken\x1b[31m")

    monkeypatch.setattr(grounding, "find_indicators", boom)
    r = check("198.51.100.7", "198.51.100.7")
    assert r.outcome == "error" and "RuntimeError" in r.reason and "\x1b" not in r.reason


def test_a_non_text_answer_and_a_bad_floor_are_errors():
    assert check(None, "x 198.51.100.7").outcome == "error"  # type: ignore[arg-type]
    assert check("198.51.100.7", "198.51.100.7", floor=2).outcome == "error"


def test_the_floor_can_turn_a_pass_into_review():
    assert check("198.51.100.7", "198.51.100.7", floor=1).outcome == "grounded"
    r = check("198.51.100.7 192.0.2.1", "198.51.100.7")
    assert r.outcome == "review"


def test_several_evidence_texts_are_pooled():
    r = check("198.51.100.7 and 192.0.2.1", ["see 198.51.100.7", "and 192.0.2.1"])
    assert r.outcome == "grounded"


def test_the_same_input_gives_the_same_output():
    a = "T1059 198.51.100.7 c2.example.com CVE-2024-1111 192.0.2.1"
    e = "198.51.100.7 c2.example.com"
    first = check(a, e).to_dict()
    assert all(check(a, e).to_dict() == first for _ in range(3))
    assert [i["kind"] for i in first["indicators"]] == sorted(
        i["kind"] for i in first["indicators"]
    )


def test_text_from_the_answer_is_stripped_of_control_characters():
    r = check("see x\x1b[31m@example.com or evil\x07.example.net", "nothing here 198.51.100.7")
    out = json.dumps(r.to_dict())
    assert r.outcome == "review"
    assert all(ord(c) >= 32 for c in "".join(i.value for i in r.indicators))
    assert "\\u001b" not in out and "\\u0007" not in out
    known = check("a\x1b[2Jb", "ev 198.51.100.7", known=["a\x1b[2Jb"])
    assert all(ord(c) >= 32 for c in "".join(i.value for i in known.indicators))
    assert all(ord(c) >= 32 for c in known.reason)


def test_the_check_does_not_edit_its_inputs():
    answer, evidence = "198.51.100.7 \x1b", ["198.51.100.7"]
    check(answer, evidence)
    assert answer == "198.51.100.7 \x1b" and evidence == ["198.51.100.7"]


def test_the_indicator_tables_are_imported_not_copied():
    from homelabnext.parley import indicators

    assert grounding.indicators is indicators


# the command


def _files(tmp_path, answer, evidence, known=None):
    a = tmp_path / "answer.txt"
    a.write_text(answer)
    e = tmp_path / "evidence.txt"
    e.write_text(evidence)
    args = ["grounding", "check", "--answer", str(a), "--evidence", str(e)]
    if known is not None:
        k = tmp_path / "known.txt"
        k.write_text(known)
        args += ["--known", str(k)]
    return args


def test_the_command_exits_by_outcome(tmp_path, capsys):
    cases = [
        ("host 198.51.100.7", "198.51.100.7", 0, "grounded"),
        ("host 192.0.2.1", "198.51.100.7", 10, "review"),
        ("nothing named", "198.51.100.7", 11, "no-claims"),
        ("host 192.0.2.1", "  ", 12, "error"),
    ]
    codes = set()
    for answer, evidence, code, outcome in cases:
        assert cli.main(_files(tmp_path, answer, evidence)) == code
        out = json.loads(capsys.readouterr().out)
        assert out["outcome"] == outcome
        codes.add(code)
    assert len(codes) == 4


def test_the_command_reads_a_known_list_and_a_floor(tmp_path, capsys):
    args = _files(tmp_path, "web-01 and db-02", "web-01", known="# hosts\nweb-01\ndb-02\n")
    assert cli.main(args) == 10
    assert json.loads(capsys.readouterr().out)["not_found"] == {"name": ["db-02"]}
    assert cli.main([*args, "--floor", "0.4"]) == 10


def test_a_missing_input_file_is_an_error_outcome(tmp_path, capsys):
    args = _files(tmp_path, "198.51.100.7", "198.51.100.7")
    args[args.index("--answer") + 1] = str(tmp_path / "absent.txt")
    assert cli.main(args) == 12
    out = json.loads(capsys.readouterr().out)
    assert out["outcome"] == "error" and str(tmp_path) not in out["reason"]


def test_the_command_reaches_the_help(capsys):
    assert cli.main(["grounding", "--help"]) == 0
    assert "check" in capsys.readouterr().out
