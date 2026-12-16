# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import re

from homelabnext.detections.sigma import ATTACK_TACTICS
from homelabnext.risk import tactics


def test_table_has_source_and_every_tactic_is_one_the_repo_knows():
    src = tactics.source()
    assert re.fullmatch(r"v\d+\.\d+", src["tag"]) and src["url"].endswith("enterprise-attack.json")
    assert re.fullmatch(r"[0-9a-f]{64}", src["sha256"])
    table = tactics._load()[0]
    assert len(table) > 500 and any("." in k for k in table)
    assert {t for v in table.values() for t in v} <= ATTACK_TACTICS
    assert hashlib.sha256(b"").hexdigest() != src["sha256"]
    assert json.dumps(src)  # plain data


def test_known_ids():
    assert tactics.tactics_of("T1059") == ("execution",)
    assert tactics.tactics_of("T1003.001") == ("credential-access",)
    assert tactics.tactics_of("t1087") == ("discovery",)
    assert tactics.known("T1021")


def test_one_technique_may_have_several_tactics():
    got = tactics.tactics_of("T1078")
    assert len(got) > 1 and list(got) == sorted(got)


def test_sub_technique_not_in_table_falls_back_to_parent():
    assert tactics.tactics_of("T1059.999") == tactics.tactics_of("T1059")


def test_unknown_is_reported_never_an_error():
    for bad in ("T9999", "T9999.001", "", "nonsense", "attack.t1059"):
        assert tactics.tactics_of(bad) == ("unknown",)
        assert not tactics.known(bad)
    assert tactics.tactics_of_all([]) == ("unknown",)
    assert tactics.tactics_of_all(["T9999"]) == ("unknown",)


def test_tactics_of_all_is_distinct_and_sorted():
    got = tactics.tactics_of_all(["T1059", "T1087", "T1059.001"])
    assert got == ("discovery", "execution")
