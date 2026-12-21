# SPDX-License-Identifier: Apache-2.0
"""tools/build_attack_tactics.py: technique id to tactics from an enterprise-attack STIX bundle."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_attack_tactics as bat


def pattern(oid, tid, phases, **kw):
    return {
        "type": "attack-pattern",
        "id": oid,
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in phases],
        **kw,
    }


def bundle(*objects):
    return json.dumps({"type": "bundle", "objects": list(objects)}).encode()


def test_current_techniques_take_their_phases_sorted():
    raw = bundle(
        pattern("ap--1", "T1059", ["execution", "defense-evasion"]),
        pattern("ap--2", "T1059.001", ["execution"]),
        {"type": "x-mitre-collection", "x_mitre_version": "9.9"},
    )
    out = bat.build(raw, "v9.9")
    assert out["techniques"] == {
        "T1059": ["defense-evasion", "execution"],
        "T1059.001": ["execution"],
    }
    assert out["source"]["attack_version"] == "9.9" and out["source"]["tag"] == "v9.9"
    assert len(out["source"]["sha256"]) == 64


def test_a_revoked_technique_takes_the_tactics_of_its_replacement_and_none_means_left_out():
    raw = bundle(
        pattern("ap--old", "T1001", ["discovery"], revoked=True),
        pattern("ap--new", "T1002", ["collection"]),
        pattern("ap--gone", "T1003", ["impact"], revoked=True),
        {
            "type": "relationship",
            "relationship_type": "revoked-by",
            "source_ref": "ap--old",
            "target_ref": "ap--new",
        },
    )
    assert bat.build(raw, "v1")["techniques"] == {"T1001": ["collection"], "T1002": ["collection"]}


def test_what_is_not_an_enterprise_bundle_is_refused(tmp_path, capsys):
    with pytest.raises(ValueError):
        bat.build(b'{"type": "other"}', "v1")
    with pytest.raises(ValueError):
        bat.build(bundle({"type": "malware", "id": "m--1"}), "v1")
    src = tmp_path / "src.json"
    src.write_bytes(b'{"type": "other"}')
    assert bat.main([str(src), "--tag", "v1", "--out", str(tmp_path / "out.json")]) == 2
    assert "not a STIX bundle" in capsys.readouterr().err


def test_main_writes_the_table(tmp_path, capsys):
    src, out = tmp_path / "src.json", tmp_path / "out.json"
    src.write_bytes(bundle(pattern("ap--1", "T1110", ["credential-access"])))
    assert bat.main([str(src), "--tag", "v1", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["techniques"] == {"T1110": ["credential-access"]}
    assert "1 techniques" in capsys.readouterr().out
