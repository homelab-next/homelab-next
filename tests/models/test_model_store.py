# SPDX-License-Identifier: Apache-2.0
"""The model store manifest (homelabnext.models.store, ADR-0023): validation, binding
resolution, the entry digest and ``hnx models store check`` against tiny fake files on disk."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

from homelabnext.cli import main as hnx
from homelabnext.models import store as sm
from homelabnext.registry.models import RoleTable

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "model-serving"
SCHEMAS = ROOT / "schemas" / "platform"


def doc() -> dict:
    d = json.loads((EXAMPLE / "model_store.json").read_text())
    # the canonical example in `examples/model-serving/model_store.json` deliberately stays
    # at its product-name baseline, so the tests that exercise `converted_from` patch it in
    # at the only place it can fit: the q4km entry is a quantization of the bf16 one.
    d["models"]["example-4b-q4km"]["converted_from"] = "example-4b-bf16"
    return d


_ADAPTER_SHA = "b" * 64


def _llama_doc() -> dict:
    """``doc()`` reshaped for the llamacpp adapter check: the triage export is served as gguf
    (one ``.gguf`` file), by llama-server, so :func:`adapter_fits_served` can admit it.  The
    canonical example keeps triage as a safetensors export (the file-system shape vLLM /
    Unsloth Studio load); the llamacpp tests need the gguf variant."""
    d = doc()
    triage = d["models"]["example-4b-triage"]
    triage["layout"] = "gguf"
    triage["engines"] = ["llama-server"]
    triage["files"] = [{"path": "adapter.gguf", "sha256": _ADAPTER_SHA, "size": 1024}]
    return d


def _fit(d: dict, aid: str, store_id: str) -> dict:
    """A role-side adapter mapping with ``run``, ``file`` and ``digest`` read from the
    manifest entry at ``store_id`` -- what a correctly built ``llamacpp_adapters`` row looks
    like.  Each field is overridden per test to exercise a specific mismatch."""
    e = d["models"][store_id]
    f = e["files"][0]
    return {
        "id": aid,
        "store_id": store_id,
        "run": e["source"]["run"],
        "file": f["path"],
        "digest": "sha256:" + f["sha256"],
    }


def roles() -> dict:
    return json.loads((EXAMPLE / "model_roles.json").read_text())


def build(root: Path, store: dict) -> None:
    """Write every file of ``store`` under ``root`` with the example's synthetic bodies."""
    st = sm.Store.from_dict(store)
    for eid, e in st.entries.items():
        for f in e.files:
            p = root / e.directory / f.path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(f"fake {f.path} of {eid}\n".encode())


def problems_of(store: dict) -> list[str]:
    with pytest.raises(sm.StoreError) as exc:
        sm.Store.from_dict(store)
    return exc.value.problems


# ---------------------------------------------------------------- the manifest
def test_the_example_store_is_valid_and_lays_entries_out_as_the_hub_does():
    st = sm.Store.from_dict(doc())
    assert sorted(st.entries) == [
        "example-27b-fp8", "example-4b-bf16", "example-4b-q4km", "example-4b-q8",
        "example-4b-triage",
    ]  # fmt: skip
    e = st.entries["example-27b-fp8"]
    assert e.directory == (
        "hf/hub/models--example-org--example-27b-fp8/snapshots/"
        "174d4518adc353b21f63bbd7186645da35935aeb"
    )
    assert st.entries["example-4b-q4km"].directory == "gguf/example-org/example-4b-gguf"
    assert st.entries["example-4b-triage"].directory == "exports/2026-10-01-triage"
    assert str(st.path_of(e)).startswith("/srv/models/hf/hub/")


def test_the_digest_is_sha256_of_the_sha256sum_listing():
    e = sm.Store.from_dict(doc()).entries["example-4b-bf16"]
    listing = "".join(f"{f.sha256}  {f.path}\n" for f in sorted(e.files, key=lambda f: f.path))
    assert e.listing == listing
    assert e.digest == "sha256:" + hashlib.sha256(listing.encode()).hexdigest()
    # the order the manifest lists files in does not change it
    d = doc()
    d["models"]["example-4b-bf16"]["files"].reverse()
    assert sm.Store.from_dict(d).entries["example-4b-bf16"].digest == e.digest


@pytest.mark.parametrize("revision", ["main", "v1.0", "174d4518", "refs/pr/1", "A" * 40])
def test_a_floating_or_short_revision_is_refused(revision):
    d = doc()
    d["models"]["example-4b-bf16"]["source"]["revision"] = revision
    assert any("40-hex commit" in p for p in problems_of(d))


def test_two_entries_for_the_same_source_revision_and_quant_are_refused():
    d = doc()
    twin = copy.deepcopy(d["models"]["example-4b-q8"])
    twin["files"][0]["path"] = "copy-of-Q8_0.gguf"
    twin["served_model_name"] = "example-4b-q8-copy"
    d["models"]["example-4b-q8-copy"] = twin
    (p,) = [p for p in problems_of(d) if "one copy of each" in p]
    assert "example-4b-q8" in p and "q8_0" in p
    # another quant of the same repository and revision is a different entry: accepted
    assert "example-4b-q4km" in sm.Store.from_dict(doc()).entries


@pytest.mark.parametrize(
    ("mutate", "needle"),
    [
        (lambda m: m["example-4b-q4km"]["engines"].append("vllm"), "engine vllm cannot serve gguf"),
        (lambda m: m["example-27b-fp8"]["engines"].append("llama-server"), "llama-server cannot"),
        (lambda m: m["example-4b-triage"].pop("base"), "names the store entry it was trained"),
        (lambda m: m["example-4b-triage"].__setitem__("base", "nope"), "base 'nope' is not"),
        (lambda m: m["example-4b-triage"].pop("layout"), "an export needs layout"),
        (lambda m: m["example-4b-bf16"].__setitem__("base", "example-4b-bf16"), "only an export"),
        (
            lambda m: m["example-4b-q4km"]["files"].append(
                {"path": "split-00002.gguf", "sha256": "0" * 64, "size": 1}
            ),
            "exactly one",
        ),
        (
            lambda m: m["example-4b-bf16"]["files"][0].__setitem__("path", "../x.json"),
            "without '..'",
        ),
        (lambda m: m["example-4b-bf16"]["files"][0].__setitem__("path", "/etc/x"), "relative"),
        (lambda m: m["example-4b-bf16"]["files"][0].__setitem__("sha256", "abc"), "64 lowercase"),
        (lambda m: m["example-4b-bf16"]["files"][0].__setitem__("size", -1), "whole number"),
        (
            lambda m: m["example-4b-bf16"]["files"].append(dict(m["example-4b-bf16"]["files"][0])),
            "listed twice",
        ),
        (lambda m: m["example-4b-bf16"].pop("license"), "license"),
        (lambda m: m["example-4b-bf16"].__setitem__("engines", []), "engines must list"),
        (lambda m: m["example-4b-bf16"].__setitem__("format", "exl2"), "format must be"),
        (lambda m: m["example-4b-bf16"].__setitem__("mirror", "x"), "unknown key"),
        (lambda m: m["example-4b-bf16"]["source"].__setitem__("repo", "no-org"), "<org>/<name>"),
        (lambda m: m.__setitem__("Bad_ID", m["example-4b-q8"]), "lowercase slug"),
    ],
)
def test_malformed_entries_are_refused(mutate, needle):
    d = doc()
    mutate(d["models"])
    assert any(needle in p for p in problems_of(d)), problems_of(d)


@pytest.mark.parametrize(
    ("mutate", "needle"),
    [
        # `$` matches before a trailing newline: every pattern is anchored with \Z instead
        (lambda e: e["files"][0].__setitem__("path", "config.json\n"), "path must be relative"),
        (lambda e: e["source"].__setitem__("revision", e["source"]["revision"] + "\n"), "40-hex"),
        (lambda e: e["source"].__setitem__("repo", e["source"]["repo"] + "\n"), "<org>/<name>"),
        (lambda e: e.__setitem__("served_model_name", "x\n"), "served_model_name"),
        (lambda e: e.__setitem__("quant", "fp8\n"), "quant"),
        (lambda e: e.__setitem__("license", "apache-2.0\n"), "license"),
        (
            lambda e: e["files"].append(dict(e["files"][0], path=e["files"][0]["path"].upper())),
            "differ only by case",
        ),
    ],
)
def test_a_trailing_newline_or_a_case_twin_is_refused(mutate, needle):
    d = doc()
    mutate(d["models"]["example-27b-fp8"])
    found = problems_of(d)
    assert any(needle in p for p in found), found


@pytest.mark.static
def test_the_schema_and_the_library_agree_on_the_schema_examples_and_negatives():
    """Every schema negative is also refused by the library, and the example accepted."""
    sm.Store.from_dict(json.loads((SCHEMAS / "examples" / "model_store.valid.json").read_text()))
    negs = sorted((SCHEMAS / "negative").glob("model_store.*.json"))
    assert len(negs) >= 5
    for n in negs:
        with pytest.raises(sm.StoreError):
            sm.Store.from_dict(json.loads(n.read_text()))


# ---------------------------------------------------------------- bindings
def test_every_example_binding_resolves_to_a_store_entry():
    assert sm.bindings_problems(sm.Store.from_dict(doc()), RoleTable.from_dict(roles())) == []


def test_a_binding_without_a_store_entry_fails():
    r = roles()
    r["roles"]["main-reasoner"]["bindings"][0]["model_id"] = "example-70b"
    (p,) = sm.bindings_problems(sm.Store.from_dict(doc()), RoleTable.from_dict(r))
    assert "mdl:main-reasoner" in p and "no store entry serves model id 'example-70b'" in p


def test_a_pinned_digest_must_name_the_entry():
    r = roles()
    r["roles"]["fast-classifier"]["bindings"][0]["digest"] = "sha256:" + "1" * 64
    (p,) = sm.bindings_problems(sm.Store.from_dict(doc()), RoleTable.from_dict(r))
    assert "pinned digest sha256:1111111111" in p and "example-4b-q4km" in p


def test_a_pinned_commit_version_must_be_the_entrys_revision():
    r = roles()
    r["roles"]["main-reasoner"]["bindings"][0]["version"] = "f" * 40
    (p,) = sm.bindings_problems(sm.Store.from_dict(doc()), RoleTable.from_dict(r))
    assert "is not the store entry example-27b-fp8's revision" in p


def test_the_engine_decides_which_entry_a_shared_model_id_is():
    d = doc()
    d["models"]["example-4b-q8"]["served_model_name"] = "example-4b"  # two quants, one id
    st = sm.Store.from_dict(d)
    entry, _ = sm.resolve_binding(st, "example-4b", engine="llama-server")
    assert entry.id == "example-4b-q4km"  # q8 is studio-only
    entry, why = sm.resolve_binding(st, "example-4b", engine="unsloth-studio")
    assert entry is None and "ambiguous" in why
    entry, _ = sm.resolve_binding(st, "example-4b", engine="unsloth-studio",
                                  digest=st.entries["example-4b-q8"].digest)  # fmt: skip
    assert entry.id == "example-4b-q8"
    entry, why = sm.resolve_binding(st, "example-27b", engine="llama-server")
    assert entry is None and "may be served by llama-server" in why


# ---------------------------------------------------------------- converted_from
def test_converted_from_is_parsed_only_on_a_gguf_entry():
    """A gguf entry carries ``converted_from``; an hf entry does not (it is itself the upstream);
    an export does not either (its ``base`` already names the entry it was trained from)."""
    st = sm.Store.from_dict(doc())
    assert st.entries["example-4b-q4km"].converted_from == "example-4b-bf16"
    assert st.entries["example-4b-bf16"].converted_from == ""
    assert st.entries["example-4b-triage"].converted_from == ""


@pytest.mark.parametrize(
    ("victim", "needle"),
    [
        ("example-4b-bf16", "only a gguf entry has a converted_from"),
        ("example-4b-triage", "only a gguf entry has a converted_from"),
    ],
)
def test_converted_from_is_refused_on_any_non_gguf_format(victim, needle):
    d = doc()
    d["models"][victim]["converted_from"] = "example-4b-bf16"
    assert any(needle in p for p in problems_of(d))


def test_converted_from_must_be_an_id_pattern():
    d = doc()
    d["models"]["example-4b-q4km"]["converted_from"] = "Not-An-Id"
    assert any("converted_from must be a store entry id" in p for p in problems_of(d))


def test_converted_from_must_resolve_and_point_at_an_hf_entry():
    """The id must be another entry, never the gguf's own id; and must be ``format: hf`` (the
    safetensors source an adapter is fine-tuned from; a gguf-to-gguf conversion carries no
    reproducible base for adapter_fits_served to reason about)."""
    d = doc()
    d["models"]["example-4b-q4km"]["converted_from"] = "example-4b-q4km"
    assert any("cannot be converted from itself" in p for p in problems_of(d))

    d = doc()
    d["models"]["example-4b-q4km"]["converted_from"] = "example-7b-nowhere"
    assert any(
        "converted_from 'example-7b-nowhere' is not a store entry" in p for p in problems_of(d)
    )

    d = doc()
    # points at another gguf, not an hf entry
    d["models"]["example-4b-q4km"]["converted_from"] = "example-4b-q8"
    assert any(
        "converted_from 'example-4b-q8' is gguf, must be an hf entry" in p for p in problems_of(d)
    )


# ---------------------------------------------------------------- adapter_fits_served
def test_adapter_fits_served_matches_via_the_served_gguf_converted_from():
    """An export whose ``base`` is the hf entry fits the gguf conversion of that hf entry
    (``base == served.converted_from``): the usual case, llama-server serves gguf, Unsloth
    Studio trains on the hf model."""
    d = _llama_doc()
    st = sm.Store.from_dict(d)
    assert sm.adapter_fits_served(st, "example-4b-q4km", [_fit(d, "q1", "example-4b-triage")]) == []


def test_adapter_fits_served_matches_directly_when_the_base_is_the_served_entry():
    """An unusual but valid case: the served entry is itself the base (e.g. the adapter was
    trained on an hf entry served through the Unsloth Studio engine)."""
    d = _llama_doc()
    st = sm.Store.from_dict(d)
    assert sm.adapter_fits_served(st, "example-4b-bf16", [_fit(d, "q1", "example-4b-triage")]) == []


def test_adapter_fits_served_refuses_a_wrong_base_and_names_both_entries():
    """An adapter whose ``base`` is neither the served entry nor its ``converted_from`` is
    refused; the message names the adapter id, both candidate bases and the adapter's own
    base."""
    d = _llama_doc()
    # a sibling hf entry and an export trained from it
    d["models"]["other-4b-bf16"] = copy.deepcopy(d["models"]["example-4b-bf16"])
    d["models"]["other-4b-bf16"]["source"]["revision"] = "a" + "b" * 39
    d["models"]["other-4b-bf16"]["served_model_name"] = "other-4b-bf16"
    d["models"]["other-triage"] = copy.deepcopy(d["models"]["example-4b-triage"])
    d["models"]["other-triage"]["base"] = "other-4b-bf16"
    d["models"]["other-triage"]["source"] = {"run": "2026-10-02-other"}
    d["models"]["other-triage"]["served_model_name"] = "other-triage"
    st = sm.Store.from_dict(d)
    (p,) = sm.adapter_fits_served(st, "example-4b-q4km", [_fit(d, "bad", "other-triage")])
    assert "adapter 'bad'" in p
    assert "store entry 'other-triage'" in p
    assert "base 'other-4b-bf16'" in p
    assert "example-4b-q4km" in p
    assert "converted_from 'example-4b-bf16'" in p


def test_adapter_fits_served_refuses_when_the_served_entry_has_no_converted_from():
    """A gguf served entry with no ``converted_from`` leaves only the direct match
    (``base == served.id``), which an adapter trained on the hf cannot have; the message says
    the served entry has no ``converted_from``."""
    d = _llama_doc()
    d["models"]["example-4b-q4km"].pop("converted_from", None)
    st = sm.Store.from_dict(d)
    (p,) = sm.adapter_fits_served(st, "example-4b-q4km", [_fit(d, "q1", "example-4b-triage")])
    assert "base 'example-4b-bf16'" in p
    assert "example-4b-q4km" in p
    assert "no `converted_from` field" in p


def test_adapter_fits_served_refuses_an_adapter_whose_manifest_entry_has_no_base():
    """A non-export manifest entry (a published gguf LoRA, say) carries no ``base`` at all; the
    message names which field is missing on which entry."""
    d = _llama_doc()
    # the gguf entry example-4b-q8 has no base; use it as an adapter's store_id
    st = sm.Store.from_dict(d)
    (p,) = sm.adapter_fits_served(
        st, "example-4b-q4km", [{"id": "q1", "store_id": "example-4b-q8"}]
    )
    assert "adapter 'q1'" in p
    assert "store entry 'example-4b-q8'" in p
    assert "format is 'gguf'" in p
    assert "must be 'export'" in p


def test_adapter_fits_served_refuses_a_safetensors_export_adapter():
    """llama-server loads only gguf: an export whose ``layout`` is not ``gguf`` is refused,
    and the message names the adapter and the actual layout."""
    d = doc()  # the canonical triage is a safetensors export (layout: safetensors)
    st = sm.Store.from_dict(d)
    (p,) = sm.adapter_fits_served(
        st, "example-4b-bf16", [{"id": "q1", "store_id": "example-4b-triage"}]
    )
    assert "adapter 'q1'" in p
    assert "store entry 'example-4b-triage'" in p
    assert "layout is 'safetensors'" in p
    assert "must be 'gguf'" in p


def test_adapter_fits_served_refuses_a_wrong_run_and_names_both_values():
    """An adapter whose role-side ``run`` differs from the manifest entry's ``source.run``
    would mount the wrong directory while keeping the fitting ``store_id``; the message names
    both values."""
    d = _llama_doc()
    st = sm.Store.from_dict(d)
    a = _fit(d, "q1", "example-4b-triage")
    a["run"] = "2025-01-01-stale"
    (p,) = sm.adapter_fits_served(st, "example-4b-q4km", [a])
    assert "adapter 'q1'" in p
    assert "'2025-01-01-stale'" in p
    assert "'2026-10-01-triage'" in p


def test_adapter_fits_served_refuses_a_wrong_file_and_names_the_manifests_files():
    """An adapter whose role-side ``file`` is not among the manifest entry's files would mount
    a file whose bytes nothing pins; the message names both."""
    d = _llama_doc()
    st = sm.Store.from_dict(d)
    a = _fit(d, "q1", "example-4b-triage")
    a["file"] = "other.gguf"
    (p,) = sm.adapter_fits_served(st, "example-4b-q4km", [a])
    assert "adapter 'q1'" in p
    assert "'other.gguf'" in p
    assert "'adapter.gguf'" in p


def test_adapter_fits_served_refuses_a_wrong_digest_and_names_both_values():
    """An adapter whose role-side ``digest`` differs from the manifest entry's sha256 for the
    file would keep the pinned bytes against the role's expected hash and let a swap in the
    store slip through."""
    d = _llama_doc()
    st = sm.Store.from_dict(d)
    a = _fit(d, "q1", "example-4b-triage")
    a["digest"] = "sha256:" + "c" * 64
    (p,) = sm.adapter_fits_served(st, "example-4b-q4km", [a])
    assert "adapter 'q1'" in p
    assert "'sha256:" + "c" * 64 + "'" in p
    assert "'sha256:" + _ADAPTER_SHA + "'" in p
    # the right value in a spelling the role refuses is refused here too
    for other in (_ADAPTER_SHA, "sha256:" + _ADAPTER_SHA.upper(), "sha256:sha256:" + _ADAPTER_SHA):
        a["digest"] = other
        assert len(sm.adapter_fits_served(st, "example-4b-q4km", [a])) == 1, other


def test_adapter_fits_served_refuses_an_adapter_missing_run_file_or_digest():
    """A role-side mapping without ``run``, ``file`` or ``digest`` has nothing to compare with
    the manifest; the role would mount a right-named entry with wrong bytes beside it."""
    d = _llama_doc()
    st = sm.Store.from_dict(d)
    probs = sm.adapter_fits_served(
        st, "example-4b-q4km", [{"id": "q1", "store_id": "example-4b-triage"}]
    )
    joined = "\n".join(probs)
    assert "no 'run'" in joined
    assert "no 'file'" in joined


def test_adapter_fits_served_refuses_an_adapter_not_in_the_manifest():
    d = _llama_doc()
    st = sm.Store.from_dict(d)
    (p,) = sm.adapter_fits_served(st, "example-4b-q4km", [{"id": "q1", "store_id": "ghost"}])
    assert "adapter 'q1'" in p
    assert "store entry 'ghost'" in p
    assert "not in the model store manifest" in p
    assert "served entry is 'example-4b-q4km'" in p


def test_adapter_fits_served_refuses_when_the_served_entry_is_unknown():
    d = _llama_doc()
    st = sm.Store.from_dict(d)
    probs = sm.adapter_fits_served(st, "ghost-base", [_fit(d, "q1", "example-4b-triage")])
    assert len(probs) == 1 and "the served entry 'ghost-base' is not in the store" in probs[0]


def test_adapter_fits_served_reports_every_bad_adapter_not_just_the_first():
    """The function returns a list: every adapter is checked, and every problem is reported."""
    d = _llama_doc()
    st = sm.Store.from_dict(d)
    probs = sm.adapter_fits_served(
        st,
        "example-4b-q4km",
        [
            _fit(d, "q1", "example-4b-triage"),  # OK
            {"id": "q2", "store_id": "ghost"},  # missing
            {"id": "q3", "store_id": "example-4b-q8"},  # wrong format
        ],
    )
    assert len(probs) == 2 and "q2" in probs[0] and "q3" in probs[1]


# ---------------------------------------------------------------- on disk
def test_store_check_passes_on_the_manifests_files_and_fails_on_a_changed_byte(tmp_path, capsys):
    build(tmp_path, doc())
    args = ["models", "store", "check", str(EXAMPLE / "model_store.json"), "--root", str(tmp_path)]
    assert hnx(args) == 0
    assert "5 store entries match the manifest by sha256" in capsys.readouterr().out
    target = tmp_path / sm.Store.from_dict(doc()).entries["example-4b-triage"].directory
    blob = target / "model.safetensors"
    blob.write_bytes(blob.read_bytes().upper())  # same size, other bytes
    assert hnx(args) == 1
    err = capsys.readouterr().err
    assert "example-4b-triage: exports/2026-10-01-triage/model.safetensors: sha256 differs" in err
    assert hnx([*args, "--sizes-only"]) == 0  # the fast pass cannot see it; the sha256 pass does
    assert hnx([*args, "--only", "example-27b-fp8"]) == 0


def test_store_check_reports_missing_resized_and_unlisted_files(tmp_path):
    build(tmp_path, doc())
    st = sm.Store.from_dict(doc())
    snap = tmp_path / st.entries["example-27b-fp8"].directory
    (snap / "tokenizer.json").unlink()
    (snap / "config.json").write_text("{}")
    (snap / "stray.safetensors").write_text("fake stray")
    meta = tmp_path / st.entries["example-4b-q4km"].directory / ".cache" / "huggingface"
    meta.mkdir(parents=True)
    (meta / "download.json").write_text("{}")  # the hub client's metadata: not a model file
    found = sm.check_disk(st, tmp_path)
    assert found == [
        "example-27b-fp8: " + st.entries["example-27b-fp8"].directory + "/config.json: size 2, "
        "manifest says 36",
        "example-27b-fp8: " + st.entries["example-27b-fp8"].directory + "/tokenizer.json: missing",
        "example-27b-fp8: "
        + st.entries["example-27b-fp8"].directory
        + "/stray.safetensors: not in the manifest",
    ]
    assert sm.check_disk(st, tmp_path, only=["nope"]) == ["nope: not a store entry"]


def test_store_check_follows_the_hub_cache_symlinks(tmp_path):
    st = sm.Store.from_dict(doc())
    e = st.entries["example-4b-bf16"]
    blobs = tmp_path / "hf/hub/models--example-org--example-4b/blobs"
    blobs.mkdir(parents=True)
    snap = tmp_path / e.directory
    snap.mkdir(parents=True)
    for f in e.files:
        (blobs / f.sha256).write_bytes(f"fake {f.path} of {e.id}\n".encode())
        (snap / f.path).symlink_to(Path("../../blobs") / f.sha256)
    assert sm.check_disk(st, tmp_path, only=[e.id]) == []


def test_store_check_refuses_a_listed_file_or_directory_that_resolves_out_of_place(tmp_path):
    """A snapshot link may point at its repository's blobs/, nowhere else: a link out of the
    store keeps the verified digest while the bytes behind it are nobody's to manage."""
    build(tmp_path / "srv", doc())
    st = sm.Store.from_dict(doc())
    outside = tmp_path / "outside"
    outside.mkdir()
    e = st.entries["example-27b-fp8"]
    snap = tmp_path / "srv" / e.directory
    f0 = sorted(e.files, key=lambda f: f.path)[0]
    (outside / "blob").write_bytes((snap / f0.path).read_bytes())  # the right bytes, elsewhere
    (snap / f0.path).unlink()
    (snap / f0.path).symlink_to(outside / "blob")
    found = sm.check_disk(st, tmp_path / "srv", only=[e.id])
    assert len(found) == 1 and "/" + f0.path + ": resolves to " in found[0], found
    assert "outside the entry and its repository's blobs/" in found[0]
    # an export (no blobs/) may not link out of its own directory either
    x = st.entries["example-4b-triage"]
    xdir = tmp_path / "srv" / x.directory
    x0 = x.files[0]
    (outside / "x").write_bytes((xdir / x0.path).read_bytes())
    (xdir / x0.path).unlink()
    (xdir / x0.path).symlink_to(outside / "x")
    assert "outside the entry" in sm.check_disk(st, tmp_path / "srv", only=[x.id])[0]
    # a symlinked entry directory is refused whole
    g = st.entries["example-4b-q4km"]
    gdir = tmp_path / "srv" / g.directory
    gdir.rename(outside / "gguf")
    gdir.symlink_to(outside / "gguf")
    (found,) = sm.check_disk(st, tmp_path / "srv", only=[g.id])
    assert "not itself" in found
    # a dotfile is a file an engine may read: reported, unlike the hub client's metadata
    (snap / ".evil.py").write_text("fake")
    assert any(".evil.py: not in the manifest" in p for p in sm.check_disk(st, tmp_path / "srv"))


def test_the_cli_validates_lists_and_resolves(tmp_path, capsys):
    store = str(EXAMPLE / "model_store.json")
    assert (
        hnx(["models", "store", "validate", store, "--roles", str(EXAMPLE / "model_roles.json")])
        == 0
    )
    assert hnx(["models", "store", "list", store, "--json"]) == 0
    rows = json.loads(capsys.readouterr().out.split("\n", 1)[1])
    assert {r["id"]: r["digest"] for r in rows}["example-4b-q4km"].startswith("sha256:")
    bad = tmp_path / "store.json"
    d = doc()
    d["models"]["example-4b-bf16"]["source"]["revision"] = "main"
    bad.write_text(json.dumps(d))
    assert hnx(["models", "store", "validate", str(bad)]) == 1
    r = roles()
    r["roles"]["triage"]["bindings"][0]["model_id"] = "example-4b-unknown"
    rp = tmp_path / "roles.json"
    rp.write_text(json.dumps(r))
    assert hnx(["models", "store", "validate", store, "--roles", str(rp)]) == 1
    assert "example-4b-unknown" in capsys.readouterr().err
    assert hnx(["models", "store", "check", str(tmp_path / "absent.json")]) == 2
    # a readable but invalid role table is invalid input (1, as `models serving` reports it);
    # one that is not JSON is unreadable (2)
    r = roles()
    r["roles"]["triage"]["bindings"] = ["svc:inference-triage"]
    rp.write_text(json.dumps(r))
    assert hnx(["models", "store", "validate", store, "--roles", str(rp)]) == 1
    rp.write_text("{not json")
    assert hnx(["models", "store", "validate", store, "--roles", str(rp)]) == 2


def test_the_cli_checks_llamacpp_instances_adapters_against_the_store(tmp_path, capsys):
    d = _llama_doc()
    store_path = tmp_path / "model_store.json"
    store_path.write_text(json.dumps(d))
    store = str(store_path)
    inst = tmp_path / "instances.json"
    full_adapter = _fit(d, "q1", "example-4b-triage")
    args = ["models", "store", "validate", store, "--instances", str(inst)]

    # a matching pair (triage adapter base is example-4b-bf16; served q4km's converted_from
    # is example-4b-bf16): passes, and the summary line names what was compared
    inst.write_text(json.dumps({"instances": [{
        "logical_id": "inference-small", "model_store_id": "example-4b-q4km",
        "adapters": [full_adapter],
    }]}))  # fmt: skip
    assert hnx(args) == 0
    assert "models: 1 instance(s), 1 adapter(s) compared" in capsys.readouterr().out

    # a wrong base: refused and the message names the instance and the adapter
    inst.write_text(json.dumps({"instances": [{
        "logical_id": "inference-small",
        "model_store_id": "example-27b-fp8",  # the triage adapter is not for this
        "adapters": [full_adapter],
    }]}))  # fmt: skip
    assert hnx(args) == 1
    cap = capsys.readouterr()
    assert "instance 'inference-small'" in cap.err and "adapter 'q1'" in cap.err
    assert "models: 1 instance(s), 1 adapter(s) compared" in cap.out  # still printed

    # a wrong run on the adapter mapping: refused, 1
    stale = {**full_adapter, "run": "2025-01-01-stale"}
    inst.write_text(json.dumps({"instances": [{
        "logical_id": "inference-small", "model_store_id": "example-4b-q4km",
        "adapters": [stale],
    }]}))  # fmt: skip
    assert hnx(args) == 1
    assert "'2025-01-01-stale'" in capsys.readouterr().err

    # adapters: [] is fine and counts zero
    inst.write_text(json.dumps({"instances": [{
        "logical_id": "inference-small", "model_store_id": "example-4b-q4km", "adapters": [],
    }]}))  # fmt: skip
    assert hnx(args) == 0
    assert "models: 1 instance(s), 0 adapter(s) compared" in capsys.readouterr().out

    # a mis-spelt 'adapters' key reads as 'no adapters' and would let a wrong adapter slip
    # through: refused as malformed, exit 2
    inst.write_text(json.dumps({"instances": [{
        "logical_id": "inference-small", "model_store_id": "example-4b-q4km",
        "llamacpp_adapters": [full_adapter],
    }]}))  # fmt: skip
    assert hnx(args) == 2
    assert "unknown key(s)" in capsys.readouterr().err

    # no 'adapters' key at all: exit 2 ('compared nothing' never passes silently)
    inst.write_text(json.dumps({"instances": [{
        "logical_id": "inference-small", "model_store_id": "example-4b-q4km",
    }]}))  # fmt: skip
    assert hnx(args) == 2
    assert "no 'adapters' key" in capsys.readouterr().err

    # no 'model_store_id': exit 2 (malformed, not 1)
    inst.write_text(json.dumps({"instances": [{
        "logical_id": "inference-small", "adapters": [],
    }]}))  # fmt: skip
    assert hnx(args) == 2
    assert "no 'model_store_id'" in capsys.readouterr().err

    # instances: []: exit 2 (nothing compared is never a pass)
    inst.write_text(json.dumps({"instances": []}))
    assert hnx(args) == 2
    assert "'instances' is empty" in capsys.readouterr().err

    # a malformed file: exit 2 (unreadable input), not 1 (invalid)
    inst.write_text("{not json")
    assert hnx(args) == 2
    # top-level shape wrong: 2 too
    inst.write_text(json.dumps([{"logical_id": "x"}]))
    assert hnx(args) == 2

    # not UTF-8: exit 2 with a 'not UTF-8' message, not a traceback
    inst.write_bytes(b"\xff\xfe\xfd\xfc")
    assert hnx(args) == 2
    assert "not UTF-8" in capsys.readouterr().err

    # an instance hidden from the comparison: another key beside 'instances', or a key given
    # twice, of which json would keep the last alone
    good = {"logical_id": "a", "model_store_id": "example-4b-q4km", "adapters": []}
    inst.write_text(json.dumps({"instances": [good], "Instances": [{**good, "adapters": [stale]}]}))
    assert hnx(args) == 2
    twice = json.dumps(good)[:-1] + ', "adapters": []}'
    inst.write_text('{"instances": [' + twice + "]}")
    assert hnx(args) == 2
    assert "given twice: ['adapters']" in capsys.readouterr().err
    # nested deeper than the reader goes: a line, not a traceback
    inst.write_text("[" * 200_000)
    assert hnx(args) == 2
    # an empty file name is a wrong call, not "no check asked for"
    assert hnx([*args[:-1], ""]) == 2


@pytest.mark.static
def test_the_store_library_is_standard_library_only():
    src = (ROOT / "homelabnext" / "models" / "store.py").read_text()
    imports = {
        line.split()[1].split(".")[0]
        for line in src.splitlines()
        if line.startswith(("import ", "from ")) and not line.startswith("from __future__")
    }
    assert imports <= set(sys.stdlib_module_names)


# ---------------------------------------------------------------- split GGUF series
# the example's one-file q8_0 GGUF entry and a safetensors one, by their shape (not their ids)
Q8 = next(k for k, e in doc()["models"].items() if e["format"] == "gguf" and e["quant"] == "q8_0")
BF16 = next(k for k, e in doc()["models"].items() if e["format"] == "hf")
SINGLE_Q8 = doc()["models"][Q8]["files"][0]["path"]


def _split(n_of: int, *, have=None, stem="model-Q8_0", sub="Q8_0", total=None) -> list:
    total = n_of if total is None else total
    return [
        {"path": f"{sub + '/' if sub else ''}{stem}-{n:05d}-of-{total:05d}.gguf",
         "sha256": hashlib.sha256(f"shard {n}".encode()).hexdigest(), "size": n}
        for n in (have if have is not None else range(1, n_of + 1))
    ]  # fmt: skip


def _with_files(files: list) -> dict:
    d = doc()
    d["models"][Q8]["files"] = files
    return d


def test_a_complete_split_series_in_a_subdirectory_is_one_gguf_entry():
    st = sm.Store.from_dict(_with_files(_split(6)))
    e = st.entries[Q8]
    assert e.model_file == "Q8_0/model-Q8_0-00001-of-00006.gguf"
    assert len(e.files) == 6 and e.size == sum(range(1, 7))
    # every shard is pinned: the digest is over all six lines, in path order
    lines = e.listing.splitlines()
    assert len(lines) == 6 and lines == sorted(lines, key=lambda line: line.split("  ", 1)[1])
    assert e.digest == "sha256:" + hashlib.sha256(e.listing.encode()).hexdigest()
    # a series of one, and a series at the entry's top level, are series too
    assert sm.Store.from_dict(_with_files(_split(1, sub=""))).entries[Q8].model_file \
        == "model-Q8_0-00001-of-00001.gguf"  # fmt: skip
    # a single file is its own model file; safetensors have none
    single = sm.Store.from_dict(doc()).entries
    assert single[Q8].model_file == SINGLE_Q8
    assert single[BF16].model_file == ""


@pytest.mark.parametrize(
    ("files", "needle"),
    [
        (_split(6, have=[1, 2, 3, 5, 6]), "incomplete series model-Q8_0-*-of-00006: missing 00004"),
        (_split(6, have=[2, 3, 4, 5, 6]), "missing 00001"),
        (_split(3, have=[1, 2, 3, 4]), "out of range 00004"),
        (_split(2, have=[0, 1, 2]), "out of range 00000"),
        (_split(2) + _split(2, stem="model-Q4_K_M"), "mixed quants or series"),
        (_split(2) + _split(3, sub="other"), "mixed quants or series"),
        (_split(2, have=[1]) + _split(3, have=[2, 3], total=3), "mixed quants or series"),
        ([*_split(2), {"path": "model-Q8_0.gguf", "sha256": "0" * 64, "size": 1}],
         "single-file model-Q8_0.gguf beside"),
        (_split(2, stem="model-Q4_K_M"), "does not carry the entry's quant 'q8_0'"),
        ([{"path": "README.md", "sha256": "0" * 64, "size": 1}], "it lists no .gguf"),
    ],
)  # fmt: skip
def test_a_partial_mixed_or_mislabelled_split_series_is_refused(files, needle):
    found = problems_of(_with_files(files))
    assert any(needle in p for p in found), found
    assert any("exactly one model" in p or "quant" in p for p in found)


def test_store_check_verifies_every_shard_and_refuses_a_linked_subdirectory(tmp_path):
    d = _with_files(_split(3))
    st = sm.Store.from_dict(d)
    e = st.entries[Q8]
    edir = tmp_path / "srv" / e.directory
    for f in e.files:
        (edir / f.path).parent.mkdir(parents=True, exist_ok=True)
        (edir / f.path).write_bytes(
            f"shard {int(f.path[-20:-15])}".encode()[: f.size].ljust(f.size)
        )
    # the sizes are the shard numbers; bytes are checked by --sizes-only off below
    assert sm.check_disk(st, tmp_path / "srv", only=[e.id], sizes_only=True) == []
    (edir / e.files[1].path).unlink()
    assert sm.check_disk(st, tmp_path / "srv", only=[e.id], sizes_only=True) == [
        f"{e.id}: {e.directory}/{e.files[1].path}: missing"
    ]
    # the quant subdirectory may not be a link out of the entry, even with the right bytes behind it
    outside = tmp_path / "outside"
    (edir / "Q8_0").rename(outside)
    (edir / "Q8_0").symlink_to(outside)
    found = sm.check_disk(st, tmp_path / "srv", only=[e.id], sizes_only=True)
    assert any("outside the entry" in p for p in found), found
