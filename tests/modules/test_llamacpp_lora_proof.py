# SPDX-License-Identifier: Apache-2.0
"""lora-proof.py's stdlib pieces — the GGUF reader, target picker and LoRA GGUF writer. These run
without docker: the test writes a minimal base GGUF, exercises the picker and writer, then parses
the result and checks the keys, suffixes and ne shapes the inference slot's adapter loader
(`ggml-org/<upstream-repo>` at sha 6790357d4) requires (verbatim non-embedding check:
`model_tensor->ne[0] != w.a->ne[0] || model_tensor->ne[1] != w.b->ne[1]`)."""

from __future__ import annotations

import importlib.util
import struct
from pathlib import Path

PROOF = Path(__file__).parent.parent.parent / "modules" / "llamacpp" / "tools" / "lora-proof.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("loraproof", PROOF)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _pack_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("<Q", len(b)) + b


def _write_minimal_base_gguf(path: Path, arch: str = "llama") -> None:
    """A minimal GGUF the reader must handle: magic/version/counts, one KV
    (general.architecture=<arch>), two F32 tensors blk.0.attn_q.weight and blk.0.attn_v.weight,
    both [16,16], zero-filled."""
    header = struct.pack("<II", 0x46554747, 3) + struct.pack("<QQ", 2, 1)
    kvs = _pack_str("general.architecture") + struct.pack("<I", 8) + _pack_str(arch)
    ti1 = (
        _pack_str("blk.0.attn_q.weight")
        + struct.pack("<I", 2)
        + struct.pack("<QQ", 16, 16)
        + struct.pack("<IQ", 0, 0)
    )
    ti2 = (
        _pack_str("blk.0.attn_v.weight")
        + struct.pack("<I", 2)
        + struct.pack("<QQ", 16, 16)
        + struct.pack("<IQ", 0, 256 * 4)
    )
    with open(path, "wb") as f:
        f.write(header + kvs + ti1 + ti2)
        pos = f.tell()
        pad = (-pos) % 32
        f.write(b"\x00" * pad)
        f.write(struct.pack("<256f", *([0.0] * 256)))
        f.write(struct.pack("<256f", *([0.0] * 256)))


def test_read_base_gguf_returns_arch_and_tensor_infos(tmp_path):
    m = _load_module()
    base = tmp_path / "base.gguf"
    _write_minimal_base_gguf(base, arch="llama")
    arch, tensor_infos = m.read_base_gguf(base)
    assert arch == "llama"
    names = [n for n, _ in tensor_infos]
    assert names == ["blk.0.attn_q.weight", "blk.0.attn_v.weight"]
    assert all(d == [16, 16] for _, d in tensor_infos)


def test_read_base_gguf_rejects_a_file_that_is_not_gguf(tmp_path):
    import pytest

    m = _load_module()
    bad = tmp_path / "not-gguf.bin"
    bad.write_bytes(b"\x00\x01\x02\x03XXXX")
    with pytest.raises(RuntimeError, match="bad magic"):
        m.read_base_gguf(bad)


def test_pick_targets_prefers_attn_q_and_attn_v():
    m = _load_module()
    infos = [
        ("token_embd.weight", [128, 256]),
        ("blk.0.attn_q.weight", [128, 128]),
        ("blk.0.attn_k.weight", [128, 128]),
        ("blk.0.attn_v.weight", [128, 128]),
        ("blk.0.ffn_norm.weight", [128]),
        ("output.weight", [128, 256]),
    ]
    targets = m.pick_targets(infos)
    picked = sorted(n for n, _ in targets)
    assert picked == ["blk.0.attn_q.weight", "blk.0.attn_v.weight"], picked


def test_pick_targets_falls_back_when_q_and_v_are_absent():
    """A base with only attn_output.weight should still get targets (last-ditch fallback)."""
    m = _load_module()
    infos = [("blk.0.attn_output.weight", [128, 128])]
    targets = m.pick_targets(infos)
    assert [n for n, _ in targets] == ["blk.0.attn_output.weight"]


def test_make_adapter_tensors_shapes():
    m = _load_module()
    targets = [("blk.0.attn_q.weight", [16, 32])]
    tensors = m.make_adapter_tensors(targets, rank=4, sigma=0.3, seed=1)
    assert len(tensors) == 2
    by_name = {name: (dims, data) for name, dims, data in tensors}
    # The adapter loader's non-embedding check: model_tensor->ne[0] (=16) == A->ne[0]
    # and model_tensor->ne[1] (=32) == B->ne[1]; and A->ne[1] == B->ne[0] (rank).
    a_dims, a_data = by_name["blk.0.attn_q.weight.lora_a"]
    b_dims, b_data = by_name["blk.0.attn_q.weight.lora_b"]
    assert a_dims == [16, 4], a_dims
    assert b_dims == [4, 32], b_dims
    assert len(a_data) == 16 * 4
    assert len(b_data) == 4 * 32


def test_write_lora_gguf_has_the_metadata_the_adapter_loader_requires(tmp_path):
    """The adapter loader at sha 6790357d4 refuses an adapter that has anything other than
    general.type=adapter, adapter.type=lora, or an architecture != base. Verify all three KVs
    come out right, plus the adapter.lora.alpha float."""
    m = _load_module()
    base = tmp_path / "base.gguf"
    _write_minimal_base_gguf(base, arch="llama")
    arch, tensor_infos = m.read_base_gguf(base)
    targets = m.pick_targets(tensor_infos)
    out = tmp_path / "lora.gguf"
    m.generate_lora(base, out, arch, targets, rank=4, alpha=4.0, sigma=0.3, seed=1)

    with open(out, "rb") as f:
        assert struct.unpack("<I", f.read(4))[0] == 0x46554747
        assert struct.unpack("<I", f.read(4))[0] == 3  # GGUF v3
        tcount = struct.unpack("<Q", f.read(8))[0]
        kvcount = struct.unpack("<Q", f.read(8))[0]
        assert tcount == 4  # 2 targets, 2 halves each
        kvs = {}
        for _ in range(kvcount):
            key = m._read_string(f)
            vt = struct.unpack("<I", f.read(4))[0]
            val = m._read_value(f, vt)
            kvs[key] = val
    assert kvs["general.type"] == "adapter"
    assert kvs["general.architecture"] == "llama"
    assert kvs["adapter.type"] == "lora"
    assert abs(kvs["adapter.lora.alpha"] - 4.0) < 1e-6
    assert kvs["general.alignment"] == 32


def test_write_lora_gguf_tensors_have_the_shape_the_adapter_loader_checks(tmp_path):
    """The verbatim non-embedding check in the adapter loader is `model_tensor->ne[0] !=
    w.a->ne[0] || model_tensor->ne[1] != w.b->ne[1]`. For base ne=[16,16] and rank 4, the
    adapter tensors must be A ne=[16,4] and B ne=[4,16]."""
    m = _load_module()
    base = tmp_path / "base.gguf"
    _write_minimal_base_gguf(base)
    arch, tensor_infos = m.read_base_gguf(base)
    targets = m.pick_targets(tensor_infos)
    out = tmp_path / "lora.gguf"
    m.generate_lora(base, out, arch, targets, rank=4, alpha=4.0, sigma=0.3, seed=1)

    with open(out, "rb") as f:
        # skip header + KVs
        f.seek(0)
        struct.unpack("<II", f.read(8))
        tcount = struct.unpack("<Q", f.read(8))[0]
        kvcount = struct.unpack("<Q", f.read(8))[0]
        for _ in range(kvcount):
            m._read_string(f)
            vt = struct.unpack("<I", f.read(4))[0]
            m._read_value(f, vt)
        tinfos = []
        for _ in range(tcount):
            name = m._read_string(f)
            nd = struct.unpack("<I", f.read(4))[0]
            dims = list(struct.unpack("<" + "Q" * nd, f.read(8 * nd)))
            tt = struct.unpack("<I", f.read(4))[0]
            off = struct.unpack("<Q", f.read(8))[0]
            tinfos.append((name, dims, tt, off))

    by_name = {t[0]: (t[1], t[2]) for t in tinfos}
    for base_name in ("blk.0.attn_q.weight", "blk.0.attn_v.weight"):
        a_dims, a_type = by_name[f"{base_name}.lora_a"]
        b_dims, b_type = by_name[f"{base_name}.lora_b"]
        assert a_dims == [16, 4]  # ne[0]=in_dim (16), ne[1]=rank (4)
        assert b_dims == [4, 16]  # ne[0]=rank (4), ne[1]=out_dim (16)
        assert a_type == 0 and b_type == 0  # GGML_TYPE_F32


def test_two_adapters_with_different_seeds_have_different_bytes(tmp_path):
    """A and B must be distinguishable; if the seed did not change the bytes, the proof would
    always report Q2 (only_A == only_B) FAIL for a reason unrelated to the serving flags."""
    m = _load_module()
    base = tmp_path / "base.gguf"
    _write_minimal_base_gguf(base)
    arch, tensor_infos = m.read_base_gguf(base)
    targets = m.pick_targets(tensor_infos)
    out_a = tmp_path / "a.gguf"
    out_b = tmp_path / "b.gguf"
    m.generate_lora(base, out_a, arch, targets, rank=4, alpha=4.0, sigma=0.3, seed=1)
    m.generate_lora(base, out_b, arch, targets, rank=4, alpha=4.0, sigma=0.3, seed=2)
    assert out_a.read_bytes() != out_b.read_bytes()
    # Headers the same length (same tensor set), but data differs.
    assert out_a.stat().st_size == out_b.stat().st_size


def test_lora_tensor_data_can_be_read_back_from_the_file_at_its_offset(tmp_path):
    """The adapter loader reads each tensor from its declared offset. Verify we can read a
    float at the first tensor's offset and it matches the generator's first drawn value."""
    m = _load_module()
    base = tmp_path / "base.gguf"
    _write_minimal_base_gguf(base)
    arch, tensor_infos = m.read_base_gguf(base)
    targets = m.pick_targets(tensor_infos)
    out = tmp_path / "lora.gguf"
    m.generate_lora(base, out, arch, targets, rank=4, alpha=4.0, sigma=0.3, seed=1)
    # Reproduce the generator's first N floats (by replaying make_adapter_tensors with the same
    # seed), find the data base offset, read the first few bytes and compare.
    tensors = m.make_adapter_tensors(targets, rank=4, sigma=0.3, seed=1)
    first = tensors[0]  # (name, dims, data)
    first_name = first[0]

    with open(out, "rb") as f:
        f.seek(0)
        struct.unpack("<II", f.read(8))
        tcount = struct.unpack("<Q", f.read(8))[0]
        kvcount = struct.unpack("<Q", f.read(8))[0]
        for _ in range(kvcount):
            m._read_string(f)
            vt = struct.unpack("<I", f.read(4))[0]
            m._read_value(f, vt)
        tinfos = []
        for _ in range(tcount):
            name = m._read_string(f)
            nd = struct.unpack("<I", f.read(4))[0]
            dims = list(struct.unpack("<" + "Q" * nd, f.read(8 * nd)))
            tt = struct.unpack("<I", f.read(4))[0]
            off = struct.unpack("<Q", f.read(8))[0]
            tinfos.append((name, dims, tt, off))
        header_end = f.tell()

    pad = (-header_end) % 32
    data_base = header_end + pad
    first_offset = {n: o for n, _, _, o in tinfos}[first_name]
    with open(out, "rb") as f:
        f.seek(data_base + first_offset)
        actual = list(struct.unpack("<4f", f.read(4 * 4)))
    # First 4 values from the generator for that tensor:
    expected = first[2][:4]
    for a, b in zip(actual, expected, strict=True):
        assert abs(a - b) < 1e-6, (a, b)
