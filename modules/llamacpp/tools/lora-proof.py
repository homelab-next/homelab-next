#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: lora-proof
#   kind: tool
#   purpose: On a seat with docker, prove the live LoRA flag semantics of the pinned llama-server build (ADR-0055 decision 10) — the three questions the serving path row owes a measurement on.
#   owner: platform
#   trigger: [manual]
#   inputs: --base <tiny-base>.gguf, --image <pinned llama-server image>, --docker <docker command, e.g. "sudo -n docker"), --rank <int> (default 4), --alpha <float> (default 4.0), --sigma <float> (default 0.3)
#   outputs: Q1 / Q2 / Q3 verdicts on stdout; the raw /lora-adapters body and the /completion comparisons printed too
#   exit:
#     "0": every question the row owes a measurement on answered the way the row expected
#     "1": a question disagreed with the row, or a precondition failed (missing docker, ...)
#     "2": usage error
"""Prove the live LoRA flag semantics of the pinned llama-server build (ADR-0055 decision 10,
module modules/llamacpp). Takes ONE input — a tiny base GGUF — and generates its own two LoRA
adapters against that base (so nobody needs to train or source them). Starts a CPU sibling of the
pinned image detached with --network none (no port published, so nothing else on the host could
answer), and probes the server through `docker exec <name> curl` on the container's loopback.

The role serves adapters with ONE `--lora-scaled <path>:0,...` (measured: see notes below) so
every adapter starts at scale 0; a request with `lora: [{id, scale: 1}]` turns one on.

The three questions the row owes a measurement on:

    (1) `GET /lora-adapters` lists one entry per adapter in the comma-separated command-line
        order, every entry at `scale: 0` (the role's rendering is <path>:0 per entry).
    (2) A `/completion` request with `lora: [{id, scale: 1}]` changes the output: naming adapter
        A differs from naming adapter B, which differs from naming none.
    (3) A `/completion` request that names no adapter is answered from the base (same output as
        a later run that first named an adapter, then named none again: no residual state).

Plus, since the live measurement on 2026-12-28 found that `--lora <paths>
--lora-init-without-apply` leaves every scale at 1.0 (Q1 fail: the flag's name is misleading;
the role therefore renders `--lora-scaled <path>:0` instead), and that an unknown id is answered
from the base without an error, this script also prints an EXTRA case to catch the first in
future builds: `lora: [{id: 0, scale: 1}]` alone must equal `lora: [{id: 0, scale: 1},
{id: 1, scale: 0}]` (an adapter a request does not name is off, same as the one it names at 0).

How the adapters are made. The LoRA tensors llama-adapter.cpp expects at this build are named
`<basename>.lora_a` and `<basename>.lora_b`, with ggml-ne shapes [in_dim, rank] and [rank,
out_dim] respectively (file src/llama-adapter.cpp of ggml-org/llama.cpp at 6790357d4: the
non-embedding shape check is `model_tensor->ne[0] != w.a->ne[0] || model_tensor->ne[1] !=
w.b->ne[1]`). The metadata keys this build requires are `general.type` = "adapter",
`general.architecture` = <base's architecture>, `adapter.type` = "lora", `adapter.lora.alpha` =
<float32> (src/llama-adapter.cpp throws on any of these being wrong). We read the base GGUF to
discover its architecture and the shape of every target weight, pick the usual LoRA targets
(`blk.*.attn_q.weight` and `blk.*.attn_v.weight`; fall back to any `blk.*.attn_*.weight` that is
not a `_norm.weight` if those are not present), and emit two adapters A and B with different
seeds. Values are F32, drawn from N(0, sigma) with sigma=0.3 by default so the combined
perturbation ΔW ≈ sqrt(rank) * sigma * sigma is large enough that even a tiny base's
greedy-decode output visibly changes (Q2 is the test that it does).

Preconditions on the seat running this: docker (or an equivalent that this script can call under
--docker, e.g. "sudo -n docker"). The default --image is a visible all-zero placeholder —
override with the pinned CPU build's real @sha256 digest."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import random
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# A visible PLACEHOLDER digest, not a real one — override with --image <ref>@sha256:<real>
# at run time. The all-zero suffix after sha256: is on purpose: a reader skimming the file must
# see at a glance that this is not a valid digest.
DEFAULT_IMAGE = (
    "ghcr.io/ggml-org/llama.cpp:"
    "server-b13235@sha256:0000000000000000000000000000000000000000000000000000000000000000"
)
LOAD_TIMEOUT_S = 180
POLL_INTERVAL_S = 2
PROMPT = "The quick brown fox"
N_PREDICT = 16
SEED = 1

# ---- GGUF constants (ggml-org/llama.cpp @ 6790357d4) ----
GGUF_MAGIC = 0x46554747  # "GGUF" little-endian
GGUF_VERSION = 3
GGUF_DEFAULT_ALIGNMENT = 32

# gguf_metadata_value_type
GGUF_VT_UINT8 = 0
GGUF_VT_INT8 = 1
GGUF_VT_UINT16 = 2
GGUF_VT_INT16 = 3
GGUF_VT_UINT32 = 4
GGUF_VT_INT32 = 5
GGUF_VT_FLOAT32 = 6
GGUF_VT_BOOL = 7
GGUF_VT_STRING = 8
GGUF_VT_ARRAY = 9
GGUF_VT_UINT64 = 10
GGUF_VT_INT64 = 11
GGUF_VT_FLOAT64 = 12

# ggml_type (only F32 is used here)
GGML_TYPE_F32 = 0

_VT_FORMATS = {
    GGUF_VT_UINT8: "B",
    GGUF_VT_INT8: "b",
    GGUF_VT_UINT16: "H",
    GGUF_VT_INT16: "h",
    GGUF_VT_UINT32: "I",
    GGUF_VT_INT32: "i",
    GGUF_VT_FLOAT32: "f",
    GGUF_VT_BOOL: "B",
    GGUF_VT_UINT64: "Q",
    GGUF_VT_INT64: "q",
    GGUF_VT_FLOAT64: "d",
}


# ---- GGUF reader (enough to discover arch + tensor shapes of the base) ----


def _read_u32(f) -> int:
    return struct.unpack("<I", f.read(4))[0]


def _read_u64(f) -> int:
    return struct.unpack("<Q", f.read(8))[0]


def _read_string(f) -> str:
    n = _read_u64(f)
    return f.read(n).decode("utf-8")


def _read_value(f, vt: int):
    if vt in _VT_FORMATS:
        code = _VT_FORMATS[vt]
        size = struct.calcsize("<" + code)
        return struct.unpack("<" + code, f.read(size))[0]
    if vt == GGUF_VT_STRING:
        return _read_string(f)
    if vt == GGUF_VT_ARRAY:
        inner_vt = _read_u32(f)
        n = _read_u64(f)
        if inner_vt == GGUF_VT_STRING:
            return [_read_string(f) for _ in range(n)]
        if inner_vt in _VT_FORMATS:
            code = _VT_FORMATS[inner_vt]
            size = struct.calcsize("<" + code)
            return list(struct.unpack("<" + str(n) + code, f.read(size * n)))
        raise ValueError(f"gguf: unsupported array inner type {inner_vt}")
    raise ValueError(f"gguf: unsupported value type {vt}")


def read_base_gguf(path: Path) -> tuple[str, list[tuple[str, list[int]]]]:
    """Return (architecture, [(tensor_name, dims_in_ne_order)]) from a GGUF file's header."""
    with open(path, "rb") as f:
        magic = _read_u32(f)
        if magic != GGUF_MAGIC:
            raise RuntimeError(f"{path}: bad magic {magic:#x}, not a GGUF file")
        version = _read_u32(f)
        if version not in (2, 3):
            raise RuntimeError(f"{path}: GGUF version {version} not supported by this script")
        tensor_count = _read_u64(f)
        kv_count = _read_u64(f)

        arch: str | None = None
        for _ in range(kv_count):
            key = _read_string(f)
            vt = _read_u32(f)
            val = _read_value(f, vt)
            if key == "general.architecture":
                arch = str(val)

        if arch is None:
            raise RuntimeError(f"{path}: no general.architecture in GGUF header")

        tensor_infos: list[tuple[str, list[int]]] = []
        for _ in range(tensor_count):
            name = _read_string(f)
            n_dims = _read_u32(f)
            dims = [_read_u64(f) for _ in range(n_dims)]
            _ = _read_u32(f)  # ggml_type
            _ = _read_u64(f)  # data offset (not needed)
            tensor_infos.append((name, dims))
        return arch, tensor_infos


# ---- GGUF writer (enough to emit a tiny LoRA adapter) ----


def _pack_string(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("<Q", len(b)) + b


def _pack_kv_string(key: str, val: str) -> bytes:
    return _pack_string(key) + struct.pack("<I", GGUF_VT_STRING) + _pack_string(val)


def _pack_kv_f32(key: str, val: float) -> bytes:
    return _pack_string(key) + struct.pack("<If", GGUF_VT_FLOAT32, val)


def _pack_kv_u32(key: str, val: int) -> bytes:
    return _pack_string(key) + struct.pack("<II", GGUF_VT_UINT32, val)


def write_lora_gguf(
    out_path: Path,
    arch: str,
    alpha: float,
    tensors: list[tuple[str, list[int], list[float]]],
) -> None:
    """Write a LoRA adapter GGUF the pinned build will load.

    tensors is a list of (name, dims_ne_order, flat_data). Each tensor is written as F32.
    Metadata KVs: general.type=adapter, general.architecture=arch, adapter.type=lora,
    adapter.lora.alpha=<alpha>, general.alignment=32 (default, but written explicitly so a reader
    does not depend on the gguf library's implicit default)."""
    kvs = b""
    kvs += _pack_kv_string("general.type", "adapter")
    kvs += _pack_kv_string("general.architecture", arch)
    kvs += _pack_kv_string("adapter.type", "lora")
    kvs += _pack_kv_f32("adapter.lora.alpha", float(alpha))
    kvs += _pack_kv_u32("general.alignment", GGUF_DEFAULT_ALIGNMENT)

    header = struct.pack("<II", GGUF_MAGIC, GGUF_VERSION) + struct.pack(
        "<QQ", len(tensors), 5
    )  # tensor_count, kv_count

    # Build tensor_infos with provisional offsets (0), then adjust once we know the data base.
    infos_parts: list[bytes] = []
    tensor_bytes: list[bytes] = []
    for name, dims, data in tensors:
        n = 1
        for d in dims:
            n *= d
        if n != len(data):
            raise RuntimeError(f"{name}: data length {len(data)} != product of dims {dims} ({n})")
        buf = struct.pack("<" + str(n) + "f", *data)
        tensor_bytes.append(buf)
        infos_parts.append(
            _pack_string(name)
            + struct.pack("<I", len(dims))
            + struct.pack("<" + str(len(dims)) + "Q", *dims)
            + struct.pack("<I", GGML_TYPE_F32)
        )

    # First pass: write offsets of 0, measure the tensor_infos section size.
    infos_zero = b""
    for ip in infos_parts:
        infos_zero += ip + struct.pack("<Q", 0)

    pre_data_size = len(header) + len(kvs) + len(infos_zero)
    data_base = pre_data_size
    pad = (GGUF_DEFAULT_ALIGNMENT - (data_base % GGUF_DEFAULT_ALIGNMENT)) % GGUF_DEFAULT_ALIGNMENT
    data_base += pad

    # Second pass: compute each tensor's offset, write the real tensor_infos.
    offsets: list[int] = []
    cur = 0
    for buf in tensor_bytes:
        offsets.append(cur)
        cur += len(buf)
        # pad tensor data to GGUF_DEFAULT_ALIGNMENT between tensors
        pad_between = (
            GGUF_DEFAULT_ALIGNMENT - (cur % GGUF_DEFAULT_ALIGNMENT)
        ) % GGUF_DEFAULT_ALIGNMENT
        cur += pad_between

    infos = b""
    for ip, off in zip(infos_parts, offsets, strict=True):
        infos += ip + struct.pack("<Q", off)

    with open(out_path, "wb") as f:
        f.write(header)
        f.write(kvs)
        f.write(infos)
        f.write(b"\x00" * pad)
        for i, buf in enumerate(tensor_bytes):
            f.write(buf)
            # pad to alignment, except after the last
            cur_off = offsets[i] + len(buf)
            if i < len(tensor_bytes) - 1:
                pad_between = (
                    GGUF_DEFAULT_ALIGNMENT - (cur_off % GGUF_DEFAULT_ALIGNMENT)
                ) % GGUF_DEFAULT_ALIGNMENT
                if pad_between:
                    f.write(b"\x00" * pad_between)


# ---- Adapter generation ----

LORA_SUFFIXES_TRIED_IN_ORDER = (
    # most common LoRA targets, in preferred order
    (".attn_q.weight", ".attn_v.weight"),
    (".attn_q.weight", ".attn_k.weight", ".attn_v.weight", ".attn_output.weight"),
)


def pick_targets(tensor_infos: list[tuple[str, list[int]]]) -> list[tuple[str, list[int]]]:
    """Pick the LoRA target weights. Prefer attn_q+attn_v; fall back to any attn_*.weight that is
    not a _norm.weight."""
    names_by_shape = [(n, dims) for n, dims in tensor_infos if len(dims) == 2]
    for group in LORA_SUFFIXES_TRIED_IN_ORDER:
        hits = [(n, d) for n, d in names_by_shape if any(n.endswith(s) for s in group)]
        if hits:
            return hits
    # last-ditch fallback: any blk.*.attn_*.weight
    hits = [
        (n, d)
        for n, d in names_by_shape
        if n.startswith("blk.") and ".attn_" in n and n.endswith(".weight") and "_norm" not in n
    ]
    if not hits:
        raise RuntimeError(
            "no suitable LoRA targets found in base GGUF "
            "(looked for blk.*.attn_[qkv].weight and attn_output.weight)"
        )
    return hits


def make_adapter_tensors(
    targets: list[tuple[str, list[int]]], rank: int, sigma: float, seed: int
) -> list[tuple[str, list[int], list[float]]]:
    """For each target with ne=[in_dim, out_dim], emit two tensors:
    <name>.lora_a with shape [in_dim, rank]  (ne[0]=in_dim, ne[1]=rank)
    <name>.lora_b with shape [rank, out_dim] (ne[0]=rank,   ne[1]=out_dim)
    with F32 values drawn from N(0, sigma). The seed is split per-tensor so two adapters generated
    with different top seeds have tensor-wise different values."""
    rng = random.Random(seed)
    out: list[tuple[str, list[int], list[float]]] = []
    for name, dims in targets:
        if len(dims) != 2:
            continue
        in_dim, out_dim = dims[0], dims[1]
        # A: [in_dim, rank]
        n_a = in_dim * rank
        # B: [rank, out_dim]
        n_b = rank * out_dim
        a_vals = [rng.gauss(0.0, sigma) for _ in range(n_a)]
        b_vals = [rng.gauss(0.0, sigma) for _ in range(n_b)]
        out.append((f"{name}.lora_a", [in_dim, rank], a_vals))
        out.append((f"{name}.lora_b", [rank, out_dim], b_vals))
    return out


def generate_lora(
    base_path: Path,
    out_path: Path,
    arch: str,
    targets: list[tuple[str, list[int]]],
    rank: int,
    alpha: float,
    sigma: float,
    seed: int,
) -> None:
    tensors = make_adapter_tensors(targets, rank, sigma, seed)
    write_lora_gguf(out_path, arch, alpha, tensors)


# ---- CLI, docker, HTTP probing ----


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--base", required=True, type=Path, help="tiny base model .gguf")
    p.add_argument("--image", default=DEFAULT_IMAGE, help="pinned llama-server image")
    p.add_argument(
        "--docker",
        default="docker",
        help='docker command (e.g. "sudo -n docker" when the seat needs sudo)',
    )
    p.add_argument("--rank", type=int, default=4, help="LoRA rank")
    p.add_argument("--alpha", type=float, default=4.0, help="LoRA alpha (adapter.lora.alpha)")
    p.add_argument(
        "--sigma",
        type=float,
        default=0.3,
        help="stdev of N(0, sigma) for A and B entries (large enough to visibly perturb outputs)",
    )
    args = p.parse_args()
    if not args.base.is_file():
        p.error(f"{args.base} is not a file")
    if args.rank <= 0:
        p.error("--rank must be positive")
    return args


def docker_argv(a: argparse.Namespace) -> list[str]:
    """The docker binary (or 'sudo -n docker') as an argv list — shlex.split, never a shell."""
    return shlex.split(a.docker)


def run(cmd: list[str], check: bool = True, timeout: int = 60) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} exited {r.returncode}:\n{r.stdout}\n{r.stderr}")
    return r


def wait_for_health(a: argparse.Namespace, name: str) -> None:
    # the probe runs INSIDE the container (`docker exec`) on the server's own loopback;
    # the port is the container's own, not published to the host (--network none)
    url = "http://127.0.0.1:8080/health"  # no-raw-endpoint: allow inside the container, --network none
    curl_cmd = [*docker_argv(a), "exec", name, "curl", "-fsS", url]
    deadline = time.monotonic() + LOAD_TIMEOUT_S
    last: str | None = None
    while time.monotonic() < deadline:
        r = run(curl_cmd, check=False, timeout=10)
        if r.returncode == 0:
            try:
                if json.loads(r.stdout).get("status") == "ok":
                    return
            except json.JSONDecodeError:
                last = f"non-JSON body: {r.stdout[:120]!r}"
        else:
            last = f"exec exit {r.returncode}, stderr={r.stderr[:120]!r}"
        time.sleep(POLL_INTERVAL_S)
    raise RuntimeError(f"/health never answered 200 in {LOAD_TIMEOUT_S}s; last: {last}")


def exec_json(a: argparse.Namespace, name: str, path: str) -> object:
    url = f"http://127.0.0.1:8080{path}"  # no-raw-endpoint: allow inside the container, on its own loopback; --network none
    r = run([*docker_argv(a), "exec", name, "curl", "-fsS", url])
    return json.loads(r.stdout)


def completion(a: argparse.Namespace, name: str, lora: list | None) -> str:
    body: dict = {
        "prompt": PROMPT,
        "n_predict": N_PREDICT,
        "temperature": 0.0,
        "seed": SEED,
        "cache_prompt": False,
    }
    if lora is not None:
        body["lora"] = lora
    data = json.dumps(body).encode()
    cmd = [
        *docker_argv(a),
        "exec",
        "-i",
        name,
        "curl",
        "-fsS",
        "-H",
        "content-type: application/json",
        "--data-binary",
        "@-",
        "http://127.0.0.1:8080/completion",  # no-raw-endpoint: allow inside the container; --network none
    ]
    r = subprocess.run(cmd, input=data, capture_output=True, timeout=240, check=True)
    body_json = json.loads(r.stdout)
    return str(body_json.get("content", ""))


def start_container(a: argparse.Namespace, name: str, stage: Path, cmd: list[str]) -> None:
    """Start the container detached, isolated on the network (no inbound or outbound). We never
    probe from the host — every probe goes through `docker exec <name> curl` on the container's
    loopback — so no port needs publishing, and `--network none` means no other service on the
    host can be confused for ours."""
    docker_run = [
        *docker_argv(a),
        "run",
        "--detach",
        "--rm",
        "--name",
        name,
        "--read-only",
        "--network",
        "none",
        "-v",
        f"{stage}:/models:ro",
        a.image,
        *cmd,
    ]
    r = run(docker_run, timeout=120)
    if not r.stdout.strip():
        raise RuntimeError(f"docker run returned no container id:\n{r.stderr}")


def stop_container(a: argparse.Namespace, name: str) -> None:
    run([*docker_argv(a), "stop", name], check=False, timeout=30)


def show_logs(a: argparse.Namespace, name: str, tail: int = 40) -> str:
    r = run([*docker_argv(a), "logs", "--tail", str(tail), name], check=False, timeout=10)
    return r.stdout + r.stderr


def judge(scenarios: dict[str, str]) -> tuple[int, list[str]]:
    out: list[str] = []
    rc = 0
    base_a = scenarios["base_a"]
    only_a = scenarios["only_a"]
    only_b = scenarios["only_b"]
    both_zero = scenarios["both_zero"]
    base_b = scenarios["base_b"]
    if only_a == base_a:
        out.append(f"Q2 FAIL: only_A == base (adapter A had no effect); content={only_a!r}")
        rc = 1
    else:
        out.append("Q2 PASS: only_A changes the output vs base")
    if only_b == base_a:
        out.append(f"Q2 FAIL: only_B == base (adapter B had no effect); content={only_b!r}")
        rc = 1
    else:
        out.append("Q2 PASS: only_B changes the output vs base")
    if only_a == only_b:
        out.append(f"Q2 FAIL: only_A == only_B (A and B indistinguishable); content={only_a!r}")
        rc = 1
    else:
        out.append("Q2 PASS: only_A and only_B produce different outputs")
    # Naming BOTH ids at scale 0 must equal base — this IS the --lora-init-without-apply
    # semantics the role relies on; if a scale-0 entry still applied the adapter, both_zero
    # would differ from base.
    if both_zero != base_a:
        out.append(
            f"Q2 FAIL: a request with both ids at scale 0 differs from base "
            f"(base={base_a!r}, both_zero={both_zero!r})"
        )
        rc = 1
    else:
        out.append("Q2 PASS: naming both ids at scale 0 is equivalent to base (scale 0 == off)")
    # Q3: a request that names no adapter is answered from the base. The judge compares base_a,
    # both_zero and base_b: all three must be equal. Without base_a==both_zero, the test cannot
    # tell "no lora: field" from "lora: [all at 0]" apart on this build; with only base_a==base_b
    # the test passed on run 1 in the 2026-12-28 measurement because both ran with the adapters
    # effectively on (Q1 fail), which is exactly the mis-measurement this check must rule out.
    if base_a == both_zero == base_b:
        out.append("Q3 PASS: no `lora:` field == both ids at 0 == base before and after A/B")
    else:
        out.append(
            f"Q3 FAIL: base_a/both_zero/base_b are not all equal "
            f"(base_a={base_a!r}, both_zero={both_zero!r}, base_b={base_b!r})"
        )
        rc = 1
    return rc, out


def shutil_which_docker(a: argparse.Namespace) -> bool:
    binary = docker_argv(a)[0]
    return shutil.which(binary) is not None


def cleanup_tempdir(tmp: Path) -> None:
    """Remove every file and dir under tmp; delete tmp. Ignore errors."""
    with contextlib.suppress(Exception):
        for root, dirs, files in os.walk(tmp, topdown=False):
            for f in files:
                os.remove(os.path.join(root, f))
            for d in dirs:
                os.rmdir(os.path.join(root, d))
        os.rmdir(tmp)


def main() -> int:
    a = parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(130))
    if not shutil_which_docker(a):
        print(f"lora-proof: cannot run {a.docker!r}: no such command on PATH", file=sys.stderr)
        return 1

    name = f"llamacpp-lora-proof-{os.getpid()}"
    # dir= is explicit to keep this out of a caller-controlled location (the default
    # tempdir); a caller who wants a different scratch base sets TMPDIR before invoking.
    tmp = Path(tempfile.mkdtemp(prefix="lora-proof-", dir=tempfile.gettempdir()))
    print(f"lora-proof: scratch dir {tmp}", flush=True)
    rc = 0
    try:
        # 1) Read the base, pick LoRA targets and emit two adapters alongside the base in the stage.
        stage = tmp / "stage"
        stage.mkdir()
        base_dst = stage / "base.gguf"
        base_dst.write_bytes(a.base.read_bytes())
        arch, tensor_infos = read_base_gguf(base_dst)
        targets = pick_targets(tensor_infos)
        print(
            f"lora-proof: base arch={arch!r}, {len(targets)} LoRA target(s) "
            f"(rank={a.rank}, alpha={a.alpha}, sigma={a.sigma})",
            flush=True,
        )
        print("lora-proof: targets:", flush=True)
        for n, d in targets:
            print(f"  {n} ne={d}", flush=True)
        lora_a_path = stage / "lora_A.gguf"
        lora_b_path = stage / "lora_B.gguf"
        generate_lora(a.base, lora_a_path, arch, targets, a.rank, a.alpha, a.sigma, seed=1)
        generate_lora(a.base, lora_b_path, arch, targets, a.rank, a.alpha, a.sigma, seed=2)
        print(
            f"lora-proof: wrote {lora_a_path.name} ({lora_a_path.stat().st_size} B) "
            f"and {lora_b_path.name} ({lora_b_path.stat().st_size} B)",
            flush=True,
        )

        container_base = "/models/stage/base.gguf"
        container_la = "/models/stage/lora_A.gguf"
        container_lb = "/models/stage/lora_B.gguf"
        # --lora-scaled <path>:0 for each adapter: measured on 2026-12-28, see the module docstring
        # for the Q1-fail that --lora + --lora-init-without-apply hits.
        server_cmd = [
            "-m", container_base,
            "--host", "0.0.0.0", "--port", "8080",
            "--ctx-size", "512", "-np", "1",
            "--no-webui", "--metrics",
            "--lora-scaled", f"{container_la}:0,{container_lb}:0",
        ]  # fmt: skip
        try:
            # `docker run` is inside the try so a timeout mid-create still reaches `docker stop`
            # with the container's name; the detached `docker run` normally returns a container id
            # in about a second even on a cold seat, but a hang during its network setup would
            # otherwise leak the container.
            start_container(a, name, tmp, server_cmd)
            wait_for_health(a, name)
            print("lora-proof: /health answered 200 (talking through docker exec)", flush=True)

            adapters = exec_json(a, name, "/lora-adapters")
            print(f"lora-proof: /lora-adapters = {json.dumps(adapters, indent=2)}", flush=True)
            if not isinstance(adapters, list) or len(adapters) != 2:
                print(
                    f"Q1 FAIL: /lora-adapters is not a two-entry list: {adapters!r}",
                    file=sys.stderr,
                )
                # set rc so the finally block prints the container logs for context
                rc = 1
                return rc
            if any(not isinstance(e, dict) for e in adapters):
                print(
                    f"Q1 FAIL: /lora-adapters entries are not mappings: {adapters!r}",
                    file=sys.stderr,
                )
                rc = 1
                return rc
            paths = [str(e.get("path", "")) for e in adapters]
            if paths != [container_la, container_lb]:
                print(
                    f"Q1 FAIL: /lora-adapters order is {paths}, "
                    f"expected {[container_la, container_lb]}",
                    file=sys.stderr,
                )
                rc = 1
            else:
                print(
                    "Q1 PASS: /lora-adapters order matches the --lora-scaled command line",
                    flush=True,
                )
            scales = [e.get("scale") for e in adapters]
            if any(s not in (0, 0.0) for s in scales):
                print(
                    f"Q1 FAIL: /lora-adapters scales are {scales}, expected all 0 "
                    "(the role renders --lora-scaled <path>:0 for each adapter)",
                    file=sys.stderr,
                )
                rc = 1
            else:
                print("Q1 PASS: every adapter's default scale is 0", flush=True)

            base_a = completion(a, name, lora=None)
            only_a = completion(a, name, lora=[{"id": 0, "scale": 1}, {"id": 1, "scale": 0}])
            only_b = completion(a, name, lora=[{"id": 0, "scale": 0}, {"id": 1, "scale": 1}])
            both_zero = completion(a, name, lora=[{"id": 0, "scale": 0}, {"id": 1, "scale": 0}])
            base_b = completion(a, name, lora=None)
            for label, text in [
                ("base_a", base_a),
                ("only_A", only_a),
                ("only_B", only_b),
                ("both_zero", both_zero),
                ("base_b", base_b),
            ]:
                print(f"lora-proof: {label} content = {text!r}", flush=True)
            rc2, verdicts = judge(
                {
                    "base_a": base_a,
                    "only_a": only_a,
                    "only_b": only_b,
                    "both_zero": both_zero,
                    "base_b": base_b,
                }
            )
            for v in verdicts:
                print(v, flush=True)
            if rc2 != 0:
                rc = 1

            # Extra case (judged): `lora: [{id: 0, scale: 1}]` alone must equal `only_A` (a
            # request that names only id 0 at scale 1, with id 1 implicit at scale 0, must give
            # the same answer as the one that names id 1 explicitly at 0). A difference would
            # mean an entry a request DOES NOT name is applied anyway — the Q2-fail mode that
            # the role has to rule out before it can trust /completion.
            only_a_implicit = completion(a, name, lora=[{"id": 0, "scale": 1}])
            print(f"lora-proof: only_A_implicit content = {only_a_implicit!r}", flush=True)
            if only_a_implicit != only_a:
                print(
                    f"Q2 FAIL: [{{id:0, scale:1}}] alone != [{{id:0, scale:1}}, {{id:1, scale:0}}] "
                    f"({only_a_implicit!r} vs {only_a!r}); an unnamed adapter was still applied",
                    file=sys.stderr,
                )
                rc = 1
            else:
                print(
                    "Q2 PASS: naming only id 0 at scale 1 equals naming id 1 beside it at 0 "
                    "(an adapter a request does not name is off)",
                    flush=True,
                )

            try:
                unknown = completion(a, name, lora=[{"id": 7, "scale": 1}])
                print(f"lora-proof: unknown id 7 content = {unknown!r} (not judged)", flush=True)
                if unknown != base_a:
                    print(
                        "lora-proof: NOTE unknown id 7 did not answer from the base this time "
                        f"({unknown!r} != base {base_a!r}); earlier runs did",
                        flush=True,
                    )
                else:
                    print(
                        "lora-proof: unknown id 7 answered from the base silently "
                        "(2026-12-28 behaviour holds — the caller MUST check against "
                        "/lora-adapters before every request)",
                        flush=True,
                    )
            except subprocess.CalledProcessError as e:
                print(
                    f"lora-proof: unknown id 7 refused (exit {e.returncode}, not judged)",
                    flush=True,
                )

        finally:
            if rc != 0:
                print("--- container logs (tail 40) ---", flush=True)
                print(show_logs(a, name), flush=True)
            stop_container(a, name)
    finally:
        cleanup_tempdir(tmp)
        print(f"lora-proof: cleaned up {tmp}", flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
