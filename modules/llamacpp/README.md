

https://github.com/user-attachments/assets/5bb3eba5-3d87-447e-ba6d-2a4f54d88858

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `llamacpp`: the inference provider on llama-server

A provider module ([module manifest](../../docs/modules.md), draft, ADR-0027 accepted 2026-12-08) that fills
the `inference` slot with [llama.cpp](https://github.com/ggml-org/llama.cpp)'s `llama-server`, which
serves **one GGUF model** (a single file or a split series) **on one GPU**, or on several NVIDIA
GPUs of one guest, through an OpenAI-compatible API. It is the engine the
[model serving plan](../../docs/model-serving.md) names for GGUF-only models (`engine:
llama-server`), and what the [model gateway](../../docs/llm-gateway.md) routes a role such as
`mdl:fast-classifier` to. It is a **service, not a machine**: the guest is the site's guest file,
and the selection places the one host role (`server`) on it. Nothing here names a real host,
address, VM id or secret value.

| | |
|---|---|
| Slot | `inference` (contract `conformance/protocols/inference.py`), stateless |
| Adapter | the shared `homelabnext.conform.adapters.inference_server:make`, feature `streaming` |
| Product | llama.cpp build b13235 (product version `0.13235.0`: `0.<build>.0`), `ghcr.io/ggml-org/llama.cpp` pinned by tag and digest |
| Host role | `server`: kind `vm`, baseline `server` (the site adds `model-runtime`), footprint 8 vCPU, 16 GiB, 20 GB and one exclusive GPU resource (VRAM is not counted: a guest record declares none yet; a multi-GPU guest declares its pool as that one resource) |
| Role | `llamacpp` (role interface v1), a wrapper of the core `compose_app` |
| Requires | the weights in the model store (role `model_store`), the container engine, the GPU passed through |
| Egress | none (the guest is a model runtime: default-deny, see below) |
| Public route | none; no web UI |

## What the role does

- **One container, one starter.** `compose_app` renders `docker-compose.yml` (never started by
  it: `compose_app_start: false`); the unit `hnx-llamacpp.service` runs `docker compose up` in the
  foreground and is the only thing that starts the container (`restart: "no"`, so docker never
  brings it back by itself). A crash, a restart and a reboot all go through the unit's
  `ExecStartPre`.
- **The start-log check (optional).** `llamacpp_startup_log_checks` is a list of
  `{line, every_match, timeout_s}` (default empty: no `ExecStartPost`, the unit is unchanged).
  When it is not empty the unit gains an `ExecStartPost` that runs `hnx-llamacpp-startcheck`, which
  reads only this start's journal (`_SYSTEMD_INVOCATION_ID`) and fails the start unless the server's
  own log has a line matching each `line` (a regular expression) within `timeout_s` seconds and
  **every** such line also matches `every_match`; the server exiting first fails it too. It catches
  what a loaded model says about itself that the health probe cannot see: for example a model loaded
  in two pieces beside a projector loaded in one (`line: 'splits = [0-9]+'`, `every_match:
  'splits = 1\b'`). It ends early once every line was seen and the server logged
  `llamacpp_startup_log_until` (default `listening on (http|unix)://`), else when the longest timeout runs
  out; it never signals or restarts anything, a failed `ExecStartPost` is what stops the unit.
- **The power-cap rule (the operator's).** `hnx-llamacpp-precheck` refuses to start unless the
  card's power cap is at or under `llamacpp_power_cap_max_watts` (default **200 W**). On Intel
  (vulkan, sycl) it reads each hwmon attribute of `llamacpp_power_cap_attrs` (default
  `power1_cap`, microwatts) under `/sys/class/drm/<render node>/device/hwmon/hwmon*/`; **absent,
  unreadable or 0 refuses** (0 means no limit is set: an unlimited card is not within 200 W). On
  NVIDIA (cuda) it reads `nvidia-smi --query-gpu=index,power.limit,enforced.power.limit` and
  holds **every card the container gets** to the limit, both the limit set and the one the card
  enforces (`llamacpp_gpu_indices: all`: every card nvidia-smi lists, at least one; a list: each
  index, and one that nvidia-smi does not list refuses; `[N/A]` refuses). nvidia-smi runs only
  when the driver is already up: `/proc/modules` lists `nvidia` and `/dev/nvidiactl` exists, else
  the check refuses without calling it (as root it would load the module itself, a warm-card load
  on a guest that must not have one). A cpu backend has no card and passes. The health hook runs the same rule (`--power-only`), so a cap raised after
  the start turns the service red. Setting the cap is not this module's job (the baseline or a
  udev rule does it); this module only refuses to load without it.
- **The bytes are checked, not trusted.** The same script checks, before every start, that the
  model store's listing (`manifests/listings/<store id>.sha256`) hashes to the pinned
  `llamacpp_model_digest` and that every file in it matches (`sha256sum --check --strict`), as
  `vllm_server` does for vLLM. The served file must be listed; for a split model every shard of
  its series must be (llama-server opens them all), and every listed file must resolve inside the
  entry's directory (a shard, or the quant subdirectory, that links out of it refuses). Weights are fetched only by `model_store`, at a pinned revision
  and a pinned sha256 per file, never at container start; the container mounts the entry's
  directory read-only and runs `--offline`.
- **GPU passthrough into the container.** `compose_app` gained two optional service keys for it
  (`devices` and `group_add`; docs/role-interface.md): `vulkan` and `sycl` pass
  `/dev/dri/<render node>` (default `renderD128`) and add the **render node's group** by number
  (read from the node, or `llamacpp_render_gid`); `cuda` passes CDI devices: one card
  `nvidia.com/gpu=<llamacpp_gpu_index>` by default, `nvidia.com/gpu=all` with
  `llamacpp_gpu_indices: all`, or one device per index with a list (`[0, 1, 2, 3]`). The container
  toolkit's CDI spec must exist on the guest (role `nvidia_container_toolkit` writes
  `/etc/cdi/nvidia.yaml`). Nothing
  else is a device (a disk, `/dev/mem` and the card node are refused), the container is not
  privileged, has no capability and `no-new-privileges`, and runs as an id of its own
  (`llamacpp_uid`) in the **model store's group** (read from the model directory, or
  `llamacpp_models_gid`), which reads the weights and writes none. Its only writable path is
  `cache/` under the module's data root (the driver's compiled shaders).
- **No egress.** `--offline`, no model URL, no update check. The container is on a bridge network:
  the module-level `egress: none` is not enforced by the module apply path for containers (the
  loader warns), the guest's own forward chain is: a model runtime guest runs the
  `model-runtime` baseline with `policy_out: DROP`, which holds containers to the same allow list
  as the host. Because that guest cannot pull from a registry either, `llamacpp_image_archive`
  loads the pinned image from a local `docker save`.
- **Backend.** `llamacpp_backend` is `vulkan` (Mesa; the Intel Arc B60), `sycl` (Intel oneAPI),
  `cuda` (NVIDIA; the CMP pool on a GPU guest) or `cpu`. The image must be that backend's build:
  the role refuses a tag that is not `server-vulkan-b<N>`, `server-intel-b<N>`,
  `server-cuda-b<N>` or `server-b<N>` for the backend. Pinned at build b13235 (image created
  2026-12-13, 14 days old when set):

  | Backend | Image |
  |---|---|
  | `vulkan` (default) | `ghcr.io/ggml-org/llama.cpp:server-vulkan-b13235@sha256:7790c70a847127e1a86337bbe992273ed5448baea9c25d8eab12084ea7c4344b` |
  | `sycl` | `ghcr.io/ggml-org/llama.cpp:server-intel-b13235@sha256:ee3fdafbc67010f6e5e46b1d805b03f9ec5494db50bdeb734df0779a3f980897` |
  | `cuda` | `ghcr.io/ggml-org/llama.cpp:server-cuda-b13235@sha256:e36af9f4b2da432c19593c89b6f2dae927e031752a4adb4febc401a0631e0390` |
  | `cpu` | `ghcr.io/ggml-org/llama.cpp:server-b13235@sha256:5fc51507788384a3ff965ce5a9e970a26e6d2d8a869c10447834c320018f5f2a` |

  (Digests are of the multi-architecture index; the images are Ubuntu 26.04 builds, the Vulkan one
  with Mesa's `mesa-vulkan-drivers`.) `tools/pin_freshness.py` watches `llamacpp_image`; the other
  three are for an overlay that sets `llamacpp_backend`.
- **Model, context, slots, layers.** `llamacpp_model_repo` / `llamacpp_model_file` /
  `llamacpp_model_store_id` / `llamacpp_model_digest` name the store entry (default: the
  fast-classifier's `ggml-org/Clef-GGUF`, `Clef-Q4_K_M.gguf`, entry digest
  `sha256:e29796ca...`), `llamacpp_served_model_name` is the id `/v1/models` lists (the role
  table's model id for this backend), `llamacpp_context_size` is the most **one request** may
  hold: by default the context each slot gets (the server is started with `-c` = that times
  `llamacpp_parallel`, with `--no-kv-unified`, so a slot's share is fixed); with `kv_unified`
  (below) it is the **one shared pool** (`-c` = `llamacpp_context_size`, not times the slots),
  `llamacpp_n_gpu_layers`
  is a count, `all` or `auto` (default 99).
- **A split model, in a subdirectory.** `llamacpp_model_file` is a path relative to the entry's
  directory (`<store>/gguf/<repo>/`), so it may sit in a subdirectory of the repository
  (`unsloth-Q8_0/...`, at most four deep); an absolute path, a `.` or `..` segment and an empty
  segment are refused. A split GGUF (the store's complete series, docs/model-serving.md) is named
  by its **first shard**, `<stem>-00001-of-0000M.gguf` (naming a later shard is refused);
  llama-server opens the other shards beside it. `main` and `readiness` require every shard to be
  a regular file and every directory on the way to be a real directory (not a link), and the unit's
  check pins every shard (above). The mount is still the entry's directory, read-only.
- **Several GPUs (cuda).** `llamacpp_gpu_indices` (default `[]`: the one card
  `llamacpp_gpu_index`) is `all` or a list of distinct indices 0 to 15; anything else, or a
  non-empty value on another backend, is refused. llama.cpp spreads the layers over every card it
  sees (`-sm layer` is its default with several GPUs); the power-cap check covers each card.
- **Throughput settings.** `llamacpp_extra_args` (default `{}`) takes named settings only, never
  a raw flag: `batch_size` (`-b`), `ubatch_size` (`-ub`, at most `batch_size`, or at most
  llama-server's default 2048 when `batch_size` is not set), integers 1 to 131072; `kv_unified` (a boolean: `true` gives the slots ONE shared KV cache of
  `llamacpp_context_size` tokens: `-c` is that total, `--kv-unified`, and each slot may use all
  of it, which `/v1/models` reports as a slot's `n_ctx`, so health's comparison is unchanged);
  `split_mode` (`-sm`: `none`, `layer` or `row`; b12033's cuda build did not support `row`) and
  `tensor_split` (`-ts`: 1 to 16 finite non-negative numbers, not all 0, the per-card proportions;
  one per card when `llamacpp_gpu_indices` is a list); `threads` and `threads_batch` (`-t` and
  `-tb`, the CPU threads for generation and for prompt processing, integers 1 to 256, any mode
  and backend: without them llama-server picks its own count from the cores it sees, which in a
  container is the guest's, not the slice's quota).
  Any other key, a wrong type (a string for a number, a boolean for a count) is refused;
  `batch_size`, `ubatch_size`, `kv_unified` and the speculative settings below are refused in decision mode (it fixes them), and
  `split_mode`/`tensor_split` on the cpu backend. For example, one 128k cache shared by 16 slots
  across four cards:

  ```yaml
  llamacpp_backend: cuda
  llamacpp_gpu_indices: all
  llamacpp_context_size: 131072
  llamacpp_parallel: 16
  llamacpp_extra_args: {batch_size: 4096, ubatch_size: 2048, kv_unified: true}
  ```

- **Long context: KV-cache types and YaRN.** Five more named keys of `llamacpp_extra_args`, all
  generate mode only (refused in decision mode, which fixes the per-slot cache):
  - `cache_type_k` / `cache_type_v` (`--cache-type-k` / `--cache-type-v`): the KV cache's element
    type, `f16` (the engine's default), `q8_0` (about half the bytes of f16) or `q4_0` (about a
    quarter). b13235 also accepts f32, bf16, f8_e4m3, q4_1, iq4_nl,
    q5_0 and q5_1; the role allows the
    three a placement is sized with. A quantized type requires `llamacpp_flash_attn: on`: the
    engine refuses a quantized V cache with flash attention off, and with `auto` it fails at
    load when the backend cannot run it, so the role refuses it before a file exists (`auto` and
    `off` with `q8_0`/`q4_0` on either cache are refused).
  - `rope_scaling: yarn` (`--rope-scaling`), `rope_scale` (`--rope-scale`, the factor the context
    grows by: a number above 1 and at most 8) and `yarn_orig_ctx` (`--yarn-orig-ctx`, the model's
    trained context, an integer 256 to 1048576): all three or none (YaRN without its trained
    context or its factor is refused, and so is a factor or a trained context alone). Only `yarn`
    is allowed. YaRN is engine-wide: every slot and every request runs scaled, and it lowers
    short-context quality a little, so measure the ordinary jobs at the new setting too.
  - **How they compose with the context and the slots.** `llamacpp_context_size` is the most one
    request may hold either way: per slot by default, the shared pool with `kv_unified: true`.
    With YaRN the role refuses a `llamacpp_context_size` above `yarn_orig_ctx x rope_scale`.
    What `-c` costs is the KV bytes per token times `-c`: per token, the full-attention layers x
    the KV heads x the head dims x 2 (K and V) x the element size (2 bytes for f16, ~1.06 for
    q8_0, ~0.56 for q4_0). Without `kv_unified` that is `llamacpp_context_size x
    llamacpp_parallel` tokens of cache, so a long context per slot multiplies by the slots; with
    it, one pool of `llamacpp_context_size` that the slots share (16 slots in a 262k pool do not
    each get 262k at once: they get what is free). For example, a hybrid model with 12 of 48
    layers on full attention and 2 KV heads of 256 dims holds 12 x 2 x 256 x 2 x 2 B = 24 KiB per
    token at f16, so a 262,144-token pool is 6 GiB at f16 and about 3.2 GiB at q8_0. A model
    trained to 262,144 and served at 524,288 in one pool shared by 4 slots:

  ```yaml
  llamacpp_flash_attn: "on"
  llamacpp_context_size: 524288
  llamacpp_parallel: 4
  llamacpp_extra_args:
    kv_unified: true
    cache_type_k: q8_0
    cache_type_v: q8_0
    rope_scaling: yarn
    rope_scale: 2
    yarn_orig_ctx: 262144
  ```

  renders `-c 524288 -np 4 --kv-unified ... -fa on ... --cache-type-k q8_0 --cache-type-v q8_0
  --rope-scaling yarn --rope-scale 2 --yarn-orig-ctx 262144`. Unset, none of these flags is
  rendered: an existing placement's command line is unchanged.

- **Speculative decoding: MTP drafting.** Two more named keys of `llamacpp_extra_args`, generate
  mode only (both are refused in decision mode, like `batch_size`): `spec_type` (`none`, the
  default, which leaves the flag out, or `draft-mtp`, rendered `--spec-type draft-mtp`; any other
  value is refused, the role never passes a free-form flag) and `spec_draft_n_max` (an integer 1
  to 8, rendered `--spec-draft-n-max N`, refused unless `spec_type` is `draft-mtp`; unset,
  llama.cpp's own default of 3 draft tokens applies). The model file must carry an MTP
  (multi-token-prediction) layer: the model drafts its own next tokens, no second model is
  loaded. A file without one gains nothing; llama.cpp logs `unused tensor ... nextn` when it
  ignores such a layer, so look for that in the container log. MTP drafting is
  backend-independent (it ran on SYCL and Vulkan). One measurement, as an example and not a
  promise (2026-12-02, Intel Arc Pro B60, llama.cpp `server-intel-b12033`, Qwen3.8-27B Q4_K_M with
  an MTP layer, 1 slot x 65536, f16 KV, 300-token greedy decode): SYCL without MTP 20.9 tok/s;
  with `spec_type: draft-mtp` (default 3 draft tokens) 36.7 to 38.5 tok/s, about 48% of the
  drafted tokens accepted; with `spec_draft_n_max: 5` and q8_0 KV 34.3 to 34.9 tok/s. The same
  file on Vulkan: 7.6 tok/s without MTP, 9.3 to 10.3 with it.

  ```yaml
  llamacpp_extra_args: {spec_type: draft-mtp, spec_draft_n_max: 3}
  ```

- **Footprint, per placement.** The manifest's `server` footprint (8 vCPU, 16 GiB, 20 GB) is
  the module's **minimum**, and by default its slice: `hnx-llamacpp-server.slice` with
  `CPUQuota=800%`, `MemoryHigh=14745M`, `MemoryMax=16384M`, the container's cgroup parent. A
  model bigger than that (a split GGUF whose token-embedding tables stay mapped in host memory,
  the CUDA pinned host buffers, a thread per core) raises it in the site selection, beside the
  placement, never in this module:

  ```yaml
  slots:
    inference:
      - provider: llamacpp
        instance: big-model
        placement: {server: gpu-guest}
        footprint: {server: {cpu: 48, memory_mb: 245760}}
  ```

  `cpu`, `memory_mb` and `disk_gb` may be raised (GPU memory and the exclusive GPU claim stay
  the manifest's); a value below the manifest's is refused, and the raised footprint is what the
  loader judges against the guest alone and against the guest's sum over every placement on it,
  and what the slice takes as its limits. Set `threads` (above) to at most the raised `cpu`.

## The contract the gateway needs

`GET /health` (public: 200 `{"status":"ok"}` once the model is loaded, 503 while it loads),
`GET /v1/models` (the served id, and `meta.n_ctx`, the context each slot has: the K-14 probe
reads it), `POST /v1/chat/completions` (streaming included), `GET /metrics` (Prometheus, the
registry row's `metrics:` path). The row is `capability: inference`, port 8001 (the serving
plan's example port for a llama-server backend), `auth: none`: the server holds no key of its
own, and the guest firewall admitting only the gateway and the metrics scraper is the control
(with `--api-key` set llama-server would also lock `/metrics`, `/props` and `/v1/models`, which the
scraper and the probe read; `/health` stays open either way).

## Decision mode (`llamacpp_mode: decision`)

Some GGUF models (Clef, llama.cpp PR #29831) are **decision models**: llama-server refuses
`POST /v1/chat/completions` for them **by design** (HTTP 501 "This model is a decision model
without text generation, use /v1/systemone"). They answer `POST /v1/systemone`:

```
request:  {"model": "clef", "state": "<text>",
           "questions": {"<id>": {"type": "noul", "instructions": "<a yes/no question>"}}}
response: {"answers": {"<id>": {"type": "noul", "noul": <probability 0..1>}}, "usage": {...}}
```

Set `llamacpp_mode: decision` (default `generate`) for such a model. The role then:

- starts the server with `-b` and `-ub` **equal to `llamacpp_context_size`** (the per-slot
  context). **LL-492:** in decision and embedding mode llama-server forces `n_batch = n_ubatch =
  512`, so a state of about 500 tokens or more returns HTTP 500 "input is too large to process"
  while a short probe works, which is how a smoke test with a one-line input passes and the real
  corpus fails. With both raised to the slot context, any state that fits a slot fits the batch.
- posts, from the unit's `ExecStartPost` (`hnx-llamacpp-longcheck`), a state of
  `llamacpp_decision_state_chars` characters (default 20000, the most a homelabnext caller sends) once
  `/health` answers, and fails the start unless it gets a probability; `0` turns it off. The slot
  context must be at least 0.6 tokens a character (20000 characters: use 16384), else the role
  refuses; after three failed starts the unit stays failed.
- replaces the health hook's chat completion with a `/v1/systemone` probe: a fixed tiny state and
  one `noul` question must come back **HTTP 200 with a number in [0, 1]** under the question's id
  (a missing answer, an empty body, a boolean, a string, NaN, another `type` or any other status
  fails), and, when a slot holds at least 2048 tokens, a second probe with a state past 512 tokens
  proves the batch flags took (a server still capped at 512 answers 500, and health says LL-492).
  The status is asserted explicitly: a task's `failed_when` replaces the HTTP module's own status
  check, so a 200 requirement written only as `status_code: 200` would not hold.
- leaves `/health`, `/v1/models` (with `meta.n_ctx`) and `/metrics` as they are.

**Chat completions are refused by design in this mode**, so a client (and the model gateway)
must call `/v1/systemone`. The role table declares such a model as a role of `kind: decision`
(`platform/model_roles` 1.5), which the lab gateway routes on `POST /v1/systemone`
(`docs/gateway.md`); the registry row stays `capability: inference`. The pinned evaluation
evaluates a decision role through `/v1/systemone` too: a decision golden suite (`kind: decision`,
probability bands; the seed is `homelabnext/golden/examples/decision_smoke.yml`) and a decision
egress canary (`docs/compute-model.md`, "The egress canary"), so `make models-eval` can produce
the live report that lands the role (an `add` leg, `docs/modules/swap-flow.md`). The inference
conformance suite (chat, streaming, determinism) does not apply to a decision instance.

## LoRA adapters (`llamacpp_adapters`, ADR-0055 decision 10)

An **empty** `llamacpp_adapters:` list is the default: no `--lora*` flags are rendered and the
compose is byte for byte as it was before this setting (a test holds that).

A **non-empty** list, generate mode only, serves one or more LoRA adapters beside the base. The
server starts with ONE `--lora-scaled` whose comma-joined items are `<container path>:0` for each
adapter. The container path is `/adapters/<store_id>/<file>`, mounted read-only from
`<store>/exports/<run>` on the host (model_store's layout for a `format: export` entry). A caller
reads `GET /lora-adapters` to learn the numeric id of each entry, and turns one on with
`lora: [{id: N, scale: 1}]` on its request. Adapters a request does not name stay at scale 0.

**Why `--lora-scaled <path>:0` and not `--lora <path> --lora-init-without-apply`?** MEASURED on
`server-b13235` (2026-12-28, `modules/llamacpp/tools/lora-proof.py` run with `stories260K.gguf`):
with `--lora A,B --lora-init-without-apply`, `GET /lora-adapters` reports both entries at scale
1.0 and a request with no `lora` field answers as if both were on. With `--lora-scaled A:0,B:0`,
every reported scale is 0.0, the base answers alone when nothing is named, and
`lora: [{id: N, scale: 1}]` on a request turns one entry on. `--lora-init-without-apply` did not
keep the adapters off in this measurement (whether it has any other effect was not measured). The
role therefore uses `--lora-scaled`, and the health task asserts every reported scale is 0.0 so a
build that quietly goes back to the old behaviour is caught.

| field | |
|---|---|
| `id` | the question file's `adapter:` id (lowercase ASCII, digits, single hyphens); unique in the list |
| `store_id` | the LoRA export entry's id in the model store manifest; one `store_id` names one `run` |
| `run` | the export's training run id (`[a-z0-9][a-z0-9._-]{0,63}`); its directory under `<store>/exports/` |
| `file` | the `.gguf` LoRA file inside `<store>/exports/<run>/`, relative, never absolute or `..` |
| `digest` | `sha256:<64 hex>` of the adapter file; checked before every start (same bytes check the base model has) |

An adapter is a model_store **export** entry (`format: export`, `layout: gguf`, `base:` the hf
entry it was trained from). The manifest **base match** runs in `hnx models store validate
--instances`, where both the manifest and the instance's settings are known: every adapter
must be a gguf export whose `base` is `llamacpp_model_store_id` or that entry's
`converted_from`, and its role-side `run`, `file` and `digest` match the manifest entry (a
different `run` or `file` under the same `store_id` would mount the right-named entry and the
wrong bytes beside it). A site runs the command in its own checks before a deploy (nothing in
this role runs it on its own), so a mismatch stops the deploy. The role still keeps its
on-disk stat and the ExecStartPre sha256 check for every start.

**Refused before anything is written**: a comma or a colon in `file` (either would split
`--lora-scaled`'s own grammar); a missing or malformed `digest`; two entries with the same `id`;
two entries that resolve to the same container path (same `store_id` and `file` under two ids);
two entries with one `store_id` and different `run` values; any entry together with
`llamacpp_mode: decision` (the decision mode has its own answer type). A missing adapter file is
also refused before the unit is written (`tasks/main.yml` stat's each host path; a missing file or
directory fails the role and leaves the old unit untouched).

**What the base match catches, and what it does not.** `adapter_fits_served` refuses an adapter
whose manifest `base:` is neither the served entry nor its `converted_from`, and an adapter whose
manifest entry has no `base` at all; it does that from what the store says. It cannot catch a
**wrong `converted_from`** — the manifest's own claim that this gguf is a quantization of that hf
entry is taken at face value — so an entry whose `converted_from` names the wrong hf entry would
let a mismatched adapter through.

**The caller's duty.** The role does not tie the stable `id` to the numeric id the server reports:
the caller reads `GET /lora-adapters`, matches by `path` (the container path above), picks the
numeric id, and sends `lora: [{id: N, scale: 1}]` on every request. An **unknown id** is answered
from the base silently, **no error** (measured on `server-b13235`), so the caller MUST check its
id against `/lora-adapters` first — a missing or renamed adapter is an error for the caller to
raise, not a base-only answer to accept. (The base-silent behaviour on an unknown id is upstream;
the role's health check would catch it at start, the per-request guard is the caller's.)

**Still owed on row 10 before any adapter goes live.**

- **Two servers per card** (ADR-0055 decision 10, "the memory the base leaves free"): today the
  defaults for `llamacpp_dir`, `llamacpp_data_root`, `llamacpp_port` and the unit name are the
  same for every instance, and the module declares its host role's GPU as an exclusive resource.
  A site that puts two instances on one host today must override those four settings per
  instance, and the exclusive-GPU claim needs a separate change before the card can be shared.

**No adapter ships from this module.** Row 10's `mdl:lora-classifier` model role, its
distillation loop and its contention baseline remain as the table lists them.

## A second program: SenseNova-Decision (`llamacpp_program: sensenova-decision`)

**What.** [SenseNova-Decision](https://github.com/OpenSenseNova/SenseNova-Decision) 4B is a decision
model whose GGUF file the public llama.cpp cannot load: its maker ships a llama.cpp fork with a small
program (`sensenova-decision-infer`) and a Python server around it. The option runs those instead of
`llama-server`. **Why** an option and not a second module: everything around the program is the same
(unit, port, power-cap and byte checks before every start, own uid and groups, the shader cache, the
decision probe, the long-state start check).

It is accepted only with `llamacpp_mode: decision`, `llamacpp_backend: vulkan`,
`llamacpp_served_model_name: SenseNova-Decision` and one model file that holds the language and the
vision weights (the program is given one file: a release that ships the vision projector as a second
file, or a split series, cannot be served). `llamacpp_context_size` is the most one question may hold
(`SENSENOVA_DECISION_MAX_CTX`; 16384 is what was tested, on an Intel Arc B60 with Vulkan).
`llamacpp_max_inflight` (default 8) is how many requests may be in hand before it answers 503.
llama-server's settings are refused when changed: `llamacpp_extra_args`, `llamacpp_n_gpu_layers`,
`llamacpp_flash_attn`, `llamacpp_parallel`, `llamacpp_startup_log_checks`.

### The image

No registry publishes it, so the site builds it. `image-sensenova/Dockerfile` takes upstream commit
`757d60d89cd1759679ca64eee1ab281520644e58` (version 1.0.2; the upstream has no tags, the build refuses
any other commit) on a pinned `ubuntu:26.04`, builds the program with Vulkan, and copies only what the
server imports for a GGUF file. The maker's copy of llama.cpp has no Vulkan backend: that one folder
comes from the public llama.cpp at the commit the copy was made from (`LLAMACPP_COMMIT`). A newer
version of the program needs that commit looked up again. One line of the maker's server is added: a
chat call gets 501, as from `llama-server` in decision mode, because the canary of a swap cannot judge
the maker's 404. No weights, no NVIDIA runtime, no root. The build needs the network (GitHub and the
Ubuntu archive); running it does not. Two builds are not equal byte for byte (the apt packages carry no
pin): pin the archive you built and keep it.

```bash
docker buildx create --name hnx-sensenova --driver docker-container   # once: the default driver cannot write an OCI archive
cd modules/llamacpp
SOURCE_DATE_EPOCH=1798084466 docker buildx build --builder hnx-sensenova -f image-sensenova/Dockerfile \
  --provenance=false --sbom=false --build-arg SOURCE_DATE_EPOCH=1798084466 \
  --output type=oci,dest=hnx-sensenova-decision-1.0.2-757d60d89cd1.oci.tar,name=localhost/hnx-sensenova-decision:sensenova-vulkan-1.0.2-757d60d89cd1,rewrite-timestamp=true,oci-mediatypes=true,compression=gzip \
  .
# the pin: the OCI manifest digest (index.json), and the archive's own sha256 (checked before it is loaded)
tar -xOf hnx-sensenova-decision-1.0.2-757d60d89cd1.oci.tar index.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["manifests"][0]["digest"])'
sha256sum hnx-sensenova-decision-1.0.2-757d60d89cd1.oci.tar
```

Copy the archive to the guest, then set (every value in `<>` is the site's):

```yaml
llamacpp_program: sensenova-decision
llamacpp_mode: decision
llamacpp_backend: vulkan
llamacpp_served_model_name: SenseNova-Decision
llamacpp_context_size: 16384
llamacpp_image: "localhost/hnx-sensenova-decision:sensenova-vulkan-1.0.2-757d60d89cd1@sha256:<manifest digest>"
llamacpp_image_archive: /var/lib/hnx-images/hnx-sensenova-decision-1.0.2-757d60d89cd1.oci.tar
llamacpp_image_archive_sha256: "<sha256 of the archive>"
llamacpp_model_repo: <org>/<name>
llamacpp_model_file: <file>.gguf
llamacpp_model_store_id: <store-id>
llamacpp_model_digest: "sha256:<the entry's digest>"
```

The upgrade playbook takes a target with another digest and a version not older; move the archive and
its sha256 in the same change.

### What differs from llama-server

- **No `/metrics`.** Health does not ask for it. The module's registry row still names
  `metrics: /metrics`, and the lab registry must carry the row as it is, so a site **must leave this
  instance out of its metrics scrape** (module `prometheus`: `prometheus_scrape_exclude: [<the row>]`)
  **and of dashboards built on those series**, or the target reads down.
- **No context length in `/v1/models`** (it answers `{"models":[{"name": ...}]}`). Health and the K-14
  serving probe check the name. The long-state start check proves a state of
  `llamacpp_decision_state_chars` characters (20,000 by default) and nothing above it. A role that
  declares `max_context_tokens` for this backend reads as a mismatch, because the length cannot be read.
- **The image must be on the guest first**: in the daemon, or as `llamacpp_image_archive`. Without
  either the role stops before it touches the running server.
- **While the model loads, `/health` hangs** (llama-server answers 503); the health hook asks with a
  short timeout and still gives up after `llamacpp_load_timeout`.
- **On the CPU without a word.** The program does not say where it runs. The starter refuses when no
  render node may be opened; a driver that finds no usable device is not caught, so after the first
  start look at the card's memory (the model takes about 9 GiB).
- **One request at a time**, others wait; past `llamacpp_max_inflight`, 503.
- **No pictures or video by path**: `--media-root` is an empty, read-only folder of the image. A
  request may be at most 1 MiB.
- If the program dies, its server stays up and answers 503: the container turns unhealthy and the
  health hook fails, but the unit does not restart it (`systemctl restart hnx-llamacpp`).
- The container has a read-only root and an init process (the server handles no signal until the model
  is loaded).

## Health and readiness

`readiness` (preflight, before `main`): the container engine is ready, the weights file and the
store's listing exist, the render node exists. `health`: the unit is active; the power cap holds;
every container is running and healthy; `/health` says `ok`; `/v1/models` lists the served id
with `meta.n_ctx` equal to `llamacpp_context_size`; `/metrics` answers; **one token comes back**
from a real chat completion (mode `generate`; the one place the hook touches the service: it
leaves a short prompt in a slot's cache) or, in mode `decision`, a probability from
`/v1/systemone` (above).

## Conformance

`hnx conform run inference --target modules/llamacpp/conformance/target.yml` with
`HNX_ENDPOINT_INFERENCE` set to the server. **Run directly, one mandatory check fails by design:**
`unknown-model-rejected`. llama-server (b12033, measured) answers a request for any model id with
its own and never returns a 4xx for another; the role allow-list lives in the gateway, and the
suite passes through the gateway (docs/llm-gateway.md). The other checks (models listed, the
reply names the model, determinism at temperature 0, streaming, usage) hold. The module's test
pins both facts against a stand-in that behaves like this.

## Facts measured, and what only hardware can show

- On the Intel Arc B60 24 GB VM (Debian 13, kernel 7.2 from backports, Mesa ANV), by hand,
  llama.cpp b12430, Vulkan, `-ngl 99`: Clef 27B Q4_K_M (18.2 GiB) pp512 198 t/s, tg128 8.6 t/s.
  The pin here is the newer b13235; these figures were not measured again with it.
- Build b13235 was started once as the CPU image, with the role's options and a tiny model: it listens,
  writes the awaited start line and answers a completion.
- Checked on a CPU image of build b12033, not on a GPU: the flags of the command line,
  `/health` public with and without a key, `/v1/models` carrying `meta.n_ctx` = the per-slot
  context, `/metrics`, the web UI off, a container running as an unprivileged id with the image's
  `curl` healthcheck, and any model id being answered.
- **Not provable here** (verify at the first deploy, in order): that the image's Mesa drives the
  Battlemage card (`vulkaninfo` or the first `/v1/models` after load), that the xe driver
  exposes `power1_cap` for the card on the guest (see `ls /sys/class/drm/renderD128/device/hwmon/*/power1_*`;
  if the cap is the sustained limit it may be `power1_max`: set `llamacpp_power_cap_attrs`), and
  the group the render node has on the guest.

## Overlay checklist

- `lab/modules.yml`: select `llamacpp` in the `inference` slot, `instance` = the registry row's
  name (for example `inference-small`), `placement: {server: <site host>}`; the host's guest has
  the GPU (`gpu` in the guest file, one resource mapping) and the `model-runtime` baseline.
- `lab/services.yml`: the row exactly as bound (host = the guest, `version: "0.13235.0"`), plus at most
  `standing`, `backup_job`, `scope`.
- Group variables for `mod_llamacpp_server`: `llamacpp_logical_id`, `llamacpp_served_model_name`
  (the role table's model id), `llamacpp_model_*` if not the default model, `llamacpp_context_size`,
  `llamacpp_parallel`, `llamacpp_n_gpu_layers`, `llamacpp_backend` and `llamacpp_image`,
  `llamacpp_power_cap_max_watts` only to tighten the 200 W default (above 200 is refused; the check's sysfs and device roots are fixed role variables, not settings).
- Model store: an entry in the model store manifest (`format: gguf`, `engines: [llama-server]`,
  the file's sha256 and size, a 40-hex revision) applied by `model_store` **before** this module;
  the guest's `outbound_allow` reaches the lab's mirror for that fetch (`model_store_require_mirror`).
- Firewall: inbound `llamacpp_port` from the model gateway's guest and from the metrics guest,
  nothing else; no `outbound_allow` to the internet; SSH as the baseline's.
