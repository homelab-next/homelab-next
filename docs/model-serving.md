---
summary: 'Model serving behind the gateway: one model store, the serving spec, the model_store, vllm_server and open_webui roles, adding a model and GPU notes.'
summary_of: outline:sha256:53cc0533da49dd12
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Model serving: one store, few engines

Behind the [LLM gateway](llm-gateway.md) ([[llm-gateway]]) sit the engines that actually run
models. The decision on which engines, and where their weights live, is
[ADR-0023](adr/0023-model-serving-one-store-few-engines.md):

- **one model store**, `/srv/models/{hf,gguf,exports}`, holding each model once per
  (source, revision, quant), pinned by commit and sha256;
- **vLLM** serves production (agents, the decision cascade, chat) from `hf/` and promoted
  `exports/`;
- **llama-server** serves the GGUF-only fallback from `gguf/`, only when a model needs it;
- **Unsloth Studio** is the interactive GUI, test bench and trainer; it writes fine-tune exports
  into `exports/`;
- **Open WebUI** is the chat front end, and it talks to the gateway only;
- **Ollama and LM Studio are retired.** Ollama repacks every model into its own blob store (a
  second copy), and its auto-update has evicted another tool's model. LM Studio wraps llama.cpp
  and adds nothing on a headless host.

Callers never see any of this. They call `mdl:<role>` through the gateway
([ADR-0007](adr/0007-model-role-aliases.md)), and swapping an engine is a binding change plus the
`inference` suite and a golden run.

## Three files, one truth

| File | Says | Checked by |
|---|---|---|
| the store manifest (`schemas/platform/model_store.schema.json`) | every model on disk: format, quant, source repo and pinned commit, every file's sha256 and size, licence, which engines may serve it | `hnx models store validate` (shape and cross-entry rules), `hnx models store check` (the bytes on disk) |
| the role table (`schemas/platform/model_roles.json`) | which role calls which backend and model id, its context length, its pin (`version`, `digest`) | `hnx golden pins check`, the K-14 probe |
| the serving spec (`schemas/platform/model_serving.schema.json`) | per backend: the engine, its port, its GPUs, its engine flags | `hnx models serving check` |

`hnx models serving render SPEC OUT_DIR` joins the three. It finds, per backend, the one store entry
it serves, and writes `vllm_server/instances.yml`, the input of the `vllm_server` role. The gateway
generator reads the same serving spec (`serving:` in a gateway spec) to declare its local backends.
So the vLLM command line and the gateway's backend list are both generated, and both come from the
same role table. `examples/model-serving/` is the worked example: store, role table, serving spec,
gateway spec, and the generated `vllm_server/instances.yml` and `gateway/`. `make models-check`
fails on drift in any of them.

### The store

```
/srv/models/                         root (owner models, group models: engines read, never write)
  hf/hub/models--<org>--<name>/      HF_HOME=/srv/models/hf: the hub cache layout
     blobs/<sha256>                    one copy of each file (the hub client deduplicates by blob)
     snapshots/<revision>/<file>       symlinks into blobs/, one directory per pinned commit
  gguf/<org>/<name>/[<dir>/]<file>.gguf  one GGUF model: a single file, or a complete split series
  exports/<run>/                     fine-tune exports (group model-trainers may write here)
  manifests/model_store.json         the manifest the role deployed
```

| `format` | Where | May be served by |
|---|---|---|
| `hf` (safetensors BF16/FP16/FP8/AWQ/GPTQ) | `hf/hub/.../snapshots/<revision>/` | `vllm`, `unsloth-studio` |
| `gguf` | `gguf/<org>/<name>/` | `llama-server`, `unsloth-studio` |
| `hf` (a speech model's own checkpoint files, e.g. `.pth`, kept at a pinned revision and a sha256 per file) | `hf/hub/.../snapshots/<revision>/` | `tts-server` (`modules/tts`; the layout name is the hub cache's, not a claim that the files are safetensors) |
| `hf` (a speech-to-text model's converted weights, e.g. `model.bin`, same pinning) | `hf/hub/.../snapshots/<revision>/` | `stt-server` (`modules/parley`) |
| `export`, `layout: safetensors` | `exports/<run>/` | `vllm`, `unsloth-studio` |
| `export`, `layout: gguf` | `exports/<run>/` | `llama-server`, `unsloth-studio` |

vLLM never serves GGUF. Its GGUF path is an out-of-tree, single-file plugin that its own docs call
highly experimental and under-optimized. The manifest refuses `vllm` on a GGUF entry.

Rules the manifest enforces (`homelabnext.models.store`; the schema carries what JSON Schema can):

- `source.revision` is a full 40-hex commit. `main`, a tag or a short hash is refused, because a
  floating revision names a different model tomorrow.
- No two entries share (source, revision, quant). Two quants of one GGUF repository are two
  entries; the same quant twice is refused.
- Every file is listed with its sha256 and size, relative to the entry's directory, with no `..`.
- A GGUF entry (`gguf`, or an export with `layout: gguf`) holds exactly one model: one `.gguf`
  file, or ONE complete split series as gguf-split names it (`<stem>-00001-of-0000M.gguf` ..
  `<stem>-0000M-of-0000M.gguf`, every shard listed with its own sha256, all in one directory,
  which may be a subdirectory of the repository such as `unsloth-Q8_0/`). A partial series, two
  stems or totals (mixed quants) and a stem that does not carry the entry's `quant` are refused.
  The digest covers every shard. The engine is given the first shard (`Entry.model_file`;
  modules/llamacpp's `llamacpp_model_file`) and opens the others beside it, so no merged copy is
  needed (merging needs the space of a second copy, and the merged file is not on the hub at the
  pinned revision).
- An entry's **digest** is `sha256:` of its `sha256sum` listing (`<hex>  <path>` lines in path
  order). `sha256sum` reproduces it, and `hnx models store list` prints it. This is the value a
  role binding's `digest` pins, so G-11 names one set of bytes, not a file name.
- An export names its training run and the `base` entry it came from.

**Resolving a binding.** A binding resolves to the entries whose `served_model_name` is its
`model_id`, that its backend's engine may serve, narrowed by its `digest` when pinned. Exactly one
must remain. A pinned `version` that is a commit must be the entry's revision. `hnx models store
validate STORE --roles ROLES` checks every binding without the engine; the serving plan checks it
with the engine.

### The serving spec

```yaml
version: 1
store: model_store.json
roles: model_roles.json
exposure: zone                 # or loopback; required
backends:
  svc:inference-large:
    engine: vllm
    port: 8000
    gpus: [0, 1]               # PCI bus order (CUDA_DEVICE_ORDER=PCI_BUS_ID)
    tensor_parallel_size: 2
    args: {tool-call-parser: qwen3_xml, enable-auto-tool-choice: true}
  svc:inference-small:
    engine: llama-server
    port: 8001
```

What the plan sets on every vLLM instance, never `args`:

| Flag | From |
|---|---|
| the model path | the store entry's directory (a snapshot by commit, never a repo id) |
| `--served-model-name` | the binding's `model_id`, which the gateway sends and the K-14 probe expects |
| `--max-model-len` | the bound roles' `max_context_tokens`; they must declare one and agree |
| `--scheduling-policy priority` | always: request priority belongs to the engine (docs/llm-gateway.md) |
| `--host`, `--port` | the role's listen address (held to the spec's `exposure`), the spec's port |
| `--tensor-parallel-size`, `--pipeline-parallel-size` | the spec; their product must equal the number of GPUs |
| `--gpu-memory-utilization` | the spec (default 0.9) |

`exposure` states where the engines listen, never left to a default: `zone` (the host's zone
address; the gateway reaches each backend as `<name>.svc.<domain>`, and the host firewall admits
only the gateway) or `loopback` (the loopback address, this host alone, for bring-up). It is rendered into the
role's input as `vllm_server_exposure`, and the role refuses a `vllm_server_listen_address` that
disagrees (a loopback address under `zone`, a zone address under `loopback`, a wildcard under
either). The gateway generator refuses a `loopback` plan, whose backends it could never reach, and
a registry service whose port is not the plan's (the gateway would call one port while vLLM
listened on the other).

Refused: two backends on one port or one GPU; a vLLM backend whose bindings name two model ids (one
vLLM process serves one model); a backend no role binds; `engine: unsloth-studio` (Studio is the GUI,
not a gateway backend); any `args` flag outside the allowlist.

`args` is an allowlist (`homelabnext.models.serving.ALLOWED_ARGS`), not a denylist: exact vLLM flag
names (so no argparse abbreviation such as `hos` for `host`), each with a typed value (a whole
number or a fraction in range, one of a few choices, a short parser or quantization name, or a
boolean: `true` renders the bare flag, `false` nothing). No value may begin with `-`, so
`{enforce-eager: "--trust-remote-code"}` cannot become two flags. Flags that load a file, a URL,
a module or JSON (`config`, `chat-template`, `tokenizer`, `allowed-local-media-path`,
`middleware`, `tool-parser-plugin`, `worker-extension-cls`, `hf-overrides`,
`speculative-config`, `lora-modules`, ...) are never on it. The `vllm_server` role re-checks the
rendered argv against the same list: its `vars/main.yml` is generated from it
(`role_vars_text()`, held equal by a test), so a hand-edited instances file with `-tp=4` or an
unlisted flag fails before a unit is written. Moving `vllm_server_version` means checking every allowlisted name still exists exactly in
`vllm serve --help=all`; a test holds the checked names to the pinned vLLM CLI help snapshot, and
requires the snapshot version to match the role's pin.

## The roles

All three follow the [role interface](role-interface.md) ([[role-interface]]) and pass
`tools/role_lint.py`. Their tests (`tests/roles/test_serving_roles.py`) run them on localhost
against fakes.

### `model_store`

`model_store_manifest` (required) is the manifest. `main`:

1. validates it again (every hub entry pinned by a 40-hex commit, paths that stay in their entry),
   before anything runs;
2. creates the layout. Directories are `2750` `models:models`; `exports/` is `3770`
   `models:model-trainers` (sticky: a trainer may add a run, never rename or remove a promoted
   one);
3. fetches each `hf`/`gguf` entry whose files are missing or wrong, with
   `hf download <repo> <files...> --revision <commit>` into a staging directory,
   `<root>/.staging/<entry id>` (`--cache-dir` for `hf`, `--local-dir` for `gguf`), never into the
   live store. It always passes `--revision`, because the CLI's default is `main`. The hub token,
   if any, is `model_store_hf_token_ref` (`secret:<name>`, `no_log`), and a mirror is
   `model_store_hf_endpoint`;
4. checks every staged file against its sha256 and only then renames it into place
   (`files/promote_entry.py`: an `hf` blob into the repository's `blobs/`, its snapshot link
   replaced by a rename; a `gguf` file over its path). One bad file and nothing moves, so an
   interrupted or tampered download never reaches the store. The live entry is then verified by
   sha256 again, and a snapshot file that links out of its repository's `blobs/` fails;
5. takes each promoted export (in the manifest, on disk) out of the trainers' hands and verifies
   it. Studio writes exports into a trainer-writable directory, and a trainer can rename any name
   in it, `exports/<run>` included, between a check and a path-based chown. So nothing takes an
   export by path: `model_store_files` (`lock: true`) opens `exports/<run>` with `O_NOFOLLOW`
   (a link is refused) and closes it to all but the store owner (`fchown`, `fchmod 0700`) before
   it lists it, then each directory below the same way, each opened relative to its parent. The
   same walk refuses a link, a special file, a file that no manifest entry for that run lists (two
   quants of one run share the directory), or a listed file with another hard link; with any of
   these no file is touched, no link's target is ever opened, chowned or chmodded, and the
   directories stay closed until an operator removes what does not belong. Otherwise each listed
   file is taken through its own `O_NOFOLLOW` descriptor (`models:models`, `u=rwX,g=rX,o=`), and
   only then is every file checked by sha256: a trainer can no longer open the export for writing
   once it is store-owned. A write descriptor a trainer process already held open would survive
   the ownership change, so, with the directories closed, the module first looks in `/proc` for any
   process holding a listed file open for writing (or a writable shared mapping of it), waits up to
   `model_store_export_quiesce_wait_s` for it to let go, and otherwise fails naming the holders
   with nothing taken: an export is taken only after the trainer processes have stopped (read-only
   holders, an engine serving it, do not count). The vLLM unit's `ExecStartPre` sha256 check
   stays as the last gate. An export becomes served bytes only once it is
   store-owned and matches; one that fails stays store-owned, and the operator removes it;
6. writes each entry's `sha256sum` listing to `manifests/listings/<id>.sha256`, the file every vLLM
   unit checks before it starts.

Hooks: `health` checks the layout and every file's size (fast). `tasks_from: verify` is the sha256
pass. Both cover the entries this host keeps: `model_store_fetch_ids` when it is set (the same list
that scopes the fetch), else every entry. Two GPU guests sharing the lab's one manifest each set it
to their own model, so neither fails health for the other's weights, which are not on its disk; an
id that names no entry is refused rather than skipped (a scope that matched nothing would pass
vacuously). A file under a directory of the entry that is a link (a split model's quant
subdirectory pointing elsewhere) fails both, like a snapshot link out of `blobs/`. `backup` names `exports/` and `manifests/` only, because hub entries can be re-fetched byte
for byte. `restore` puts `exports/` back. `export` writes the manifest and each entry's `sha256sum`
listing.

**Read-only for engines.** Engines run as their own account in group `models`. They can read every
weight and write none. The `vllm_server` units also mount the store `ReadOnlyPaths=`. A remote
consumer (Studio on the workstation) mounts it read-only over NFS/SMB, with `exports/` as the only
writable export. That share is the file server's role, not this one.

### `vllm_server`

`vllm_server_instances` (required) is the rendered `vllm_server/instances.yml`. For each instance,
`main` writes `hnx-vllm-<name>.service`:

- `ExecStart=<venv>/bin/vllm serve <store path> --served-model-name ... --max-model-len ...
  --scheduling-policy priority ...` with the plan's flags;
- `CUDA_DEVICE_ORDER=PCI_BUS_ID`, `CUDA_VISIBLE_DEVICES=<gpus>`, `HF_HUB_OFFLINE=1`, telemetry off,
  and `NCCL_P2P_DISABLE=1` when `vllm_server_nccl_p2p_disable` is set;
- the `example_service` sandbox, loosened only for the GPU: `PrivateDevices=no` with
  `DevicePolicy=closed` and only the instance's own `/dev/nvidiaN` plus the control and UVM
  nodes, and no `MemoryDenyWriteExecute` (the CUDA
  and Triton JIT need writable, executable memory). The store is read-only, and only the
  instance's cache directory is writable;
- `ExecStartPre=hnx-model-verify <listing> <digest> <model dir>` (`files/hnx-model-verify`,
  installed at `vllm_server_verify_bin`): the store's listing must hash to the instance's pinned
  digest and every file must match it (`sha256sum --check --strict`). It runs before every start,
  `Restart=on-failure` included, so a unit never serves bytes that changed after `model_store`
  verified them. It reads every byte: minutes per hundred GB, inside `TimeoutStartSec=1800`;
- with `vllm_server_api_key_ref`, a `0600` environment file holding `VLLM_API_KEY`, so vLLM refuses
  callers without the gateway's backend key on its `/v1` API. In the gateway spec, declare that
  backend with the same `api_key` and port. The key does not guard every route: vLLM checks it
  only under `/v1`, `/v2`, `/inference` and `/cohere`, so `/invocations`, `/tokenize`, `/pooling`,
  `/score`, `/rerank` and `/classify` answer without it. The host firewall admitting only the
  gateway is the control that keeps other callers out.

`main` refuses a vLLM that is not `vllm_server_version`, and an instance whose model is not in the
store. It also stops and removes every `hnx-vllm-*.service` the plan no longer lists, so the old
per-GPU units retire themselves. It restarts only instances whose unit changed.

`health` is K-14 on the host. Each instance must answer `/health`, and `/v1/models` must list the
role's model id with `max_model_len` equal to the role's `max_context_tokens`. The test holds its
verdict equal to `homelabnext.registry.models.probe`, the host-side K-14 probe, on the same
answers: a matching model passes; another context, an unreported context, or another model fails.
That probe asks each backend directly (it checks a binding's model id and loaded context, which
the gateway does not expose), so against a keyed vLLM it must carry the backend key
(`probe(..., api_key=...)`, `check_serving(..., api_key=...)`); without it the answer is a 401 and
the verdict `error`. The key goes over plain http to a non-loopback backend only with
`allow_plaintext=True` (`--allow-plaintext` beside `hnx golden`'s `--key-env`); otherwise the
call is refused before anything is sent and the verdict is `error`. The model client follows no
redirect and ignores `HTTP_PROXY`/`HTTPS_PROXY`. Consumers, and `hnx golden run` by default,
go through the gateway with their own key instead (`GatewayResolver`; ADR-0007 decisions 2 and 3).

#### vLLM version notes

- **Allowlisted arguments vLLM does not accept.** `model_serving` 2.0 removes `swap-space`,
  `calculate-kv-scales` and `max-num-partial-prefills`, and removes `slow` from `tokenizer-mode`.
  Neither vLLM 0.31.0 nor 0.32.0 accepts these (both releases were checked from their sdists);
  `tokenizer-mode: hf` is accepted. These invalid values previously passed
  validation and failed only when vLLM started. This is a breaking schema major under ADR-0001;
  migrate stored serving specs by removing those flags and replacing `tokenizer-mode: slow` with a
  supported mode.
- **Python.** vLLM 0.32.0 requires Python `>=3.11,<3.15` (0.31.0 accepted 3.10). The role's
  virtualenv needs an interpreter from 3.11 to 3.14: 3.15 already ships, and vLLM's metadata
  refuses it.

### `open_webui`

`open_webui` runs Open WebUI as a [compose_app](role-interface.md), pinned
`ghcr.io/open-webui/open-webui:v0.12.5@sha256:03443b8d…`:

- `OPENAI_API_BASE_URLS` is the gateway's registry URL plus `/v1` (`open_webui_gateway_id`,
  required). A backend id (`inference-*`, `vllm*`, `llama*`, `ollama*`) is refused, and the id is
  resolved through the registry: its service's `capability` must be one of
  `open_webui_gateway_capabilities` (default `llm-gateway`), so an id such as `gpu-01` that points
  at a vLLM is refused whatever it is called. When the capability is shared with the engines (the
  lab's own gateway answers as `inference`, as an engine does), `open_webui_gateway_impls` names the
  product the row's `impl` must be, and the backend-name rule gives way to it. There is no way to
  point it at an engine.
- Optional, off by default: `open_webui_gateway_tlp` and `open_webui_gateway_tag_prefix` (with
  `open_webui_gateway_tag_per_user`) set the `X-HNX-TLP` and `X-HNX-Tag` headers the gateway reads,
  as the one connection's `headers` setting (`OPENAI_API_CONFIGS`), so every call of it carries them
  and Open WebUI substitutes the signed-in user's id; `open_webui_oidc_*` sign in through an OpenID
  Connect issuer (PKCE, roles claim, needs `open_webui_public_url`); `open_webui_admin_email` and
  `open_webui_admin_password_ref` create a break-glass administrator at start while no user exists.
  The chat provider module (`modules/openwebui`) wraps the role with these set.
- The key is this app's own gateway key, by secret name (`open_webui_gateway_key_ref`, default
  `secret:llm-gateway/key-chat-ui`, the `chat-ui` key in `examples/model-serving/gateway.yml`).
  The gateway scopes it to the roles chat may use and limits it. The key goes only into compose's
  `0600` env file, never into `docker-compose.yml`.
- Ollama, direct connections, sign-up, community sharing, the update check and external apps
  (`ENABLE_APPS`, Open WebUI 0.12.1's channel bots that it keeps a live connection to) are off
  (fixed in `vars/`), as are code execution, the code interpreter (both default on upstream), image
  generation and editing, automations and local web fetch; `ENABLE_PERSISTENT_CONFIG=false`: the
  environment is re-read on every start, so what an admin saved in the UI does not outlive a
  restart. It is authoritative **at start only**: an edit can take effect in the running process
  until then (the chat provider module's health reads the running connection back).
- Tool servers (OpenAPI, MCP and terminal servers), workspace Tools and Functions are off:
  `ENABLE_PLUGINS`, `ENABLE_TOOLS`, `ENABLE_FUNCTIONS` and `ENABLE_TOOL_SERVERS` are `false`, and
  `ENABLE_PIP_INSTALL_FRONTMATTER_REQUIREMENTS=false`. These are environment-only switches, so,
  unlike external apps, an admin cannot turn them on in the UI even until the next restart. Tools
  and Functions run admin-supplied Python in the container, and their requirements would be
  pip-installed from the package index.
- `open_webui_extra_env` is an allowlist: only the names in `open_webui_allowed_env` (in
  `vars/`), which shape the UI and chat behaviour (`WEBUI_NAME`, `DEFAULT_MODELS`, banners,
  `TASK_MODEL`, which generation tasks run, and a few more), are accepted; names are upper-case
  only. Any name matching `open_webui_reserved_env_pattern` is refused as well, and a test holds
  the two apart. The pattern covers every `*_BASE_URL*`, `*API_BASE*`, `*API_KEY*`, `*ENDPOINT*`
  and `*_CLIENT_SECRET` variable, tool and terminal servers, plugins, pip, web search, RAG and
  content extraction (Tika, Docling, MinerU), vector databases, file storage (S3, GCS, Azure),
  webhooks, image, audio (Realtime voice included) and code execution, external apps (`APP_*`),
  OAuth, OIDC, LDAP and SCIM, the database, MFA, `CUSTOM_NAME` (it fetches a logo from upstream
  at start), sign-in and its cookies, CORS and `WEBUI_URL`; every fixed setting is refused by
  name. Values are ordinary Ansible input and are templated like any other variable: the overlay
  is trusted, and the role cannot see a value's text before Ansible renders it. Put no secret
  lookup in `open_webui_extra_env`: a value there lands in `docker-compose.yml` and in the
  unauthenticated `/api/config`. `GLOBAL_LOG_LEVEL` may be `INFO`, `WARNING`, `ERROR` or
  `CRITICAL` only, since at `DEBUG` Open WebUI logs whole chat requests and replies. To use another harmless setting, read it in the pinned release and add it
  to the allowlist.
- Two admin-only routes still fetch any URL an admin gives them and return the body:
  `POST /api/v1/tools/load/url` and `POST /api/v1/functions/load/url` (0.12.3
  `routers/tools.py` and `routers/functions.py`). No setting gates them; with Tools and Functions
  off, nothing fetched is ever run, but the fetch itself happens. The role cannot deny them (it
  runs the container only, and the front door's routes for it are site configuration, not
  generated here), so they are left open: the host egress rule below is what bounds where they
  can reach. A site's front door may deny both paths.
- `open_webui_public_url` (optional, `https://host[:port]`, no path) is the address users reach
  it at through the front door. It sets `WEBUI_URL` and makes that the only `CORS_ALLOW_ORIGIN`.
  Without it, upstream's default `*` applies, with credentials allowed, so any origin's script
  could make credentialed requests a SameSite=lax cookie lets through (a sibling host on the
  lab's parent domain is same-site). Set it. The host is lower case (punycode for a non-ASCII
  name); an IPv6 literal, a path and the default port `:443` are refused (the websocket's origin
  check is exact, and a browser never sends `:443`, so that URL would break the websocket). Once
  it is set, any other origin, such as a tunnel or a second host name, loses the websocket too.
- Egress: the role cannot restrict the container's network (`compose_app` has no networks
  setting, and the gateway runs on another host, so an internal-only compose network would cut it
  off too). Restrict it on the host firewall instead: in nftables' `DOCKER-USER` path, let the
  Open WebUI bridge reach only the gateway's address and port (and the resolver), and drop the
  rest. `OFFLINE_MODE=true` keeps it from fetching models and updates; the firewall is what makes
  "only the gateway" hold if a setting slips. This is on the verify-on-hardware list.
- It is published on loopback. The front door, with the lab's sign-in, is the way in.

### Unsloth Studio: documented, not a role (yet)

Studio is the GUI: it chats, compares models side by side, trains, and exports (GGUF incl. imatrix,
16-bit safetensors, FP8). It runs on the workstation GPU, not the serving host. Use it this way:

1. Mount `/srv/models` read-only, with `exports/` writable. Point Studio's model directory at
   `hf/` and `gguf/`, and its export directory at `exports/<run-id>/`.
2. To compare against production, point Studio at the gateway (its OpenAI-compatible connection),
   with its own key. Do not point it at vLLM directly.
3. To serve an export, **promote** it: add a manifest entry (`format: export`, the run id, `base`,
   `layout`, every file's sha256, which `hnx models store list` and `sha256sum` give you). List
   every file in `exports/<run-id>/` or remove the ones not to serve: promotion refuses an export
   holding anything that no manifest entry for that run lists, and any link. Then pin
   a binding to its digest, run `hnx models serving render`, and deploy `model_store` and
   `vllm_server`. Nothing is served from `exports/` without its hashes in git.

There is no `unsloth_studio` role. Studio is in beta, and how it is installed and started (the
package, its launcher, its flags, where it keeps state) is still changing between releases. None of
that could be verified here. A role written against it would pin behaviour no one has run. Once
one install is proven on the workstation, the role is small: a venv at a pinned version, a user
unit bound to loopback, the read-only mount, and a health check of its API.

## Adding a model

1. `hf download <repo> --revision <commit>` somewhere scratch, or read the hub's file list for that
   commit, and record each file's sha256 and size in a new manifest entry (pick `engines` by format).
2. Bind a role to its `served_model_name` in the role table, with `version` = the commit and
   `digest` = the entry's digest (`hnx models store list`). Set `max_context_tokens`.
3. If it gets its own backend, add it to the serving spec (engine, port, GPUs).
4. `make serving-render` (or the two render commands in the Makefile), then `make models-check`.
5. Deploy `model_store` (fetch + verify), then `vllm_server`. Then run its `health` hook, the
   `inference` suite through the gateway, and `hnx golden pins report` for the new pin.

## GPU notes: 4x CMP 170HX, verify on hardware

The serving host's cards are mining GA100s (sm_80, unlocked to 64 GB). Nothing below can be checked
without the hardware. Each item is a test to run before promising capacity:

- [ ] **Only two of the four cards are proven.** One reported Xid 79 and one never enumerated.
  Every GPU index in a serving spec must come from a card that has passed a burn-in on this host.
- [ ] **No P2P**, so set `vllm_server_nccl_p2p_disable: true`. Check that NCCL falls back to
  shared memory/PCIe, and that TP=2 still holds its throughput.
- [ ] **PCIe link.** At best Gen2 x16, and **Gen1 inside a VFIO guest** unless the host retrains
  the link. Read `nvidia-smi -q` (link gen/width) in the guest, and benchmark TP=2, TP=4, PP=2×TP=2
  and PP=4. With no P2P and cards split across two sockets, TP=4 may lose to PP.
- [ ] **FP32 units disabled.** Kernels that fall back to FP32 CUDA cores will crawl. Check that the
  FP8 W8A16 Marlin path and the attention backend (FlashAttention-2/FlashInfer) stay on tensor
  cores. Check every new-architecture kernel (DeltaNet, sparse attention) on sm_80 before
  adopting a model.
- [ ] **Unlocks under VFIO.** The patched driver and `cmpunlocker` are unproven in a guest. Check
  that the guest sees 64 GB per card, then set `gpu_memory_utilization` from what it really sees.
- [ ] **Device nodes.** Each unit allows, by path, only its GPUs' `/dev/nvidiaN` plus
  `/dev/nvidiactl`, `/dev/nvidia-uvm` and `/dev/nvidia-uvm-tools`, under `DevicePolicy=closed` (a
  `char-nvidia-frontend` rule would open every card, and `char-nvidiactl` is not a
  `/proc/devices` group, so systemd ignored it). Check that the unit starts; that `/dev/nvidiaN`
  is the card the plan's PCI-bus-order index names (`nvidia-smi -q` bus id against
  `/proc/driver/nvidia/gpus/*/information` minor numbers); that `nvidia-smi` inside the unit
  sees only its own cards; and whether this driver needs `/dev/nvidia-caps/*` (MIG only).
- [ ] **Training on these cards.** Unsloth/bitsandbytes optimizer paths may hit the disabled FP32
  units. Train on the workstation GPU first. A small LoRA here is an experiment, not a plan.
- [ ] **Open WebUI with `cap_drop: ALL`.** Check that the image starts with every capability
  dropped and the data directory owned by root. If it needs one (for example `CHOWN`), add only
  that one.
- [ ] **Open WebUI egress.** With the host firewall rule in place, check from inside the container
  that the gateway answers and that any other address (another lab host, a public one) does not.

## Not covered here

- llama-server from the serving plan: the plan validates `llama-server` backends and the gateway
  routes to them, but `hnx models serving render` writes no instance file for them. They are
  served by the `llamacpp` provider module ([modules/llamacpp](../modules/llamacpp/README.md): one
  GGUF model on its placement's GPU(s), a power-cap and byte check before every start), configured by the
  overlay's group variables to match the plan's port and the role table's model id.
  The `strata` provider module ([modules/strata](../modules/strata/README.md)) fills the same slot with
  the Strata engine for one MoE GGUF model (a split series, an optional refusal-direction file) on one
  NVIDIA GA100 card, with the same checks plus the guest's GPU count; a site picks either provider per
  instance.
- The NFS/SMB export of the store to the workstation (the file server's role).
- vLLM Playground (a launch-settings GUI, test instance only) and benchmarking harnesses.
- A live run of any of this on a GPU host. CI proves the roles against fakes, and the K-14 probe
  against the fake inference server.
- Developer follow-ups (review 2): clearing `vllm_server_api_key_ref` drops the unit's
  `EnvironmentFile` and restarts the instance without a key, but leaves the old `0600`
  `<env_dir>/<name>.env` on disk; remove it in the same run. And verify, then refuse, an engine
  bound to the zone address with no API key (review item ansible-m-z--gaps--3).
