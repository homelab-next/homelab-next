

https://github.com/user-attachments/assets/126f79f9-c764-4ba5-949b-d9b015e79375

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `parley`: a read-only push-to-talk voice agent

Provider of the provisional `voice` slot ([ADR-0059](../../docs/adr/0059-parley-a-read-only-push-to-talk-voice-agent.md)).
`hnx parley` is code in the runtime release; this module runs it as one systemd unit behind the edge. It only
reads: tools are read-only MCP servers on loopback, and a code gate sits between the model and speech.

| | |
|---|---|
| Row | `voice`, `auth: idp` with `roles`, public through the edge only; health `GET /health` (any `Host`, no data) |
| Who may connect | the edge's address(es) (`parley_clients`); the unit's nft table drops every other source |
| Page and socket | accept only `Host` = the public name and `Origin` = `parley_public_url` (https, scheme included); the upgrade also needs the edge's identity header (ADR-0034), whose name is the `user` of every record |
| Speech to text | faster-whisper `small`, int8, CPU in this unit (the model store's snapshot at a pinned revision, local files only); or a GPU service by registry row, `parley_stt_service` ([docs](../../docs/stt-service.md)): then no weights here |
| Voice | the `tts` module installed a second time (below); PARLEY names its registry row in `parley_tts_service` |
| Secret | `secret:parley/llm-key`, PARLEY's own key on the model endpoint, an owner-only (0600) file |
| Data, egress | none: nothing of a conversation is kept; no egress |

## The speech-to-text weights
Only while `parley_stt_service` is empty (the default); with a service the role skips the weights, the speech packages and the model store's group, and `--check` asks `/health`.
`schemas/platform/examples/model_store.stt.json` is the entry (`Systran/faster-whisper-small`, MIT, engine
`stt-server`). **It is an unpinned template:** the revision and every sha256 and size are placeholders. Before
the first apply, take the repository's commit and each file's hash from the lab's mirror, write them into the
site's store manifest, and set `parley_stt_revision`. The role refuses an all-zero revision, and `readiness`
refuses a host without `model.bin` at that revision. Small is the first size tried; `base` is the fallback if
it misses the 1 s budget of ADR-0059 decision 19 (measured on the lab, not here).

## The voice: a second `tts` install

The `tts` module's code is unchanged; a second install is a second selection of it:

```yaml
# lab/modules.yml (the overlay)
slots:
  tts:
    - {provider: tts, instance: tts, placement: {server: <the narration guest>}}
    - {provider: tts, instance: parley-tts, placement: {server: <PARLEY's own GPU guest>}}
```

`instance` is the registry row's name. The instance's variables (host variables of that guest): `tts_logical_id:
parley-tts`, `tts_image` and archive, `tts_backend: cuda`, `tts_idle_unload_s: 0` (the model stays loaded),
`tts_gpu_index`, and the four recordings restored as usual. The power-cap rule applies unchanged (at most
200 W, checked before every load). The second install needs a guest of its own: the role's directories and
compose project are fixed per guest, and the row's port stays the module's 8091 (a row that changes it
fails the registry equality check). `parley_tts_service: parley-tts` names the row.

## Overlay checklist

The registry rows and values are the site's: `lab/modules.yml` (`voice` selection, `server` on a guest with the
runtime release and speech packages: that host's `hnx_runtime_extras: [core, mcp, nats, speech]`), `lab/services.yml` (the row as bound plus `public_hostname`), group
variables `parley_*` (`parley_public_url`, `parley_listen_host`, `parley_listen_port`, `parley_clients` = the
edge, `parley_llm_service`, `parley_llm_model`, `parley_llm_tlp_ceiling`, `parley_servers`,
`parley_tts_service`, `parley_stt_revision`, `parley_registry`), the secret `parley/llm-key`, the realm
client the registry row renders, and the edge's route.

PARLEY sends its model key over plain http to loopback only. When the gateway is on PARLEY's own guest,
publish it there on loopback too (`gateway_bind_loopback: true`) and set `parley_llm_loopback_url` to
the loopback address and the gateway's port: the unit and the role's `--check` then carry the registry's override variable
(`parley_llm_endpoint_env`, default `HNX_ENDPOINT_INFERENCE`). The role refuses any other address.
For "what proposals are waiting on me?" grant `list_proposals_waiting` of the vault server (`case_text: true`; its lane `proposals: true`, `listen_loopback: true` for the loopback URL: [mcp-vault](../../docs/mcp-vault.md)). For approvals waiting set `parley_approvals_socket` (and `parley_broker_group`; or set `parley_broker_link_host`, its pinned `_host_key` and a key, and the shared `broker_link` role keeps a local socket to the broker host's relay and both default to it): PARLEY reads the broker's read-only `approvals-waiting` (its caller entry needs `approvals_view`, manifest 1.12). If an action files a vault proposal again for its verdict, name it in `parley_approvals_proposal_actions`, so it is not counted twice.

The health check probes `/health` from `parley_health_from`, an inventory host that is one of
`parley_clients` (the edge): the admission table drops every other source, the guest's own probe
included. Left empty, the check confirms only that the port listens on the declared address.

## Pronunciation and timings

`parley_pronunciation` (default `{}`: no file, no change) is a site list of respellings applied only to the text sent
to the voice, never the screen; its format is the header of `homelabnext/parley/pronunciation.py`, and a bad file
stops PARLEY from starting. Each turn writes one journal line, `record: turn_timing`, of numbers only (`stt_ms`,
`model_ms`, `tools_ms`, `tool_calls`, `first_audio_ms`, `synth_ms`, `total_ms`).

## Licences

PARLEY: Apache-2.0. faster-whisper and the Whisper weights: MIT. The voice model (XTTS-v2, non-commercial)
belongs to the `tts` module and is not installed here ([its terms](../tts/README.md)). Pipecat is not used.
