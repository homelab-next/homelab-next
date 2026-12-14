---
summary: 'The speech-to-text service PARLEY can use instead of its in-process engine: how to run it, its environment variables, endpoints and limits.'
summary_of: outline:sha256:36c53ab434f77dcb
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The speech-to-text service

PARLEY can send each talk window to a small service on another host (usually one with a GPU) instead of
transcribing in its own process. The service loads faster-whisper once and keeps it loaded. It is reached
like the voice: PARLEY names a registry row, and the address comes from the registry.

## Run it

```
STT_MODEL_DIR=/srv/models/<converted weights> STT_DEVICE=cuda python -m homelabnext.stt_service
```

The host needs the `speech` extra (`faster-whisper`, `numpy`) and, for `cuda`, the CUDA libraries
faster-whisper uses. The weights are a local directory of converted weights at a pinned revision, loaded
with local files only: nothing is fetched. The model loads in the background; the port answers at once and
`/health` says `"ready": false` until the load is done.

| Variable | Default | Meaning |
|---|---|---|
| `STT_MODEL_DIR` | required | absolute path of the converted weights |
| `STT_DEVICE` | `cuda` | `cuda` or `cpu` |
| `STT_COMPUTE_TYPE` | `float16` (`int8` on cpu) | the engine's compute type |
| `STT_LANGUAGE` | `en` | the spoken language |
| `STT_HOST`, `STT_PORT` | loopback, `8092` | where it listens; set `STT_HOST` to the host's address to serve PARLEY, and restrict who may connect with the host's firewall |
| `STT_MAX_PENDING` | `2` | requests in at once (one running, the rest waiting) |

## Endpoints

- `POST /transcribe`: `Content-Type: audio/wav`, a mono 16-bit PCM WAV at 16 kHz. Answers
  `{"text": "...", "duration_ms": 420}` (the time the transcription took).
- `GET /health`: `{"status": "ok", "ready": true}`. It never calls the model.

| Status | When |
|---|---|
| 400 | the body is not a mono 16-bit WAV, or its rate is not 16 kHz |
| 411 | no `Content-Length` |
| 413 | body over 1 MiB (30 s of audio fits; refused before it is read) |
| 415 | another content type |
| 503 | the model is still loading, or `STT_MAX_PENDING` requests are in (`Retry-After` is set) |
| 500 | the engine failed (fixed text) |

One transcription runs at a time. Neither audio nor words are logged or written to disk: the log holds sizes
and timings (`stt: transcribed bytes=... audio_ms=... took_ms=...`). The service carries no key and speaks
plain http, as the voice service does: keep it on the lab's network.

## Use it from PARLEY

Name the registry row in the settings (`stt: {service: <row>, timeout_s: 5}`) or, with the module, set
`parley_stt_service: <row>`. Empty (the default) keeps the in-process engine. A failure, a timeout or a busy
service gives the window's usual "not understood". `hnx parley --check` asks the service's `/health`.
With a service set, the role needs no weights, speech packages or model store group on PARLEY's guest.
