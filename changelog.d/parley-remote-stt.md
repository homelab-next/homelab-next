---
group: Added
---
PARLEY can transcribe on a separate GPU service: a new `python -m homelabnext.stt_service` (faster-whisper kept loaded; `POST /transcribe` with a WAV, `GET /health`; capped body, one job at a time, 503 when busy; nothing logged but sizes and timings) and, when `stt.service` (role variable `parley_stt_service`) names its registry row, PARLEY posts each talk window to it. Empty keeps the in-process engine; with a service the role skips the weights and `--check` asks the service's `/health`. See `docs/stt-service.md`.
