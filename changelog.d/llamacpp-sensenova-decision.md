---
group: Added
---
- module `llamacpp`: `llamacpp_program: sensenova-decision` serves a SenseNova-Decision GGUF file with its maker's program and Python server, in an image the site builds (`modules/llamacpp/image-sensenova`); decision mode on vulkan only. The default, `llama-server`, renders as before. New: `llamacpp_max_inflight`, and `llamacpp_image_archive_sha256` (checked before an archive is loaded; optional for llama-server, required for the new program). The new program has no `/metrics` and reports no context length in `/v1/models` (README, "A second program").
- the serving probe (`homelabnext.registry.models.probe`) also reads a decision server's model list, `{"models": [{"name": ...}]}`.
