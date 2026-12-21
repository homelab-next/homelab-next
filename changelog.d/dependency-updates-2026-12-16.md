---
group: Security
---
`filelock` 4.3.1 in the model store, context and tts requirements (30 advisories each, fixed in 4.3.0), as `constraints/ci.txt` already had. With it the waiting dependency updates: coverage 7.18.0, cyclonedx-bom 9.0.2, cyclonedx-python-lib 11.14.0, sse-starlette 3.7.1, uvicorn 0.55.0, golang.org/x/sys 0.51.0, golang.org/x/vuln 1.10.0, modernc.org/sqlite 1.64.0, Python 3.11.18 for the context, tts, openwebui and vector images, Lakekeeper 0.15.3, and the lab-in-a-box images. `torch` 2.13.0 in the context and tts CPU images (GHSA-rrmf-rvhw-rf47); the tts CUDA image stays on 2.11.0, because the cu128 index has no newer build.
