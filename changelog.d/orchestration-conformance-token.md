---
group: Changed
---
`tools/orchestration_conformance.py` runs the orchestration suite against a controller whose API asks for a token, as every site's does: the harness makes one per run, the controller gets its digest, no session gets it, and a controller that answers a call without one fails the run. The adapter takes `token_env`. The lab-in-a-box bind guard also knows a renamed controller by the Dockerfile it is built from (ADR-0051 decision 16, all five follow-ups are in).
