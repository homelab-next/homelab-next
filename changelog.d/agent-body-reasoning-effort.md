---
group: Fixed
---
Module `agent-runtime-hermes`: the runner body takes `--reasoning-effort LEVEL` (the runtime's own levels), which sets `agent.reasoning_effort` for every run. The runtime sends `reasoning_effort: medium` by default and a model whose chat template does not take that level answers 400, which the gateway reports as `upstream_rejected` and the body as a failed turn with no usage record: the lab's Qwen4 takes low, high and xhigh, so the first agent-probe run on the local model could not answer. An unknown level is refused before anything runs (exit 70).
