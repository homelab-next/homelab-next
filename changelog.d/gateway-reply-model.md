---
group: Added
---
gateway: a local chat backend marked `check_reply_model: true` must name the deployment's configured model in every reply and stream chunk (a llama-server names its `--alias`). Another name, or none, is a failed attempt: the next deployment or fallback role answers, and when only this check failed them the caller gets 502 `upstream_wrong_model`. New metric `hnx_gateway_upstream_wrong_model_total` and usage field `wrong_model_deployment`. Off by default. Rebuild the controller/gateway image before the spec carries the switch: an older gateway refuses the config.
