---
group: Changed
---
gateway and agent runner: a request over the model's context window is refused with the code `context_length_exceeded` (before: `upstream_rejected`), and a run that claims `ContextExceeded` is typed so on that record even though the gateway reports no usage watermark (before: an internal error). Upgrade the controller and the agent runtime before the gateway: an older runtime does not know the code.
