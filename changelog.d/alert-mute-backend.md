---
group: Fixed
---
Prometheus module: a mute of `service:<name>` also covers the LLM gateway's alerts about it (`GatewayBackendDown` names the service in its `backend` label, so a planned stop of a model server still paged), in the forwarder and in the incident sender. New metric `hnx_alert_mute_until_seconds{target}` for each running mute.
