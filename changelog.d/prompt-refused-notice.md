---
group: Added
---
A refused prompt is now visible. LLM gateway: `hnx_gateway_prompt_refused_total{role}` for every role that leaves the lab; module `modules/prometheus/`: the warning `GatewayPromptRefused` (`prometheus_alert_gateway_prompt_refused_window`, 1h). Guard: `hnx prompt-check refused --record-file FILE` lists what was refused and not released. Install the new gateway binary to get the counter.
