---
group: Fixed
---
orchestration: the health hook's agent network probe derives the gateway base URL itself (shared `tasks/gateway_url.yml`, also used by `config.yml`), so `--tags health` run on its own no longer fails with `orchestration_gateway_base_url` undefined.
