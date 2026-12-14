---
group: Added
---
gateway: `gateway_bind_loopback` also publishes the port on loopback (off by default). parley: `parley_llm_loopback_url` names the model on loopback through the registry's override variable (`parley_llm_endpoint_env`) for the unit and the role's `--check`, so PARLEY reaches a gateway on its own guest without sending its key over plain http beyond loopback; the role refuses any other address.
