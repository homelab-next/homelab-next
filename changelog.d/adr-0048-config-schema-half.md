---
group: Added
---
The fuzz target `FuzzParseConfig` also checks that a config the gateway accepts passes `gateway_config.schema.json`, and that the validator can judge all of that schema (ADR-0048 decision 1).
