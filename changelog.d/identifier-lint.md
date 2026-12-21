---
group: Added
---
The identifier lint (ADR-0040 decision 4, plan step 13): `tools/product_name_lint.py --identifiers` refuses the product vocabulary in the names a consumer resolves (registry row names and so their DNS aliases and OIDC client ids, public hostnames, secret names, MCP tool names, lake namespaces, declared identifiers), with a provider module's own namespace exempt. Today's 26 names are reviewed entries of `tools/identifier_names.allow.yml`, counted by the allowlist ratchet so the list only shrinks; it runs in `make gates`.
