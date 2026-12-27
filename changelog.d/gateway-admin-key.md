---
group: Breaking
---
The LLM gateway spec's `master_key` is now `admin_key`, with no alias: `master_key`, and a secret whose name ends in `master-key` as its value, are refused at render (ADR-0045 step 2). In this order: give `.../admin-key` a `broad: true`, `fresh: true` token rule in `lab/secrets.yml`, list it under `also:` and run `hnx secrets seed`; then write `admin_key` in the spec and deploy. A running gateway keeps running until both are done (modules/gateway/README.md, "Moving from master_key"). The module's default is `secret:gateway/admin-key`, the variable name ends in `_ADMIN_KEY`, lab-in-a-box reads `LAB_GATEWAY_ADMIN_KEY`, and `hnx secrets seed` takes no supplied value for a rule marked `broad` or `fresh`.
