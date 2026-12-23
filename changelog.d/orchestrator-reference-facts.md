---
group: Added
---
Orchestrator: a job's prompt can carry a `[reference-facts]` block, the few short facts that share a system with the job's profile and best match its task (`reference_facts_file`, at most `reference_facts_max` 12 of them in `reference_facts_max_chars` 2500 characters, optionally for `reference_facts_agents` only). They are quoted data and grant nothing; only a fact marked `audience: agents` can reach a prompt. The job's record names them (`injected_facts`) or says why a set file could not be used (`facts_notice`); a missing or broken file never stops a run. Module `orchestration` takes the same settings as `orchestration_reference_facts_*`, off by default. The job database gains two nullable columns.
