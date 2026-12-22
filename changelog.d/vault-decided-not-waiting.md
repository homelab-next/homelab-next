---
group: Fixed
---
Vault MCP: a proposal that a person has decided is no longer listed as waiting. The outbox keeps its copy after the note moved on, so `list_vault_files("proposed/")` and `list_proposals_waiting()` showed approved, completed and denied proposals as open; an outbox-only name that lies in `human/approved/`, `completed/` or `denied/` is now left out.
