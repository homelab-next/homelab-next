---
group: Added
---
Workflow pack `gate-canary` (G01): every 15 minutes it asks the broker for its three test actions over the login every automatic response uses, so that `hnx broker gate status` can say from the audit trail whether the risk gate is in the way. Pinned in `workflows/deploy.yml`; a site binds it. A pack step may now call a lane write (`builtin/lane`), which needs no handler file.
