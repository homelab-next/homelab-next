---
group: Added
---
`hnx vault auto-decide act` approves, at the broker, the waiting detection rules a written policy in `mode: enforce` lets through, and nothing else; it needs a policy approver in the broker manifest, keeps a ledger and turns itself off when a person reverses one of its approvals. The policy key `text_check: {detection_rule: effect}` judges a detection rule by its effect instead of the word list. Nothing is switched on by it.
