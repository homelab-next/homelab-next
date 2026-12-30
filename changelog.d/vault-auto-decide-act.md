---
group: Added
---
- `hnx vault auto-decide act` approves, at the broker, the waiting detection rules that a policy in
  `mode: enforce` lets through, and nothing else (ADR-0069). It keeps a ledger and turns itself off
  when a person reverses one of its approvals. Nothing is switched on by it.
- The policy key `text_check: {detection_rule: effect}` judges a detection rule by its effect instead
  of by the word list. Only a new rule passes: a change, a removal and a sensor's rule go to a person
  (`docs/vault-auto-decide.md`).
