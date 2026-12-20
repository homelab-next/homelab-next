---
group: Added
---
Workflow rule A04 (pack `proposal-validate-vault`, shadow) queues one proposal-validator job when a vault proposal is held at the broker for approval (`decision.requested`, action `vault.gate`), to replace the interim dispatcher timer once seen to fire. `hnx invariants run --standing-after-h N` (module variable `lab_checks_standing_after_h`) also pages once a day every invariant red for N hours or more, with its age.
