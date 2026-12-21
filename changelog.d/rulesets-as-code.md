---
group: Added
---
`hnx governance check --rulesets` compares the live repository rulesets with `.github/rulesets/` and fails (exit 1) on any difference or bypass actor, or exits 2 when GitHub cannot be read (ADR-0046 step 6, first slice); `.github/rulesets/main.json` is exported from the live "Main" ruleset, and `org-required-workflows.json` records the desired organisation ruleset (not applied). See `docs/governance-rulesets.md`.
