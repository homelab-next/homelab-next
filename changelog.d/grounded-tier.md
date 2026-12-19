---
group: Added
---
`GroundedTier` (ADR-0061 slice 4; `homelabnext.decide.GroundedTier`): wraps a cascade tier so an answer citing an address, hash, host, account, CVE or ATT&CK id that is not in the evidence it was given abstains, with the reason; the cascade then moves on and ends at `human` with `acted` false. A fault in the check does the same, an answer that cites nothing passes and is recorded as `no-claims`, and one missing indicator is enough (no score floor on the acting path). A safety spec's `raise` and `hold` are never held back. The result (outcome, counts, kinds not found; no values) is in the trace step and in the `ai_answer` record's `grounding`. Opt-in by wrapping the tier; no cascade rule and no spec key changes.
