---
group: Added
---
decision-question registry (ADR-0055, proposed): one file per fast-tier question under `homelabnext/decide/questions/` (labels with written definitions, input shape, fail direction, minimum confidence, gold-set path, pass bar, serving path `clef` or `small-lora`, licensed `training_sources`), validated by `hnx decide questions check`; ships `vault-overlap` (live, not yet validated) and drafts `hostile-content`, `phishing-email`, `malicious-url` and `alert-triage`. `hnx decide questions eval` runs a question's JSONL set against `POST /v1/systemone` or a chat teacher and reports per-label precision and recall, macro-F1, the headline miss rate, latency p50/p95 and errors, passing only on gold labels; `hnx decide questions label` has a teacher label a set (silver).
