---
group: Changed
---
`make invariants`, and so the full check, runs four criteria commands side by side (`hnx invariants run --jobs`, default 1). The fake model server stops at once instead of at its next poll, and the script caller scan skips files that do not name the script.
