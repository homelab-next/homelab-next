---
group: Changed
---
- **Lint:** `ruff` now refuses a Jinja environment that does not name `autoescape` (S701), so `make precheck`
  finds it before a push. Until now only CodeQL did, on the pull request.
