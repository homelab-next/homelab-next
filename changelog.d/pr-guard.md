---
group: Added
---
`.github/workflows/pr-guard.yml`, meant to be an organization-required workflow: it waits for the twelve test shards and fails a pull request whose shards were skipped, unless its whole diff is documentation and touches no workflow (`tools/pr_guard.py`). Not required yet.
