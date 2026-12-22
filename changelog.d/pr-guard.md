---
group: Added
---
`.github/workflows/pr-guard.yml`, meant to be an organization-required workflow: it fails a pull request that changes the workflows or the lane tools and whose test shards did not run and pass (`tools/pr_guard.py`). Not required yet.
