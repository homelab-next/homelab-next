---
group: Added
---
ci: the root-token recovery rehearsal (`tests/roles/test_secret_store_recovery.py`) now runs in a `secret-store-recovery` job against the secret store's pinned release, checked against the role's sha256, when the role, the test or the job changes; a skip there is a failure. It was skipped everywhere before.
