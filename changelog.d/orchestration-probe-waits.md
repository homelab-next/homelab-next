---
group: Fixed
---
Module `orchestration`: the check that asks every tool server after an install waits 60 seconds for an answer, not 15, so a backup look-up that is slow while backups are copied no longer fails the rollout ([tests/roles/test_orchestration_role.py](tests/roles/test_orchestration_role.py)).
