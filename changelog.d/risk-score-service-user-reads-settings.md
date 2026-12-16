---
group: Fixed
---
modules/risk-score: the role makes the shared settings parent passable (another module may have created it 0700), and its health check runs `hnx risk check` as the service user, so settings that only root can read are no longer called healthy.
