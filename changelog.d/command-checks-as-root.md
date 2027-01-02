---
group: Fixed
---
- The command checks run as root, because the audit rules record only what root executes in a login session, and carry their marker as a word of its own, so that the alert holds it; `shadow-read` looks only at the permissions of `/etc/shadow` ([checks](../docs/detection-checks.md)).
