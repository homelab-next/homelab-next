---
group: Fixed
---
- Lab-in-a-box: the broker's memory limit no longer gets it OOM-killed while its health check starts (48m to 80m, measured peak 53 MB; status-hub 64m to 80m, measured peak 55 MB; taken from the secret store, 208m to 160m, measured peak 46 MB). The stack's total is unchanged.
