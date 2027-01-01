---
group: Added
---
A failed job unit answers with its own reason: the answer's last field `why` carries the last error lines of the job's log, so the controller's record of the run names the cause and not only systemd's sentence ([module job units](modules/orchestration/README.md)).
