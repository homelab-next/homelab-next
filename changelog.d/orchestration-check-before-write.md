---
group: Fixed
---
role `orchestration`: `controller check` judges `controller.check.yaml` (the same rendering, without the events credential path) and `controller.yaml` is written only once the check accepts it. The events token's credential under `/run/credentials/<unit>/` exists only inside the running unit, so the check refused every first events deploy, after `controller.yaml` had already been written: a restart would then have failed its own `ExecStartPre`. A refused configuration now leaves the running controller's in place; the unit's `ExecStartPre` still checks the credential where systemd puts it.
