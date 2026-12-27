---
group: Added
---
`stackstorm`: the `st2notifier` service, and `stackstorm_action_trigger_enabled` (default off). **If the broker already has its fixed hostname** and `st2.notifiers.execution.work` holds messages that nothing reads, the run (also with `stackstorm_start: false`, and the upgrade before its export) is refused until you purge that queue (the message names the commands). Installed in one run with the broker upgrade, no purge is needed. Health is now red for a durable queue with messages and no consumer.
