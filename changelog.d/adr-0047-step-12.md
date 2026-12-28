---
group: Added
---

- The controller does its part of an incident recall (ADR-0047 step 12), off until its `recall` setting names the broker's socket:
  it wakes every addressed profile, repeats at most three times while unacked, puts the recall in the prompt as data, and submits
  nothing while the fleet is stopped. `agent.job.finished` 1.4 adds `recall`. The `records-checks` module checks R-11.
  A job submitted with `routine: true` (new in `agent.job.submit`; the schedule packs and the coordinator's hand-off send it)
  is what a recall run replaces. Update the controller before those packs, and every consumer of `orchestration_export` 1.3
  before switching recalls on. The orchestration role takes `orchestration_recall_broker_socket` (off by default).
  A queued recall run waits while the recalls are not known and ends unused after 15 minutes of that. Every
  scheduled pack that submits a job says which it is, and one that does not say does not validate.
