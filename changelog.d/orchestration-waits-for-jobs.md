---
group: Added
---
- The orchestration role can wait for the job units named in `orchestration_job_wait_units` before it stops or
  restarts the controller, and fails with nothing stopped if they stay. Off by default
  ([README](modules/orchestration/README.md)).
