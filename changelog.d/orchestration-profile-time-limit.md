---
group: Added
---
A dispatch profile may set `max_runtime_s`, a time limit of its own for a job's whole attempt
chain. It only shortens the controller's `runner.job_timeout_seconds`; the job ends `failed` with
class `deadline` and a reason that names the limit.
