---
group: Added
---
CI runner pool: `ci_runner_private_jobs` lists, per private repository, a workflow file and the events (push, pull_request, merge_group, schedule, workflow_dispatch) the job-started hook also accepts. The list is a root-owned file in the golden image, so a change builds a new image. A repository that is not listed is treated as before; the default is empty.
