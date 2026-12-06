---
group: Fixed
---
cti-pipeline: `hnx-cti-run` sets `HNX_CTI_APP` (the release's app tree, what `{app}` fills to) for every step, and it is a reserved name. The uv stand-in (#811) read it from the job's env, but the role refuses any `HNX_*` name in a job's env, so the documented podcast job failed validation and no job could set it. A job's env drops `HNX_CTI_APP`; a spec that still sets it is refused.
