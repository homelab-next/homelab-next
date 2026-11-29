---
group: Fixed
---
The CI runner pool's golden image installs a root-owned job-started hook (`ACTIONS_RUNNER_HOOK_JOB_STARTED`, named in a root-owned runner environment) that fails every job unless it is a push to `main` or a pull request whose head repository is the repository itself, run from `.github/workflows/ci.yml`. A fork's pull request can add or edit workflow files that name the pool's labels; nothing in those files can now put a job on a pool runner. The image is rebuilt on the next converge.
