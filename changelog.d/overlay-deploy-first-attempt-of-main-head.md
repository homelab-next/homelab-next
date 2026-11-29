---
group: Fixed
---
The private-overlay `deploy.yml` template refuses a run that is a re-run (`GITHUB_RUN_ATTEMPT` other than 1) or whose commit is no longer the head of `main`, and the self-hosted runner's job-started hook refuses a re-run too, so a re-run of an old deploy can no longer redeploy a superseded `main`.
