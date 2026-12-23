---
group: Fixed
---
- **ci-runner:** the feeder's new option `--warm N` keeps at most N runners of the main repository
  waiting on every host and never deletes one to free its slot. A runner deleted while the forge
  hands it a job loses that job: it ends as cancelled after about four minutes and turns the run red.
