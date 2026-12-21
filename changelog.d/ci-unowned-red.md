---
group: Added
---
`ci-unowned-red` workflow (`tools/ci_unowned_red.py`): every 10 minutes the open pull requests whose newest commit has a required check red for 30 minutes or more are listed in one issue, `CI: unowned red PRs`, closed when the list is empty. The repository secret `ALERT_PUSH_URL` (optional) pages push notification once per pull request that joins the list.
