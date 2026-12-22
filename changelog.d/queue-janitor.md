---
group: Added
---
`queue-janitor` workflow: each new merge group cancels the unfinished runs of groups the merge queue has replaced or ejected, which otherwise keep their runner slots. It cancels only when the group's queue branch is gone and its commit is not on the base branch.
