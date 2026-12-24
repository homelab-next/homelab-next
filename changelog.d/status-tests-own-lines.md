---
group: Fixed
---

- Tests of the status hub compare the hub's own log lines and no longer the whole of stderr, where a server of an earlier test may still write. One such chance failure took a pull request out of the merge queue.
