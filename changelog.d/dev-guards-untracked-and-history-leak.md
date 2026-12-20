---
group: Changed
---
tools: the static run fails by name on a file git does not track yet (the git-based gates cannot see it, so a pass before `git add` meant nothing), and `make precheck`, so the pre-push hook, now also scans every line the pushed commits added for leaks.
