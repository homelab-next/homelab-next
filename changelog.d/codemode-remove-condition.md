---
group: Fixed
---
- Module `codemode`: `remove.yml` runs to its end. Its question whether the runner's account exists was a bare value, which ansible-core refuses as a condition; the first trial on a machine found it.
