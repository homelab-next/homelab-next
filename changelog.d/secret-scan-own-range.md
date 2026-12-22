---
group: Fixed
---
CI's secret-scan reads the commits of the pull request or merge group under test, not every branch: a finding on an unrelated branch no longer turns other runs red. A push to main still reads main's whole history.
