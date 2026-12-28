---
group: Fixed
---
CI: the coverage run leaves the wall-clock (`perf`) tests to the nightly, as every other pull request
job does. Traced line by line, such a test can miss its bound and fail a change that did not touch it.
