---
group: Added
---
`tools/ci-local --fast`, the check before a push: precheck, the commit leak scan, every suite outside `tests/roles` and `tests/modules`, the tests of the roles and modules the change affects, and the coverage parts it touches. A failure that also happens at BASE on the same host is listed as `HOST`; a run with only those ends `PASS-HOST`, which the pre-push hook accepts (not with `HNX_CI_LOCAL_STRICT=1`). A fast run that leaves test files out for changed paths it cannot place ends `PASS-PARTIAL` and names them. A run ends the processes it started (they carry its mark) and signals no others.
