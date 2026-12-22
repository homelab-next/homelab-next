---
group: Fixed
---
`--check`: a wait on a skipped command no longer runs to its last retry and fails the dry run (assemblyline's CAPE step, update-relay's health wait; four other waits that already passed are guarded the same way). `tests/modules/test_until_check_mode.py` is red for a new one; two waits are listed there as left.
