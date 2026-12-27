### Added

- `core-recovery`: the role `core_recovery` runs the recovery criteria daily on the backup host (off
  by default), and the criterion `core-recovery/dumps-current` judges each `recovery` entry's dump
  (the recovery half of X-02).
- `hnx invariants assemble --without ID` leaves out a criterion that something else runs.

### Changed

- The `core-recovery` drill criteria run daily (14:23 UTC), not hourly.
