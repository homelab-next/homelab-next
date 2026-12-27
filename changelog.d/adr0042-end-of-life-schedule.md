---
group: Added
---
CI: the workflow `end-of-life` runs the criterion `core-recovery/engines-supported` on this tree every Monday through `hnx invariants run`; a failure fails the run and is kept in one tracking issue (ADR-0042 decision 10). The criterion's cadence is now weekly. The end-of-life table also holds the secret store's release archive to the version role `openbao` installs: a row may name a release a role downloads (`_release_repository` and `_version`).
