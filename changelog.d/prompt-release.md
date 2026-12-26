---
group: Added
---
An operator can release one refused prompt (ADR-0061 decision 9). The prompt guard holds a prompt it refused for its content, and `hnx prompt-check held`, `show`, `release` and `withdraw` list, read and release it by its digest; a release lets exactly those bytes through once and the record says who released it. A wrong call shape and a fault in the check are never releasable. Module `cti-pipeline` turns this on with the guard, with one settings file per lane (`prompt-check-<lane>.json`); it needs an `hnx` runtime release that has `prompt-check release`, and readiness and the converge refuse an older one.
