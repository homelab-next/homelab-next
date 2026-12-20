---
group: Added
---
ADR-0041 step 3, first half: `conformance/versions/<capability>.json` locks each suite's contract surface and the digest of its import closure (docstrings and comments stripped, `homelabnext.conform` left out), written by `hnx conform versions freeze` and read by `hnx conform versions list`. `suite_digest` in results and reports is now that closure digest, and a run at a version the lock lacks or marks removed exits 2. Schema `conform/contract_versions` 1.0 (draft). No suite changed except `version="1.0.0"` written out.
