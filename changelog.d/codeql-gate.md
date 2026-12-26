---
group: Security
---
CI fails on a new CodeQL result of level `error` or with a `security-severity` of 4.0 or more (ADR-0048, decision 2): `tools/sarif_gate.py`, the base commit's copy, reads each analysis's SARIF. Accepted results are listed with a reason in `tools/codeql.baseline.json`, which starts with the 36 results that had been dismissed on GitHub before and is counted by the allowlist ratchet. The analysis of a pull request now reports results in all files, not only in the changed lines.
