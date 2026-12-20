---
group: Added
---
ADR-0041 step 2: a conformance suite has a `version`, a check can carry `since`, `until` and `severity_since`, a protocol module can carry `SINCE` and `UNTIL`, and `hnx conform run --contract-version X.Y` runs a suite at one contract version. Results and the report name the contract version, the suite version and the suite digest. No suite uses a tag yet, so every run is the run it was.
