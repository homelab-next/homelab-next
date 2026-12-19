---
group: Added
---
`cti-research` module (release 1; display name Moriarty): scheduled CTI briefs driven through the research service as dispatcher-started job units per lane. A stdlib driver signs in once, runs one bounded research, judges the report against floors (`empty`, `engine_error`, `timeout`, `engine_unavailable`; LL-655), tags it by form (CVE and ATT&CK ids, DIMEFIL sections), writes a record (`hnx-cti-research/1`) and a last-run summary atomically, and fails the run when an alert post is refused (LL-676). Example CTI and DIMEFIL source lists, two prompt templates, and readiness and health hooks. Files only: no lake write, no timer, no screens.
