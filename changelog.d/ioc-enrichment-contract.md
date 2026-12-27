---
group: Added
---
The new `ioc-enrichment` slot has a contract (1.0): analyse one observable at its TLP label, and export finished jobs as JSON lines. It is on the egress list: only analyzers whose maximum admits the job are asked, and when none does, nothing is sent. The adapter of `modules/intelowl` labels a job at least at the submitter's ceiling (`red` until declared). Not switched on, and not yet measured on an instance.
