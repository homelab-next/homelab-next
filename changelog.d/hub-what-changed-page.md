---
group: Added
---
The status hub has a What changed page (`hnx status serve --applies`, role variable `status_hub_applies_dir`, panel `changes`, views schema 1.20): the deployments of the last 24 hours from the deploy machine's apply record, one card per run with its machines, version and result, private tier only. A missing, old, cut or unreadable record is said on the page. The risk scorer ignores fields of a record line it does not know.
