---
group: Added
---
ADR-0041 step 7: a contract can move to a new major in one live suite. `hnx conform versions consumers` lists what in the tree names a major; a run, a report and the module loader say when a version is deprecated, and the loader refuses a removed one. `tools/contract_check.py` holds a removal to a later dated release, 30 days, no consumer left and no `until`-tagged code left.
