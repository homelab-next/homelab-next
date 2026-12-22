---
group: Added
---
the status hub's Approvals page shows a grounding badge beside the proposal-validator's verdict (ADR-0061, observe mode): how many of the addresses, hashes, hosts, accounts, CVE and ATT&CK ids the validator's response cites are in the proposal text it was given, by `hnx grounding check`'s plain code (no model). It never changes or blocks the verdict or the decision; a response that cites nothing checkable, a missing proposal text or a failed check shows "not measured" or "cites nothing checkable", never a score or a pass.
