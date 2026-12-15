---
group: Added
---
broker: a read-only `approvals-waiting` operation (`BrokerClient.approvals_waiting()`) lists the requests waiting for an approver (request id, action, actor, target, created, approved, approval state; never params, digest or notes, and it pages no one), given only to a caller whose manifest entry has `approvals_view: true` (manifest 1.12; any other caller is refused `not-an-approvals-viewer`); audit 1.7 adds the operation.
