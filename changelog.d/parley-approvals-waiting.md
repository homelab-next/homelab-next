---
group: Added
---
parley: `list_approvals_waiting`, the broker's read-only `approvals-waiting` (manifest 1.12 `approvals_view`) as one tool over PARLEY's broker socket, turned on with the role's `parley_approvals_socket` (settings `approvals.broker_socket`; independent of `notify`). It speaks the count and, for each request, the agent and the action; the page shows one line per request. Action names are said as words; targets are screened like any agent text. When the operator asks what is waiting on them, PARLEY reads both the proposals and the approvals.
