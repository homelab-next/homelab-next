---
group: Added
---
- The status hub gets a read-only page `/memory` for the approver group: the entries of a memory
  index, asked over a local socket when the page opens. Off unless `hnx status serve
  --memory-reader-socket` names one; the helper that answers there is not built yet (ADR-0070, proposed).
