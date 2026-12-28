---
group: Added
---

- The broker gates findings and recalls (ADR-0044 step 7). While a recall is active every answer to an addressed caller names it,
  `recall.status` (new built-in) gives the recall and the caller's part, `recall.ack` is written by the broker, and `finding.file`
  waits for the ack and names the recall. A run files one finding. An escalated high or critical finding pages. The new
  `records-checks` module checks G-14 to G-16. Nothing changes for a manifest without a lane of kind `records`.
