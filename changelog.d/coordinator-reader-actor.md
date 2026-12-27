---
group: Added
---
coordinator (ADR-0035, steps 5 and 7), examples only, nothing runs it: a reader profile that holds the fleet ledger and acts on nothing, an actor that acts and reads nothing, and the handoff between them. For a reader that holds `fleet-ledger`, the handoff refuses an actor that could read a report, a free-text output field, and a cited ledger key or report digest its pack did not render. A handoff run again files nothing new. A param may be `$request_id`. A report may no longer write `fleet-ledger`, whatever the profile lists.
