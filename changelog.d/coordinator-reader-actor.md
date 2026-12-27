---
group: Added
---
coordinator (ADR-0035, steps 5 and 7), examples only, nothing runs it: a reader profile that holds the fleet ledger and acts on nothing, an actor that acts and reads nothing, and the handoff between them. For a reader that holds `fleet-ledger` or was given the ledger, `accept` needs the broker manifest and refuses an actor that could read a report or is granted more than the handoff's actions, a free-text output field, and a cited ledger key or report digest the pack did not render; the actor gets only the fields an action uses. A handoff run again gives the same requests, and the controller takes one job for them. A param may be `$request_id`. A report may no longer write `fleet-ledger`, whatever the profile lists.
