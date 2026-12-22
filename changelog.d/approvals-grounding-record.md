---
group: Added
---
the status hub's Approvals page counts the grounding check over the waiting cards and keeps the counts (`grounding.jsonl` beside the access log, no value and no text), shows the score above the board and serves it at `GET /approvals/grounding.json`; the validator's response now says `model: not recorded`, and a response the bridge cut short is no longer shown as fully grounded.
