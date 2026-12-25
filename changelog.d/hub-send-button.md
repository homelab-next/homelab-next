---
group: Added
---
The button of "Send an agent" (ADR-0065 decision 6, docs/status.md): on the page of a reading (without a script) and in the phone app on the reading and its card, for an approver, where the source names an agent and the sender's socket is there; one confirm step, then `POST /item/dispatch` through the door of every write. Every later view says whether the agent is on it, has asked for an approval since then, needs your hands, or gave up or failed; "solved" comes from the reading alone. The hub keeps nothing: it reads the sender's ledger through the sender's group (now `0640` in a `0750` directory). A sender that cannot be connected to is told apart from one that gives no answer (`sender-away`: nothing was sent).
