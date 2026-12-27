---
group: Added
---
The coordinator's fleet ledger (ADR-0035) keeps what closes: a draft schema `agent/ledger_value` for every value, a warm tier and a cold tier of counts and exception lines with caps and classes set by code, and a renderer that puts the ledger in a context pack by priority, within a size, saying what it left out. An open item's value gains `reopened`. Nothing calls it yet. `ProjectStore.changes_page` reads the change feed a page at a time (projects contract 1.1).
