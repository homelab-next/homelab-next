---
group: Fixed
---
`hnx-export-run` (compose_app export timer) no longer passes a copy of a SQLite database when a partial index on an expression lacks a row: SQLite 3.46.1 reports no wrong number of entries for a partial index, so such a row looked like a value computed differently. The journal line about a let-through index now says it is as when another SQLite version wrote the rows, not that this is proven.
