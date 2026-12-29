---
group: Added
---
The `cases` adapter for DFIR-IRIS 2.4.29 can now export and import (ADR-0040 decision 6), off unless a target sets `portable`: alerts, cases, their links and notes as `jsonl`, with the product's own numbers kept. Evidence, IOCs, assets, tasks, the timeline and users are not moved. Two faults of the adapter are fixed: a case showed only 10 of its alerts, and a note by an author name over 155 characters failed. An alert of a closed or reopened case now reads as `promoted`, not `dismissed`, and a list of alerts can no longer skip one when several share a time at the border of two pages.
