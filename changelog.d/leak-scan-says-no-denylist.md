---
group: Changed
---
- `tools/leak_scan.py` says in one line on stderr that it ran without a deny-list, so a clean result is not read as
  "own names were checked". Exit statuses are unchanged.
