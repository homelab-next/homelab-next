---
group: Fixed
---
`hnx orchestration fleet-record jobs`: a byte that is not UTF-8 in the controller's database spoils its own word only. It stopped the whole read, and SQLite's error quoted the column.
