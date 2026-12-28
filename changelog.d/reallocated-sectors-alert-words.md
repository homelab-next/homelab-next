---
group: Changed
---
prometheus: `DiskReallocatedSectorsIncreasing` no longer calls a disk failing after one rise. It says the count before and after, asks to check pending and uncorrectable sectors, and to plan a replacement on a second rise within weeks. When it fires and its severity are unchanged.
