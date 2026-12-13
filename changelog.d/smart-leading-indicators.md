---
group: Added
---
role `hardware_metrics` collector `smart` (smartctl, read-only: reallocated, pending and offline-uncorrectable sectors, NVMe media errors and critical warning, the drive verdict) and prometheus alerts that fire on any INCREASE of those counters (`Disk*Increasing`), on an NVMe critical warning or failed verdict, and on a disk whose SMART data cannot be read: the leading indicators that paged nothing before ZFS faulted a mirror member.
