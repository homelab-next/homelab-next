---
group: Changed
---
`make precheck` refuses on a machine with less than 12 GB of memory (exit 3, nothing is run) unless `PRECHECK_SMALL_MACHINE=1` is set. On a small workstation the test processes used up the memory, and the kernel ended other programs of the user. CI is not affected.
