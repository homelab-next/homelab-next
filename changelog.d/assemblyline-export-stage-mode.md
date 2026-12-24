---
group: Fixed
---
Module `assemblyline`: the exit copy's staging folder is owner-only (0700) from the moment it is made. Before, it had the process umask's mode while the summaries were copied and was narrowed only at the end.
