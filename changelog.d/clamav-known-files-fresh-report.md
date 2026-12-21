---
group: Fixed
---
clamav: each run writes a new report (clamscan appends to its log, so one file was counted once for every past run, and a removed file stayed in the report). New `clamav_known_files` ({sha256, size, reason}): an exact copy of a file kept on purpose is not reported, a changed one is.
