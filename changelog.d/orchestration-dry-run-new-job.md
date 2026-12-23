---
group: Fixed
---
Module `orchestration`: a dry run (`--check`) with a new job unit no longer stops at "Hold each job unit's log file" (the file is only created by the real run). An existing log file with the wrong owner or mode is still shown, and so is an existing sealed key.
