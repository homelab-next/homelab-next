---
group: Fixed
---
The orchestration restore test reads the kept store's name back instead of assuming the day, so a run that crosses midnight UTC no longer fails.
