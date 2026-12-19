---
group: Fixed
---
The restore drill judges an application export's age against the backup that holds it, not the drill's own start: a daily export in a day-old snapshot no longer reads as a dump that stopped running.
