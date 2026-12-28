---
group: Added
---
The controller hands a finished run that had a memory pack to the report helper in a unit of its
own, records `report_state` and `report_class` on the job, catches up after a restart and runs
the retention of the run records once a day.
