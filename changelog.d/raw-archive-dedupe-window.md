---
group: Changed
---
the log archive table looks for an existing event key only within 48 hours of a batch's own time range, so a write no longer reads the whole archive; an event redelivered more than 48 hours apart may be stored twice.
