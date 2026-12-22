---
group: Fixed
---
publishing: one dropped connection while reading the object store no longer fails the hourly run. Reads are retried, within a bound per run; writes never are. A notification that could not be sent now says why in the journal.
