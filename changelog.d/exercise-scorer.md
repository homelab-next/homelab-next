---
group: Added
---
`homelabnext/exercise/` (the exercise scorer, slice X3): the run record model (`record.py`) and `score.score()`, a pure function that gives each step of a run one of caught (exact or related), seen_other, missed, blind, not_run or not_yet, with the two bounded lake reads (findings and raw-event counts over the run's whole days and its hosts). Nothing runs a chain or writes to the lake yet.
