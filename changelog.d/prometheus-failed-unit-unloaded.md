---
group: Fixed
---
modules/prometheus: `SystemdUnitFailed`, `CriticalUnitFailed` and `TimerJobNotSucceeding` no longer ring for a unit that was failed for seconds and then unloaded; the unit must be seen in at least half of the window's successful scrapes.
