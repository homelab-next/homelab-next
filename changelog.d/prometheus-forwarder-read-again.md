---
group: Fixed
---
prometheus: health no longer fails when it reads the alert forwarder's record while a run is under way; it reads again, for up to a minute.
