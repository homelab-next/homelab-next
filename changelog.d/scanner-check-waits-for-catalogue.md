---
group: Fixed
---
The vulnerability scanner's health check waits up to five minutes for the catalogue of vulnerability tests to load, as it does for some minutes after a restart, instead of failing at once; if it is still missing the check fails and says so.
