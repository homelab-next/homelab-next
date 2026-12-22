---
group: Fixed
---
- suricata: a (re)start of the sensor clears the pending address-group reload, and a reload that is
  still needed waits for the sensor's unix socket for a limited time, so a second run right after a
  restart no longer fails with "Connection refused".
