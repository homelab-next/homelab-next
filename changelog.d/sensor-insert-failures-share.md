---
group: Changed
---
prometheus: `NetworkSensorStreamInsertFailures` compares the segments the network sensor could not insert with its packets (more than 1 % over 30 minutes) instead of alerting on any failure: a few fail on an ordinary day.
