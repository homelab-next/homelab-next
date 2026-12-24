---
group: Changed
---
modules/prometheus: `FilesystemFillPredicted` no longer goes on alerting for hours after a copy has ended. The six-hour trend must be confirmed by the trend of the last 75 minutes (`prometheus_alert_fill_recent`) or by that of the six hours before, which finds a filesystem that fills in steps. A steady fill alerts as early as it did.
