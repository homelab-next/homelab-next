---
group: Fixed
---
Two rules that share one detection no longer collapse into one alert: the intake's dedup key holds the source rule, and the SIEM integration names a controller's device as a host entity (decoder field `device_name`).
