---
group: Security
---
`cti-pipeline`, `alert-intake`, `source-census`: a unit cannot open the files or the environment of another unit that runs as the same account. The pipeline's jobs have a process view of their own (`PrivatePIDs=`, which needs systemd 257; the role refuses an older one), the alert intake and the daily census a user view of their own (`PrivateUsers=`; `private_users` is a new key of a `fleet_units` spec).
