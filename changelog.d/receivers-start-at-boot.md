---
group: Fixed
---
`audit-trail` and `vulnerability-intake` start again after a reboot: their units had no `[Install]` section, so enabling them changed nothing and the receiver stayed down after the host restarted. A test now holds every long-running unit a role installs to it.
