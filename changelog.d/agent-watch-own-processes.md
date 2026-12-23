---
group: Security
---
`agent-watch`: the unit has its own process view (`PrivatePIDs=yes`), so it cannot see other processes of its user. It needs systemd 257 or later; the role refuses an older one.
