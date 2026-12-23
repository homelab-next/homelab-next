---
group: Security
---
`honeypot`: each unit has its own process view (`PrivatePIDs=yes`); secrets come as credentials, not in the environment; the receiver's unit sees neither the jobs' state nor their reports. It needs systemd 257 or later, and the role refuses an older one. The three scripts now end at once on SIGTERM. The install replaces `credentials/lake-login.env` with `credentials/lake-login`.
