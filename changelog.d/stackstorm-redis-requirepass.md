---
group: Fixed
---
role `stackstorm`: the coordination cache now requires a password (`secret:stackstorm/redis-password`, create-only seed rule in the example secrets spec; given to Redis through its secret environment and to every StackStorm service in `st2.user.conf`) and no longer turns protected mode off.
