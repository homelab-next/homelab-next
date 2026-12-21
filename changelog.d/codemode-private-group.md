---
group: Fixed
---
Code Mode: a search index that is group-writable is read when its group is the owner's own private group (no other member, no other account's primary group), so a checkout made under umask 0002 with user private groups (the Debian default) no longer fails `golden codemode --check` and the prelude test; world-writable files and groups another user is in are still refused.
