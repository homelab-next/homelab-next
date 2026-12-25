---
group: Fixed
---
The `needrestart` and `lynis` roles and the `prometheus` module set the shared folder `/etc/homelabnext` to 0755, as the other roles that set its mode already did, not 0700: the mode no longer flips between them on every run and shows in every dry run. The token files in it stay owner-only. A test reads every role's tasks and holds each one that sets a mode on this folder to 0755.
