---
group: Fixed
---
A dry run (`--check`) now runs the read-only probes its later steps decide on, in `tailscale_node`, `disk_encryption_check`, `sssd_ldap`, `etckeeper`, `ssh_hardening` and `module_census`. A `tailscale_node` dry run no longer stops on a node that is already joined, and on a node without the pinned client it goes past the steps apt or the unit cannot judge and reports the install and join a real run would make.
