---
group: Security
---
Modules `cape` and `raptor`: a results snapshot's folder is owner-only (0700) from the moment it is made. Before, it had the process umask's mode. It keeps that mode as the finished snapshot, so only its owner (root when the export or backup hook writes it) and root read it.
