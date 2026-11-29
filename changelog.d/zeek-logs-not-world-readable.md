---
group: Fixed
---
module `zeek`: the log root and each capture's directory are mode 0750 and the capture container runs under umask 027, so DNS names, URLs, TLS names and file hashes seen on the mirrored traffic are no longer readable by every local account on the sensor (the SIEM agent runs as root).
