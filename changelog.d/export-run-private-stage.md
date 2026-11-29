---
group: Fixed
---
`hnx-export-run` (compose_app export timer) no longer stages inside the container-owned export directory: it stages under a root-owned 0700 `/var/lib/homelabnext/export-stage`, publishes through one `O_NOFOLLOW` directory descriptor (no path re-resolution), and refuses SQLite sources that are links, devices or FIFOs. Closes audit findings F18, F36 (and the F95/F96 sub-entries), CWE-59/367.
