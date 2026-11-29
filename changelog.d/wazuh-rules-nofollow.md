---
group: Fixed
---
The wazuh role's rules sync no longer follows symlinks or reads FIFOs planted by the manager container in `etc/rules` / `etc/decoders`: only regular `hnx-*.xml` files count as installed, planted links are unlinked (never followed), and every read opens with `O_NOFOLLOW` and an `fstat` regular-file check (audit finding F7, CWE-59).
