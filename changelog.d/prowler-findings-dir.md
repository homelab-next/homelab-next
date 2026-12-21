---
group: Fixed
---
Prowler: the findings file now lives in its own directory, `/var/log/prowler/prowler-findings.json` (new `prowler_findings_path` default). The scan user could not create the temporary file beside `/var/log/prowler-findings.json` (`/var/log` is root-only), so every scan ended "prowler-export failed: PermissionError". The role creates the directory (scan user, mode 0750) and the unit's `ReadWritePaths` shrinks from `/var/log` to it. An overlay's SIEM agent `localfile` source for the findings must move to the new path.
