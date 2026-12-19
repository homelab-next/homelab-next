---
group: Added
---
Role `host_backup` (control backup, for a host the hypervisor's vzdump does not cover): installs the backup server's client from its Debian repository (signing key pinned by checksum), writes the token's secret and the server fingerprint to an owner-only environment file (kept as it is on later runs), and runs a UTC timer that copies the declared paths (`{name, path[, optional]}` plus exclude globs) into one `host` snapshot per run under the host class's namespace. A missing required path fails the run after the rest is backed up; the exit status feeds the health hook (`--tags health`) and the shared last-run record (`timer:host_backup/backup`), so the job shows on the status hub. Retention stays with the server's prune job.
