---
group: Security
---
Module `vector`: command lines are masked before any row is written, the raw archive included (`full_log` and `raw`): auditd arguments, `PROCTITLE` and `USER_CMD` (hex values are decoded, masked and written in hex again), Windows command lines and sudo's `COMMAND=`. Also masked now: a password in a URL of any scheme, secret headers, JSON fields, options and variables by name, the password arguments of known programs, and PowerShell script blocks, registry details and file diffs. An attached `-pVALUE` is masked only for known clients (`mysql`, `mariadb`, `sshpass`, `7z`, `rar` and the like), so `process_activity` now keeps `-p...` of other programs. Row ids do not change; if masking fails the event is kept without its command text and counted as `mask_failed`.
