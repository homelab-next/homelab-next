---
group: Fixed
---
`modules/vector/` OCSF remap: a `process_activity` row always carries `process_name`, which the lake's schema requires. An auditd EXECVE record without its SYSCALL half has `a0..aN` and no `exe`, so the row went out with no name and the lake writer dead-lettered it (about 230 objects a day under `process_activity/_rejected/`); the name is now the executable's base name, else argv[0]'s (a double-quoted Windows image path is taken whole). The command line keeps the arguments in order past `a9` (it sorted `a10` before `a2`) and joins an argument auditd split as `aN[0]`, `aN[1]`, ... No allowlist count rises.
