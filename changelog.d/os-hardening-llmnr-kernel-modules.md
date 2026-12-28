---
group: Added
---
Role `os_hardening`: two settings, both off by default. `os_hardening_llmnr_off` turns LLMNR off in systemd-resolved with one drop-in; `os_hardening_kernel_modules` lists kernel modules the host refuses, and rejects one that is loaded or builtin.
