# os_hardening

A small, CIS-lite set for Debian-family guests; no reboot. `os_hardening_items` names the items
(`sysctl`, `filesystems`, `services`, `file_modes`, `core_dumps`); the defaults and their
explanations are in `defaults/main.yml`.

Two settings are off until a site sets them (a baseline does so with `with:`), whatever the items are:

- `os_hardening_kernel_modules`: module names refused in the same modprobe file as the filesystems.
  A module that is loaded now, or builtin in the running kernel, fails validation. The role never
  unloads a module.
- `os_hardening_llmnr_off`: writes one `systemd-resolved` drop-in with `LLMNR=no` and restarts the
  service when the file changed and the service runs. `false` removes the drop-in. A host without
  `systemd-resolved` is left as it is. DNS servers, the stub listener and `/etc/resolv.conf` are not touched.

mDNS is left alone: hosts may be found by their `.local` name, and printers and media devices rely on it.
