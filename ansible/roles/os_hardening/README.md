# os_hardening

A small, CIS-lite set for Debian-family guests; no reboot. `os_hardening_items` names the items
(`sysctl`, `filesystems`, `services`, `file_modes`, `core_dumps`); the defaults and their
explanations are in `defaults/main.yml`.

Four settings are off until a site sets them (a baseline does so with `with:`), whatever the items are:

- `os_hardening_kernel_modules`: module names refused in the same modprobe file as the filesystems.
  A module that is loaded now, or builtin in the running kernel, fails validation. The role never
  unloads a module.
- `os_hardening_llmnr_off`: writes one `systemd-resolved` drop-in with `LLMNR=no` and restarts the
  service when the file changed and the service runs. `false` removes the drop-in. A host without
  `systemd-resolved` is left as it is. DNS servers, the stub listener and `/etc/resolv.conf` are not touched.
- `os_hardening_linger_off`: writes one polkit rule that refuses `set-self-linger` and
  `set-user-linger`, so only root can give a user a service manager that outlives its login. The same
  two actions cover switching linger off, so a user cannot do that for itself either. Nothing that
  lingers already is ended. A file in `/var/lib/systemd/linger` for a user that is not in
  `os_hardening_linger_allowed` fails validation, before the rule is written, and health; both name
  the user. List the accounts that need linger there (the `codemode` module's `hnx-codemode` is one).
  Without polkit (no `pkaction`) only root can set linger anyway: nothing is written and polkit is
  not installed. polkit older than 0.106 reads no `.rules` file, so with it validation and health
  fail before any write: leave the setting off there.
- `os_hardening_login_start_limit_off_users`: account names. Many short SSH logins can run an
  account's `user-runtime-dir@<uid>.service` and `user@<uid>.service` into systemd's start limit;
  each gets a drop-in with `StartLimitIntervalSec=0`. The uid is looked up; an unknown account, or
  two listed ones with one uid, fails validation. A name taken off the list has its drop-ins removed.
  systemd is reloaded when a file changed; nothing is restarted.

The `services` item stops every listed socket and then service, disables them, masks them, and
clears the failed state of those masked units only.

mDNS is left alone: hosts may be found by their `.local` name, and printers and media devices rely on it.
