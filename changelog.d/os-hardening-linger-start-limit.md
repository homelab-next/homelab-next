---
group: Added
---
Role `os_hardening`: two settings, both off by default. `os_hardening_linger_off` refuses switching linger on with one polkit rule (a lingering user outside `os_hardening_linger_allowed` fails validation and health; none is ended); `os_hardening_login_start_limit_off_users` takes systemd's start limit off the user units of the named accounts.
