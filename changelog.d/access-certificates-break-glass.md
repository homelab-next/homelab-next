---
group: Added
---
ADR-0045 steps 12 and 13, all off until a site sets them: site `access.ssh` (site schema 1.7) with `hnx guests validate` refusing other SSH keys and passwordless sudo under `certificates`; the `break_glass_account` role (one account, one key, sudo behind a password, and a probe of who can get in); `for: broker` roles in `hnx ssh-ca` (15 minutes and the handler's `timeout_s`, checked with `--manifest`); and the `scoped_sudo` role for handler accounts. A site with `lab/ssh-ca.yml` and no `access` section gets a printed note, no refusal. See `docs/who-can-get-in.md`.
