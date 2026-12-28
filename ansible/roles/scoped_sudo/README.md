<!-- SPDX-License-Identifier: Apache-2.0 -->
# Role `scoped_sudo`: root for a broker handler, and no more

Each broker handler that acts on another host has its own account there (ADR-0045 decision 8),
which may run exactly the commands the site lists. Off until the manifest is named:

```yaml
scoped_sudo_manifest: "{{ inventory_dir }}/../broker/manifest.yml"   # on the controller
scoped_sudo_handlers:                                                # the site's own list
  - action: service.restart
    account: h-restart
    commands: [[/usr/bin/systemctl, restart, example.service]]
ssh_hardening_authorized_principals: {ansible: [hnx-deploy], h-restart: [h-restart]}
```

The signing role is `for: broker` in `lab/ssh-ca.yml`, with the same account.

A command is an absolute path and its exact arguments. A command listed with **no arguments** is
written as "no arguments allowed", not "any". Refused:

- wildcards, blanks and quotes in arguments; anything but a plain absolute path;
- an argument under `/tmp`, `/var/tmp`, `/dev/shm`, `/home` or `/run/user`, or a relative path
  (it is read from a working directory that the handler chooses; a bare word with no file ending
  cannot be told from a subcommand);
- a handler's principal listed under another account in `ssh_hardening_authorized_principals`;
- a link, or a path or parent that somebody other than root can write (checked on the host);
- shells, interpreters, editors, pagers and programs that start programs or write what the caller
  says (the list is `REFUSED` in `ansible/roles/access_reads/module_utils/hnx_access.py`). `find`, `tar`, `awk`, `less`,
  `ssh`, `rsync`, `docker` and package managers are on it, because each has an option that runs a
  command. `systemctl` is taken for `start`, `stop`, `restart`, `reload` and `is-*` of named units,
  which never start a pager;
- one account for two handlers, the deploy or break-glass account, an account it did not make.

The list of refused programs cannot be complete, and a root-owned script runs whatever it runs:
review each command.
**A command's review is the control; the list only catches the known ones.** A file named as a fixed argument is **not** checked for who can write it.
A handler that is refused loses its rule; the others and the removals are applied, and the run then
fails with every problem. There is no `SETENV` and no `NOPASSWD: ALL` to write.

The rules are one file, `/etc/sudoers.d/hnx-scoped-sudo`: checked alone and with the whole set by
`visudo -c`, swapped in by one rename, and the old file comes back if the check after fails. A
handler taken out of the manifest (or of the list) loses its rule, and its account is expired, with
no shell, no SSH group and no principals file. `tasks_from: remove` does that for all of them.

## Getting back in

This role never touches another account or file, so the deploy and break-glass sign-ins stay. If
`sudo` is broken, use the console: as root, `visudo -c`, and delete the file it names.
