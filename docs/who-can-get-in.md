---
summary: 'Who can sign in to a machine and who is root there, how to switch it on without locking anyone out, and what to do when nothing works any more.'
summary_of: outline:sha256:92f842244d702074
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Who can get into a machine, and what if nothing works

| Who | How | Root |
|---|---|---|
| the deploy account | a certificate for one job (`hnx ssh-ca`, `for: deploy`) | passwordless |
| a person | a certificate for a working day (`for: human`) | as the site gives it |
| the status hub's pull | a certificate of minutes (`for: pull`), when a site switches ([status](status.md#pulled-status-files)) | none; one forced command |
| a broker handler | a certificate of at most 15 minutes (`for: broker`), one account each | the handler's commands only ([`scoped_sudo`](../ansible/roles/scoped_sudo/README.md)) |
| break-glass | the offline key, to its own account ([`break_glass_account`](../ansible/roles/break_glass_account/README.md)) | with the offline password |

All of it is off until a site sets it, and nothing here removes a key that works today.

## Switching on, in this order

1. Make the break-glass account on every host, then **sign in with its key and run `sudo -v`**.
2. Deploy the CA and the principals, and deploy once with a certificate
   ([private overlay](private-overlay.md#ssh-certificates-one-login-through-the-identity-provider)).
3. Set `access: {ssh: certificates, break_glass_key: <name>, deploy_account: <account>}` in the site
   file. `hnx guests validate --keys <keys file>` then refuses other keys in guest files and other passwordless sudo.
4. Set `ssh_hardening_keep_user_cert_only: true`, and only then remove the deploy account's
   `authorized_keys` entry and the static deploy key.
5. Run the probe (`break_glass_account`, `tasks_from: audit`). It does not see the `docker` group,
   polkit, `AuthorizedKeysCommand` or directory accounts.

The role's `--tags health` run shows whether the account is still a way in. It cannot replace a
sign-in.

A new guest has no certificate trust yet. Its first deploy goes by the break-glass key on the
cloud-init account, by hand; name that account in `break_glass_account_key_also_on` and remove the
key there once certificates work.

## Renaming the break-glass account

`remove` first would leave no break-glass account until the next run. Make the new one first:

1. Set the new name, with `break_glass_account_state_dir` and
   `break_glass_account_sudoers_dropin` set to new paths, and `break_glass_account_key_also_on:
   [<old name>]` if the key stays the same. Run the role.
2. Sign in to the new account and run `sudo -v`.
3. Run `tasks_from: remove` with the old name and the old paths (the defaults, unless you set them).
4. Keep the new paths in the site's variables; take `key_also_on` out.

## Nothing works any more

1. **Certificates fail** (store down, certificate expired, wrong CA): sign in to the break-glass
   account with the offline key, `sudo` with the offline password.
2. **sudo is broken**: as root on the console, `visudo -c`, and delete the `hnx-*` file it names in
   `/etc/sudoers.d/`.
3. **sshd refuses everyone**: on the console, remove
   `/etc/ssh/sshd_config.d/00-homelabnext-hardening.conf`, `sshd -t`, reload sshd.
4. **No console**: a VM's disk can be opened from the hypervisor. A physical machine with no console
   and no working key is reinstalled.
