<!-- SPDX-License-Identifier: Apache-2.0 -->
# Role `break_glass_account`: the way in when the others fail

One local account (`hnx-breakglass`) with the site's break-glass key and `sudo` behind a password
(ADR-0045 decision 8; ADR-0042 decision 6 says who keeps them). Off until both inputs
are set:

```yaml
break_glass_account_public_key: "ssh-ed25519 AAAA... break-glass"   # the public half only
break_glass_account_password_ref: "secret:<name>"   # the hash, in the secret store
```

The secret is the password's **hash** (`mkpasswd -m yescrypt`, or `openssl passwd -6`), never the
password. In `lab/secrets.yml` it is an `external` rule.

| It makes | |
|---|---|
| account | its own group and the SSH allow group, no other; a login shell; home owned by root |
| key | exactly one, in a root-owned `authorized_keys` |
| sudo | `/etc/sudoers.d/hnx-break-glass`, a password every time, checked by `visudo` alone and with the whole set before one rename |
| log | sshd logs each sign-in (`Accepted publickey for hnx-breakglass`) and sudo each command, to `authpriv`, which `rsyslog_forward` ships |

It refuses, before changing anything: the deploy account's or an agent's name; an account it did not
make; a key that is the deploy's, an agent's or another account's (`..._key_also_on` tolerates the
last two kinds except an agent's); a hash that is not yescrypt or sha512crypt; an sshd that would
take the password over the network or would not admit the key. So run it after `ssh_hardening`.

It also refuses a new account name while the record names another one:
[renaming](../../../docs/who-can-get-in.md#renaming-the-break-glass-account) makes the new one first.

- `--tags validate`: the refusals only.
- `--tags health`: the refusals, and the account itself: there, its shell and group, not expired or
  locked, the key as `sshd -T` says sshd reads it and not in `RevokedKeys`, the sudo rule in force.
- `tasks_from: audit`: the F-04 probe. Who runs `ALL`, a shell or a like program as root without a
  password (`NOPASSWD` or `Defaults !authenticate`), and who has authorized keys. Changes nothing;
  what it cannot read fails it.
- `tasks_from: remove`: takes away the account, key and rule it made. Files put in the home by hand
  stay.

**The probe does not see** members of groups that are root in effect (`docker`, `lxd`, `disk`),
polkit rules, keys an `AuthorizedKeysCommand` serves, or directory accounts.

sshd is asked about a sign-in from the host itself. A `Match` on `Address`, `LocalAddress`, `Host`
or `RDomain` that does not fit that sign-in is **not seen** (`break_glass_account_from_addresses`
adds addresses for `Address` only). A `Match` on `LocalPort` makes `sshd -T` fail, so the role
refuses.

## Getting back in

Sign in with the offline key, then `sudo -i` with the offline password. If the account itself is
broken, use the console: as root, `visudo -c`, then check `/etc/ssh/sshd_config.d/`. Test the
account after every change to sshd: nothing but a sign-in proves it.
