<!-- SPDX-License-Identifier: Apache-2.0 -->
# identity-roster

Once a day, one lab host counts the local accounts of a list of hosts: accounts (uid 1000 and up),
accounts never logged in with no running process, and standing sudo grants (named, and through a group
only). No user name, path or key is in any output. It is off until a site selects the module.

## What a site grants

Merging grants nothing. To turn it on, the site:

1. makes an SSH key pair for this one use;
2. puts the private key in its secret store and sets `identity_roster_ssh_key_ref`;
3. sets `identity_roster_probe_public_key` for the counted hosts;
4. lists them in `identity_roster_hosts` (name, address, pinned host key), and places the
   `collector` and `target` host roles.

On each counted host that adds the account `hnx-identity-probe` (locked password), whose only key runs
one forced command, and one sudo line letting it run the probe as root with no argument (root is needed
to read sudoers). The key and the sudo line go away when the public key is set back to empty.

## Output

`/var/lib/hnx-modules/identity-roster/roster.json` on the collector (readable by the collector user and root), and `hnx_identity_roster_*`
gauges in the node exporter's textfile directory (something must scrape them).

- A host that did not answer is in `not_measured`, and **every** fleet total is `null`.
- A count one host could not read makes that total `null` (`metric_gaps` names the host).
- `lower_bounds` adds up the hosts that did answer. It is not the fleet total.
- An unknown total has no gauge; compare `hosts_measured` with `hosts_configured`.

## Limits

- Sudo aliases and files included from outside `/etc/sudoers.d` are not followed.
- "Never logged in" is read from `/var/log/lastlog`, which only some login paths write. A host
  without that file reports `null`. Treat the count as a list to review.

```text
ansible-playbook -i <inventory with --selection> modules/identity-roster/playbooks/install.yml
```
