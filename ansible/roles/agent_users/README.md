<!-- SPDX-License-Identifier: Apache-2.0 -->
# Role `agent_users`: one unprivileged user per agent profile

Each compiled agent profile runs as a system user of its own (ADR-0045 decision 7, ADR-0051
decisions 7 and 8). This role makes them from a list of profile slugs and proves, on every run,
that they can do nothing else. It implements role interface v1
([docs/role-interface.md](../../../docs/role-interface.md)); its inputs are in
`meta/argument_specs.yml`.

```yaml
agent_users_profiles: [triage, vault-ops]   # the compiled profiles' slugs
agent_users_controller_user: orchestrator   # must exist already
```

## What it creates, per slug

| What | Value |
|---|---|
| user | `hnx-agent-<slug>`, system, shell `/usr/sbin/nologin`, home `/nonexistent` (none made), password locked |
| groups | its own `hnx-agent-<slug>` (primary) and `agent_users_clients_group` (default `hnx-broker-clients`, created if absent); nothing else, a group added by hand is taken back |
| group members | the agent user itself and the controller's user (`agent_users_controller_user`) |
| keys, sudo | none: the role writes no `authorized_keys` and no sudoers file |
| `at`, `cron` | the user is a line of `/etc/at.deny` and `/etc/cron.deny` |
| linger | off (`loginctl disable-linger`, run only when systemd has the user's linger file) |
| output root | `/var/lib/hnx-agent/<slug>/`, `root:hnx-agent-<slug>`, mode `2770` (setgid) |

A slug is `^[a-z][a-z0-9]*(-[a-z0-9]+)*$` and at most 22 characters, so that `hnx-agent-<slug>`
fits the 32 characters of a user name. Anything else is refused before any change.

## The output root's size limit

ADR-0051 wants each output root on its own size-limited filesystem or quota. The role does it
with a per-profile **tmpfs**, a systemd mount unit (`var-lib-hnx\x2dagent-<slug>.mount`) with
`size=` from `agent_users_output_size` (default 256M), `mode=2770`, `uid=0`, the group's `gid=`
and `nosuid,nodev,noexec`. Its contents live in memory and do not survive a reboot, which is
right for run outputs the controller reads and removes. A change of size is applied to the live
mount by a remount, never a stop. `agent_users_output_filesystem: none` makes plain directories
(then the size limit is the operator's, a quota).

## `validate`

`ansible-playbook … --tags validate` (or `tasks_from: validate`) checks the inputs and audits the
host without changing anything; a normal run does both after converging, and the `health` hook is
the same audit. It fails, naming each, on an agent user that:

- is in a sudo group (`agent_users_sudo_groups`: `sudo`, `wheel`, `admin`);
- is named by `/etc/sudoers` or any drop-in, by name, by uid (`#1234`) or through one of its groups
  (`%group`), includes followed;
- has an `authorized_keys` file (`agent_users_authorized_keys_files`);
- has linger on, a login shell, a primary group of another name, or a group besides its own and
  the clients group;
- is missing from `at.deny` or `cron.deny`;

and on any `hnx-agent-*` group with a member other than its own user and the controller's. A
declared user that does not exist is a failure too.

## Removing a profile

A user, group and mount unit of a profile no longer listed stay unless `agent_users_prune: true`.
Pruning never deletes an output directory or any file, and the `at`/`cron` denial stays: an
account removed here frees a uid that files elsewhere may still belong to.
