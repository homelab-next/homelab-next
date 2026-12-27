# broker_link

The broker link, made reusable (the StackStorm role's link, parameterised). A caller on this guest reaches
the broker only through a local socket `<socket_dir>/broker.sock`. Every connection runs one `ssh -T` login,
as `broker_link_ssh_user`, to `broker_link_host`; that login's forced command is the stdio relay to the
broker's socket (the broker role's `broker_remote_peers`, [docs/broker.md](../../../docs/broker.md), "Remote
agents"). The host key is pinned (`broker_link_host_key`, never trusted on first use) and no forwarding is asked.

What it writes: the socket's group and the relay's user (no shell, no home); the key from
`lookup('hnx_secret', broker_link_key_ref)` as a 0400 file and the pinned `known_hosts` under
`broker_link_state_dir`; `/etc/tmpfiles.d/<name>.conf` (the socket's directory); the units
`<name>.socket` and `<name>@.service`, hardened as the StackStorm role's; and starts the socket (restarted
when a unit changed; `broker_link_start: false` writes the files only). Only members of
`broker_link_group` open the socket (`broker_link_socket_mode` 0660, or 0600 for the relay's user alone).
A caller that may not join a group (an `agent_users` account is in its own group and the clients group only) is
named in `broker_link_socket_user`: it owns the socket (mode 0600), the directory is 0755, and the relay still
runs as its own user with its own key, which the caller cannot read. `broker_link_socket_dir_owner`
names who owns the socket's directory (default: the relay's user).

Include it from another role with the required values (name, host, ssh user, host key, key ref, socket dir,
user, group, state dir). The PARLEY role does so when `parley_broker_link_host` is set.
