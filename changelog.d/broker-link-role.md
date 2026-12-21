---
group: Added
---
`broker_link`, a shared role for the broker link (the StackStorm role's: a local socket whose every connection is one `ssh -T` login to the broker host's stdio relay, pinned host key, key from the secret store), and the PARLEY role using it: `parley_broker_link_host` (with `_ssh_user`, `_ssh_port`, `_host_key`, `_key_ref`, `_group`, `_user`) writes the link, the unit joins its group and `parley_approvals_socket` defaults to its socket. No host set, no link; the StackStorm role is unchanged.
