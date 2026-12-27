<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `codemode`: the Code Mode sandbox host

A feature module ([module manifest](../../docs/modules.md), draft) for [Code Mode](../../docs/codemode.md)
(ADR-0031, step CM-8c): an agent writes a short program that calls several broker actions, and it runs in a
box with no credential and no network, whose only way out is the broker.

**This is not yet called an isolation boundary.** The probes that try to break out (CM-13 to CM-15) have not
run. They wait for the operator.

**Off by default.** Installing gives no agent anything. Nobody can call it until the broker's manifest
declares `codemode.execute` and grants it, and the service does not install without `codemode_allow_actions`
(a list) or `codemode_read_tier_only: true`.

```
broker host: codemode.execute handler --ssh--> inbound login --> runner service --> box (bwrap)
             broker socket <--ssh-- runner link and sandbox link <-- runner service
```

| | |
|---|---|
| Needs | `cap:broker`, `cap:secrets`, the runtime release (`hnx_runtime`), a guest of its own |
| Accounts | `hnx-codemode` (service and programs), `hnx-codemode-in` (inbound), `hnx-cm-run`, `hnx-cm-box` (links) |
| Sockets | listen `0660`, inbound group, directory `0750`; each link socket `0600`, the service's user; journal `0700` |
| Outbound | link users: the broker host's SSH port; service, programs and inbound login: nothing |

## What the site sets

`codemode_logical_id` (required, also for `remove.yml`), `codemode_broker_address` (IPv4), `codemode_broker_host_key`, `codemode_index_src` (from `hnx codemode gen
--manifest <the broker's> --out DIR`; regenerate and converge when grants change), the action list, the two
key secrets, and `codemode_inbound_keys` with `codemode_inbound_from`.

The guest's own firewall must allow SSH out to the broker host (the two links) and SSH in from it (the
inbound login): the manifest does not open SSH.

On the broker host (the broker's role and manifest, not this module): the logins `hnx-codemode` and
`hnx-sandbox` in `broker_remote_peers`, from this guest's address; the `codemode` block with those two as
`runners` and `sandboxes`; the `codemode.execute` action and its handler
(`examples/broker/manifest.codemode.yml`). The handler reaches the inbound login through a local socket: role
`broker_link` there, its socket as the handler's `CODEMODE_RUNNER_SOCKET`.

## Health

`tasks_from: health` checks that the units are active (the service starts only once it has made one box with
its limits), that it answers the inbound login and refuses any other user, and that neither the service's
user nor the sandbox link user can open a TCP connection, even to the guest's own loopback, and that each link
reaches the broker (each run may leave one refused `token-call` in the broker's audit trail).

`systemctl stop nftables` then `start` leaves the service down (it fails closed): start it again.

## Removal

`playbooks/remove.yml` takes the service, the links, the inbound login's keys, the settings, the journal and the
firewall table. These stay, for you to remove when nothing else needs them:

- the accounts and groups `hnx-codemode`, `hnx-codemode-in`, `hnx-cm-box` and `hnx-cm-run`, so that no later account
  gets their numbers and with them files they left elsewhere;
- the packages (`bubblewrap`, `socat` and the rest);
- `/etc/hnx-modules` and `/opt/hnx`, which other modules use too.

On the broker host nothing changes: take the two logins and the `codemode` block out of its manifest.

## Hardening left open

The unit lists what bubblewrap needs, with the reason beside each. A distribution that restricts
unprivileged user namespaces needs that lifted for `bwrap`, or the service does not start.
