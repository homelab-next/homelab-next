<!-- SPDX-License-Identifier: Apache-2.0 -->
# Role `broker`: named actions for agents

The broker on its Unix socket, its outbox relay, and one unit per exec handler. It implements role
interface v1 ([docs/role-interface.md](../../../docs/role-interface.md)); the service is described
in [docs/broker.md](../../../docs/broker.md) and its inputs in `meta/argument_specs.yml`.

## Exec handlers run as their own users

Every exec action of the manifest needs an entry in `broker_handler_units`. Without one the role
refuses the manifest before anything on the host changes. Built-in lane writes need none.

```yaml
broker_handler_units:
  - action: service.status
    user: hnx-h-service-status    # its own account, created here
    network: false
    read_write_paths: []          # must exist already; [] for none
    # supplementary_groups: []    # the groups of the sockets it needs, never root in effect
```

Each gets `/etc/hnx-broker-handlers/<action>/` (root-owned program and document), its own
root-only secrets file and `hnx-broker-handler-<action>.socket` with a hardened per-connection
service. The broker keeps an empty capability set: it only connects to the socket. How it works,
and what is refused: [Handlers and their users](../../../docs/broker.md#handlers-and-their-users).

## The risk gate (ADR-0054)

Off unless set; unset, the unit and the broker are as before.

```yaml
broker_risk_policy: "{{ playbook_dir }}/../lab/broker/risk-policy.yml"  # on the controller
broker_risk_mode: shadow          # "off" (quote it) | shadow | enforce
broker_risk_emergency_file: /etc/hnx-broker/emergency
```

The policy is checked with the manifest (`hnx broker validate --risk-policy`) and installed
root-owned; the broker re-reads it, and looks for the emergency file, on every request. What each
mode does: [Risk gate](../../../docs/broker.md#risk-gate).

## When a handler fails to run

| The caller's reason | Look at |
|---|---|
| `handler-unit-unavailable` | `systemctl status hnx-broker-handler-<action>.socket` |
| `handler-unit-failed` | `journalctl -u 'hnx-broker-handler-<action>@*'` (a SIGSYS is the syscall filter) |
| `handler-digest-mismatch` | the unit's copy and the broker's manifest differ: run the role again |
