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

**Is it in the way?** `broker_gate_metrics_dir: /var/lib/homelabnext-textfile` adds a timer that
writes the two verdicts on the [test actions](../../../docs/broker.md#the-test-actions) for the host
exporter, every 5 minutes. It runs as the broker's user, sees the audit trail and nothing else of the
broker, has no network, and may write that one file (hiding the broker's own process from it needs
systemd 257). Empty (the default) removes the timer, its page and its run record again. The
alerts on it are the metrics service's (`modules/prometheus`, "The broker's risk gate").

## Notices and approval pages (ntfy)

Off unless `broker_notify_topic` is set; unset, the unit and its environment files are as before.

> **Warning: this changes what happens, not only who is told.** With a notifier, actions of the
> risk gate's tier `auto_notify` **run** in `enforce` and a notice follows. Without one they are
> held. Approval pages start to go out as well (they link to `broker_approvals_url` when set).

```yaml
broker_network: true                               # the broker has no network without it
broker_notify_topic: secret:broker/ntfy-topic      # or the topic itself
broker_notify_token_ref: secret:broker/ntfy-token  # required when the registry's notify row has auth
broker_notify_ceiling: red                         # or the row's tlp_ceiling
# empty: the row's url. Here: the row's public name, through the edge
broker_notify_endpoint: "https://{{ lookup('hnx_registry', 'notify', field='public_hostname') }}:443"
# broker_notify_pairs_dir: /var/lib/homelabnext/notify-pairs
```

The port is required in the endpoint; there is no path and no IPv6 literal. A token is never sent over plaintext
`http` to another host, so a registry row that is `http` needs an `https` endpoint here. The
broker labels none of its pages, so a ceiling below `red` turns each into a "withheld" notice.
To switch it off, empty `broker_notify_topic` and run the role: the topic file and the token are
removed and `auto_notify` actions are held again. If the run stops in between, run it again
before the broker is restarted. Nothing sends a test message.
With `broker_notify_pairs_dir` the unit drops `ProcSubset=pid`: the census discards a record
without the host's boot id. Details: [Notifications](../../../docs/broker.md#deploying-with-ansible).

## When a handler fails to run

| The caller's reason | Look at |
|---|---|
| `handler-unit-unavailable` | `systemctl status hnx-broker-handler-<action>.socket` |
| `handler-unit-failed` | `journalctl -u 'hnx-broker-handler-<action>@*'` (a SIGSYS is the syscall filter) |
| `handler-digest-mismatch` | the unit's copy and the broker's manifest differ: run the role again |

## Run tokens (ADR-0047)

Off unless the manifest sets `run_token_keys` (kid to secret name); name each secret in
`broker_secret_refs`. It lands in `secrets.env` (root, group `broker_group`, 0640, never logged)
and no handler may declare it. Rotate with two kids: add the new one here and at the controller,
deploy the broker first, then drop the old one once its last run has ended. Way back: remove
`run_binding_required_from` and `run_token_keys` and deploy; a release without run tokens cannot
load a manifest that has either. [docs/broker.md](../../../docs/broker.md#runs-traces-and-budgets).

## Honeytokens (ADR-0047)

Off unless `broker_honeytoken_digests` (the set on the controller) and the manifest's
`honeytokens` block are both there; the block's `digest_key` is a `broker_secret_refs` name. The
set is installed beside the manifest (0400, the broker's, never logged) and a change restarts the
broker. A broker that cannot use either does not start. After a new key or a new token, make the
set again. Way back: unset the variable and remove the block. See
[docs/honeytokens.md](../../../docs/honeytokens.md).

## Fleet stop

`broker_fleet_stop_dir` (off unless set; use `/etc/hnx-fleet-stop`, which the orchestration
role (`modules/orchestration`) uses too; not under `/etc/hnx`, which the broker cannot enter
once backups have run) gives the broker its local stop switch: root creates
`<dir>/stop` to stop every agent request, and removes it. See [docs/broker.md, "Fleet
stop"](../../../docs/broker.md#fleet-stop). Rollback: a release without the fleet stop ignores
the file, so stop the service first if the fleet must stay stopped.
