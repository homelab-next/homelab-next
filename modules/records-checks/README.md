<!-- SPDX-License-Identifier: Apache-2.0 -->
# records-checks: the checks of the broker's records tree

Four criteria for a lab whose broker has a lane of kind `records`
([ADR-0044](../../docs/adr/0044-the-broker-carries-the-vaults-lifecycle.md), checklist G-14 to G-16; [ADR-0047](../../docs/adr/0047-agent-runs-are-traced-budgeted-and-evaluated.md), R-11). Off until a site selects
the module. A missing source, or nothing to judge (no decision, no
finished run of a caller, no records directory), is "could not measure", never a pass.

| Criterion | Red when | It reads |
|---|---|---|
| `records-checks/records-decided-by-a-person` (G-14) | a decided note has no decision record, was decided on the command line (`--break-glass`), or by someone not a person on the manifest's approver list. Imported notes are counted apart | the records tree, the manifest |
| `records-checks/every-run-filed-a-finding` (G-15) | a run of a `per-run` caller that finished between an hour and seven days ago left no finding, or cannot be shown to have one (one finding covers one run). Two or more is a warning line | the records tree, the manifest, the controller's job list |
| `records-checks/every-addressed-agent-acked` (R-11) | a recall is active and a caller with `recall: true` has not acked it 900 s after it was raised, or after the last `fleet.start` in the broker's audit that followed it. No active recall passes | the records tree, the manifest, the broker's audit |
| `records-checks/records-have-room` (G-16) | a records directory is at 80% of its lane's `max_total_bytes` | the records tree, the manifest, the broker's lane ledger |

**Where they run.** On the broker's host, as a user that may read the records tree (the broker's own, or root), with the runtime
release there. The defaults are the broker role's: data root `/srv/agents`, manifest `/etc/hnx-broker/manifest.yml`, ledger
`/var/lib/hnx-broker/state/lanes-ledger`.

Every one of these is "could not measure" on a records tree no broker has served.

**The job list** (G-15) comes from the controller, with a token of scope read that the site places (a token of scope jobs lists only its own jobs, so the check asks
`/admin/queue-summary` first and is "could not measure" without the right). The jobs' `agent_key` must be the callers' profile names. Settings at
`/etc/hnx-modules/records-checks/controller.yml`:

```yaml
url: https://controller.example.com
token_file: /etc/hnx-modules/records-checks/read-token
# ca_file: /etc/ssl/certs/lab-ca.pem
```

Nothing installs these settings yet. Without them G-15 is "could not measure".
